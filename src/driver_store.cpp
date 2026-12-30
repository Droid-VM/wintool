#include "driver_store.hpp"
#include "catalog.hpp"
#include "driver_inf.hpp"
#include "file_security.hpp"
#include "inf.hpp"
#include "user_error.hpp"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <functional>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <system_error>

namespace fs = std::filesystem;
using S = std::string;
using Bytes = std::vector<uint8_t>;

namespace {
void need(bool ok, const S &why) {
    if (!ok)
        throw std::runtime_error("driver: " + why);
}
[[noreturn]] void driver_invalid(const S &name, const S &reason) {
    throw UserError("driver_invalid", "cannot use the driver " + name + ": " + reason, {{"name", name}, {"reason", reason}});
}
Bytes read_host(const fs::path &p) {
    std::ifstream f(p, std::ios::binary);
    if (!f)
        file_unreadable(p.string());
    Bytes b((std::istreambuf_iterator<char>(f)), {});
    need(b.size() <= (1ULL << 30), "file too large: " + p.string());
    return b;
}
S hex(std::span<const uint8_t> b) {
    static const char *d = "0123456789abcdef";
    S out;
    for (auto c : b) {
        out += d[c >> 4];
        out += d[c & 15];
    }
    return out;
}
HiveValue multi_sz(const std::vector<S> &items) {
    Bytes b;
    for (const auto &s : items) {
        auto w = reg_utf16(s);
        b.insert(b.end(), w.begin(), w.end());
    }
    b.push_back(0);
    b.push_back(0);
    return {7, b};
}
HiveValue qword(uint64_t v) {
    Bytes b(8);
    for (int i = 0; i < 8; i++)
        b[i] = uint8_t(v >> (8 * i));
    return {11, b};
}
uint64_t filetime_now() {
    using namespace std::chrono;
    auto t = duration_cast<microseconds>(system_clock::now().time_since_epoch()).count();
    return uint64_t(t) * 10 + 116444736000000000ULL;
}
HiveValue filetime_value(uint64_t ft) {
    Bytes b(8);
    for (int i = 0; i < 8; i++)
        b[i] = uint8_t(ft >> (8 * i));
    return {3, b};
}
// drvstore's package hash, the last part of a driver store name: h = h * 39 +
// byte over the INF file (64-bit), printed as its little-endian bytes. It
// reproduces every FileRepository name of the 26200 images, inbox ones too
// (3ware.inf_amd64_408ceed6ec8ab6cd) and DISM's e2fn.inf_amd64_65d76b88bd711a24.
S store_hash(std::span<const uint8_t> inf) {
    uint64_t h = 0;
    for (auto c : inf)
        h = h * 39 + c;
    Bytes b(8);
    for (int i = 0; i < 8; i++)
        b[i] = uint8_t(h >> (8 * i));
    return hex(b);
}
// The image's trusted root certificates: SOFTWARE ROOT store blobs, whose
// CERT_CERT_PROP_ID (32) property holds the DER certificate.
std::vector<Bytes> image_roots(const HiveEdit &software) {
    std::vector<Bytes> out;
    const S store = "Microsoft\\SystemCertificates\\ROOT\\Certificates";
    if (!software.has_key(store))
        return out;
    for (const auto &c : software.children(store)) {
        auto blob = software.read(store + "\\" + c, "Blob");
        if (!blob || blob->type != 3)
            continue;
        const auto &b = blob->bytes;
        auto le = [&](size_t p) { return uint32_t(b[p] | b[p + 1] << 8 | b[p + 2] << 16 | uint32_t(b[p + 3]) << 24); };
        for (size_t p = 0; p + 12 <= b.size();) {
            const uint32_t id = le(p), n = le(p + 8);
            if (n > b.size() - p - 12)
                break;
            if (id == 32)
                out.emplace_back(b.begin() + long(p + 12), b.begin() + long(p + 12 + n));
            p += 12 + n;
        }
    }
    return out;
}
// A device class's boolean class property {6a3433f4-5626-40e8-a9b9-dbd9ecd2884b},
// pid (3: BootCritical, 9: SystemCritical, as drvstore names them), stored in
// Control\Class\{guid}\Properties as DEVPROP_TYPE_BOOLEAN TRUE (0xff).
bool class_flag(const HiveEdit &system, const S &control_set, const S &class_guid, unsigned pid) {
    char leaf[8];
    snprintf(leaf, sizeof leaf, "%04X", pid);
    const S key = control_set + "\\Control\\Class\\" + class_guid +
                  "\\Properties\\{6a3433f4-5626-40e8-a9b9-dbd9ecd2884b}\\" + leaf;
    if (!system.has_key(key))
        return false;
    auto v = system.read(key, "");
    return v && v->type == 0xffff0011 && v->bytes.size() == 1 && v->bytes[0];
}
bool fold_equal(const S &a, const S &b) { return inf_fold(a) == inf_fold(b); }
// A host directory entry, matched case-insensitively; empty if there is none.
fs::path host_entry(const fs::path &dir, const S &name, bool folder = false) {
    std::error_code ec;
    for (const auto &e : fs::directory_iterator(dir, ec))
        if ((folder ? e.is_directory(ec) : e.is_regular_file(ec)) &&
            inf_fold(e.path().filename().string()) == inf_fold(name))
            return e.path();
    return {};
}
// The folder of a package file below its INF, "" for the INF's own: the path
// of its disk in SourceDisksNames ("1000 = %Disk%,,,\serial\arm64"), then the
// subdirectory in its own SourceDisksFiles line ("a.sys = 1000,sub").
S source_folder(const Inf &inf, const S &arch, const InfLine &file) {
    S path;
    if (!file.fields.empty())
        for (const S &sec : {"SourceDisksNames." + arch, S("SourceDisksNames")}) {
            const InfLine *disk = nullptr;
            if (auto *s = inf.section(sec))
                for (const auto &l : *s)
                    if (l.has_key && inf_fold(l.key) == inf_fold(file.fields[0]))
                        disk = &l;
            if (!disk)
                continue;
            if (disk->fields.size() > 3)
                path = inf.expand(disk->fields[3]);
            break;
        }
    if (file.fields.size() > 1)
        path += "/" + inf.expand(file.fields[1]);
    std::replace(path.begin(), path.end(), '\\', '/');
    S out;
    for (size_t p = 0; p <= path.size();) {
        const auto end = std::min(path.find('/', p), path.size());
        const S part = path.substr(p, end - p);
        p = end + 1;
        if (part.empty() || part == ".")
            continue;
        need(part != ".." && part.find(':') == S::npos, "unsupported source folder " + path);
        out += (out.empty() ? "" : "/") + part;
    }
    return out;
}
// The image's architecture as INF decorations spell it: "ARM64" (NTARM64,
// SourceDisksFiles.arm64), "AMD64" or "X86"; csi is the CSI/driver store name.
struct Arch {
    S csi;  // "arm64", "amd64", "x86"
    S nt;   // "NTARM64", "NTAMD64", "NTX86"
};
Arch image_arch(HiveEdit &system, const S &control_set) {
    auto v = system.read(control_set + "\\Control\\Session Manager\\Environment", "PROCESSOR_ARCHITECTURE");
    need(v && (v->type == 1 || v->type == 2), "image has no PROCESSOR_ARCHITECTURE");
    const S p = inf_fold(reg_text(*v));
    need(p == "arm64" || p == "amd64" || p == "x86", "unsupported image architecture " + p);
    S upper = p;
    for (auto &c : upper)
        c = char(std::toupper(static_cast<unsigned char>(c)));
    return {p, "NT" + upper};
}
// "NTARM64.10.0...16299": architecture, then major.minor.producttype.suitemask.build.
struct Decoration {
    S arch; // folded: "ntarm64", "ntamd64", "ntx86", "nt"
    unsigned major = 0, minor = 0, build = 0;
    bool versioned = false;
};
Decoration decoration(const S &d) {
    Decoration out;
    std::vector<S> parts;
    size_t pos = 0;
    while (true) {
        auto dot = d.find('.', pos);
        parts.push_back(d.substr(pos, dot == S::npos ? S::npos : dot - pos));
        if (dot == S::npos)
            break;
        pos = dot + 1;
    }
    out.arch = inf_fold(parts[0]);
    auto num = [](const S &s) { return s.empty() ? 0u : unsigned(std::stoul(s)); };
    if (parts.size() > 1 && !parts[1].empty()) {
        out.versioned = true;
        out.major = num(parts[1]);
        out.minor = parts.size() > 2 ? num(parts[2]) : 0;
        out.build = parts.size() > 5 ? num(parts[5]) : 0;
    }
    return out;
}
// The model section of one [Manufacturer] entry for the image architecture,
// and its OS floor.
struct Models {
    S section;
    std::optional<uint32_t> floor;
};
std::optional<Models> arch_models(const Inf &inf, const InfLine &entry, const Arch &arch) {
    if (entry.fields.empty())
        return std::nullopt;
    const S base = entry.fields[0];
    if (entry.fields.size() == 1)
        return inf.has_section(base) ? std::optional<Models>(Models{base, std::nullopt}) : std::nullopt;
    // The highest decoration for the architecture that a 10.0.26100 target satisfies.
    std::optional<std::pair<Decoration, S>> best;
    for (size_t i = 1; i < entry.fields.size(); i++) {
        auto d = decoration(entry.fields[i]);
        if (d.arch != inf_fold(arch.nt) ||
            (d.versioned && (d.major > 10 || (d.major == 10 && (d.minor > 0 || d.build > 26100)))))
            continue;
        if (!best || std::tie(d.major, d.minor, d.build) > std::tie(best->first.major, best->first.minor,
                                                                        best->first.build))
            best = {d, entry.fields[i]};
    }
    if (!best)
        return std::nullopt;
    Models m{base + "." + best->second, std::nullopt};
    need(inf.has_section(m.section), "missing model section [" + m.section + "]");
    if (best->first.versioned)
        m.floor = best->first.major << 24 | best->first.minor << 16 | best->first.build;
    return m;
}
// A DDInstall section as SetupAPI picks it for the architecture.
S install_section(const Inf &inf, const S &base, const Arch &arch) {
    for (const auto &name : {base + "." + arch.nt, base + ".NT", base})
        if (inf.has_section(name)) {
            // Return the spelling the INF uses for the section header.
            for (const auto &n : inf.section_names())
                if (inf_fold(n) == inf_fold(name))
                    return n;
        }
    throw std::runtime_error("driver: missing install section " + base);
}
// FeatureScore of an install section: two hexadecimal digits that choose between equally good
// matches, the lower the better. FF, the worst, without one.
uint8_t feature_score(const Inf &inf, const S &section) {
    const S text = inf.value(section, "FeatureScore");
    if (text.empty())
        return 0xff;
    size_t used = 0;
    unsigned long value = 0x100;
    try {
        value = std::stoul(text, &used, 16);
    } catch (const std::exception &) {
    }
    need(used == text.size() && value <= 0xff, "driver: invalid FeatureScore " + text + " in [" + section + "]");
    return uint8_t(value);
}
std::vector<S> directive_sections(const Inf &inf, const S &section, const S &directive) {
    std::vector<S> out;
    if (auto *s = inf.section(section))
        for (const auto &l : *s)
            if (l.has_key && inf_fold(l.key) == inf_fold(directive))
                for (const auto &f : l.fields)
                    if (!f.empty())
                        out.push_back(f);
    return out;
}
// ---- install expansion (DDInstall, .HW, .Services, .Wdf, AddProperty) ------
// Where an install writes: the package's Configurations, the live control
// set (services, global AddReg) and SOFTWARE (PnpResources ownership).
struct Install {
    const Inf &inf;
    HiveEdit &system, &software;
    S package, published, control_set; // "ControlSet001"
    S config_key;                      // DriverPackages\<pkg>\Configurations\<cfg>
    std::set<S> services;              // services of this package already written (folded)
    S windows = "X:\\Windows";         // what the directory IDs stand for
    std::map<S, uint32_t> tags;        // of services with their group (folded) that were removed and come back
    bool only_kept = false;            // Windows' own INF: what it says is kept with the package, nothing else changes
};
uint32_t dword_or(const std::optional<HiveValue> &v, uint32_t otherwise);
// %13% and the other directory IDs as offline DISM writes them into
// registry strings (an X: volume), %KEY% from [Strings], %% a literal '%'.
S expand(const Install &in, const S &text, bool *dirid = nullptr) {
    S out;
    for (size_t i = 0; i < text.size(); i++) {
        if (text[i] != '%') {
            out += text[i];
            continue;
        }
        auto close = text.find('%', i + 1);
        need(close != S::npos, "unterminated %string% in: " + text);
        auto key = text.substr(i + 1, close - i - 1);
        i = close;
        if (key.empty()) {
            out += '%';
            continue;
        }
        if (key.find_first_not_of("0123456789") == S::npos) {
            static const std::map<S, S> below_windows{
                {"10", ""}, {"11", "\\System32"}, {"12", "\\System32\\drivers"}, {"17", "\\INF"}, {"20", "\\Fonts"}};
            static const std::map<S, S> below_volume{{"24", ""}, {"16419", "\\ProgramData"}, {"16422", "\\Program Files"}};
            if (key == "13")
                out += in.windows + "\\System32\\DriverStore\\FileRepository\\" + in.package;
            else if (const auto w = below_windows.find(key); w != below_windows.end())
                out += in.windows + w->second;
            else {
                const auto v = below_volume.find(key);
                need(v != below_volume.end(), "unsupported directory ID %" + key + "%");
                out += in.windows.substr(0, 2) + v->second;
            }
            if (dirid)
                *dirid = true;
            continue;
        }
        out += in.inf.string(key);
    }
    return out;
}
uint64_t number(const S &s) {
    S t = s;
    while (!t.empty() && (t.back() == ' ' || t.back() == '\t'))
        t.pop_back();
    need(!t.empty(), "empty number");
    const bool hex = t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X');
    size_t end = 0;
    uint64_t v = std::stoull(t, &end, hex ? 16 : 10);
    need(end == t.size(), "invalid number: " + s);
    return v;
}
// One AddReg line: root, subkey, value name, flags, data...
struct RegLine {
    S root, subkey, name;
    bool keyonly = false, noclobber = false, append = false, remove = false, named = false;
    bool unmarked = false; // a package keeps the value without how it is to be written
    HiveValue value;
    bool dirid = false;
    S raw; // the first data field as written
};
HiveValue indirect_string(const Install &in, const S &raw);
RegLine reg_line(const Install &in, const InfLine &l) {
    RegLine r;
    need(!l.fields.empty(), "empty AddReg line");
    auto field = [&](size_t i) { return i < l.fields.size() ? l.fields[i] : S(); };
    r.root = inf_fold(field(0));
    r.subkey = expand(in, field(1));
    // "QCASD\" (qcasd_ext_piano8750): stray separators name the same key.
    while (!r.subkey.empty() && r.subkey.back() == '\\')
        r.subkey.pop_back();
    while (!r.subkey.empty() && r.subkey.front() == '\\')
        r.subkey.erase(0, 1);
    r.named = l.fields.size() > 2;
    r.name = expand(in, field(2));
    r.raw = field(4);
    const S flag_text = field(3).empty() ? S("0") : expand(in, field(3));
    const uint32_t flags = uint32_t(number(flag_text));
    r.keyonly = flags & 0x10;
    r.remove = flags & 0x4;
    r.noclobber = !r.remove && flags & 0x2;
    r.append = flags & 0x8;
    if (r.keyonly)
        return r;
    if (r.remove) { // FLG_ADDREG_DELVAL, kept in a package just as a value of DelReg
        need(!r.name.empty(), "AddReg that deletes a key");
        r.value = {0x00200000, {}};
        return r;
    }
    std::vector<S> data(l.fields.begin() + std::min<size_t>(4, l.fields.size()), l.fields.end());
    if (flags & 0x1) { // binary data, typed by the high word
        const uint32_t type = flags >> 16;
        if (type == 1) { // FLG_ADDREG_TYPE_DWORD, also with NOCLOBBER and the like
            r.value = reg_dword(uint32_t(number(expand(in, data.empty() ? S("0") : data[0]))));
        } else if (type == 11 && data.size() <= 1) {
            r.value = qword(number(expand(in, data.empty() ? S("0") : data[0])));
        } else {
            Bytes b;
            for (const auto &d : data)
                b.push_back(uint8_t(std::stoul(d, nullptr, 16)));
            r.value = {type ? type : 3, b};
        }
    } else {
        const uint32_t kind = flags & 0xffff0000;
        if (kind == 0x00010000) {
            std::vector<S> items;
            for (const auto &d : data)
                items.push_back(expand(in, d, &r.dirid));
            r.value = multi_sz(items);
        } else {
            need(kind == 0 || kind == 0x00020000, "unsupported AddReg flags " + flag_text);
            auto text = expand(in, data.empty() ? S() : data[0], &r.dirid);
            r.value = {kind ? 2u : 1u, reg_utf16(text)};
        }
    }
    return r;
}
std::vector<S> multi_sz_items(const std::optional<HiveValue> &v);
void write_value(HiveEdit &hive, const S &key, const RegLine &r) {
    hive.ensure(key);
    if (r.keyonly)
        return;
    if (r.noclobber && hive.read(key, r.name))
        return;
    // A package keeps with the value how it is to be written to a device: only when there is none yet, or added to
    // the list that is there (26200's cdrom.inf: AutoRun 0x20004, AutoRunAlwaysDisable 0x40007).
    const bool kept = key.starts_with("DriverDatabase\\DriverPackages\\") && !r.unmarked;
    HiveValue value = r.value;
    if (kept && r.noclobber)
        value.type |= 0x20000;
    else if (kept && r.append && value.type == 7)
        value.type |= 0x40000;
    if (r.append && r.value.type == 7) {
        if (auto old = hive.read(key, r.name); old && (old->type & 0xffff) == 7) {
            // As SetupAPI: a string that is there is not added again.
            auto items = multi_sz_items(HiveValue{7, old->bytes});
            for (const auto &item : multi_sz_items(r.value))
                if (std::none_of(items.begin(), items.end(), [&](const S &have) { return fold_equal(have, item); }))
                    items.push_back(item);
            value = multi_sz(items);
            value.type = old->type;
        }
    }
    hive.replace(key, r.name, value);
}
S join(const S &a, const S &b) {
    return b.empty() ? a : a + "\\" + b;
}
// The same on a key that Windows uses, not on what a package keeps.
void write_live(HiveEdit &hive, const S &key, const RegLine &r) {
    if (!r.remove || r.keyonly)
        write_value(hive, key, r);
    else if (hive.has_key(key))
        (void)hive.retire_value(key, r.name, true);
}
// A global (non-HKR) AddReg line: into SYSTEM or SOFTWARE, with its owner
// recorded under Setup\PnpResources (one key per value).
void write_global(Install &in, const RegLine &r, const S &raw_subkey) {
    need(r.root == "hklm", "unsupported AddReg root " + r.root);
    S path = r.subkey;
    HiveEdit *hive;
    S key;
    const S folded = inf_fold(path);
    if (folded.starts_with("system\\currentcontrolset\\")) {
        hive = &in.system;
        key = in.control_set + path.substr(S("system\\currentcontrolset").size());
    } else if (folded.starts_with("software\\")) {
        hive = &in.software;
        key = path.substr(S("software\\").size());
    } else
        throw std::runtime_error("driver: unsupported global AddReg key HKLM\\" + path);
    write_live(*hive, key, r);
    if (r.keyonly || r.remove)
        return;
    const S owner = "Microsoft\\Windows\\CurrentVersion\\Setup\\PnpResources\\Registry\\HKLM\\" + raw_subkey + "\\" + r.name;
    in.software.ensure(owner);
    std::vector<S> owners;
    if (auto v = in.software.read(owner, "Owners"); v && v->type == 7) {
        Bytes b = v->bytes;
        S cur;
        for (size_t i = 0; i + 1 < b.size(); i += 2) {
            char16_t c = char16_t(b[i] | b[i + 1] << 8);
            if (!c) {
                if (!cur.empty())
                    owners.push_back(cur);
                cur.clear();
            } else
                cur += char(c);
        }
    }
    if (std::find(owners.begin(), owners.end(), in.published) == owners.end())
        owners.push_back(in.published);
    in.software.replace(owner, "Owners", multi_sz(owners));
}
// The HKR lines of a section's DelReg directives: HKR,subkey[,value[,flags]].
// No value name deletes the key; FLG_DELREG_KEYONLY_COMMON (0x2000) is that
// too. Other flags (FLG_DELREG_MULTI_SZ_DELSTRING) change what is deleted and
// are refused, as are roots other than HKR.
void apply_delreg(Install &in, const S &section,
                  const std::function<void(const S &subkey, const S &value)> &hkr) {
    for (const auto &sec : directive_sections(in.inf, section, "DelReg")) {
        auto *s = in.inf.section(sec);
        need(s != nullptr, "missing DelReg section [" + sec + "]");
        for (const auto &l : *s) {
            need(!l.has_key && !l.fields.empty() && l.fields.size() <= 4,
                 "unsupported DelReg line in [" + sec + "]");
            need(inf_fold(l.fields[0]) == "hkr", "unsupported DelReg root " + l.fields[0] + " in [" + sec + "]");
            const S subkey = expand(in, l.fields.size() > 1 ? l.fields[1] : S());
            S value = l.fields.size() > 2 ? expand(in, l.fields[2]) : S();
            const S flag_field = l.fields.size() > 3 ? l.fields[3] : S();
            const auto flags = flag_field.empty() ? 0 : number(flag_field);
            need(flags == 0 || (flags == 0x2000 && value.empty()),
                 "unsupported DelReg flags " + flag_field + " in [" + sec + "]");
            hkr(subkey, value);
        }
    }
}
// A DelReg kept in a driver package configuration (Driver or Device key): a
// deleted key is a value named after it on its parent, type 0x00100000, and a
// deleted value keeps its name with type 0x00200000, as the inbox DriverDatabase
// records them (monitor.inf [DCR]: HKR,MODES and HKR,,MaxResolution).
void record_delreg(Install &in, const S &base, const S &subkey, const S &value) {
    if (value.empty()) {
        need(!subkey.empty(), "DelReg of the configuration key itself");
        const auto slash = subkey.rfind('\\');
        const S parent = join(base, slash == S::npos ? S() : subkey.substr(0, slash));
        in.system.ensure(parent);
        in.system.replace(parent, slash == S::npos ? subkey : subkey.substr(slash + 1), {0x00100000, {}});
        return;
    }
    const S key = join(base, subkey);
    in.system.ensure(key);
    in.system.replace(key, value, {0x00200000, {}});
}
// AddReg sections applied under `base` for HKR (base empty: HKR unsupported here).
void apply_addreg(Install &in, const S &section, HiveEdit &hive, const S &hkr_base,
                  const std::function<void(const RegLine &)> &hkr = {}) {
    for (const auto &reg : directive_sections(in.inf, section, "AddReg")) {
        auto *s = in.inf.section(reg);
        need(s != nullptr, "missing AddReg section [" + reg + "]");
        for (const auto &l : *s) {
            auto r = reg_line(in, l);
            if (r.root == "hkr") {
                if (hkr)
                    hkr(r);
                else {
                    need(!hkr_base.empty(), "HKR AddReg without a key in [" + reg + "]");
                    (hkr_base.starts_with(in.config_key) ? write_value : write_live)(hive, join(hkr_base, r.subkey), r);
                }
            } else if (!in.only_kept)
                write_global(in, r, expand(in, l.fields.size() > 1 ? l.fields[1] : S()));
        }
    }
}
// DEVPROP_TYPE_* data of an AddProperty line.
HiveValue property_value(const Install &in, uint32_t type, const S &text) {
    switch (type) {
    case 0x07: // UINT32
        return {0xffff0000 | type, Bytes{uint8_t(number(text)), uint8_t(number(text) >> 8),
                                         uint8_t(number(text) >> 16), uint8_t(number(text) >> 24)}};
    case 0x11: // BOOLEAN
        return {0xffff0000 | type, Bytes{uint8_t(number(text) ? 0xff : 0)}};
    case 0x12: // STRING
        return {0xffff0000 | type, reg_utf16(expand(in, text))};
    default:
        throw std::runtime_error("driver: unsupported AddProperty type " + std::to_string(type));
    }
}
S property_key(const S &fmtid, uint32_t pid) {
    char b[8];
    snprintf(b, sizeof b, "%04X", pid);
    return "Properties\\" + inf_fold(fmtid) + "\\" + b;
}
// An "HKR,,NAME" of DDInstall.HW that SetupAPI takes as a property of the device,
// kept as Windows' own packages have it (26200.10251: hidlamparray, hidi2c,
// chargearbitration, devmap, disk, pci): the filters are values of the
// configuration, the others DEVPKEY_Device_* {a45c254e-...}. Among the values
// of the device key they do nothing: a driver ran without its lower filter.
// Returns false for any other name.
bool write_device_property(const Install &in, const RegLine &r) {
    const S name = inf_fold(r.name);
    if (name == "upperfilters" || name == "lowerfilters") {
        RegLine filter = r;
        filter.name = name == "upperfilters" ? "UpperFilters" : "LowerFilters";
        filter.unmarked = true; // All of Windows' own packages have type 7; none of an INF that appends was seen.
        if (r.value.type == 1)
            filter.value = multi_sz({reg_text(r.value)});
        need(filter.value.type == 7, "unsupported type of " + filter.name);
        write_value(in.system, in.config_key, filter);
        return true;
    }
    static const std::map<S, S> numbers{{"devicetype", "001B"}, {"devicecharacteristics", "001D"}, {"removalpolicy", "0023"}};
    static const std::map<S, S> texts{{"friendlyname", "000E"}, {"uinumberdescformat", "001F"}};
    S pid;
    HiveValue value;
    if (const auto n = numbers.find(name); n != numbers.end()) {
        need(r.value.bytes.size() == 4, "unsupported type of " + r.name);
        pid = n->second;
        value = {0xffff0007, r.value.bytes};
    } else if (name == "exclusive") { // DEVPROP_TYPE_BOOLEAN (devpkey.h); no inbox package has it
        const auto &b = r.value.bytes;
        pid = "001C";
        value = {0xffff0011, Bytes{uint8_t(std::any_of(b.begin(), b.end(), [](uint8_t x) { return x != 0; }) ? 0xff : 0)}};
    } else if (const auto t = texts.find(name); t != texts.end()) {
        const auto text = indirect_string(in, r.raw);
        pid = t->second;
        value = {reg_text(text).starts_with("@") ? 0xffff0019 : 0xffff0012, text.bytes};
    } else
        return false;
    const S key = in.config_key + "\\Properties\\{a45c254e-df1c-4efd-8020-67d146a850e0}\\" + pid;
    in.system.ensure(key);
    in.system.replace(key, "", value);
    return true;
}
// The smallest Tag the group's GroupOrderList does not use (case-insensitive).
uint32_t next_tag(HiveEdit &system, const S &control_set, const S &group) {
    std::set<uint32_t> used;
    const S gol = control_set + "\\Control\\GroupOrderList";
    for (const auto &name : system.values(gol))
        if (inf_fold(name) == inf_fold(group))
            if (auto v = system.read(gol, name); v && v->bytes.size() >= 4) {
                const auto &b = v->bytes;
                uint32_t n = b[0] | b[1] << 8 | b[2] << 16 | uint32_t(b[3]) << 24;
                for (uint32_t i = 0; i < n && 8 + 4 * i <= b.size(); i++)
                    used.insert(b[4 + 4 * i] | b[5 + 4 * i] << 8 | b[6 + 4 * i] << 16 |
                                uint32_t(b[7 + 4 * i]) << 24);
            }
    uint32_t tag = 1;
    while (used.contains(tag))
        tag++;
    return tag;
}
// With the class key of a device whose driver was removed: the Tag of its service, which GroupOrderList keeps, and the
// group that it is of. The service that comes back is loaded where it was, unless the driver has another group now.
constexpr const char *kTagOf = "Tag of removed service ", *kTagIn = " in group ";
// Below it: what the service's key had that is not from its INF, as where winvdisks finds the disk of Windows.
constexpr const char *kSettingsOf = "Settings of removed service ";
// Allocate the group's next Tag and append it to the group's GroupOrderList
// (DISM: Base [14,1..17] gains 18, SCSI Miniport 63 entries gains 33).
uint32_t allocate_tag(HiveEdit &system, const S &control_set, const S &group) {
    const uint32_t tag = next_tag(system, control_set, group);
    const S gol = control_set + "\\Control\\GroupOrderList";
    S name = group;
    Bytes b{0, 0, 0, 0};
    for (const auto &v : system.values(gol))
        if (inf_fold(v) == inf_fold(group))
            if (auto old = system.read(gol, v); old && old->bytes.size() >= 4) {
                name = v;
                b = old->bytes;
            }
    uint32_t n = b[0] | b[1] << 8 | b[2] << 16 | uint32_t(b[3]) << 24;
    need(4 + 4 * size_t(n) <= b.size(), "invalid GroupOrderList entry for " + group);
    b.resize(4 + 4 * size_t(n));
    for (int i = 0; i < 4; i++)
        b.push_back(uint8_t(tag >> (8 * i)));
    n++;
    for (int i = 0; i < 4; i++)
        b[i] = uint8_t(n >> (8 * i));
    system.ensure(gol);
    system.replace(gol, name, {3, b});
    return tag;
}
// "@oemN.inf,%KEY%;text" for a %KEY% display name or description, else the text.
HiveValue indirect_string(const Install &in, const S &raw) {
    if (raw.size() > 2 && raw.front() == '%' && raw.back() == '%' && raw.find('%', 1) == raw.size() - 1)
        return reg_string("@" + in.published + "," + raw + ";" + in.inf.string(raw.substr(1, raw.size() - 2)));
    return reg_string(expand(in, raw));
}
// One AddService: the live service key, its event log source and Wdf.
void add_service(Install &in, const S &config, const InfLine &line) {
    // "AddService = ,0x2": the device has no service (a null driver).
    if (!line.fields.empty() && line.fields[0].empty())
        return;
    need(line.fields.size() >= 3, "AddService without an install section");
    const S name = line.fields[0];
    const uint32_t flags = uint32_t(number(expand(in, line.fields[1].empty() ? S("0") : line.fields[1])));
    if (flags & 0x2)
        in.system.replace(in.config_key, "Service", reg_string(name)); // after that of a section that this one needs
    const S section = line.fields[2];
    need(in.inf.has_section(section), "missing service install section [" + section + "]");
    const S key = in.control_set + "\\Services\\" + name;
    if (in.only_kept && in.system.has_key(key)) { // it has what this Windows has set in it
        apply_addreg(in, section, in.system, "", [&](const RegLine &r) {
            write_value(in.system, join(in.config_key + "\\Services\\" + name, r.subkey), r);
        });
        return;
    }
    const bool first = in.services.insert(inf_fold(name)).second;
    in.system.ensure(key);
    auto get = [&](const char *k) { return in.inf.value(section, k); };
    const uint32_t svc_type = uint32_t(number(expand(in, get("ServiceType"))));
    const uint32_t start = uint32_t(number(expand(in, get("StartType"))));
    in.system.replace(key, "Type", reg_dword(svc_type));
    in.system.replace(key, "Start", reg_dword(start));
    in.system.replace(key, "ErrorControl", reg_dword(uint32_t(number(expand(in, get("ErrorControl"))))));
    // A boot-start kernel driver image is relative to the system root; other
    // kernel drivers name \SystemRoot\...; user-mode Win32 services (0x10/0x20,
    // e.g. %11%\viosockwspsvc.exe) use %SystemRoot%\... and LocalSystem.
    S binary = get("ServiceBinary");
    if (binary.size() >= 2 && binary.front() == '"' && binary.back() == '"')
        binary = binary.substr(1, binary.size() - 2);
    S relative;
    if (inf_fold(binary).starts_with("%13%\\"))
        relative = "System32\\DriverStore\\FileRepository\\" + in.package + binary.substr(4);
    else if (inf_fold(binary).starts_with("%12%\\"))
        relative = "System32\\drivers" + binary.substr(4);
    else if (inf_fold(binary).starts_with("%11%\\"))
        relative = "System32" + binary.substr(4);
    else if (inf_fold(binary).starts_with("%10%\\"))
        relative = binary.substr(5);
    else
        throw std::runtime_error("driver: unsupported ServiceBinary " + binary);
    const bool win32_service = (svc_type & 0x30) != 0;
    const S image_path = win32_service
                             ? "%SystemRoot%\\" + relative
                             : (start == 0 ? relative : "\\SystemRoot\\" + relative);
    in.system.replace(key, "ImagePath", {2, reg_utf16(image_path)});
    if (win32_service)
        in.system.replace(key, "ObjectName", reg_string("LocalSystem"));
    if (auto d = get("DisplayName"); !d.empty())
        in.system.replace(key, "DisplayName", indirect_string(in, d));
    if (auto d = get("Description"); !d.empty())
        in.system.replace(key, "Description", indirect_string(in, d));
    if (auto g = expand(in, get("LoadOrderGroup")); !g.empty()) {
        // One Tag per service, however many configurations install it (qcpep: five). A service that was in the
        // group before keeps the one it has.
        const auto old = in.system.read(key, "Group");
        const bool tagged = old && fold_equal(reg_text(*old), g) && in.system.read(key, "Tag");
        in.system.replace(key, "Group", reg_string(g));
        if (start <= 1 && first && !tagged) {
            const auto had = in.tags.find(inf_fold(name + kTagIn + g));
            in.system.replace(key, "Tag", reg_dword(had != in.tags.end() ? had->second
                                                                          : allocate_tag(in.system, in.control_set, g)));
        }
    }
    if (auto *s = in.inf.section(section))
        for (const auto &l : *s)
            if (l.has_key && inf_fold(l.key) == "dependencies") {
                std::vector<S> deps;
                for (const auto &f : l.fields)
                    if (!f.empty())
                        deps.push_back(expand(in, f));
                in.system.replace(key, "DependOnService", multi_sz(deps));
            }
    // The packages that install the service, the latest first (Windows, qctree 1 -> 2: "oem58.inf", "oem70.inf").
    std::vector<S> owners{in.published};
    for (const auto &owner : multi_sz_items(in.system.read(key, "Owners")))
        if (!fold_equal(owner, in.published))
            owners.push_back(owner);
    in.system.replace(key, "Owners", multi_sz(owners));
    // The service's HKR DelReg runs on the service key first (an absent key or
    // value is no error, as in SetupAPI). Only the first configuration that
    // installs the service deletes: later ones would delete what this package's
    // own AddReg just wrote, and write again.
    apply_delreg(in, section, [&](const S &subkey, const S &value) {
        const S target = join(key, subkey);
        if (!first || !in.system.has_key(target))
            return;
        if (value.empty())
            in.system.delete_tree(target);
        else
            (void)in.system.retire_value(target, value, true);
    });
    // The service's HKR AddReg lands on the service and is kept in the package.
    apply_addreg(in, section, in.system, "", [&](const RegLine &r) {
        write_live(in.system, join(key, r.subkey), r);
        write_value(in.system, join(in.config_key + "\\Services\\" + name, r.subkey), r);
    });
    if (line.fields.size() >= 4 && !line.fields[3].empty()) {
        const S type = line.fields.size() >= 5 && !line.fields[4].empty() ? line.fields[4] : S("System");
        const S source = line.fields.size() >= 6 && !line.fields[5].empty() ? line.fields[5] : name;
        const S log = in.control_set + "\\Services\\EventLog\\" + type + "\\" + source;
        in.system.ensure(log);
        apply_addreg(in, line.fields[3], in.system, log);
    }
}
// One AddComponent line in [<DDInstall>.Components]:
//   AddComponent = ComponentName, [Flags], component-install-section
// Live Windows DriverDatabase format (verified on Windows 11 26200.9550 against
// ipf_cpu.inf, heci.inf, dtt_ext.inf, and iigd_dch.inf):
//   - Key: Configurations\<cfg>\Devices\<ComponentName>
//     (for Class=Extension INFs: Devices\{<lowercase-ExtensionId>}#<ComponentName>)
//   - HardwareIds   (REG_MULTI_SZ): SWC\<ComponentID> for each ComponentIDs entry
//   - CompatibleIds (REG_MULTI_SZ): SWC\Generic
//   - Description   (REG_SZ): optional; literal text or @oemN.inf,%token%;text
void add_component(Install &in, const InfLine &line) {
    need(line.fields.size() >= 3, "AddComponent without an install section");
    const S name = expand(in, line.fields[0]);
    need(!name.empty(), "AddComponent without a component name");
    const uint32_t flags = uint32_t(number(expand(in, line.fields[1].empty() ? S("0") : line.fields[1])));
    // TODO: Support non-zero AddComponent flags once verified against live Windows
    // DriverDatabase output; reject rather than guess.
    need(flags == 0, "unsupported non-zero AddComponent flags " + std::to_string(flags) + " for " + name);
    const S section = line.fields[2];
    need(!section.empty() && in.inf.has_section(section), "missing component install section [" + section + "]");

    std::vector<S> hardware_ids;
    auto push_id = [&](const S &raw_id) {
        if (raw_id.empty())
            return;
        const S hw_id = inf_fold(raw_id).starts_with("swc\\") ? ("SWC\\" + raw_id.substr(4)) : ("SWC\\" + raw_id);
        if (std::none_of(hardware_ids.begin(), hardware_ids.end(),
                         [&](const S &existing) { return inf_fold(existing) == inf_fold(hw_id); }))
            hardware_ids.push_back(hw_id);
    };
    if (auto *s = in.inf.section(section)) {
        for (const auto &l : *s) {
            if (!l.has_key || inf_fold(l.key) != "componentids")
                continue;
            for (size_t i = 0; i < l.fields.size(); ++i) {
                const S expanded = expand(in, l.fields[i]);
                if (expanded.empty())
                    continue;
                const bool quoted = i < l.quoted.size() && l.quoted[i];
                if (quoted) {
                    push_id(expanded);
                } else {
                    size_t pos = 0;
                    while (pos < expanded.size()) {
                        while (pos < expanded.size() && (expanded[pos] == ' ' || expanded[pos] == '\t'))
                            ++pos;
                        size_t start = pos;
                        while (pos < expanded.size() && expanded[pos] != ' ' && expanded[pos] != '\t')
                            ++pos;
                        if (pos > start)
                            push_id(expanded.substr(start, pos - start));
                    }
                }
            }
        }
    }
    need(!hardware_ids.empty(), "AddComponent install section [" + section + "] without ComponentIDs");

    const S cls = inf_fold(expand(in, in.inf.value("Version", "Class")));
    const S cls_guid = inf_fold(expand(in, in.inf.value("Version", "ClassGuid")));
    const bool is_extension = cls == "extension" || cls_guid == "{e2f84ce7-8efa-411c-aa69-97454ca4cb57}";
    S device_leaf = name;
    if (is_extension) {
        S ext_id = expand(in, in.inf.value("Version", "ExtensionId"));
        if (ext_id.size() >= 2 && ext_id.front() == '"' && ext_id.back() == '"')
            ext_id = ext_id.substr(1, ext_id.size() - 2);
        ext_id = inf_fold(ext_id);
        need(!ext_id.empty(), "Extension INF AddComponent without ExtensionId");
        if (ext_id.front() != '{')
            ext_id = "{" + ext_id;
        if (ext_id.back() != '}')
            ext_id += "}";
        device_leaf = ext_id + "#" + name;
    }

    const S dev_key = in.config_key + "\\Devices\\" + device_leaf;
    in.system.ensure(dev_key);
    in.system.replace(dev_key, "CompatibleIds", multi_sz({"SWC\\Generic"}));
    in.system.replace(dev_key, "HardwareIds", multi_sz(hardware_ids));
    if (auto d = in.inf.value(section, "Description"); !d.empty())
        in.system.replace(dev_key, "Description", indirect_string(in, d));
}
std::vector<S> multi_sz_items(const std::optional<HiveValue> &v) {
    std::vector<S> out;
    if (!v || (v->type != 7 && v->type != 1))
        return out;
    S cur;
    for (size_t i = 0; i + 1 < v->bytes.size(); i += 2) {
        char16_t c = char16_t(v->bytes[i] | v->bytes[i + 1] << 8);
        if (!c) {
            if (!cur.empty())
                out.push_back(cur);
            cur.clear();
        } else
            cur += char(c);
    }
    if (!cur.empty())
        out.push_back(cur);
    return out;
}
bool components_section_has_add_component(const Inf &inf, const S &section, std::set<S> &visited) {
    if (!visited.insert(inf_fold(section)).second)
        return false;
    auto *s = inf.section(section);
    if (!s)
        return false;
    for (const auto &l : *s) {
        if (!l.has_key)
            continue;
        const S k = inf_fold(l.key);
        if (k == "addcomponent")
            return true;
        if (k == "needs") {
            for (const auto &f : l.fields)
                if (!f.empty() && inf.has_section(f) && components_section_has_add_component(inf, f, visited))
                    return true;
        }
    }
    return false;
}
bool configurations_have_components(const Inf &inf, const std::vector<S> &configurations) {
    for (const auto &cfg : configurations) {
        std::set<S> visited;
        if (components_section_has_add_component(inf, cfg + ".Components", visited))
            return true;
    }
    return false;
}
constexpr const char *kExtensionClass = "{e2f84ce7-8efa-411c-aa69-97454ca4cb57}";
// ExtensionId of an extension INF as DriverPackages\<package> keeps it: the GUID's
// 16 bytes. Empty for any other INF, and for the class's own c_extension.inf, which
// names none.
Bytes extension_id(const Inf &inf, const DriverInfVersion &version) {
    if (inf_fold(version.class_guid) != kExtensionClass)
        return {};
    S text = inf.expand(inf.value("Version", "ExtensionId"));
    if (text.size() >= 2 && text.front() == '"' && text.back() == '"')
        text = text.substr(1, text.size() - 2);
    if (text.empty())
        return {};
    need(text.size() == 38 && text.front() == '{' && text.back() == '}', "malformed ExtensionId");
    for (size_t i = 1; i < 37; ++i)
        need((i == 9 || i == 14 || i == 19 || i == 24) ? text[i] == '-' : std::isxdigit(static_cast<unsigned char>(text[i])) != 0,
             "malformed ExtensionId");
    // Where the text has the two digits of each byte
    Bytes id;
    for (size_t at : {7, 5, 3, 1, 12, 10, 17, 15, 20, 22, 25, 27, 29, 31, 33, 35})
        id.push_back(uint8_t(std::stoul(text.substr(at, 2), nullptr, 16)));
    return id;
}
uint32_t dword_or(const std::optional<HiveValue> &v, uint32_t otherwise) {
    if (!v || v->type != 4 || v->bytes.size() != 4)
        return otherwise;
    return uint32_t(v->bytes[0]) | uint32_t(v->bytes[1]) << 8 | uint32_t(v->bytes[2]) << 16 | uint32_t(v->bytes[3]) << 24;
}
uint64_t qword_at(const Bytes &b, size_t at) {
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i)
        v |= uint64_t(b.at(at + i)) << (8 * i);
    return v;
}
// How well a driver suits a device, in the order in which PnP chooses: the rank (whether its signature is
// trusted, the feature score, which ID of the device matches which of the INF; less is better), and among
// equal ones the later date, then the higher version.
struct DriverFit {
    uint32_t rank = ~0u;
    uint64_t date = 0, version = 0;
    bool better_than(const DriverFit &o) const {
        if (rank != o.rank)
            return rank < o.rank;
        return date != o.date ? date > o.date : version > o.version;
    }
};
// `offered`: folded device ID -> 1 (a hardware ID of the INF) or 2 (a compatible one), and the feature score.
using OfferedIds = std::map<S, std::pair<uint8_t, uint8_t>>;
// `matched` gets the (folded) ID that decides.
uint32_t driver_rank(const std::vector<S> &hardware_ids, const std::vector<S> &compatible_ids, const OfferedIds &offered,
                     bool trusted, S *matched = nullptr) {
    uint32_t best = ~0u;
    auto look = [&](const std::vector<S> &ids, uint32_t base) {
        for (size_t i = 0; i < ids.size() && i < 0x1000; ++i)
            if (auto it = offered.find(inf_fold(ids[i])); it != offered.end()) {
                const uint32_t rank = uint32_t(it->second.second) << 16 |
                                      (base + (it->second.first == 1 ? 0 : 0x1000) + uint32_t(i));
                if (rank >= best)
                    continue;
                best = rank;
                if (matched)
                    *matched = it->first;
            }
    };
    look(hardware_ids, 0);
    look(compatible_ids, 0x2000);
    return best == ~0u || trusted ? best : best | 0x80000000u;
}
// What drives the device now, by its key below Control\Class; none when nothing does.
std::optional<DriverFit> installed_driver(HiveEdit &system, HiveEdit *drivers, const S &control_set, const S &instance,
                                          const std::vector<S> &hardware_ids, const std::vector<S> &compatible_ids) {
    const auto name = system.read(instance, "Driver");
    if (!name)
        return {};
    const S key = control_set + "\\Control\\Class\\" + reg_text(*name);
    if (!system.has_key(key))
        return {};
    auto text = [&](const char *value) {
        const auto v = system.read(key, value);
        return v ? reg_text(*v) : S();
    };
    const S inf = text("InfPath"), id = text("MatchingDeviceId");
    if (inf.empty() || id.empty())
        return {};
    std::pair<uint8_t, uint8_t> how{1, 0xff};
    bool trusted = true;
    for (HiveEdit *h : {&system, drivers}) {
        const S ids = "DriverDatabase\\DeviceIds\\" + id, files = "DriverDatabase\\DriverInfFiles\\" + inf;
        if (!h)
            continue;
        if (h->has_key(ids))
            if (auto v = h->read(ids, inf); v && v->bytes.size() >= 2)
                how = {v->bytes[0], v->bytes[1]};
        if (h->has_key(files))
            if (auto package = h->read(files, "Active")) {
                const S at = "DriverDatabase\\DriverPackages\\" + reg_text(*package);
                if (h->has_key(at))
                    trusted = dword_or(h->read(at, "SignerScore"), 0) < 0x80000000u;
            }
    }
    DriverFit fit;
    fit.rank = driver_rank(hardware_ids, compatible_ids, {{inf_fold(id), how}}, trusted);
    if (auto date = system.read(key, "DriverDateData"); date && date->bytes.size() == 8)
        fit.date = qword_at(date->bytes, 0);
    unsigned part[4] = {};
    if (sscanf(text("DriverVersion").c_str(), "%u.%u.%u.%u", &part[0], &part[1], &part[2], &part[3]) >= 1)
        for (unsigned p : part)
            fit.version = fit.version << 16 | (p & 0xffff);
    return fit;
}
struct OfferedDriver {
    OfferedIds ids;
    uint64_t date = 0, version = 0;
    bool extension = false; // comes on top of the device's driver, and competes with none
    bool components = false; // which come only with a new installation, whatever drives the device now
    bool force = false; // whatever drives the device now; PnP would take the better one again, so nothing is left to it
    std::set<S> starts_windows; // the (folded) IDs that get a service which starts with the kernel
};
// A device that is to get the new driver here.
struct BootDevice {
    S name, instance; // "ACPI\QCOMF10D\0", and its key
    S id;             // the ID of the INF that it matches (folded)
    uint32_t rank = 0;
    bool starts_windows = false;
};
// Existing devices (ControlSet<Current>\Enum\*) that the new driver suits better than what drives them now, or that
// have no driver: CONFIGFLAG_REINSTALL (0x20) makes PnP install them anew at the next start, before the old driver
// loads. Without it the new package stays in the store and the device keeps the old one.
// Not those that Windows starts from, whose service starts with the kernel, before PnP could install anything: they
// are returned, for bind_boot_device().
std::vector<BootDevice> mark_matching_enum_reinstall(HiveEdit &system, HiveEdit *drivers, const S &control_set,
                                                     const OfferedDriver &offer, Json::Value &reinstall_marked) {
    const S enum_root = control_set + "\\Enum";
    std::vector<BootDevice> boot;
    if (!system.has_key(enum_root) || offer.ids.empty())
        return boot;

    std::vector<S> marked;
    for (const auto &bus : system.children(enum_root)) {
        const S bus_path = enum_root + "\\" + bus;
        for (const auto &dev : system.children(bus_path)) {
            const S dev_path = bus_path + "\\" + dev;
            for (const auto &inst : system.children(dev_path)) {
                const S inst_path = dev_path + "\\" + inst;
                const auto hardware_ids = multi_sz_items(system.read(inst_path, "HardwareID")),
                           compatible_ids = multi_sz_items(system.read(inst_path, "CompatibleIDs"));
                // Taken for trusted: when its signature could not be verified here, it is up to Windows, which takes
                // the old driver again if it does not trust the new one.
                S matched;
                const DriverFit fit{driver_rank(hardware_ids, compatible_ids, offer.ids, true, &matched), offer.date,
                                    offer.version};
                if (fit.rank == ~0u)
                    continue;
                // A device whose driver was removed has no service: then it is what the new one gives it.
                bool starts_windows = !offer.extension && offer.starts_windows.contains(matched);
                if (const auto service = system.read(inst_path, "Service")) {
                    const S at = control_set + "\\Services\\" + reg_text(*service);
                    if (system.has_key(at))
                        starts_windows = dword_or(system.read(at, "Start"), 3) == 0;
                }
                const bool here = starts_windows || (offer.force && !offer.extension);
                const uint32_t flags = dword_or(system.read(inst_path, "ConfigFlags"), 0);
                if (!here && (flags & 0x20u) != 0)
                    continue;
                if (!offer.force && !offer.extension && (!offer.components || here))
                    if (const auto now = installed_driver(system, drivers, control_set, inst_path, hardware_ids, compatible_ids);
                        now && !fit.better_than(*now))
                        continue;
                const S id = bus + "\\" + dev + "\\" + inst;
                if (here) {
                    boot.push_back({id, inst_path, matched, fit.rank, starts_windows});
                    continue;
                }
                system.replace(inst_path, "ConfigFlags", reg_dword(flags | 0x20u));
                marked.push_back(id);
            }
        }
    }
    std::sort(marked.begin(), marked.end());
    for (const auto &id : marked)
        reinstall_marked.append(id);
    std::sort(boot.begin(), boot.end(), [](const auto &a, const auto &b) { return a.name < b.name; });
    return boot;
}
void expand_components_section(Install &in, const S &section, std::set<S> &visited) {
    if (!visited.insert(inf_fold(section)).second)
        return;
    auto *s = in.inf.section(section);
    if (!s)
        return;
    for (const auto &l : *s) {
        if (!l.has_key)
            continue;
        const S k = inf_fold(l.key);
        if (k == "addcomponent")
            add_component(in, l);
        else if (k == "needs") {
            for (const auto &f : l.fields)
                if (!f.empty() && in.inf.has_section(f))
                    expand_components_section(in, f, visited);
        }
    }
}
// DDInstall's AddProperty, as properties of in.config_key (a configuration, or a device).
void add_properties(const Install &in, const S &config) {
    for (const auto &sec : directive_sections(in.inf, config, "AddProperty")) {
        auto *s = in.inf.section(sec);
        need(s != nullptr, "missing AddProperty section [" + sec + "]");
        for (const auto &l : *s) {
            need(l.fields.size() >= 5 && l.fields[0].starts_with("{"), "unsupported AddProperty line");
            const uint32_t pid = uint32_t(number(l.fields[1])), type = uint32_t(number(l.fields[2]));
            auto k = in.config_key + "\\" + property_key(l.fields[0], pid);
            in.system.ensure(k);
            in.system.replace(k, "", property_value(in, type, l.fields[4]));
        }
    }
}
// DDInstall.Services.
void add_services(Install &in, const S &config) {
    if (auto *s = in.inf.section(config + ".Services"))
        for (const auto &l : *s)
            if (l.has_key && inf_fold(l.key) == "addservice")
                add_service(in, config, l);
}
// DDInstall.Wdf: the KMDF library the service binds.
void add_wdf(Install &in, const S &config) {
    if (auto *s = in.inf.section(config + ".Wdf"))
        for (const auto &l : *s)
            if (l.has_key && inf_fold(l.key) == "kmdfservice" && l.fields.size() >= 2) {
                const auto version = in.inf.value(l.fields[1], "KmdfLibraryVersion");
                need(!version.empty(), "Wdf section without KmdfLibraryVersion");
                auto dot = version.find('.');
                const S key = in.control_set + "\\Services\\" + l.fields[0] + "\\Parameters\\Wdf";
                in.system.ensure(key);
                in.system.replace(key, "KmdfLibraryVersion", reg_string(version));
                in.system.replace(key, "WdfMajorVersion", reg_dword(uint32_t(number(version.substr(0, dot)))));
                in.system.replace(key, "WdfMinorVersion",
                                  reg_dword(dot == S::npos ? 0 : uint32_t(number(version.substr(dot + 1)))));
            }
}
// "HKR,,Security" of DDInstall.HW: DEVPKEY_Device_Security.
bool write_device_security(const Install &in, const RegLine &r) {
    if (!r.subkey.empty() || inf_fold(r.name) != "security")
        return false;
    const auto k = in.config_key + "\\" + property_key("{a45c254e-df1c-4efd-8020-67d146a850e0}", 0x19);
    in.system.ensure(k);
    in.system.replace(k, "", {0xffff0013, device_security_descriptor(reg_text(r.value))});
    return true;
}
// A half of the hash in a driver node's name, of the %token% (or the text) of its manufacturer or its description.
// All 40 devices of a 26200 that were looked at have it.
uint32_t node_hash(S text) {
    uint32_t h = 0;
    for (char &c : text) {
        if (c >= 'a' && c <= 'z')
            c = char(c - 'a' + 'A');
        h = h * 65599 + uint8_t(c);
    }
    return h;
}
[[noreturn]] void cannot_bind(const S &device, const S &reason) {
    throw UserError("driver_boot_device", "cannot give " + device + " the driver while Windows is off: " + reason,
                    {{"device", device}, {"reason", reason}});
}
// The driver of a device that Windows starts from is loaded before PnP could install another, so what Windows writes
// when it updates the driver of such a device is written here. Reference: a 26200 that updated qctree (Start 0) from
// 5485.930.0.1 to .2; what it changed for the device is what this changes. `in` is at the configuration that the
// device gets, which is expanded.
struct BoundDriver {
    S config, manufacturer, description; // the last two as the models section spells them
    S id;                                // as the INF spells it
    const DriverInfVersion &version;
};
// One of Windows' own INFs by its name ("disk.inf"), or null when this Windows has none of it.
using WindowsInf = std::function<std::shared_ptr<const Inf>(const S &)>;
// A section that another needs, and the INF that has it (null: the driver's own).
struct NeededSection {
    std::shared_ptr<const Inf> inf;
    S file, section;
};
// What the Needs directives of a section name, in the INF itself or in those that its Include directives name. What a
// needed section needs comes before it.
std::vector<NeededSection> needed_sections(const Inf &own, const S &section, const WindowsInf &windows_inf,
                                           const S &device) {
    std::vector<NeededSection> out;
    std::set<S> seen;
    const std::function<void(const std::shared_ptr<const Inf> &, const S &, const S &)> walk =
        [&](const std::shared_ptr<const Inf> &inf, const S &file, const S &name) {
            const Inf &from = inf ? *inf : own;
            const auto files = directive_sections(from, name, "Include");
            for (const auto &wanted : directive_sections(from, name, "Needs")) {
                std::optional<NeededSection> found;
                if (from.has_section(wanted))
                    found = NeededSection{inf, file, wanted};
                for (const auto &f : files)
                    if (!found)
                        if (auto other = windows_inf(f); other && other->has_section(wanted))
                            found = NeededSection{other, inf_fold(f), wanted};
                if (!found)
                    cannot_bind(device, "this Windows has no section [" + wanted + "] that the new driver needs");
                if (!seen.insert(found->file + "|" + inf_fold(wanted)).second)
                    continue;
                walk(found->inf, found->file, wanted);
                out.push_back(*found);
            }
        };
    walk(nullptr, "", section);
    return out;
}
// An install of what a needed section says: with the strings and the folder of the INF that has it.
Install install_of(const Install &in, const NeededSection &needed, HiveEdit *drivers) {
    if (!needed.inf)
        return in;
    S package;
    for (HiveEdit *h : {&in.system, drivers})
        if (const S files = "DriverDatabase\\DriverInfFiles\\" + needed.file; h && package.empty() && h->has_key(files))
            if (const auto active = h->read(files, "Active"))
                package = reg_text(*active);
    Install other{*needed.inf, in.system, in.software, package, needed.file, in.control_set, in.config_key, in.services};
    other.windows = in.windows;
    return other;
}
// Whether the service that a configuration gives its device starts with the kernel.
bool service_starts_windows(const Inf &inf, const S &config, const WindowsInf &windows_inf) {
    const auto look = [](const Inf &from, const S &section) -> std::optional<bool> {
        if (auto *s = from.section(section))
            for (const auto &l : *s)
                if (l.has_key && inf_fold(l.key) == "addservice" && l.fields.size() >= 3 && !l.fields[0].empty() &&
                    !l.fields[1].empty() && (number(from.expand(l.fields[1])) & 2)) {
                    const S start = from.expand(from.value(l.fields[2], "StartType"));
                    return !start.empty() && number(start) == 0;
                }
        return {};
    };
    const S section = config + ".Services";
    if (const auto own = look(inf, section))
        return *own;
    try {
        for (const auto &needed : needed_sections(inf, section, windows_inf, ""))
            if (const auto found = look(needed.inf ? *needed.inf : inf, needed.section))
                return *found;
    } catch (const UserError &) { // the section is missing: said when a device needs it
    }
    return false;
}
void bind_boot_device(Install in, const BootDevice &device, const BoundDriver &driver, HiveEdit *drivers,
                      const WindowsInf &windows_inf) {
    HiveEdit &system = in.system;
    const S &instance = device.instance;
    const S classes = in.control_set + "\\Control\\Class\\", guid = inf_fold(driver.version.class_guid);
    const auto class_guid = system.read(instance, "ClassGUID"), old_driver = system.read(instance, "Driver");
    S class_key = old_driver ? classes + reg_text(*old_driver) : S();
    if (!class_key.empty() && !system.has_key(class_key))
        class_key.clear();
    if (class_guid && !fold_equal(reg_text(*class_guid), guid)) {
        if (!class_key.empty())
            cannot_bind(device.name, "the new driver is of another class");
        system.replace(instance, "ClassGUID", reg_string(guid));
    } else if (!class_guid)
        system.replace(instance, "ClassGUID", reg_string(guid));
    if (class_key.empty()) { // it had no driver
        char number[8];
        for (unsigned n = 0; class_key.empty(); ++n) {
            need(n < 10000, "no free number in the class " + guid);
            snprintf(number, sizeof number, "%04u", n);
            if (!system.has_key(classes + guid + "\\" + number))
                class_key = classes + guid + "\\" + number;
        }
        system.ensure(class_key);
        system.replace(instance, "Driver", reg_string(guid + "\\" + number));
    }
    // Real paths: no PnP comes after this to resolve them.
    if (const S now = "Microsoft\\Windows NT\\CurrentVersion"; in.software.has_key(now))
        if (const auto root = in.software.read(now, "SystemRoot"))
            if (const S path = reg_text(*root); path.size() > 3 && path[1] == ':' && path[2] == '\\')
                in.windows = path;

    // Every configuration of the package has written the services, and what several write is the last one's. The
    // device's own has the last word.
    const auto part = [&](const NeededSection &needed) { return install_of(in, needed, drivers); };
    std::optional<S> needed_service;
    for (const auto &needed : needed_sections(in.inf, driver.config + ".Services", windows_inf, device.name)) {
        Install from = part(needed);
        for (const auto &l : *from.inf.section(needed.section)) {
            if (!l.has_key || inf_fold(l.key) != "addservice" || l.fields.empty() || l.fields[0].empty())
                continue;
            if (l.fields.size() > 1 && !l.fields[1].empty() && (number(expand(from, l.fields[1])) & 2))
                needed_service = l.fields[0];
            // Windows' own service is there, with what this Windows has set in it.
            if (needed.inf && system.has_key(in.control_set + "\\Services\\" + l.fields[0]))
                continue;
            if (needed.inf && from.package.empty())
                cannot_bind(device.name, "this Windows has no driver package of " + needed.file);
            add_service(from, needed.section, l);
        }
    }
    auto service = system.read(in.config_key, "Service");
    // Windows' own driver that is given back: its service is there, with what this Windows has set in it.
    if (!service || inf_fold(in.published).starts_with("oem") ||
        !system.has_key(in.control_set + "\\Services\\" + reg_text(*service))) {
        add_services(in, driver.config);
        add_wdf(in, driver.config);
        service = system.read(in.config_key, "Service");
    }
    if (!service && needed_service) {
        service = reg_string(*needed_service);
        system.replace(in.config_key, "Service", *service);
    }
    if (service)
        system.replace(instance, "Service", *service);
    else if (device.starts_windows)
        cannot_bind(device.name, "the new driver gives it no service");
    else if (system.read(instance, "Service"))
        (void)system.retire_value(instance, "Service", true);

    // DelReg and AddReg of a section, for a key of the device: below `key`, or as `hkr` has it.
    const auto apply = [&](Install &from, const S &section, const S &key, const std::function<void(const RegLine &)> &hkr) {
        apply_delreg(from, section, [&](const S &subkey, const S &value) {
            const S target = join(key, subkey);
            if (!system.has_key(target))
                return;
            if (value.empty())
                system.delete_tree(target);
            else
                (void)system.retire_value(target, value, true);
        });
        apply_addreg(from, section, system, key, hkr);
    };
    const auto old_inf = system.read(class_key, "InfPath");
    const S parameters = instance + "\\Device Parameters";
    const auto install = [&](Install from, const S &section) { // [DDInstall]
        apply(from, section, class_key, {});
        from.config_key = instance; // for the properties
        add_properties(from, section);
    };
    const auto install_hw = [&](Install from, const S &section) { // [DDInstall.HW]
        from.config_key = instance;
        apply(from, section, parameters, [&](const RegLine &r) {
            if (write_device_security(from, r) ||
                (r.subkey.empty() && !r.keyonly && !r.remove && write_device_property(from, r)))
                return;
            write_live(system, join(parameters, r.subkey), r);
        });
    };
    for (const auto &needed : needed_sections(in.inf, driver.config, windows_inf, device.name))
        install(part(needed), needed.section);
    install(in, driver.config);
    for (const auto &needed : needed_sections(in.inf, driver.config + ".HW", windows_inf, device.name))
        install_hw(part(needed), needed.section);
    install_hw(in, driver.config + ".HW");
    // [DDInstall.Filters]: AddFilter = name, flags, section with the FilterPosition. In the lists that the device has,
    // where PnP takes them from as well.
    const auto add_filters = [&](const Inf &inf, const S &section) {
        auto *s = inf.section(section);
        for (const auto &l : s ? *s : std::vector<InfLine>()) {
            if (!l.has_key || inf_fold(l.key) != "addfilter")
                continue;
            need(l.fields.size() >= 3 && !l.fields[0].empty(), "unsupported AddFilter line in [" + section + "]");
            const S where = inf_fold(inf.expand(inf.value(l.fields[2], "FilterPosition")));
            if (where != "upper" && where != "lower")
                cannot_bind(device.name, "its filter " + l.fields[0] + " has no FilterPosition");
            if (!system.has_key(in.control_set + "\\Services\\" + l.fields[0]))
                cannot_bind(device.name, "its filter " + l.fields[0] + " has no service");
            // Windows 11 has put it there when it installed the device: not a second time.
            if (const S at = instance + "\\Filters\\" + (where == "upper" ? "*Upper" : "*Lower"); system.has_key(at)) {
                const auto names = system.values(at);
                if (std::any_of(names.begin(), names.end(), [&](const S &n) { return fold_equal(n, l.fields[0]); }))
                    continue;
            }
            RegLine filter;
            filter.name = where == "upper" ? "UpperFilters" : "LowerFilters";
            filter.append = true;
            filter.value = multi_sz({l.fields[0]});
            write_live(system, instance, filter);
        }
    };
    for (const auto &needed : needed_sections(in.inf, driver.config + ".Filters", windows_inf, device.name))
        add_filters(needed.inf ? *needed.inf : in.inf, needed.section);
    add_filters(in.inf, driver.config + ".Filters");

    auto plain = [&](const S &raw) { return expand(in, raw); };
    const auto &v = driver.version;
    const S version = std::to_string(v.version[0]) + "." + std::to_string(v.version[1]) + "." +
                      std::to_string(v.version[2]) + "." + std::to_string(v.version[3]);
    const S provider = in.inf.expand(in.inf.value("Version", "Provider"));
    const auto packed = driver_package_version(v, 0);
    const Bytes date(packed.begin() + 24, packed.begin() + 32);
    char day[24];
    snprintf(day, sizeof day, "%u-%u-%u", v.date_month, v.date_day, v.date_year);
    system.replace(class_key, "InfPath", reg_string(in.published));
    system.replace(class_key, "InfSection", reg_string(driver.config));
    system.replace(class_key, "ProviderName", reg_string(provider));
    system.replace(class_key, "DriverDateData", {3, date});
    system.replace(class_key, "DriverDate", reg_string(day));
    system.replace(class_key, "DriverVersion", reg_string(version));
    system.replace(class_key, "MatchingDeviceId", reg_string(driver.id));
    system.replace(class_key, "DriverDesc", reg_string(plain(driver.description)));

    // Windows spells the token of these two in small letters.
    auto token = [](const S &raw) { return raw.starts_with("%") ? inf_fold(raw) : raw; };
    system.replace(instance, "DeviceDesc", indirect_string(in, token(driver.description)));
    system.replace(instance, "Mfg", indirect_string(in, token(driver.manufacturer)));
    if (const uint32_t flags = dword_or(system.read(instance, "ConfigFlags"), 0); flags & 0x20u)
        system.replace(instance, "ConfigFlags", reg_dword(flags & ~0x20u)); // nothing is left to be installed

    auto property = [&](const char *fmtid, uint32_t pid, uint32_t type, const Bytes &data) {
        const S k = instance + "\\" + property_key(fmtid, pid);
        system.ensure(k);
        system.replace(k, "", {0xffff0000 | type, data});
    };
    auto dword = [](uint32_t n) { return Bytes{uint8_t(n), uint8_t(n >> 8), uint8_t(n >> 16), uint8_t(n >> 24)}; };
    constexpr const char *kDriver = "{a8b865dd-2e3d-4094-ad97-e593a70c75d6}", *kDevice = "{83da6326-97a6-4088-9453-a1923f573b29}";
    property(kDriver, 2, 0x10, date);
    property(kDriver, 3, 0x12, reg_utf16(version));
    property(kDriver, 4, 0x12, reg_utf16(plain(driver.description)));
    property(kDriver, 5, 0x12, reg_utf16(in.published));
    property(kDriver, 6, 0x12, reg_utf16(driver.config));
    property(kDriver, 8, 0x12, reg_utf16(driver.id));
    property(kDriver, 9, 0x12, reg_utf16(provider));
    property(kDriver, 14, 0x07, dword(device.rank));
    property("{540b947e-8b40-45bc-a8a2-6a0b894cbda2}", 7, 0x12, reg_utf16(in.published + ":" + driver.id + "," + driver.config));
    const S node_key = instance + "\\" + property_key(kDevice, 3);
    if (system.has_key(node_key))
        if (const auto old = system.read(node_key, ""))
            property(kDevice, 4, 0x12, old->bytes);
    char hash[20];
    snprintf(hash, sizeof hash, "%08x%08x", node_hash(driver.manufacturer), node_hash(driver.description));
    property(kDevice, 3, 0x12, reg_utf16(in.published + ":" + hash + ":" + driver.config + ":" + version + ":" + driver.id));
    property(kDevice, 100, 0x10, filetime_value(filetime_now()).bytes); // DEVPKEY_Device_InstallDate

    // The service left the package that it came with.
    if (old_inf)
        for (HiveEdit *h : {&system, drivers}) {
            const S files = "DriverDatabase\\DriverInfFiles\\" + reg_text(*old_inf);
            if (!h || fold_equal(reg_text(*old_inf), in.published) || !h->has_key(files))
                continue;
            if (const auto active = h->read(files, "Active"))
                if (const S old = "DriverDatabase\\DriverPackages\\" + reg_text(*active); h->has_key(old))
                    h->replace(old, "NeedsReconfig", reg_dword(1));
        }
}
// The filters of a [DDInstall.Filters], as Windows' own mshidkmdf.inf is kept (26300): Filters\*Upper, or the name of a
// level, with an empty value for each.
void keep_filters(const Install &in, const S &section) {
    if (auto *s = in.inf.section(section))
        for (const auto &l : *s) {
            if (!l.has_key || inf_fold(l.key) != "addfilter")
                continue;
            need(l.fields.size() >= 3 && !l.fields[0].empty(), "unsupported AddFilter line in [" + section + "]");
            const S level = in.inf.expand(in.inf.value(l.fields[2], "FilterLevel")),
                    position = inf_fold(in.inf.expand(in.inf.value(l.fields[2], "FilterPosition")));
            need(!level.empty() || position == "upper" || position == "lower",
                 "the filter " + l.fields[0] + " has neither a FilterPosition nor a FilterLevel");
            const S key = in.config_key + "\\Filters\\" + (!level.empty() ? level : position == "upper" ? "*Upper" : "*Lower");
            in.system.ensure(key);
            in.system.replace(key, l.fields[0], {0, {}});
        }
}
// One configuration: Configurations\<cfg>, its services, Wdf, Components and global AddReg. What it needs of Windows' own
// INFs is put into it, as Windows keeps it: the kernel installs a disk that it finds at the first start from this alone.
void expand_configuration(Install &in, const S &config, const WindowsInf &windows_inf, HiveEdit *drivers) {
    in.system.ensure(in.config_key);
    in.system.set(in.config_key, "ConfigFlags", reg_dword(0));
    in.system.set(in.config_key, "ConfigScope", reg_dword(0xf7f));
    std::vector<S> included, excluded;
    const auto once = [](std::vector<S> &list, const S &item) {
        if (std::none_of(list.begin(), list.end(), [&](const S &has) { return fold_equal(has, item); }))
            list.push_back(item);
    };
    bool services_included = false;
    // `f` for every section that this one needs, and then for itself.
    const auto each = [&](const S &suffix, const std::function<void(Install &, const S &)> &f) {
        std::vector<NeededSection> all;
        try {
            all = needed_sections(in.inf, config + suffix, windows_inf, "");
        } catch (const UserError &e) {
            // Without the service the device would have no driver. The rest PnP looks for when it installs the device.
            if (suffix == ".Services")
                for (const auto &[name, value] : e.details)
                    if (name == "reason")
                        driver_invalid(in.package.substr(0, in.package.find(".inf") + 4), value.text);
        }
        for (const auto &needed : all) {
            Install from = install_of(in, needed, drivers);
            from.only_kept = needed.inf != nullptr;
            if (from.only_kept) {
                once(included, needed.file);
                services_included |= suffix == ".Services";
            }
            f(from, needed.section);
            if (!from.only_kept)
                in.services = from.services;
        }
        f(in, config + suffix);
    };
    // DDInstall: DelReg (recorded, before AddReg), global AddReg, HKR into the
    // driver key, AddProperty.
    each("", [&](Install &from, const S &section) {
        apply_delreg(from, section, [&](const S &subkey, const S &value) {
            record_delreg(from, in.config_key + "\\Driver", subkey, value);
        });
        apply_addreg(from, section, in.system, in.config_key + "\\Driver");
        add_properties(from, section);
        for (const auto &id : directive_sections(from.inf, section, "ExcludeID"))
            once(excluded, id);
    });
    // DDInstall.HW: HKR is the device key; "HKR,,Security" and its like are
    // properties of the device, not values of it. Values written with a
    // directory ID are listed for path resolution.
    std::map<S, std::vector<S>> resolve;
    // DDInstall.HW DelReg, recorded in the Device key before its AddReg (qcpep:
    // HKR,HWDRIPS\Sensors; rt640: HKR,"DMA Management",RemappingSupported).
    each(".HW", [&](Install &from, const S &section) {
        apply_delreg(from, section, [&](const S &subkey, const S &value) {
            record_delreg(from, in.config_key + "\\Device", subkey, value);
        });
        apply_addreg(from, section, in.system, "", [&](const RegLine &r) {
            if (write_device_security(from, r))
                return;
            if (r.subkey.empty() && !r.keyonly && !r.remove && write_device_property(from, r))
                return;
            write_value(in.system, join(in.config_key + "\\Device", r.subkey), r);
            if (r.dirid)
                resolve[join("Device", r.subkey)].push_back(r.name);
        });
    });
    for (const auto &[path, names] : resolve) {
        in.system.ensure(in.config_key + "\\Setup\\ResolveFilePaths");
        in.system.replace(in.config_key + "\\Setup\\ResolveFilePaths", path, multi_sz(names));
    }
    each(".Services", [&](Install &from, const S &section) {
        if (auto *s = from.inf.section(section))
            for (const auto &l : *s)
                if (l.has_key && inf_fold(l.key) == "addservice")
                    add_service(from, section, l);
    });
    each(".Filters", [&](Install &from, const S &section) { keep_filters(from, section); });
    if (!excluded.empty())
        in.system.set(in.config_key, "ExcludeIds", multi_sz(excluded));
    if (!included.empty())
        in.system.set(in.config_key, "IncludedInfs", multi_sz(included));
    if (services_included)
        in.system.set(in.config_key, "IncludeScope", multi_sz({"Services"}));
    add_wdf(in, config);
    // DDInstall.Components: software component children (AddComponent).
    {
        std::set<S> visited;
        expand_components_section(in, config + ".Components", visited);
    }
}
// The models of an INF for an architecture: every hardware ID, its install section and rank (1: the first ID of a
// model line, 2: the compatible IDs after it).
struct InfModels {
    struct Line {
        S manufacturer, description, config;
        std::vector<S> ids;
    };
    std::vector<S> configurations;
    std::vector<std::pair<S, uint8_t>> device_ids;
    std::map<S, uint8_t> feature_scores; // of the install section of each ID
    std::vector<Line> lines;
    std::optional<uint32_t> floor;
    bool any = false;
    // The driver of a (folded) ID: the first line that has it wins.
    std::optional<BoundDriver> driver_of(const S &id, const DriverInfVersion &version) const {
        for (const auto &line : lines)
            for (const auto &has : line.ids)
                if (inf_fold(has) == id)
                    return BoundDriver{line.config, line.manufacturer, line.description, has, version};
        return {};
    }
};
InfModels read_models(const Inf &inf, const Arch &arch) {
    InfModels out;
    if (auto *mf = inf.section("Manufacturer"))
        for (const auto &entry : *mf) {
            auto models = arch_models(inf, entry, arch);
            if (!models)
                continue;
            out.any = true;
            if (models->floor)
                out.floor = out.floor ? std::min(*out.floor, *models->floor) : *models->floor;
            for (const auto &line : *inf.section(models->section)) {
                if (line.fields.size() < 2)
                    continue;
                auto config = install_section(inf, line.fields[0], arch);
                out.lines.push_back({entry.key, line.key, config, {line.fields.begin() + 1, line.fields.end()}});
                if (std::none_of(out.configurations.begin(), out.configurations.end(),
                                 [&](const S &c) { return inf_fold(c) == inf_fold(config); }))
                    out.configurations.push_back(config);
                for (size_t i = 1; i < line.fields.size(); i++) {
                    const auto &id = line.fields[i];
                    if (id.empty() || std::any_of(out.device_ids.begin(), out.device_ids.end(),
                                                  [&](const auto &d) { return inf_fold(d.first) == inf_fold(id); }))
                        continue;
                    out.device_ids.emplace_back(id, uint8_t(i == 1 ? 1 : 2));
                    out.feature_scores.emplace(id, feature_score(inf, config));
                }
            }
        }
    return out;
}
// The Tags that were kept with a device's class key, which has them no longer (see kTagOf).
std::map<S, uint32_t> take_tags(HiveEdit &system, const S &class_key) {
    std::map<S, uint32_t> tags;
    for (const auto &value : system.values(class_key))
        if (value.starts_with(kTagOf)) {
            tags.emplace(inf_fold(value.substr(S(kTagOf).size())), dword_or(system.read(class_key, value), 0));
            system.retire_list(class_key, value); // it may have been kept only just now
        }
    return tags;
}
// Windows' own INFs, read once each.
WindowsInf windows_infs(const DriverStoreVolume &image) {
    const auto names = std::make_shared<const std::vector<S>>(image.list_files("/Windows/INF"));
    const auto read = std::make_shared<std::map<S, std::shared_ptr<const Inf>>>();
    return [&image, names, read](const S &name) {
        const auto [at, first] = read->try_emplace(inf_fold(name));
        if (first)
            for (const auto &file : *names)
                if (fold_equal(file, name))
                    at->second = std::make_shared<const Inf>(image.read_file("/Windows/INF", file));
        return at->second;
    };
}
// The best driver in the store for a device, as PnP chooses.
struct StoredDriver {
    S inf, package, id; // "disk.inf"; the ID that it matches (folded)
    DriverFit fit;
};
std::optional<StoredDriver> best_stored(const HiveEdit &system, const S &instance) {
    const S db = "DriverDatabase\\";
    const auto hardware_ids = multi_sz_items(system.read(instance, "HardwareID")),
               compatible_ids = multi_sz_items(system.read(instance, "CompatibleIDs"));
    std::map<S, OfferedIds> offers; // by INF
    for (const auto *ids : {&hardware_ids, &compatible_ids})
        for (const auto &id : *ids)
            if (const S at = db + "DeviceIds\\" + id; system.has_key(at))
                for (const auto &inf : system.values(at))
                    if (const auto how = system.read(at, inf); how && how->bytes.size() >= 2 && how->bytes[0] != 3)
                        offers[inf].emplace(inf_fold(id), std::pair{how->bytes[0], how->bytes[1]});
    std::optional<StoredDriver> best;
    for (const auto &[inf, ids] : offers) {
        const S files = db + "DriverInfFiles\\" + inf;
        const auto active = system.has_key(files) ? system.read(files, "Active") : std::nullopt;
        const S package = active ? db + "DriverPackages\\" + reg_text(*active) : S();
        if (package.empty() || !system.has_key(package))
            continue;
        StoredDriver driver{inf, reg_text(*active), "", {}};
        const bool trusted = dword_or(system.read(package, "SignerScore"), 0) < 0x80000000u;
        driver.fit.rank = driver_rank(hardware_ids, compatible_ids, ids, trusted, &driver.id);
        if (const auto version = system.read(package, "Version"); version && version->bytes.size() >= 40)
            driver.fit.date = qword_at(version->bytes, 24), driver.fit.version = qword_at(version->bytes, 32);
        if (!best || driver.fit.better_than(best->fit))
            best = driver;
    }
    return best;
}
} // namespace

void give_stored_drivers(const DriverStoreVolume &image, HiveEdit &system, HiveEdit &software, HiveEdit *drivers,
                         Json::Value &removed) {
    const S control_set = current_control_set(system);
    const auto windows_inf = windows_infs(image);
    const Arch arch = image_arch(system, control_set);
    Json::Value marked = Json::arrayValue, bound = Json::arrayValue;
    for (const auto &device : removed["reinstall_marked"]) {
        const S name = device.asString(), instance = control_set + "\\Enum\\" + name;
        marked.append(name); // until it has one
        const auto stored = best_stored(system, instance);
        const auto inf = stored ? windows_inf(stored->inf) : nullptr;
        if (!inf)
            continue;
        const auto version = driver_inf_version(image.read_file("/Windows/INF", stored->inf));
        const auto driver = read_models(*inf, arch).driver_of(stored->id, version);
        const S config = driver ? "DriverDatabase\\DriverPackages\\" + stored->package + "\\Configurations\\" + driver->config : S();
        if (!driver || !system.has_key(config) || !service_starts_windows(*inf, driver->config, windows_inf))
            continue; // PnP installs it at the next start
        Install in{*inf, system, software, stored->package, stored->inf, control_set, config};
        const auto had = system.read(instance, "Driver"); // a new device has none
        const S class_key = had ? control_set + "\\Control\\Class\\" + reg_text(*had) : S();
        if (had && system.has_key(class_key))
            in.tags = take_tags(system, class_key);
        bind_boot_device(in, {name, instance, stored->id, stored->fit.rank, true}, *driver, drivers, windows_inf);
        if (had && system.has_key(class_key))
            restore_settings(system, control_set, class_key);
        marked.resize(marked.size() - 1);
        bound.append(name);
    }
    removed["reinstall_marked"] = marked;
    removed["bound"] = bound;
}
Json::Value add_driver_package_into(DriverStoreVolume &image, HiveEdit &system, HiveEdit &software, HiveEdit *drivers,
                                    const std::string &inf_path, bool force) {
    const fs::path inf_file = fs::absolute(inf_path);
    const fs::path dir = inf_file.parent_path();
    const auto inf_bytes = read_host(inf_file);
    const S inf_name = inf_file.filename().string();
    auto parsed = [&](auto read) {
        try {
            return read();
        } catch (const std::exception &e) {
            driver_invalid(inf_name, e.what());
        }
    };
    const Inf inf = parsed([&] { return Inf(inf_bytes); });
    const auto version = parsed([&] { return driver_inf_version(inf_bytes); });
    const S cs = current_control_set(system);
    const Arch arch = image_arch(system, cs);

    const InfModels models = read_models(inf, arch);
    const auto &configurations = models.configurations;
    const auto &device_ids = models.device_ids;
    const auto &feature_scores = models.feature_scores;
    const auto &model_lines = models.lines;
    const auto &floor = models.floor;
    if (!models.any) {
        // "NTamd64.10.0...22000" names what a manufacturer's models are for.
        std::set<S> archs;
        unsigned build = 0;
        if (auto *mf = inf.section("Manufacturer"))
            for (const auto &entry : *mf)
                for (size_t i = 1; i < entry.fields.size(); i++) {
                    const auto d = decoration(entry.fields[i]);
                    archs.insert(d.arch.starts_with("nt") && d.arch.size() > 2 ? d.arch.substr(2) : S("x86"));
                    if (d.arch == inf_fold(arch.nt))
                        build = build ? std::min(build, d.build) : d.build;
                }
        if (archs.count(arch.csi))
            driver_invalid(inf_name, "it needs a newer Windows" + (build ? ", build " + std::to_string(build) + " or later" : S()));
        S found;
        for (const auto &a : archs)
            found += (found.empty() ? "" : ", ") + a;
        if (found.empty())
            driver_invalid(inf_name, "it lists no devices");
        throw UserError("driver_arch_mismatch", "the driver " + inf_name + " is for " + found + ", this Windows is " + arch.csi,
                        {{"name", inf_name}, {"expected", arch.csi}, {"found", found}});
    }

    // Package files: the INF, its catalog and SourceDisksFiles.
    S catalog = inf.value("Version", "CatalogFile." + arch.nt);
    if (catalog.empty())
        catalog = inf.value("Version", "CatalogFile.NT"); // qcbtfmuart_hsp8750
    if (catalog.empty())
        catalog = inf.value("Version", "CatalogFile");
    if (catalog.empty())
        driver_invalid(inf_name, "it names no catalog (CatalogFile), so it is not signed");
    // The store keeps the package's own folders. A package someone has unpacked
    // into one folder is taken as it lies there.
    struct PackageFile {
        fs::path path;
        S folder; // as the host spells it, "" beside the INF
    };
    std::map<S, PackageFile> files; // folded name -> file
    auto add_file = [&](const S &name, const S &folder) {
        if (files.contains(inf_fold(name)))
            return;
        PackageFile found{dir, ""};
        for (const auto &part : fs::path(folder)) {
            found.path = host_entry(found.path, part.string(), true);
            if (found.path.empty())
                break;
            found.folder += (found.folder.empty() ? "" : "/") + found.path.filename().string();
        }
        if (!found.path.empty())
            found.path = host_entry(found.path, name);
        if (found.path.empty())
            found = {host_entry(dir, name), ""};
        if (found.path.empty())
            driver_invalid(inf_name, "its file " + (folder.empty() ? "" : folder + "/") + name + " is missing");
        files.emplace(inf_fold(name), std::move(found));
    };
    add_file(inf_name, "");
    add_file(catalog, "");
    for (const S &sec : {"SourceDisksFiles." + arch.csi, S("SourceDisksFiles")})
        if (auto *s = inf.section(sec))
            for (const auto &l : *s)
                add_file(l.has_key ? l.key : l.fields.at(0), l.has_key ? source_folder(inf, arch.csi, l) : "");

    std::map<S, Bytes> data;
    std::map<S, S> folders; // the files that are not beside the INF
    uint64_t total = 0;
    for (const auto &[name, file] : files) {
        auto b = read_host(file.path);
        total += b.size();
        const S leaf = file.path.filename().string();
        if (!file.folder.empty())
            folders.emplace(leaf, file.folder);
        data.emplace(leaf, std::move(b));
    }
    const S package = inf_fold(inf_name) + "_" + arch.csi + "_" + store_hash(inf_bytes);

    const S db = "DriverDatabase";
    need(system.has_key(db + "\\DriverPackages"), "image has no SYSTEM DriverDatabase");
    // A split store (26200: SYSTEM and DRIVERS each hold a DriverDatabase) keeps
    // the packages of boot- or system-critical classes in SYSTEM, configured
    // (their services written), and stages every other package in DRIVERS
    // only: no services and no Configurations, as the image's drvstore imports
    // e2fn ("No critical drivers to configure"). SYSTEM then changes only in
    // its OemInfMap. A store without DRIVERS keeps everything in SYSTEM.
    const bool split = drivers && drivers->has_key(db + "\\DriverPackages");
    const bool critical = class_flag(system, cs, version.class_guid, 3) || class_flag(system, cs, version.class_guid, 9);
    const bool extension_class = inf_fold(version.class_guid) == kExtensionClass;
    const Bytes extension = parsed([&] { return extension_id(inf, version); });
    const bool has_components = configurations_have_components(inf, configurations);
    const auto inf_names = image.list_files("/Windows/INF");
    const auto windows_inf = windows_infs(image);
    // Which present devices get the package: before its services are written, as whether Windows starts from a device
    // is what the service that it has now says.
    Json::Value marked = Json::arrayValue;
    std::vector<BootDevice> boot;
    {
        OfferedDriver offer;
        for (const auto &[id, how] : device_ids)
            if (!id.empty())
                offer.ids.emplace(inf_fold(id), std::pair{how, feature_scores.at(id)});
        const auto packed = driver_package_version(version, 0);
        offer.date = qword_at(packed, 24), offer.version = qword_at(packed, 32);
        offer.extension = extension_class, offer.components = has_components, offer.force = force;
        if (system.has_key(S(cs) + "\\Enum") && !extension_class)
            for (const auto &m : model_lines)
                if (service_starts_windows(inf, m.config, windows_inf))
                    for (const auto &id : m.ids)
                        offer.starts_windows.insert(inf_fold(id));
        boot = mark_matching_enum_reinstall(system, drivers, cs, offer, marked);
    }
    if (!boot.empty() && extension_class)
        cannot_bind(boot.front().name, "an extension can only be added to it in Windows");
    if (!boot.empty() && has_components)
        cannot_bind(boot.front().name, "the software components of the new driver can only be added in Windows");
    // PnP reads the drivers of such devices from SYSTEM, configured, whatever their class.
    const bool staged = split && !critical && boot.empty();
    HiveEdit &store = staged ? *drivers : system;
    auto report_devices = [&](Json::Value &out) {
        out["reinstall_marked"] = marked;
        out["bound"] = Json::arrayValue;
        for (const auto &device : boot)
            out["bound"].append(device.name);
        out["update_in_windows"] = Json::arrayValue;
    };
    const S repository = "/Windows/System32/DriverStore/FileRepository";
    std::optional<S> present; // the published name of the package when it is in the store
    for (HiveEdit *h : {&system, drivers}) {
        const S there = db + "\\DriverPackages\\" + package;
        if (!h || !h->has_key(there))
            continue;
        // Verify that the existing DriverStore package files match the incoming package
        // byte-for-byte (same INF hash with different .sys/.cat payload must not be
        // silently treated as present).
        const S pkg_dir = repository + "/" + package;
        if (!image.has_directory(pkg_dir)) {
            throw UserError("driver_conflict",
                            "driver package " + package + " is registered in the driver store but its files are missing",
                            {{"name", inf_name}, {"driver_store_name", package}, {"reason", "package directory missing"}});
        }
        std::map<S, std::vector<S>> listed_dirs;
        for (const auto &[leaf, expected] : data) {
            const auto in = folders.find(leaf);
            const S target_dir = pkg_dir + (in == folders.end() ? "" : "/" + in->second);
            const S rel = (in == folders.end() ? "" : in->second + "/") + leaf;
            if (!image.has_directory(target_dir)) {
                throw UserError("driver_conflict",
                                "driver package " + package + " is already in the driver store with different content "
                                "(missing file " + rel + ")",
                                {{"name", inf_name}, {"driver_store_name", package}, {"file", rel},
                                 {"reason", "existing package content differs (missing file)"}});
            }
            auto [it, inserted] = listed_dirs.try_emplace(target_dir);
            if (inserted)
                it->second = image.list_files(target_dir);
            const S folded_leaf = inf_fold(leaf);
            const auto found = std::find_if(it->second.begin(), it->second.end(),
                                            [&](const S &n) { return inf_fold(n) == folded_leaf; });
            if (found == it->second.end()) {
                throw UserError("driver_conflict",
                                "driver package " + package + " is already in the driver store with different content "
                                "(missing file " + rel + ")",
                                {{"name", inf_name}, {"driver_store_name", package}, {"file", rel},
                                 {"reason", "existing package content differs (missing file)"}});
            }
            // Compare the existing file (size-first streaming on disk) without swallowing I/O errors as driver_conflict.
            if (!image.file_equals(target_dir, *found, expected)) {
                throw UserError("driver_conflict",
                                "driver package " + package + " is already in the driver store with different content "
                                "(file " + rel + " differs)",
                                {{"name", inf_name}, {"driver_store_name", package}, {"file", rel},
                                 {"reason", "existing package content differs"}});
            }
        }
        const auto name = h->read(there, "");
        const auto describe = [&] {
            Json::Value out;
            out["published_name"] = name ? reg_text(*name) : S();
            out["driver_store_name"] = package;
            out["original_file_name"] = inf_name;
            out["database"] = h == drivers ? "DRIVERS" : "SYSTEM";
            report_devices(out);
            return out;
        };
        if (force && extension.empty() && name) { // an earlier version that is still there, chosen again
            if (boot.empty()) {
                auto out = describe();
                out["changed"] = !marked.empty();
                return out;
            }
            present = reg_text(*name);
            if (h == drivers) { // configured, it belongs to SYSTEM
                h->delete_tree(there);
                if (const S files = db + "\\DriverInfFiles\\" + *present; h->has_key(files))
                    h->delete_tree(files);
                for (const auto &[id, rank] : device_ids)
                    if (const S at = db + "\\DeviceIds\\" + id; !id.empty() && h->has_key(at) && h->read(at, *present))
                        h->retire_value(at, *present);
                if (const S at = db + "\\DeviceIds\\" + inf_fold(version.class_guid); h->has_key(at) && h->read(at, *present))
                    h->retire_value(at, *present);
            }
            break;
        }
        if (extension.empty() || h->read(there, "ExtensionId"))
            throw DriverPresent(inf_name, package);
        // Imported before the ID was written: PnP passes such an extension over.
        h->set(there, "ExtensionId", {3, extension});
        auto out = describe();
        out["repaired"].append("ExtensionId");
        out["changed"] = true;
        return out;
    }
    const bool store_files = !image.has_directory(repository + "/" + package);
    need(store_files || present, "package directory already exists: " + package);

    // The first free published name (OemInfMap: one bit per oemN.inf, MSB first).
    Bytes map;
    if (auto v = system.read(db, "OemInfMap"); v && v->type == 3)
        map = v->bytes;
    unsigned oem = 0;
    auto taken = [&](unsigned n) {
        const S name = "oem" + std::to_string(n) + ".inf";
        return (n / 8 < map.size() && (map[n / 8] & (0x80 >> (n % 8)))) ||
               system.has_key(db + "\\DriverInfFiles\\" + name) ||
               (drivers && drivers->has_key(db + "\\DriverInfFiles\\" + name)) ||
               std::any_of(inf_names.begin(), inf_names.end(), [&](const S &f) { return inf_fold(f) == name; });
    };
    if (present) {
        need(inf_fold(*present).starts_with("oem"), "not a third-party package: " + *present);
        oem = unsigned(std::stoul(present->substr(3)));
    } else
        while (taken(oem))
            need(++oem < 100000, "no free oemN.inf name");
    const S published = "oem" + std::to_string(oem) + ".inf";
    if (map.size() <= oem / 8)
        map.resize(oem / 8 + 1);
    map[oem / 8] |= uint8_t(0x80 >> (oem % 8));

    // Global registry resources: an AddReg outside HKR anywhere an install
    // reaches (DDInstall, DDInstall.HW, the AddService install sections:
    // qcpep's pep_Service_Inst writes Control\Power and a WMI autologger).
    bool global_reg = false;
    // StatusFlags, as the image's packages carry them: 0x10 an install copies
    // files, 0x20 it names %13% (runs from the driver store), 0x4 a global
    // AddReg, 0x100 an Include directive, 0x1000 a UMDF service.
    bool copies = false, include = false, umdf = false, dirid13 = false;
    for (const auto &sec : inf.section_names())
        if (auto *s = inf.section(sec))
            for (const auto &l : *s) {
                auto has13 = [](const S &t) { return t.find("%13%") != S::npos; };
                if ((l.has_key && has13(l.key)) || std::any_of(l.fields.begin(), l.fields.end(), has13))
                    dirid13 = true;
            }
    // Service images in System32\drivers (%12%) and System32 (%11%, e.g.
    // viosockwspsvc.exe and viosocklib.dll): offline DISM copies them there so
    // boot-start drivers and auto-start Win32 helper services are present on
    // first boot. A staged package configures nothing, so nothing is copied.
    std::map<S, S> system_drivers;
    std::map<S, S> system32_files;
    auto dest_dir_id = [&](const S &sec) -> S {
        auto v = inf.value("DestinationDirs", sec);
        if (v.empty())
            v = inf.value("DestinationDirs", "DefaultDestDir");
        auto comma = v.find(',');
        if (comma != S::npos)
            v.resize(comma);
        return inf_fold(v);
    };
    for (const auto &config : configurations) {
        for (const S suffix : {S(""), S(".HW"), S(".Services"), S(".CoInstallers"), S(".Wdf"), S(".Interfaces"),
                               S(".Filters"), S(".Components"), S(".Software"), S(".Events")})
            if (!directive_sections(inf, config + suffix, "Include").empty())
                include = true;
        for (const S suffix : {S(""), S(".CoInstallers")}) {
            auto copy_secs = directive_sections(inf, config + suffix, "CopyFiles");
            if (!copy_secs.empty())
                copies = true;
            for (const auto &csec : copy_secs) {
                if (!csec.empty() && csec[0] != '@' && dest_dir_id(csec) == "13")
                    dirid13 = true;
            }
            if (!staged) {
                for (const auto &csec : copy_secs) {
                    if (csec.empty() || csec[0] == '@' || dest_dir_id(csec) != "11")
                        continue;
                    if (auto *cs = inf.section(csec)) {
                        for (const auto &cl : *cs) {
                            if (cl.fields.empty() || cl.fields[0].empty())
                                continue;
                            const S dst = cl.fields[0];
                            const S src = cl.fields.size() >= 2 && !cl.fields[1].empty() ? cl.fields[1] : dst;
                            if (dst.find_first_of("\\/:") != S::npos || dst == "." || dst == "..")
                                continue;
                            auto it = std::find_if(data.begin(), data.end(),
                                                   [&](const auto &d) { return inf_fold(d.first) == inf_fold(src); });
                            if (it != data.end())
                                system32_files.emplace(inf_fold(dst), it->first);
                        }
                    }
                }
            }
        }
        if (auto *w = inf.section(config + ".Wdf"))
            for (const auto &l : *w)
                if (l.has_key && fold_equal(l.key, "UmdfService"))
                    umdf = true;
        std::vector<S> reached{config, config + ".HW"};
        for (const auto &svc_line : *([&]() -> const std::vector<InfLine> * {
                 static const std::vector<InfLine> none;
                 auto *s = inf.section(config + ".Services");
                 return s ? s : &none;
             }()))
            if (svc_line.has_key && inf_fold(svc_line.key) == "addservice" && svc_line.fields.size() >= 3) {
                reached.push_back(svc_line.fields[2]);
                S binary = inf.value(svc_line.fields[2], "ServiceBinary");
                if (binary.size() >= 2 && binary.front() == '"' && binary.back() == '"')
                    binary = binary.substr(1, binary.size() - 2);
                if (staged || svc_line.fields[0].empty())
                    continue;
                const S folded_bin = inf_fold(binary);
                if (folded_bin.starts_with("%12%\\")) {
                    const S leaf = binary.substr(5);
                    need(!leaf.empty() && leaf.find_first_of("\\/:") == S::npos && leaf != "." && leaf != "..",
                         "driver: unsupported ServiceBinary " + binary);
                    auto it = std::find_if(data.begin(), data.end(),
                                           [&](const auto &d) { return inf_fold(d.first) == inf_fold(leaf); });
                    if (it == data.end())
                        driver_invalid(inf_name, "its service file " + leaf + " is not in the package");
                    system_drivers.emplace(inf_fold(leaf), it->first);
                } else if (folded_bin.starts_with("%11%\\")) {
                    S leaf = binary.substr(5);
                    auto sp = leaf.find(' ');
                    if (sp != S::npos)
                        leaf.resize(sp);
                    if (!leaf.empty() && leaf.find_first_of("\\/:") == S::npos && leaf != "." && leaf != "..") {
                        auto it = std::find_if(data.begin(), data.end(),
                                               [&](const auto &d) { return inf_fold(d.first) == inf_fold(leaf); });
                        if (it != data.end())
                            system32_files.emplace(inf_fold(leaf), it->first);
                    }
                }
            }
        for (const auto &sec : reached)
            for (const auto &reg : directive_sections(inf, sec, "AddReg"))
                if (auto *s = inf.section(reg))
                    for (const auto &l : *s)
                        if (!l.fields.empty() && inf_fold(l.fields[0]) != "hkr")
                            global_reg = true;
    }

    // The catalog, as the import verifies it ("Verify Driver Package"): its
    // signature chains to a root of the image's ROOT store and lists every
    // other package file. The signer's EKU picks the score (setupapi's
    // SIGNERSCORE_*). An unverified package is imported as /ForceUnsigned
    // does: no signer name, score 0x0D000004.
    const auto cat_it = std::find_if(data.begin(), data.end(), [&](const auto &d) { return fold_equal(d.first, catalog); });
    need(cat_it != data.end(), "catalog " + catalog + " not read");
    uint32_t catalog_attributes = 0, signer_score = 0x0d000004;
    S signer, failure, submission_id;
    try {
        const auto cat = read_driver_catalog(cat_it->second, image_roots(software));
        // Catalog attributes drvstore records: CatalogAttributes, and the
        // Hardware Dev Center "Submission ID" (copied into a MAX_PATH buffer).
        for (const auto &[name, value] : cat.attributes) {
            if (fold_equal(name, "Submission ID")) {
                need(value.size() < 260, "driver: catalog Submission ID is too long");
                submission_id = value;
            } else if (fold_equal(name, "Declarative") && fold_equal(value, "True"))
                catalog_attributes |= 1;
            else if (fold_equal(name, "Universal") && fold_equal(value, "True"))
                catalog_attributes |= 2;
            else if (fold_equal(name, "SigningType") && fold_equal(value, "PreProd"))
                catalog_attributes |= 4;
            else if (fold_equal(name, "KernelMode") && !fold_equal(value, "False"))
                catalog_attributes |= 8;
        }
        failure = cat.failure;
        for (const auto &[name, b] : data)
            if (failure.empty() && name != cat_it->first && !driver_catalog_lists(cat, b))
                failure = name + " is not listed in " + catalog;
        if (failure.empty()) {
            signer = cat.signer;
            if (!cat.microsoft_root)
                signer_score = 0x0f000000; // AUTHENTICODE
            else if (cat.signer_ekus.contains("1.3.6.1.4.1.311.10.3.5"))
                signer_score = 0x0d000005; // WHQL
            else if (cat.signer_ekus.contains("1.3.6.1.4.1.311.10.3.6"))
                signer_score = 0x0d000003; // INBOX
            else
                signer_score = 0x0d000004; // UNCLASSIFIED
        }
    } catch (const std::exception &e) {
        failure = e.what();
    }

    // Files: the package directory, its files, the published INF and the
    // published catalog (CatRoot\{F750E6C3-...}\oemN.cat). Every descriptor
    // before the first write.
    const S catroot = "/Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}";
    const S published_cat = published.substr(0, published.size() - 4) + ".cat";
    const auto repo_sd = image.directory_security(repository);
    const auto dir_sd = inherited_security_descriptor(repo_sd, true);
    const auto file_sd = inherited_security_descriptor(repo_sd, false);
    const auto inf_sd = inherited_security_descriptor(image.directory_security("/Windows/INF"), false);
    const auto cat_sd = inherited_security_descriptor(image.directory_security(catroot), false);
    const S drivers_dir = "/Windows/System32/drivers";
    const auto drivers_sd = system_drivers.empty()
                                ? Bytes()
                                : inherited_security_descriptor(image.directory_security(drivers_dir), false);
    const S system32_dir = "/Windows/System32";
    const auto system32_sd = system32_files.empty()
                                 ? Bytes()
                                 : inherited_security_descriptor(image.directory_security(system32_dir), false);
    // An identical file already there is kept; a different one is an error, unless the package replaces the driver
    // of a device.
    const bool replaces = !boot.empty() || !marked.empty();
    const auto put = replaces ? &DriverStoreVolume::replace_file : &DriverStoreVolume::store_file;
    for (const auto &[folded, name] : system_drivers)
        (image.*put)(drivers_dir, name, data.at(name), drivers_sd);
    for (const auto &[folded, name] : system32_files)
        (image.*put)(system32_dir, name, data.at(name), system32_sd);
    if (store_files) {
        image.directory(repository + "/" + package, dir_sd);
        std::set<S> made; // folded: Windows does not tell Serial from serial
        for (const auto &[name, folder] : folders)
            for (size_t p = folder.find('/');; p = folder.find('/', p + 1)) {
                const S part = folder.substr(0, p);
                if (made.insert(inf_fold(part)).second)
                    image.directory(repository + "/" + package + "/" + part, inherited_security_descriptor(dir_sd, true));
                if (p == S::npos)
                    break;
            }
        for (const auto &[name, b] : data) {
            const auto in = folders.find(name);
            image.store_file(repository + "/" + package + (in == folders.end() ? "" : "/" + in->second), name, b,
                             in == folders.end() ? file_sd : inherited_security_descriptor(dir_sd, false));
        }
        image.store_file("/Windows/INF", published, inf_bytes, inf_sd);
        image.store_file(catroot, published_cat, cat_it->second, cat_sd);
    }

    // The DriverDatabase of the store the package goes to.
    const auto now = filetime_now();
    const S key = db + "\\DriverPackages\\" + package;
    store.ensure(key);
    store.set(key, "", reg_string(published));
    store.set(key, "Catalog", reg_string(catalog));
    store.set(key, "CatalogAttributes", reg_dword(catalog_attributes));
    if (!extension.empty())
        store.set(key, "ExtensionId", {3, extension});
    store.set(key, "FileSize", qword(total));
    store.set(key, "ImportDate", filetime_value(now));
    store.set(key, "InfName", reg_string(inf_name));
    store.set(key, "LockLevel", reg_dword(2));
    store.set(key, "ManifestHash", qword(~0ULL));
    store.set(key, "OemPath", reg_string(dir.string()));
    if (floor)
        store.set(key, "OsVersionFloor", reg_dword(*floor));
    store.set(key, "Provider", reg_string(inf.expand(inf.value("Version", "Provider"))));
    store.set(key, "SignerName", reg_string(signer));
    store.set(key, "SignerScore", reg_dword(signer_score));
    store.set(key, "StatusFlags", reg_dword((copies ? 0x10 : 0) | (dirid13 ? 0x20 : 0) | (global_reg ? 0x4 : 0) |
                                            (include ? 0x100 : 0) | (umdf ? 0x1000 : 0)));
    // A third-party package starts its Version with 00 ff (an inbox one with ff ff).
    auto package_version = driver_package_version(version, driver_processor_architecture(arch.csi));
    package_version.at(0) = 0;
    store.set(key, "Version", {3, package_version});
    // The submission ID as the package property {4da162c1-...},9 (a
    // DEVPROP_TYPE_STRING).
    if (!submission_id.empty()) {
        const S prop = key + "\\Properties\\{4da162c1-5eb1-4140-a444-5064c9814e76}\\0009";
        store.ensure(prop);
        store.set(prop, "", {0xffff0012, reg_utf16(submission_id)});
    }

    const S infkey = db + "\\DriverInfFiles\\" + published;
    store.ensure(infkey);
    store.set(infkey, "", multi_sz({package}));
    store.set(infkey, "Active", reg_string(package));
    if (!staged)
        store.set(infkey, "Configurations", multi_sz(configurations));

    for (const auto &[id, rank] : device_ids) {
        auto idkey = db + "\\DeviceIds\\" + id;
        store.ensure(idkey);
        // 3 is an extension, which PnP adds to the device's driver; with 1 or 2 it competes with that driver
        store.set(idkey, published, {3, Bytes{extension_class ? uint8_t(3) : rank, feature_scores.at(id), 0, 0}});
    }
    // The class index: DeviceIds\{ClassGuid} names every package of the class.
    const S class_key = db + "\\DeviceIds\\" + inf_fold(version.class_guid);
    store.ensure(class_key);
    store.set(class_key, published, {0, {}});
    // Rewritten by every package of one session; OemInfMap is SYSTEM's alone.
    system.replace(db, "OemInfMap", {3, map});
    store.replace(db, "UpdateDate", filetime_value(now));

    Json::Value out;
    out["published_name"] = published;
    out["driver_store_name"] = package;
    out["original_file_name"] = inf_name;
    out["files"] = Json::UInt64(data.size());
    out["bytes"] = Json::UInt64(total);
    out["database"] = staged ? "DRIVERS" : "SYSTEM";
    out["device_ids"] = Json::UInt64(device_ids.size());
    out["signer_name"] = signer;
    {
        char score[16];
        snprintf(score, sizeof score, "0x%08X", signer_score);
        out["signer_score"] = score;
    }
    if (!failure.empty())
        out["signature_unverified"] = failure;
    out["configurations"] = Json::arrayValue;
    out["system_drivers"] = Json::arrayValue;
    report_devices(out);
    if (staged)
        return out; // configured at first boot, by PnP
    for (const auto &c : configurations)
        out["configurations"].append(c);
    for (const auto &[folded, name] : system_drivers)
        out["system_drivers"].append(name);

    // Install expansion: each configuration, its services, and the
    // descriptors and strings the device picker reads.
    Install in{inf, system, software, package, published, cs, ""};
    for (const auto &device : boot)
        if (const auto at = system.read(device.instance, "Driver"))
            if (const S cls = S(cs) + "\\Control\\Class\\" + reg_text(*at); system.has_key(cls))
                in.tags.merge(take_tags(system, cls));
    for (const auto &config : configurations) {
        in.config_key = key + "\\Configurations\\" + config;
        expand_configuration(in, config, windows_inf, drivers);
    }
    std::map<S, S> strings;
    auto note = [&](const S &raw) {
        if (raw.size() > 2 && raw.front() == '%' && raw.back() == '%') {
            auto k = raw.substr(1, raw.size() - 2);
            strings[inf_fold(k)] = inf.string(k);
        }
    };
    for (const auto &m : model_lines) {
        note(m.manufacturer);
        note(m.description);
        for (const auto &id : m.ids) {
            if (id.empty())
                continue;
            const auto dk = key + "\\Descriptors\\" + id;
            if (system.has_key(dk))
                continue; // the first model line of an ID wins
            system.ensure(dk);
            system.set(dk, "Configuration", reg_string(m.config));
            system.set(dk, "Description", reg_string(inf_fold(m.description)));
            system.set(dk, "Manufacturer", reg_string(inf_fold(m.manufacturer)));
        }
    }
    if (!strings.empty()) {
        system.ensure(key + "\\Strings");
        for (const auto &[k, v] : strings)
            system.set(key + "\\Strings", k, reg_string(v));
    }
    for (const auto &device : boot) {
        const auto driver = models.driver_of(device.id, version);
        need(driver.has_value(), "no model line for " + device.id);
        in.config_key = key + "\\Configurations\\" + driver->config;
        bind_boot_device(in, device, *driver, drivers, windows_inf);
        restore_settings(system, cs, S(cs) + "\\Control\\Class\\" + reg_text(*system.read(device.instance, "Driver")));
    }
    return out;
}

#ifndef WINTOOL_DRIVER_STORE_CORE_ONLY
namespace {
struct ServicingDiskVolume final : DriverStoreVolume {
    ServicingDisk &disk;
    explicit ServicingDiskVolume(ServicingDisk &d) : disk(d) {}
    bool has_directory(const std::string &dir) const override { return disk.has_directory(dir); }
    std::vector<std::string> list_files(const std::string &dir) const override { return disk.list_files(dir); }
    std::vector<std::string> list_files_including_wof(const std::string &dir) const override {
        return disk.list_files(dir, false, true);
    }
    std::vector<std::string> list_subdirs(const std::string &dir) const override { return disk.list_files(dir, true); }
    std::vector<uint8_t> directory_security(const std::string &dir) const override {
        return disk.directory_security(dir);
    }
    void directory(const std::string &dir, std::span<const uint8_t> security) override {
        disk.directory(dir, security);
    }
    void store_file(const std::string &dir, const std::string &file, std::span<const uint8_t> data,
                    std::span<const uint8_t> security) override {
        disk.store_file(dir, file, data, security);
    }
    void replace_file(const std::string &dir, const std::string &file, std::span<const uint8_t> data,
                      std::span<const uint8_t> security) override {
        disk.replace_file(dir, file, data, security);
    }
    std::vector<uint8_t> read_file(const std::string &dir, const std::string &file) const override {
        return disk.read(dir + "/" + file, 1ULL << 30);
    }
    bool file_equals(const std::string &dir, const std::string &file, std::span<const uint8_t> expected) const override {
        return disk.file_equals(dir + "/" + file, expected, 1ULL << 30);
    }
};
} // namespace
Json::Value add_driver_package(ServicingDisk &image, HiveEdit &system, HiveEdit &software, HiveEdit *drivers,
                               const std::string &inf_path, bool force) {
    ServicingDiskVolume adapter(image);
    try {
        return add_driver_package_into(adapter, system, software, drivers, inf_path, force);
    } catch (const UserError &) {
        throw;
    } catch (const std::system_error &) {
        throw;
    } catch (const std::runtime_error &e) {
        // What need() found wrong with the package, or else with the image.
        const S why = e.what();
        for (const S &prefix : {S("driver: "), S("INF: ")})
            if (why.starts_with(prefix) && !why.starts_with(prefix + "image "))
                driver_invalid(fs::path(inf_path).filename().string(), why.substr(prefix.size()));
        throw;
    }
}
Json::Value set_boot_disk(ServicingDisk &image, HiveEdit &system, HiveEdit &software, HiveEdit *drivers,
                          const BootDisk &disk) {
    return set_boot_disk(ServicingDiskVolume(image), system, software, drivers, disk);
}

#endif // !WINTOOL_DRIVER_STORE_CORE_ONLY

namespace {
// Every key under `path` (relative to it, depth first, parents before children).
void walk_keys(const HiveEdit &hive, const S &path, const S &rel, std::vector<S> &out) {
    for (const auto &c : hive.children(path)) {
        const S r = rel.empty() ? c : rel + "\\" + c;
        out.push_back(r);
        walk_keys(hive, path + "\\" + c, r, out);
    }
}
// Remove `published` from a multi-sz Owners value; true when it was the only owner.
bool drop_owner(HiveEdit &hive, const S &key, const S &published, bool &owned) {
    auto owners = multi_sz_items(hive.read(key, "Owners"));
    const auto before = owners.size();
    std::erase_if(owners, [&](const S &o) { return inf_fold(o) == inf_fold(published); });
    owned = owners.size() != before;
    if (!owned || owners.empty())
        return owned;
    hive.replace(key, "Owners", multi_sz(owners));
    return false;
}
} // namespace

namespace {
// Every device: its name ("ACPI\QCOMF10D\0") and its key.
void each_device(const HiveEdit &system, const S &control_set, const std::function<void(const S &, const S &)> &f) {
    const S root = control_set + "\\Enum";
    if (!system.has_key(root))
        return;
    for (const auto &bus : system.children(root))
        for (const auto &dev : system.children(root + "\\" + bus))
            for (const auto &inst : system.children(root + "\\" + bus + "\\" + dev)) {
                const S name = bus + "\\" + dev + "\\" + inst;
                f(name, root + "\\" + name);
            }
}
} // namespace
namespace {
// The values below a service's subkeys that no configuration of its package wrote.
void keep_settings(HiveEdit &system, const S &published, const S &service, const S &from, const S &to) {
    std::vector<S> written; // the service in the package's configurations
    const S files = "DriverDatabase\\DriverInfFiles\\" + published;
    if (const auto active = system.has_key(files) ? system.read(files, "Active") : std::nullopt) {
        const S configs = "DriverDatabase\\DriverPackages\\" + reg_text(*active) + "\\Configurations";
        if (system.has_key(configs))
            for (const auto &config : system.children(configs))
                if (const S at = configs + "\\" + config + "\\Services\\" + service; system.has_key(at))
                    written.push_back(at);
    }
    std::vector<S> below;
    walk_keys(system, from, "", below);
    for (const auto &key : below)
        for (const auto &value : system.values(from + "\\" + key)) {
            if (std::any_of(written.begin(), written.end(), [&](const S &at) {
                    return system.has_key(at + "\\" + key) && system.read(at + "\\" + key, value);
                }))
                continue;
            system.ensure(to + "\\" + key);
            system.replace(to + "\\" + key, value, *system.read(from + "\\" + key, value));
        }
}
} // namespace
void restore_settings(HiveEdit &system, const S &control_set, const S &class_key) {
    for (const auto &name : system.children(class_key)) {
        if (!name.starts_with(kSettingsOf))
            continue;
        const S from = class_key + "\\" + name, to = control_set + "\\Services\\" + name.substr(S(kSettingsOf).size());
        if (!system.has_key(to))
            continue; // the device got another service
        std::vector<S> below;
        walk_keys(system, from, "", below);
        for (const auto &key : below)
            for (const auto &value : system.values(from + "\\" + key)) {
                system.ensure(to + "\\" + key);
                if (!system.read(to + "\\" + key, value))
                    system.replace(to + "\\" + key, value, *system.read(from + "\\" + key, value));
            }
        system.retire_tree(from); // they may have been kept only just now
    }
}
std::vector<S> release_devices(HiveEdit &system, const S &control_set, const S &published_name) {
    std::vector<S> names;
    std::vector<std::pair<S, S>> used; // the key of the device, and its key of the class
    each_device(system, control_set, [&](const S &name, const S &key) {
        const auto driver = system.read(key, "Driver");
        const S cls = driver ? control_set + "\\Control\\Class\\" + reg_text(*driver) : S();
        if (cls.empty() || !system.has_key(cls))
            return;
        const auto inf = system.read(cls, "InfPath");
        if (!inf || !fold_equal(reg_text(*inf), published_name))
            return;
        names.push_back(name);
        used.emplace_back(key, cls);
    });
    for (const auto &[key, cls] : used) {
        // What the driver's section wrote beside these stays, with what other packages and the user did, so that the
        // device is as before when it gets the driver again.
        for (const S value : {"InfPath", "InfSection", "InfSectionExt", "ProviderName", "DriverDateData", "DriverDate",
                              "DriverVersion", "MatchingDeviceId", "DriverDesc"})
            if (system.read(cls, value))
                (void)system.retire_value(cls, value, true);
        if (const auto service = system.read(key, "Service")) {
            const S name = reg_text(*service), at = control_set + "\\Services\\" + name;
            if (system.has_key(at))
            {
                if (const auto tag = system.read(at, "Tag"), group = system.read(at, "Group"); tag && group)
                    system.replace(cls, kTagOf + name + kTagIn + reg_text(*group), *tag);
                if (dword_or(system.read(at, "Start"), 3) == 0)
                    keep_settings(system, published_name, name, at, cls + "\\" + kSettingsOf + name);
            }
            (void)system.retire_value(key, "Service", true);
        }
        const S properties = key + "\\Properties\\";
        for (const S gone : {"{a8b865dd-2e3d-4094-ad97-e593a70c75d6}", "{540b947e-8b40-45bc-a8a2-6a0b894cbda2}\\0007",
                             "{83da6326-97a6-4088-9453-a1923f573b29}\\0003"})
            if (system.has_key(properties + gone))
                system.delete_tree(properties + gone);
        system.replace(key, "ConfigFlags", reg_dword(dword_or(system.read(key, "ConfigFlags"), 0) | 0x20u));
    }
    std::sort(names.begin(), names.end());
    return names;
}
void drop_filter(HiveEdit &system, const S &control_set, const S &service) {
    const auto clean = [&](const S &key) {
        for (const S list : {"UpperFilters", "LowerFilters"}) {
            const auto old = system.read(key, list);
            if (!old || old->type != 7)
                continue;
            auto items = multi_sz_items(old);
            if (!std::erase_if(items, [&](const S &item) { return fold_equal(item, service); }))
                continue;
            if (items.empty())
                system.retire_list(key, list);
            else
                system.replace(key, list, multi_sz(items));
        }
    };
    each_device(system, control_set, [&](const S &, const S &key) {
        clean(key);
        // Where Windows 11 puts those of an INF when it installs the device: Filters\*Upper, a value for each.
        const S levels = key + "\\Filters";
        if (!system.has_key(levels))
            return;
        for (const auto &level : system.children(levels)) {
            const S at = levels + "\\" + level;
            for (const auto &filter : system.values(at))
                if (fold_equal(filter, service))
                    (void)system.retire_value(at, filter, true);
            (void)system.delete_empty_key(at);
        }
        (void)system.delete_empty_key(levels);
    });
    const S classes = control_set + "\\Control\\Class";
    if (system.has_key(classes))
        for (const auto &cls : system.children(classes)) {
            clean(classes + "\\" + cls);
            for (const auto &n : system.children(classes + "\\" + cls))
                clean(classes + "\\" + cls + "\\" + n);
        }
}

std::optional<S> system_driver_leaf_from_image_path(const S &raw) {
    size_t i = 0;
    while (i < raw.size() && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n'))
        ++i;
    if (i >= raw.size())
        return std::nullopt;
    S token;
    if (raw[i] == '"') {
        const size_t end = raw.find('"', i + 1);
        token = (end == S::npos) ? raw.substr(i + 1) : raw.substr(i + 1, end - i - 1);
    } else {
        const size_t end = raw.find_first_of(" \t\r\n", i);
        token = (end == S::npos) ? raw.substr(i) : raw.substr(i, end - i);
    }
    if (token.empty())
        return std::nullopt;
    S slashes;
    slashes.reserve(token.size());
    for (char c : token)
        slashes.push_back((c == '/') ? '\\' : c);
    // Strip optional NT device / extended-length path prefixes before collapsing slashes.
    if (slashes.starts_with("\\??\\") || slashes.starts_with("\\\\?\\"))
        slashes.erase(0, 4);
    S norm;
    norm.reserve(slashes.size());
    for (char c : slashes) {
        if (c == '\\' && !norm.empty() && norm.back() == '\\')
            continue;
        norm.push_back(c);
    }
    const S folded = inf_fold(norm);
    // Strip optional leading drive letter (e.g. C:) when followed by Windows or WinNT.
    size_t prefix_len = S::npos;
    if (folded.size() > 3 && folded[0] >= 'a' && folded[0] <= 'z' && folded[1] == ':' && folded[2] == '\\') {
        for (const S &p : {S("windows\\system32\\drivers\\"), S("winnt\\system32\\drivers\\")}) {
            if (folded.compare(3, p.size(), p) == 0) {
                prefix_len = 3 + p.size();
                break;
            }
        }
    }
    if (prefix_len == S::npos) {
        for (const S &p : {
                 S("system32\\drivers\\"),
                 S("\\system32\\drivers\\"),
                 S("\\systemroot\\system32\\drivers\\"),
                 S("systemroot\\system32\\drivers\\"),
                 S("%systemroot%\\system32\\drivers\\"),
                 S("%windir%\\system32\\drivers\\"),
                 S("\\windows\\system32\\drivers\\"),
                 S("windows\\system32\\drivers\\"),
             }) {
            if (folded.starts_with(p)) {
                prefix_len = p.size();
                break;
            }
        }
    }
    if (prefix_len == S::npos || prefix_len >= norm.size())
        return std::nullopt;
    const S leaf = norm.substr(prefix_len);
    if (leaf.empty() || leaf == "." || leaf == ".." || leaf.find('\\') != S::npos)
        return std::nullopt;
    return leaf;
}

std::set<S> referenced_system_drivers(const HiveEdit &system) {
    std::set<S> refs;
    for (const auto &top : system.children("")) {
        if (!inf_fold(top).starts_with("controlset"))
            continue;
        const S services = top + "\\Services";
        if (!system.has_key(services))
            continue;
        for (const auto &svc : system.children(services)) {
            const S at_service = services + "\\" + svc;
            const auto image_path = system.read(at_service, "ImagePath");
            if (image_path && (image_path->type == 1 || image_path->type == 2)) {
                const S text = reg_text(*image_path);
                if (!text.empty()) {
                    if (auto leaf = system_driver_leaf_from_image_path(text))
                        refs.insert(inf_fold(*leaf));
                    continue;
                }
            }
            // Kernel/FS driver services (Type 1 or 2) with no ImagePath default to System32\drivers\<service>.sys.
            const auto type = system.read(at_service, "Type");
            if (type && type->type == 4 && type->bytes.size() == 4) {
                const uint32_t kind = uint32_t(type->bytes[0]) | (uint32_t(type->bytes[1]) << 8) |
                                      (uint32_t(type->bytes[2]) << 16) | (uint32_t(type->bytes[3]) << 24);
                if (kind == 1 || kind == 2)
                    refs.insert(inf_fold(svc + ".sys"));
            }
        }
    }
    return refs;
}

std::vector<S> filter_unreferenced_system_drivers(const HiveEdit &system, const std::vector<S> &candidates) {
    if (candidates.empty())
        return {};
    const auto refs = referenced_system_drivers(system);
    std::set<S> seen;
    std::vector<S> out;
    for (const auto &leaf : candidates) {
        const S folded = inf_fold(leaf);
        if (refs.contains(folded) || !seen.insert(folded).second)
            continue;
        out.push_back(leaf);
    }
    return out;
}

RemovedDriver remove_driver_registration(HiveEdit &system, HiveEdit &software, HiveEdit *drivers, const S &name,
                                         const std::function<bool(const S &package, const S &file)> &has_file,
                                         Json::Value &out) {
    const S published = inf_fold(name);
    need(published.size() > 7 && published.starts_with("oem") && published.ends_with(".inf") &&
             published.find_first_not_of("0123456789", 3) == published.size() - 4,
         "remove-driver takes a published name such as oem0.inf, not " + name);
    const S db = "DriverDatabase";
    const S infkey = db + "\\DriverInfFiles\\" + published;
    // A staged package lives in the DRIVERS DriverDatabase (see add).
    const bool staged = !system.has_key(infkey) && drivers && drivers->has_key(infkey);
    HiveEdit &store = staged ? *drivers : system;
    if (!store.has_key(infkey))
        throw UserError("driver_not_found", "this Windows has no driver " + published, {{"name", published}});
    const auto packages = multi_sz_items(store.read(infkey, ""));
    need(packages.size() == 1, "unexpected DriverInfFiles entry for " + published);
    const S package = packages[0];
    const S pkey = db + "\\DriverPackages\\" + package;
    need(store.has_key(pkey), "missing DriverPackages\\" + package);
    const S cs = current_control_set(system);
    out["published_name"] = published;
    out["driver_store_name"] = package;
    out["database"] = staged ? "DRIVERS" : "SYSTEM";
    out["reinstall_marked"] = Json::arrayValue;
    for (const auto &device : release_devices(system, cs, published))
        out["reinstall_marked"].append(device);
    // An extension INF: the devices that have it name it (DEVPKEY_Device_ExtendedConfigurationIds), and the next driver
    // may get its number.
    each_device(system, cs, [&](const S &, const S &key) {
        const S at = key + "\\" + property_key("{540b947e-8b40-45bc-a8a2-6a0b894cbda2}", 15);
        const auto old = system.has_key(at) ? system.read(at, "") : std::nullopt;
        if (!old)
            return;
        auto ids = multi_sz_items(HiveValue{7, old->bytes});
        if (!std::erase_if(ids, [&](const S &id) { return inf_fold(id).starts_with(published + ":"); }))
            return;
        if (ids.empty())
            system.delete_tree(at);
        else
            system.replace(at, "", {old->type, multi_sz(ids).bytes});
    });

    // Services this package alone owns go, with their event log sources;
    // shared ones only lose the owner. GroupOrderList keeps the tag (DISM).
    out["services_removed"] = Json::Value(Json::arrayValue);
    const S services = S(cs) + "\\Services";
    std::vector<S> service_images; // System32\drivers leaves of the removed services
    for (const auto &svc : system.children(services, "Owners")) {
        const S at_service = services + "\\" + svc;
        const auto image_path = system.read(at_service, "ImagePath");
        auto others = multi_sz_items(system.read(at_service, "Owners"));
        if (!std::erase_if(others, [&](const S &owner) { return fold_equal(owner, published); }))
            continue;
        if (!others.empty()) {
            // Another package has it as well: then it runs that one's file, not one that is gone. When none has the
            // file, the service goes too. Decided before anything is written to its key.
            const S mine = "\\filerepository\\" + inf_fold(package) + "\\", path = image_path ? reg_text(*image_path) : S();
            const auto at = inf_fold(path).find(mine);
            S other;
            if (at != S::npos)
                for (const auto &owner : others)
                    for (HiveEdit *h : {&system, drivers})
                        if (const S files = db + "\\DriverInfFiles\\" + owner; other.empty() && h && h->has_key(files))
                            if (const auto active = h->read(files, "Active");
                                active && has_file(reg_text(*active), path.substr(at + mine.size())))
                                other = reg_text(*active);
            if (at == S::npos || !other.empty()) {
                system.replace(at_service, "Owners", multi_sz(others));
                if (!other.empty())
                    system.replace(at_service, "ImagePath",
                                   {image_path->type, reg_utf16(path.substr(0, at + S("\\filerepository\\").size()) + other +
                                                                "\\" + path.substr(at + mine.size()))});
                continue;
            }
        }
        if (auto v = image_path; v && (v->type == 1 || v->type == 2)) {
            if (auto leaf = system_driver_leaf_from_image_path(reg_text(*v)))
                service_images.push_back(*leaf);
        }
        drop_filter(system, cs, svc);
        system.delete_tree(services + "\\" + svc);
        for (const auto &log : system.children(services + "\\EventLog"))
            if (system.has_key(services + "\\EventLog\\" + log + "\\" + svc))
                system.delete_tree(services + "\\EventLog\\" + log + "\\" + svc);
        out["services_removed"].append(svc);
    }

    // Global AddReg values this package alone owns (Setup\PnpResources), deepest
    // first, with the keys and ownership records that become empty.
    const S pnp = "Microsoft\\Windows\\CurrentVersion\\Setup\\PnpResources\\Registry";
    std::vector<S> nodes;
    if (software.has_key(pnp))
        walk_keys(software, pnp, "", nodes);
    std::sort(nodes.begin(), nodes.end(), [](const S &a, const S &b) {
        return std::count(a.begin(), a.end(), '\\') > std::count(b.begin(), b.end(), '\\');
    });
    size_t values_removed = 0;
    for (const auto &node : nodes) {
        bool owned = false;
        if (!software.has_key(pnp + "\\" + node) || !drop_owner(software, pnp + "\\" + node, published, owned))
            continue;
        // node: HKLM\<hive>\<key...>\<value name>
        const auto slash = node.rfind('\\');
        const S value = node.substr(slash + 1);
        const S key = node.substr(0, slash);
        const S folded = inf_fold(key);
        HiveEdit *hive = nullptr;
        S target;
        if (folded.starts_with("hklm\\system\\currentcontrolset\\")) {
            hive = &system;
            target = cs + key.substr(S("hklm\\system\\currentcontrolset").size());
        } else if (folded.starts_with("hklm\\software\\")) {
            hive = &software;
            target = key.substr(S("hklm\\software\\").size());
        }
        need(hive != nullptr, "unsupported PnP resource " + node);
        if (hive->retire_value(target, value))
            values_removed++;
        software.retire_value(pnp + "\\" + node, "Owners");
        // Climb while the ownership tree empties: those keys were this package's.
        S n = key;
        while (n.find('\\') != S::npos && software.delete_empty_key(pnp + "\\" + n)) {
            hive->delete_empty_key(target);
            n = n.substr(0, n.rfind('\\'));
            target = target.substr(0, target.rfind('\\'));
        }
    }
    out["registry_values_removed"] = Json::UInt64(values_removed);

    // The device ID index: this package's IDs and its class entry. A staged
    // package has no Descriptors: every DeviceIds key naming it is visited.
    std::vector<S> descriptors;
    if (staged)
        walk_keys(store, db + "\\DeviceIds", "", descriptors);
    else if (store.has_key(pkey + "\\Descriptors"))
        walk_keys(store, pkey + "\\Descriptors", "", descriptors);
    for (const auto &id : descriptors)
        if (store.has_key(db + "\\DeviceIds\\" + id) && store.read(db + "\\DeviceIds\\" + id, published))
            store.retire_value(db + "\\DeviceIds\\" + id, published);
    for (const auto &c : store.children(db + "\\DeviceIds"))
        if (c.starts_with("{"))
            store.retire_value(db + "\\DeviceIds\\" + c, published);

    store.delete_tree(pkey);
    store.delete_tree(infkey);
    auto map = system.read(db, "OemInfMap");
    const size_t index = std::stoul(published.substr(3));
    if (map && map->bytes.size() > index / 8) {
        Bytes b = map->bytes;
        b[index / 8] &= uint8_t(~(0x80 >> (index % 8)));
        system.replace(db, "OemInfMap", {3, b});
    }
    store.replace(db, "UpdateDate", filetime_value(filetime_now()));
    return {published, package, filter_unreferenced_system_drivers(system, service_images)};
}

bool driver_store_package_has_file(const DriverStoreVolume &image, const std::string &package,
                                   const std::string &rel_file) {
    std::vector<S> parts;
    size_t start = 0;
    while (start < rel_file.size()) {
        const size_t sep = rel_file.find_first_of("\\/", start);
        S seg = (sep == S::npos) ? rel_file.substr(start) : rel_file.substr(start, sep - start);
        if (!seg.empty()) {
            if (seg == "." || seg == "..")
                return false;
            parts.push_back(std::move(seg));
        }
        if (sep == S::npos)
            break;
        start = sep + 1;
    }
    if (parts.empty())
        return false;
    S cur = "/Windows/System32/DriverStore/FileRepository/" + package;
    if (!image.has_directory(cur))
        return false;
    for (size_t i = 0; i + 1 < parts.size(); ++i) {
        const auto subdirs = image.list_subdirs(cur);
        const auto it = std::find_if(subdirs.begin(), subdirs.end(),
                                     [&](const S &d) { return fold_equal(d, parts[i]); });
        if (it == subdirs.end())
            return false;
        cur += "/" + *it;
        if (!image.has_directory(cur))
            return false;
    }
    const auto files = image.list_files_including_wof(cur);
    return std::any_of(files.begin(), files.end(), [&](const S &f) { return fold_equal(f, parts.back()); });
}

#ifndef WINTOOL_DRIVER_STORE_CORE_ONLY
Json::Value remove_driver_package(ServicingDisk &image, HiveEdit &system, HiveEdit &software, HiveEdit *drivers,
                                  const std::string &name) {
    Json::Value out;
    ServicingDiskVolume volume(image);
    const auto in_store = [&](const S &package, const S &file) {
        return driver_store_package_has_file(volume, package, file);
    };
    const auto [published, package, raw_service_images] =
        remove_driver_registration(system, software, drivers, name, in_store, out);
    give_stored_drivers(volume, system, software, drivers, out);
    // Re-filter after give_stored_drivers() in case a boot device re-bound a service pointing to System32\drivers.
    const auto service_images = filter_unreferenced_system_drivers(system, raw_service_images);

    out["system_drivers_removed"] = Json::Value(Json::arrayValue);
    if (!service_images.empty()) {
        const S repo = "/Windows/System32/DriverStore/FileRepository/" + package;
        const S drivers_dir = "/Windows/System32/drivers";
        const auto installed = image.list_files(drivers_dir, false, true);
        std::vector<S> in_repo; // paths below the package's folder
        std::function<void(const S &, int)> walk = [&](const S &below, int depth) {
            need(depth < 8, "driver package directory too deep: " + repo + below);
            for (const auto &n : image.list_files(repo + below, false, true))
                in_repo.push_back((below + "/" + n).substr(1));
            for (const auto &n : image.list_files(repo + below, true))
                if (n != "." && n != "..")
                    walk(below + "/" + n, depth + 1);
        };
        walk("", 0);
        auto find = [](const std::vector<S> &names, const S &leaf) {
            auto it = std::find_if(names.begin(), names.end(), [&](const S &n) {
                return inf_fold(n.substr(n.rfind('/') + 1)) == inf_fold(leaf); // npos + 1 is 0
            });
            return it == names.end() ? S() : *it;
        };
        for (const auto &leaf : service_images) {
            const S mine = find(in_repo, leaf), there = find(installed, leaf);
            if (mine.empty() || there.empty() ||
                !image.files_equal(repo + "/" + mine, drivers_dir + "/" + there, 1ULL << 30))
                continue;
            image.remove_driver_binary(there);
            out["system_drivers_removed"].append(there);
        }
    }
    image.remove_driver_repository(package);
    image.remove_oem_inf(published);
    image.remove_oem_catalog(published.substr(0, published.size() - 4) + ".cat");
    return out;
}
#endif // !WINTOOL_DRIVER_STORE_CORE_ONLY

Json::Value add_root_device(HiveEdit &system, const HiveEdit *drivers, const std::string &hardware_id) {
    const S prefix = "root\\";
    need(hardware_id.size() > prefix.size() && inf_fold(hardware_id.substr(0, prefix.size())) == prefix,
         "not a root-enumerated hardware ID (ROOT\\NAME): " + hardware_id);
    const S name = hardware_id.substr(prefix.size());
    need(name.size() <= 200 && std::all_of(name.begin(), name.end(), [](char c) {
             return c > ' ' && c < 0x7f && c != '\\' && c != ',' && c != '*';
         }),
         "invalid root device name in " + hardware_id);
    const S ids = "DriverDatabase\\DeviceIds\\" + hardware_id;
    std::vector<S> offered;
    for (const HiveEdit *h : {static_cast<const HiveEdit *>(&system), drivers})
        if (h && h->has_key(ids))
            for (const auto &v : h->values(ids))
                if (!v.empty())
                    offered.push_back(v);
    need(!offered.empty(), "no driver package in the image offers " + hardware_id + "; add its driver first");
    const S cs = current_control_set(system);
    const S root = cs + "\\Enum\\ROOT", device = root + "\\" + name;
    need(system.has_key(root), "image has no " + root);
    // One node per name, as the DroidVM devnode script checks ROOT\<NAME>\*.
    if (system.has_key(device))
        for (const auto &instance : system.children(device))
            throw std::runtime_error("driver: the image already has ROOT\\" + name + "\\" + instance);
    // New keys take the security of Enum\ROOT, as ROOT\VID\0000 has it.
    const S instance = device + "\\0000";
    system.ensure(instance);
    system.set(instance, "HardwareID", multi_sz({hardware_id}));
    system.set(instance, "ConfigFlags", reg_dword(0x20)); // CONFIGFLAG_REINSTALL
    Json::Value out;
    out["instance_id"] = "ROOT\\" + name + "\\0000";
    out["hardware_id"] = hardware_id;
    out["control_set"] = cs;
    out["offered_by"] = Json::Value(Json::arrayValue);
    for (const auto &p : offered)
        out["offered_by"].append(p);
    return out;
}

std::string find_root_device(const HiveEdit &system, const std::string &hardware_id) {
    const S root = current_control_set(system) + "\\Enum\\ROOT";
    if (!system.has_key(root))
        return {};
    S named;
    for (const auto &dev : system.children(root))
        for (const auto &inst : system.children(root + "\\" + dev)) {
            const auto ids = multi_sz_items(system.read(root + "\\" + dev + "\\" + inst, "HardwareID"));
            const S name = "ROOT\\" + dev + "\\" + inst;
            if (std::any_of(ids.begin(), ids.end(), [&](const S &has) { return fold_equal(has, hardware_id); }))
                return name;
            if (named.empty() && fold_equal("ROOT\\" + dev, hardware_id))
                named = name;
        }
    return named;
}
std::map<std::string, std::string> stored_driver_versions(const HiveEdit &system, const HiveEdit *drivers) {
    std::map<S, std::pair<uint64_t, S>> newest;
    for (const HiveEdit *h : {&system, drivers}) {
        const S packages = "DriverDatabase\\DriverPackages";
        if (!h || !h->has_key(packages))
            continue;
        for (const auto &package : h->children(packages)) {
            const auto version = h->read(packages + "\\" + package, "Version");
            const auto end = inf_fold(package).find(".inf_");
            if (!version || version->bytes.size() < 40 || end == S::npos)
                continue;
            const uint64_t v = qword_at(version->bytes, 32);
            auto &has = newest[inf_fold(package.substr(0, end + 4))];
            if (has.second.empty() || v > has.first)
                has = {v, std::to_string(v >> 48) + "." + std::to_string(v >> 32 & 0xffff) + "." +
                              std::to_string(v >> 16 & 0xffff) + "." + std::to_string(v & 0xffff)};
        }
    }
    std::map<S, S> out;
    for (auto &[inf, v] : newest)
        out.emplace(inf, v.second);
    return out;
}
std::vector<std::string> replaced_drivers(const HiveEdit &system, const HiveEdit *drivers, const std::string &inf,
                                          const std::string &by) {
    const S files = "DriverDatabase\\DriverInfFiles", packages = "DriverDatabase\\DriverPackages\\";
    const auto provider = [&](const S &package) -> S {
        for (const HiveEdit *h : {&system, drivers})
            if (h && h->has_key(packages + package))
                if (const auto v = h->read(packages + package, "Provider"))
                    return reg_text(*v);
        return {};
    };
    const S from = provider(by);
    std::vector<S> out;
    for (const HiveEdit *h : {&system, drivers}) {
        if (!h || !h->has_key(files))
            continue;
        for (const auto &published : h->children(files)) {
            if (!inf_fold(published).starts_with("oem"))
                continue;
            for (const auto &package : multi_sz_items(h->read(files + "\\" + published, "")))
                if (inf_fold(package).starts_with(inf_fold(inf) + "_") && !fold_equal(package, by) && !from.empty() &&
                    fold_equal(provider(package), from) && std::find(out.begin(), out.end(), published) == out.end())
                    out.push_back(published);
        }
    }
    return out;
}
Json::Value update_boot_disk(HiveEdit &system, const BootDisk &disk) {
    const S id = "ROOT\\winvdisks";
    const S cs = current_control_set(system), services = cs + "\\Services\\";
    const S name = find_root_device(system, id);
    if (name.empty())
        throw UserError("boot_disk_not_bound",
                        "this Windows has no existing " + id + " device; run set-boot-disk without --update-only first",
                        {{"device", id}, {"reason", "device_missing"}});
    const S instance = cs + "\\Enum\\" + name;
    const auto driver = system.read(instance, "Driver");
    const S cls = driver && (driver->type == 1 || driver->type == 2) ? cs + "\\Control\\Class\\" + reg_text(*driver) : S();
    const auto inf_path = !cls.empty() && system.has_key(cls) ? system.read(cls, "InfPath") : std::nullopt;
    if (!inf_path || (inf_path->type != 1 && inf_path->type != 2) || reg_text(*inf_path).empty())
        throw UserError("boot_disk_not_bound",
                        "existing " + name + " device is not bound to a driver class; run set-boot-disk without --update-only first",
                        {{"device", name}, {"reason", "driver_unbound"}});
    const auto svc_val = system.read(instance, "Service");
    const S service = svc_val && (svc_val->type == 1 || svc_val->type == 2) ? reg_text(*svc_val) : S();
    if (service.empty())
        throw UserError("boot_disk_not_bound",
                        "existing " + name + " device has no bound service; run set-boot-disk without --update-only first",
                        {{"device", name}, {"reason", "service_missing"}});
    if (!fold_equal(service, "winvdisks"))
        throw UserError("boot_disk_not_bound",
                        "existing " + name + " device is bound to unexpected service \"" + service + "\" (expected winvdisks)",
                        {{"device", name}, {"service", service}, {"reason", "service_mismatch"}});
    if (!system.has_key(services + service))
        throw UserError("boot_disk_not_bound",
                        "bound service key " + services + service + " is missing; run set-boot-disk without --update-only first",
                        {{"device", name}, {"service", service}, {"reason", "service_key_missing"}});
    const S boot = services + service + "\\Parameters\\Boot";
    if (!system.has_key(boot))
        throw UserError("boot_disk_not_bound",
                        "existing winvdisks binding has no " + boot + " key; run set-boot-disk without --update-only first",
                        {{"device", name}, {"service", service}, {"reason", "boot_key_missing"}});

    const size_t before_changes = system.changed();
    const auto put = [&](const S &value, const HiveValue &data) {
        if (const auto old = system.read(boot, value); !old || *old != data)
            system.replace(boot, value, data);
    };
    put("Partition", reg_string(disk.partition));
    put("Path", reg_string(disk.path));
    if (disk.update_format)
        put("Format", reg_string(disk.format));
    if (disk.update_writable)
        put("Writable", reg_dword(disk.writable));
    // Either would send the driver to another disk than these say.
    for (const S gone : {"FileSystem", "Disk"})
        if (system.read(boot, gone))
            (void)system.retire_value(boot, gone, true);

    const auto final_fmt = system.read(boot, "Format");
    const auto final_wr = system.read(boot, "Writable");
    Json::Value out;
    out["device"] = name;
    out["driver"] = reg_text(*inf_path);
    const auto version = system.read(cls, "DriverVersion");
    out["version"] = version ? reg_text(*version) : S();
    out["partition"] = disk.partition;
    out["path"] = disk.path;
    out["format"] = disk.update_format ? disk.format
                                       : (final_fmt && (final_fmt->type == 1 || final_fmt->type == 2) ? reg_text(*final_fmt) : S());
    out["writable"] = disk.update_writable ? disk.writable : (dword_or(final_wr, 1) != 0);
    out["update_only"] = true;
    out["changed"] = system.changed() > before_changes;
    return out;
}
Json::Value set_boot_disk(const DriverStoreVolume &image, HiveEdit &system, HiveEdit &software, HiveEdit *drivers,
                          const BootDisk &disk) {
    if (disk.update_only)
        return update_boot_disk(system, disk);
    const S id = "ROOT\\winvdisks", ids = "DriverDatabase\\DeviceIds\\" + id;
    if (!system.has_key(ids) || system.values(ids).empty())
        throw UserError("driver_not_found", "this Windows has no driver for " + id + "; add winvdisks first",
                        {{"name", "winvdisks"}});
    const S cs = current_control_set(system), services = cs + "\\Services\\";
    S name = find_root_device(system, id);
    if (name.empty())
        name = add_root_device(system, drivers, id)["instance_id"].asString();
    const S instance = cs + "\\Enum\\" + name;
    if (!system.read(instance, "HardwareID")) // written by hand, without one
        system.set(instance, "HardwareID", multi_sz({id}));
    if (!system.read(instance, "Capabilities"))
        system.set(instance, "Capabilities", reg_dword(0));
    const auto class_key = [&]() -> S {
        const auto driver = system.read(instance, "Driver");
        const S at = driver ? cs + "\\Control\\Class\\" + reg_text(*driver) : S();
        return !at.empty() && system.has_key(at) && system.read(at, "InfPath") ? at : S();
    };
    if (const auto service = system.read(instance, "Service");
        class_key().empty() || !service || !system.has_key(services + reg_text(*service))) {
        Json::Value row;
        row["reinstall_marked"].append(name);
        give_stored_drivers(image, system, software, drivers, row);
        if (row["bound"].empty())
            cannot_bind(name, "no driver in the store that Windows can start from");
    }
    const S service = reg_text(*system.read(instance, "Service")), boot = services + service + "\\Parameters\\Boot";
    const auto put = [&](const S &value, const HiveValue &data) {
        if (const auto old = system.has_key(boot) ? system.read(boot, value) : std::nullopt; !old || *old != data)
            system.replace(boot, value, data);
    };
    put("Partition", reg_string(disk.partition));
    put("Path", reg_string(disk.path));
    put("Format", reg_string(disk.format));
    put("Writable", reg_dword(disk.writable));
    // Either would send the driver to another disk than these say.
    for (const S gone : {"FileSystem", "Disk"})
        if (system.read(boot, gone))
            (void)system.retire_value(boot, gone, true);
    // Windows' own UFS driver would wait forever for a controller that wvdufs has taken over.
    bool wvdufs = false;
    for (const HiveEdit *h : {static_cast<const HiveEdit *>(&system), static_cast<const HiveEdit *>(drivers)})
        if (const S packages = "DriverDatabase\\DriverPackages"; h && h->has_key(packages))
            for (const auto &package : h->children(packages))
                wvdufs |= inf_fold(package).starts_with("wvdufs.inf_");
    if (const S storufs = services + "storufs"; wvdufs && system.has_key(storufs) && dword_or(system.read(storufs, "Start"), 4) != 4)
        system.replace(storufs, "Start", reg_dword(4));

    const S cls = class_key();
    Json::Value out;
    out["device"] = name;
    out["driver"] = reg_text(*system.read(cls, "InfPath"));
    const auto version = system.read(cls, "DriverVersion");
    out["version"] = version ? reg_text(*version) : S();
    out["partition"] = disk.partition;
    out["path"] = disk.path;
    out["format"] = disk.format;
    out["writable"] = disk.writable;
    out["changed"] = system.changed() || software.changed() || (drivers && drivers->changed());
    return out;
}

namespace {
S strip_indirect_name(S text) {
    auto trim = [](S &s) {
        auto is_space = [](unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
        while (!s.empty() && is_space(static_cast<unsigned char>(s.front())))
            s.erase(s.begin());
        while (!s.empty() && is_space(static_cast<unsigned char>(s.back())))
            s.pop_back();
    };
    trim(text);
    if (text.starts_with("@")) {
        const auto semi = text.find(';');
        if (semi == S::npos)
            return {};
        text.erase(0, semi + 1);
        trim(text);
    }
    return text;
}
} // namespace

std::map<std::string, std::string> read_device_display_names(const HiveEdit &system) {
    std::map<S, S> out;
    const auto cs = try_current_control_set(system);
    if (!cs)
        return out;
    each_device(system, *cs, [&](const S &name, const S &key) {
        auto read_name = [&](const char *value) -> S {
            const auto v = system.read(key, value);
            if (!v || (v->type != 1 && v->type != 2))
                return {};
            return strip_indirect_name(reg_text(*v));
        };
        S label = read_name("FriendlyName");
        if (label.empty())
            label = read_name("DeviceDesc");
        if (!label.empty())
            out.emplace(name, std::move(label));
    });
    return out;
}

Json::Value driver_device_names(const std::map<std::string, std::string> &all_names, const Json::Value &rows) {
    Json::Value out(Json::objectValue);
    if (!rows.isArray())
        return out;
    auto take = [&](const Json::Value &list) {
        if (!list.isArray())
            return;
        for (const auto &item : list) {
            if (!item.isString())
                continue;
            const S path = item.asString();
            if (out.isMember(path))
                continue;
            if (const auto it = all_names.find(path); it != all_names.end() && !it->second.empty())
                out[path] = it->second;
        }
    };
    for (const auto &row : rows) {
        if (!row.isObject())
            continue;
        take(row["bound"]);
        take(row["reinstall_marked"]);
    }
    return out;
}

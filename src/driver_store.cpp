#include "driver_store.hpp"
#include "driver_inf.hpp"
#include "file_security.hpp"
#include "inf.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>

namespace fs = std::filesystem;
using S = std::string;
using Bytes = std::vector<uint8_t>;

namespace {
void need(bool ok, const S &why) {
    if (!ok)
        throw std::runtime_error("add-driver: " + why);
}
Bytes read_host(const fs::path &p) {
    std::ifstream f(p, std::ios::binary);
    need(bool(f), "cannot read " + p.string());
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
Bytes sha256(std::span<const uint8_t> b) {
    Bytes out(32);
    unsigned n = 0;
    need(EVP_Digest(b.data(), b.size(), out.data(), &n, EVP_sha256(), nullptr) == 1 && n == 32, "SHA-256");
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
// A host directory entry, matched case-insensitively.
fs::path host_file(const fs::path &dir, const S &name) {
    for (const auto &e : fs::directory_iterator(dir))
        if (e.is_regular_file() && inf_fold(e.path().filename().string()) == inf_fold(name))
            return e.path();
    throw std::runtime_error("add-driver: package file missing: " + name);
}
// "NTARM64.10.0...16299": architecture, then major.minor.producttype.suitemask.build.
struct Decoration {
    bool arm64 = false;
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
    out.arm64 = inf_fold(parts[0]) == "ntarm64";
    auto num = [](const S &s) { return s.empty() ? 0u : unsigned(std::stoul(s)); };
    if (parts.size() > 1 && !parts[1].empty()) {
        out.versioned = true;
        out.major = num(parts[1]);
        out.minor = parts.size() > 2 ? num(parts[2]) : 0;
        out.build = parts.size() > 5 ? num(parts[5]) : 0;
    }
    return out;
}
// The ARM64 model section of one [Manufacturer] entry, and its OS floor.
struct Models {
    S section;
    std::optional<uint32_t> floor;
};
std::optional<Models> arm64_models(const Inf &inf, const InfLine &entry) {
    if (entry.fields.empty())
        return std::nullopt;
    const S base = entry.fields[0];
    if (entry.fields.size() == 1)
        return inf.has_section(base) ? std::optional<Models>(Models{base, std::nullopt}) : std::nullopt;
    // The highest ARM64 decoration that a 10.0.26100 target satisfies.
    std::optional<std::pair<Decoration, S>> best;
    for (size_t i = 1; i < entry.fields.size(); i++) {
        auto d = decoration(entry.fields[i]);
        if (!d.arm64 || (d.versioned && (d.major > 10 || (d.major == 10 && (d.minor > 0 || d.build > 26100)))))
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
// A DDInstall section as SetupAPI picks it for ARM64.
S install_section(const Inf &inf, const S &base) {
    for (const auto &name : {base + ".NTARM64", base + ".NT", base})
        if (inf.has_section(name)) {
            // Return the spelling the INF uses for the section header.
            for (const auto &n : inf.section_names())
                if (inf_fold(n) == inf_fold(name))
                    return n;
        }
    throw std::runtime_error("add-driver: missing install section " + base);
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
} // namespace

Json::Value add_driver_package(ServicingDisk &image, HiveEdit &system, const std::string &inf_path) {
    const fs::path inf_file = fs::absolute(inf_path);
    const fs::path dir = inf_file.parent_path();
    const auto inf_bytes = read_host(inf_file);
    const Inf inf(inf_bytes);
    const auto version = driver_inf_version(inf_bytes);
    const S inf_name = inf_file.filename().string();

    // Models: every hardware ID, its install section and rank (1: the first
    // ID of a model line, 2: the compatible IDs after it).
    std::vector<S> configurations;
    std::vector<std::pair<S, uint8_t>> device_ids;
    std::optional<uint32_t> floor;
    bool any_models = false;
    if (auto *mf = inf.section("Manufacturer"))
        for (const auto &entry : *mf) {
            auto models = arm64_models(inf, entry);
            if (!models)
                continue;
            any_models = true;
            if (models->floor)
                floor = floor ? std::min(*floor, *models->floor) : *models->floor;
            for (const auto &line : *inf.section(models->section)) {
                if (line.fields.size() < 2)
                    continue;
                auto config = install_section(inf, line.fields[0]);
                if (std::none_of(configurations.begin(), configurations.end(),
                                 [&](const S &c) { return inf_fold(c) == inf_fold(config); }))
                    configurations.push_back(config);
                for (size_t i = 1; i < line.fields.size(); i++) {
                    const auto &id = line.fields[i];
                    if (id.empty() || std::any_of(device_ids.begin(), device_ids.end(),
                                                  [&](const auto &d) { return inf_fold(d.first) == inf_fold(id); }))
                        continue;
                    device_ids.emplace_back(id, uint8_t(i == 1 ? 1 : 2));
                }
            }
        }
    need(any_models, "no ARM64 models in " + inf_name);

    // Package files: the INF, its catalog and SourceDisksFiles.
    S catalog = inf.value("Version", "CatalogFile.NTARM64");
    if (catalog.empty())
        catalog = inf.value("Version", "CatalogFile");
    need(!catalog.empty(), "no CatalogFile in " + inf_name);
    std::map<S, fs::path> files; // folded name -> host path
    auto add_file = [&](const S &name) { files.emplace(inf_fold(name), host_file(dir, name)); };
    add_file(inf_name);
    add_file(catalog);
    for (const char *sec : {"SourceDisksFiles", "SourceDisksFiles.arm64"})
        if (auto *s = inf.section(sec))
            for (const auto &l : *s)
                add_file(l.has_key ? l.key : l.fields.at(0));

    std::map<S, Bytes> data;
    uint64_t total = 0;
    Bytes identity;
    for (const auto &[name, path] : files) {
        auto b = read_host(path);
        total += b.size();
        auto h = sha256(b);
        identity.insert(identity.end(), name.begin(), name.end());
        identity.push_back(0);
        identity.insert(identity.end(), h.begin(), h.end());
        data.emplace(path.filename().string(), std::move(b));
    }
    const S package = inf_fold(inf_name) + "_arm64_" + hex(sha256(identity)).substr(0, 16);

    const S db = "DriverDatabase";
    need(system.has_key(db + "\\DriverPackages"), "image has no SYSTEM DriverDatabase");
    need(!system.has_key(db + "\\DriverPackages\\" + package), "package already in the driver store: " + package);
    const S repository = "/Windows/System32/DriverStore/FileRepository";
    need(!image.has_directory(repository + "/" + package), "package directory already exists: " + package);

    // The first free published name (OemInfMap: one bit per oemN.inf, MSB first).
    Bytes map;
    if (auto v = system.read(db, "OemInfMap"); v && v->type == 3)
        map = v->bytes;
    unsigned oem = 0;
    auto inf_names = image.list_files("/Windows/INF");
    auto taken = [&](unsigned n) {
        const S name = "oem" + std::to_string(n) + ".inf";
        return (n / 8 < map.size() && (map[n / 8] & (0x80 >> (n % 8)))) ||
               system.has_key(db + "\\DriverInfFiles\\" + name) ||
               std::any_of(inf_names.begin(), inf_names.end(), [&](const S &f) { return inf_fold(f) == name; });
    };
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
    for (const auto &config : configurations) {
        std::vector<S> reached{config, config + ".HW"};
        for (const auto &svc_line : *([&]() -> const std::vector<InfLine> * {
                 static const std::vector<InfLine> none;
                 auto *s = inf.section(config + ".Services");
                 return s ? s : &none;
             }()))
            if (svc_line.has_key && inf_fold(svc_line.key) == "addservice" && svc_line.fields.size() >= 3)
                reached.push_back(svc_line.fields[2]);
        for (const auto &sec : reached)
            for (const auto &reg : directive_sections(inf, sec, "AddReg"))
                if (auto *s = inf.section(reg))
                    for (const auto &l : *s)
                        if (!l.fields.empty() && inf_fold(l.fields[0]) != "hkr")
                            global_reg = true;
    }

    // Files: the package directory, its files, and the published INF.
    // Every descriptor before the first write.
    const auto repo_sd = image.directory_security(repository);
    const auto dir_sd = inherited_security_descriptor(repo_sd, true);
    const auto file_sd = inherited_security_descriptor(repo_sd, false);
    const auto inf_sd = inherited_security_descriptor(image.directory_security("/Windows/INF"), false);
    image.directory(repository + "/" + package, dir_sd);
    for (const auto &[name, b] : data)
        image.store_file(repository + "/" + package, name, b, file_sd);
    image.store_file("/Windows/INF", published, inf_bytes, inf_sd);

    // SYSTEM DriverDatabase.
    const auto now = filetime_now();
    const S key = db + "\\DriverPackages\\" + package;
    system.ensure(key);
    system.set(key, "", reg_string(published));
    system.set(key, "Catalog", reg_string(catalog));
    system.set(key, "CatalogAttributes", reg_dword(0));
    system.set(key, "FileSize", qword(total));
    system.set(key, "ImportDate", filetime_value(now));
    system.set(key, "InfName", reg_string(inf_name));
    system.set(key, "LockLevel", reg_dword(2));
    system.set(key, "ManifestHash", qword(~0ULL));
    system.set(key, "OemPath", reg_string(dir.string()));
    if (floor)
        system.set(key, "OsVersionFloor", reg_dword(*floor));
    system.set(key, "Provider", reg_string(inf.expand(inf.value("Version", "Provider"))));
    system.set(key, "SignerName", reg_string(""));
    system.set(key, "SignerScore", reg_dword(0x0d000004)); // not verified: as /ForceUnsigned
    system.set(key, "StatusFlags", reg_dword(global_reg ? 0x34 : 0x30));
    // A third-party package starts its Version with 00 ff (an inbox one with ff ff).
    auto package_version = driver_package_version(version, driver_processor_architecture("arm64"));
    package_version.at(0) = 0;
    system.set(key, "Version", {3, package_version});

    const S infkey = db + "\\DriverInfFiles\\" + published;
    system.ensure(infkey);
    system.set(infkey, "", multi_sz({package}));
    system.set(infkey, "Active", reg_string(package));
    system.set(infkey, "Configurations", multi_sz(configurations));

    for (const auto &[id, rank] : device_ids) {
        auto idkey = db + "\\DeviceIds\\" + id;
        system.ensure(idkey);
        system.set(idkey, published, {3, Bytes{rank, 0xff, 0, 0}});
    }
    // Rewritten by every package of one session.
    system.replace(db, "OemInfMap", {3, map});
    system.replace(db, "UpdateDate", filetime_value(now));

    Json::Value out;
    out["published_name"] = published;
    out["driver_store_name"] = package;
    out["original_file_name"] = inf_name;
    out["files"] = Json::UInt64(data.size());
    out["bytes"] = Json::UInt64(total);
    out["configurations"] = Json::arrayValue;
    for (const auto &c : configurations)
        out["configurations"].append(c);
    out["device_ids"] = Json::UInt64(device_ids.size());
    return out;
}

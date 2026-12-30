#include "registry_action.hpp"
#include <algorithm>
#include <charconv>
#include <stdexcept>

namespace {
using S = std::string;
void need(bool ok, const char *msg) {
    if (!ok)
        throw std::runtime_error(msg);
}
S lower(S s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}
S expand(S s, const std::map<S, S> &values) {
    size_t p = 0;
    while ((p = s.find("$(", p)) != s.npos) {
        auto end = s.find(')', p);
        need(end != s.npos, "incomplete CBS registry macro");
        auto it = values.find(lower(s.substr(p + 2, end - p - 2)));
        // A build-time macro left in the data ("@{$(build.PackageMoniker)?ms-
        // resource://...}", SmartActionPlatform) is stored verbatim, as in the
        // base and the Microsoft-serviced image.
        if (it == values.end() && lower(s.substr(p, 8)) == "$(build." &&
            s.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", p + 8) == end) {
            p = end + 1;
            continue;
        }
        if (it == values.end())
            throw std::runtime_error("unsupported CBS registry macro: " + s.substr(p, end - p + 1));
        need(s.size() + it->second.size() <= 16U << 20, "expanded registry data too large");
        s.replace(p, end - p + 1, it->second);
        p += it->second.size();
    }
    return s;
}
std::vector<uint8_t> binary(const S &s) {
    need(!(s.size() % 2) && s.size() <= 32U << 20, "invalid hexadecimal registry bytes");
    std::vector<uint8_t> v;
    v.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        unsigned x;
        auto [p, e] = std::from_chars(s.data() + i, s.data() + i + 2, x, 16);
        need(e == std::errc{} && p == s.data() + i + 2, "invalid hexadecimal registry data");
        v.push_back(x);
    }
    return v;
}
} // namespace
std::vector<std::vector<uint8_t>> registry_multi_items(const HiveValue &v) {
    need(v.type == 7 && v.bytes.size() >= 4 && !(v.bytes.size() % 2) &&
             v.bytes[v.bytes.size() - 2] == 0 && v.bytes.back() == 0,
         "invalid driver repository list");
    std::vector<std::vector<uint8_t>> items;
    size_t start = 0;
    for (size_t i = 0; i + 2 < v.bytes.size(); i += 2) {
        if (v.bytes[i] || v.bytes[i + 1])
            continue;
        if (i == start) {
            need(i == 0 && v.bytes.size() == 4, "embedded null driver list item");
            return {};
        }
        items.emplace_back(v.bytes.begin() + start, v.bytes.begin() + i + 2);
        start = i + 2;
    }
    need(start == v.bytes.size() - 2, "unterminated driver repository list");
    return items;
}
HiveValue pnp_resource_owner_list(const std::optional<HiveValue> &existing,
                                  const std::vector<S> &claims) {
    need(!claims.empty() && claims.size() <= 8192, "invalid number of PnP resource owner claims");
    auto inf = [](const S &name) {
        auto v = lower(name);
        need(v.size() <= 255 && v.size() > 4 && v.ends_with(".inf") &&
                 v.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.-_") == S::npos,
             "invalid PnP resource owner INF");
        return v;
    };
    // PnP keeps one owner per INF installed on a device, and the list is its
    // own: an offline update neither adds an owner nor reorders the list (the
    // reference keeps every existing list as it was).
    if (existing)
        return *existing;
    HiveValue result{7, {}};
    std::set<S> seen;
    for (const auto &claim : claims)
        if (seen.insert(inf(claim)).second) {
            auto item = reg_utf16(claim);
            result.bytes.insert(result.bytes.end(), item.begin(), item.end());
        }
    result.bytes.resize(result.bytes.size() + 2);
    return result;
}
namespace {
template <class F> void visit_mof_paths(const HiveValue &autorecover, F check) {
    const auto &b = autorecover.bytes;
    if (autorecover.type != 7 || b.size() < 4 || b.size() > (4U << 20) || b.size() % 2 ||
        !std::all_of(b.end() - 4, b.end(), [](auto v) { return v == 0; }))
        throw std::runtime_error("invalid WMI autorecovery inventory");
    // Some WMI lists contain spare empty slots. Check even the strings after
    // them; staging an optional MOF must not modify this machine-wide list.
    for (size_t pos = 0, start = 0; pos < b.size(); pos += 2) {
        if (b[pos] || b[pos + 1])
            continue;
        if (pos != start) {
            auto path = lower(reg_text({1, {b.begin() + start, b.begin() + pos + 2}}));
            check(path);
        }
        start = pos + 2;
    }
}
} // namespace
void verify_inactive_mofs(const HiveValue &autorecover, const std::set<S> &names) {
    visit_mof_paths(autorecover, [&](const S &path) {
        auto slash = path.find_last_of("\\/");
        if (names.contains(slash == path.npos ? path : path.substr(slash + 1)))
            throw std::runtime_error("staged WMI provider already in autorecovery list");
    });
}
void verify_registered_mof_path(const HiveValue &autorecover, const S &file) {
    unsigned matches = 0;
    visit_mof_paths(autorecover, [&](const S &path) {
        auto slash = path.find_last_of("\\/");
        if ((slash == path.npos ? path : path.substr(slash + 1)) != file)
            return;
        if (path != "%windir%\\system32\\wbem\\" + file &&
            path != "%systemroot%\\system32\\wbem\\" + file)
            throw std::runtime_error("conflicting WMI autorecover path for " + file);
        ++matches;
    });
    // Pre-serviced official Windows 11 25H2 (26100.8521) ISOs already ship
    // exact duplicate %windir%\system32\wbem\*.mof entries (e.g. netprofm.mof)
    // in Autorecover MOFs; every match above was verified to point to system32\wbem.
    if (matches == 0)
        throw std::runtime_error("missing WMI autorecover path for " + file + " (" +
                                 std::to_string(matches) + " matches in " +
                                 std::to_string(autorecover.bytes.size() / 2) + " characters)");
}
std::optional<uint32_t> registry_override_type(const std::string &type) {
    if (type == "REG_SZ")
        return 1;
    if (type == "REG_EXPAND_SZ")
        return 2;
    if (type == "REG_DWORD")
        return 4;
    if (type == "REG_MULTI_SZ")
        return 7;
    return {};
}
std::optional<RegistryTarget> user_template_key(const S &path) {
    const S k = lower(path);
    constexpr std::string_view hkcu = "hkey_current_user\\", sys = "hkey_users\\.default\\";
    bool user = k.starts_with(hkcu);
    if (!user && !k.starts_with(sys))
        return {};
    auto sub = path.substr(user ? hkcu.size() : sys.size());
    // Manifests may end a key with one separator (CTF\TIP\{GUID}\).
    if (sub.ends_with('\\'))
        sub.pop_back();
    auto low = lower(sub);
    // Any Software subtree (browsercore: Software\Google\Chrome\NativeMessagingHosts,
    // present in the base default user hive).
    if (!(low.starts_with("control panel\\") || low.starts_with("software\\") ||
          low.starts_with("appevents\\")) ||
        sub.empty() || sub.size() > 1024 || sub.ends_with('\\') || sub.find("\\\\") != S::npos ||
        low.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789 _-.\\{}*") != S::npos)
        return {};
    return RegistryTarget{user ? "USER_TEMPLATE" : "DEFAULT", std::move(sub)};
}
RegistryTarget machine_key(const S &input, unsigned current) {
    // CSI manifests sometimes spell a COM subkey with a final separator.
    // Strip just that delimiter; never turn an empty interior segment or a
    // bare root into a valid target.
    S path = input;
    if (path.ends_with('\\')) {
        path.pop_back();
        need(!path.ends_with('\\'), "empty CBS registry key segment");
    }
    auto k = lower(path);
    RegistryTarget target;
    constexpr std::string_view lm = "hkey_local_machine\\", cr = "hkey_classes_root\\";
    if (k == "hkey_classes_root") {
        // The bare root (WMI NT event provider: "HKEY_CLASSES_ROOT\\" with no values).
        target = {"SOFTWARE", "Classes"};
    } else if (k.starts_with(cr)) {
        target = {"SOFTWARE", "Classes\\" + path.substr(cr.size())};
    } else {
        need(k.starts_with(lm), "unsupported per-user CBS registry root");
        auto pos = k.find('\\', lm.size());
        need(pos != k.npos, "missing registry subkey");
        auto hive = k.substr(lm.size(), pos - lm.size());
        if (hive == "software")
            target.hive = "SOFTWARE";
        else if (hive == "system")
            target.hive = "SYSTEM";
        else if (hive == "drivers")
            target.hive = "DRIVERS";
        else
            throw std::runtime_error("unsupported CBS registry hive: " + hive);
        target.key = path.substr(pos + 1);
        constexpr std::string_view ccs = "currentcontrolset";
        if (hive == "system" &&
            (lower(target.key) == ccs || lower(target.key).starts_with(S(ccs) + "\\"))) {
            need(current > 0 && current <= 999, "invalid CBS control set");
            auto digits = std::to_string(1000 + current).substr(1);
            target.key = "ControlSet" + digits + target.key.substr(ccs.size());
        }
    }
    // On these NT 10 images SYSTEM\DriverDatabase is mounted from the
    // separate DRIVERS hive. Never create driver state below the SYSTEM link.
    if (target.hive == "SYSTEM" &&
        (lower(target.key) == "driverdatabase" || lower(target.key).starts_with("driverdatabase\\")))
        target.hive = "DRIVERS";
    need(!target.key.empty() && !target.key.starts_with('\\') && !target.key.ends_with('\\') &&
             target.key.find("\\\\") == S::npos && target.key.find("$(") == S::npos,
         "invalid or unresolved CBS key");
    return target;
}
RegistryTarget machine_key_view(const S &path, unsigned control, const S &arch) {
    auto result = machine_key(path, control);
    if (arch == "arm64" || arch == "amd64" || arch == "neutral" || arch == "msil")
        return result;
    // arm64.x86 components run in the x86 guest view on ARM64 (Wow6432Node),
    // and pre-24H2 arm64.arm components run in the 32-bit ARM guest view
    // (WowAA32Node). Keep the architecture in the CSI identity, and apply the
    // matching Win32 WOW64 registry redirection rules here.
    const bool arm32 = arch == "arm64.arm" || arch == "arm";
    need(arch == "x86" || arch == "arm64.x86" || arch == "wow64" || arm32,
         "unsupported component registry view");
    if (result.hive != "SOFTWARE")
        return result;
    auto key = lower(result.key);
    auto under = [&](std::string_view prefix) {
        return key == prefix ||
               (key.size() > prefix.size() && key.starts_with(prefix) && key[prefix.size()] == '\\');
    };
    const char *wow_node = arm32 ? "WowAA32Node" : "Wow6432Node";
    if (arm32) {
        // An arm64.arm manifest may explicitly name either 32-bit view (e.g.
        // explorerframe shares HKCR\Wow6432Node\CLSID\{ceff45ee-...} with x86).
        // CSI leaves explicit WowAA32Node / Wow6432Node paths unnested.
        if (under("wowaa32node") || under("classes\\wowaa32node") ||
            under("wow6432node") || under("classes\\wow6432node"))
            return result;
    } else {
        // An x86 manifest may name the 32-bit view itself (explorerframe:
        // HKCR\Wow6432Node\CLSID\{...}). The redirector does not nest it again: the
        // base image has Classes\Wow6432Node\CLSID\{ceff45ee-...} and no
        // Classes\Wow6432Node\Wow6432Node.
        if (under("wow6432node") || under("classes\\wow6432node"))
            return result;
        // Microsoft documented win32/WinProg64/shared-registry-keys: HKCR is
        // shared except these COM subtrees. WowAA32Node is not input for x86.
        need(!under("wowaa32node") && !under("classes\\wowaa32node"),
             "explicit nested WOW64 registry view");
    }
    if (under("classes")) {
        for (auto p : {"classes\\clsid", "classes\\directshow", "classes\\interface",
                       "classes\\media type", "classes\\mediafoundation"})
            if (under(p)) {
                result.key.insert(7, S("\\") + wow_node);
                break;
            }
        return result;
    }
    static constexpr std::string_view shared[] = {
        "clients",
        "microsoft\\com3",
        "microsoft\\cryptography\\calais\\current",
        "microsoft\\cryptography\\calais\\readers",
        "microsoft\\cryptography\\services",
        "microsoft\\ctf\\systemshared",
        "microsoft\\ctf\\tip",
        "microsoft\\dfs",
        "microsoft\\driver signing",
        "microsoft\\enterprisecertificates",
        "microsoft\\eventsystem",
        "microsoft\\msmq",
        "microsoft\\non-driver signing",
        "microsoft\\notepad\\defaultfonts",
        "microsoft\\ole",
        "microsoft\\ras",
        "microsoft\\rpc",
        "microsoft\\shared tools\\msinfo",
        "microsoft\\systemcertificates",
        "microsoft\\termservlicensing",
        "microsoft\\transactionserver",
        "microsoft\\windows\\currentversion\\app paths",
        "microsoft\\windows\\currentversion\\control panel\\cursors\\schemes",
        "microsoft\\windows\\currentversion\\explorer\\autoplayhandlers",
        "microsoft\\windows\\currentversion\\explorer\\driveicons",
        "microsoft\\windows\\currentversion\\explorer\\kindmap",
        "microsoft\\windows\\currentversion\\group policy",
        "microsoft\\windows\\currentversion\\policies",
        "microsoft\\windows\\currentversion\\previewhandlers",
        "microsoft\\windows\\currentversion\\setup",
        "microsoft\\windows\\currentversion\\telephony\\locations",
        "microsoft\\windows nt\\currentversion\\console",
        "microsoft\\windows nt\\currentversion\\fontdpi",
        "microsoft\\windows nt\\currentversion\\fontlink",
        "microsoft\\windows nt\\currentversion\\fontmapper",
        "microsoft\\windows nt\\currentversion\\fonts",
        "microsoft\\windows nt\\currentversion\\fontsubstitutes",
        "microsoft\\windows nt\\currentversion\\gre_initialize",
        "microsoft\\windows nt\\currentversion\\image file execution options",
        "microsoft\\windows nt\\currentversion\\language pack",
        "microsoft\\windows nt\\currentversion\\networkcards",
        "microsoft\\windows nt\\currentversion\\perflib",
        "microsoft\\windows nt\\currentversion\\ports",
        "microsoft\\windows nt\\currentversion\\print",
        "microsoft\\windows nt\\currentversion\\profilelist",
        "microsoft\\windows nt\\currentversion\\time zones",
        "policies",
        "registeredapplications"};
    for (auto p : shared)
        if (under(p))
            return result;
    result.key = S(wow_node) + "\\" + result.key;
    return result;
}
S registry_value_name(const S &name, const std::map<S, S> &runtime) { return expand(name, runtime); }
bool in_driver_package(const std::optional<HiveValue> &image_path, const S &inf) {
    if (!image_path || (image_path->type != 1 && image_path->type != 2) || inf.empty())
        return false;
    // Both "\SystemRoot\System32\..." and "%SystemRoot%\System32\..." are in use.
    const S path = lower(reg_text(*image_path)), store = "\\system32\\driverstore\\filerepository\\";
    const auto at = path.find(store);
    if (at == S::npos)
        return false;
    const auto package = at + store.size(), end = path.find('\\', package);
    return end != S::npos && path.substr(package, end - package).starts_with(inf + "_");
}
std::vector<S> service_image_files(const std::optional<HiveValue> &image_path, uint32_t type, const S &service) {
    const bool driver = type & 3; // kernel or file system driver
    S path = image_path && (image_path->type == 1 || image_path->type == 2) ? reg_text(*image_path) : S{};
    if (path.empty())
        return driver ? std::vector<S>{"/Windows/System32/drivers/" + service + ".sys"} : std::vector<S>{};
    bool whole = driver; // no arguments follow
    if (path[0] == '"') {
        const auto end = path.find('"', 1);
        if (end == S::npos)
            return {};
        path = path.substr(1, end - 1);
        whole = true;
    }
    if (path.starts_with("\\??\\"))
        path.erase(0, 4);
    static const std::pair<S, S> roots[] = {{"\\systemroot\\", "C:\\Windows\\"},
                                            {"%systemroot%\\", "C:\\Windows\\"},
                                            {"%windir%\\", "C:\\Windows\\"},
                                            {"%systemdrive%\\", "C:\\"},
                                            {"%programfiles%\\", "C:\\Program Files\\"},
                                            {"%programfiles(x86)%\\", "C:\\Program Files (x86)\\"},
                                            {"%programdata%\\", "C:\\ProgramData\\"},
                                            {"system32\\", "C:\\Windows\\System32\\"},
                                            {"syswow64\\", "C:\\Windows\\SysWOW64\\"}};
    const S folded = lower(path);
    for (const auto &[from, to] : roots)
        if (folded.starts_with(from)) {
            path = to + path.substr(from.size());
            break;
        }
    if (path.find('%') != S::npos || !lower(path).starts_with("c:\\"))
        return {};
    path.erase(0, 2);
    std::replace(path.begin(), path.end(), '\\', '/');
    std::vector<S> files;
    auto add = [&](S file) {
        if (!driver && file.find('.', file.rfind('/')) == S::npos)
            file += ".exe";
        files.push_back(std::move(file));
    };
    // An unquoted command line: every part that ends at a space, shortest first.
    if (!whole)
        for (auto at = path.find(' '); at != S::npos; at = path.find(' ', at + 1))
            add(path.substr(0, at));
    add(path);
    return files;
}
HiveValue registry_data(const RegistryEntry &e, const std::map<S, S> &runtime) {
    need(e.hint.empty() || e.hint == "replace", "unsupported registry merge operation");
    if (e.type == "REG_SZ" || e.type == "REG_EXPAND_SZ")
        return {e.type == "REG_SZ" ? 1U : 2U, reg_utf16(expand(e.value, runtime))};
    // CSI encodes a QWORD either as eight literal bytes or as a 0x-prefixed
    // integer. Only the latter has to be converted to little endian.
    if (e.type == "REG_QWORD" && (e.value.starts_with("0x") || e.value.starts_with("0X"))) {
        auto digits = std::string_view(e.value).substr(2);
        uint64_t n = 0;
        auto [end, err] = std::from_chars(digits.data(), digits.data() + digits.size(), n, 16);
        need(!digits.empty() && digits.size() <= 16 && err == std::errc{} &&
                 end == digits.data() + digits.size(),
             "invalid CBS numeric QWORD");
        std::vector<uint8_t> bytes(8);
        for (unsigned i = 0; i < 8; ++i)
            bytes[i] = static_cast<uint8_t>(n >> (8 * i));
        return {11, std::move(bytes)};
    }
    // The PnP resource types are hex bytes like REG_BINARY (kernel-pnp 7019:
    // Arbiters and SystemResources requirement lists).
    if (e.type == "REG_RESOURCE_LIST" || e.type == "REG_FULL_RESOURCE_DESCRIPTOR" ||
        e.type == "REG_RESOURCE_REQUIREMENTS_LIST")
        return {e.type == "REG_RESOURCE_LIST" ? 8U : e.type == "REG_FULL_RESOURCE_DESCRIPTOR" ? 9U : 10U,
                binary(e.value)};
    if (e.type == "REG_BINARY" || e.type == "REG_NONE" || e.type == "REG_QWORD") {
        auto bytes = binary(e.value);
        need(e.type != "REG_QWORD" || bytes.size() == 8, "invalid CBS QWORD length");
        return {e.type == "REG_BINARY" ? 3U : e.type == "REG_NONE" ? 0U : 11U, std::move(bytes)};
    }
    if (e.type == "REG_DWORD") {
        std::string_view s = e.value;
        int base = 10;
        if (s.starts_with("0x") || s.starts_with("0X")) {
            s.remove_prefix(2);
            base = 16;
        }
        uint32_t v;
        auto [end, err] = std::from_chars(s.data(), s.data() + s.size(), v, base);
        need(!s.empty() && err == std::errc{} && end == s.data() + s.size(), "invalid CBS DWORD");
        return reg_dword(v);
    }
    if (e.type == "REG_MULTI_SZ") {
        auto s = expand(e.value, runtime);
        std::vector<uint8_t> bytes;
        // CSI also uses a bare identifier for a single string (e.g. msv1_0).
        // A TokenBroker ProviderIds singleton can also be an HTTPS origin.
        // Keep the literal URI in the hive; it is never a download request.
        constexpr std::string_view bare_chars =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-\\";
        auto token = std::string_view(s);
        // BackupRestore also stores unquoted %SystemRoot%-relative paths.
        // Keep the environment variable literal on disk; never expand it
        // on the build host or split it into multiple entries.
        constexpr std::string_view system_root = "%systemroot%\\";
        if (lower(s).starts_with(system_root))
            token.remove_prefix(system_root.size());
        if (lower(e.name) == "providerids" && token.starts_with("https://")) {
            const auto host = token.substr(8);
            if (!host.empty() && host.size() <= 253 && host.front() != '.' && host.back() != '.' &&
                host.find("..") == host.npos && host.find('.') != host.npos &&
                host.find_first_not_of(
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-") == host.npos)
                token = host;
        }
        if (!token.empty() && s.size() <= 256 && token.find_first_not_of(bare_chars) == token.npos) {
            bytes = reg_utf16(s);
            bytes.resize(bytes.size() + 2);
            return {7, std::move(bytes)};
        }
        // Without quotes the whole (expanded) value is one element, e.g. a
        // $(runtime.system32)\module.dll path.
        if (!s.empty() && s.front() != '"' && s.find('"') == S::npos && s.size() <= 32767 &&
            std::none_of(s.begin(), s.end(), [](unsigned char c) { return c < 32; })) {
            bytes = reg_utf16(s);
            bytes.resize(bytes.size() + 2);
            return {7, std::move(bytes)};
        }
        // CBS serializes a REG_MULTI_SZ as comma-separated quoted elements.
        for (size_t p = 0; p < s.size();) {
            need(s[p++] == '"', "unquoted CBS multi-string");
            S item;
            bool closed = false;
            while (p < s.size()) {
                if (s[p] != '"') {
                    item += s[p++];
                    continue;
                }
                if (++p < s.size() && s[p] == '"') {
                    ++p;
                    item += '"';
                    continue;
                }
                closed = true;
                break;
            }
            need(closed && !item.empty(), "invalid CBS multi-string element");
            auto part = reg_utf16(item);
            bytes.insert(bytes.end(), part.begin(), part.end());
            if (p == s.size())
                break;
            need(s[p++] == ',' && p < s.size(), "invalid CBS multi-string separator");
        }
        if (bytes.empty())
            bytes.resize(2);
        bytes.resize(bytes.size() + 2);
        return {7, std::move(bytes)};
    }
    throw std::runtime_error("unsupported CBS registry value type: " + e.type);
}

HiveValue driver_registry_data(const RegistryEntry &entry, const std::map<S, S> &runtime) {
    if (entry.type.starts_with("REG_"))
        return registry_data(entry, runtime);
    // The driver database uses native DWORD registry types for declarative
    // property encodings. Preserve that type, including empty flag values.
    need(entry.hint.empty() && entry.type.size() == 8, "unsupported driver registry operation");
    uint32_t type = 0;
    auto [p, e] = std::from_chars(entry.type.data(), entry.type.data() + 8, type, 16);
    need(e == std::errc{} && p == entry.type.data() + 8, "invalid DEVPROP registry type");
    auto bytes = binary(entry.value);
    need((type == 0x100000 || type == 0x200000)
             ? bytes.empty()
             : ((type >> 16) == 0xffff || (type >> 16) == 2 || (type >> 16) == 4),
         "unsupported driver registry type");
    return {type, std::move(bytes)};
}

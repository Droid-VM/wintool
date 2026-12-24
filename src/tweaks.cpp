// SPDX-License-Identifier: GPL-3.0-or-later
// Named switches over an offline image's registry: each one is read back from
// the values it stands for, and turning it off puts back Windows' own default.
#include "tweaks.hpp"
#include "disk.hpp"
#include "hive_edit.hpp"
#include "servicing_disk.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <system_error>
#include <unistd.h>

namespace {
using S = std::string;
using J = Json::Value;

void require(bool ok, const S &why) {
    if (!ok)
        throw std::runtime_error(why);
}
S lower(S s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c = char(c - 'A' + 'a');
    return s;
}

// Where a value lives. CURRENT is SYSTEM below Select\Current's control set;
// USERS is every profile's NTUSER.DAT, the default one included.
enum class Root { software, current, users };
struct Entry {
    Root root;
    const char *key, *name;
    HiveValue on;
    std::optional<HiveValue> off; // Windows' default; absent: the value is deleted
    bool service = false;         // only written to a service the image has
    bool counted = true;          // false: written, but Windows may put it back itself
    bool absent_is_on = false;    // without the value Windows does what `on` says
};
struct Tweak {
    const char *id, *group;
    std::vector<Entry> entries;
};

const HiveValue kOne = reg_dword(1), kZero = reg_dword(0);
Entry service(const char *key, uint32_t start) {
    return {Root::current, key, "Start", reg_dword(4), reg_dword(start), true};
}

constexpr const char *kTerminalServer = "Control\\Terminal Server";
constexpr const char *kRdpTcp = "Control\\Terminal Server\\WinStations\\RDP-Tcp";
constexpr const char *kTermService = "Services\\TermService";
constexpr const char *kFirewall = "Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
constexpr const char *kPolicyAu = "Policies\\Microsoft\\Windows\\WindowsUpdate\\AU";
constexpr const char *kDefender = "Policies\\Microsoft\\Windows Defender";
constexpr const char *kDefenderRealTime = "Policies\\Microsoft\\Windows Defender\\Real-Time Protection";
constexpr const char *kTsPolicy = "Policies\\Microsoft\\Windows NT\\Terminal Services";

// The first time somebody logs on, Explorer writes its default for each effect
// this mark is missing for, over what the default profile holds. Taking the
// mark away makes it write the defaults again. Every used profile has the
// marks, so they say nothing about the state.
#define EFFECT(name) "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects\\" name
Entry effect_applied(const char *key) {
    return {Root::users, key, "DefaultApplied", kOne, {}, false, false};
}

const std::vector<Tweak> &tweaks() {
    static const std::vector<Tweak> table{
        {"device-encryption-off", "storage",
         {{Root::current, "Control\\BitLocker", "PreventDeviceEncryption", kOne, {}}}},
        {"hibernation-off", "storage",
         {{Root::current, "Control\\Power", "HibernateEnabled", kZero, {}},
          {Root::current, "Control\\Session Manager\\Power", "HiberbootEnabled", kZero, kOne}}},
        {"utc-clock", "system",
         {{Root::current, "Control\\TimeZoneInformation", "RealTimeIsUniversal", kOne, {}}}},
        {"windows-update-off", "updates",
         {{Root::software, kPolicyAu, "NoAutoUpdate", kOne, {}},
          {Root::software, kPolicyAu, "AUOptions", reg_dword(2), {}}}},
        {"windows-update-services-off", "updates",
         {service("Services\\wuauserv", 3), service("Services\\UsoSvc", 2), service("Services\\WaaSMedicSvc", 3)}},
        {"defender-off", "security",
         {{Root::software, kDefender, "DisableAntiSpyware", kOne, {}},
          {Root::software, kDefenderRealTime, "DisableRealtimeMonitoring", kOne, {}},
          {Root::software, kDefenderRealTime, "DisableBehaviorMonitoring", kOne, {}},
          {Root::software, kDefenderRealTime, "DisableOnAccessProtection", kOne, {}},
          // Defender turns its own protection back on, so this is no sign of the state.
          {Root::software, "Microsoft\\Windows Defender\\Features", "TamperProtection", kZero, {}, false, false}}},
        {"uac-off", "security",
         {{Root::software, "Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA", kZero, kOne}}},
        {"smartscreen-off", "security",
         {{Root::software, "Policies\\Microsoft\\Windows\\System", "EnableSmartScreen", kZero, {}}}},
        // VisualFXSetting is what the settings page shows; the mask and the other
        // values are what the desktop obeys. Font smoothing stays on.
        {"visual-effects-off", "performance",
         {{Root::users, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects", "VisualFXSetting",
           reg_dword(2), {}},
          {Root::users, "Control Panel\\Desktop", "UserPreferencesMask", HiveValue{3, {0x90, 0x12, 0x03, 0x80, 0x10, 0, 0, 0}},
           {}},
          {Root::users, "Control Panel\\Desktop\\WindowMetrics", "MinAnimate", reg_string("0"), {}},
          {Root::users, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced", "TaskbarAnimations", kZero,
           {}},
          {Root::users, "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", "EnableTransparency",
           kZero, kOne},
          effect_applied(EFFECT("AnimateMinMax")), effect_applied(EFFECT("ComboBoxAnimation")),
          effect_applied(EFFECT("ControlAnimations")), effect_applied(EFFECT("CursorShadow")),
          effect_applied(EFFECT("DropShadow")), effect_applied(EFFECT("ListBoxSmoothScrolling")),
          effect_applied(EFFECT("MenuAnimation")), effect_applied(EFFECT("SelectionFade")),
          effect_applied(EFFECT("TaskbarAnimations")), effect_applied(EFFECT("TooltipAnimation"))}},
        {"sysmain-off", "performance", {service("Services\\SysMain", 2)}},
        {"search-index-off", "performance", {service("Services\\WSearch", 2)}},
        {"telemetry-off", "performance",
         {{Root::software, "Policies\\Microsoft\\Windows\\DataCollection", "AllowTelemetry", kZero, {}}}},
        // The state of `rdp` also covers its firewall rule: see rdp_state().
        {"rdp", "remote",
         {{Root::current, kTerminalServer, "fDenyTSConnections", kZero, kOne},
          {Root::current, kTermService, "Start", reg_dword(2), reg_dword(3), true}}},
        // Anyone who reaches the port may see the logon screen, and accounts
        // without a password may log on over the network.
        {"rdp-allow-no-password", "remote",
         {{Root::current, kRdpTcp, "UserAuthentication", kZero, kOne, false, true, true},
          {Root::current, "Control\\Lsa", "LimitBlankPasswordUse", kZero, kOne}}},
        {"remoteapp-any-program", "remote",
         {{Root::software, "Microsoft\\Windows NT\\CurrentVersion\\Terminal Server\\TSAppAllowList",
           "fDisabledAllowList", kOne, kZero},
          {Root::software, kTsPolicy, "fAllowUnlistedRemotePrograms", kOne, {}}}},
        {"rdp-gpu", "remote", {{Root::software, kTsPolicy, "bEnumerateHWBeforeSW", kOne, {}}}},
    };
    return table;
}
const std::vector<std::pair<const char *, std::vector<const char *>>> kPresets{
    {"mobile",
     {"device-encryption-off", "hibernation-off", "utc-clock", "visual-effects-off", "sysmain-off", "search-index-off",
      "telemetry-off"}},
    {"quiet", {"windows-update-off", "defender-off", "device-encryption-off"}},
    {"rdp", {"rdp"}},
};

std::optional<uint64_t> number(const std::optional<HiveValue> &v) {
    if (!v || !((v->type == 4 && v->bytes.size() == 4) || (v->type == 11 && v->bytes.size() == 8)))
        return std::nullopt;
    uint64_t n = 0;
    for (size_t i = v->bytes.size(); i--;)
        n = n << 8 | v->bytes[i];
    return n;
}
bool same(const std::optional<HiveValue> &have, const HiveValue &want) {
    if (!have)
        return false;
    if (const auto a = number(have), b = number(want); a && b) // a QWORD does as well as a DWORD
        return *a == *b;
    return *have == want;
}
bool is_on(const Entry &e, const std::optional<HiveValue> &have) {
    return have ? same(have, e.on) : e.absent_is_on;
}
// The hives of one image, opened once and written back together.
class Hives {
    ServicingDisk &image;
    struct Open {
        std::vector<uint8_t> before;
        HiveEdit edit;
        explicit Open(std::vector<uint8_t> bytes) : before(std::move(bytes)), edit(before) {}
    };
    std::map<S, std::unique_ptr<Open>> open;

  public:
    std::vector<S> profiles; // hive names of the user profiles
    explicit Hives(ServicingDisk &image) : image(image) {
        profiles = image.user_profile_hives();
    }
    HiveEdit &operator[](const S &name) {
        auto &slot = open[name];
        if (!slot)
            slot = std::make_unique<Open>(image.hive(name));
        return slot->edit;
    }
    S control_set() {
        const auto n = number((*this)["SYSTEM"].read("Select", "Current"));
        require(n && *n >= 1 && *n <= 999, "image has no current control set");
        char cs[24];
        std::snprintf(cs, sizeof cs, "ControlSet%03u", unsigned(*n));
        return cs;
    }
    // Every hive is finished before the first is written, and a failed write
    // puts back the ones before it: the switches change together or not at all.
    std::vector<S> commit() {
        std::vector<std::pair<S, std::vector<uint8_t>>> after;
        for (auto &[name, h] : open)
            if (h->edit.changed())
                after.emplace_back(name, h->edit.finish());
        std::vector<S> written;
        try {
            for (const auto &[name, bytes] : after) {
                image.replace_hive(name, open.at(name)->before, bytes);
                written.push_back(name);
            }
        } catch (const std::exception &e) {
            S why = e.what();
            for (size_t i = written.size(); i--;)
                try {
                    image.replace_hive(written[i], after[i].second, open.at(written[i])->before);
                } catch (const std::exception &undo) {
                    why += "; cannot restore " + written[i] + ": " + undo.what();
                }
            throw std::runtime_error(why);
        }
        return written;
    }
};
struct Place {
    S hive, key;
};
std::vector<Place> places(Hives &hives, const S &cs, const Entry &e) {
    if (e.root == Root::software)
        return {{"SOFTWARE", e.key}};
    if (e.root == Root::current)
        return {{"SYSTEM", cs + "\\" + e.key}};
    std::vector<Place> out;
    for (const auto &p : hives.profiles)
        out.push_back({p, e.key});
    return out;
}
std::optional<HiveValue> read(const HiveEdit &h, const S &key, const S &name) {
    return h.has_key(key) ? h.read(key, name) : std::nullopt;
}

// Our own rules, next to the "Remote Desktop" group Windows ships disabled:
// offline servicing requires those to be exactly as their component declares.
constexpr const char *kRuleTcp = "DroidVM-RemoteDesktop-In-TCP", *kRuleUdp = "DroidVM-RemoteDesktop-In-UDP";
S rdp_rule(bool tcp, uint64_t port) {
    return "v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=" + S(tcp ? "6" : "17") + "|LPort=" + std::to_string(port) +
           "|App=%SystemRoot%\\system32\\svchost.exe|Svc=termservice|Name=Remote Desktop (DroidVM " +
           (tcp ? "TCP" : "UDP") + "-In)|";
}
uint64_t rdp_port(Hives &hives, const S &cs) {
    const auto n = number(read(hives["SYSTEM"], cs + "\\" + kRdpTcp, "PortNumber"));
    return n && *n >= 1 && *n <= 65535 ? *n : 3389;
}
bool firewall_open(Hives &hives, const S &cs) {
    auto &h = hives["SYSTEM"];
    const auto key = cs + "\\" + kFirewall;
    if (!h.has_key(key))
        return false;
    const auto port = "|lport=" + std::to_string(rdp_port(hives, cs)) + "|";
    for (const auto &name : h.values(key)) {
        const auto v = h.read(key, name);
        if (!v || v->type != 1)
            continue;
        const auto rule = lower(reg_text(*v));
        if (rule.find("|action=allow|") != S::npos && rule.find("|active=true|") != S::npos &&
            rule.find("|dir=in|") != S::npos && rule.find("|protocol=6|") != S::npos && rule.find(port) != S::npos)
            return true;
    }
    return false;
}
void set_firewall(Hives &hives, const S &cs, bool on) {
    auto &h = hives["SYSTEM"];
    const auto key = cs + "\\" + kFirewall;
    require(!on || h.has_key(key), "image has no firewall policy: " + key);
    const auto port = rdp_port(hives, cs);
    for (const bool tcp : {true, false}) {
        const char *name = tcp ? kRuleTcp : kRuleUdp;
        const auto had = read(h, key, name);
        const auto rule = reg_string(rdp_rule(tcp, port));
        if (on && (!had || *had != rule))
            h.set(key, name, rule);
        else if (!on && had)
            h.retire_value(key, name, true);
    }
}

struct State {
    const char *name = "off"; // on, off, partial or unavailable
    J values{Json::arrayValue};
};
J plain(const std::optional<HiveValue> &v) {
    if (!v)
        return {};
    if (const auto n = number(v))
        return Json::UInt64(*n);
    if (v->type == 1 || v->type == 2)
        return reg_text(*v);
    S hex;
    for (const auto c : v->bytes) {
        hex += "0123456789abcdef"[c >> 4];
        hex += "0123456789abcdef"[c & 15];
    }
    return hex;
}
State state(Hives &hives, const S &cs, const Tweak &t) {
    size_t on = 0, off = 0;
    State out;
    for (const auto &e : t.entries)
        for (const auto &p : places(hives, cs, e)) {
            auto &h = hives[p.hive];
            if (e.service && !h.has_key(p.key))
                continue;
            const auto have = read(h, p.key, e.name);
            const bool set = is_on(e, have);
            J row;
            row["hive"] = p.hive;
            row["key"] = p.key;
            row["name"] = e.name;
            row["current"] = plain(have);
            row["on"] = set;
            out.values.append(std::move(row));
            if (e.counted)
                ++(set ? on : off);
        }
    out.name = !on && !off ? "unavailable" : !off ? "on" : !on ? "off" : "partial";
    if (S(t.id) == "rdp") {
        // Windows' own setting leaves the service on demand; only disabled stops it.
        auto &h = hives["SYSTEM"];
        const auto service = cs + "\\" + kTermService;
        const bool accepts = number(read(h, cs + "\\" + kTerminalServer, "fDenyTSConnections")) == 0;
        const bool open = firewall_open(hives, cs);
        J row;
        row["hive"] = "SYSTEM";
        row["key"] = cs + "\\" + kFirewall;
        row["name"] = kRuleTcp;
        row["current"] = open ? "allowed" : "blocked";
        row["on"] = open;
        out.values.append(std::move(row));
        out.name = !h.has_key(service) ? "unavailable"
                   : !accepts          ? "off"
                   : open && number(read(h, service, "Start")) != 4 ? "on"
                                                                    : "partial";
    }
    return out;
}
void apply(Hives &hives, const S &cs, const Tweak &t, bool on) {
    size_t reached = 0;
    for (const auto &e : t.entries)
        for (const auto &p : places(hives, cs, e)) {
            auto &h = hives[p.hive];
            if (e.service && !h.has_key(p.key))
                continue;
            ++reached;
            const auto have = read(h, p.key, e.name);
            if (on) {
                if (!same(have, e.on))
                    h.set(p.key, e.name, e.on);
            } else if (is_on(e, have)) { // any other value stays as somebody set it
                if (e.off)
                    h.set(p.key, e.name, *e.off);
                else
                    h.retire_value(p.key, e.name, true);
            }
        }
    require(reached, S("the image has nothing this switch changes: ") + t.id);
    if (S(t.id) == "rdp")
        set_firewall(hives, cs, on);
}

J report(ServicingDisk &image, Hives &hives) {
    const auto cs = hives.control_set();
    J out;
    out["tweaks"] = J(Json::arrayValue);
    for (const auto &t : tweaks()) {
        auto s = state(hives, cs, t);
        J row;
        row["id"] = t.id;
        row["group"] = t.group;
        row["state"] = s.name;
        row["values"] = std::move(s.values);
        out["tweaks"].append(std::move(row));
    }
    out["presets"] = J(Json::arrayValue);
    for (const auto &[id, ids] : kPresets) {
        J row;
        row["id"] = id;
        for (const auto *tweak : ids)
            row["tweaks"].append(tweak);
        out["presets"].append(std::move(row));
    }
    const auto edition = read(hives["SOFTWARE"], "Microsoft\\Windows NT\\CurrentVersion", "EditionID");
    out["edition"] = edition ? reg_text(*edition) : S();
    // The Home editions have no Remote Desktop host.
    out["rdp_host"] = !lower(out["edition"].asString()).starts_with("core");
    out["rdp_port"] = Json::UInt64(rdp_port(hives, cs));
    out["user_profiles"] = Json::UInt64(
        std::ranges::count_if(hives.profiles, [](const S &p) { return p != "NTUSER"; })); // without the default one
    out["hiberfil_bytes"] = Json::UInt64(image.hibernation_file_size());
    return out;
}
struct File {
    int fd;
    File(const S &path, int flags) : fd(open(path.c_str(), flags | O_CLOEXEC | O_NONBLOCK)) {
        if (fd < 0)
            throw std::system_error(errno, std::generic_category(), "open " + path);
    }
    ~File() {
        close(fd);
    }
    File(const File &) = delete;
};
} // namespace

J image_tweak_presets(const std::vector<S> &a) {
    require(a.size() == 1, "usage: wintool image tweak-presets");
    J out;
    out["presets"] = J(Json::arrayValue);
    for (const auto &[id, ids] : kPresets) {
        J row;
        row["id"] = id;
        row["tweaks"] = J(Json::arrayValue);
        for (const auto *tweak : ids)
            row["tweaks"].append(tweak);
        out["presets"].append(std::move(row));
    }
    return out;
}
J image_get_tweaks(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image get-tweaks DISK");
    File disk(a[1], O_RDONLY);
    ServicingDisk image(disk.fd);
    Hives hives(image);
    return report(image, hives);
}
J image_set_tweaks(const std::vector<S> &a) {
    const S usage = "usage: wintool image set-tweaks DISK [--delete-hiberfil] ID=on|off ...";
    require(a.size() >= 3, usage);
    std::map<S, bool> wanted;
    bool delete_hiberfil = false;
    for (size_t i = 2; i < a.size(); ++i) {
        if (a[i] == "--delete-hiberfil") {
            delete_hiberfil = true;
            continue;
        }
        const auto eq = a[i].find('=');
        const auto id = a[i].substr(0, eq), value = eq == S::npos ? S() : a[i].substr(eq + 1);
        require(value == "on" || value == "off", usage);
        require(std::ranges::any_of(tweaks(), [&](const Tweak &t) { return id == t.id; }), "unknown tweak: " + id);
        require(wanted.emplace(id, value == "on").second, "tweak given twice: " + id);
    }
    // Remote Desktop is opened with Network Level Authentication and without blank
    // passwords unless the caller says otherwise in the same breath.
    if (wanted.contains("rdp") && wanted.at("rdp"))
        wanted.try_emplace("rdp-allow-no-password", false);

    File disk(a[1], O_RDWR);
    auto raw = open_writable_disk(disk.fd);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    J out;
    {
        Hives hives(image);
        const auto cs = hives.control_set();
        for (const auto &t : tweaks())
            if (auto it = wanted.find(t.id); it != wanted.end())
                apply(hives, cs, t, it->second);
        out["hives_written"] = J(Json::arrayValue);
        for (const auto &name : hives.commit())
            out["hives_written"].append(name);
    }
    // A disk whose hibernation file holds a session is refused before this.
    const auto freed = delete_hiberfil ? image.hibernation_file_size() : 0;
    if (freed)
        image.remove_hibernation_file();
    raw->sync();
    Hives now(image);
    auto current = report(image, now);
    for (const auto &name : current.getMemberNames())
        out[name] = current[name];
    out["hiberfil_deleted_bytes"] = Json::UInt64(freed);
    out["changed"] = !out["hives_written"].empty() || freed != 0;
    return out;
}

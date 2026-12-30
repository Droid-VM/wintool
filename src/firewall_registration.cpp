#include "firewall_registration.hpp"
#include <algorithm>
#include <charconv>
#include <set>
#include <stdexcept>

namespace {
using S = std::string;
bool tag(xmlNode *n, const char *name) {
    return n && n->ns && xmlStrEqual(n->ns->href, BAD_CAST "urn:schemas-microsoft-com:asm.v3") &&
           xmlStrEqual(n->name, BAD_CAST name);
}
S fold(S s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
    return s;
}
S value(xmlNode *n, const xmlChar *name) {
    xmlChar *s = xmlGetNoNsProp(n, name);
    if (!s)
        return {};
    S v(reinterpret_cast<const char *>(s));
    xmlFree(s);
    return v;
}
bool identifier(const S &s) {
    return !s.empty() && s.size() <= 255 &&
           s.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") ==
               S::npos;
}
bool port(const S &s) {
    unsigned n = 0;
    auto [end, err] = std::from_chars(s.data(), s.data() + s.size(), n);
    return err == std::errc{} && end == s.data() + s.size() && n && n <= 65535 && std::to_string(n) == s;
}
} // namespace
bool read_firewall_rule(xmlNode *n, FirewallRegistration &out) {
    if (!tag(n, "firewallRule") || xmlChildElementCount(n) || out.rules.size() >= 256)
        return false;
    static const std::set<S> supported{"action",   "active",       "binary", "desc",  "dir",
                                       "edge",     "edgedefer",    "group",  "internalname",
                                       "lport",    "name",         "profile", "protocol",
                                       "ra4",      "ra6",          "rport",  "svc",  "ttk",   "luauth",
                                       "icmp4",    "icmp6"};
    std::map<S, S> fields;
    for (auto a = n->properties; a; a = a->next) {
        auto key = fold(reinterpret_cast<const char *>(a->name)), v = value(n, a->name);
        if (a->ns || !supported.contains(key) || v.empty() || v.size() > 4096 ||
            v.find_first_of("|\r\n") != S::npos || !fields.emplace(key, v).second)
            return false;
    }
    // A rule can ship disabled (Active=FALSE); the stored string records that.
    const auto active = fold(fields["active"]);
    // The direction is stored as In/Out whatever its declared case (DeliveryOptimization: dir="in").
    if (fold(fields["dir"]) == "in")
        fields["dir"] = "In";
    else if (fold(fields["dir"]) == "out")
        fields["dir"] = "Out";
    if (!identifier(fields["internalname"]) || fold(fields["action"]) != "allow" ||
        (active != "true" && active != "false") || (fields["dir"] != "In" && fields["dir"] != "Out") ||
        fields["name"].empty() || fields["desc"].empty() || fields["group"].empty())
        return false;
    auto proto = fold(fields["protocol"]);
    if (proto == "tcp")
        proto = "6";
    if (proto == "udp")
        proto = "17";
    // ICMPv4 and ICMPv6 are stored by number and carry no ports (vm-monitoring-icmpv4
    // and -icmpv6 in the base image: Protocol=1, Protocol=58).
    const bool icmp = proto == "1" || proto == "58";
    if ((proto != "6" && proto != "17" && !icmp) || (icmp && (fields.contains("lport") || fields.contains("rport"))))
        return false;
    S encoded = "v2.33|Action=Allow|Active=" + S(active == "true" ? "TRUE" : "FALSE") + "|Dir=" + fields["dir"] +
                "|Protocol=" + proto + "|";
    auto add = [&](const S &k, const S &v) { encoded += k + "=" + v + "|"; };
    auto split = [&](const char *k, auto item) {
        if (!fields.contains(k))
            return true;
        std::set<S> seen;
        const auto &list = fields.at(k);
        for (size_t pos = 0;;) {
            auto end = list.find(',', pos);
            auto v = list.substr(pos, end - pos);
            // Lists may separate items with ", " ("Domain, Private, Public").
            while (!v.empty() && v.front() == ' ')
                v.erase(0, 1);
            while (!v.empty() && v.back() == ' ')
                v.pop_back();
            if (!seen.insert(v).second || seen.size() > 128 || !item(v))
                return false;
            if (end == S::npos)
                return true;
            pos = end + 1;
        }
    };
    // All three profiles mean "any profile": no Profile= entry is stored
    // (FPSSMBD-iWARP-In-TCP in the base image).
    std::vector<S> profiles;
    if (!split("profile", [&](const S &v) {
            if (v != "Domain" && v != "Private" && v != "Public")
                return false;
            profiles.push_back(v);
            return true;
        }))
        return false;
    if (profiles.size() != 3)
        for (const auto &v : profiles)
            add("Profile", v);
    for (auto k : {"LPort", "RPort"})
        if (!split(fold(k).c_str(), [&](const S &v) {
                if (v == "Ply2Disc" && S(k) == "LPort")
                    add("LPort2_20", v);
                // Port keywords are stored in canonical spelling (wininitext
                // declares "RPC" and "rpc-epmap").
                else if (fold(v) == "rpc")
                    add(k, "RPC");
                else if (fold(v) == "rpc-epmap")
                    add(k, "RPC-EPMap");
                else if (port(v))
                    add(k, v);
                // A port range is stored as a version 2.10 field
                // (deviceenroller: LPort2_10=49152-65535).
                else if (auto dash = v.find('-'); dash != S::npos && port(v.substr(0, dash)) &&
                                                  port(v.substr(dash + 1)) &&
                                                  std::stoul(v.substr(0, dash)) < std::stoul(v.substr(dash + 1)))
                    add(S(k) + "2_10", v);
                else
                    return false;
                return true;
            }))
            return false;
    // An ICMP type and code ("8:*", "128:*") follow the ports, as in the base
    // image's FPS-ICMP4-ERQ-In: ...|Profile=Public|ICMP4=8:*|RA4=LocalSubnet|.
    for (auto [k, number] : {std::pair{"ICMP4", "1"}, std::pair{"ICMP6", "58"}})
        if (fields.contains(fold(k))) {
            const auto &v = fields.at(fold(k));
            auto colon = v.find(':');
            auto digits = [](const S &s) {
                return !s.empty() && s.size() <= 3 && s.find_first_not_of("0123456789") == S::npos &&
                       std::stoul(s) <= 255;
            };
            if (proto != number || colon == S::npos || !digits(v.substr(0, colon)) ||
                (v.substr(colon + 1) != "*" && !digits(v.substr(colon + 1))))
                return false;
            add(k, v);
        }
    for (auto k : {"RA4", "RA6"})
        if (fields.contains(fold(k))) {
            auto v = fields.at(fold(k));
            if (fold(v) == "localsubnet") // stored in canonical case (wlansvc declares "localsubnet")
                add(k, "LocalSubnet");
            else if (v == "Ply2Renders")
                add(S(k) + "2", v);
            else
                return false;
        }
    auto binary = fields["binary"], module = fold(binary);
    constexpr std::string_view sys = "%systemroot%\\system32\\";
    // Program Files binaries (wmplayer.exe) keep their declared spelling in App=.
    auto program_files = [](const S &m) {
        S rest;
        for (std::string_view root : {"%programfiles%\\", "%programfiles(x86)%\\"})
            if (m.starts_with(root))
                rest = m.substr(root.size());
        if (rest.empty() || !rest.ends_with(".exe") || rest.size() > 260)
            return false;
        for (size_t p = 0; p < rest.size();) {
            auto q = std::min(rest.find('\\', p), rest.size());
            auto seg = rest.substr(p, q - p);
            if (seg.empty() || seg == "." || seg == ".." || seg.front() == ' ' || seg.back() == ' ' ||
                seg.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789 -_.()") != S::npos)
                return false;
            p = q + 1;
        }
        return true;
    };
    // A System32 binary may sit in a subdirectory (OpenSSH-Server: %SystemRoot%\system32\OpenSSH\sshd.exe).
    auto system32 = [&](const S &m) {
        if (!m.starts_with(sys) || !m.ends_with(".exe"))
            return false;
        auto rest = m.substr(sys.size());
        unsigned depth = 0;
        for (size_t p = 0; p <= rest.size();) {
            auto q = std::min(rest.find('\\', p), rest.size());
            auto seg = rest.substr(p, q - p);
            if (!identifier(seg) || seg == "." || seg == ".." || ++depth > 4)
                return false;
            p = q + 1;
        }
        return true;
    };
    if (binary != "System" && !system32(module) && !program_files(module))
        return false;
    add("App", binary);
    if (fields.contains("svc")) {
        if (!identifier(fields.at("svc")))
            return false;
        add("Svc", fields.at("svc"));
    }
    add("Name", fields["name"]);
    add("Desc", fields["desc"]);
    // The local user authorization list (an SDDL) follows Desc verbatim.
    if (fields.contains("luauth")) {
        const auto &sddl = fields.at("luauth");
        if (sddl.size() > 1024 || !(sddl.starts_with("O:") || sddl.starts_with("D:")))
            return false;
        add("LUAuth", sddl);
    }
    add("EmbedCtxt", fields["group"]);
    // Edge traversal follows the group: "Edge=TRUE|" and, for edgedefer="App"
    // (PNRP), "Defer=App|". edgedefer="None" stores nothing (DeliveryOptimization).
    if (fields.contains("edge")) {
        auto edge = fold(fields.at("edge"));
        if (edge != "true" && edge != "false")
            return false;
        if (edge == "true")
            add("Edge", "TRUE");
    }
    if (fields.contains("edgedefer")) {
        const auto &defer = fields.at("edgedefer");
        if (defer == "App" || defer == "User")
            add("Defer", defer);
        else if (defer != "None")
            return false;
    }
    // A trust tuple keyword is stored under the field version that introduced
    // it, as every rule of the base image shows.
    if (fields.contains("ttk")) {
        static const std::map<S, S> versions{{"ProxSharing", "TTK"},       {"WFDPrint", "TTK2_22"},
                                             {"WFDDisplay", "TTK2_22"},    {"WFDKmDriver", "TTK2_27"},
                                             {"UPnP", "TTK2_27"},          {"WFDCDPSvc", "TTK2_28"}};
        auto version = versions.find(fields.at("ttk"));
        if (version == versions.end())
            return false;
        add(version->second, fields.at("ttk"));
    }
    out.names[fold(fields["internalname"])] = fields["internalname"];
    return out.rules.emplace(fold(fields["internalname"]), std::move(encoded)).second;
}
bool read_http_reservation(xmlNode *n, FirewallRegistration &out) {
    if (!tag(n, "HTTPAI") || n->properties || xmlChildElementCount(n) != 1 ||
        !out.authenticated_execute_url.empty())
        return false;
    auto row = xmlFirstElementChild(n);
    if (!tag(row, "AddUrl") || xmlChildElementCount(row))
        return false;
    unsigned count = 0;
    for (auto a = row->properties; a; a = a->next)
        if (a->ns || ++count > 2)
            return false;
    auto url = value(row, BAD_CAST "url");
    const S prefix = "http://+:";
    if (count != 2 || value(row, BAD_CAST "sddl") != "D:(A;;GX;;;AU)" || !url.starts_with(prefix) ||
        !url.ends_with('/'))
        return false;
    auto slash = url.find('/', prefix.size());
    if (slash == S::npos || !port(url.substr(prefix.size(), slash - prefix.size())) ||
        !identifier(url.substr(slash + 1, url.size() - slash - 2)))
        return false;
    out.authenticated_execute_url = url;
    return true;
}
namespace {
S firewall_schema_prefix(const HiveEdit &sys, const S &control) {
    const S policy = control + "\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
    const S defaults = control + "\\Services\\SharedAccess\\Defaults\\FirewallPolicy\\FirewallRules";
    for (const auto &key : {policy, defaults}) {
        if (!sys.has_key(key))
            continue;
        S found;
        for (const auto &name : sys.values(key)) {
            auto v = sys.read(key, name);
            if (!v || v->type != 1 || v->bytes.size() < 14 || (v->bytes.size() % 2))
                continue;
            // Read ASCII prefix up to first '|' (e.g. "v2.31|" or "v2.33|").
            S p;
            for (size_t i = 0; i + 2 <= v->bytes.size() && p.size() < 12; i += 2) {
                if (v->bytes[i + 1] != 0 || v->bytes[i] == 0)
                    break;
                p += char(v->bytes[i]);
                if (p.back() == '|')
                    break;
            }
            if (p.size() >= 6 && p.starts_with("v2.") && p.back() == '|') {
                bool digits = true;
                for (size_t i = 3; i + 1 < p.size(); ++i)
                    if (p[i] < '0' || p[i] > '9')
                        digits = false;
                if (digits) {
                    if (found.empty())
                        found = p;
                    else if (found != p)
                        throw std::runtime_error("mixed firewall rule schema versions in hive: " + found + " vs " + p);
                }
            }
        }
        if (!found.empty())
            return found;
    }
    return "v2.33|";
}
S with_firewall_version(const S &encoded, const S &prefix) {
    if (encoded.starts_with("v2.33|") && prefix != "v2.33|")
        return prefix + encoded.substr(6);
    return encoded;
}
} // namespace
void verify_firewall_registration(const HiveEdit &sys, const S &control, const FirewallRegistration &r) {
    const auto base = control + "\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
    const auto prefix = firewall_schema_prefix(sys, control);
    for (const auto &[id, expected] : r.rules)
        if (sys.read(base, id) != reg_string(with_firewall_version(expected, prefix)))
            throw std::runtime_error("installed firewall policy differs from signed declaration: " + id);
    if (!r.authenticated_execute_url.empty()) {
        // Self-relative SD: one allow ACE granting GENERIC_EXECUTE only to
        // Authenticated Users, with no owner, group or SACL.
        const HiveValue expected{3, {1,  0, 4, 128, 0, 0, 0,  0, 0, 0, 0, 0, 0,  0, 0,  0,
                                     20, 0, 0, 0,   2, 0, 28, 0, 1, 0, 0, 0, 0,  0, 20, 0,
                                     0,  0, 0, 32,  1, 1, 0,  0, 0, 0, 0, 5, 11, 0, 0,  0}};
        if (sys.read(control + "\\Services\\HTTP\\Parameters\\UrlAclInfo",
                     r.authenticated_execute_url) != expected)
            throw std::runtime_error("installed HTTP URL reservation differs from signed grant: " +
                                     r.authenticated_execute_url);
    }
}
void register_declared_firewall_rules(HiveEdit &sys, const S &control, const FirewallRegistration &r) {
    if (!r.authenticated_execute_url.empty())
        throw std::runtime_error("new HTTP URL reservation: " + r.authenticated_execute_url);
    if (r.rules.size() > 64)
        throw std::runtime_error("excessive firewall rules in one component");
    const S policy = control + "\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
    const S defaults = control + "\\Services\\SharedAccess\\Defaults\\FirewallPolicy\\FirewallRules";
    const auto prefix = firewall_schema_prefix(sys, control);
    for (const auto &[id, raw_encoded] : r.rules) {
        const auto encoded = with_firewall_version(raw_encoded, prefix);
        const auto &name = r.names.at(id);
        for (const auto &key : {policy, defaults}) {
            if (!sys.has_key(key))
                throw std::runtime_error("image has no firewall policy: " + key);
            auto old = sys.read(key, name);
            if (old && *old != reg_string(encoded))
                throw std::runtime_error("firewall rule already registered differently: " + id);
            if (!old)
                sys.set(key, name, reg_string(encoded));
        }
    }
}
void update_disabled_firewall_rules(HiveEdit &sys, const S &control, const FirewallRegistration &prior,
                                    const FirewallRegistration &updated) {
    // An update that only adds or drops rules shipped disabled (FPS 3624: the
    // SpoolWorker rules) opens no port. The firewall installer writes each to
    // the policy and to the defaults that "restore defaults" copies back.
    if (prior.authenticated_execute_url != updated.authenticated_execute_url)
        throw std::runtime_error("changed HTTP reservation");
    for (const auto &[id, encoded] : prior.rules) {
        auto now = updated.rules.find(id);
        if (now != updated.rules.end() && now->second != encoded)
            throw std::runtime_error("firewall rule changed from its signed predecessor: " + id);
    }
    verify_firewall_registration(sys, control, prior);
    const auto prefix = firewall_schema_prefix(sys, control);
    const S defaults = control + "\\Services\\SharedAccess\\Defaults\\FirewallPolicy\\FirewallRules";
    for (const auto &[id, encoded] : prior.rules)
        if (sys.read(defaults, id) != reg_string(with_firewall_version(encoded, prefix)))
            throw std::runtime_error("default firewall policy differs from signed declaration: " + id);
    const S policy = control + "\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
    // A disabled rule the update drops (RemoteDesktop 7705: RemoteDesktop-In-TCP-WS)
    // goes from both copies. An enabled one stays in both: WLANSvc 9974 for x64
    // drops its ASP-CP and WiFiDirect-KM-Driver rules, and an online x64 26100
    // store at 9974 keeps all six, active, in the policy and its defaults (and has
    // no RemoteDesktop-In-TCP-WS).
    for (const auto &[id, encoded] : prior.rules)
        if (!updated.rules.contains(id) && encoded.find("|Active=FALSE|") != S::npos)
            for (const auto &key : {policy, defaults})
                if (!sys.retire_value(key, prior.names.at(id), true))
                    throw std::runtime_error("removed firewall rule is not registered: " + id);
    size_t added = 0;
    for (const auto &[id, raw_encoded] : updated.rules) {
        if (prior.rules.contains(id))
            continue;
        // An enabled one too: Edge-WebView 10248 (KB5143899) adds
        // EdgeWebView2-MDNS-In-UDP with Active=TRUE, and DISM's x64 SYSTEM hive
        // has it so in the policy and the defaults.
        if (++added > 64)
            throw std::runtime_error("excessive new firewall rules: " + id);
        const auto encoded = with_firewall_version(raw_encoded, prefix);
        const auto &name = updated.names.at(id);
        for (const auto &key : {policy, defaults}) {
            if (!sys.has_key(key) || sys.read(key, name))
                throw std::runtime_error("new firewall rule already registered: " + id);
            sys.set(key, name, reg_string(encoded));
        }
    }
}

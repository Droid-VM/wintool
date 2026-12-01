#include "network_protocol.hpp"
#include "windows_guid.hpp"
#include <algorithm>
#include <array>
#include <charconv>
#include <set>
#include <stdexcept>
#include <string_view>

namespace {
using S = std::string;
S fold(S s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
    return s;
}
void need(bool ok, const S &message) {
    if (!ok)
        throw std::runtime_error("NetSetup: " + message);
}
bool is(xmlNode *n, const char *s) {
    return n && n->ns && xmlStrEqual(n->ns->href, BAD_CAST "urn:schemas-microsoft-com:asm.v3") &&
           xmlStrEqual(n->name, BAD_CAST s);
}
bool attrs(xmlNode *n, std::initializer_list<std::string_view> keys) {
    for (auto a = n->properties; a; a = a->next)
        if (a->ns ||
            std::find(keys.begin(), keys.end(), reinterpret_cast<const char *>(a->name)) == keys.end())
            return false;
    return true;
}
S attr(xmlNode *n, const char *k) {
    auto a = xmlGetNoNsProp(n, BAD_CAST k);
    if (!a)
        return {};
    S s(reinterpret_cast<const char *>(a));
    xmlFree(a);
    return s;
}
bool name(const S &s) {
    return !s.empty() && s.size() <= 255 && s != "." && s != ".." &&
           s.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") ==
               s.npos;
}
bool number(std::string_view v, uint32_t &n) {
    int base = 10;
    if (v.starts_with("0x")) {
        base = 16;
        v.remove_prefix(2);
    }
    auto [p, e] = std::from_chars(v.data(), v.data() + v.size(), n, base);
    return e == std::errc{} && p == v.data() + v.size();
}
S native_resource(const S &input, bool system_dll = false) {
    auto s = fold(input);
    if (s.starts_with("@%windir%\\"))
        s.replace(1, 8, "%systemroot%");
    const std::string_view prefix =
        system_dll ? "@%systemroot%\\system32\\" : "@%systemroot%\\system32\\drivers\\";
    if (!s.starts_with(prefix))
        return {};
    auto comma = s.find(",-", prefix.size());
    if (comma == S::npos)
        return {};
    auto module = s.substr(prefix.size(), comma - prefix.size());
    uint32_t id;
    return name(module) && module.ends_with(system_dll ? ".dll" : ".sys") &&
                   number(std::string_view(s).substr(comma + 2), id) && id && id <= 65535
               ? module
               : S{};
}
bool string_is(const HiveEdit &h, const S &path, const S &name, const S &value) {
    auto v = h.read(path, name);
    return v && v->type == 1 && fold(reg_text(*v)) == fold(value);
}
S join(const std::vector<S> &names) {
    S s;
    for (auto &n : names) {
        if (!s.empty())
            s += ',';
        s += n;
    }
    return s;
}
std::optional<HiveValue> str(const S &s, uint32_t type = 0xffff0012) {
    if (s.empty())
        return {};
    return HiveValue{type, reg_utf16(s)};
}
HiveValue dw(uint32_t n) {
    auto value = reg_dword(n);
    value.type = 0xffff0007;
    return value;
}
std::optional<HiveValue> flag(bool enabled) {
    if (!enabled)
        return {};
    return HiveValue{0xffff0011, {1}};
}
std::optional<HiveValue> list(const std::vector<S> &items) {
    if (items.empty())
        return {};
    HiveValue value{0xffff2012, {}};
    for (const auto &item : items) {
        auto b = reg_utf16(item);
        value.bytes.insert(value.bytes.end(), b.begin(), b.end());
    }
    value.bytes.resize(value.bytes.size() + 2);
    return value;
}
struct Properties {
    const HiveEdit &h;
    S instance, identifier;
    void operator()(const char *group, const char *field,
                    const std::optional<HiveValue> &expected) const {
        auto key = instance + "\\Properties\\{" + group + "-5923-47c0-9a68-d0bafb577901}\\" + field;
        need(h.read(key, "") == expected,
             "compiled network property differs: " + identifier + "/" + group + "/" + field);
    }
};
} // namespace
std::optional<std::vector<NetworkProtocol>> read_network_protocols(xmlNode *group) {
    if (!is(group, "networkComponents") || !attrs(group, {}) || !xmlChildElementCount(group) ||
        xmlChildElementCount(group) > 128)
        return {};
    std::vector<NetworkProtocol> result;
    std::set<S> ids, binds;
    for (auto n = xmlFirstElementChild(group); n; n = xmlNextElementSibling(n)) {
        const bool protocol = is(n, "protocolDriver"), client = is(n, "clientDriver");
        if (protocol ? (!attrs(n, {"bindName", "displayDescription", "displayName", "identifier",
                                   "nonUserRemovable", "noStartAtBoot", "hidden"}) ||
                        attr(n, "nonUserRemovable") != "true")
                     : ((!client && !is(n, "serviceDriver")) ||
                        !attrs(n, {"bindName", "displayDescription", "displayName", "identifier"})))
            return {};
        NetworkProtocol t;
        t.kind = protocol ? NetworkProtocol::Kind::protocol
                 : client ? NetworkProtocol::Kind::client
                          : NetworkProtocol::Kind::service;
        t.identifier = attr(n, "identifier");
        t.bind_name = attr(n, "bindName");
        t.display = attr(n, "displayName");
        t.description = attr(n, "displayDescription");
        t.module = native_resource(t.display, !protocol);
        if (!name(t.identifier) || !name(t.bind_name) || t.module.empty() ||
            (!t.description.empty() && native_resource(t.description, !protocol) != t.module) ||
            !ids.insert(fold(t.identifier)).second || !binds.insert(fold(t.bind_name)).second)
            return {};
        auto yes = [&](const char *k, bool &v) {
            v = xmlHasProp(n, BAD_CAST k);
            return !v || attr(n, k) == "true";
        };
        if (!yes("hidden", t.hidden) || !yes("noStartAtBoot", t.no_boot))
            return {};
        std::set<S> props;
        bool characteristic = false;
        for (auto p = xmlFirstElementChild(n); p; p = xmlNextElementSibling(p)) {
            if (xmlChildElementCount(p))
                return {};
            if (is(p, "bind")) {
                auto rule = attr(p, "ruleType"), keyword = attr(p, "keyword");
                if (!attrs(p, {"ruleType", "keyword"}) || !name(keyword) ||
                    (rule != "upper" && rule != "lower"))
                    return {};
                auto &list = rule == "upper" ? t.upper : t.lower;
                if (list.size() >= 64 || std::find(list.begin(), list.end(), keyword) != list.end())
                    return {};
                list.push_back(keyword);
                continue;
            }
            if (!is(p, "property") || !attrs(p, {"name", "type", "value"}))
                return {};
            auto k = attr(p, "name"), ty = attr(p, "type"), v = attr(p, "value");
            if (!props.insert(k).second || v.empty())
                return {};
            if (k == "NETSETUPPKEY_Driver_NtServiceName" && ty == "string" && name(v))
                t.service = v;
            else if (k == "NETSETUPPKEY_INF_Name" && ty == "string" && name(v) &&
                     fold(v).ends_with(".inf"))
                t.inf = v;
            else if (k == "NETSETUPPKEY_INF_Section" && ty == "string" && name(v))
                t.section = v;
            else if (k == "NETSETUPPKEY_INF_Characteristics" && ty == "uint32" &&
                     number(v, t.characteristics))
                characteristic = true;
            else if (k == "NETSETUPPKEY_NetCfg_NotifyObjectClsid" && ty == "guid") {
                std::array<uint8_t, 16> id;
                if (!parse_windows_guid(v, id))
                    return {};
                t.notify_guid = v;
            } else if (k == "NETSETUPPKEY_NetCfg_NotifyObjectMask" && ty == "uint32") {
                uint32_t mask;
                if (!number(v, mask))
                    return {};
                t.notify_mask = mask;
            } else if (k == "NETSETUPPKEY_Bind_CanBindToBootNetworkInterface" && ty == "boolean" &&
                       v == "true")
                t.boot_network = true;
            else if (k == "NETSETUPPKEY_ProtocolDriver_SkipLinkageKeyGeneration" && ty == "boolean" &&
                     v == "true")
                t.skip_linkage = true;
            else
                return {};
        }
        t.has_characteristics = characteristic;
        if ((protocol && !characteristic) || t.inf.empty() || t.section.empty() || t.lower.empty() ||
            t.notify_guid.empty() != !t.notify_mask || (protocol && t.service.empty() && !t.hidden) ||
            (!t.service.empty() && fold(t.service) != fold(t.bind_name)))
            return {};
        if (!protocol &&
            (t.upper.empty() || t.description.empty() || t.no_boot || t.boot_network || t.skip_linkage ||
             t.notify_mask || (client && (t.service.empty() || !characteristic))))
            return {};
        // The installed hidden RDMA protocol carries both flags together.
        // An independently toggled flag needs its own compiled-state mapping.
        if (t.no_boot != t.skip_linkage)
            return {};
        result.push_back(std::move(t));
    }
    return result;
}
std::optional<std::vector<NetworkFilter>> read_network_filters(xmlNode *group) {
    if (!is(group, "networkComponents") || !attrs(group, {}) || !xmlChildElementCount(group) ||
        xmlChildElementCount(group) > 128)
        return {};
    std::set<S> ids, guids;
    std::vector<NetworkFilter> filters;
    for (auto f = xmlFirstElementChild(group); f; f = xmlNextElementSibling(f)) {
        const bool mandatory_form =
            is(f, "filterDriver") &&
            attrs(f, {"bindGuid", "displayDescription", "displayName", "filterClass", "hidden",
                      "identifier", "mandatory", "nonUserRemovable", "type", "unbindOnAttach",
                      "unbindOnDetach"}) &&
            attr(f, "mandatory") == "true" && attr(f, "hidden") == "true" &&
            attr(f, "nonUserRemovable") == "true" && attr(f, "type") == "modifying" &&
            attr(f, "unbindOnAttach") == "true" && attr(f, "unbindOnDetach") == "false";
        const bool optional_form =
            is(f, "filterDriver") &&
            attrs(f, {"bindGuid", "displayDescription", "displayName", "filterClass", "hidden",
                      "identifier", "mandatory", "type"}) &&
            attr(f, "mandatory") == "false" && attr(f, "hidden") == "false" && attr(f, "type") == "modifying";
        if (!mandatory_form && !optional_form)
            return {};
        NetworkFilter t;
        t.mandatory = mandatory_form;
        t.guid = attr(f, "bindGuid");
        t.identifier = attr(f, "identifier");
        t.filter_class = attr(f, "filterClass");
        t.display = attr(f, "displayName");
        t.description = attr(f, "displayDescription");
        t.module = native_resource(t.display);
        std::array<uint8_t, 16> g;
        if (!parse_windows_guid(t.guid, g) || !name(t.identifier) || !name(t.filter_class) ||
            t.module.empty() || native_resource(t.description) != t.module ||
            !ids.insert(fold(t.identifier)).second || !guids.insert(fold(t.guid)).second)
            return {};
        std::set<S> props;
        for (auto p = xmlFirstElementChild(f); p; p = xmlNextElementSibling(p)) {
            if (xmlChildElementCount(p))
                return {};
            if (is(p, "bind") && attrs(p, {"keyword", "ruleType"})) {
                auto key = attr(p, "keyword"), rule = attr(p, "ruleType");
                if (!name(key) || (rule != "bottom" && rule != "lower"))
                    return {};
                auto &v = rule == "bottom" ? t.bottom : t.lower;
                if (v.size() >= 128 || std::find(v.begin(), v.end(), key) != v.end())
                    return {};
                v.push_back(key);
                continue;
            }
            auto k = attr(p, "name"), ty = attr(p, "type"), v = attr(p, "value");
            if (!is(p, "property") || !attrs(p, {"name", "type", "value"}) || !props.insert(k).second)
                return {};
            if (k == "NETSETUPPKEY_Driver_NtServiceName" && ty == "string" && name(v))
                t.service = v;
            else if (k == "NETSETUPPKEY_INF_Name" && ty == "string" && name(v) &&
                     fold(v).ends_with(".inf"))
                t.inf = v;
            else if (k == "NETSETUPPKEY_INF_Section" && ty == "string" && name(v))
                t.section = v;
            else if (k == "NETSETUPPKEY_INF_Characteristics" && ty == "uint32" &&
                     number(v, t.characteristics)) {
            } else if (k == "NETSETUPPKEY_MUX_AllowBindBelowMuxDriver" && ty == "boolean" && v == "true")
                t.mux = true;
            else if (k == "NETSETUPPKEY_Driver_ReasonIsCriticalToBind" && ty == "uint32" && v == "1")
                t.critical = true;
            else if (k != "NETSETUPPKEY_FilterDriver_SkipNdisAdaptersKeyGeneration" || ty != "boolean" ||
                     v != "true")
                return {};
        }
        if (t.service.empty() || t.inf.empty() || t.section.empty() || !t.characteristics ||
            t.bottom.empty() || (t.mandatory && t.lower.empty()) ||
            !props.contains("NETSETUPPKEY_FilterDriver_SkipNdisAdaptersKeyGeneration"))
            return {};
        filters.push_back(std::move(t));
    }
    return filters;
}
void verify_network_protocols(const HiveEdit &sys, const HiveEdit &drivers, const S &cs,
                              const std::vector<NetworkProtocol> &protocols) {
    for (const auto &t : protocols) {
        bool protocol = t.kind == NetworkProtocol::Kind::protocol,
             client = t.kind == NetworkProtocol::Kind::client;
        const S network = cs + "\\Control\\Network\\{4d36e97" +
                          (protocol ? "5"
                           : client ? "3"
                                    : "4") +
                          "-e325-11ce-bfc1-08002be10318}";
        const S normalized = cs + "\\Control\\NetworkSetup2\\" +
                             (protocol ? "Protocols"
                              : client ? "Clients"
                                       : "Services");
        auto slots = sys.children(network);
        need(!slots.empty() && slots.size() <= 8192, "invalid network component class");
        S id;
        for (const auto &slot : slots) {
            if (!string_is(sys, network + "\\" + slot, "ComponentId", t.identifier))
                continue;
            std::array<uint8_t, 16> g;
            need(id.empty() && parse_windows_guid(slot, g), "duplicate or malformed NetTrans instance");
            id = slot;
        }
        need(!id.empty(), "missing network protocol " + t.identifier);
        auto k = network + "\\" + id, ndi = k + "\\Ndi", iface = ndi + "\\Interfaces";
        need(string_is(sys, k, "InfPath", t.inf) && string_is(sys, k, "InfSection", t.section) &&
                 string_is(sys, k, "Description", t.display) &&
                 string_is(sys, k, "LocDescription", t.display) &&
                 (t.has_characteristics ? sys.read(k, "Characteristics") == reg_dword(t.characteristics)
                                        : !sys.read(k, "Characteristics")) &&
                 string_is(sys, ndi, "BindForm", t.bind_name) &&
                 (t.service.empty() ? !sys.read(ndi, "Service")
                                    : string_is(sys, ndi, "Service", t.service)) &&
                 (t.description.empty() ? !sys.read(ndi, "HelpText")
                                        : string_is(sys, ndi, "HelpText", t.description)) &&
                 (t.notify_guid.empty() ? !sys.read(ndi, "ClsId")
                                        : string_is(sys, ndi, "ClsId", t.notify_guid)) &&
                 string_is(sys, iface, "LowerRange", join(t.lower)) &&
                 string_is(sys, iface, "UpperRange", t.upper.empty() ? "noupper" : join(t.upper)),
             "compiled NetCfg registration differs: " + t.identifier);
        std::array<uint8_t, 16> gid{};
        need(parse_windows_guid(id, gid), "invalid protocol instance GUID");
        need(sys.read(normalized + "\\Lookup", t.bind_name) == HiveValue{3, {gid.begin(), gid.end()}},
             "protocol lookup points to a different instance");
        auto instance = normalized + "\\" + id;
        need(sys.has_key(instance + "\\Kernel") == protocol && sys.has_key(instance + "\\Properties"),
             "incomplete protocol instance");
        Properties property{sys, instance, t.identifier};
        property("a111f1f0", "0002", str(t.identifier));
        property("a111f1f0", "0004", str(t.bind_name));
        property("a111f1f0", "0006", str(t.display, 0xffff0019));
        property("a111f1f0", "0008", str(t.description, 0xffff0019));
        property("a111f1f0", "000a", str(t.service));
        property("a111f1f0", "0014", flag(t.hidden));
        property("a111f1f0", "0016", flag(protocol));
        property("a111f1f0", "005a", flag(true));
        property("a111f1f1", "0002", list(t.upper));
        property("a111f1f1", "0004", list(t.lower));
        property("a111f1f1", "002a", flag(t.boot_network));
        property("a111f1f5", "0002", flag(t.no_boot));
        property("a111f1f5", "001a", flag(t.skip_linkage));
        property("a111f200", "0002", str(t.inf));
        property("a111f200", "0004", str(t.section));
        property("a111f200", "0006",
                 t.has_characteristics ? std::optional<HiveValue>(dw(t.characteristics)) : std::nullopt);
        if (!protocol) {
            auto stamp = sys.read(k, "InstallTimeStamp");
            need(stamp && stamp->type == 3 && stamp->bytes.size() == 16,
                 "missing network component INF timestamp");
            property("a111f200", "0028", HiveValue{0xffff1003, stamp->bytes});
            property("a111f1ef", "0014", dw(1));
        }
        std::optional<HiveValue> notify, mask;
        if (t.notify_mask) {
            need(parse_windows_guid(t.notify_guid, gid), "invalid notify-object GUID");
            notify = HiveValue{0xffff000d, {gid.begin(), gid.end()}};
            mask = dw(*t.notify_mask);
        }
        property("a111f208", "003e", notify);
        property("a111f208", "0040", mask);
        auto inf = drivers.read("DriverDatabase\\DriverInfFiles\\" + t.inf, "Active");
        need(inf && inf->type == 1, "missing signed network INF " + t.inf);
        auto pack = fold(reg_text(*inf));
        need(name(pack) && pack.starts_with(fold(t.inf) + "_") &&
                 string_is(drivers, "DriverDatabase\\DriverPackages\\" + pack, "", t.inf),
             "incorrect network INF owner");
    }
}

void verify_network_provider_order(const HiveEdit &sys, const S &cs, const S &provider) {
    auto order = [&](const char *view) {
        auto value = sys.read(cs + "\\Control\\NetworkProvider\\" + view, "ProviderOrder");
        need(value && value->type == 1, "missing installed network provider order");
        const auto raw = reg_text(*value);
        std::vector<S> names;
        std::set<S> seen;
        for (size_t off = 0;;) {
            auto end = raw.find(',', off);
            auto part = fold(raw.substr(off, end - off));
            need(name(part) && seen.insert(part).second && seen.size() <= 512,
                 "invalid network provider list");
            names.push_back(part);
            if (end == S::npos)
                break;
            off = end + 1;
        }
        need(seen.contains(fold(provider)), "installed network provider missing from order");
        return names;
    };
    const auto hardware = order("HwOrder"), effective = order("Order");
    // The signed position applies at initial registration. Setup and
    // administrators can insert other providers; preserve those additions.
    auto next = hardware.begin();
    for (const auto &item : effective)
        if (next != hardware.end() && *next == item)
            ++next;
    need(next == hardware.end(), "inconsistent hardware and effective provider order");
}
void verify_network_filters(const HiveEdit &sys, const HiveEdit &drivers, const S &cs,
                            const std::vector<NetworkFilter> &filters) {
    const auto net = cs + "\\Control\\Network\\{4d36e974-e325-11ce-bfc1-08002be10318}";
    const auto normalized = cs + "\\Control\\NetworkSetup2\\Filters";
    const auto slots = sys.children(net);
    need(!slots.empty() && slots.size() <= 8192, "invalid NetService instance count");
    for (const auto &t : filters) {
        const auto k = net + "\\" + t.guid, ndi = k + "\\Ndi", iface = ndi + "\\Interfaces";
        unsigned found = 0;
        for (const auto &slot : slots)
            if (string_is(sys, net + "\\" + slot, "ComponentId", t.identifier)) {
                need(fold(slot) == fold(t.guid), "filter registered under another binding GUID");
                ++found;
            }
        need(found == 1 && string_is(sys, k, "InfPath", t.inf) &&
                 string_is(sys, k, "InfSection", t.section) &&
                 string_is(sys, k, "Description", t.display) &&
                 string_is(sys, k, "LocDescription", t.display) &&
                 sys.read(k, "Characteristics") == reg_dword(t.characteristics) &&
                 string_is(sys, ndi, "HelpText", t.description) &&
                 string_is(sys, ndi, "Service", t.service) &&
                 string_is(sys, iface, "UpperRange", "noupper") &&
                 string_is(sys, iface, "LowerRange", t.lower.empty() ? S("nolower") : join(t.lower)) &&
                 string_is(sys, iface, "FilterMediaTypes", join(t.bottom)),
             "compiled NetService filter differs: " + t.identifier);
        const auto instance = normalized + "\\" + t.guid, kernel = instance + "\\Kernel";
        const auto svc = cs + "\\Services\\" + t.service;
        auto image = sys.read(svc, "ImagePath");
        need(sys.read(svc, "Type") == reg_dword(1) && image && image->type == 2 &&
                 fold(reg_text(*image)) == "system32\\drivers\\" + fold(t.module) &&
                 (t.mandatory ? sys.read(kernel, "UnbindOnAttach") == reg_dword(1) &&
                                    !sys.read(kernel, "Optional")
                              : sys.read(kernel, "Optional") == reg_dword(1) &&
                                    !sys.read(kernel, "UnbindOnAttach")) &&
                 !sys.read(kernel, "UnbindOnDetach") &&
                 string_is(sys, kernel, "FilterClass", t.filter_class),
             "compiled filter driver differs");
        Properties prop{sys, instance, t.identifier};
        std::array<uint8_t, 16> guid;
        need(parse_windows_guid(t.guid, guid), "malformed filter binding");
        prop("a111f1ef", "0014", dw(1));
        prop("a111f1f0", "0002", str(t.identifier));
        prop("a111f1f0", "0006", str(t.display, 0xffff0019));
        prop("a111f1f0", "0008", str(t.description, 0xffff0019));
        prop("a111f1f0", "000a", str(t.service));
        prop("a111f1f0", "0014", flag(t.mandatory)); // hidden
        prop("a111f1f0", "0016", flag(t.mandatory)); // not user-removable
        prop("a111f1f0", "005a", flag(true));
        prop("a111f1f0", "001e", t.critical ? std::optional<HiveValue>(dw(1)) : std::nullopt);
        prop("a111f1f1", "0004", list(t.lower));
        prop("a111f1f1", "0006", list(t.bottom));
        prop("a111f1f7", "0002", HiveValue{0xffff000d, {guid.begin(), guid.end()}});
        prop("a111f1f7", "0004", str(t.filter_class));
        prop("a111f1f7", "0006", flag(!t.mandatory)); // optional
        prop("a111f1f7", "0014", flag(t.mandatory));
        prop("a111f1f7", "001a", flag(true));
        prop("a111f1f8", "0020", flag(t.mux));
        prop("a111f200", "0002", str(t.inf));
        prop("a111f200", "0004", str(t.section));
        prop("a111f200", "0006", dw(t.characteristics));
        auto stamp = sys.read(ndi, "TimeStamp");
        need(stamp && stamp->type == 3 && stamp->bytes.size() == 16, "missing filter INF timestamp");
        prop("a111f200", "0028", HiveValue{0xffff1003, stamp->bytes});
        // The verified WinSxS projection is the owner of this inbox INF.
        // A separate PnP owner would require updating its driver package too.
        need(!t.inf_owned || !drivers.has_key("DriverDatabase\\DriverInfFiles\\" + t.inf),
             "filter INF also owned by the DriverStore");
    }
}

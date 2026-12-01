#include "winsock.hpp"
#include "windows_guid.hpp"
#include <algorithm>
#include <charconv>
#include <set>
#include <stdexcept>
#include <string_view>
namespace {
using S = std::string;
using B = std::vector<uint8_t>;
using Node = xmlNode *;
void need(bool ok, const S &why) {
    if (!ok)
        throw std::runtime_error("Winsock catalog: " + why);
}
bool is(Node n, const char *name) {
    return n && n->type == XML_ELEMENT_NODE && n->ns &&
           xmlStrEqual(n->ns->href, BAD_CAST "urn:schemas-microsoft-com:asm.v3") &&
           xmlStrEqual(n->name, BAD_CAST name);
}
bool attrs(Node n, std::initializer_list<std::string_view> names) {
    size_t count = 0;
    for (auto a = n->properties; a; a = a->next) {
        if (a->ns || std::find(names.begin(), names.end(), reinterpret_cast<const char *>(a->name)) ==
                         names.end())
            return false;
        count++;
    }
    return count == names.size();
}
S attr(Node n, const char *name) {
    xmlChar *p = xmlGetProp(n, BAD_CAST name);
    if (!p)
        return {};
    S s(reinterpret_cast<const char *>(p));
    xmlFree(p);
    return s;
}
S lower(S s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
    return s;
}
bool identifier(const S &s) {
    return !s.empty() && s.size() <= 128 &&
           s.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.") ==
               S::npos &&
           s != "." && s != "..";
}
bool system_dll(const S &s) {
    constexpr std::string_view root = "%systemroot%\\system32\\";
    auto folded = lower(s);
    return folded.starts_with(root) && identifier(folded.substr(root.size())) &&
           folded.ends_with(".dll");
}
bool resource_string(const S &name) {
    auto at = name.rfind(",-");
    if (name.empty() || name.front() != '@' || at == S::npos || !system_dll(name.substr(1, at - 1)))
        return false;
    unsigned id;
    auto [p, ec] = std::from_chars(name.data() + at + 2, name.data() + name.size(), id);
    return ec == std::errc{} && p == name.data() + name.size() && id && id <= UINT16_MAX;
}
bool parse(Node n, const char *k, uint32_t &v) {
    auto s = attr(n, k);
    auto [end, err] = std::from_chars(s.data(), s.data() + s.size(), v);
    return err == std::errc{} && end == s.data() + s.size();
}
bool row(Node n, uint32_t &family, uint32_t &sock, uint32_t &proto) {
    static const std::map<S, uint32_t>
        af = {{"AF_HYPERV", 34}, {"AF_INET6", 23}, {"AF_INET", 2}, {"AF_UNIX", 1}},
        st = {{"SOCK_STREAM", 1}, {"SOCK_DGRAM", 2}, {"SOCK_RAW", 3}, {"NULL", 0}},
        pr = {{"NULL", 0},
              {"0", 0},
              {"HV_PROTOCOL_RAW", 1},
              {"IPPROTO_TCP", 6},
              {"IPPROTO_UDP", 17},
              {"IPPROTO_RAW", 255}};
    auto a = af.find(attr(n, "addressFamily")), s = st.find(attr(n, "socketType")),
         p = pr.find(attr(n, "protocol"));
    if (a == af.end() || s == st.end() || p == pr.end())
        return false;
    family = a->second;
    sock = s->second;
    proto = p->second;
    return true;
}
void dw(B &b, uint32_t n) {
    for (unsigned i = 0; i < 4; i++)
        b.push_back(n >> (8 * i));
}
uint32_t get(const B &b, size_t i) {
    need(i + 4 <= b.size(), "short protocol record");
    return b[i] | uint32_t(b[i + 1]) << 8 | uint32_t(b[i + 2]) << 16 | uint32_t(b[i + 3]) << 24;
}
uint32_t number(const std::optional<HiveValue> &v) {
    need(v && v->type == 4 && v->bytes.size() == 4, "missing or invalid DWORD");
    return get(v->bytes, 0);
}
} // namespace
std::optional<WinsockTransport> winsock_transport(xmlNode *n) {
    if (!is(n, "WinsockTransportOnlineInstall") ||
        !attrs(n, {"HelperDllName", "MaxSockAddrLength", "MinSockAddrLength", "ProviderGuid",
                   "TransportService"}))
        return {};
    WinsockTransport t;
    t.service = attr(n, "TransportService");
    t.helper = attr(n, "HelperDllName");
    constexpr std::string_view prefix = "%systemroot%\\system32\\";
    if (!identifier(t.service) || !lower(t.helper).starts_with(prefix) ||
        !identifier(t.helper.substr(prefix.size())) ||
        !parse_windows_guid(attr(n, "ProviderGuid"), t.guid) || !parse(n, "MinSockAddrLength", t.low) ||
        !parse(n, "MaxSockAddrLength", t.high) || t.low > t.high || t.high > 65535)
        return {};
    static const std::map<S, uint32_t> sf = {{"XP1_CONNECTIONLESS", 1},
                                             {"XP1_GUARANTEED_DELIVERY", 2},
                                             {"XP1_GUARANTEED_ORDER", 4},
                                             {"XP1_MESSAGE_ORIENTED", 8},
                                             {"XP1_PSEUDO_STREAM", 16},
                                             {"XP1_GRACEFUL_CLOSE", 32},
                                             {"XP1_EXPEDITED_DATA", 64},
                                             {"XP1_SUPPORT_BROADCAST", 512},
                                             {"XP1_CONNECT_DATA", 0x80},
                                             {"XP1_DISCONNECT_DATA", 0x100},
                                             {"XP1_SUPPORT_MULTIPOINT", 1024},
                                             {"XP1_MULTIPOINT_CONTROL_PLANE", 0x800},
                                             {"XP1_MULTIPOINT_DATA_PLANE", 0x1000},
                                             {"XP1_QOS_SUPPORTED", 0x2000},
                                             {"XP1_INTERRUPT", 0x4000},
                                             {"XP1_UNI_SEND", 0x8000},
                                             {"XP1_UNI_RECV", 0x10000},
                                             {"XP1_IFS_HANDLES", 131072},
                                             {"XP1_PARTIAL_MESSAGE", 0x40000},
                                             {"XP1_SAN_SUPPORT_SDP", 0x80000}},
                                       pf = {{"PFL_MATCHES_PROTOCOL_ZERO", 8},
                                             {"PFL_HIDDEN", 4},
                                             {"PFL_MULTIPLE_PROTO_ENTRIES", 1},
                                             {"PFL_RECOMMENDED_PROTO_ENTRY", 2}};
    for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c)) {
        if (is(c, "mappingRow") && attrs(c, {"addressFamily", "protocol", "socketType"}) &&
            !xmlChildElementCount(c)) {
            std::array<uint32_t, 3> m{};
            if (!row(c, m[0], m[1], m[2]) || t.mapping.size() >= 128 ||
                std::find(t.mapping.begin(), t.mapping.end(), m) != t.mapping.end())
                return {};
            t.mapping.push_back(m);
            continue;
        }
        TransportProtocol p;
        if (!is(c, "protocol") ||
            !attrs(c, {"addressFamily", "byteOrder", "maxSockAddrLength", "messageSize",
                       "minSockAddrLength", "protocol", "protocolMaxOffset", "protocolName",
                       "socketType", "version"}) ||
            attr(c, "byteOrder") != "BIG_ENDIAN" || !row(c, p.family, p.socket, p.protocol) ||
            !parse(c, "version", p.version) || p.version != 2 || !parse(c, "minSockAddrLength", p.low) ||
            !parse(c, "maxSockAddrLength", p.high) || p.low > p.high || p.high > 65535 ||
            !parse(c, "messageSize", p.bytes) || !parse(c, "protocolMaxOffset", p.offset) ||
            t.protocols.size() >= 128)
            return {};
        p.name = attr(c, "protocolName");
        if (p.name.empty() || p.name.size() > 255 ||
            (p.name.front() == '@' && !resource_string(p.name)) ||
            std::any_of(p.name.begin(), p.name.end(), [](unsigned char u) { return u < 32 || u > 126; }))
            return {};
        for (auto f = xmlFirstElementChild(c); f; f = xmlNextElementSibling(f)) {
            bool provider = is(f, "providerFlag");
            if ((!provider && !is(f, "serviceFlag")) || !attrs(f, {"value"}) || xmlChildElementCount(f))
                return {};
            auto &flags = provider ? pf : sf;
            auto flag = flags.find(attr(f, "value"));
            if (flag == flags.end())
                return {};
            auto &value = provider ? p.provider_flags : p.service_flags;
            if (value & flag->second)
                return {};
            value |= flag->second;
        }
        t.protocols.push_back(p);
    }
    if (t.mapping.empty() || t.protocols.empty())
        return {};
    return t;
}
std::optional<WinsockNamespace> winsock_namespace(xmlNode *n) {
    if (!is(n, "WinsockNameSpaceOnlineInstall") || xmlChildElementCount(n) ||
        !attrs(n, {"DisplayString", "LibraryPath", "ProviderId", "SupportedNameSpace", "Version"}))
        return {};
    WinsockNamespace p{attr(n, "LibraryPath"), attr(n, "DisplayString")};
    if (!system_dll(p.library) || !resource_string(p.display) ||
        !parse_windows_guid(attr(n, "ProviderId"), p.id) || !parse(n, "SupportedNameSpace", p.space) ||
        !p.space || !parse(n, "Version", p.version))
        return {};
    return p;
}
std::optional<WinsockApp> winsock_app(xmlNode *n) {
    if (!is(n, "WinsockAppPermittedLspCategories") || xmlChildElementCount(n) ||
        !attrs(n, {"Path", "PermittedLspCategories"}))
        return {};
    auto path = lower(attr(n, "Path")), raw = attr(n, "PermittedLspCategories");
    constexpr std::string_view prefix = "%systemroot%\\system32\\";
    if (!path.starts_with(prefix) || !identifier(path.substr(prefix.size())) ||
        !path.ends_with(".exe") || !raw.starts_with("0x") || raw.size() > 10)
        return {};
    WinsockApp app{path.substr(prefix.size())};
    auto [end, ec] = std::from_chars(raw.data() + 2, raw.data() + raw.size(), app.mask, 16);
    if (ec != std::errc{} || end != raw.data() + raw.size())
        return {};
    return app;
}
void verify_namespace(const HiveEdit &h, const S &control, const WinsockNamespace &p, bool live) {
    const S ws = control + "\\Services\\WinSock2\\Parameters";
    need(h.read(ws, "Current_NameSpace_Catalog") == reg_string("NameSpace_Catalog5"),
         "unknown namespace catalog");
    const S cat = ws + "\\NameSpace_Catalog5";
    for (S suffix : {"", "64"}) {
        const S view = cat + "\\Catalog_Entries" + suffix;
        const auto entries = h.children(view);
        need(entries.size() <= 4096 &&
                 entries.size() == number(h.read(cat, "Num_Catalog_Entries" + suffix)),
             "invalid namespace catalog size");
        unsigned matches = 0;
        for (const auto &entry : entries) {
            auto k = view + "\\" + entry;
            if (h.read(k, "ProviderId") != HiveValue{3, B(p.id.begin(), p.id.end())})
                continue;
            auto lib = h.read(k, "LibraryPath"), display = h.read(k, "DisplayString");
            need(!matches++ && lib && lib->type == 1 && lower(reg_text(*lib)) == lower(p.library) &&
                     display && display->type == 1 && lower(reg_text(*display)) == lower(p.display) &&
                     h.read(k, "SupportedNameSpace") == reg_dword(p.space) &&
                     h.read(k, "Version") == reg_dword(p.version) &&
                     h.read(k, "StoresServiceClassInfo") == reg_dword(0) &&
                     h.read(k, "ProviderInfo") == HiveValue{3, {}},
                 "namespace provider differs from manifest");
        }
        need(!live || matches == 1, "namespace provider missing in target view");
    }
}
void verify_app_categories(const HiveEdit &h, const S &control, const S &system32, const WinsockApp &app,
                           bool live) {
    auto cat = control + "\\Services\\WinSock2\\Parameters\\AppId_Catalog";
    const auto entries = h.children(cat);
    need(entries.size() <= 4096, "oversized application catalog");
    unsigned matches = 0;
    auto path = lower(system32 + "\\" + app.executable);
    for (const auto &e : entries) {
        auto key = cat + "\\" + e;
        auto registered = h.read(key, "AppFullPath");
        if (!registered || registered->type != 1 || lower(reg_text(*registered)) != path)
            continue;
        need(!matches++ && h.read(key, "PermittedLspCategories") == reg_dword(app.mask),
             "application LSP category mask differs");
    }
    need(!live || matches == 1, "missing application LSP category registration");
}
void verify_winsock(const HiveEdit &h, const S &cs, const WinsockTransport &t, bool live) {
    S services = cs + "\\Services\\", helper = services + t.service + "\\Parameters\\Winsock",
      ws = services + "WinSock2\\Parameters";
    bool present = h.has_key(helper);
    if (live || present) {
        B map;
        dw(map, t.mapping.size());
        dw(map, 3);
        for (auto &r : t.mapping)
            for (auto n : r)
                dw(map, n);
        auto dll = h.read(helper, "HelperDllName");
        need(dll && dll->type == 2 && lower(reg_text(*dll)) == lower(t.helper) &&
                 h.read(helper, "MaxSockAddrLength") == reg_dword(t.high) &&
                 h.read(helper, "MinSockAddrLength") == reg_dword(t.low) &&
                 h.read(helper, "OfflineCapable") == reg_dword(1) &&
                 h.read(helper, "ProviderGUID") == HiveValue{3, B(t.guid.begin(), t.guid.end())} &&
                 h.read(helper, "Mapping") == HiveValue{3, std::move(map)},
             "helper registration mismatch: " + t.service);
    }
    auto catalog = h.read(ws, "Current_Protocol_Catalog");
    need(catalog && catalog->type == 1 && reg_text(*catalog) == "Protocol_Catalog9",
         "unknown active transport catalog");
    S cat = ws + "\\Protocol_Catalog9";
    auto next = number(h.read(cat, "Next_Catalog_Entry_ID"));
    for (bool wide : {false, true}) {
        S list = cat + (wide ? "\\Catalog_Entries64" : "\\Catalog_Entries");
        auto slots = h.children(list);
        need(slots.size() <= 4096 && slots.size() == number(h.read(cat, wide ? "Num_Catalog_Entries64"
                                                                             : "Num_Catalog_Entries")),
             "invalid entry count");
        std::set<S> found;
        std::set<uint32_t> ids;
        for (auto &slot : slots) {
            auto key = list + "\\" + slot;
            auto packed = h.read(key, "PackedCatalogItem");
            need(packed && packed->type == 3 && packed->bytes.size() == 888,
                 "unsupported packed protocol record");
            const auto &b = packed->bytes;
            if (!std::equal(t.guid.begin(), t.guid.end(), b.begin() + 280))
                continue;
            auto name = h.read(key, "ProtocolName");
            need(name && name->type == 1, "missing protocol name");
            auto text = reg_text(*name);
            auto p = std::find_if(t.protocols.begin(), t.protocols.end(),
                                  [&](auto &p) { return p.name == text; });
            need(p != t.protocols.end() && found.insert(text).second, "unexpected transport protocol");
            auto id = get(b, 296);
            need(id && id < next && ids.insert(id).second, "invalid assigned catalog id");
            auto end = std::find(b.begin(), b.begin() + 260, 0);
            need(end != b.begin() + 260 &&
                     lower(S(b.begin(), end)) == "%systemroot%\\system32\\mswsock.dll",
                 "unexpected transport service provider");
            auto label = reg_utf16(text);
            need(label.size() <= 512 && std::equal(label.begin(), label.end(), b.begin() + 376) &&
                     get(b, 260) == p->service_flags && !get(b, 264) && !get(b, 268) && !get(b, 272) &&
                     get(b, 276) == p->provider_flags && get(b, 300) == 1 && get(b, 332) == p->version &&
                     get(b, 336) == p->family && get(b, 340) == p->high && get(b, 344) == p->low &&
                     get(b, 348) == p->socket && get(b, 352) == p->protocol &&
                     get(b, 356) == p->offset && !get(b, 360) && !get(b, 364) &&
                     get(b, 368) == p->bytes && !get(b, 372),
                 "packed registration differs from manifest: " + text);
        }
        need((present && found.size() == t.protocols.size()) || (!live && !present && found.empty()),
             "partial or absent provider: " + t.service);
    }
}

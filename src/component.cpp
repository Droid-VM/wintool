#include "component.hpp"
#include "spill_store.hpp"
#include "windows_guid.hpp"
#include "catalog.hpp"
#include "csi_paths.hpp"
#include <functional>
#include <list>
#include <mutex>
#include <thread>
#include <atomic>
#include <libxml/parser.h>
#include <cstring>
#include <charconv>
#include <openssl/evp.h>
#include <algorithm>
#include <memory>
#include <stdexcept>
namespace {
using S = std::string;
constexpr auto asm3 = "urn:schemas-microsoft-com:asm.v3", asm2 = "urn:schemas-microsoft-com:asm.v2",
               sig = "http://www.w3.org/2000/09/xmldsig#";
void need(bool ok, const S &msg) {
    if (!ok)
        throw std::runtime_error(msg);
}
// The image's native and WOW architectures: arm64 and arm64.x86, or on an x64
// image amd64 and wow64.
bool native_arch(const S &arch) { return arch == "arm64" || arch == "amd64"; }
bool wow_x86_arch(const S &arch) { return arch == "arm64.x86" || arch == "wow64"; }
bool wow_arch(const S &arch) { return wow_x86_arch(arch) || arch == "arm64.arm"; }
bool is(xmlNode *n, const char *ns, const char *name) {
    return n && n->type == XML_ELEMENT_NODE && n->ns && xmlStrEqual(n->ns->href, BAD_CAST ns) &&
           xmlStrEqual(n->name, BAD_CAST name);
}
xmlNode *unique(xmlNode *p, const char *ns, const char *name, bool required = true) {
    xmlNode *found = nullptr;
    for (auto n = p ? p->children : nullptr; n; n = n->next)
        if (is(n, ns, name)) {
            need(!found, S("ambiguous component manifest field: ") + name);
            found = n;
        }
    need(!required || found, "missing component manifest field: " + S(name));
    return found;
}
bool only_attrs(xmlNode *n, std::initializer_list<std::string_view> names) {
    for (auto a = n->properties; a; a = a->next)
        if (a->ns || std::find(names.begin(), names.end(), reinterpret_cast<const char *>(a->name)) ==
                         names.end())
            return false;
    return true;
}
bool only_children(xmlNode *n, const char *ns, std::initializer_list<const char *> names) {
    if (!n)
        return true;
    for (auto c = n->children; c; c = c->next)
        if (c->type == XML_ELEMENT_NODE &&
            std::none_of(names.begin(), names.end(), [&](auto k) { return is(c, ns, k); }))
            return false;
    return true;
}
S take(xmlChar *p) {
    if (!p)
        return {};
    S s(reinterpret_cast<char *>(p));
    xmlFree(p);
    return s;
}
S attr(xmlNode *p, const char *name) {
    return p ? take(xmlGetProp(p, BAD_CAST name)) : S{};
}
S lower(S s) {
    for (char &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}
// Resolve owned and imported channels separately. Channel IDs in an import
// come from the standard channel, not from the provider's custom ID sequence.
S event_system_path(const S &raw) {
    auto path = lower(raw);
    if (path.starts_with("%windir%\\"))
        path.replace(0, 8, "%systemroot%");
    constexpr std::string_view drive = "%systemdrive%\\windows\\";
    if (path.starts_with(drive))
        path.replace(0, drive.size(), "%systemroot%\\");
    return path;
}
bool read_event_providers(xmlNode *events, CbsComponent &out) {
    constexpr auto evt = "http://schemas.microsoft.com/win/2004/08/events";
    // xsi:schemaLocation only names the schema used to author the manifest.
    auto schema_location_only = [](xmlNode *n) {
        for (auto a = n->properties; a; a = a->next)
            if (!a->ns ||
                !xmlStrEqual(a->ns->href, BAD_CAST "http://www.w3.org/2001/XMLSchema-instance") ||
                !xmlStrEqual(a->name, BAD_CAST "schemaLocation"))
                return false;
        return true;
    };
    // amd64 and wow64 too: an x64 image's own (mfplay 10068, KB5143899).
    if ((!native_arch(out.assembly.arch) && !wow_arch(out.assembly.arch) && out.assembly.arch != "x86" &&
         out.assembly.arch != "amd64" && out.assembly.arch != "wow64") ||
        !is(events, evt, "events") || !schema_location_only(events))
        return false;
    auto safe = [](const S &s) {
        return !s.empty() && s.size() <= 200 && s != "." && s != ".." &&
               s.find_first_not_of(
                   "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_") == s.npos;
    };
    auto label = [&](S name) {
        if (name.empty() || name.front() == ' ' || name.back() == ' ')
            return false;
        std::replace(name.begin(), name.end(), ' ', '_');
        return safe(name);
    };
    // Channel paths may nest ("Microsoft-Windows-Application-Experience/
    // Program-Compatibility-Assistant/Analytic"); each segment is a label.
    auto channel_name = [&](const S &name) {
        if (name.empty() || name.size() > 255)
            return false;
        for (size_t p = 0; p <= name.size();) {
            auto q = std::min(name.find('/', p), name.size());
            if (!label(name.substr(p, q - p)))
                return false;
            p = q + 1;
        }
        return true;
    };
    auto message = [&](const S &ref) {
        if (ref.empty())
            return true;
        if (!ref.starts_with("$(string.") || !ref.ends_with(')') ||
            !safe(ref.substr(9, ref.size() - 10)))
            return false;
        auto loc = unique(events->parent->parent, asm3, "localization", false);
        // Without a localization section the strings live only in the
        // module's compiled resources (smbdirect.sys); WINEVT stores no text.
        if (!loc)
            return true;
        for (auto res = xmlFirstElementChild(loc); res; res = xmlNextElementSibling(res))
            if (is(res, asm3, "resources")) {
                auto table = unique(res, asm3, "stringTable", false);
                for (auto text = xmlFirstElementChild(table); text; text = xmlNextElementSibling(text))
                    if (is(text, asm3, "string") && attr(text, "id") == ref.substr(9, ref.size() - 10))
                        return true;
            }
        return false;
    };
    std::vector<EventProvider> parsed;
    std::set<S> guids, owned;
    bool cmi = false;
    bool message_table = false;
    std::set<uint32_t> message_ids; // unique across all message tables
    for (auto p = xmlFirstElementChild(events); p; p = xmlNextElementSibling(p)) {
        // A manifest message table is compiled into the module's resources.
        // It has no independent registry installer. Only retain an existing
        // table with the same localized inputs and registered publishers.
        // A manifest may split its messages over several tables.
        if (is(p, evt, "messageTable") && only_attrs(p, {})) {
            auto &ids = message_ids;
            const auto before = ids.size();
            for (auto m = xmlFirstElementChild(p); m; m = xmlNextElementSibling(m)) {
                auto value = attr(m, "value"), ref = attr(m, "message"), symbol = attr(m, "symbol");
                bool hex = value.starts_with("0x");
                if (!is(m, evt, "message") || !only_attrs(m, {"value", "message", "symbol", "mid"}) ||
                    // mid is the message compiler's own symbol for the message
                    // (w32time: MID_ERROR_PACKETTEST1 next to its W32TIMEMSG_ symbol).
                    (xmlHasProp(m, BAD_CAST "mid") && (symbol.empty() || !safe(attr(m, "mid")))) ||
                    xmlChildElementCount(m) || value.empty() || value.size() > 10 || ref.empty() ||
                    !message(ref) || (!symbol.empty() && !safe(symbol)))
                    return false;
                uint32_t id;
                auto [end, ec] = std::from_chars(value.data() + (hex ? 2 : 0),
                                                 value.data() + value.size(), id, hex ? 16 : 10);
                if (ec != std::errc{} || end != value.data() + value.size() || !ids.insert(id).second ||
                    ids.size() > 4096)
                    return false;
            }
            if (ids.size() == before)
                return false;
            message_table = true;
            continue;
        }
        if (is(p, evt, "cmi") && !cmi && !p->children && only_attrs(p, {})) {
            cmi = true;
            continue;
        }
        if (!is(p, evt, "provider") ||
            !only_attrs(p, {"guid", "name", "symbol", "message", "messageFileName", "resourceFileName",
                            "parameterFileName", "controlGuid","namespace"}) ||
            xmlChildElementCount(p) > 1 || parsed.size() >= 64)
            return false;
        EventProvider provider{lower(attr(p, "guid")),
                               attr(p, "name"),
                               attr(p, "resourceFileName"),
                               attr(p, "parameterFileName"),
                               {}};
        const auto &guid = provider.guid;
        if (xmlHasProp(p, BAD_CAST "namespace")) {
            auto ns = attr(p, "namespace");
            if (ns.size() > 255)
                return false;
            for (size_t pos = 0;;) {
                auto end = ns.find('.', pos);
                auto id = ns.substr(pos, end - pos);
                if (id.empty() || (id.front() >= '0' && id.front() <= '9') ||
                    id.find_first_not_of(
                        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != S::npos)
                    return false;
                if (end == S::npos)
                    break;
                pos = end + 1;
            }
            provider.has_code_namespace = true;
            provider.check_template = true;
        }
        if (xmlHasProp(p, BAD_CAST "controlGuid")) {
            provider.control_guid = lower(attr(p, "controlGuid"));
            std::array<uint8_t, 16> id;
            S suffix;
            for (char c : guid)
                if (c != '{' && c != '}' && c != '-')
                    suffix += c;
            if (!parse_windows_guid(provider.control_guid, id) || provider.control_guid == guid ||
                !lower(provider.provider).ends_with("_" + suffix) || xmlChildElementCount(p) ||
                xmlHasProp(p, BAD_CAST "message") || !provider.parameters.empty())
                return false;
        }
        if (guid.size() != 38 || guid.front() != '{' || guid.back() != '}' || !guids.insert(guid).second)
            return false;
        for (size_t i = 1; i < 37; i++) {
            bool dash = i == 9 || i == 14 || i == 19 || i == 24;
            if (dash ? guid[i] != '-' : S("0123456789abcdef").find(guid[i]) == S::npos)
                return false;
        }
        // A module under System32, SystemApps or Program Files, in any
        // subdirectory (spool\tools\printbrmengine.exe, drivers\umdf\iddcx.dll,
        // Windows Photo Viewer\PhotoAcq.dll, MicrosoftWindows.Client.CBS_cw5n1h2txyewy\
        // ApplicationLogMessages.dll); WINEVT stores the path as declared.
        auto system_file = [&](const S &raw) {
            S path = event_system_path(raw);
            std::string_view tail;
            for (std::string_view root :
                 {"%systemroot%\\system32\\", "%systemroot%\\systemapps\\", "%programfiles%\\",
                  "%systemroot%\\uus\\%processor_architecture%\\"})
                if (path.starts_with(root)) {
                    tail = std::string_view(path).substr(root.size());
                    break;
                }
            if (tail.empty())
                return false;
            unsigned depth = 0;
            for (size_t pos = 0;; ++depth) {
                auto end = tail.find('\\', pos);
                if (depth > 6 || !label(S(tail.substr(pos, end - pos))))
                    return false;
                if (end == std::string_view::npos)
                    return true;
                pos = end + 1;
            }
        };
        // WINEVT stores ParameterFileName as a semicolon-separated search
        // list in one REG_EXPAND_SZ. Validate each path and retain its order.
        auto parameter_files = [&](const S &list) {
            if (list.size() > 4096)
                return false;
            std::set<S> seen;
            for (size_t pos = 0;;) {
                auto end = list.find(';', pos);
                auto path = list.substr(pos, end - pos);
                if (!system_file(path) || !seen.insert(lower(path)).second || seen.size() > 32)
                    return false;
                if (end == S::npos)
                    return true;
                pos = end + 1;
            }
        };
        const auto lower_module = lower(provider.module);
        bool local_module =
            safe(provider.module) && (lower_module.ends_with(".dll") || lower_module.ends_with(".exe"));
        auto msg = attr(p, "message");
        // A literal message equal to the provider name (IE-SmartScreen) is
        // compiled into the template only; WINEVT records no message for it.
        if (msg != attr(p, "name") && !message(msg)) {
            if (!msg.starts_with("$(string.") || !msg.ends_with(')') ||
                !safe(msg.substr(9, msg.size() - 10)))
                return false;
            if (unique(events->parent->parent, asm3, "localization", false) ||
                lower(provider.module).ends_with(".exe"))
                provider.inherited_message_refs.insert("");
            else
                provider.compiled_message = true;
            provider.check_template = true;
        }
        // WINEVT stores both names as declared; they may spell the same file
        // differently (%windir% for messages, %SystemRoot% for resources).
        const auto message_file = attr(p, "messageFileName");
        // The symbol only names the provider for the message compiler; it may be
        // absent (AgenticPlatform-IsoEnvBroker 9278).
        if (!label(provider.provider) || (xmlHasProp(p, BAD_CAST "symbol") && !safe(attr(p, "symbol"))) ||
            (!system_file(provider.module) && !local_module) ||
            event_system_path(message_file) != event_system_path(provider.module) ||
            (!provider.parameters.empty() && !parameter_files(provider.parameters)))
            return false;
        if (lower(message_file) != lower(provider.module))
            provider.message_module = message_file;
        // An empty <channels/> group declares no channel.
        auto group = xmlFirstElementChild(p);
        if (group && (!is(group, evt, "channels") || !only_attrs(group, {})))
            return false;
        uint32_t next = 16;
        std::set<S> explicit_names;
        std::set<uint32_t> explicit_ids;
        std::set<S> ids, names;
        for (auto ch = xmlFirstElementChild(group); ch; ch = xmlNextElementSibling(ch)) {
            S name = attr(ch, "name"), chid = attr(ch, "chid");
            // A channel without chid (wlansvc's WLAN-Driver/Analytic) is known by its name.
            if (chid.empty() && !xmlHasProp(ch, BAD_CAST "chid"))
                chid = name;
            if (!channel_name(chid) || !ids.insert(chid).second || !names.insert(lower(name)).second ||
                provider.channels.size() >= 64)
                return false;
            // An imported channel may carry its description as text; only the
            // reference itself is registered.
            if (is(ch, evt, "importChannel") && !xmlChildElementCount(ch) &&
                only_attrs(ch, {"chid", "name", "symbol"}) &&
                (attr(ch, "symbol").empty() || safe(attr(ch, "symbol"))) && channel_name(name)) {
                // Well-known channel ids (WINEVT ChannelReferences on the base image):
                // System 8, Application 9, Security 10.
                const auto id = name == "System"        ? 8U
                                : name == "Application" ? 9U
                                : name == "Security"    ? 10U
                                                        : UINT32_MAX;
                provider.channels.push_back({name, id, 0, true, {}});
                continue;
            }
            if (!is(ch, evt, "channel") ||
                !only_attrs(ch, {"chid", "name", "symbol", "type", "enabled", "message", "isolation",
                                 "access", "value"}) ||
                (!attr(ch, "symbol").empty() && !safe(attr(ch, "symbol"))))
                return false;
            auto reference = attr(ch, "message");
            if (!message(reference)) {
                if (!reference.starts_with("$(string.") || !reference.ends_with(')') ||
                    !safe(reference.substr(9, reference.size() - 10)))
                    return false;
                provider.inherited_message_refs.insert(name);
                if (provider.compiled_message) {
                    provider.inherited_message_refs.insert("");
                    provider.compiled_message = false;
                }
                provider.check_template = true;
            }
            if (!channel_name(name) || !owned.insert(lower(name)).second)
                return false;
            S kind = attr(ch, "type"), en = attr(ch, "enabled");
            if (kind != "Analytic" && kind != "Operational" && kind != "Debug" && kind != "Admin")
                return false;
            if (!en.empty() && en != "true" && en != "false")
                return false;
            // Preserve user-controlled analytic policy; operational defaults
            // are compared with the explicit declaration where supplied.
            std::optional<bool> policy;
            if (!en.empty())
                policy = en == "true";
            S isolation = attr(ch, "isolation");
            if (!isolation.empty() && isolation != "System" && isolation != "Application" &&
                isolation != "Custom")
                return false;
            uint32_t id = next++;
            if (xmlHasProp(ch, BAD_CAST "value")) {
                auto text = attr(ch, "value");
                auto [p, ec] = std::from_chars(text.data(), text.data() + text.size(), id);
                if (ec != std::errc{} || p != text.data() + text.size() || id < 16 || id > 255 ||
                    !explicit_ids.insert(id).second)
                    return false;
                explicit_names.insert(name);
                provider.check_template = true;
            }
            EventReference ref{name,
                               id,
                               kind == "Admin"         ? 0U
                               : kind == "Operational" ? 1U
                               : kind == "Analytic"    ? 2U
                                                       : 3U,
                               false,
                               policy,
                               isolation == "System"   ? 1U
                               : isolation == "Custom" ? 2U
                                                       : 0U,
                               attr(ch, "access"),
                               {}};
            if (ref.access.size() > 4096 || (xmlHasProp(ch, BAD_CAST "access") && ref.access.empty()))
                return false;
            if (isolation == "Custom" && ref.access.empty()) {
                // Only retain an inherited channel with an existing policy.
                // The runtime verifies its publisher, ACL, type and resource.
                provider.check_template = true;
                provider.inherited_channel_access = true;
            }
            std::set<S> sections;
            for (auto part = xmlFirstElementChild(ch); part; part = xmlNextElementSibling(part)) {
                const bool logging = is(part, evt, "logging");
                if ((!logging && !is(part, evt, "publishing")) || !only_attrs(part, {}) ||
                    !xmlChildElementCount(part) ||
                    !sections.insert(logging ? "logging" : "publishing").second)
                    return false;
                for (auto opt = xmlFirstElementChild(part); opt; opt = xmlNextElementSibling(opt)) {
                    if (!only_attrs(opt, {}) || xmlChildElementCount(opt))
                        return false;
                    auto value = take(xmlNodeGetContent(opt));
                    S key;
                    uint32_t setting = 0;
                    if (logging && is(opt, evt, "retention")) {
                        key = "Retention";
                        if (value != "true" && value != "false")
                            return false;
                        // WINEVT persists logging retention as a DWORD
                        // with all bits set for true (distinct from Enabled).
                        setting = value == "true" ? UINT32_MAX : 0;
                    } else if (!logging && is(opt, evt, "clockType") && value == "QPC") {
                        key = "ClockType";
                        setting = 1;
                    } else if (!logging && is(opt, evt, "keywords")) {
                        // WINEVT splits the 64-bit keyword mask into two DWORDs.
                        auto s = std::string_view(value);
                        bool hex = s.starts_with("0x") || s.starts_with("0X");
                        if (hex)
                            s.remove_prefix(2);
                        uint64_t mask = 0;
                        auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), mask, hex ? 16 : 10);
                        if (s.empty() || ec != std::errc{} || end != s.data() + s.size() ||
                            !ref.settings.emplace("KeywordsUpper", uint32_t(mask >> 32)).second)
                            return false;
                        key = "KeywordsLower";
                        setting = uint32_t(mask);
                    } else if (!logging && is(opt, evt, "controlGuid")) {
                        std::array<uint8_t, 16> g{};
                        if (!parse_windows_guid(value, g) ||
                            !ref.text_settings.emplace("ControlGuid", value).second)
                            return false;
                        continue;
                    } else if (!logging && is(opt, evt, "level")) {
                        key = "Level";
                        auto s = std::string_view(value);
                        bool hex = s.starts_with("0x");
                        if (hex)
                            s.remove_prefix(2);
                        auto [end, ec] =
                            std::from_chars(s.data(), s.data() + s.size(), setting, hex ? 16 : 10);
                        if (ec != std::errc{} || end != s.data() + s.size() || setting > 255)
                            return false;
                    } else if (!logging && is(opt, evt, "maxBuffers")) {
                        // WINEVT Channels\<name>\MaxBuffers (WinRM Analytic: 60).
                        key = "MaxBuffers";
                        auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), setting);
                        if (ec != std::errc{} || end != value.data() + value.size() || !setting)
                            return false;
                    } else if (!logging && is(opt, evt, "latency")) {
                        // The flush latency in seconds, beside BufferSize under the same
                        // publishing element (Remotefs-Rdbss/Diagnostic 9278: 30).
                        key = "Latency";
                        auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), setting);
                        if (ec != std::errc{} || end != value.data() + value.size())
                            return false;
                    } else if ((logging && is(opt, evt, "maxSize")) ||
                               (!logging && is(opt, evt, "bufferSize"))) {
                        key = logging ? "MaxSize" : "BufferSize";
                        uint64_t sz;
                        auto [ptr, ec] = std::from_chars(value.data(), value.data() + value.size(), sz);
                        if (ec != std::errc{} || ptr != value.data() + value.size() || !sz ||
                            (!logging && sz > UINT32_MAX))
                            return false;
                        if (logging && !ref.settings.emplace("MaxSizeUpper", uint32_t(sz >> 32)).second)
                            return false;
                        setting = uint32_t(sz);
                    } else
                        return false;
                    if (!ref.settings.emplace(key, setting).second)
                        return false;
                }
            }
            provider.channels.push_back(std::move(ref));
        }
        if (provider.check_template || std::any_of(provider.channels.begin(), provider.channels.end(),
                                                   [](const auto &c) { return c.id == UINT32_MAX; }))
            for (auto &c : provider.channels)
                if (!c.imported && !explicit_names.contains(c.name))
                    c.id = UINT32_MAX;
        parsed.push_back(std::move(provider));
    }
    if (!cmi || parsed.empty() || !out.event_providers.empty())
        return false;
    // A plain x86 copy (msmpeg2enc in the WOW64 codecs package) is a WOW copy too.
    if (wow_arch(out.assembly.arch) || out.assembly.arch == "x86") {
        constexpr std::string_view sys = "%systemroot%\\system32\\";
        // A message table is the native winner's too (wlansvc): the WOW copy must
        // equal its declaration (native contract) and registers nothing itself.
        if (!std::all_of(parsed.begin(), parsed.end(), [&](const auto &p) {
                auto m = event_system_path(p.module);
                // Or the native kernel driver's resources (dam.sys).
                const bool driver = m.starts_with(S(sys) + "drivers\\") && m.ends_with(".sys") &&
                                    safe(m.substr(sys.size() + 8));
                return m.starts_with(sys) &&
                       (driver || ((m.ends_with(".dll") || m.ends_with(".exe")) && safe(m.substr(sys.size())))) &&
                       // parameterFileName may name the message module itself (TtlsAuth.dll).
                       p.control_guid.empty() && (p.parameters.empty() || lower(p.parameters) == lower(p.module));
            }))
            return false;
        out.native_contracts.insert("instrumentation");
    }
    out.event_providers = std::move(parsed);
    out.event_message_table = message_table && !wow_arch(out.assembly.arch) && out.assembly.arch != "x86";
    return true;
}
bool service_name(const S &s) {
    return !s.empty() && s.size() <= 256 &&
           s.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") ==
               s.npos;
}
// WinHTTP retains its ABI version (5.1), its resources use 6.0 and its
// SCM category uses the OS version (10.0). The build and revision agree.
bool winhttp_version(const CsiIdentity &owner, const S &version, std::string_view prefix) {
    return owner.name == "Microsoft.Windows.WinHTTP" && owner.token == "31bf3856ad364e35" &&
           owner.version.starts_with("5.1.") && version.starts_with(prefix) &&
           version.substr(prefix.size()) == owner.version.substr(4);
}
// A component that keeps its own major and minor version (WinHTTP 5.1,
// WindowsSearchEngine 7.0) names its SCM category with the OS version.
bool os_category_version(const CsiIdentity &owner, const S &version) {
    const auto minor = owner.version.find('.');
    const auto build = minor == S::npos ? S::npos : owner.version.find('.', minor + 1);
    return build != S::npos && owner.token == "31bf3856ad364e35" && !owner.version.starts_with("10.0.") &&
           version == "10.0" + owner.version.substr(build);
}
bool os_loader_membership(xmlNode *entry, const CsiIdentity &component) {
    if (!is(entry, asm3, "categoryMembership") || !only_attrs(entry, {}) ||
        xmlChildElementCount(entry) != 1)
        return false;
    auto id = xmlFirstElementChild(entry);
    return is(id, asm3, "id") && !xmlChildElementCount(id) &&
           only_attrs(id, {"name", "version", "publicKeyToken", "buildType", "language",
                           "processorArchitecture"}) &&
           attr(id, "name") == "Microsoft-Windows-Base Technologies-OS Loader" &&
           attr(id, "version") == component.version && attr(id, "buildType") == "release" &&
           component.token == "31bf3856ad364e35" && attr(id, "publicKeyToken") == component.token &&
           attr(id, "language") == "neutral" && component.language == "neutral" &&
           attr(id, "processorArchitecture") == component.arch;
}
bool security_provider_membership(xmlNode *m, CbsComponent &c) {
    if (!native_arch(c.assembly.arch) || !c.retained_security_provider.empty() ||
        !is(m, asm3, "categoryMembership") || !only_attrs(m, {}) || xmlChildElementCount(m) != 2)
        return false;
    auto id = xmlFirstElementChild(m), inst = xmlNextElementSibling(id),
         order = xmlFirstElementChild(inst);
    if (!is(id, asm3, "id") || xmlChildElementCount(id) ||
        !only_attrs(id, {"name", "typeName", "version", "publicKeyToken"}) ||
        attr(id, "name") != "Microsoft.Windows.Categories" ||
        attr(id, "typeName") != "SecurityProvider" || attr(id, "version") != "1.0.0.0" ||
        attr(id, "publicKeyToken") != "365143bb27e7ac8b" || !is(inst, asm3, "categoryInstance") ||
        !only_attrs(inst, {"subcategory"}) || attr(inst, "subcategory") != "SecurityProviders" ||
        xmlChildElementCount(inst) != 1 || !is(order, asm3, "providerOrder") ||
        !only_attrs(order, {"name", "position"}) || xmlChildElementCount(order) ||
        attr(order, "position") != "last")
        return false;
    auto name = lower(attr(order, "name"));
    if (!service_name(name) || !name.ends_with(".dll"))
        return false;
    c.retained_security_provider = std::move(name);
    return true;
}
bool provider_order_membership(xmlNode *m, CbsComponent &c) {
    auto id = xmlFirstElementChild(m);
    if (!is(m, asm3, "categoryMembership") || !only_attrs(m, {}) || !is(id, asm3, "id") ||
        !only_attrs(id, {"name", "version", "publicKeyToken", "typeName"}) || xmlChildElementCount(id) ||
        attr(id, "name") != "Microsoft.Windows.Categories" || attr(id, "version") != "1.0.0.0" ||
        attr(id, "publicKeyToken") != "365143bb27e7ac8b" || attr(id, "typeName") != "Network" ||
        xmlChildElementCount(m) != 3 || !c.retained_network_provider.empty())
        return false;
    S provider;
    std::set<S> views;
    for (auto inst = xmlNextElementSibling(id); inst; inst = xmlNextElementSibling(inst)) {
        auto order = xmlFirstElementChild(inst);
        auto view = attr(inst, "subcategory");
        auto name = attr(order, "name");
        if (!is(inst, asm3, "categoryInstance") || !only_attrs(inst, {"subcategory"}) ||
            (view != "HwOrder\\ProviderOrder" && view != "Order\\ProviderOrder") ||
            !views.insert(view).second || xmlChildElementCount(inst) != 1 ||
            !is(order, asm3, "providerOrder") || !only_attrs(order, {"name", "position"}) ||
            xmlChildElementCount(order) || attr(order, "position") != "first" || !service_name(name) ||
            (!provider.empty() && provider != name))
            return false;
        provider = name;
    }
    c.retained_network_provider = std::move(provider);
    return true;
}
bool read_service_instance(xmlNode *id, xmlNode *instance, xmlNode *n, CbsComponent &out) {
    const bool typed = only_attrs(id, {"name", "version", "publicKeyToken", "typeName"});
    const bool qualified =
        only_attrs(id, {"name", "version", "publicKeyToken", "buildType", "language",
                        "processorArchitecture", "versionScope"}) &&
        attr(id, "buildType") == "release" && attr(id, "language") == out.assembly.language &&
        attr(id, "processorArchitecture") == out.assembly.arch && !out.assembly.scope.empty() &&
        lower(attr(id, "versionScope")) == lower(out.assembly.scope);
    if (!typed && !qualified)
        return false;
    if (typed && attr(id, "name") == "Microsoft.Windows.Categories" &&
        attr(id, "typeName") == "SvcHost" && attr(id, "version") == "1.0.0.0" &&
        attr(id, "publicKeyToken") == "365143bb27e7ac8b" && only_attrs(instance, {"subcategory"}) &&
        is(n, asm3, "serviceGroup") && only_attrs(n, {"position", "serviceName"}) &&
        !xmlChildElementCount(n) &&
        (attr(n, "position") == "last" || attr(n, "position") == "any" || attr(n, "position") == "first")) {
        ServiceGroup g{attr(instance, "subcategory"), attr(n, "serviceName"), attr(n, "position") == "first"};
        if (!service_name(g.group) || !service_name(g.service))
            return false;
        out.service_groups.push_back(std::move(g));
        return true;
    }
    xmlNode *first_service = nullptr;
    unsigned service_count = 0;
    for (auto k = xmlFirstElementChild(instance); k; k = xmlNextElementSibling(k))
        if (is(k, asm3, "serviceData") && !service_count++)
            first_service = k;
    if (!first_service)
        return false;
    const bool legacy =
        (only_attrs(id, {"name", "version", "publicKeyToken"}) ||
         (typed && attr(id, "typeName") == "BootCritical" && attr(n, "start") == "boot")) &&
        attr(id, "name") == "Microsoft.Windows.Categories" && attr(id, "version") == "1.0.0.0" &&
        attr(id, "publicKeyToken") == "365143bb27e7ac8b" && !attr(instance, "subcategory").empty() &&
        attr(n, "type") == "kernelDriver" && !attr(n, "group").empty();
    const bool versioned_category = typed && attr(id, "name") == "Microsoft.Windows.Categories" &&
        attr(id, "typeName") == "Service" && attr(id, "version") == out.assembly.version &&
        attr(n,"type") == "win32ShareProcess" && attr(n,"start") == "demand" &&
        lower(attr(instance,"subcategory")) == lower(attr(n,"name"));
    const bool standard =
        (attr(id, "name") == "Microsoft.Windows.Categories.Services" || versioned_category) &&
        ((typed && attr(id, "typeName") == "Service") ||
         (qualified && !attr(instance, "subcategory").empty())) &&
        (attr(id, "version") == out.assembly.version || (typed && attr(id, "version") == "1.0.0.0") ||
         (typed && os_category_version(out.assembly, attr(id, "version")))) &&
        attr(id, "publicKeyToken") == "31bf3856ad364e35";
    const bool existing =
        typed && attr(id, "name") == "Microsoft.Windows.Categories" &&
        attr(id, "version") == "1.0.0.0" && attr(id, "publicKeyToken") == "365143bb27e7ac8b" &&
        attr(id, "typeName") == "Service" && only_attrs(instance, {}) &&
        attr(n, "type") == "win32ShareProcess" && !xmlChildElementCount(n) &&
        only_attrs(n, {"name", "displayName", "errorControl", "start", "type", "description",
                       "dependOnService", "group", "imagePath", "objectName"});
    // Other spellings of the same category: either Microsoft key, no type
    // (SerCx2), "BootCritical" (MsSecFlt), or the service's own name
    // (SensorDataService). SCM gets the service declared inside; the category
    // itself is stored nowhere (arm64 28000.4 image that Setup installs).
    const auto category_name = attr(id, "name"), category_type = attr(id, "typeName");
    const bool spelled =
        !standard && !legacy && !existing &&
        (category_name == "Microsoft.Windows.Categories" ||
         category_name == "Microsoft.Windows.Categories.Services" ||
         (service_count == 1 && lower(category_name) == lower(attr(first_service, "name")))) &&
        (attr(id, "publicKeyToken") == "31bf3856ad364e35" ||
         attr(id, "publicKeyToken") == "365143bb27e7ac8b") &&
        (qualified || category_type.empty() || category_type == "Service" || category_type == "BootCritical") &&
        (attr(id, "version") == "1.0.0.0" || attr(id, "version") == out.assembly.version ||
         os_category_version(out.assembly, attr(id, "version")));
    const bool scm = standard || spelled;
    // A svchost group named next to the service (svsvc, wephostsvc) registers
    // nothing: the group's list comes from a SvcHost category or registry value.
    if (scm && service_count == 1 && is(n, asm3, "serviceGroup") &&
        only_attrs(n, {"position", "serviceName"}) && !xmlChildElementCount(n) &&
        lower(attr(n, "serviceName")) == lower(attr(first_service, "name")))
        return true;
    auto category = attr(instance, "subcategory");
    // An instance of a svchost service may carry another label than the service's
    // name: its svchost group (WinHTTP 9457: WinHttpAutoProxySvc under
    // LocalServiceHttp) or its DLL (WSAIFabricSvc under WSAIFabricHost). The image
    // Setup installs (arm64 26300.9457) registers both services under their own
    // names and stores the label nowhere.
    const bool group_label = scm && typed && service_count == 1 && service_name(category) &&
                             lower(attr(n, "imagePath")).starts_with("%systemroot%\\system32\\svchost.exe -k ");
    // A driver may be filed under its library (GPIOClx0101 under msgpioclx,
    // SerCx2 under SerCx) or feature (ReFSv1 under ReFS).
    const bool kernel = attr(n, "type") == "kernelDriver" || attr(n, "type") == "fileSystemDriver" ||
                        attr(n, "type") == "recognizerDriver";
    const bool driver_label = scm && kernel && service_count == 1 && service_name(category);
    bool alias = scm && typed && service_count == 1 && service_name(category) &&
                 lower(category) != lower(attr(n, "name")) && attr(n, "type") == "win32ShareProcess";
    if (alias) {
        // A subcategory alone is not an SCM alias. Other installers can
        // use it as a grouping label; leave those to their own parsers.
        unsigned matches = 0;
        auto root = xmlDocGetRootElement(n->doc);
        auto path = lower("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\" + attr(n, "name"));
        for (auto group = xmlFirstElementChild(root); group; group = xmlNextElementSibling(group)) {
            if (!is(group, asm3, "registryKeys"))
                continue;
            for (auto k = xmlFirstElementChild(group); k; k = xmlNextElementSibling(k)) {
                if (!is(k, asm3, "registryKey") || lower(attr(k, "keyName")) != path)
                    continue;
                for (auto v = xmlFirstElementChild(k); v; v = xmlNextElementSibling(v))
                    if (is(v, asm3, "registryValue") && only_attrs(v, {"name", "value", "valueType"}) &&
                        !xmlChildElementCount(v) && lower(attr(v, "name")) == "alias" &&
                        attr(v, "valueType") == "REG_SZ" && lower(attr(v, "value")) == lower(category))
                        ++matches;
            }
        }
        if (matches != 1) {
            if (!group_label)
                return false;
            alias = false;
        }
    }
    if ((!scm && !legacy && !existing) ||
        (!only_attrs(instance, {"subcategory"}) ||
         (!alias && !group_label && !driver_label && xmlHasProp(instance, BAD_CAST "subcategory") &&
          lower(attr(instance, "subcategory")) != lower(attr(first_service, "name")))) ||
        (n != first_service &&
         !(scm && typed &&
           (attr(n, "type") == "kernelDriver"
                ? attr(first_service, "type") == "kernelDriver"
                // netprofm and nlasvc: two services of one svchost group.
                : !kernel && attr(n, "type") == attr(first_service, "type") &&
                      attr(n, "imagePath") == attr(first_service, "imagePath")))) ||
        !is(n, asm3, "serviceData") ||
        !only_attrs(n, {"name", "displayName", "errorControl", "start", "type", "description",
                        "dependOnService", "dependOnGroup", "imagePath", "objectName", "sidType", "group",
                        "startAfterInstall", "failureActionsFlag", "requiredPrivileges", "tag","launchProtected"}) ||
        !only_children(n, asm3, {"securityDescriptor", "failureActions", "serviceTrigger"}))
        return false;
    ServiceEntry v;
    v.inherited_driver = legacy;
    v.verify_existing_service = existing;
    if (alias)
        v.alias = category;
    v.name = attr(n, "name");
    v.display = attr(n, "displayName");
    v.description = attr(n, "description");
    if (auto raw = attr(n, "dependOnService"); !raw.empty()) {
        std::set<S> seen;
        size_t start = 0;
        while (start <= raw.size()) {
            auto end = raw.find(',', start);
            auto name = raw.substr(start, end - start);
            // SCM gets the names without the blank after a comma (CDPSvc).
            name.erase(0, name.find_first_not_of(' '));
            if (!service_name(name) || lower(name) == lower(v.name) ||
                !seen.insert(lower(name)).second || seen.size() > 128)
                return false;
            v.dependencies.push_back(std::move(name));
            if (end == S::npos)
                break;
            start = end + 1;
        }
    }
    if (xmlHasProp(n, BAD_CAST "dependOnGroup")) {
        // Load-order groups, whose names have blanks (cdfs: SCSI CDROM Class).
        const auto raw = attr(n, "dependOnGroup");
        for (size_t start = 0;;) {
            const auto end = raw.find(',', start);
            auto name = raw.substr(start, end - start);
            if (!scm || name.empty() || name.size() > 128 || name.front() == ' ' || name.back() == ' ' ||
                name.find_first_not_of(
                    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_.") != S::npos ||
                v.group_dependencies.size() >= 128)
                return false;
            v.group_dependencies.push_back(std::move(name));
            if (end == S::npos)
                break;
            start = end + 1;
        }
    }
    v.command = attr(n, "imagePath");
    v.account = attr(n, "objectName");
    if (xmlHasProp(n, BAD_CAST "launchProtected")) {
        constexpr std::string_view sys = "%systemroot%\\system32\\";
        const auto path = lower(v.command);
        const auto level = attr(n, "launchProtected");
        if (!scm || !typed || !native_arch(out.assembly.arch) ||
            (level != "windows" && level != "windowsLight" && level != "antimalwareLight"))
            return false;
        v.launch_protected = level == "windows" ? 1 : level == "windowsLight" ? 2 : 3;
        // A protected executable of its own must stay the signed one that is
        // installed. A service in svchost.exe (AppXSvc, WaaSMedicSvc) or in
        // Defender's directory names no System32 file of this component.
        if (level != "antimalwareLight" && attr(n, "type") == "win32OwnProcess" && path.starts_with(sys) &&
            path.ends_with(".exe") && service_name(path.substr(sys.size())))
            v.protected_executable = path.substr(sys.size());
    }
    const bool per_user = attr(n, "type") == "win32UserShareProcess" || attr(n, "type") == "win32UserOwnProcess";
    if (xmlHasProp(n, BAD_CAST "tag")) {
        auto raw = attr(n, "tag");
        uint32_t value = 0;
        auto [end, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), value);
        if (!kernel || !value || ec != std::errc{} || end != raw.data() + raw.size() ||
            (attr(n, "group").empty() && !(scm && typed && attr(n, "type") == "kernelDriver" &&
                                           attr(n, "start") == "demand" && v.dependencies.size() == 1)))
            return false;
        v.tag = value;
    }
    v.group = attr(n, "group");
    if (n != first_service && kernel) {
        auto first = first_service;
        v.paired_display_driver = scm && typed && native_arch(out.assembly.arch) &&
                                  out.assembly.name == "Microsoft-Windows-LDDMCore" &&
                                  xmlChildElementCount(instance) == 2 && v.group == "Video Init" &&
                                  attr(first, "group") == v.group && lower(v.name) == "cdd" &&
                                  lower(v.command) == "\\systemroot\\system32\\cdd.dll" &&
                                  lower(attr(first, "name")) == "dxgkrnl" &&
                                  lower(attr(first, "imagePath")) == "system32\\drivers\\dxgkrnl.sys" &&
                                  attr(n, "start") == "demand" && attr(first, "start") == "boot" &&
                                  v.tag == 1 && attr(first, "tag") == "1";
        if (!v.paired_display_driver &&
            (v.group.empty() || v.group != attr(first, "group") || attr(n, "start") != "demand" ||
             attr(first, "start") != "demand" || v.tag || xmlHasProp(first, BAD_CAST "tag")))
            return false;
        v.group_sibling = attr(first, "name");
    }
    auto after = attr(n, "startAfterInstall");
    if (!v.group.empty() &&
        (v.group.size() > 128 || v.group.front() == ' ' || v.group.back() == ' ' ||
         v.group.find_first_not_of(
             "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_.") != S::npos))
        return false;
    if (!after.empty()) {
        // Whether a live installation starts the service at once, and waits for
        // it (synchronous: Spooler, and LPDSVC, which is disabled). Nothing of
        // it is stored; from an offline image an automatic service starts at
        // the next boot.
        if (after != "asynchronous" && (after != "synchronous" || kernel || per_user))
            return false;
    }
    v.default_driver_path = scm && typed && attr(n, "type") == "fileSystemDriver" &&
                            attr(n, "start") == "demand" && v.group == "Boot File System" &&
                            !xmlChildElementCount(n) &&
                            only_attrs(n, {"name", "type", "start", "errorControl", "group"});
    if (scm && typed && attr(n, "type") == "fileSystemDriver" && attr(n, "start") == "boot" &&
        !xmlChildElementCount(n) && v.group == "FSFilter Compression" && !v.display.empty() &&
        v.dependencies == std::vector<S>{"FltMgr"} &&
        only_attrs(n,
                   {"name", "type", "start", "errorControl", "group", "dependOnService", "displayName"}))
        v.default_driver_path = true;
    v.retained_unnamed_driver =
        scm && typed && attr(n, "type") == "fileSystemDriver" && attr(n, "start") == "demand" &&
        !v.group.empty() && !v.command.empty() &&
        only_attrs(n, {"name", "type", "start", "errorControl", "group", "imagePath"}) &&
        !xmlChildElementCount(n);
    v.no_image_path = scm && kernel && !v.default_driver_path && !xmlHasProp(n, BAD_CAST "imagePath");
    if (!service_name(v.name) ||
        (!v.default_driver_path &&
         (v.display.empty() &&
          (!v.retained_unnamed_driver && (!kernel || xmlHasProp(n, BAD_CAST "displayName"))))) ||
        (v.command.empty() && !v.default_driver_path && !v.no_image_path) || v.command.find("$(") != S::npos)
        return false;
    if (kernel) {
        constexpr std::string_view dir = "system32\\drivers\\";
        auto cmd = lower(v.command);
        if (cmd.starts_with("\\systemroot\\"))
            cmd.erase(0, 12);
        if (!v.account.empty() ||
            (!v.default_driver_path && !v.no_image_path && !v.paired_display_driver &&
             (!cmd.starts_with(dir) || !service_name(cmd.substr(dir.size())) || !cmd.ends_with(".sys"))))
            return false;
    } else if (per_user) {
        // A per-user template may name an account (WpnUserService LocalSystem,
        // AarSvc LocalService); its instances still run as their user.
        const auto account = lower(v.account);
        const bool named = account == "localsystem" || account == "nt authority\\localservice" ||
                           (account.empty() && !xmlHasProp(n, BAD_CAST "objectName"));
        const auto begin = attr(n, "start");
        if (!scm || !typed || !native_arch(out.assembly.arch) || !named ||
            (begin != "demand" && begin != "auto" && begin != "delayedAuto") ||
            (attr(n, "type") == "win32UserShareProcess"
                 ? !lower(v.command).starts_with("%systemroot%\\system32\\svchost.exe -k ")
                 // CredentialEnrollmentManagerUserSvc
                 : !lower(v.command).starts_with("%systemroot%\\system32\\") ||
                       !service_name(v.command.substr(22)) || !lower(v.command).ends_with(".exe")))
            return false;
    } else if (lower(v.account) != "localsystem" && lower(v.account) != "nt authority\\localservice" &&
               lower(v.account) != "nt authority\\networkservice" && lower(v.account) != "nt authority\\system" &&
               // Its own virtual account (McmSvc).
               lower(v.account) != "nt service\\" + lower(v.name))
        return false;
    auto option =
        [](const S &key,
           std::initializer_list<std::pair<const char *, uint32_t>> allowed) -> std::optional<uint32_t> {
        for (auto [name, val] : allowed)
            if (key == name)
                return val;
        return {};
    };
    auto type = option(attr(n, "type"), {{"win32ShareProcess", 32},
                                         {"win32UserShareProcess", 0x60},
                                         {"win32UserOwnProcess", 0x50},
                                         {"win32OwnProcess", 16},
                                         {"win32OwnInteractiveProcess", 0x110},
                                         {"kernelDriver", 1},
                                         {"fileSystemDriver", 2},
                                         {"recognizerDriver", 8}}),
         start = option(attr(n, "start"), {{"auto", 2},
                                           {"delayedAuto", 2},
                                           {"demand", 3},
                                           {"disabled", 4},
                                           {"boot", 0},
                                           {"system", 1}}),
         err = option(attr(n, "errorControl"),
                      {{"ignore", 0}, {"normal", 1}, {"severe", 2}, {"critical", 3}});
    if (!type || !start || !err || (!kernel && *start < 2))
        return false;
    v.type = *type;
    v.start = *start;
    v.delayed_start = attr(n, "start") == "delayedAuto";
    if (v.delayed_start && kernel)
        return false;
    v.error = *err;
    if (auto raw = attr(n, "sidType"); !raw.empty()) {
        v.sid = option(raw, {{"none", 0}, {"unrestricted", 1}, {"restricted", 3}});
        if (!v.sid)
            return false;
    }
    if (xmlHasProp(n, BAD_CAST "failureActionsFlag")) {
        S flag = attr(n, "failureActionsFlag");
        if (flag != "true" && flag != "false")
            return false;
        v.recovery_on_non_crash = flag == "true";
    }
    if (auto list = attr(n, "requiredPrivileges"); !list.empty()) {
        size_t pos = 0;
        std::set<S> seen;
        // Some SCM manifests terminate the privilege list with a comma.
        // This marks the end of the list, not an additional privilege.
        while (pos < list.size()) {
            auto end = list.find(',', pos);
            auto item = list.substr(pos, end - pos);
            // SCM receives plain privilege names. XML lists may put ASCII
            // spaces around commas; do not admit whitespace inside a name.
            auto first = item.find_first_not_of(' ');
            if (first == S::npos)
                return false;
            item = item.substr(first, item.find_last_not_of(' ') - first + 1);
            if (item.size() > 128 || !item.starts_with("Se") || !item.ends_with("Privilege") ||
                item.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") !=
                    S::npos ||
                !seen.insert(item).second || seen.size() > 128)
                return false;
            v.privileges.push_back(std::move(item));
            if (end == S::npos)
                break;
            pos = end + 1;
        }
    }
    for (auto tr = xmlFirstElementChild(n); tr; tr = xmlNextElementSibling(tr))
        if (is(tr, asm3, "serviceTrigger")) {
            // One trigger can watch several RPC interfaces (camsvc has two) or
            // several hardware IDs of a device class (TextInputManagementService).
            const bool rpc = attr(tr, "subtype") == "RPC_INTERFACE_EVENT" && attr(tr, "type") == "NetworkEndpointEvent";
            const bool device = attr(tr, "type") == "DeviceInterfaceArrival";
            const bool ports = attr(tr, "type") == "FirewallPortEvent";
            if (!only_attrs(tr, {"action", "subtype", "type"}) ||
                xmlChildElementCount(tr) > (rpc || device || ports ? 16u : 1u) ||
                v.triggers.size() >= 64)
                return false;
            auto item = xmlFirstElementChild(tr);
            const auto action_name = attr(tr, "action");
            if (!item && attr(tr, "type") == "IPAddressAvailability") {
                const auto subtype = attr(tr, "subtype");
                const bool arrival = subtype == "FIRST_IP_ADDRESS_ARRIVAL" && action_name == "start";
                const bool removal = subtype == "LAST_IP_ADDRESS_REMOVAL" && action_name == "stop";
                if (!arrival && !removal)
                    return false;
                std::array<uint8_t, 16> id{};
                need(parse_windows_guid(arrival ? "{4f27f2de-14e2-430b-a549-7cd48cbc8245}"
                                                : "{cc4ba62a-162e-4648-847a-b6bdf993e335}", id),
                     "invalid IP availability event GUID");
                v.triggers.push_back({2, arrival ? 1U : 2U, 0, {id.begin(), id.end()}, {}});
                continue;
            }
            if (!item && attr(tr, "type") == "DomainAvailability") {
                const auto subtype = attr(tr, "subtype");
                const bool join = subtype == "DOMAIN_JOIN";
                if ((!join && subtype != "DOMAIN_LEAVE") || (action_name != "start" && action_name != "stop"))
                    return false;
                std::array<uint8_t, 16> id{};
                need(parse_windows_guid(join ? "{1ce20aba-9851-4421-9430-1ddeb766e809}"
                                             : "{ddaf516e-58c2-4866-9574-c3b615d42ea1}", id),
                     "invalid domain service trigger GUID");
                v.triggers.push_back({3, action_name == "start" ? 1U : 2U, 0, {id.begin(), id.end()}, {}});
                continue;
            }
            if (action_name != "start" && !(ports && action_name == "stop"))
                return false;
            if (!item) {
                std::array<uint8_t, 16> id;
                auto kind = attr(tr, "type");
                // An aggregate of other events (CDPSvc) names nothing but its GUID.
                if (kind == "AggregateEvent" && parse_windows_guid(attr(tr, "subtype"), id)) {
                    v.triggers.push_back({30, 1, 0, {id.begin(), id.end()}, {}});
                    continue;
                }
                if (kind == "GroupPolicyChange") {
                    const auto scope = attr(tr, "subtype");
                    if (scope != "MACHINE_POLICY_PRESENT" && scope != "USER_POLICY_PRESENT")
                        return false;
                    need(parse_windows_guid(scope == "MACHINE_POLICY_PRESENT" ? "{659fcae6-5bdb-4da9-b1ff-ca2a178d46e0}"
                                                                              : "{54fb46c8-f089-464c-b1fd-59d1b62c3b50}", id),
                         "invalid group policy service trigger GUID");
                    v.triggers.push_back({5, 1, 0, {id.begin(), id.end()}, {}});
                    continue;
                }
                if ((kind != "Custom" && kind != "DeviceInterfaceArrival") ||
                    !parse_windows_guid(attr(tr, "subtype"), id))
                    return false;
                v.triggers.push_back({kind == "Custom" ? 20U : 1U, 1, 0, {id.begin(), id.end()}, {}});
                continue;
            }
            if (!is(item, asm3, "triggerData") || !only_attrs(item, {"type", "value"}) ||
                xmlChildElementCount(item))
                return false;
            ServiceTrigger action;
            action.action = 1;
            auto label = attr(item, "value");
            if ((rpc || device) && attr(item, "type") == "string") {
                auto interface = [&](const S &label) {
                    if (device) // a hardware ID such as HID_DEVICE_UP:000D_U:0001
                        return !label.empty() && label.size() <= 200 &&
                               std::ranges::all_of(label, [](unsigned char c) { return c > ' ' && c < 0x7f; });
                    std::array<uint8_t, 16> first{}, second{};
                    auto colon = label.find(':');
                    return parse_windows_guid("{" + label.substr(0, colon) + "}", first) &&
                           (colon == S::npos ||
                            (parse_windows_guid("{" + label.substr(colon + 1) + "}", second) && first != second));
                };
                if (!interface(label))
                    return false;
                action.type = rpc ? 6 : 1;
                action.data_type = 2;
                action.data = reg_utf16(label);
                for (auto next = xmlNextElementSibling(item); next; next = xmlNextElementSibling(next)) {
                    if (!is(next, asm3, "triggerData") || !only_attrs(next, {"type", "value"}) ||
                        xmlChildElementCount(next) || attr(next, "type") != "string" || !interface(attr(next, "value")))
                        return false;
                    action.more.push_back(reg_utf16(attr(next, "value")));
                }
                action.subtype = {0x67, 0xd1, 0x90, 0xbc, 0x70, 0x94, 0x39, 0x41,
                                  0xa9, 0xba, 0xbe, 0x0b, 0xbb, 0xf5, 0xb7, 0x4d};
                if (device) {
                    std::array<uint8_t, 16> id{};
                    if (!parse_windows_guid(attr(tr, "subtype"), id))
                        return false;
                    action.subtype.assign(id.begin(), id.end());
                }
            } else if (attr(tr, "type") == "Custom" && attr(item, "type") == "kwAny") {
                // An ETW provider's keyword mask: eight bytes, little endian.
                std::array<uint8_t, 16> id{};
                uint64_t mask = 0;
                if (!parse_windows_guid(attr(tr, "subtype"), id) || !label.starts_with("0x") || label.size() > 18)
                    return false;
                auto [e, ec] = std::from_chars(label.data() + 2, label.data() + label.size(), mask, 16);
                if (ec != std::errc{} || e != label.data() + label.size())
                    return false;
                action.type = 20;
                action.data_type = 4;
                for (unsigned i = 0; i < 8; i++)
                    action.data.push_back(mask >> (8 * i));
                action.subtype.assign(id.begin(), id.end());
            } else if (attr(tr, "type") == "Custom" && attr(item, "type") == "string") {
                std::array<uint8_t, 16> id{};
                if (!parse_windows_guid(attr(tr, "subtype"), id) || label.empty() || label.size() > 512)
                    return false;
                action.type = 20;
                action.data_type = 2;
                action.data = reg_utf16(label);
                action.subtype.assign(id.begin(), id.end());
            } else if (attr(tr, "type") == "Custom" && attr(item, "type") == "binary") {
                std::array<uint8_t, 16> id{};
                if (!parse_windows_guid(attr(tr, "subtype"), id) || label.empty() || label.size() % 2 || label.size() > 2048)
                    return false;
                action.type = 20;
                action.data_type = 1;
                for (size_t i = 0; i < label.size(); i += 2) {
                    unsigned b;
                    auto [e, ec] = std::from_chars(label.data() + i, label.data() + i + 2, b, 16);
                    if (ec != std::errc{} || e != label.data() + i + 2)
                        return false;
                    action.data.push_back(b);
                }
                action.subtype.assign(id.begin(), id.end());
            } else if (ports) {
                // "PORT;PROTOCOL[;IMAGE[;SERVICE]]" becomes a list of strings.
                const auto subtype = attr(tr, "subtype");
                if (subtype != "FIREWALL_PORT_OPEN" && subtype != "FIREWALL_PORT_CLOSE")
                    return false;
                std::array<uint8_t, 16> id{};
                need(parse_windows_guid(subtype == "FIREWALL_PORT_OPEN" ? "{b7569e07-8421-4ee0-ad10-86915afdad09}"
                                                                        : "{a144ed38-8e12-4de4-9d96-e64740b1a524}", id),
                     "invalid firewall service trigger GUID");
                action.type = 4;
                action.action = action_name == "start" ? 1 : 2;
                action.data_type = 2;
                action.subtype.assign(id.begin(), id.end());
                for (auto at = item; at; at = xmlNextElementSibling(at)) {
                    auto text = attr(at, "value");
                    if (!is(at, asm3, "triggerData") || !only_attrs(at, {"type", "value"}) ||
                        xmlChildElementCount(at) || attr(at, "type") != "multistring" || text.empty() ||
                        text.front() == ';' || text.back() == ';' || text.find(";;") != S::npos)
                        return false;
                    std::vector<uint8_t> list;
                    for (size_t from = 0; from != S::npos;) {
                        const auto end = text.find(';', from);
                        const auto part = reg_utf16(text.substr(from, end - from));
                        list.insert(list.end(), part.begin(), part.end());
                        from = end == S::npos ? end : end + 1;
                    }
                    list.resize(list.size() + 2);
                    if (at == item)
                        action.data = std::move(list);
                    else
                        action.more.push_back(std::move(list));
                }
            } else if (attr(tr, "subtype") == "NAMED_PIPE_EVENT" &&
                       attr(tr, "type") == "NetworkEndpointEvent" && attr(item, "type") == "string" &&
                       // A protected pipe is in a folder: ProtectedPrefix\Administrators\NAME.
                       service_name(label.substr(label.rfind('\\') + 1)) &&
                       (label.find('\\') == S::npos || lower(label).starts_with("protectedprefix\\"))) {
                std::array<uint8_t,16> subtype{};
                need(parse_windows_guid("{1f81d131-3fac-4537-9e0c-7e7b0c2f4b55}", subtype),
                     "invalid named-pipe service trigger GUID");
                action.type=6;
                action.data_type=2;
                action.data=reg_utf16(label);
                action.subtype.assign(subtype.begin(),subtype.end());
            } else if (attr(tr, "subtype") == "WNF_STATE_CHANGE" &&
                       attr(tr, "type") == "WnfStateEvent" && attr(item, "type") == "binary") {
                if (label.size() != 16)
                    return false;
                action.type = 7;
                action.data_type = 1;
                for (size_t i = 0; i < 16; i += 2) {
                    unsigned b;
                    auto [e, ec] = std::from_chars(label.data() + i, label.data() + i + 2, b, 16);
                    if (ec != std::errc{} || e != label.data() + i + 2)
                        return false;
                    action.data.push_back(b);
                }
                action.subtype = {0x16, 0x28, 0x7a, 0x2d, 0x5e, 0x0c, 0xfc, 0x45,
                                  0x9c, 0xe7, 0x57, 0x0e, 0x5e, 0xcd, 0xe9, 0xc9};
            } else
                return false;
            v.triggers.push_back(std::move(action));
        }
    if (auto sec = unique(n, asm3, "securityDescriptor", false)) {
        v.descriptor = attr(sec, "name");
        S token = v.descriptor;
        std::replace(token.begin(), token.end(), ' ', '_');
        if (xmlChildElementCount(sec) || !only_attrs(sec, {"name"}) || !service_name(token) ||
            v.descriptor.front() == ' ' || v.descriptor.back() == ' ')
            return false;
    }
    if (auto f = unique(n, asm3, "failureActions", false)) {
        auto actions = unique(f, asm3, "actions", false);
        if (!only_attrs(f, {"resetPeriod", "command", "rebootMessage"}) || xmlChildElementCount(f) != 1 || !actions ||
            !only_attrs(actions, {}) || !only_children(actions, asm3, {"action"}))
            return false;
        v.failure_command = attr(f, "command");
        v.reboot_message = attr(f, "rebootMessage");
        auto number = [](const S &s) -> std::optional<uint32_t> {
            uint32_t i = 0;
            auto [p, e] = std::from_chars(s.data(), s.data() + s.size(), i);
            if (e != std::errc() || p != s.data() + s.size())
                return {};
            return i;
        };
        v.reset = number(attr(f, "resetPeriod"));
        auto first = xmlFirstElementChild(actions);
        if (!xmlHasProp(f, BAD_CAST "resetPeriod") && first && xmlChildElementCount(actions) == 1 &&
            only_attrs(first, {"type"}) && attr(first, "type") == "none" &&
            !xmlChildElementCount(first)) {
            v.inherited_recovery_defaults = true;
            v.reset = UINT32_MAX;
        }
        if (!v.reset)
            return false;
        for (auto a = xmlFirstElementChild(actions); a; a = xmlNextElementSibling(a)) {
            auto t = option(attr(a, "type"), {{"none", 0}, {"restartService", 1}, {"rebootMachine", 2}}),
                 delay = number(attr(a, "delay"));
            // "Take no action" may leave its delay out; SCM stores 0 (SENS 5074).
            if (v.inherited_recovery_defaults || (attr(a, "type") == "none" && !xmlHasProp(a, BAD_CAST "delay")))
                delay = 0;
            if (!t || !delay || xmlChildElementCount(a) || !only_attrs(a, {"delay", "type"}) ||
                v.recovery.size() >= 64)
                return false;
            v.recovery.emplace_back(*t, *delay);
        }
        if (v.recovery.empty())
            return false;
    }
    out.services.push_back(std::move(v));
    return true;
}
bool read_service_membership(xmlNode *entry, CbsComponent &out) {
    auto id = xmlFirstElementChild(entry);
    if (!only_attrs(entry, {}) || !is(id, asm3, "id") || xmlChildElementCount(id) ||
        !xmlNextElementSibling(id))
        return false;
    CbsComponent parsed;
    parsed.assembly = out.assembly;
    std::set<S> services;
    std::set<std::pair<S, S>> groups;
    for (const auto &s : out.services)
        services.insert(lower(s.name));
    for (const auto &g : out.service_groups)
        groups.emplace(lower(g.group), lower(g.service));
    std::set<S> instances;
    for (auto inst = xmlNextElementSibling(id); inst; inst = xmlNextElementSibling(inst)) {
        if (!is(inst, asm3, "categoryInstance") || !xmlFirstElementChild(inst))
            return false;
        // An identical repeated instance (User-Choice-Protection 8737 declares
        // its UCPD service twice) defines the service once.
        auto dumped = [&] {
            std::unique_ptr<xmlBuffer, decltype(&xmlBufferFree)> buf(xmlBufferCreate(), xmlBufferFree);
            need(buf && xmlNodeDump(buf.get(), inst->doc, inst, 0, 0) >= 0, "out of memory");
            return S(reinterpret_cast<const char *>(xmlBufferContent(buf.get())), xmlBufferLength(buf.get()));
        };
        if (!instances.insert(dumped()).second)
            continue;
        for (auto n = xmlFirstElementChild(inst); n; n = xmlNextElementSibling(n)) {
            const auto known_groups = parsed.service_groups.size();
            if (parsed.services.size() + known_groups >= 256 || !read_service_instance(id, inst, n, parsed))
                return false;
            if (is(n, asm3, "serviceData")) {
                if (!services.insert(lower(parsed.services.back().name)).second)
                    return false;
            } else if (parsed.service_groups.size() != known_groups) {
                const auto &g = parsed.service_groups.back();
                if (!groups.emplace(lower(g.group), lower(g.service)).second)
                    return false;
            }
        }
    }
    std::ranges::move(parsed.services, std::back_inserter(out.services));
    std::ranges::move(parsed.service_groups, std::back_inserter(out.service_groups));
    return true;
}
// In-place monthly servicing does not run user/state migration. A source
// compatibility declaration and optional registry *collection* rules describe
// a future migration; preserving the signed manifest preserves those rules.
bool collection_migration(xmlNode *migration, const CsiIdentity &id, bool inherited = false) {
    const auto version = attr(migration, "settingsVersion"), migration_scope = attr(migration, "scope");
    bool wildcard_settings = inherited && !xmlHasProp(migration, BAD_CAST "settingsVersion") &&
                             migration_scope.empty() &&
                             attr(migration, "ignoreConfigurationSection") == "Yes";
    const bool offline_flag = xmlHasProp(migration, BAD_CAST "offlineApply");
    const bool optimize_flag = xmlHasProp(migration, BAD_CAST "optimizePatterns");
    const auto offline = lower(attr(migration, "offlineApply"));
    if (!only_attrs(migration, {"scope", "settingsVersion", "ignoreConfigurationSection", "offlineApply",
                                "optimizePatterns"}) ||
        (offline_flag && (!inherited || !((migration_scope == "Upgrade" && offline == "yes") ||
                                          (migration_scope.empty() && offline == "no")))) ||
        (optimize_flag &&
         (!inherited || offline != "no" || lower(attr(migration, "optimizePatterns")) != "no")) ||
        (xmlHasProp(migration, BAD_CAST "ignoreConfigurationSection") &&
         !((migration_scope == "Upgrade" || inherited) &&
           attr(migration, "ignoreConfigurationSection") == "Yes")) ||
        (!migration_scope.empty() && migration_scope != "Upgrade") ||
        (version.empty() && !wildcard_settings) || version.size() > 10 ||
        version.find_first_not_of("0123456789") != S::npos)
        return false;
    auto plain = [](xmlNode *n, const char *tag) {
        return n && n->type == XML_ELEMENT_NODE && !n->ns && xmlStrEqual(n->name, BAD_CAST tag);
    };
    // These filters describe registry values to carry between installations.
    // SourcePriority resolves a conflict only when a migration actually
    // merges two stores. Monthly offline servicing uses one existing store.
    auto migxml = [&](xmlNode *m) {
        // Some signed downlevel source entries encode their merge rules in
        // the assembly namespace. They remain future Setup metadata and
        // must match the registered predecessor exactly.
        if (inherited && is(m, asm3, "migXml") && is(m->parent, asm3, "supportedComponent")) {
            auto source = unique(m->parent, asm3, "supportedComponentIdentity", false);
            if (!source || lower(attr(source, "name")) != lower(id.name) + "-dl" || !only_attrs(m, {}) ||
                xmlChildElementCount(m) != 1)
                return false;
            auto rules = xmlFirstElementChild(m);
            auto merge = xmlFirstElementChild(rules);
            auto set = xmlFirstElementChild(merge);
            if (!is(rules, asm3, "rules") || !only_attrs(rules, {}) ||
                xmlChildElementCount(rules) != 1 || !is(merge, asm3, "merge") ||
                !only_attrs(merge, {"script"}) ||
                attr(merge, "script") != "MigXmlHelper.SourcePriority()" ||
                xmlChildElementCount(merge) != 1 || !is(set, asm3, "objectSet") ||
                !only_attrs(set, {}) || !xmlChildElementCount(set))
                return false;
            for (auto n = xmlFirstElementChild(set); n; n = xmlNextElementSibling(n)) {
                auto path = lower(take(xmlNodeGetContent(n)));
                if (!is(n, asm3, "pattern") || !only_attrs(n, {"type"}) ||
                    attr(n, "type") != "Registry" || xmlChildElementCount(n) ||
                    !path.starts_with("hklm\\system\\currentcontrolset\\services\\") ||
                    path.size() > 4096 || path.find(" [") == S::npos || !path.ends_with(']'))
                    return false;
            }
            return true;
        }
        if (!plain(m, "migXml") || !only_attrs(m, {}) || !xmlChildElementCount(m))
            return false;
        auto only = xmlFirstElementChild(m);
        if (inherited && is(m->parent, asm3, "machineSpecific") && xmlChildElementCount(m) == 1 &&
            plain(only, "plugin") && !xmlChildElementCount(only) &&
            only_attrs(only, {"classId", "file", "offlineApply"})) {
            std::array<uint8_t, 16> guid{};
            auto path = lower(attr(only, "file"));
            constexpr std::string_view dir = "%windir%\\system32\\";
            // This callback is invoked by Setup while migrating a machine.
            // The monthly transaction retains the exact registered XML and
            // does not execute the callback or change a machine's bindings.
            return parse_windows_guid(attr(only, "classId"), guid) &&
                   lower(attr(only, "offlineApply")) == "yes" && path.starts_with(dir) &&
                   path.ends_with(".dll") && service_name(path.substr(dir.size()));
        }
        for (auto rules = xmlFirstElementChild(m); rules; rules = xmlNextElementSibling(rules)) {
            auto context = attr(rules, "context");
            if (inherited && context == "system")
                context = "System";
            // Older-source property schemas omit the context on a set of
            // machine-registry merge rules. Determine it from every explicit
            // pattern, never from the host or an active user profile.
            if (inherited && migration_scope == "Upgrade" && !xmlHasProp(rules, BAD_CAST "context") &&
                is(m->parent, asm3, "supportedComponent")) {
                for (auto filter = xmlFirstElementChild(rules); filter;
                     filter = xmlNextElementSibling(filter)) {
                    auto objs = xmlFirstElementChild(filter);
                    if ((!plain(filter, "merge") && !plain(filter, "locationModify")) ||
                        !plain(objs, "objectSet") || !xmlChildElementCount(objs))
                        return false;
                    for (auto pattern = xmlFirstElementChild(objs); pattern;
                         pattern = xmlNextElementSibling(pattern))
                        if (!plain(pattern, "pattern") || attr(pattern, "type") != "Registry" ||
                            !lower(take(xmlNodeGetContent(pattern))).starts_with("hklm\\"))
                            return false;
                }
                context = "System";
            }
            if (!plain(rules, "rules") || !only_attrs(rules, {"context"}) ||
                (context != "System" && context != "User") || !xmlChildElementCount(rules))
                return false;
            for (auto filter = xmlFirstElementChild(rules); filter;
                 filter = xmlNextElementSibling(filter)) {
                bool collect =
                    (plain(filter, "include") ||
                     (inherited && (plain(filter, "exclude") || plain(filter, "trackChanges") ||
                                    plain(filter, "unconditionalExclude") ||
                                    (context == "System" && plain(filter, "destinationCleanup"))))) &&
                    only_attrs(filter, {});
                bool merge =
                    plain(filter, "merge") && only_attrs(filter, {"script"}) &&
                    (attr(filter, "script") == "MigXmlHelper.SourcePriority()" ||
                     (inherited && attr(filter, "script") == "MigXmlHelper.DestinationPriority()"));
                // These transforms belong to a later Setup migration. Never
                // execute them against this image. Retain only literal registry
                // moves or the known numeric table from the signed predecessor.
                auto script = attr(filter, "script");
                const S prefix = "MigXmlHelper.ExactMove('HKLM\\";
                bool move = inherited && plain(filter, "locationModify") &&
                            only_attrs(filter, {"script"}) && script.starts_with(prefix) &&
                            script.ends_with("]')") && script.size() <= 4096 &&
                            script.find(" [", prefix.size()) != S::npos &&
                            script.substr(prefix.size(), script.size() - prefix.size() - 2)
                                    .find_first_of("'()") == S::npos;
                if (!move && inherited && migration_scope == "Upgrade" && context == "System" &&
                    plain(filter, "locationModify") && only_attrs(filter, {"script"})) {
                    // RelativeMove between the 32-bit and native views belongs
                    // to future Setup. Accept only the same literal HKLM path
                    // in those two views; it is never evaluated by wintool.
                    auto expr = lower(script);
                    const S start = "migxmlhelper.relativemove('hklm\\software\\wow6432node\\";
                    const S sep = "', 'hklm\\software\\";
                    auto at = expr.find(sep, start.size());
                    if (expr.starts_with(start) && expr.ends_with("')") && at != S::npos) {
                        auto from = expr.substr(start.size(), at - start.size());
                        auto to = expr.substr(at + sep.size(), expr.size() - at - sep.size() - 2);
                        move = !from.empty() && from.size() <= 1024 && from == to &&
                               from.front() != '\\' && from.back() != '\\' &&
                               from.find("\\\\") == S::npos &&
                               from.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789 _-.\\") ==
                                   S::npos;
                    }
                }
                bool transform = inherited && plain(filter, "contentModify") &&
                                 only_attrs(filter, {"script"}) &&
                                 (script == "MigXmlHelper.SetValueByTable('0,1', '1,2', '1')" ||
                                  script == "MigXmlHelper.MergeDelimitedContent(';')");
                auto objs = xmlFirstElementChild(filter);
                if ((!collect && !merge && !move && !transform) || xmlChildElementCount(filter) != 1 ||
                    !plain(objs, "objectSet") || !only_attrs(objs, {}) ||
                    (!xmlChildElementCount(objs) && !(inherited && merge)))
                    return false;
                for (auto pat = xmlFirstElementChild(objs); pat; pat = xmlNextElementSibling(pat)) {
                    if (inherited && context == "System" && (collect || merge) &&
                        plain(pat, "pattern") && only_attrs(pat, {"type"}) &&
                        attr(pat, "type") == "File" && !xmlChildElementCount(pat)) {
                        auto text = lower(take(xmlNodeGetContent(pat)));
                        auto root = text.find("%\\", 1);
                        if (root == S::npos || (text.substr(0, root + 1) != "%windir%" &&
                                                text.substr(0, root + 1) != "%systemroot%" &&
                                                text.substr(0, root + 1) != "%programdata%"))
                            return false;
                        auto path = std::string_view(text).substr(root + 2);
                        auto bracket = path.find('[');
                        auto dir =
                            path.substr(0, bracket == S::npos || !bracket ? bracket : bracket - 1);
                        if (text.size() > 4096 || dir.empty() || dir.front() == '\\' ||
                            dir.back() == '\\' || dir.find("..") != S::npos ||
                            dir.find("\\\\") != S::npos ||
                            dir.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_-. *\\") !=
                                S::npos)
                            return false;
                        if (bracket != S::npos) {
                            if (!bracket || path[bracket - 1] != ' ' || !path.ends_with(']') ||
                                bracket + 2 >= path.size())
                                return false;
                            auto leaf = path.substr(bracket + 1, path.size() - bracket - 2);
                            if (leaf.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_-. *") !=
                                    S::npos ||
                                leaf.find("..") != S::npos)
                                return false;
                        } else if (dir.find('*') != S::npos || dir == ".")
                            return false; // no selector means a literal directory
                        continue;         // retained Setup gather rule; never run a file operation here
                    }
                    if (!plain(pat, "pattern") ||
                        !(only_attrs(pat, {"type"}) || (inherited && only_attrs(pat, {"type", "mode"}) &&
                                                        attr(pat, "mode") == "subtractive")) ||
                        attr(pat, "type") != "Registry" || xmlChildElementCount(pat))
                        return false;
                    auto key = take(xmlNodeGetContent(pat));
                    const bool subtree = inherited && key.starts_with("HKLM\\") &&
                                         key.find_first_of(" []\r\n\t") == S::npos;
                    // Migration collection also spells a value as
                    // "...\\ValueName ValueName" instead of "... [ValueName]".
                    auto space = key.rfind(' '), slash = key.rfind('\\');
                    bool repeated = space != S::npos && slash != S::npos && slash + 1 < space &&
                                    service_name(key.substr(space + 1)) &&
                                    key.substr(slash + 1, space - slash - 1) == key.substr(space + 1);
                    if ((!key.starts_with(context == "System" ? "HKLM\\" : "HKCU\\") &&
                         !(inherited && context == "User" && key.starts_with("HKLM\\"))) ||
                        key.size() > 4096 ||
                        (!(key.find('[') != S::npos && key.ends_with(']')) && !repeated && !subtree))
                        return false;
                }
            }
        }
        return true;
    };
    auto supported = unique(migration, asm3, "supportedComponents", false);
    if (!supported || !only_attrs(supported, {}) || !xmlChildElementCount(supported))
        return false;
    for (auto item = xmlFirstElementChild(supported); item; item = xmlNextElementSibling(item)) {
        if (!is(item, asm3, "supportedComponent") || !only_attrs(item, {}))
            return false;
        auto identity = unique(item, asm3, "assemblyIdentity", false),
             source = unique(item, asm3, "supportedComponentIdentity", false);
        if (!identity || !source || !only_attrs(identity, {"name", "version"}) ||
            attr(identity, "name") != "_" || attr(identity, "version") != "1.0.0.0" ||
            xmlChildElementCount(identity) || xmlChildElementCount(source) ||
            !only_attrs(source, {"buildType", "language", "name", "processorArchitecture",
                                 "publicKeyToken", "settingsVersionRange", "versionScope", "version"}))
            return false;
        auto name = lower(attr(source, "name")), token = lower(attr(source, "publicKeyToken")),
             scope = lower(attr(source, "versionScope"));
        bool own = name == lower(id.name) && token == lower(id.token) && scope == lower(id.scope) &&
                   attr(source, "buildType") == "release";
        bool downlevel = name == lower(id.name) + "-dl" && token.empty() && scope.empty() &&
                         attr(source, "buildType").empty();
        const bool short_upgrade =
            (migration_scope == "Upgrade" || migration_scope.empty()) && name == lower(id.name) &&
            token.empty() && attr(source, "versionScope").empty() &&
            (attr(source, "buildType").empty() ||
             (inherited && migration_scope=="Upgrade" && attr(source,"buildType")=="release" &&
              attr(source,"language")==id.language && attr(source,"processorArchitecture")=="*"));
        auto range = attr(source, "settingsVersionRange");
        if (wildcard_settings) {
            if (!own || !range.empty() || attr(source, "version") != "*" ||
                attr(source, "processorArchitecture") != "*" || attr(source, "language") != "*")
                return false;
        } else if (xmlHasProp(source, BAD_CAST "version"))
            return false;
        bool compatible = range == version;
        if (!compatible && short_upgrade && range.find('-') == S::npos) {
            unsigned declared, current;
            auto [l, le] = std::from_chars(range.data(), range.data() + range.size(), declared);
            auto [r, re] = std::from_chars(version.data(), version.data() + version.size(), current);
            compatible = le == std::errc{} && re == std::errc{} && l == range.data() + range.size() &&
                         r == version.data() + version.size() && declared < current;
        }
        if (!compatible && (own || (inherited && short_upgrade))) {
            auto dash = range.find('-');
            if (dash != S::npos && range.substr(dash + 1) == version) {
                unsigned low, current;
                auto [l, le] = std::from_chars(range.data(), range.data() + dash, low);
                auto [r, re] = std::from_chars(version.data(), version.data() + version.size(), current);
                compatible = le == std::errc{} && re == std::errc{} && l == range.data() + dash &&
                             r == version.data() + version.size() && low <= current;
            }
        }
        // Setup also lists older source component names. In the inherited
        // path the complete source list and all collection rules must match
        // the verified installed manifest before they can be retained.
        const bool old_source = inherited && service_name(name) &&
                                ((token == lower(id.token) && scope == lower(id.scope) &&
                                  attr(source, "buildType") == "release") ||
                                 (token.empty() && scope.empty() && attr(source, "buildType").empty()));
        if (old_source && !compatible && range.find('-') == S::npos) {
            unsigned previous, current;
            auto [a, e] = std::from_chars(range.data(), range.data() + range.size(), previous);
            auto [b, f] = std::from_chars(version.data(), version.data() + version.size(), current);
            compatible = e == std::errc{} && f == std::errc{} && a == range.data() + range.size() &&
                         b == version.data() + version.size() && previous <= current;
        }
        if ((!own && !downlevel && !short_upgrade && !old_source) ||
            (attr(source, "language") != "*" && lower(attr(source, "language")) != lower(id.language)) ||
            !compatible ||
            (attr(source, "processorArchitecture") != "*" &&
             attr(source, "processorArchitecture") != id.arch &&
             !(inherited && wow_x86_arch(id.arch) && attr(source, "processorArchitecture") == "x86")))
            return false;
        for (auto x = xmlFirstElementChild(item); x; x = xmlNextElementSibling(x))
            if (x != identity && x != source && !migxml(x) &&
                !(is(x, asm3, "machineSpecific") && only_attrs(x, {}) && xmlChildElementCount(x) == 1 &&
                  migxml(xmlFirstElementChild(x))))
                return false;
    }
    for (auto x = xmlFirstElementChild(migration); x; x = xmlNextElementSibling(x)) {
        if (x == supported)
            continue;
        if (is(x, asm3, "machineSpecific") && only_attrs(x, {}) && xmlChildElementCount(x) == 1 &&
            migxml(xmlFirstElementChild(x)))
            continue;
        if (!migxml(x))
            return false;
    }
    return true;
}
CsiIdentity reference_identity(xmlNode *id) {
    CsiIdentity identity{attr(id, "name"),
                         attr(id, "language"),
                         attr(id, "version"),
                         attr(id, "publicKeyToken"),
                         attr(id, "processorArchitecture"),
                         attr(id, "versionScope"),
                         attr(id, "type"),
                         attr(id, "typeName")};
    // An omitted language is the neutral identity (Common-Controls 5.82 in
    // 28000.1199): the store name and hash skip it exactly like "neutral".
    need(!identity.name.empty() && identity.token.size() == 16 && !identity.version.empty() &&
             !identity.arch.empty() && (!identity.language.empty() || !xmlHasProp(id, BAD_CAST "language")),
         "invalid CSI assembly reference: " + identity.name + " " + identity.version + " " + identity.arch + " " +
             identity.language + " " + identity.token);
    return identity;
}
S store_reference(xmlNode *id) {
    return reference_identity(id).store_name();
}
using Doc = std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)>;
Doc document(std::span<const uint8_t> bytes, bool component = false) {
    constexpr std::string_view doctype = "<!DOCTYPE";
    need(bytes.size() <= 32U << 20 &&
             std::search(bytes.begin(), bytes.end(), doctype.begin(), doctype.end()) == bytes.end(),
         "invalid assembly metadata");
    Doc doc(xmlReadMemory(reinterpret_cast<const char *>(bytes.data()), int(bytes.size()), nullptr,
                          nullptr, XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING),
            xmlFreeDoc);
    need(doc && !doc->intSubset && !doc->extSubset, "invalid assembly XML");
    auto root = xmlDocGetRootElement(doc.get());
    constexpr const char *asm1 = "urn:schemas-microsoft-com:asm.v1";
    if (component && is(root, asm1, "assembly")) {
        // Adapt the structural fields of a Fusion manifest for the reader.
        // The stored bytes and catalog digest always use the original XML.
        auto v3 = xmlSearchNsByHref(doc.get(), root, BAD_CAST asm3);
        if (!v3)
            v3 = xmlNewNs(root, BAD_CAST asm3, BAD_CAST "wtv3");
        need(v3, "missing manifest namespace");
        std::vector<xmlNode *> work{root};
        while (!work.empty()) {
            auto n = work.back();
            work.pop_back();
            bool structural = false;
            for (auto key :
                 {"assembly", "assemblyIdentity", "dependency", "dependentAssembly", "deployment",
                  "file", "memberships", "categoryMembership", "id", "noInheritable"})
                if (is(n, asm1, key)) {
                    structural = true;
                    break;
                }
            if (structural) {
                xmlSetNs(n, v3);
                for (auto a = n->properties; a; a = a->next) {
                    if (!a->ns || !xmlStrEqual(a->ns->href, BAD_CAST asm3))
                        continue;
                    S k(reinterpret_cast<const char *>(a->name));
                    if (k != "discoverable" && k != "resourceType" && k != "sourceName" &&
                        k != "importPath" && k != "sourcePath" && k != "destinationPath" &&
                        k != "compress")
                        continue;
                    need(!xmlHasNsProp(n, a->name, nullptr), "ambiguous legacy manifest attribute");
                    a->ns = nullptr;
                }
            }
            for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c))
                work.push_back(c);
        }
    }
    need(is(root, asm3, "assembly"), "invalid assembly namespace");
    return doc;
}
std::array<uint8_t, 32> digest(std::span<const uint8_t> bytes) {
    std::array<uint8_t, 32> sum;
    unsigned len = 0;
    need(EVP_Digest(bytes.data(), bytes.size(), sum.data(), &len, EVP_sha256(), nullptr) &&
             len == sum.size(),
         "cannot hash CBS metadata");
    return sum;
}
void append_declaration(S &text, xmlNode *node, const CsiIdentity *relative = nullptr,
                        const std::set<const xmlAttr *> *literal_descriptions = nullptr,
                        const std::set<const xmlAttr *> *optional_annotations = nullptr) {
    auto field = [&](const S &a) {
        need(a.size() <= 4U << 20 && text.size() <= 8U << 20, "excessive CSI declaration");
        text += std::to_string(a.size()) + ":" + a;
    };
    auto str = [](const xmlChar *x) { return x ? S(reinterpret_cast<const char *>(x)) : S{}; };
    auto visit = [&](auto &self, xmlNode *n, unsigned depth) -> void {
        need(depth < 64, "excessive declaration depth");
        field("node");
        field(n->ns ? str(n->ns->href) : "");
        field(str(n->name));
        std::map<std::pair<S, S>, S> attrs;
        for (auto a = n->properties; a; a = a->next) {
            if (optional_annotations && optional_annotations->contains(a))
                continue;
            // A file's directories in the build tree, and the .NET Framework's SHA-1
            // of its content, which only its newer builds write, are no declaration.
            if (!a->ns && is(n, asm3, "file") &&
                std::ranges::any_of(std::initializer_list<const char *>{"hash", "hashalg", "sourcePath", "importPath"},
                                    [&](auto name) { return xmlStrEqual(a->name, BAD_CAST name); }))
                continue;
            auto val = take(xmlNodeListGetString(n->doc, a->children, 1));
            if (literal_descriptions && literal_descriptions->contains(a))
                val.clear();
            if (relative && !a->ns && xmlStrEqual(a->name, BAD_CAST "version") &&
                (is(n, asm3, "id") || is(n, asm3, "assemblyIdentity") ||
                 (is(node, asm3, "migration") && is(n, asm3, "supportedComponentIdentity") &&
                  is(n->parent, asm3, "supportedComponent") &&
                  only_attrs(n, {"name", "version", "publicKeyToken", "buildType",
                                 "processorArchitecture", "language", "versionScope"}) &&
                  !xmlChildElementCount(n) && service_name(attr(n, "name")) &&
                  attr(n, "buildType") == "release" &&
                  (attr(n, "processorArchitecture") == relative->arch ||
                   (wow_x86_arch(relative->arch) && attr(n, "processorArchitecture") == "x86")) &&
                  attr(n, "language") == relative->language &&
                  lower(attr(n, "versionScope")) == lower(relative->scope))) &&
                attr(n, "publicKeyToken") == relative->token) {
                // Compare same-version references relative to each manifest.
                // Distinguish a literal version (including any marker text).
                if (is(n, asm3, "id") && attr(n, "name") == "Microsoft.Windows.Categories.Services" &&
                    attr(n, "typeName") == "Service" && os_category_version(*relative, val))
                    val = "relative:10.0";
                else if (is(n, asm3, "assemblyIdentity") &&
                         attr(n, "name") == "Microsoft.Windows.WinHTTP.Resources" &&
                         winhttp_version(*relative, val, "6.0."))
                    val = "relative:6.0";
                else
                    val = val == relative->version ? "relative" : "literal:" + val;
            }
            // A category of another publisher (e.g. Microsoft-Windows-
            // CMIPluginInstallers, token 1122334455667788) versioned with its
            // member: category membership leaves no registry record, the
            // reference follows the owner's version in every build.
            if (relative && !a->ns && xmlStrEqual(a->name, BAD_CAST "version") && is(n, asm3, "id") &&
                is(n->parent, asm3, "categoryMembership") && attr(n, "publicKeyToken") != relative->token &&
                val == relative->version)
                val = "relative-category";
            // A category reference at the OS version (10.0.build.revision) of
            // an assembly with its own ABI major/minor (e.g. Common Controls
            // 6.0.build.revision) follows the owner's build and revision.
            // (A same-token reference was already marked "literal:" above.)
            if (relative && !a->ns && xmlStrEqual(a->name, BAD_CAST "version") && is(n, asm3, "id") &&
                is(n->parent, asm3, "categoryMembership") && !relative->version.starts_with("10.0.")) {
                S version = val.starts_with("literal:") ? val.substr(8) : val;
                auto tail = [](const S &v) {
                    auto first = v.find('.');
                    auto second = first == S::npos ? S::npos : v.find('.', first + 1);
                    return second == S::npos ? S{} : v.substr(second);
                };
                if (version.starts_with("10.0.") && !tail(version).empty() &&
                    tail(version) == tail(relative->version))
                    val = "relative-os";
            }
            if (!a->ns &&
                (xmlStrEqual(a->name, BAD_CAST "type") || xmlStrEqual(a->name, BAD_CAST "base") ||
                 xmlStrEqual(a->name, BAD_CAST "ref"))) {
                auto colon = val.find(':');
                if (colon != S::npos) {
                    auto prefix = val.substr(0, colon);
                    auto ns = xmlSearchNs(n->doc, n, BAD_CAST prefix.c_str());
                    if (ns)
                        val += "@" + str(ns->href);
                }
            }
            attrs.emplace(std::pair{a->ns ? str(a->ns->href) : S{}, str(a->name)}, std::move(val));
        }
        for (auto &[k, v] : attrs) {
            field("attr");
            field(k.first);
            field(k.second);
            field(v);
        }
        for (auto child = n->children; child; child = child->next) {
            if (child->type == XML_ELEMENT_NODE)
                self(self, child, depth + 1);
            else if (child->type == XML_TEXT_NODE || child->type == XML_CDATA_SECTION_NODE) {
                if (!xmlIsBlankNode(child)) {
                    field("text");
                    field(str(child->content));
                }
            } else
                need(child->type == XML_COMMENT_NODE, "unsupported CSI XML node");
        }
        field("end");
    };
    visit(visit, node, 0);
}
namespace {
using FlatSchema = std::map<S, std::map<S, HiveValue>>;
std::optional<FlatSchema> flat_registry_schema(xmlNode *schema, std::map<S, HiveValue> &enums) {
    constexpr auto wcm = "http://schemas.microsoft.com/WMIConfig/2002/State";
    constexpr auto xsd = "http://www.w3.org/2001/XMLSchema";
    constexpr uint32_t str_type = 0x1000000c;
    auto text = [](const S &s) { return HiveValue{str_type, reg_utf16(s)}; };
    auto uint = [](uint32_t x) {
        auto v = reg_dword(x);
        v.type = 0x10000005;
        return v;
    };
    std::set<int32_t> enum_members;
    for (auto n = xmlFirstElementChild(schema); n; n = xmlNextElementSibling(n)) {
        if (!is(n, xsd, "simpleType"))
            continue;
        const auto name = attr(n, "name");
        auto base = xmlFirstElementChild(n);
        if (!enums.empty() || !service_name(name) || !only_attrs(n, {"name"}) ||
            xmlChildElementCount(n) != 1 || !is(base, xsd, "restriction") ||
            !only_attrs(base, {"base"}) || attr(base, "base") != "xsd:integer" ||
            !xmlChildElementCount(base) || xmlChildElementCount(base) > 256)
            return {};
        auto prefix = xmlSearchNs(schema->doc, base, BAD_CAST "xsd");
        if (!prefix || !xmlStrEqual(prefix->href, BAD_CAST xsd))
            return {};
        HiveValue values{0x1000a006, {}};
        for (auto row = xmlFirstElementChild(base); row; row = xmlNextElementSibling(row)) {
            auto v = attr(row, "value");
            int32_t x;
            auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), x);
            if (!is(row, xsd, "enumeration") || !only_attrs(row, {"value"}) ||
                xmlChildElementCount(row) || ec != std::errc{} || end != v.data() + v.size() ||
                !enum_members.insert(x).second)
                return {};
            auto bytes = reg_dword(static_cast<uint32_t>(x)).bytes;
            values.bytes.insert(values.bytes.end(), bytes.begin(), bytes.end());
        }
        enums.emplace(name, std::move(values));
    }
    FlatSchema result;
    for (auto n = xmlFirstElementChild(schema); n; n = xmlNextElementSibling(n)) {
        if (is(n, xsd, "simpleType"))
            continue;
        if (!is(n, xsd, "element") || xmlChildElementCount(n) || result.size() >= 4096)
            return {};
        auto name = attr(n, "name"), type = attr(n, "type");
        if (!service_name(name) || result.contains(name))
            return {};
        uint32_t kind = type == "xsd:boolean"       ? 11
                        : type == "xsd:unsignedInt" ? 5
                        : type == "xsd:string"      ? 12
                        : enums.contains(type)      ? 0x2006
                        : type == "xsd:hexBinary"   ? 0x8101
                                                    : 0;
        if (!kind)
            return {};
        auto &fields = result[name];
        fields["@_type"] = uint(kind);
        fields["@xsd:type"] = text(type);
        if (kind == 0x2006)
            fields["@_hint"] = {0x10000006, reg_dword(2).bytes};
        for (auto a = n->properties; a; a = a->next) {
            S k(reinterpret_cast<const char *>(a->name));
            S v = take(xmlNodeListGetString(n->doc, a->children, 1));
            if (v.size() > 65536 || v.find("$(") != S::npos)
                return {};
            if (!a->ns) {
                if (k == "type" || k == "name")
                    continue;
                if (k != "default")
                    return {};
                if (kind == 0x2006) {
                    int32_t x;
                    auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), x);
                    if (ec != std::errc{} || end != v.data() + v.size() || !enum_members.contains(x))
                        return {};
                    fields["@default"] = {0x10002006, reg_dword(static_cast<uint32_t>(x)).bytes};
                } else if (kind == 5) {
                    uint32_t x;
                    auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), x);
                    if (ec != std::errc{} || end != v.data() + v.size())
                        return {};
                    fields["@default"] = uint(x);
                } else if (kind == 11) {
                    if(v!="true"&&v!="false")return {};
                    fields["@default"]={0x1000000b,{uint8_t(v=="true")}};
                } else if (kind == 12)
                    fields["@default"] = text(v);
                else {
                    if (v.size() % 2 || v.find_first_not_of("0123456789abcdefABCDEF") != S::npos)
                        return {};
                    auto b = registry_data({{}, "REG_BINARY", v, {}}, {});
                    b.type = 0x10008101;
                    fields["@default"] = std::move(b);
                }
                continue;
            }
            if (!xmlStrEqual(a->ns->href, BAD_CAST wcm))
                return {};
            if (k == "visible" || k=="dataOnly") {
                if (v != "true" && v != "false")
                    return {};
                fields["@"+k] = {0x1000000b, {uint8_t(v == "true")}};
                continue;
            }
            if (k == "handler" || k == "legacyName" || k == "scope" || k == "legacyType" ||
                k == "subScope" || k == "description" || k == "displayName" || k == "passes" ||
                k == "accessControl" || k == "migrate" || k=="changeImpact" || k=="perUserVirtualization") {
                if ((k == "scope" && v != "perUser" && v != "allUsers") ||
                    (k == "subScope" && v != "machineIndependent" && v != "machineSpecific") ||
                    (k == "legacyType" && v != "REG_DWORD" && v != "REG_SZ" && v != "REG_BINARY") ||
                    (k == "passes" && !(kind == 0x2006 && v == "specialize") && v != "offlineServicing specialize" && v!="offlineServicing generalize specialize") ||
                    (k == "accessControl" && !service_name(v)) || (k == "migrate" && v != "no" && v!="yesOverwrite") ||
                    (k=="changeImpact"&&v!="noImpact") || (k=="perUserVirtualization"&&v!="enable"))
                    return {};
                fields["@" + k] = text(v);
            } else
                return {};
        }
        const auto h = fields.find("@handler");
        if (h == fields.end())
            return {};
        S path = lower(reg_text({1, h->second.bytes}));
        size_t prefix = path.starts_with("regkey('") ? 8 : path.starts_with("regtree('") ? 9 : 0;
        if (!prefix || !path.ends_with("')") || path.size() <= prefix + 2)
            return {};
        auto key = path.substr(prefix, path.size() - prefix - 2);
        if (key.find_first_of("'()/:") != S::npos || key.ends_with('\\') || key.find("\\\\") != S::npos)
            return {};
        bool user = fields.contains("@scope") && reg_text({1, fields.at("@scope").bytes}) == "perUser";
        if (user
                ? (!key.starts_with("hkey_current_user\\") && !key.starts_with("hkey_users\\.default\\"))
                : (!key.starts_with("hkey_local_machine\\") && !key.starts_with("hklm\\") &&
                   !(fields.contains("@perUserVirtualization") && key.starts_with("hkey_users\\.default\\"))))
            return {};
    }
    if (result.empty())
        return {};
    return result;
}
} // namespace
std::optional<WcmContract> schema_contract(xmlNode *root) {
    constexpr auto xsd = "http://www.w3.org/2001/XMLSchema",
                   wcm = "http://schemas.microsoft.com/WMIConfig/2002/State";
    auto config = unique(root, asm3, "configuration", false);
    if (!config)
        return {};
    auto cs = unique(config, asm3, "configurationSchema", false),
         schema = unique(cs, xsd, "schema", false);
    auto metadata = unique(config, asm3, "metadata", false);
    if (metadata) {
        auto elements = unique(metadata, asm3, "elements", false);
        if (!only_attrs(metadata, {}) || xmlChildElementCount(metadata) != (elements ? 1u : 0u) ||
            (elements && (!only_attrs(elements, {}) || xmlChildElementCount(elements))))
            return {};
    }
    if (!cs || !schema || !only_attrs(config, {}) || !only_attrs(cs, {}) ||
        xmlChildElementCount(config) != (metadata ? 2u : 1u) || xmlChildElementCount(cs) != 1 ||
        !only_attrs(schema, {"targetNamespace"}) ||
        !only_children(schema, xsd, {"element", "simpleType", "complexType"}))
        return {};
    WcmContract contract;
    contract.name_space = attr(schema, "targetNamespace");
    S namespace_id = contract.name_space;
    std::replace(namespace_id.begin(), namespace_id.end(), ' ', '_');
    if (!service_name(namespace_id) || contract.name_space.front() == ' ' ||
        contract.name_space.back() == ' ')
        return {};
    std::set<const xmlAttr *> descriptions, annotations;
    std::set<S> names;
    for (auto n = xmlFirstElementChild(schema); n; n = xmlNextElementSibling(n))
        if (is(n, xsd, "element")) {
            auto val = [&](const char *a) { return take(xmlGetNsProp(n, BAD_CAST a, BAD_CAST wcm)); };
            WcmBinding b{attr(n, "name"), val("handler"),  val("legacyName"), val("legacyType"),
                         val("passes"),   val("subScope"), attr(n, "type"),   val("scope")};
            b.legacy_name_present = xmlHasNsProp(n, BAD_CAST "legacyName", BAD_CAST wcm) != nullptr;
            const bool legacy =
                b.scope == "allUsers" && !b.legacy_type.empty() &&
                (b.passes == "offlineServicing" || b.passes == "specialize" || b.passes.empty());
            const bool direct = b.scope == "allUsers" && b.legacy_name.empty() &&
                                b.legacy_type.empty() && b.passes.empty() &&
                                (b.sub_scope == "machineIndependent" ||
                                 (b.sub_scope.empty() && b.xsd_type == "xsd:integer"));
            auto typed_default = [&]() {
                S wmi = val("default"), xsd = attr(n, "default");
                need(wmi.empty() || xsd.empty() || wmi == xsd, "conflicting WCM schema defaults");
                return wmi.empty() ? xsd : wmi;
            };
            if (legacy && val("dataOnly") == "true" && b.xsd_type == "xsd:string") {
                auto text = typed_default();
                if (!text.empty() && text.size() <= 8192 && text.find("$(") == text.npos)
                    b.string_default = std::move(text);
            }
            if (legacy && val("dataOnly") == "true" && b.xsd_type == "xsd:unsignedInt") {
                auto text = typed_default();
                uint32_t value;
                auto [p, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
                if (ec != std::errc{} || p != text.data() + text.size())
                    return {};
                b.data_default = value;
            }
            const bool machine = b.scope.empty() && b.sub_scope.empty() && b.passes.empty() &&
                                 b.legacy_name.empty() && b.legacy_type == "REG_DWORD" &&
                                 b.xsd_type == "xsd:unsignedInt" &&
                                 b.handler.starts_with("regkey('HKLM\\");
            const bool tree = direct && b.xsd_type == "xsd:string" &&
                              b.handler.starts_with("regtree('HKEY_LOCAL_MACHINE\\");
            const bool classes =
                legacy && b.scope == "allUsers" && b.handler.starts_with("regkey('HKEY_CLASSES_ROOT\\");
            const bool user = b.scope == "perUser" && b.passes.empty() && b.legacy_type == "REG_DWORD" &&
                              b.handler.starts_with("regkey('HKEY_CURRENT_USER\\");
            const bool hklm_alias = b.handler.starts_with("regkey('HKLM\\");
            b.hidden_user_tree = b.scope == "perUser" && b.passes.empty() && b.sub_scope.empty() &&
                                 b.legacy_type.empty() && !b.legacy_name_present &&
                                 b.xsd_type == "xsd:string" && val("visible") == "false" &&
                                 val("dataOnly").empty() && typed_default().empty() &&
                                 b.handler.starts_with("regtree('HKEY_CURRENT_USER\\");
            b.visible_machine_setting =
                b.scope.empty() && b.sub_scope.empty() && !b.legacy_name_present &&
                b.passes == "offlineServicing specialize oobeSystem" && val("dataOnly") == "true" &&
                val("visible") == "true" && !xmlHasProp(n, BAD_CAST "default") &&
                !xmlHasNsProp(n, BAD_CAST "default", BAD_CAST wcm) && !xmlChildElementCount(n) &&
                b.handler.starts_with("regkey('HKEY_LOCAL_MACHINE\\") &&
                ((b.xsd_type == "xsd:string" && b.legacy_type == "REG_SZ") ||
                 ((b.xsd_type == "xsd:boolean" || b.xsd_type == "xsd:unsignedInt") &&
                  b.legacy_type == "REG_DWORD"));
            const bool setup_setting =
                b.scope == "allUsers" && b.sub_scope.empty() && !b.legacy_name_present &&
                !xmlChildElementCount(n) && val("dataOnly") == "true" &&
                (val("visible") == "true" || val("visible") == "false") &&
                (hklm_alias || b.handler.starts_with("regkey('HKEY_LOCAL_MACHINE\\")) &&
                ((b.passes == "specialize" && b.legacy_type.empty() &&
                  b.xsd_type == "xsd:unsignedInt") ||
                 (b.passes == "generalize" && b.legacy_type == "REG_DWORD" &&
                  (b.xsd_type == "xsd:unsignedInt" || b.xsd_type == "xsd:boolean")) ||
                 (b.passes == "generalize" && b.legacy_type == "REG_MULTI_SZ" &&
                  b.xsd_type == "wcm:multiString"));
            if (setup_setting) {
                b.visible_machine_setting = true;
                b.setting_visible = val("visible") == "true";
                if (auto text = typed_default(); !text.empty()) {
                    uint32_t v = 0;
                    auto [end, err] = std::from_chars(text.data(), text.data() + text.size(), v);
                    if (b.xsd_type != "xsd:unsignedInt" || err != std::errc{} ||
                        end != text.data() + text.size())
                        return {};
                    b.data_default = v;
                }
            }
            if (b.visible_machine_setting)
                if (auto a = xmlHasNsProp(n, BAD_CAST "deprecated", BAD_CAST wcm)) {
                    auto reason = val("deprecated");
                    if (reason.empty() || reason.size() > 4096 || reason.find('$') != S::npos)
                        return {};
                    contract.deprecations.emplace(b.name, std::move(reason));
                    annotations.insert(a);
                }
            std::array<uint8_t, 16> guid{};
            const bool binary_policy =
                b.scope.empty() && b.sub_scope.empty() && b.passes.empty() &&
                b.xsd_type == "xsd:hexBinary" && b.legacy_type == "REG_BINARY" &&
                parse_windows_guid(b.legacy_name, guid) && service_name(val("accessControl")) &&
                b.handler.starts_with("regkey('HKEY_LOCAL_MACHINE\\") && !xmlChildElementCount(n);
            if (binary_policy) {
                auto hex = attr(n, "default");
                if (hex.empty() || hex.size() > 1U << 17 ||
                    xmlHasNsProp(n, BAD_CAST "default", BAD_CAST wcm))
                    return {};
                auto bytes = registry_data({{}, "REG_BINARY", hex, {}}, {}).bytes;
                contract.binary_defaults.emplace(b.name,
                                                 std::make_pair(val("accessControl"), std::move(bytes)));
            }
            if (!service_name(b.name) || !names.insert(lower(b.name)).second || b.xsd_type.empty())
                return {};
            if ((!legacy && !direct && !machine && !user && !b.visible_machine_setting &&
                 !binary_policy && !b.hidden_user_tree) ||
                (!machine && !tree && !classes && !user && !b.hidden_user_tree &&
                 !((legacy || setup_setting) && hklm_alias) &&
                 !b.handler.starts_with("regkey('HKEY_LOCAL_MACHINE\\")) ||
                !b.handler.ends_with("')")) {
                if (contract.flat_settings.empty()) {
                    auto fields = flat_registry_schema(schema, contract.integer_enumerations);
                    if (!fields)
                        return {};
                    contract.flat_settings = std::move(*fields);
                }
            }
            for (auto field : {"description", "displayName"}) {
                auto literal = val(field);
                if (!literal.empty() && literal.size() <= 4096 && literal.find('$') == S::npos) {
                    descriptions.insert(xmlHasNsProp(n, BAD_CAST field, BAD_CAST wcm));
                    auto &map = std::string_view(field) == "description" ? contract.descriptions
                                                                         : contract.display_names;
                    map.emplace(b.name, std::move(literal));
                }
            }
            if (!xmlChildElementCount(n) && b.xsd_type == "xsd:string" && b.scope == "allUsers" &&
                b.sub_scope == "machineIndependent" && b.legacy_type == "REG_SZ" &&
                b.legacy_name.empty() && b.handler.starts_with("regkey('HKEY_LOCAL_MACHINE\\") &&
                b.passes.empty()) {
                unsigned attrs = 0;
                bool plain = true;
                for (auto a = n->properties; a; a = a->next) {
                    S field(reinterpret_cast<const char *>(a->name));
                    ++attrs;
                    if (a->ns)
                        plain &= xmlStrEqual(a->ns->href, BAD_CAST wcm) &&
                                 (field == "handler" || field == "legacyType" || field == "scope" ||
                                  field == "subScope");
                    else
                        plain &= field == "default" || field == "name" || field == "type";
                }
                auto def = attr(n, "default");
                if (plain && attrs == 7 && !def.empty() && def.size() <= 4096 &&
                    def.find('$') == def.npos)
                    contract.plain_strings.emplace(b.name, std::move(def));
            }
            contract.bindings.push_back(std::move(b));
        }
    if (contract.bindings.empty() && xmlFirstElementChild(schema))
        return {};
    // Compare the inputs to the WCM compiler. Descriptive text, handlers,
    // namespace-qualified types, security definitions and localized strings
    // all participate. Only XML formatting between elements is immaterial.
    S text, structure;
    // The compiled schema keeps only the security definitions its elements name
    // (NetworkProfile: NetworkListRootKey_SDDL under metadata\securityDefinitions
    // in the reference SCHEMA hive), so other definitions are left out (9278
    // changes NLM_NLA_SDDL, which no setting names).
    std::set<S> referenced;
    std::vector<xmlNode *> todo{config};
    while (!todo.empty()) {
        auto n = todo.back();
        todo.pop_back();
        for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c))
            todo.push_back(c);
        for (auto a = n->properties; a; a = a->next)
            if (xmlStrEqual(a->name, BAD_CAST "accessControl"))
                referenced.insert(take(xmlNodeGetContent(reinterpret_cast<xmlNode *>(a))));
    }
    std::unique_ptr<xmlNode, decltype(&xmlFreeNode)> trust(nullptr, xmlFreeNode);
    if (auto t = unique(root, asm3, "trustInfo", false)) {
        trust.reset(xmlCopyNode(t, 1));
        need(bool(trust), "out of memory");
        std::vector<xmlNode *> walk{trust.get()}, unused;
        while (!walk.empty()) {
            auto n = walk.back();
            walk.pop_back();
            for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c))
                walk.push_back(c);
            if (is(n, asm3, "securityDescriptorDefinition") && !referenced.contains(attr(n, "name")))
                unused.push_back(n);
        }
        for (auto n : unused) {
            xmlUnlinkNode(n);
            xmlFreeNode(n);
        }
    }
    for (auto target : {config, trust.get()})
        if (target) {
            append_declaration(text, target);
            append_declaration(structure, target, nullptr, &descriptions, &annotations);
        }
    // The assembly also localizes ETW and other installers. If the WCM
    // inputs contain no string substitutions those entries cannot change
    // its compiled schema. With substitutions, compare the whole table.
    if (text.find("$(") != text.npos)
        if (auto loc = unique(root, asm3, "localization", false)) {
            append_declaration(text, loc);
            append_declaration(structure, loc);
        }
    auto h = digest({reinterpret_cast<const uint8_t *>(text.data()), text.size()});
    contract.digest.assign(reinterpret_cast<const char *>(h.data()), h.size());
    auto stable = digest({reinterpret_cast<const uint8_t *>(structure.data()), structure.size()});
    contract.structural_digest.assign(reinterpret_cast<const char *>(stable.data()), stable.size());
    return contract;
}
} // namespace
namespace {
bool read_transform(xmlNode *n, std::map<S, uint32_t> &result) {
    if (!is(n, asm3, "Transforms") || !only_attrs(n, {"Id", "SettingsVersion"}))
        return false;
    // A transform may name its plugins. CSI runs them only when SettingsVersion
    // increases, which is what the caller compares with the predecessor.
    for (auto c = n->children; c; c = c->next) {
        if (c->type == XML_TEXT_NODE && xmlIsBlankNode(c))
            continue;
        if (!is(c, asm3, "TransformInvoke") || !only_attrs(c, {"Plugin", "FromSettingsVersion"}) ||
            !service_name(attr(c, "Plugin")))
            return false;
        // Plugin parameters (WpnDataTransformer's MMFLocation, RegKey and
        // RegValue) only matter when the plugin runs.
        for (auto p = c->children; p; p = p->next) {
            if (p->type == XML_TEXT_NODE && xmlIsBlankNode(p))
                continue;
            if (!is(p, asm3, "Param") || !only_attrs(p, {"Name", "Value"}) || p->children)
                return false;
        }
    }
    S name = attr(n, "Id"), ver = attr(n, "SettingsVersion");
    uint32_t num = 0;
    auto [at, ec] = std::from_chars(ver.data(), ver.data() + ver.size(), num);
    if (!service_name(name) || ec != std::errc{} || at != ver.data() + ver.size() || !num)
        return false;
    return result.emplace(name, num).second;
}
} // namespace
std::vector<PerfProvider> registered_perf_declarations(std::span<const uint8_t> raw) {
    auto doc = document(raw, true);
    std::vector<PerfProvider> r;
    auto inst = unique(xmlDocGetRootElement(doc.get()), asm3, "instrumentation", false);
    auto group = unique(inst, "http://schemas.microsoft.com/win/2005/12/counters", "counters", false);
    if (group)
        need(read_perf_providers(group, r), "unsupported predecessor counter declaration");
    return r;
}
bool manifest_declares_os_loader(std::span<const uint8_t> raw, const CsiIdentity &expected) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    if (reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() != expected.store_name())
        return false;
    auto group = unique(root, asm3, "memberships", false);
    if (!group || !only_attrs(group, {}))
        return false;
    unsigned found = 0;
    for (auto m = xmlFirstElementChild(group); m; m = xmlNextElementSibling(m)) {
        for (auto id = xmlFirstElementChild(m); id; id = xmlNextElementSibling(id)) {
            if (!is(id, asm3, "id") ||
                lower(attr(id, "name")) != "microsoft-windows-base technologies-os loader")
                continue;
            if (!os_loader_membership(m, expected))
                return false;
            ++found;
        }
    }
    return found == 1;
}
static size_t append_groups(S &text, xmlNode *root, const char *name, const CsiIdentity *relative);
namespace {
void record_staged(xmlNode *n, CbsComponent &c) {
    S text;
    // A networkComponents declaration split into sibling sections
    // (Microsoft-Windows-Network-Security 26100.10248 amd64) is one
    // declaration: all its sections, in signed order, recorded once.
    if (xmlStrEqual(n->name, BAD_CAST "networkComponents")) {
        if (c.staged_declarations.contains("networkComponents"))
            return;
        append_groups(text, n->parent, "networkComponents", &c.assembly);
    } else
        append_declaration(text, n, &c.assembly);
    need(c.staged_declarations
             .emplace(reinterpret_cast<const char *>(n->name),
                      digest({reinterpret_cast<const uint8_t *>(text.data()), text.size()}))
             .second,
         "duplicate deferred CSI declaration");
}
bool staged_clr_file(xmlNode *f, CbsComponent &c) {
    if (c.assembly.arch != "msil" && !native_arch(c.assembly.arch))
        return false;
    auto file = lower(attr(f, "name"));
    if (!service_name(file) || (!file.ends_with(".dll") && !file.ends_with(".exe")))
        return false;
    S recipe, version;
    std::set<S> kinds;
    for (auto n = xmlFirstElementChild(f); n; n = xmlNextElementSibling(n)) {
        bool gac = is(n, asm3, "gac");
        if (!gac && !is(n, asm3, "ngen"))
            continue;
        if (xmlChildElementCount(n) || !kinds.insert(gac ? "gac" : "ngen").second)
            return false;
        const auto ver = attr(n, "managedversion");
        if (ver.empty() || ver.size() > 23 || (!version.empty() && ver != version))
            return false;
        size_t pos = 0;
        for (unsigned i = 0; i < 4; ++i) {
            auto end = i == 3 ? ver.size() : ver.find('.', pos);
            if (end == S::npos || end == pos)
                return false;
            uint16_t part;
            auto [at, ec] = std::from_chars(ver.data() + pos, ver.data() + end, part);
            if (ec != std::errc{} || at != ver.data() + end)
                return false;
            pos = end + 1;
        }
        version = ver;
        if (gac) {
            if (!only_attrs(n, {"managedversion", "clrversion"}) || attr(n, "clrversion") != "4.0")
                return false;
        } else if (!only_attrs(n, {"managedversion", "parameter", "win64targetarch"}) ||
                   attr(n, "parameter") != "/NoDependencies /queue:2" ||
                   (!attr(n, "win64targetarch").empty() && attr(n, "win64targetarch") != "64bitOnly"))
            return false;
        append_declaration(recipe, n);
    }
    if (recipe.empty() || (attr(f, "destinationPath").empty() && !kinds.contains("gac")))
        return false;
    recipe += "|" + attr(f, "destinationPath");
    need(c.staged_clr_files
             .emplace(file, digest({reinterpret_cast<const uint8_t *>(recipe.data()), recipe.size()}))
             .second,
         "duplicate staged CLR file");
    return true;
}
// Retain disabled, staged-only services with matching start/stop firewall
// triggers. The registry transaction separately proves the service is absent.
std::optional<S> staged_port_service(xmlNode *m, const CsiIdentity &owner) {
    if (!is(m, asm3, "categoryMembership") || !only_attrs(m, {}) || xmlChildElementCount(m) != 2 ||
        !native_arch(owner.arch) || owner.token != "31bf3856ad364e35")
        return {};
    auto id = xmlFirstElementChild(m), inst = xmlNextElementSibling(id);
    if (!is(id, asm3, "id") || xmlChildElementCount(id) ||
        !only_attrs(id, {"name", "version", "publicKeyToken", "typeName"}) ||
        attr(id, "name") != "Microsoft.Windows.Categories.Services" ||
        attr(id, "typeName") != "Service" || attr(id, "publicKeyToken") != owner.token ||
        attr(id, "version") != owner.version || !is(inst, asm3, "categoryInstance") ||
        !only_attrs(inst, {"subcategory"}) || xmlChildElementCount(inst) != 1)
        return {};
    auto svc = xmlFirstElementChild(inst);
    const S name = lower(attr(svc, "name"));
    if (!is(svc, asm3, "serviceData") || !service_name(name) ||
        lower(attr(inst, "subcategory")) != name || attr(svc, "type") != "win32ShareProcess" ||
        attr(svc, "start") != "disabled" || attr(svc, "objectName") != "LocalSystem" ||
        !only_children(svc, asm3, {"failureActions", "serviceTrigger"}))
        return {};
    std::map<S, std::set<S>> rules;
    for (auto tr = xmlFirstElementChild(svc); tr; tr = xmlNextElementSibling(tr)) {
        if (!is(tr, asm3, "serviceTrigger"))
            continue;
        const S action = attr(tr, "action");
        if ((action != "start" && action != "stop") || !only_attrs(tr, {"action", "type", "subtype"}) ||
            attr(tr, "type") != "FirewallPortEvent" ||
            attr(tr, "subtype") != (action == "start" ? "FIREWALL_PORT_OPEN" : "FIREWALL_PORT_CLOSE") ||
            rules.contains(action) || !xmlChildElementCount(tr) || xmlChildElementCount(tr) > 32)
            return {};
        for (auto d = xmlFirstElementChild(tr); d; d = xmlNextElementSibling(d)) {
            auto v = attr(d, "value");
            auto sem = v.find(';');
            unsigned port;
            if (!is(d, asm3, "triggerData") || !only_attrs(d, {"type", "value"}) ||
                xmlChildElementCount(d) || attr(d, "type") != "multistring" || sem == S::npos || !sem ||
                sem > 5 || (v.substr(sem) != ";TCP;System" && v.substr(sem) != ";UDP;System"))
                return {};
            auto [end, ec] = std::from_chars(v.data(), v.data() + sem, port);
            if (ec != std::errc{} || end != v.data() + sem || !port || port > 65535 ||
                !rules[action].insert(v).second)
                return {};
        }
    }
    if (rules.size() != 2 || rules.at("start") != rules.at("stop"))
        return {};
    return name;
}
bool staged_service_schema(xmlNode *root, xmlNode *config, const CsiIdentity &owner) {
    constexpr auto xs = "http://www.w3.org/2001/XMLSchema";
    constexpr auto wcm = "http://schemas.microsoft.com/WMIConfig/2002/State";
    xmlNode *group=nullptr;
    for(auto n=xmlFirstElementChild(root);n;n=xmlNextElementSibling(n)) {
        if(!is(n,asm3,"memberships"))continue;
        // This fallback only supports a single disabled service section.
        // Repeated groups can still be parsed by their ordinary installers.
        if(group)return false;
        group=n;
    }
    if (!group || !only_attrs(config, {}) || xmlChildElementCount(config) != 1)
        return false;
    std::optional<S> name;
    for (auto m = xmlFirstElementChild(group); m; m = xmlNextElementSibling(m))
        if (auto service = staged_port_service(m, owner)) {
            if (name)
                return false;
            name = service;
        }
    auto cs = xmlFirstElementChild(config);
    if (!name || !is(cs, asm3, "configurationSchema") || !only_attrs(cs, {}) ||
        xmlChildElementCount(cs) != 1)
        return false;
    auto schema = xmlFirstElementChild(cs);
    if (!is(schema, xs, "schema") || !only_attrs(schema, {"targetNamespace"}) ||
        attr(schema, "targetNamespace") != owner.name || !xmlChildElementCount(schema) ||
        xmlChildElementCount(schema) > 256)
        return false;
    const S service = "system\\currentcontrolset\\services\\" + *name;
    std::set<S> fields;
    for (auto el = xmlFirstElementChild(schema); el; el = xmlNextElementSibling(el)) {
        auto handler = lower(take(xmlGetNsProp(el, BAD_CAST "handler", BAD_CAST wcm)));
        auto field = lower(attr(el, "name"));
        if (!is(el, xs, "element") || xmlChildElementCount(el) || !service_name(field) ||
            !fields.insert(field).second || !handler.ends_with("')"))
            return false;
        bool matches = false;
        for (const S prefix : {"regkey('hklm\\", "regkey('hkey_local_machine\\"})
            matches |=
                handler == prefix + service + "')" || handler == prefix + service + "\\parameters')";
        if (!matches)
            return false;
    }
    return true;
}
bool staged_net_services(xmlNode *membership, CbsComponent &c) {
    auto id = xmlFirstElementChild(membership);
    if (!only_attrs(membership, {}) || !is(id, asm3, "id") || xmlChildElementCount(id) ||
        !only_attrs(id, {"name", "version", "typeName", "publicKeyToken"}) ||
        attr(id, "name") != "Microsoft.Windows.Categories.Services" ||
        attr(id, "typeName") != "Service" || attr(id, "publicKeyToken") != "31bf3856ad364e35" ||
        attr(id, "version") != "6.1.6734.1" || xmlChildElementCount(membership) < 2 ||
        xmlChildElementCount(membership) > 65)
        return false;
    std::set<S> services;
    for (auto i = xmlNextElementSibling(id); i; i = xmlNextElementSibling(i)) {
        auto svc = xmlFirstElementChild(i);
        if (!is(i, asm3, "categoryInstance") || !only_attrs(i, {"subcategory"}) ||
            !service_name(attr(i, "subcategory")) || xmlChildElementCount(i) != 1 ||
            !is(svc, asm3, "serviceData") || attr(svc, "type") != "kernelDriver" ||
            !service_name(attr(svc, "name")) || !services.insert(lower(attr(svc, "name"))).second)
            return false;
    }
    c.staged_services.insert(services.begin(), services.end());
    return true;
}
bool staged_external_events(xmlNode *inst, CbsComponent &c) {
    constexpr auto evt = "http://schemas.microsoft.com/win/2004/08/events";
    auto events = xmlFirstElementChild(inst);
    if (xmlChildElementCount(inst) != 1 || !is(events, evt, "events") ||
        !only_children(events, evt, {"provider", "cmi"}))
        return false;
    for (auto n = xmlFirstElementChild(inst->parent); n; n = xmlNextElementSibling(n))
        if (is(n, asm3, "file"))
            return false;
    std::set<S> pubs, channels;
    for (auto p = xmlFirstElementChild(events); p; p = xmlNextElementSibling(p)) {
        if (is(p, evt, "cmi"))
            continue;
        auto guid = lower(attr(p, "guid"));
        if (guid.size() != 38 || guid.front() != '{' || guid.back() != '}' ||
            guid.find_first_not_of("{}0123456789abcdef-") != S::npos || !pubs.insert(guid).second ||
            !only_children(p, evt, {"channels"}))
            return false;
        auto group = unique(p, evt, "channels", false);
        for (auto ch = xmlFirstElementChild(group); ch; ch = xmlNextElementSibling(ch)) {
            if (is(ch, evt, "importChannel"))
                continue;
            auto name = attr(ch, "name");
            if (!is(ch, evt, "channel") || !service_name(name) || !channels.insert(name).second)
                return false;
        }
    }
    if (pubs.empty())
        return false;
    c.staged_publishers = std::move(pubs);
    c.staged_channels = std::move(channels);
    record_staged(inst, c);
    return true;
}
bool staged_shortcut(xmlNode *entry, CbsComponent &c) {
    auto id = xmlFirstElementChild(entry), instance = xmlNextElementSibling(id);
    auto link = xmlFirstElementChild(instance);
    if (!only_attrs(entry, {}) || xmlChildElementCount(entry) != 2 || !is(id, asm3, "id") ||
        !only_attrs(id, {"name", "version", "publicKeyToken", "typeName", "processorArchitecture"}) ||
        xmlChildElementCount(id) || attr(id, "version") != c.assembly.version ||
        attr(id, "publicKeyToken") != c.assembly.token || attr(id, "typeName") != "Shortcut" ||
        !is(instance, asm3, "categoryInstance") || !only_attrs(instance, {"subcategory"}) ||
        xmlChildElementCount(instance) != 1 || !is(link, asm3, "shortCut") ||
        xmlChildElementCount(link) ||
        !only_attrs(link, {"appID", "description", "destinationName", "destinationPath",
                           "displayResource", "iconPath", "targetPath"}))
        return false;
    auto name = lower(attr(link, "destinationName")), dir = lower(attr(link, "destinationPath"));
    auto target = lower(attr(link, "targetPath"));
    S target_root, projection;
    if (!xmlHasProp(id, BAD_CAST "processorArchitecture") && service_name(attr(link, "appID")) &&
        attr(link, "appID") == attr(id, "name") && dir == "$(runtime.startmenu)\\programs")
        target_root = projection = "$(runtime.system32)\\";
    else if (c.assembly.arch == "msil" && attr(id, "processorArchitecture") == "x86" &&
             attr(id, "name") == "Microsoft.Windows.Categories.Explorer" &&
             !xmlHasProp(link, BAD_CAST "appID") &&
             dir == "$(runtime.startmenu)\\programs\\administrative tools") {
        target_root = "%programfiles%\\hyper-v\\";
        projection = "$(runtime.programfiles)\\hyper-v\\";
    } else
        return false;
    if (!name.ends_with(".lnk") || name.size() > 128 ||
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789 -_.") != S::npos ||
        lower(attr(instance, "subcategory")) != name + "\\" + dir || !target.starts_with(target_root) ||
        !target.ends_with(".exe") || !service_name(target.substr(target_root.size())))
        return false;
    return c.staged_shortcut_files.emplace(name, dir + "\\").second &&
           c.staged_shortcut_files.emplace(target.substr(target_root.size()), projection).second;
}
} // namespace
namespace {
std::array<uint8_t, 32> alias_hash(xmlNode *dependency, const CsiIdentity &owner) {
    S text;
    append_declaration(text, dependency, &owner);
    return digest({reinterpret_cast<const uint8_t *>(text.data()), text.size()});
}
// trustInfo as inherited: virtual-account trustees have no offline effect
// (SecurityModel-Capabilities 2454 adds two capability SIDs), so they are left
// out of the comparison.
std::array<uint8_t, 32> trust_hash(xmlNode *trust, const CsiIdentity &owner) {
    xmlNode *copy = xmlCopyNode(trust, 1);
    need(copy, "out of memory");
    if (auto security = unique(copy, asm3, "security", false))
        if (auto access = unique(security, asm3, "accessControl", false))
            if (auto trustees = unique(access, asm3, "trustees", false)) {
                xmlUnlinkNode(trustees);
                xmlFreeNode(trustees);
            }
    auto hash = alias_hash(copy, owner);
    xmlFreeNode(copy);
    return hash;
}
// The declaration of a file without its asmv2:hash child.
std::array<uint8_t, 32> shape_hash(xmlNode *file, const CsiIdentity &owner) {
    auto h = unique(file, asm2, "hash", false);
    if (!h)
        return alias_hash(file, owner);
    auto next = h->next;
    xmlUnlinkNode(h);
    std::array<uint8_t, 32> out{};
    try {
        out = alias_hash(file, owner);
    } catch (...) {
        next ? (void)xmlAddPrevSibling(next, h) : (void)xmlAddChild(file, h);
        throw;
    }
    next ? (void)xmlAddPrevSibling(next, h) : (void)xmlAddChild(file, h);
    return out;
}
} // namespace
// A manifest's whole declaration without its file hashes, same-version
// references relative to its own identity: equal for an update that only
// rebuilds its files (com-dtc-runtime 7920 against 26100.1).
// without_registry also leaves out the registryKeys section, which the
// transaction applies itself whatever else is retained.
std::array<uint8_t, 32> declarations_hash(std::span<const uint8_t> manifest, const CsiIdentity &owner,
                                          bool without_localization, bool without_registry) {
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    need(root && reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() == owner.store_name(),
         "manifest belongs to another component");
    std::vector<xmlNode *> hashes;
    std::set<S> reg_sds, other_sds;
    auto collect_sds = [&](auto &self, xmlNode *n, std::set<S> &dst, unsigned depth) -> void {
        need(depth < 64, "excessive declaration depth");
        for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c)) {
            if (is(c, asm3, "securityDescriptor")) {
                if (auto nm = attr(c, "name"); !nm.empty())
                    dst.insert(nm);
            }
            self(self, c, dst, depth + 1);
        }
    };
    auto visit = [&](auto &self, xmlNode *n, unsigned depth) -> void {
        need(depth < 64, "excessive declaration depth");
        for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c))
            if (is(c, asm2, "hash") || (without_localization && depth == 0 && is(c, asm3, "localization")) ||
                (without_registry && depth == 0 && is(c, asm3, "registryKeys"))) {
                if (without_registry && depth == 0 && is(c, asm3, "registryKeys"))
                    collect_sds(collect_sds, c, reg_sds, depth + 1);
                hashes.push_back(c);
            } else {
                if (without_registry && is(c, asm3, "securityDescriptor")) {
                    if (auto nm = attr(c, "name"); !nm.empty())
                        other_sds.insert(nm);
                }
                self(self, c, depth + 1);
            }
    };
    visit(visit, root, 0);
    for (auto h : hashes) {
        xmlUnlinkNode(h);
        xmlFreeNode(h);
    }
    // Events, tasks and strings of a publisher are in its compiled module, <cmi/>
    // standing for them (the .NET Framework's clretwrc: 4.0.15912.0 leaves them
    // out, 4.0.15928.121 has all 213 events); its channels are registered.
    constexpr auto evt = "http://schemas.microsoft.com/win/2004/08/events";
    std::vector<xmlNode *> compiled;
    for (auto f = xmlFirstElementChild(root); f; f = xmlNextElementSibling(f)) {
        if (!is(f, asm3, "instrumentation"))
            continue;
        for (auto g = xmlFirstElementChild(f); g; g = xmlNextElementSibling(g))
            for (auto p = is(g, evt, "events") ? xmlFirstElementChild(g) : nullptr; p; p = xmlNextElementSibling(p)) {
                if (is(p, evt, "cmi"))
                    compiled.push_back(p);
                for (auto e = is(p, evt, "provider") ? xmlFirstElementChild(p) : nullptr; e;
                     e = xmlNextElementSibling(e))
                    if (!is(e, evt, "channels"))
                        compiled.push_back(e);
            }
    }
    for (auto n : compiled) {
        xmlUnlinkNode(n);
        xmlFreeNode(n);
    }
    if (without_registry && !reg_sds.empty()) {
        std::vector<xmlNode *> drop_defs;
        auto walk_trust = [&](auto &self, xmlNode *n, unsigned depth) -> void {
            need(depth < 64, "excessive declaration depth");
            for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c)) {
                if (is(c, asm3, "securityDescriptorDefinition")) {
                    auto nm = attr(c, "name");
                    if (reg_sds.contains(nm) && !other_sds.contains(nm)) {
                        drop_defs.push_back(c);
                        continue;
                    }
                }
                self(self, c, depth + 1);
            }
        };
        if (auto t = unique(root, asm3, "trustInfo", false))
            walk_trust(walk_trust, t, 1);
        for (auto d : drop_defs) {
            xmlUnlinkNode(d);
            xmlFreeNode(d);
        }
    }
    // The order of the sections means nothing (ngentask: trustInfo before
    // taskScheduler, or after).
    std::multimap<std::array<uint8_t, 32>, xmlNode *> sections;
    for (auto n = xmlFirstElementChild(root); n; n = xmlNextElementSibling(n))
        sections.emplace(alias_hash(n, owner), n);
    for (auto &[_, n] : sections) {
        xmlUnlinkNode(n);
        need(xmlAddChild(root, n), "cannot sort component declarations");
    }
    return alias_hash(root, owner);
}
// Remotefs-Rdbss 9974 gives its Analytic channel <publishing><bufferSize>65536
// </bufferSize><latency>30</latency></publishing> over 7920, which has none;
// the publisher is otherwise the same, and DISM adds BufferSize 0x10000 and
// Latency 0x1e under WINEVT\Channels\<name> and changes nothing else there.
// When two manifests differ only in such DWORD publishing settings (and in
// what the transaction applies anyway: file hashes, localization, registry
// keys), this returns each channel's new or changed values. A setting the
// old manifest has and the new one drops, or any other publishing child, is
// not modelled: no answer.
std::optional<std::map<std::string, std::map<std::string, uint32_t>>>
changed_channel_settings(std::span<const uint8_t> old_manifest, const CsiIdentity &old_owner,
                         std::span<const uint8_t> new_manifest, const CsiIdentity &new_owner) {
    constexpr auto evt = "http://schemas.microsoft.com/win/2004/08/events";
    using Settings = std::map<S, std::map<S, uint32_t>>;
    auto strip = [&](std::span<const uint8_t> manifest, const CsiIdentity &owner,
                     Settings &out) -> std::optional<std::array<uint8_t, 32>> {
        auto doc = document(manifest, true);
        auto root = xmlDocGetRootElement(doc.get());
        need(root && reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() == owner.store_name(),
             "manifest belongs to another component");
        std::vector<xmlNode *> drop;
        for (auto inst = xmlFirstElementChild(root); inst; inst = xmlNextElementSibling(inst)) {
            if (is(inst, asm2, "hash") || is(inst, asm3, "localization") || is(inst, asm3, "registryKeys")) {
                drop.push_back(inst);
                continue;
            }
            if (!is(inst, asm3, "instrumentation"))
                continue;
            for (auto events = xmlFirstElementChild(inst); events; events = xmlNextElementSibling(events))
                for (auto p = is(events, evt, "events") ? xmlFirstElementChild(events) : nullptr; p;
                     p = xmlNextElementSibling(p))
                    for (auto group = is(p, evt, "provider") ? xmlFirstElementChild(p) : nullptr; group;
                         group = xmlNextElementSibling(group))
                        for (auto ch = is(group, evt, "channels") ? xmlFirstElementChild(group) : nullptr; ch;
                             ch = xmlNextElementSibling(ch))
                            for (auto part = is(ch, evt, "channel") ? xmlFirstElementChild(ch) : nullptr; part;
                                 part = xmlNextElementSibling(part)) {
                                if (!is(part, evt, "publishing"))
                                    continue;
                                const S name = attr(ch, "name");
                                if (name.empty() || name.size() > 255 || !only_attrs(part, {}) ||
                                    out.contains(name))
                                    return std::nullopt;
                                auto &values = out[name];
                                for (auto opt = xmlFirstElementChild(part); opt; opt = xmlNextElementSibling(opt)) {
                                    const S key = is(opt, evt, "bufferSize")   ? "BufferSize"
                                                  : is(opt, evt, "latency")    ? "Latency"
                                                  : is(opt, evt, "maxBuffers") ? "MaxBuffers"
                                                                               : "";
                                    auto value = take(xmlNodeGetContent(opt));
                                    uint32_t v = 0;
                                    auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), v);
                                    if (key.empty() || !only_attrs(opt, {}) || xmlChildElementCount(opt) ||
                                        value.empty() || ec != std::errc{} || end != value.data() + value.size() ||
                                        !values.emplace(key, v).second)
                                        return std::nullopt;
                                }
                                drop.push_back(part);
                            }
        }
        std::vector<xmlNode *> hashes;
        auto visit = [&](auto &self, xmlNode *n, unsigned depth) -> void {
            need(depth < 64, "excessive declaration depth");
            for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c))
                if (is(c, asm2, "hash"))
                    hashes.push_back(c);
                else
                    self(self, c, depth + 1);
        };
        for (auto n : drop) {
            xmlUnlinkNode(n);
            xmlFreeNode(n);
        }
        visit(visit, root, 0);
        for (auto h : hashes) {
            xmlUnlinkNode(h);
            xmlFreeNode(h);
        }
        return alias_hash(root, owner);
    };
    Settings before, after;
    auto a = strip(old_manifest, old_owner, before), b = strip(new_manifest, new_owner, after);
    if (!a || !b || *a != *b)
        return std::nullopt;
    Settings changed;
    for (const auto &[channel, values] : before) {
        auto it = after.find(channel);
        if (it == after.end())
            return std::nullopt;
        for (const auto &[key, _] : values)
            if (!it->second.contains(key))
                return std::nullopt;
    }
    for (const auto &[channel, values] : after)
        for (const auto &[key, v] : values) {
            auto old = before.find(channel);
            if (old == before.end() || !old->second.contains(key) || old->second.at(key) != v)
                changed[channel][key] = v;
        }
    if (changed.empty())
        return std::nullopt;
    return changed;
}
namespace {
constexpr auto cmf_ns = "urn:schemas-microsoft-com:rescache.v1";
std::optional<MuiCachePolicy> mui_cache_policy(xmlNode *root, const CsiIdentity &id) {
    auto installer = unique(root, cmf_ns, "rescache", false);
    auto lang = lower(id.language);
    if ((installer && (xmlChildElementCount(installer) || !only_attrs(installer, {}))) ||
        // amd64 too: the ja-JP language pack's resources (umpnpmgr.dll.mui)
        // leave CMF as it was in the DISM reference.
        (id.arch != "arm64" && id.arch != "arm64.x86" && id.arch != "arm64.arm" && id.arch != "x86" &&
         id.arch != "arm" && id.arch != "amd64" && id.arch != "wow64") ||
        lang.empty() || lang == "neutral" ||
        lang.size() > 85 || lang.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") != S::npos)
        return {};
    MuiCachePolicy policy;
    policy.marker = installer != nullptr;
    for (auto file = xmlFirstElementChild(root); file; file = xmlNextElementSibling(file)) {
        if (!is(file, asm3, "file"))
            continue;
        auto action = unique(file, cmf_ns, "resfile", false);
        if (!action)
            continue;
        auto name = lower(attr(file, "name")), seq = attr(action, "sequence");
        unsigned order = 0; // An ordinary cached MUI has no boot ordering.
        // Several files may share a boot sequence (CertEnroll.dll.mui and
        // CertEnrollCtrl.exe.mui 9278: 7).
        if (!only_attrs(action, {"cached"})) {
            auto [end, ec] = std::from_chars(seq.data(), seq.data() + seq.size(), order);
            if (!only_attrs(action, {"affinity", "cached", "sequence"}) ||
                attr(action, "affinity") != "boot" || ec != std::errc{} ||
                end != seq.data() + seq.size() || !order || order > 65535)
                return {};
        }
        const S dir = lower(attr(file, "destinationPath"));
        const S localized = lang + "\\";
        // System32\<lang>\, or \Windows\<lang>\ for a Windows-directory
        // program (hh.exe.mui).
        // A System32 subdirectory too (Com for comrepl.exe.mui), or a Windows
        // one (Speech\Common for sapisvr.exe.mui).
        const bool system = dir == "$(runtime.system32)\\" + localized || dir == "$(runtime.windows)\\" + localized ||
                            [&] {
                                for (std::string_view root : {"$(runtime.system32)\\", "$(runtime.windows)\\"}) {
                                    if (!dir.starts_with(root) || !dir.ends_with("\\" + localized))
                                        continue;
                                    auto sub = dir.substr(root.size(), dir.size() - root.size() - localized.size() - 1);
                                    size_t pos = 0, depth = 0;
                                    for (;;) {
                                        auto sep = sub.find('\\', pos);
                                        if (!service_name(sub.substr(pos, sep == S::npos ? sep : sep - pos)) ||
                                            ++depth > 2)
                                            return false;
                                        if (sep == S::npos)
                                            return true;
                                        pos = sep + 1;
                                    }
                                }
                                return false;
                            }();
        const bool driver = (id.arch == "arm64" || id.arch == "amd64") && name.ends_with(".sys.mui") &&
                            (dir == "$(runtime.system32)\\drivers\\" + localized ||
                             dir == "$(runtime.drivers)\\" + localized);
        if (xmlChildElementCount(action) || attr(action, "cached") != "true" || !service_name(name) ||
            !name.ends_with(".mui") || (!system && !driver) ||
            !policy.files.emplace(name, std::make_pair(dir, order)).second || policy.files.size() > 256)
            return {};
    }
    // A resource assembly can declare just the cache installer (driver
    // .inf.resources, or e.g. an MFL-only package): it caches nothing.
    // Other assemblies opt in individual MUI files without a root marker.
    if (policy.files.empty() && !policy.marker)
        return {};
    return policy;
}
} // namespace
bool same_cached_mui_resources(std::span<const uint8_t> raw, const CsiIdentity &expected,
                               const MuiCachePolicy &policy) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    return reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() == expected.store_name() &&
           mui_cache_policy(root, expected) == policy;
}
bool same_resource_aliases(std::span<const uint8_t> raw, const CsiIdentity &expected,
                           const CbsComponent &updated) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    if (reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() != expected.store_name())
        return false;
    std::map<S, std::array<uint8_t, 32>> prior;
    for (auto n = xmlFirstElementChild(root); n; n = xmlNextElementSibling(n)) {
        if (!is(n, asm3, "dependency") || lower(attr(n, "resourceType")) != "resources")
            continue;
        auto dep = unique(n, asm3, "dependentAssembly", false);
        auto id = unique(dep, asm3, "assemblyIdentity", false);
        auto name = lower(attr(id, "name"));
        if (!id || attr(id, "language") != "*" ||
            (name == lower(expected.name) + ".resources" &&
             !winhttp_version(expected, attr(id, "version"), "6.0.")))
            continue;
        if (!prior.emplace(name, alias_hash(n, expected)).second)
            return false;
    }
    return prior == updated.resource_aliases;
}
// CSI may split the same installer into several sibling sections. Retain
// every section, in signed order, without accepting extra claims or paths.
static size_t append_groups(S &text, xmlNode *root, const char *name,
                            const CsiIdentity *relative = nullptr) {
    size_t n = 0;
    for (auto g = xmlFirstElementChild(root); g; g = xmlNextElementSibling(g))
        if (is(g, asm3, name)) {
            need(++n <= 4096, "too many CSI installer sections");
            append_declaration(text, g, relative);
        }
    return n;
}
static std::optional<std::array<uint8_t, 32>> installer_groups_hash(xmlNode *root, const char *tag,
                                                                    const CsiIdentity &owner) {
    S text;
    if (!append_groups(text, root, tag, &owner))
        return {};
    return digest({reinterpret_cast<const uint8_t *>(text.data()), text.size()});
}
static std::optional<std::array<uint8_t, 32>> directory_contract(xmlNode *root) {
    S text;
    if (!append_groups(text, root, "directories"))
        return {};
    if (auto trust = unique(root, asm3, "trustInfo", false))
        append_declaration(text, trust);
    return digest({reinterpret_cast<const uint8_t *>(text.data()), text.size()});
}
namespace {
constexpr auto internal_v1 = "urn:schemas-microsoft-com:asm.internal.v1";
std::optional<LanguagePackPolicy> read_language_pack(xmlNode *root, const CsiIdentity &id) {
    auto n = unique(root, internal_v1, "languagePack", false);
    if (!n || !only_attrs(n, {}) || xmlChildElementCount(n) != 2 ||
        !unique(root, asm3, "deployment", false))
        return {};
    auto seq = unique(n, internal_v1, "sequence", false),
         list = unique(n, internal_v1, "bilingualComponents", false);
    if (!seq || !list || !only_attrs(seq, {"type", "value"}) || seq->children ||
        // The list may be empty (Foundation-LanguagePack ja-JP: no family in both).
        attr(seq, "type") != "full" || !only_attrs(list, {}) || xmlChildElementCount(list) > 8192)
        return {};
    auto tokens = lower(attr(seq, "value"));
    auto split = tokens.find(';');
    if (split == S::npos)
        return {};
    LanguagePackPolicy policy{tokens.substr(0, split), tokens.substr(split + 1), {}};
    if (policy.language.empty() || policy.language.size() > 85 || policy.language == "neutral" ||
        policy.language.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") != S::npos ||
        policy.language != lower(id.language) || policy.fallback != "en-us" ||
        policy.language == policy.fallback)
        return {};
    std::set<S> bilingual;
    for (auto entry = xmlFirstElementChild(list); entry; entry = xmlNextElementSibling(entry)) {
        auto name = lower(attr(entry, "name"));
        if (!is(entry, internal_v1, "component") || entry->children || !only_attrs(entry, {"name"}) ||
            name.empty() || name.size() > 255 ||
            name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.-_()") != S::npos ||
            !bilingual.insert(name).second)
            return {};
    }
    // The table selects localized install edges; it is not an unconditional
    // dependency list. A fallback-only family is valid. A family present
    // in both languages must be declared bilingual.
    std::map<std::array<S, 6>, unsigned> locales;
    for (auto child = xmlFirstElementChild(root); child; child = xmlNextElementSibling(child)) {
        // Its registry keys (MUI\UILanguages\<lang>) are an ordinary registry
        // projection, checked as any component's.
        if (child == n || is(child, asm3, "assemblyIdentity") || is(child, asm3, "deployment") ||
            is(child, asm3, "registryKeys"))
            continue;
        if (!is(child, asm3, "dependency") || !only_attrs(child, {"discoverable"}) ||
            (xmlHasProp(child, BAD_CAST "discoverable") &&
             lower(attr(child, "discoverable")) != "yes") ||
            xmlChildElementCount(child) != 1)
            return {};
        auto dep = xmlFirstElementChild(child), ref = xmlFirstElementChild(dep);
        if (!is(dep, asm3, "dependentAssembly") || !only_attrs(dep, {"dependencyType"}) ||
            attr(dep, "dependencyType") != "install" || xmlChildElementCount(dep) != 1 ||
            !is(ref, asm3, "assemblyIdentity"))
            return {};
        auto i = reference_identity(ref);
        auto culture = lower(i.language);
        if (culture != policy.language && culture != policy.fallback)
            return {};
        locales[{lower(i.name), lower(i.arch), lower(i.token), lower(i.scope), lower(i.type),
                 lower(i.type_name)}] |= culture == policy.language ? 1U : 2U;
    }
    // A pack's own deployment may name no edges at all (WindowsFoundation-
    // LanguagePack ja-JP 26100.1: only its sequence, bilingual list and the
    // MUI\UILanguages key); its packages carry the components.
    if (locales.empty() && !unique(root, asm3, "registryKeys", false))
        return {};
    for (const auto &[family, flags] : locales)
        if ((flags & 1) && bilingual.contains(family[0]) != bool(flags & 2))
            return {};
    policy.digest = alias_hash(n, id);
    return policy;
}
} // namespace
bool same_language_pack(std::span<const uint8_t> raw, const CsiIdentity &expected,
                        const LanguagePackPolicy &next) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    if (reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() != expected.store_name())
        return false;
    // The first declaration (deployment020 zh-CN 8972; 26100.1 and 1000 have
    // none): the registered UI language must already follow its sequence,
    // which the caller checks.
    if (!unique(root, internal_v1, "languagePack", false))
        return true;
    return read_language_pack(root, expected) == next;
}
std::vector<RegisteredTask> predecessor_tasks(std::span<const uint8_t> raw, const CsiIdentity &expected) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    need(reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() == expected.store_name(),
         "wrong task predecessor identity");
    std::vector<RegisteredTask> old;
    for (auto group = xmlFirstElementChild(root); group; group = xmlNextElementSibling(group))
        if (is(group, asm3, "taskScheduler"))
            need(read_registered_tasks(group, old), "unsupported task predecessor registration");
    // A component can declare its first task in an update (DeviceSetupManagerAPI
    // 9278): every task is then new and is registered by the caller.
    return old;
}
MediaInfValues localized_media_values(std::span<const uint8_t> raw, const CsiIdentity &expected,
                                      const std::set<std::pair<S, S>> &requested) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    need(native_arch(expected.arch) && expected.token == "31bf3856ad364e35" &&
             expected.language != "neutral" &&
             lower(expected.name) == "microsoft-windows-kernelstreaming.resources" &&
             reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() ==
                 expected.store_name(),
         "invalid localized media owner identity");
    auto group = unique(root, asm3, "registryKeys", false);
    MediaInfValues result;
    constexpr std::string_view hklm = "hkey_local_machine\\",
                               prefix = "system\\currentcontrolset\\control\\mediacategories\\";
    for (auto k = xmlFirstElementChild(group); k; k = xmlNextElementSibling(k)) {
        auto key = lower(attr(k, "keyName"));
        if (!key.starts_with(hklm))
            continue;
        key.erase(0, hklm.size());
        if (!key.starts_with(prefix))
            continue;
        for (auto v = xmlFirstElementChild(k); v; v = xmlNextElementSibling(v)) {
            auto name = lower(attr(v, "name"));
            auto address = std::pair{key, name};
            if (!requested.contains(address))
                continue;
            auto t = attr(v, "valueType");
            need(is(k, asm3, "registryKey") && is(v, asm3, "registryValue") &&
                     only_attrs(v, {"name", "valueType", "value"}) && !xmlChildElementCount(v) &&
                     ((name == "display" && t == "REG_BINARY") || (name == "name" && t == "REG_SZ")) &&
                     result
                         .emplace(address, registry_data({attr(v, "name"), t, attr(v, "value"), {}}, {}))
                         .second,
                 "ambiguous or unsupported localized media resource");
        }
    }
    return result;
}
bool same_selected_driver_configurations(std::span<const uint8_t> previous,
                                         std::span<const uint8_t> updated, const CsiIdentity &old,
                                         const CsiIdentity &next, const S &old_repo, const S &new_repo,
                                         const std::set<S> &selected, std::set<S> *refreshed,
                                         std::set<S> *dropped) {
    auto contracts = [&](auto bytes, const CsiIdentity &id, const S &repo) {
        auto doc = document(bytes, true);
        auto root = xmlDocGetRootElement(doc.get());
        need(reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() == id.store_name(),
             "selected driver configuration belongs to a different manifest");
        const S prefix =
            "hkey_local_machine\\system\\driverdatabase\\driverpackages\\" + repo + "\\configurations\\";
        std::map<S, std::array<uint8_t, 32>> records;
        std::set<S> needed_sd;
        for (auto k = xmlFirstElementChild(unique(root, asm3, "registryKeys")); k;
             k = xmlNextElementSibling(k)) {
            S path = lower(attr(k, "keyName"));
            if (!path.starts_with(prefix))
                continue;
            auto rel = path.substr(prefix.size());
            if (!selected.contains(rel.substr(0, rel.find('\\'))))
                continue;
            need(is(k, asm3, "registryKey") && xmlSetProp(k, BAD_CAST "keyName", BAD_CAST rel.c_str()),
                 "invalid registered driver configuration key");
            if (auto sd = unique(k, asm3, "securityDescriptor", false))
                needed_sd.insert(attr(sd, "name"));
            need(records.emplace(rel, alias_hash(k, id)).second, "ambiguous driver configuration key");
        }
        // A reference to a security descriptor name is only meaningful
        // together with the definition from the same signed manifest.
        auto defs = unique(
            unique(unique(unique(root, asm3, "trustInfo"), asm3, "security"), asm3, "accessControl"),
            asm3, "securityDescriptorDefinitions");
        for (auto d = xmlFirstElementChild(defs); d; d = xmlNextElementSibling(d)) {
            auto name = attr(d, "name");
            if (needed_sd.contains(name)) {
                need(is(d, asm3, "securityDescriptorDefinition") &&
                         records.emplace("@security:" + name, alias_hash(d, id)).second,
                     "duplicate driver configuration security definition");
            }
        }
        for (auto &n : needed_sd)
            need(records.contains("@security:" + n), "missing driver configuration security definition");
        for (auto &name : selected)
            need(records.contains(name), "selected configuration was removed");
        return records;
    };
    const auto before = contracts(previous, old, old_repo), after = contracts(updated, next, new_repo);
    if (before == after)
        return true;
    // Name what changed: added (+), removed (-) or rewritten (~) declarations.
    S changes;
    for (const auto &[key, hash] : before) {
        auto it = after.find(key);
        if (it == after.end()) {
            // A declaration the new INF no longer compiles (wdma_usb 9457:
            // USBAudio\Driver\PowerSettings, also absent from an updated x64 store).
            if (dropped && !key.starts_with("@"))
                dropped->insert(key);
            else
                changes += " -" + key;
        } else if (it->second != hash) {
            // A device property of a selected model (hdaudio 9278:
            // HdAudModel\Properties\{cf73bb51-...}\0007) is recompiled from the
            // new INF; the caller rewrites it over the carried configuration.
            auto slash = key.find('\\');
            const auto rest = slash == S::npos ? S{} : key.substr(slash + 1);
            const bool property = rest.size() == 11 + 38 + 1 + 4 && rest.starts_with("properties\\{") &&
                                  rest[11 + 37] == '}' && rest[11 + 38] == '\\' &&
                                  rest.find_first_not_of("0123456789abcdef", 11 + 39) == S::npos;
            if (refreshed && property)
                refreshed->insert(key);
            else
                changes += " ~" + key;
        }
    }
    for (const auto &[key, _] : after)
        if (!before.contains(key))
            changes += " +" + key;
    if (changes.empty())
        return true;
    throw std::runtime_error("selected consumer model configuration changed beyond a repository rebind:" +
                             changes.substr(0, 1500));
}
bool same_driver_resource_keys(std::span<const uint8_t> prior, std::span<const uint8_t> next,
                               const CsiIdentity &old, const CsiIdentity &updated,
                               const std::set<S> &keys) {
    using Contracts = std::map<S, std::array<uint8_t, 32>>;
    auto contracts = [&](std::span<const uint8_t> raw, const CsiIdentity &id) {
        auto doc = document(raw, true);
        auto root = xmlDocGetRootElement(doc.get());
        need(reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() == id.store_name(),
             "driver claim belongs to a different assembly");
        auto group = unique(root, asm3, "registryKeys");
        auto defs =
            unique(unique(unique(unique(root, asm3, "trustInfo", false), asm3, "security", false), asm3,
                          "accessControl", false),
                   asm3, "securityDescriptorDefinitions", false);
        Contracts out;
        for (auto k = xmlFirstElementChild(group); k; k = xmlNextElementSibling(k)) {
            auto path = lower(attr(k, "keyName"));
            if (!is(k, asm3, "registryKey") || !keys.contains(path))
                continue;
            // HKLM registry paths are case-insensitive. Compare the complete
            // declaration, including typed values, ordering and the referenced
            // security descriptor; only canonicalize this registry key's name.
            need(xmlSetProp(k, BAD_CAST "keyName", BAD_CAST path.c_str()),
                 "cannot normalize signed registry key path");
            S text;
            append_declaration(text, k);
            if (auto sec = unique(k, asm3, "securityDescriptor", false)) {
                auto wanted = attr(sec, "name");
                unsigned found = 0;
                for (auto d = xmlFirstElementChild(defs); d; d = xmlNextElementSibling(d)) {
                    if (is(d, asm3, "securityDescriptorDefinition") && attr(d, "name") == wanted) {
                        append_declaration(text, d);
                        ++found;
                    }
                }
                need(found == 1, "driver claim has no unique security descriptor");
            }
            need(out.emplace(path, digest({reinterpret_cast<const uint8_t *>(text.data()), text.size()}))
                     .second,
                 "ambiguous driver resource declaration");
        }
        return out;
    };
    auto a = contracts(prior, old), b = contracts(next, updated);
    return a.size() == keys.size() && a == b;
}
RegistryDeclarationUpdate registry_declaration_update(std::span<const uint8_t> previous,
                                                      std::span<const uint8_t> incoming, const CsiIdentity &old,
                                                      const CbsComponent &updated, std::set<S> *new_defaults) {
    auto a = document(previous, true), b = document(incoming, true);
    auto prior = xmlDocGetRootElement(a.get()), next = xmlDocGetRootElement(b.get());
    need(reference_identity(unique(prior, asm3, "assemblyIdentity")).store_name() == old.store_name() &&
             reference_identity(unique(next, asm3, "assemblyIdentity")).store_name() == updated.identity &&
             old.family_name() == updated.assembly.family_name() &&
             (updated.assembly.arch == "arm64" || updated.assembly.arch == "amd64") &&
             updated.inherited_xml.contains("registryKeys") && new_defaults,
         "wrong registry declaration family");
    auto machine = [](const S &key) {
        // HKCR is SOFTWARE\Classes (AppX deployment server 9457 adds a COM AppID and class).
        return (key.starts_with("hkey_local_machine\\software\\") || key.starts_with("hkey_classes_root\\") ||
                key.starts_with("hkey_local_machine\\system\\")) &&
               key.find("$(") == S::npos && key.find("\\\\") == S::npos && !key.ends_with('\\');
    };
    // A literal value: what the projection writes (mutable: only when absent).
    auto literal = [](xmlNode *v) {
        auto type = attr(v, "valueType");
        const S val = attr(v, "value");
        for (size_t at = val.find("$("); at != S::npos; at = val.find("$(", at + 2)) {
            auto end = val.find(')', at + 2);
            if (end == S::npos || !val.substr(at, end - at).starts_with("$(runtime."))
                return false;
        }
        return is(v, asm3, "registryValue") && !xmlChildElementCount(v) &&
               only_attrs(v, {"name", "valueType", "value", "mutable"}) && xmlHasProp(v, BAD_CAST "value") &&
               (!xmlHasProp(v, BAD_CAST "mutable") || attr(v, "mutable") == "true") &&
               (type == "REG_SZ" || type == "REG_DWORD" || type == "REG_QWORD" || type == "REG_BINARY" ||
                // Power setting descriptions (policy-definitions 3912)
                type == "REG_EXPAND_SZ" || type == "REG_MULTI_SZ");
    };
    struct Parts {
        std::map<S, xmlNode *> values;
        S descriptor;
        std::vector<std::array<uint8_t, 32>> other;
    };
    auto parts = [&](xmlNode *k, const CsiIdentity &id) {
        Parts p;
        for (auto v = xmlFirstElementChild(k); v; v = xmlNextElementSibling(v)) {
            // An override declaration writes nothing; its policy is bound to the
            // compiled WCM setting (commandprompt 9278: LockBatchFilesWhenInUse).
            if (is(v, asm3, "overridable"))
                continue;
            if (is(v, asm3, "registryValue"))
                need(p.values.emplace(lower(attr(v, "name")), v).second, "ambiguous registry value");
            else if (is(v, asm3, "securityDescriptor") && only_attrs(v, {"name"}) && !xmlChildElementCount(v) &&
                     p.descriptor.empty())
                p.descriptor = attr(v, "name");
            else
                p.other.push_back(alias_hash(v, id));
        }
        return p;
    };
    auto norm_key = [](S k) {
        if (!k.empty() && k.back() == '\\')
            k.pop_back();
        return k;
    };
    std::map<S, xmlNode *> before;
    if (auto prior_reg = unique(prior, asm3, "registryKeys", false))
        for (auto k = xmlFirstElementChild(prior_reg); k; k = xmlNextElementSibling(k))
            need(is(k, asm3, "registryKey") && before.emplace(norm_key(lower(attr(k, "keyName"))), k).second,
                 "ambiguous previous registry key");
    RegistryDeclarationUpdate out;
    std::set<S> seen;
    bool changed = false;
    for (auto k = xmlFirstElementChild(unique(next, asm3, "registryKeys")); k; k = xmlNextElementSibling(k)) {
        auto key = norm_key(lower(attr(k, "keyName")));
        need(is(k, asm3, "registryKey") && seen.insert(key).second && seen.size() <= 8192,
             "ambiguous incoming registry key");
        auto was = before.find(key);
        if (was != before.end() && alias_hash(was->second, old) == alias_hash(k, updated.assembly))
            continue;
        changed = true;
        // A new key may ask for the recursive no-virtualization policy (webauthn
        // 9444: HKLM\Software\Microsoft\FIDO); the projection applies it.
        need(machine(key) &&
                 (was == before.end()
                      ? only_attrs(k, {"keyName", "perUserVirtualization"}) &&
                            (!xmlHasProp(k, BAD_CAST "perUserVirtualization") ||
                             attr(k, "perUserVirtualization") == "DisableRecurse")
                      : (only_attrs(k, {"keyName"}) && only_attrs(was->second, {"keyName"})) ||
                            (only_attrs(k, {"keyName", "owner"}) && only_attrs(was->second, {"keyName", "owner"}) &&
                             attr(k, "owner") == attr(was->second, "owner"))),
             "unsupported changed machine registry key");
        auto now = parts(k, updated.assembly);
        need(now.descriptor.empty() || updated.file_sddl.contains(now.descriptor), "unbound registry key security");
        auto fresh = [&](const S &name) {
            if (attr(now.values.at(name), "mutable") == "true")
                new_defaults->insert(key + "\\" + name);
        };
        if (was == before.end()) {
            // A new key (win32k-settings LimitedAccessFeatures, TPM ProvisionInfo).
            need(now.other.empty() && now.values.size() <= 256, "new registry key is not a literal declaration");
            for (const auto &[name, v] : now.values) {
                need(literal(v), "new registry key is not a literal declaration");
                fresh(name);
            }
            out.added_keys.insert(key);
            continue;
        }
        auto then = parts(was->second, old);
        // Only values and the key's descriptor may change.
        // A dropped descriptor leaves the key's security as it is (win32k-settings
        // 7309: remote_app_windowing_apis).
        need(now.other == then.other,
             "registry key declaration changed beyond its values and security");
        for (const auto &[name, v] : now.values) {
            auto o = then.values.find(name);
            if (o == then.values.end()) {
                need(literal(v), "added registry value is not a literal declaration");
                fresh(name);
            } else if (alias_hash(o->second, old) != alias_hash(v, updated.assembly)) {
                // A changed mutable default keeps the machine's value; a fixed
                // value is rewritten. A fixed value may become a mutable default
                // (UCPD FeatureV2, amd64 1591 to 8737), which is then a new
                // default over the previous value; not the other way round.
                const bool loosened = !xmlHasProp(o->second, BAD_CAST "mutable") && attr(v, "mutable") == "true";
                need(literal(v) && literal(o->second) &&
                         (loosened || attr(v, "mutable") == attr(o->second, "mutable")) &&
                         attr(v, "valueType") == attr(o->second, "valueType"),
                     "changed registry value is not a literal declaration");
                if (loosened)
                    fresh(name);
                out.previous_values[key + "\\" + name] = RegistryEntry{attr(o->second, "name"), attr(o->second, "valueType"),
                                                                       attr(o->second, "value"), {}};
            }
        }
        for (const auto &[name, v] : then.values)
            if (!now.values.contains(name)) {
                // win32k-settings 7309 declares remote_app_windowing_apis
                // without its default and FlagIndex values.
                // A dropped mutable default goes too, whatever the machine set: an online
                // x64 26100 store at 9974 has no Device Metadata PreventNetworkSearch,
                // which DeviceMetadataRetrievalClient 5074 drops.
                need(literal(v), "dropped registry value is not a literal declaration");
                out.removed_values[key].insert(name);
            }
    }
    for (const auto &[key, _] : before)
        changed |= !seen.contains(key); // dropped keys: retired with the old owner's values
    // Security descriptor definitions may change for registry keys only (DNSCache
    // 9457 tightens its ZTDNS key and adds one for its Performance key): the
    // projection applies them to the keys. The rest of trustInfo is unchanged.
    auto trust = [&](xmlNode *root, const CsiIdentity &id, std::map<S, S> &defs) {
        std::optional<std::array<uint8_t, 32>> hash;
        auto t = unique(root, asm3, "trustInfo", false);
        if (!t)
            return hash;
        auto copy = xmlCopyNode(t, 1);
        need(copy, "out of memory");
        std::vector<xmlNode *> todo{copy}, found;
        while (!todo.empty()) {
            auto n = todo.back();
            todo.pop_back();
            for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c))
                todo.push_back(c);
            if (is(n, asm3, "securityDescriptorDefinition"))
                found.push_back(n);
        }
        for (auto n : found) {
            need(defs.emplace(attr(n, "name"), attr(n, "sddl") + "|" + attr(n, "operationHint")).second,
                 "ambiguous security descriptor definition");
            xmlUnlinkNode(n);
            xmlFreeNode(n);
        }
        hash = trust_hash(copy, id);
        xmlFreeNode(copy);
        return hash;
    };
    std::map<S, S> defs_before, defs_after;
    need(trust(prior, old, defs_before) == trust(next, updated.assembly, defs_after),
         "trust information changed beyond security descriptor definitions");
    std::set<S> redefined;
    for (const auto &[name, sddl] : defs_after)
        if (auto o = defs_before.find(name); o == defs_before.end() || o->second != sddl)
            redefined.insert(name);
    if (!redefined.empty()) {
        std::vector<xmlNode *> todo{next};
        while (!todo.empty()) {
            auto n = todo.back();
            todo.pop_back();
            for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c))
                todo.push_back(c);
            if (is(n, asm3, "securityDescriptor") && redefined.contains(attr(n, "name")))
                need(is(n->parent, asm3, "registryKey"), "changed security descriptor is not a registry key's");
        }
    }
    need(changed, "registry declaration unchanged");
    return out;
}
// A WCM configuration schema without its setting defaults. A changed default
// does not rewrite the value already in the registry (SecureBoot
// AvailableUpdates stays 0x8002 in the Microsoft-serviced 1742 image although
// the schema default became 32771), so only the rest must stay unchanged.
std::array<uint8_t, 32> configuration_shape_hash(xmlNode *configuration, const CsiIdentity &owner) {
    std::unique_ptr<xmlNode, decltype(&xmlFreeNode)> copy(xmlDocCopyNode(configuration, configuration->doc, 1),
                                                          xmlFreeNode);
    need(copy != nullptr, "cannot copy configuration schema");
    // wcm:description and wcm:displayName are UI text only; builds even leave
    // temp-path placeholders there (RCM's "...missingResource.config_description1").
    std::function<void(xmlNode *)> strip = [&](xmlNode *n) {
        for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c)) {
            if (auto d = xmlHasProp(c, BAD_CAST "default"); d && !d->ns)
                xmlRemoveProp(d);
            for (const char *ui : {"description", "displayName"})
                for (auto a = c->properties; a; a = a->next)
                    if (a->ns && xmlStrEqual(a->name, BAD_CAST ui) &&
                        xmlStrEqual(a->ns->href, BAD_CAST "http://schemas.microsoft.com/WMIConfig/2002/State")) {
                        xmlRemoveProp(a);
                        break;
                    }
            strip(c);
        }
    };
    strip(copy.get());
    return alias_hash(copy.get(), owner);
}
bool same_inherited_xml(std::span<const uint8_t> raw, const CsiIdentity &expected,
                        const CbsComponent &updated) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    if (updated.no_event_localization && unique(root, asm3, "localization", false))
        return false;
    if (reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() != expected.store_name())
        return false;
    for (const auto &[name, hash] : updated.inherited_xml) {
        if (name == "memberships" || name == "mof" || name == "taskScheduler" ||
            name == "WinsockTransportOnlineInstall" || name == "WinsockNameSpaceOnlineInstall" ||
            name == "networkComponents") {
            if (installer_groups_hash(root, name.c_str(), expected) != hash)
                return false;
            continue;
        }
        auto entry = unique(root, asm3, name.c_str(), false);
        if (!entry || (name == "configuration" ? configuration_shape_hash(entry, expected)
                       : name == "trustInfo"   ? trust_hash(entry, expected)
                                                : alias_hash(entry, expected)) != hash)
            return false;
    }
    return true;
}
// The memberships differ only in service settings the service installer writes
// from the declaration: a type (StorSvc 9444: win32ShareProcess to
// win32OwnProcess) or the triggers (WPDBusEnum 8972 adds a WNF trigger).
// Remove the service settings the service installer writes from a declaration:
// the type (StorSvc), triggers (WPDBusEnum), required privileges (DNSCache) and
// the image path (SENS moves to svchost -k netsvcsRedirectionGuard) and the
// start type, applied by the installer's default rule (InventorySvc 9278). Each
// removed setting is listed in `changes`; dropped nodes are freed by the caller.
void strip_service_settings(xmlNode *root, std::vector<S> &changes, std::vector<xmlNode *> &dropped) {
    for (auto m = xmlFirstElementChild(root); m; m = xmlNextElementSibling(m)) {
        if (!is(m, asm3, "memberships"))
            continue;
        std::vector<xmlNode *> todo{m};
        while (!todo.empty()) {
            auto n = todo.back();
            todo.pop_back();
            for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c))
                todo.push_back(c);
            if (is(n, asm3, "serviceTrigger") && is(n->parent, asm3, "serviceData")) {
                changes.push_back(attr(n->parent, "name") + " trigger " + attr(n, "type") + " " + attr(n, "subtype") +
                                  " " + attr(n, "action"));
                xmlUnlinkNode(n);
                dropped.push_back(n);
                continue;
            }
            if (!is(n, asm3, "serviceData"))
                continue;
            // The service projection writes each from the new declaration (WpnUserService
            // 9278 starts to depend on StateRepository; WSAIFabricSvc 9457 also takes
            // new display name and description resources, as in the DISM reference).
            for (auto field : {"type", "requiredPrivileges", "imagePath", "start", "dependOnService", "displayName",
                               "description"})
                if (xmlHasProp(n, BAD_CAST field)) {
                    changes.push_back(attr(n, "name") + " " + field + "=" + attr(n, field));
                    xmlUnsetProp(n, BAD_CAST field);
                }
        }
    }
}
bool memberships_only_drop_boot_critical(std::span<const uint8_t> previous, const CsiIdentity &old,
                                         std::span<const uint8_t> manifest, const CsiIdentity &next) {
    auto a = document(previous, true), b = document(manifest, true);
    std::array<std::array<uint8_t, 32>, 2> hashes{};
    std::array<size_t, 2> dropped{};
    size_t i = 0;
    for (auto [doc, owner] : {std::pair{a.get(), &old}, {b.get(), &next}}) {
        auto group = unique(xmlDocGetRootElement(doc), asm3, "memberships", false);
        if (!group)
            return false;
        std::vector<xmlNode *> drop;
        for (auto m = xmlFirstElementChild(group); m; m = xmlNextElementSibling(m)) {
            auto id = xmlFirstElementChild(m);
            if (is(m, asm3, "categoryMembership") && only_attrs(m, {}) && xmlChildElementCount(m) == 1 &&
                is(id, asm3, "id") && !xmlChildElementCount(id) &&
                only_attrs(id, {"name", "version", "publicKeyToken", "typeName"}) &&
                attr(id, "name") == "Microsoft.Windows.Categories" && attr(id, "version") == "1.0.0.0" &&
                attr(id, "publicKeyToken") == "365143bb27e7ac8b" && attr(id, "typeName") == "BootCritical")
                drop.push_back(m);
        }
        dropped[i] = drop.size();
        for (auto n : drop) {
            xmlUnlinkNode(n);
            xmlFreeNode(n);
        }
        hashes[i++] = alias_hash(group, *owner);
    }
    return dropped[0] == 1 && dropped[1] == 0 && hashes[0] == hashes[1];
}
bool trust_only_changes_definitions(std::span<const uint8_t> previous, const CsiIdentity &old,
                                    std::span<const uint8_t> manifest, const CsiIdentity &next,
                                    const std::set<S> &names) {
    auto a = document(previous, true), b = document(manifest, true);
    std::array<std::array<uint8_t, 32>, 2> hashes{};
    size_t i = 0;
    for (auto [doc, owner] : {std::pair{a.get(), &old}, {b.get(), &next}}) {
        auto trust = unique(xmlDocGetRootElement(doc), asm3, "trustInfo", false);
        if (!trust)
            return false;
        size_t found = 0;
        std::vector<xmlNode *> drop;
        std::function<void(xmlNode *)> walk = [&](xmlNode *n) {
            for (auto c = n->children; c; c = c->next) {
                if (c->type != XML_ELEMENT_NODE)
                    continue;
                if (is(c, asm3, "securityDescriptorDefinition") && names.contains(lower(attr(c, "name")))) {
                    drop.push_back(c);
                    ++found;
                } else
                    walk(c);
            }
        };
        walk(trust);
        if (found != names.size())
            return false;
        for (auto n : drop) {
            xmlUnlinkNode(n);
            xmlFreeNode(n);
        }
        hashes[i++] = trust_hash(trust, *owner);
    }
    return hashes[0] == hashes[1];
}
std::vector<S> unmodelled_service_changes(std::span<const uint8_t> previous, const CsiIdentity &old,
                                          std::span<const uint8_t> manifest, const CbsComponent &updated) {
    auto a = document(previous, true), b = document(manifest, true);
    using Entry = std::pair<S, std::array<uint8_t, 32>>;
    auto collect = [](xmlNode *root, const CsiIdentity &owner) {
        std::set<Entry> out;
        std::vector<xmlNode *> todo;
        for (auto m = xmlFirstElementChild(root); m; m = xmlNextElementSibling(m))
            if (is(m, asm3, "memberships"))
                todo.push_back(m);
        while (!todo.empty()) {
            auto n = todo.back();
            todo.pop_back();
            if (is(n, asm3, "serviceData")) {
                out.emplace(lower(attr(n, "name")), alias_hash(n, owner));
                continue;
            }
            for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c))
                todo.push_back(c);
        }
        return out;
    };
    std::set<S> modelled;
    for (const auto &svc : updated.services)
        modelled.insert(lower(svc.name));
    const auto before = collect(xmlDocGetRootElement(a.get()), old);
    std::vector<S> changed;
    for (const auto &entry : collect(xmlDocGetRootElement(b.get()), updated.assembly))
        if (!modelled.contains(entry.first) && !before.contains(entry))
            changed.push_back(entry.first);
    return changed;
}
bool memberships_only_change_service_settings(std::span<const uint8_t> previous, const CsiIdentity &old,
                                              std::span<const uint8_t> manifest, const CsiIdentity &next) {
    auto a = document(previous, true), b = document(manifest, true);
    std::vector<xmlNode *> dropped;
    std::vector<S> before, after;
    auto x = xmlDocGetRootElement(a.get()), y = xmlDocGetRootElement(b.get());
    strip_service_settings(x, before, dropped);
    strip_service_settings(y, after, dropped);
    std::sort(before.begin(), before.end());
    std::sort(after.begin(), after.end());
    const bool changed = before != after;
    const bool same = changed && installer_groups_hash(x, "memberships", old) == installer_groups_hash(y, "memberships", next);
    for (auto n : dropped)
        xmlFreeNode(n);
    return same;
}
std::vector<ServiceGroup> declared_service_groups(std::span<const uint8_t> manifest) {
    auto doc = document(manifest, true);
    std::vector<ServiceGroup> out;
    for (auto m = xmlFirstElementChild(xmlDocGetRootElement(doc.get())); m; m = xmlNextElementSibling(m)) {
        if (!is(m, asm3, "memberships"))
            continue;
        for (auto cm = xmlFirstElementChild(m); cm; cm = xmlNextElementSibling(cm)) {
            auto id = xmlFirstElementChild(cm);
            if (!is(cm, asm3, "categoryMembership") || !is(id, asm3, "id") ||
                attr(id, "name") != "Microsoft.Windows.Categories" || attr(id, "typeName") != "SvcHost")
                continue;
            for (auto in = xmlNextElementSibling(id); in; in = xmlNextElementSibling(in))
                for (auto n = xmlFirstElementChild(in); n; n = xmlNextElementSibling(n))
                    if (is(n, asm3, "serviceGroup"))
                        out.push_back({attr(in, "subcategory"), attr(n, "serviceName"), attr(n, "position") == "first"});
        }
    }
    return out;
}
// The memberships differ only in the svchost group of some services (and in the
// settings the service installer writes, such as the image path's -k group):
// WinHTTP 9457 moves WinHttpAutoProxySvc from LocalServiceNetworkRestricted to
// LocalServiceHttp, PrintScanBroker 9278 moves to its own group. Returns each
// moved (old group, new group, service); empty when anything else differs.
std::vector<ServiceGroupMove> memberships_move_service_groups(std::span<const uint8_t> previous,
                                                              const CsiIdentity &old,
                                                              std::span<const uint8_t> manifest,
                                                              const CsiIdentity &next) {
    auto a = document(previous, true), b = document(manifest, true);
    std::vector<xmlNode *> dropped;
    // Unlink every svchost serviceGroup entry, then instances and memberships it emptied.
    auto take_groups = [&](xmlNode *root, std::map<S, S> &out) {
        bool ok = true;
        for (auto m = xmlFirstElementChild(root); m; m = xmlNextElementSibling(m)) {
            if (!is(m, asm3, "memberships"))
                continue;
            for (auto cm = xmlFirstElementChild(m); cm;) {
                auto next_cm = xmlNextElementSibling(cm);
                auto id = xmlFirstElementChild(cm);
                if (is(cm, asm3, "categoryMembership") && is(id, asm3, "id") &&
                    attr(id, "name") == "Microsoft.Windows.Categories" && attr(id, "typeName") == "SvcHost") {
                    for (auto in = xmlNextElementSibling(id); in;) {
                        auto next_in = xmlNextElementSibling(in);
                        for (auto n = xmlFirstElementChild(in); n;) {
                            auto next_n = xmlNextElementSibling(n);
                            if (is(n, asm3, "serviceGroup")) {
                                auto service = lower(attr(n, "serviceName"));
                                if (!out.emplace(service, attr(in, "subcategory")).second)
                                    ok = false;
                                xmlUnlinkNode(n);
                                dropped.push_back(n);
                            }
                            n = next_n;
                        }
                        if (!xmlFirstElementChild(in)) {
                            xmlUnlinkNode(in);
                            dropped.push_back(in);
                        }
                        in = next_in;
                    }
                    if (!xmlNextElementSibling(id)) {
                        xmlUnlinkNode(cm);
                        dropped.push_back(cm);
                    }
                } else if (is(cm, asm3, "categoryMembership") && is(id, asm3, "id") &&
                           attr(id, "name") == "Microsoft.Windows.Categories.Services" &&
                           attr(id, "typeName") == "Service") {
                    // A service instance's subcategory can follow its group (WinHTTP
                    // 9457: WinHttpAutoProxySvc becomes LocalServiceHttp); it names no
                    // registry location.
                    for (auto in = xmlNextElementSibling(id); in; in = xmlNextElementSibling(in))
                        if (is(in, asm3, "categoryInstance"))
                            xmlUnsetProp(in, BAD_CAST "subcategory");
                }
                cm = next_cm;
            }
        }
        return ok;
    };
    auto x = xmlDocGetRootElement(a.get()), y = xmlDocGetRootElement(b.get());
    std::map<S, S> before, after;
    std::vector<S> settings_before, settings_after;
    bool ok = take_groups(x, before) && take_groups(y, after);
    strip_service_settings(x, settings_before, dropped);
    strip_service_settings(y, settings_after, dropped);
    std::vector<ServiceGroupMove> moves;
    if (ok && before.size() == after.size() &&
        installer_groups_hash(x, "memberships", old) == installer_groups_hash(y, "memberships", next)) {
        for (const auto &[service, group] : before) {
            auto it = after.find(service);
            if (it == after.end()) {
                moves.clear();
                break;
            }
            if (lower(it->second) != lower(group))
                moves.push_back({group, it->second, service});
        }
    }
    for (auto n : dropped)
        xmlFreeNode(n);
    return moves;
}
// The memberships differ only in the resource strings of Explorer shortcuts:
// description, displayResource and iconPath (ODBC Administrator 7019 for WOW64
// names %systemroot%\system32\odbcint.dll instead of $(runtime.system32)). Each
// changed shortcut is returned with its old and new attributes; empty when
// anything else differs or a new string still needs runtime expansion.
std::vector<ShortcutChange> memberships_shortcut_changes(std::span<const uint8_t> previous, const CsiIdentity &old,
                                                         std::span<const uint8_t> manifest,
                                                         const CsiIdentity &next) {
    auto a = document(previous, true), b = document(manifest, true);
    using Links = std::map<S, std::map<S, S>>;
    static const std::set<S> strings{"description", "displayResource", "iconPath"};
    auto collect = [](xmlNode *root, Links &out) {
        for (auto m = xmlFirstElementChild(root); m; m = xmlNextElementSibling(m)) {
            if (!is(m, asm3, "memberships"))
                continue;
            for (auto cm = xmlFirstElementChild(m); cm; cm = xmlNextElementSibling(cm)) {
                auto id = xmlFirstElementChild(cm);
                if (!is(id, asm3, "id") || attr(id, "name") != "Microsoft.Windows.Categories.Explorer" ||
                    attr(id, "typeName") != "Shortcut")
                    continue;
                for (auto in = xmlNextElementSibling(id); in; in = xmlNextElementSibling(in))
                    for (auto link = xmlFirstElementChild(in); link; link = xmlNextElementSibling(link)) {
                        if (!is(link, asm3, "shortCut"))
                            return false;
                        std::map<S, S> attrs;
                        for (auto p = link->properties; p; p = p->next)
                            attrs[reinterpret_cast<const char *>(p->name)] = attr(link, reinterpret_cast<const char *>(p->name));
                        auto key = lower(attrs["destinationPath"]) + "\\" + lower(attrs["destinationName"]);
                        if (!out.emplace(key, attrs).second)
                            return false;
                        for (const auto &s : strings)
                            if (xmlHasProp(link, BAD_CAST s.c_str()))
                                xmlUnsetProp(link, BAD_CAST s.c_str());
                    }
            }
        }
        return true;
    };
    auto x = xmlDocGetRootElement(a.get()), y = xmlDocGetRootElement(b.get());
    Links before, after;
    std::vector<ShortcutChange> changes;
    if (!collect(x, before) || !collect(y, after) || before.size() != after.size() ||
        installer_groups_hash(x, "memberships", old) != installer_groups_hash(y, "memberships", next))
        return changes;
    for (const auto &[key, was] : before) {
        auto now = after.find(key);
        if (now == after.end())
            return {};
        if (was == now->second)
            continue;
        for (const auto &[name, value] : now->second)
            if (strings.contains(name) && was.contains(name) && was.at(name) != value &&
                value.find("$(") != S::npos)
                return {};
        changes.push_back({was, now->second});
    }
    return changes;
}
bool memberships_only_rename_shortcuts(std::span<const uint8_t> previous, const CsiIdentity &old,
                                       std::span<const uint8_t> manifest, const CsiIdentity &next) {
    auto a = document(previous, true), b = document(manifest, true);
    // Shortcut declarations backed 1-to-1 by <file> members of the same
    // declaration under the user profile or Start menu (PowerShell ISE 9818
    // renames "ISE.lnk" to "ISE 5.1.lnk"; 21H2 explorer-shortcuts drops
    // Command Prompt WinX links and updates Settings links alongside their
    // projected .lnk files).
    auto collect = [](xmlNode *root, std::vector<S> &names) {
        std::set<S> files;
        for (auto f = xmlFirstElementChild(root); f; f = xmlNextElementSibling(f))
            if (is(f, asm3, "file"))
                files.insert(lower(attr(f, "destinationPath")) + lower(attr(f, "name")));
        for (auto m = xmlFirstElementChild(root); m; m = xmlNextElementSibling(m)) {
            if (!is(m, asm3, "memberships"))
                continue;
            for (auto cm = xmlFirstElementChild(m); cm; cm = xmlNextElementSibling(cm)) {
                auto id = xmlFirstElementChild(cm);
                if (!is(id, asm3, "id") || attr(id, "name") != "Microsoft.Windows.Categories.Explorer" ||
                    attr(id, "typeName") != "Shortcut")
                    continue;
                std::vector<xmlNode *> drop;
                for (auto in = xmlNextElementSibling(id); in; in = xmlNextElementSibling(in)) {
                    if (!is(in, asm3, "categoryInstance") || xmlChildElementCount(in) != 1)
                        return false;
                    auto link = xmlFirstElementChild(in);
                    const S name = attr(link, "destinationName");
                    S dir = attr(link, "destinationPath");
                    if (!dir.empty() && dir.back() != '\\')
                        dir.push_back('\\');
                    if (!is(link, asm3, "shortCut") || name.empty() || !lower(name).ends_with(".lnk") ||
                        name.find_first_of("\\/") != S::npos ||
                        !(lower(dir).starts_with("$(runtime.userprofile)\\") ||
                          lower(dir).starts_with("$(runtime.startmenu)\\")) ||
                        !files.contains(lower(dir) + lower(name)))
                        return false;
                    names.push_back(lower(dir) + lower(name));
                    drop.push_back(in);
                }
                for (auto in : drop) {
                    xmlUnlinkNode(in);
                    xmlFreeNode(in);
                }
            }
        }
        return true;
    };
    auto x = xmlDocGetRootElement(a.get()), y = xmlDocGetRootElement(b.get());
    std::vector<S> before, after;
    if (!collect(x, before) || !collect(y, after) || before.empty() || after.empty())
        return false;
    const auto hx = installer_groups_hash(x, "memberships", old), hy = installer_groups_hash(y, "memberships", next);
    return hx && hy && *hx == *hy;
}
std::vector<std::pair<std::string, std::string>> renamed_shortcut_links(std::span<const uint8_t> previous,
                                                                        std::span<const uint8_t> manifest) {
    auto a = document(previous, true), b = document(manifest, true);
    auto links = [](xmlNode *root) {
        std::map<S, std::pair<S, S>> out;
        for (auto f = xmlFirstElementChild(root); f; f = xmlNextElementSibling(f)) {
            const S dir = attr(f, "destinationPath"), name = attr(f, "name");
            if (is(f, asm3, "file") && lower(name).ends_with(".lnk") &&
                name.find_first_of("\\/") == S::npos && dir.ends_with("\\") &&
                (lower(dir).starts_with("$(runtime.userprofile)\\") ||
                 lower(dir).starts_with("$(runtime.startmenu)\\")))
                out.emplace(lower(dir) + lower(name), std::pair{dir.substr(0, dir.size() - 1), name});
        }
        return out;
    };
    const auto before = links(xmlDocGetRootElement(a.get())), after = links(xmlDocGetRootElement(b.get()));
    std::vector<std::pair<S, S>> gone;
    for (const auto &[key, link] : before)
        if (!after.contains(key))
            gone.push_back(link);
    return gone;
}
bool memberships_only_add_services(std::span<const uint8_t> previous, const CsiIdentity &old,
                                   std::span<const uint8_t> manifest, const CsiIdentity &next,
                                   bool with_service_settings) {
    // Each category instance, keyed by its category id (versions relative to
    // the owner) and its own declaration.
    using Entry = std::pair<std::array<uint8_t, 32>, std::array<uint8_t, 32>>;
    auto collect = [](xmlNode *root, const CsiIdentity &owner, std::map<Entry, xmlNode *> &out) {
        for (auto m = xmlFirstElementChild(root); m; m = xmlNextElementSibling(m)) {
            if (!is(m, asm3, "memberships"))
                continue;
            if (m->properties)
                return false;
            for (auto cm = xmlFirstElementChild(m); cm; cm = xmlNextElementSibling(cm)) {
                auto id = cm ? xmlFirstElementChild(cm) : nullptr;
                if (!is(cm, asm3, "categoryMembership") || cm->properties || !is(id, asm3, "id"))
                    return false;
                const auto key = alias_hash(id, owner);
                for (auto in = xmlNextElementSibling(id); in; in = xmlNextElementSibling(in)) {
                    if (!is(in, asm3, "categoryInstance") ||
                        !out.emplace(Entry{key, alias_hash(in, owner)}, in).second)
                        return false;
                }
            }
        }
        return true;
    };
    auto a = document(previous, true), b = document(manifest, true);
    std::map<Entry, xmlNode *> before, after;
    // Service settings the installer rewrites may change too: compare without
    // them, and require some change somewhere.
    std::vector<S> settings_before, settings_after;
    std::vector<xmlNode *> dropped;
    if (with_service_settings) {
        strip_service_settings(xmlDocGetRootElement(a.get()), settings_before, dropped);
        strip_service_settings(xmlDocGetRootElement(b.get()), settings_after, dropped);
    }
    struct Free {
        std::vector<xmlNode *> &nodes;
        ~Free() {
            for (auto n : nodes)
                xmlFreeNode(n);
        }
    } release{dropped};
    if (!collect(xmlDocGetRootElement(a.get()), old, before) || !collect(xmlDocGetRootElement(b.get()), next, after))
        return false;
    size_t added = 0;
    for (const auto &[entry, node] : after) {
        if (before.contains(entry))
            continue;
        // A new instance may only define services or service groups, which
        // the service installer creates (WindowsSearchEngine's WSAIFabricSvc).
        for (auto x = xmlFirstElementChild(node); x; x = xmlNextElementSibling(x))
            if (!is(x, asm3, "serviceData") && !is(x, asm3, "serviceGroup"))
                return false;
        ++added;
    }
    return added && std::ranges::all_of(before, [&](const auto &e) { return after.contains(e.first); });
}
bool memberships_only_drop_duplicate_services(std::span<const uint8_t> previous, const CsiIdentity &old,
                                              std::span<const uint8_t> manifest, const CsiIdentity &next) {
    // TerminalServices-USBRedirectorClient 2894 drops its legacy second
    // <memberships> (Microsoft.Windows.Categories, TSUSBFLT) whose serviceData
    // restates the TsUsbFlt service of the remaining Services category.
    using Entry = std::pair<std::array<uint8_t, 32>, std::array<uint8_t, 32>>;
    auto collect = [](xmlNode *root, const CsiIdentity &owner, std::map<Entry, xmlNode *> &out) {
        for (auto m = xmlFirstElementChild(root); m; m = xmlNextElementSibling(m)) {
            if (!is(m, asm3, "memberships"))
                continue;
            if (m->properties)
                return false;
            for (auto cm = xmlFirstElementChild(m); cm; cm = xmlNextElementSibling(cm)) {
                auto id = xmlFirstElementChild(cm);
                if (!is(cm, asm3, "categoryMembership") || cm->properties || !is(id, asm3, "id"))
                    return false;
                const auto key = alias_hash(id, owner);
                for (auto in = xmlNextElementSibling(id); in; in = xmlNextElementSibling(in))
                    if (!is(in, asm3, "categoryInstance") || !out.emplace(Entry{key, alias_hash(in, owner)}, in).second)
                        return false;
            }
        }
        return true;
    };
    auto a = document(previous, true), b = document(manifest, true);
    std::map<Entry, xmlNode *> before, after;
    if (!collect(xmlDocGetRootElement(a.get()), old, before) || !collect(xmlDocGetRootElement(b.get()), next, after))
        return false;
    if (!std::ranges::all_of(after, [&](const auto &e) { return before.contains(e.first); }))
        return false;
    // Every remaining service declaration, by folded name.
    std::map<S, xmlNode *> services;
    for (const auto &[_, node] : after)
        for (auto x = xmlFirstElementChild(node); x; x = xmlNextElementSibling(x))
            if (is(x, asm3, "serviceData") && !services.emplace(lower(attr(x, "name")), x).second)
                return false;
    size_t dropped = 0;
    for (const auto &[entry, node] : before) {
        if (after.contains(entry))
            continue;
        if (!xmlFirstElementChild(node))
            return false;
        for (auto x = xmlFirstElementChild(node); x; x = xmlNextElementSibling(x)) {
            auto kept = is(x, asm3, "serviceData") && !xmlChildElementCount(x)
                            ? services.find(lower(attr(x, "name")))
                            : services.end();
            if (kept == services.end())
                return false;
            for (auto p = x->properties; p; p = p->next) {
                const S name = reinterpret_cast<const char *>(p->name);
                if (p->ns || !xmlHasProp(kept->second, p->name) || lower(attr(x, name.c_str())) != lower(attr(kept->second, name.c_str())))
                    return false;
            }
        }
        ++dropped;
    }
    return dropped != 0;
}
std::vector<S> inherited_xml_differences(std::span<const uint8_t> raw, const CsiIdentity &expected,
                                         const CbsComponent &updated) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    std::vector<S> out;
    if (updated.no_event_localization && unique(root, asm3, "localization", false))
        out.push_back("localization");
    for (const auto &[name, hash] : updated.inherited_xml) {
        if (name == "memberships" || name == "mof" || name == "taskScheduler" ||
            name == "WinsockTransportOnlineInstall" || name == "WinsockNameSpaceOnlineInstall" ||
            name == "networkComponents") {
            if (installer_groups_hash(root, name.c_str(), expected) != hash)
                out.push_back(name);
            continue;
        }
        auto entry = unique(root, asm3, name.c_str(), false);
        if (!entry || (name == "configuration" ? configuration_shape_hash(entry, expected)
                       : name == "trustInfo"   ? trust_hash(entry, expected)
                                                : alias_hash(entry, expected)) != hash)
            out.push_back(entry ? name : name + " (absent)");
    }
    return out;
}
std::map<S, std::pair<S, S>> changed_controlled_publishers(std::span<const uint8_t> previous,
                                                           std::span<const uint8_t> manifest,
                                                           const CsiIdentity &old,
                                                           const CbsComponent &updated) {
    constexpr auto evt = "http://schemas.microsoft.com/win/2004/08/events";
    auto prior = document(previous, true), next = document(manifest, true);
    auto a = xmlDocGetRootElement(prior.get()), b = xmlDocGetRootElement(next.get());
    need(reference_identity(unique(a, asm3, "assemblyIdentity")).store_name() == old.store_name() &&
             reference_identity(unique(b, asm3, "assemblyIdentity")).store_name() == updated.identity,
         "wrong controlled event publisher manifest");
    auto controlled = [&](xmlNode *root) {
        auto events = unique(unique(root, asm3, "instrumentation"), evt, "events");
        std::map<S, xmlNode *> out;
        for (auto p = xmlFirstElementChild(events); p; p = xmlNextElementSibling(p)) {
            if (!is(p, evt, "provider") || !xmlHasProp(p, BAD_CAST "controlGuid"))
                continue;
            std::array<uint8_t, 16> id{};
            auto control = lower(attr(p, "controlGuid")), guid = lower(attr(p, "guid")),
                 name = attr(p, "name");
            S suffix;
            for (char c : guid)
                if (c != '{' && c != '}' && c != '-')
                    suffix += c;
            need(parse_windows_guid(control, id) && parse_windows_guid(guid, id) && guid != control &&
                     lower(name).ends_with("_" + suffix) && name.size() > 33 &&
                     !xmlChildElementCount(p) &&
                     only_attrs(p, {"name", "guid", "controlGuid", "symbol", "messageFileName",
                                    "resourceFileName"}) &&
                     out.emplace(control, p).second,
                 "ambiguous controlled event publisher");
        }
        return out;
    };
    auto before = controlled(a), after = controlled(b);
    need(!before.empty() && before.size() == after.size(), "changed event control family set");
    std::map<S, std::pair<S, S>> changes;
    for (auto &[control, n] : after) {
        auto found = before.find(control);
        need(found != before.end(), "unknown event control family");
        auto p = found->second;
        auto old_guid = attr(p, "guid"), new_guid = attr(n, "guid");
        auto old_name = attr(p, "name"), new_name = attr(n, "name");
        need(old_name.substr(0, old_name.size() - 32) == new_name.substr(0, new_name.size() - 32),
             "event publisher name has changed outside the generated suffix");
        if (lower(old_guid) == lower(new_guid))
            continue;
        need(changes.emplace(lower(new_guid), std::make_pair(lower(old_guid), old_name)).second,
             "duplicate controlled event publisher");
        need(xmlSetProp(n, BAD_CAST "name", BAD_CAST old_name.c_str()) &&
                 xmlSetProp(n, BAD_CAST "guid", BAD_CAST old_guid.c_str()),
             "cannot compare controlled publisher");
    }
    need(!changes.empty(), "no changed controlled event publisher");
    for (auto &[name, _] : updated.inherited_xml)
        need(alias_hash(unique(a, asm3, name.c_str()), old) ==
                 alias_hash(unique(b, asm3, name.c_str()), updated.assembly),
             "inherited declaration changed beyond the generated publisher identity");
    return changes;
}
// The new version only adds localized strings that nothing in the manifest
// references (SPP-Event 1591: grace timer texts compiled into sppsvc.exe's own
// message table). Unreferenced strings register nothing; after removing them
// the localization must equal the signed predecessor's.
bool only_unreferenced_strings_added(std::span<const uint8_t> previous, std::span<const uint8_t> manifest,
                                     const CsiIdentity &old, const CbsComponent &updated) {
    auto before = document(previous, true), after = document(manifest, true);
    auto a = xmlDocGetRootElement(before.get()), b = xmlDocGetRootElement(after.get());
    if (reference_identity(unique(a, asm3, "assemblyIdentity")).store_name() != old.store_name() ||
        reference_identity(unique(b, asm3, "assemblyIdentity")).store_name() != updated.identity)
        return false;
    auto table = [&](xmlNode *root) {
        return unique(unique(unique(root, asm3, "localization"), asm3, "resources"), asm3, "stringTable");
    };
    std::map<S, xmlNode *> prior;
    for (auto n = xmlFirstElementChild(table(a)); n; n = xmlNextElementSibling(n))
        if (is(n, asm3, "string"))
            prior.emplace(attr(n, "id"), n);
    const S text(manifest.begin(), manifest.end()), old_text(previous.begin(), previous.end());
    auto referenced = [&](const S &id) {
        return id.empty() || text.find("$(string." + id + ")") != S::npos ||
               old_text.find("$(string." + id + ")") != S::npos;
    };
    // Added strings, and strings whose text changed (WinHTTP 9457 rewords
    // event_HttpDiagInfo and keeps the old text as event_HttpDiagInfoV0), when
    // no declaration of either manifest references them.
    std::vector<xmlNode *> removed;
    for (auto n = xmlFirstElementChild(table(b)); n; n = xmlNextElementSibling(n)) {
        if (!is(n, asm3, "string"))
            continue;
        auto id = attr(n, "id");
        auto p = prior.find(id);
        if (p != prior.end() && attr(p->second, "value") == attr(n, "value"))
            continue;
        if (referenced(id) || removed.size() >= 256)
            return false;
        removed.push_back(n);
        if (p != prior.end())
            removed.push_back(p->second);
    }
    if (removed.empty())
        return false;
    for (auto n : removed) {
        xmlUnlinkNode(n);
        xmlFreeNode(n);
    }
    return alias_hash(unique(a, asm3, "localization"), old) ==
           alias_hash(unique(b, asm3, "localization"), updated.assembly);
}
// The message table of the instrumentation is unchanged (WLANSvc 9444 adds a
// provider and a channel and rewords an event string, but keeps every message).
bool same_event_message_table(std::span<const uint8_t> previous, std::span<const uint8_t> manifest,
                              const CsiIdentity &old, const CbsComponent &updated) {
    constexpr auto evt = "http://schemas.microsoft.com/win/2004/08/events";
    auto before = document(previous, true), after = document(manifest, true);
    auto table = [&](xmlNode *root) {
        auto inst = unique(root, asm3, "instrumentation", false);
        auto events = inst ? unique(inst, evt, "events", false) : nullptr;
        return events ? unique(events, evt, "messageTable", false) : nullptr;
    };
    auto a = table(xmlDocGetRootElement(before.get())), b = table(xmlDocGetRootElement(after.get()));
    return a && b && alias_hash(a, old) == alias_hash(b, updated.assembly);
}
std::map<uint32_t, S> added_event_messages(std::span<const uint8_t> previous,
                                           std::span<const uint8_t> manifest, const CsiIdentity &old,
                                           const CbsComponent &updated, bool registry_checked) {
    constexpr auto evt = "http://schemas.microsoft.com/win/2004/08/events";
    auto before = document(previous, true), after = document(manifest, true);
    auto a = xmlDocGetRootElement(before.get()), b = xmlDocGetRootElement(after.get());
    need(updated.event_message_table && updated.inherited_xml.contains("instrumentation") &&
             updated.inherited_xml.contains("localization") &&
             reference_identity(unique(a, asm3, "assemblyIdentity")).store_name() == old.store_name() &&
             reference_identity(unique(b, asm3, "assemblyIdentity")).store_name() == updated.identity,
         "inconsistent inherited message table identity");
    auto messages = [&](xmlNode *root) {
        auto table =
            unique(unique(unique(root, asm3, "instrumentation"), evt, "events"), evt, "messageTable");
        std::map<uint32_t, xmlNode *> rows;
        for (auto e = xmlFirstElementChild(table); e; e = xmlNextElementSibling(e)) {
            S text = attr(e, "value");
            bool hex = text.starts_with("0x");
            uint32_t id;
            auto [end, ec] = std::from_chars(text.data() + (hex ? 2 : 0), text.data() + text.size(), id,
                                             hex ? 16 : 10);
            need(is(e, evt, "message") && ec == std::errc{} && end == text.data() + text.size() &&
                     rows.size() < 4096 && rows.emplace(id, e).second,
                 "invalid retained message ID");
        }
        return rows;
    };
    auto prior = messages(a), next = messages(b);
    auto literal_table = [&](xmlNode *root) {
        auto strings =
            unique(unique(unique(root, asm3, "localization"), asm3, "resources"), asm3, "stringTable");
        std::map<S, xmlNode *> literals;
        for (auto n = xmlFirstElementChild(strings); n; n = xmlNextElementSibling(n))
            need(is(n, asm3, "string") && literals.emplace(attr(n, "id"), n).second,
                 "ambiguous event string");
        return literals;
    };
    auto literals_a = literal_table(a), literals_b = literal_table(b);
    // A message's string id and literal text.
    auto text = [](std::map<S, xmlNode *> &literals, xmlNode *n) {
        auto ref = attr(n, "message");
        need(ref.starts_with("$(string.") && ref.ends_with(')') && ref.size() > 10,
             "invalid added message reference");
        auto s = literals.find(ref.substr(9, ref.size() - 10));
        need(s != literals.end() && !xmlChildElementCount(s->second) &&
                 only_attrs(s->second, {"id", "value"}),
             "added message is not a unique literal");
        auto value = attr(s->second, "value");
        need(!value.empty() && value.size() <= 8192 && value.find("$(") == S::npos,
             "unsupported added message text");
        return std::pair{s->first, value};
    };
    auto drop = [](std::map<S, xmlNode *> &literals, xmlNode *n, const S &id) {
        xmlUnlinkNode(n);
        xmlFreeNode(n);
        if (auto s = literals.find(id); s != literals.end()) {
            xmlUnlinkNode(s->second);
            xmlFreeNode(s->second);
            literals.erase(s);
        }
    };
    // Added messages, and messages whose text changed (LSA 9444 rewords its
    // machine identity status as the machine credential status): the module's
    // message table carries them, checked by the caller.
    std::map<uint32_t, S> result;
    for (auto [id, n] : next) {
        auto [sid, value] = text(literals_b, n);
        if (auto p = prior.find(id); p != prior.end()) {
            auto [old_sid, old_value] = text(literals_a, p->second);
            if (old_sid == sid && old_value == value)
                continue;
            drop(literals_a, p->second, old_sid);
        }
        need(result.size() < 256, "unsupported added message text");
        result.emplace(id, value);
        drop(literals_b, n, sid);
    }
    need(!result.empty(), "unexplained change in inherited declarations");
    // Added strings that no declaration of either manifest references (LSA
    // 9974 adds event_LSA_AGENT_USER_RESOLUTION_FAILURE without a message).
    const S new_xml(manifest.begin(), manifest.end()), old_xml(previous.begin(), previous.end());
    for (auto it = literals_b.begin(); it != literals_b.end();) {
        const auto &id = it->first;
        if (id.empty() || literals_a.contains(id) || new_xml.find("$(string." + id + ")") != S::npos ||
            old_xml.find("$(string." + id + ")") != S::npos) {
            ++it;
            continue;
        }
        xmlUnlinkNode(it->second);
        xmlFreeNode(it->second);
        it = literals_b.erase(it);
    }
    // After removing exactly the added message/string pairs, every signed
    // inherited declaration must be identical, including existing messages,
    // provider settings, localization and unrelated installer contracts.
    for (const auto &[name, _] : updated.inherited_xml)
        need((registry_checked && name == "registryKeys") ||
                 alias_hash(unique(a, asm3, name.c_str()), old) ==
                     alias_hash(unique(b, asm3, name.c_str()), updated.assembly),
             "changed inherited declaration beyond added event messages");
    return result;
}
bool same_native_contracts(std::span<const uint8_t> raw, const CsiIdentity &expected,
                           const CbsComponent &wow) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    // expected is the native winner, or the WOW component's own predecessor
    // when no native peer is installed.
    auto stem = [](const S &store) { return lower(store.substr(0, store.rfind('_'))); };
    const auto declared = reference_identity(unique(root, asm3, "assemblyIdentity")).store_name();
    // The predecessor's identity hash may differ (versionScope); compare the
    // store name without it there.
    const bool same_identity = expected.arch == "arm64.x86" || expected.arch == "arm64.arm" || expected.arch == "wow64"
                                   ? stem(declared) == stem(expected.store_name())
                                   : declared == expected.store_name();
    if ((expected.arch != "arm64" && expected.arch != "arm64.x86" && expected.arch != "arm64.arm" &&
         expected.arch != "x86" && expected.arch != "arm" && expected.arch != "wow64" &&
         expected.arch != "amd64") ||
        (wow.assembly.arch != "arm64.x86" && wow.assembly.arch != "arm64.arm" && wow.assembly.arch != "x86" &&
         wow.assembly.arch != "arm" && wow.assembly.arch != "wow64") ||
        expected.name != wow.assembly.name || expected.token != wow.assembly.token || !same_identity)
        return false;
    for (const auto &name : wow.native_contracts) {
        auto found = wow.inherited_xml.find(name);
        if (name == "mof") {
            if (found == wow.inherited_xml.end())
                return false;
            if (installer_groups_hash(root, "mof", expected) == found->second)
                continue;
            // The WOW build may register a subset of the native MOFs
            // (WinRM: x86 WsmAuto.mof; native WsmAuto.mof and WsmAgent.mof).
            std::set<std::pair<S, S>> native;
            for (auto m = xmlFirstElementChild(root); m; m = xmlNextElementSibling(m))
                if (is(m, asm3, "mof"))
                    native.emplace(lower(attr(m, "name")), lower(attr(m, "uninstallmof")));
            if (wow.mof_entries.empty() || !std::ranges::includes(native, wow.mof_entries))
                return false;
            continue;
        }
        if (name == "taskScheduler" || name == "WinsockTransportOnlineInstall" ||
            name == "WinsockNameSpaceOnlineInstall") {
            // Hashed over every task group (a manifest may hold several).
            if (found == wow.inherited_xml.end() ||
                installer_groups_hash(root, name.c_str(), expected) != found->second)
                return false;
            continue;
        }
        auto x = unique(root, asm3, name.c_str(), false);
        if (!x || found == wow.inherited_xml.end() || alias_hash(x, expected) != found->second)
            return false;
    }
    return !wow.native_contracts.empty();
}
std::map<S, HiveValue> registered_time_zone_values(std::span<const uint8_t> raw,
                                                   const CsiIdentity &expected, const S &zone,
                                                   const S &dynamic_entry) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    need((expected.arch == "arm64" || expected.arch == "amd64") &&
             expected.name == "Microsoft-Windows-International-TimeZones" &&
             reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() ==
                 expected.store_name(),
         "wrong native time zone source");
    std::map<S, HiveValue> out;
    S key = lower("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\" +
                  zone);
    for (auto k = xmlFirstElementChild(unique(root, asm3, "registryKeys")); k;
         k = xmlNextElementSibling(k)) {
        auto path = lower(attr(k, "keyName"));
        if (path.ends_with('\\'))
            path.pop_back();
        // The newest Dynamic DST rule, returned as "dynamic".
        if (!dynamic_entry.empty() && path == key + "\\dynamic dst") {
            for (auto v = xmlFirstElementChild(k); v; v = xmlNextElementSibling(v))
                if (lower(attr(v, "name")) == lower(dynamic_entry))
                    need(is(v, asm3, "registryValue") && !xmlChildElementCount(v) &&
                             only_attrs(v, {"name", "valueType", "value"}) &&
                             attr(v, "valueType") == "REG_BINARY" &&
                             out.emplace("dynamic", registry_data({attr(v, "name"), attr(v, "valueType"),
                                                                   attr(v, "value"), {}},
                                                                  {}))
                                 .second,
                         "invalid registered dynamic DST value");
            continue;
        }
        if (path != key)
            continue;
        for (auto v = xmlFirstElementChild(k); v; v = xmlNextElementSibling(v)) {
            auto name = lower(attr(v, "name"));
            if (name != "tzi" && name != "mui_dlt" && name != "mui_std")
                continue;
            need(is(v, asm3, "registryValue") && !xmlChildElementCount(v) &&
                     only_attrs(v, {"name", "valueType", "value"}) &&
                     attr(v, "valueType") == (name == "tzi" ? "REG_BINARY" : "REG_SZ") &&
                     out.emplace(name,
                                 registry_data(
                                     {attr(v, "name"), attr(v, "valueType"), attr(v, "value"), {}}, {}))
                         .second,
                 "invalid registered time zone value");
        }
    }
    need(out.size() - out.count("dynamic") == 3, "incomplete native time zone signature");
    return out;
}
bool same_staged_declarations(std::span<const uint8_t> raw, const CsiIdentity &expected,
                              const CbsComponent &updated) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    if (reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() != expected.store_name())
        return false;
    CbsComponent prior;
    prior.assembly = expected;
    for (const auto &[name, hash] : updated.staged_declarations) {
        // Several <mof> registrations (DataCenterBridging: dcbwmi.mof, msdcbtrc.mof):
        // the parse stages the first one that names its uninstall MOF.
        xmlNode *n = nullptr;
        if (name == "mof") {
            for (auto m = xmlFirstElementChild(root); m && !n; m = xmlNextElementSibling(m))
                if (is(m, asm3, "mof") && !attr(m, "uninstallmof").empty())
                    n = m;
        } else if (name == "networkComponents") {
            for (auto m = xmlFirstElementChild(root); m && !n; m = xmlNextElementSibling(m))
                if (is(m, asm3, "networkComponents"))
                    n = m;
        } else
            n = unique(root, asm3, name.c_str(), false);
        if (!n)
            return false;
        record_staged(n, prior);
    }
    for (auto f = xmlFirstElementChild(root); f; f = xmlNextElementSibling(f)) {
        if (is(f, asm3, "file") && updated.staged_clr_files.contains(lower(attr(f, "name"))) &&
            !staged_clr_file(f, prior))
            return false;
    }
    return prior.staged_declarations == updated.staged_declarations &&
           prior.staged_clr_files == updated.staged_clr_files;
}
namespace {
// Future Setup data-collection policies consist only of literal selectors.
// Never evaluate a path, run a migration script or apply a cleanup to the
// current Windows volume. Other installers still require their own handler.
bool passive_migration(xmlNode *n) {
    if (!is(n, asm3, "migration") ||
        !only_attrs(n, {"scope", "settingsVersion", "critical", "ignoreConfigurationSection",
                        "offlineApply", "optimizePatterns"}) ||
        (xmlHasProp(n, BAD_CAST "critical") && attr(n, "critical") != "Yes") ||
        (xmlHasProp(n, BAD_CAST "ignoreConfigurationSection") &&
         attr(n, "ignoreConfigurationSection") != "Yes"))
        return false;
    if (xmlHasProp(n, BAD_CAST "offlineApply") && lower(attr(n, "offlineApply")) != "no")
        return false;
    if (xmlHasProp(n, BAD_CAST "optimizePatterns") && lower(attr(n, "optimizePatterns")) != "no")
        return false;
    const auto version = attr(n, "settingsVersion"), scope = attr(n, "scope");
    if (version.empty() || version.size() > 10 || version.find_first_not_of("0123456789") != S::npos)
        return false;
    std::set<S> modes;
    for (size_t p = 0; p < scope.size();) {
        auto end = scope.find(',', p);
        auto w = scope.substr(p, end == S::npos ? end : end - p);
        auto first = w.find_first_not_of(' ');
        if (first == S::npos)
            return false;
        w = w.substr(first, w.find_last_not_of(' ') - first + 1);
        if (w != "Upgrade" && w != "MigWiz" && w != "USMT" && w != "SvrMig" && w != "Data" &&
            !(w.starts_with("pdrbr.") && w.size() > 6 &&
              w.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.") == S::npos))
            return false;
        if (!modes.insert(w).second)
            return false;
        if (end == S::npos)
            break;
        p = end + 1;
        if (p == scope.size())
            return false;
    }
    unsigned count = 0;
    auto visit = [&](auto &self, xmlNode *x, const S &parent, unsigned depth) -> bool {
        if (depth > 12 || ++count > 8192)
            return false;
        S tag(reinterpret_cast<const char *>(x->name));
        bool assembly = x->ns && xmlStrEqual(x->ns->href, BAD_CAST asm3);
        if (x->ns && !assembly)
            return false;
        auto child = [&](const char *name) { return tag == name; };
        if (child("supportedComponents")) {
            if (parent != "migration" || !only_attrs(x, {}))
                return false;
        } else if (child("supportedComponent")) {
            if (parent != "supportedComponents" || !only_attrs(x, {}))
                return false;
        } else if (child("assemblyIdentity") || child("supportedComponentIdentity")) {
            if (parent != "supportedComponent" || xmlChildElementCount(x) || attr(x, "name").empty() ||
                !only_attrs(x, {"name", "version", "publicKeyToken", "versionScope",
                                "processorArchitecture", "language", "buildType", "settingsVersionRange",
                                "type"}))
                return false;
        } else if (assembly && (child("uninstall") || child("machineSpecific"))) {
            if ((parent != "migration" && parent != "supportedComponent") || !only_attrs(x, {}))
                return false;
        } else if (assembly && child("migrationDisplayID")) {
            return parent == "migration" && only_attrs(x, {}) && !xmlChildElementCount(x) &&
                   take(xmlNodeGetContent(x)).size() <= 1024;
        } else if (!assembly && child("migXml")) {
            if ((parent != "migration" && parent != "supportedComponent" && parent != "uninstall" &&
                 parent != "machineSpecific") ||
                !only_attrs(x, {}))
                return false;
        } else if (!assembly && child("rules")) {
            auto ctx = lower(attr(x, "context"));
            if (parent != "migXml" || !only_attrs(x, {"context"}) ||
                (ctx != "system" && ctx != "user" && ctx != "userandsystem"))
                return false;
        } else if (!assembly && (child("include") || child("exclude") || child("destinationCleanup") ||
                                 child("merge"))) {
            if (parent != "rules")
                return false;
            if (child("merge")) {
                if (!only_attrs(x, {"script"}) ||
                    (attr(x, "script") != "MigXmlHelper.SourcePriority()" &&
                     attr(x, "script") != "MigXmlHelper.DestinationPriority()"))
                    return false;
            } else if (!only_attrs(x, {}))
                return false;
        } else if (!assembly && child("objectSet")) {
            if ((parent != "include" && parent != "exclude" && parent != "destinationCleanup" &&
                 parent != "merge") ||
                !only_attrs(x, {}))
                return false;
        } else if (!assembly && child("pattern")) {
            if (parent != "objectSet" || xmlChildElementCount(x) || !only_attrs(x, {"type"}))
                return false;
            const auto val = take(xmlNodeGetContent(x));
            const auto type = attr(x, "type");
            if (val.empty() || val.size() > 4096 || val.find_first_of("\r\n") != S::npos)
                return false;
            if (type == "Registry") {
                auto key = lower(val);
                return (key.starts_with("hklm\\") || key.starts_with("hkcu\\") ||
                        key.starts_with("hkcr\\") || key.starts_with("hku\\")) &&
                       key.find('[') != S::npos && key.ends_with(']');
            }
            return type == "File" && val.front() == '%' && val.find('%', 1) != S::npos &&
                   val.find('[') != S::npos && val.ends_with(']');
        } else
            return false;
        for (auto c = x->children; c; c = c->next) {
            if (c->type == XML_ELEMENT_NODE) {
                if (!self(self, c, tag, depth + 1))
                    return false;
            } else if (c->type != XML_COMMENT_NODE && !(c->type == XML_TEXT_NODE && xmlIsBlankNode(c)))
                return false;
        }
        return true;
    };
    if (!xmlChildElementCount(n))
        return false;
    for (auto k = xmlFirstElementChild(n); k; k = xmlNextElementSibling(k))
        if (!visit(visit, k, "migration", 1))
            return false;
    return true;
}
} // namespace
static std::optional<std::array<uint8_t, 32>> upgrade_migration(xmlNode *root) {
    auto n = unique(root, asm3, "migration", false);
    if (passive_migration(n))
        return alias_hash(n, reference_identity(unique(root, asm3, "assemblyIdentity")));
    const auto scope = attr(n, "scope");
    const bool wizard = scope == "Upgrade,USMT" || scope == "Upgrade,MigWiz,USMT" || scope == "Upgrade,MigWiz,USMT,Data";
    const bool policy =
        n && (xmlHasProp(n, BAD_CAST "offlineApply") || xmlHasProp(n, BAD_CAST "optimizePatterns"));
    if (!n ||
        !only_attrs(n, {"scope", "settingsVersion", "critical", "ignoreConfigurationSection",
                        "offlineApply", "optimizePatterns"}) ||
        (xmlHasProp(n, BAD_CAST "critical") && attr(n, "critical") != "Yes") ||
        (xmlHasProp(n, BAD_CAST "ignoreConfigurationSection") &&
         attr(n, "ignoreConfigurationSection") != "Yes") ||
        ((scope.empty() || policy) &&
         !collection_migration(n, reference_identity(unique(root, asm3, "assemblyIdentity")), true)) ||
        (!scope.empty() && scope != "Upgrade" && scope != "Upgrade,Data" && !wizard))
        return {};
    auto version = attr(n, "settingsVersion");
    if ((version.empty() && (xmlHasProp(n, BAD_CAST "settingsVersion") || !attr(n, "scope").empty())) ||
        version.size() > 10 || version.find_first_not_of("0123456789") != S::npos)
        return {};
    for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c)) {
        if (is(c, asm3, "migrationDisplayID") && only_attrs(c, {}) && !xmlChildElementCount(c) &&
            wizard) {
            auto label = take(xmlNodeGetContent(c));
            if (!label.empty() && label.size() <= 256 &&
                label.find_first_not_of(
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-\\") == S::npos)
                continue;
        }
        // Setup can also carry migration rules for a later uninstall. This
        // one-image servicing pass preserves, but never executes, those rules.
        if (is(c, asm3, "uninstall") && only_attrs(c, {}) && xmlChildElementCount(c) == 1) {
            auto x = xmlFirstElementChild(c);
            if (!x->ns && xmlStrEqual(x->name, BAD_CAST "migXml"))
                continue;
        }
        if (!is(c, asm3, "machineSpecific") && !is(c, asm3, "supportedComponents") &&
            (c->ns || !xmlStrEqual(c->name, BAD_CAST "migXml")))
            return {};
    }
    S text;
    auto owner = reference_identity(unique(root, asm3, "assemblyIdentity"));
    append_declaration(text, n, &owner);
    return digest({reinterpret_cast<const uint8_t *>(text.data()), text.size()});
}
namespace {
bool mig_node(xmlNode *n, const char *name) {
    return n && n->type == XML_ELEMENT_NODE && !n->ns && xmlStrEqual(n->name, BAD_CAST name);
}
S supported_settings(xmlNode *migration, const CsiIdentity &id) {
    auto all = unique(migration, asm3, "supportedComponents", false);
    auto item = unique(all, asm3, "supportedComponent", false);
    auto ident = unique(item, asm3, "assemblyIdentity", false),
         source = unique(item, asm3, "supportedComponentIdentity", false);
    if (!all || !item || !ident || !source || !only_attrs(all, {}) || !only_attrs(item, {}) ||
        xmlChildElementCount(all) != 1 || xmlChildElementCount(item) != 2 ||
        !only_attrs(ident, {"name", "version"}) || attr(ident, "name") != "_" ||
        attr(ident, "version") != "1.0.0.0" || xmlChildElementCount(ident) ||
        !only_attrs(source, {"name", "language", "processorArchitecture", "settingsVersionRange"}) ||
        xmlChildElementCount(source) || attr(source, "name") != id.name ||
        attr(source, "language") != id.language || attr(source, "processorArchitecture") != id.arch)
        return {};
    return attr(source, "settingsVersionRange");
}
// Windows Setup loads these plug-ins when migrating an installation. The
// "offlineApply" flag belongs to that migration phase, not to a CBS update.
std::optional<DataMigration> data_migration(xmlNode *n, const CsiIdentity &id) {
    if (!only_attrs(n, {"scope", "settingsVersion"}) || attr(n, "scope") != "Upgrade,Data" ||
        xmlChildElementCount(n) != 2)
        return {};
    auto range = supported_settings(n, id), to = attr(n, "settingsVersion");
    auto dash = range.find('-');
    if (dash == S::npos || range.substr(dash + 1) != to)
        return {};
    S from = range.substr(0, dash);
    auto num = [](const S &s) {
        unsigned x{};
        auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), x);
        return ec == std::errc{} && end == s.data() + s.size() && std::to_string(x) == s ? x : 0;
    };
    if (!num(from) || num(to) <= num(from))
        return {};
    auto m = xmlFirstElementChild(n);
    if (!mig_node(m, "migXml") || !only_attrs(m, {}) || xmlChildElementCount(m) != 2)
        return {};
    auto rules = xmlFirstElementChild(m), plugin = xmlNextElementSibling(rules);
    if (!mig_node(rules, "rules") || !only_attrs(rules, {"context"}) ||
        attr(rules, "context") != "System" || !mig_node(plugin, "plugin") ||
        !only_attrs(plugin, {"classId", "file", "offlineApply", "offlineGather"}) ||
        xmlChildElementCount(plugin) || attr(plugin, "offlineApply") != "Yes" ||
        attr(plugin, "offlineGather") != "Yes")
        return {};
    auto guid = lower(attr(plugin, "classId"));
    if (guid.size() != 38 || guid.front() != '{' || guid.back() != '}')
        return {};
    for (size_t i = 1; i < 37; ++i) {
        bool dash = i == 9 || i == 14 || i == 19 || i == 24;
        if (dash ? guid[i] != '-' : S("0123456789abcdef").find(guid[i]) == S::npos)
            return {};
    }
    auto conditions = xmlFirstElementChild(rules);
    auto cond = xmlFirstElementChild(conditions);
    if (!mig_node(conditions, "conditions") || !only_attrs(conditions, {"operation"}) ||
        attr(conditions, "operation") != "OR" || xmlChildElementCount(conditions) != 1 ||
        !mig_node(cond, "condition") || !only_attrs(cond, {}) || xmlChildElementCount(cond) ||
        take(xmlNodeGetContent(cond)) != "MigXmlHelper.IsMigrationScope(\"Data\")")
        return {};
    for (auto filter = xmlNextElementSibling(conditions); filter;
         filter = xmlNextElementSibling(filter)) {
        auto objects = xmlFirstElementChild(filter);
        if ((!mig_node(filter, "include") && !mig_node(filter, "exclude")) || !only_attrs(filter, {}) ||
            xmlChildElementCount(filter) != 1 || !mig_node(objects, "objectSet") ||
            !only_attrs(objects, {}) || !xmlChildElementCount(objects))
            return {};
        for (auto p = xmlFirstElementChild(objects); p; p = xmlNextElementSibling(p)) {
            if (!mig_node(p, "pattern") || !only_attrs(p, {"type"}) || attr(p, "type") != "Registry" ||
                xmlChildElementCount(p))
                return {};
            auto value = take(xmlNodeGetContent(p));
            if (!value.starts_with("HKLM\\") || !value.ends_with(']') || value.find('[') == S::npos)
                return {};
        }
    }
    constexpr std::string_view dir = "$(runtime.system32)\\migration\\";
    auto file = lower(attr(plugin, "file"));
    if (!file.starts_with(dir) || !file.ends_with(".dll") || !service_name(file.substr(dir.size())))
        return {};
    return DataMigration{file.substr(dir.size()), from, to};
}
} // namespace
bool migration_accepts_previous(std::span<const uint8_t> raw, const CsiIdentity &expected,
                                const DataMigration &migration) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    auto n = unique(root, asm3, "migration", false);
    return reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() ==
               expected.store_name() &&
           n && only_attrs(n, {"scope", "settingsVersion"}) && attr(n, "scope") == "Upgrade,Data" &&
           attr(n, "settingsVersion") == migration.from &&
           supported_settings(n, expected) == migration.from;
}
std::optional<std::array<uint8_t, 32>> installed_upgrade_migration(std::span<const uint8_t> raw,
                                                                   const CsiIdentity &expected) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    if (reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() != expected.store_name())
        return {};
    return upgrade_migration(root);
}
bool additive_feature_migration(std::span<const uint8_t> previous, std::span<const uint8_t> incoming,
                                const CsiIdentity &old, const CsiIdentity &next) {
    if (old.name != next.name ||
        lower(next.name) != "microsoft-windows-flighting-featureconfiguration" ||
        old.arch != next.arch || old.token != next.token)
        return false;
    using Rule = std::tuple<S, S, S>; // action, merge policy, registry selection
    struct Policy {
        std::array<uint8_t, 32> skeleton;
        std::set<Rule> main, supported;
    };
    auto read = [&](auto bytes, const CsiIdentity &id) -> std::optional<Policy> {
        auto doc = document(bytes, true);
        auto root = xmlDocGetRootElement(doc.get());
        if (reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() != id.store_name())
            return {};
        auto m = unique(root, asm3, "migration", false);
        if (!passive_migration(m) || !only_attrs(m, {"settingsVersion"}) ||
            attr(m, "settingsVersion") != "0")
            return {};
        Policy graph{};
        auto container = unique(m, asm3, "supportedComponents", false);
        if (!container || xmlChildElementCount(container) != 1)
            return {};
        auto supported = unique(container, asm3, "supportedComponent");
        auto source = unique(supported, asm3, "supportedComponentIdentity");
        if (lower(attr(source, "name")) != lower(id.name))
            return {};
        for (auto *parent : {m, supported}) {
            auto &set = (parent == m ? graph.main : graph.supported);
            xmlNode *policy = nullptr;
            for (auto n = xmlFirstElementChild(parent); n; n = xmlNextElementSibling(n))
                if (!n->ns && xmlStrEqual(n->name, BAD_CAST "migXml")) {
                    if (policy)
                        return {};
                    policy = n;
                }
            if (!policy)
                continue;
            auto rules = xmlFirstElementChild(policy);
            if (xmlChildElementCount(policy) != 1 || !rules || attr(rules, "context") != "System")
                return {};
            for (auto action = xmlFirstElementChild(rules); action;
                 action = xmlNextElementSibling(action)) {
                if (xmlChildElementCount(action) != 1)
                    return {};
                S tag(reinterpret_cast<const char *>(action->name));
                auto objs = xmlFirstElementChild(action);
                if (!xmlChildElementCount(objs))
                    return {};
                for (auto obj = xmlFirstElementChild(objs); obj; obj = xmlNextElementSibling(obj)) {
                    if (attr(obj, "type") != "Registry")
                        return {};
                    auto path = lower(take(xmlNodeGetContent(obj)));
                    if (!path.starts_with(
                            "hklm\\software\\microsoft\\windows\\currentversion\\fcon\\") &&
                        !path.starts_with(
                            "hklm\\system\\currentcontrolset\\control\\featuremanagement\\"))
                        return {};
                    if (!set.emplace(tag, attr(action, "script"), path).second)
                        return {};
                }
            }
            xmlUnlinkNode(policy);
            xmlFreeNode(policy);
        }
        graph.skeleton = alias_hash(m, id);
        return graph;
    };
    auto a = read(previous, old), b = read(incoming, next);
    if (!a || !b || a->skeleton != b->skeleton || a->main.empty() ||
        !std::includes(b->main.begin(), b->main.end(), a->main.begin(), a->main.end()) ||
        !std::includes(b->supported.begin(), b->supported.end(), a->supported.begin(),
                       a->supported.end()))
        return false;
    for (const auto &r : b->main)
        if (!a->main.contains(r) && std::get<0>(r) != "exclude")
            return false;
    // The downlevel block may repeat only selectors already allowed on
    // the target side. A new script, cleanup target or broad collection fails.
    for (const auto &r : b->supported)
        if (!a->supported.contains(r) && !b->main.contains(r))
            return false;
    return true;
}
ManifestRegistry manifest_registry(std::span<const uint8_t> manifest) {
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    ManifestRegistry out;
    auto keys = unique(root, asm3, "registryKeys", false);
    if (!keys)
        return out;
    for (auto k = xmlFirstElementChild(keys); k; k = xmlNextElementSibling(k)) {
        if (!is(k, asm3, "registryKey"))
            continue;
        auto name = lower(attr(k, "keyName"));
        auto &values = out[name];
        for (auto v = xmlFirstElementChild(k); v; v = xmlNextElementSibling(v))
            if (is(v, asm3, "registryValue"))
                values.insert(lower(attr(v, "name")));
    }
    return out;
}
std::vector<EventProvider> manifest_event_publishers(std::span<const uint8_t> manifest) {
    constexpr auto evt = "http://schemas.microsoft.com/win/2004/08/events";
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    std::vector<EventProvider> out;
    for (auto inst = xmlFirstElementChild(root); inst; inst = xmlNextElementSibling(inst)) {
        if (!is(inst, asm3, "instrumentation"))
            continue;
        for (auto events = xmlFirstElementChild(inst); events; events = xmlNextElementSibling(events)) {
            if (!is(events, evt, "events"))
                continue;
            for (auto p = xmlFirstElementChild(events); p; p = xmlNextElementSibling(p)) {
                if (!is(p, evt, "provider"))
                    continue;
                EventProvider provider;
                provider.guid = lower(attr(p, "guid"));
                provider.provider = attr(p, "name");
                need(provider.guid.size() == 38 && provider.guid.front() == '{' && provider.guid.back() == '}' &&
                         provider.guid.find_first_not_of("{}0123456789abcdef-") == S::npos &&
                         !provider.provider.empty(),
                     "invalid event provider declaration");
                for (auto group = xmlFirstElementChild(p); group; group = xmlNextElementSibling(group)) {
                    if (!is(group, evt, "channels"))
                        continue;
                    for (auto ch = xmlFirstElementChild(group); ch; ch = xmlNextElementSibling(ch)) {
                        const bool imported = is(ch, evt, "importChannel");
                        if (!imported && !is(ch, evt, "channel"))
                            continue;
                        EventReference ref{};
                        ref.name = attr(ch, "name");
                        ref.imported = imported;
                        need(!ref.name.empty() && ref.name.size() <= 255 && ref.name.find('\\') == S::npos,
                             "invalid event channel declaration");
                        provider.channels.push_back(std::move(ref));
                    }
                }
                out.push_back(std::move(provider));
            }
        }
    }
    return out;
}
bool manifest_declares_file(std::span<const uint8_t> manifest, const S &name) {
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    for (auto f = xmlFirstElementChild(root); f; f = xmlNextElementSibling(f))
        if (is(f, asm3, "file") && lower(attr(f, "name")) == lower(name))
            return true;
    return false;
}
std::optional<RegistryEntry> declared_registry_value(std::span<const uint8_t> manifest, const S &key, const S &name) {
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    std::optional<RegistryEntry> found;
    for (auto k = xmlFirstElementChild(unique(root, asm3, "registryKeys", false)); k; k = xmlNextElementSibling(k))
        if (is(k, asm3, "registryKey") && lower(attr(k, "keyName")) == lower(key))
            for (auto v = xmlFirstElementChild(k); v; v = xmlNextElementSibling(v))
                if (is(v, asm3, "registryValue") && lower(attr(v, "name")) == lower(name)) {
                    need(!found, "ambiguous declared registry value");
                    found = RegistryEntry{attr(v, "name"), attr(v, "valueType"), attr(v, "value"), {}};
                }
    return found;
}
std::unordered_map<S, std::optional<RegistryEntry>> all_declared_registry_values(std::span<const uint8_t> manifest) {
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    std::unordered_map<S, std::optional<RegistryEntry>> out;
    for (auto k = xmlFirstElementChild(unique(root, asm3, "registryKeys", false)); k; k = xmlNextElementSibling(k)) {
        if (!is(k, asm3, "registryKey"))
            continue;
        auto kn = lower(attr(k, "keyName"));
        for (auto v = xmlFirstElementChild(k); v; v = xmlNextElementSibling(v)) {
            if (!is(v, asm3, "registryValue"))
                continue;
            S full = kn;
            full.push_back('\0');
            full += lower(attr(v, "name"));
            auto [it, inserted] = out.try_emplace(
                std::move(full), RegistryEntry{attr(v, "name"), attr(v, "valueType"), attr(v, "value"), {}});
            if (!inserted)
                it->second.reset();
        }
    }
    return out;
}
bool manifest_declares_override(std::span<const uint8_t> manifest, const RegistryPolicy &p) {
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    auto keys = unique(root, asm3, "registryKeys", false);
    unsigned count = 0;
    for (auto k = xmlFirstElementChild(keys); k; k = xmlNextElementSibling(k))
        if (is(k, asm3, "registryKey") && lower(attr(k, "keyName")) == lower(p.key))
            for (auto v = xmlFirstElementChild(k); v; v = xmlNextElementSibling(v))
                if (is(v, asm3, "overridable") && only_attrs(v, {"name", "scope", "type"}) &&
                    !xmlFirstElementChild(v) && lower(attr(v, "name")) == lower(p.name) &&
                    attr(v, "scope") == "Microsoft" && attr(v, "type") == p.type)
                    ++count;
    return count == 1;
}
std::map<S, uint32_t> installed_transform_markers(std::span<const uint8_t> manifest) {
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    std::map<S, uint32_t> out;
    for (auto n = xmlFirstElementChild(root); n; n = xmlNextElementSibling(n))
        if (is(n, asm3, "Transforms"))
            need(read_transform(n, out),
                 "existing component transform is not an empty version declaration");
    return out;
}
S wcm_multistring_description(std::span<const uint8_t> manifest, std::span<const uint8_t> schema) {
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    need(attr(unique(root, asm3, "assemblyIdentity"), "name") == "Microsoft-Windows-ServicingStack",
         "unexpected WCM type-library owner");
    xmlNode *member = nullptr;
    for (auto f = xmlFirstElementChild(root); f; f = xmlNextElementSibling(f))
        if (is(f, asm3, "file") && lower(attr(f, "name")) == "wcmtypes.xsd") {
            need(!member, "ambiguous WCM type library");
            member = f;
        }
    auto h = unique(member, asm2, "hash");
    auto tr = unique(unique(h, sig, "Transforms"), sig, "Transform");
    auto got = digest(schema);
    unsigned char b64[45]{};
    need(attr(tr, "Algorithm") == "urn:schemas-microsoft-com:HashTransforms.Identity" &&
             attr(unique(h, sig, "DigestMethod"), "Algorithm") == S(sig) + "sha256" &&
             EVP_EncodeBlock(b64, got.data(), got.size()) == 44 &&
             take(xmlNodeGetContent(unique(h, sig, "DigestValue"))) ==
                 reinterpret_cast<const char *>(b64),
         "WCM type library differs from servicing-stack manifest");
    need(!schema.empty() && schema.size() <= 2U << 20, "invalid WCM type library size");
    Doc types(xmlReadMemory(reinterpret_cast<const char *>(schema.data()), int(schema.size()), nullptr,
                            nullptr, XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING),
              xmlFreeDoc);
    need(types && !types->intSubset && !types->extSubset, "invalid WCM type library XML");
    constexpr auto xs = "http://www.w3.org/2001/XMLSchema",
                   wcm = "http://schemas.microsoft.com/WMIConfig/2002/State";
    auto lib = xmlDocGetRootElement(types.get());
    need(is(lib, xs, "schema") && attr(lib, "targetNamespace") == wcm, "invalid WCM type namespace");
    S description;
    for (auto t = xmlFirstElementChild(lib); t; t = xmlNextElementSibling(t))
        if (is(t, xs, "simpleType") && attr(t, "name") == "multiString") {
            auto list = unique(t, xs, "list");
            auto item = attr(list, "itemType");
            auto colon = item.find(':');
            need(description.empty() && xmlChildElementCount(t) == 1 && !xmlChildElementCount(list) &&
                     colon != S::npos && item.substr(colon + 1) == "string",
                 "unsupported WCM multiString declaration");
            auto ns = xmlSearchNs(types.get(), list, BAD_CAST item.substr(0, colon).c_str());
            need(ns && xmlStrEqual(ns->href, BAD_CAST xs), "WCM multiString base type mismatch");
            description = take(xmlGetNsProp(t, BAD_CAST "description", BAD_CAST wcm));
        }
    need(!description.empty() && description.size() <= 4096, "missing WCM built-in description");
    return description;
}
namespace {
std::string empty_profile_key(xmlNode *n) {
    if (!is(n, asm3, "registryKey") || !only_attrs(n, {"keyName"}) || xmlChildElementCount(n))
        return {};
    // An empty per-user key: HKCU (the default user template, NTUSER.DAT) or
    // HKEY_USERS\.DEFAULT (the DEFAULT hive, returned with a ".default\" prefix).
    auto path = lower(attr(n, "keyName"));
    if (path.ends_with('\\'))
        path.pop_back();
    constexpr std::string_view root = "hkey_current_user\\", users = "hkey_users\\";
    S rest;
    if (path.starts_with(root))
        rest = path.substr(root.size());
    else if (path.starts_with("hkey_users\\.default\\"))
        rest = path.substr(users.size());
    if (rest.empty() || rest.starts_with('\\') || path.size() > 1024 || path.ends_with('\\') ||
        path.find("\\\\") != S::npos ||
        path.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789 -_.\\*") != S::npos)
        return {};
    return rest;
}
} // namespace
bool same_profile_declarations(std::span<const uint8_t> raw, const CsiIdentity &expected,
                               const CbsComponent &updated) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    if (reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() != expected.store_name())
        return false;
    auto group = unique(root, asm3, "registryKeys", false);
    std::set<S> found;
    for (auto n = xmlFirstElementChild(group); n; n = xmlNextElementSibling(n)) {
        auto key = lower(attr(n, "keyName"));
        auto it = updated.profile_declarations.find(key);
        if (it != updated.profile_declarations.end() &&
            (!found.insert(key).second || alias_hash(n, expected) != it->second))
            return false;
    }
    return found.size() == updated.profile_declarations.size();
}
std::optional<std::vector<std::vector<RegistryEntry>>>
changed_profile_values(std::span<const uint8_t> raw, const CsiIdentity &expected, const CbsComponent &updated) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    if (reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() != expected.store_name())
        return {};
    auto group = unique(root, asm3, "registryKeys", false);
    std::map<S, xmlNode *> prior;
    for (auto n = xmlFirstElementChild(group); n; n = xmlNextElementSibling(n)) {
        auto key = lower(attr(n, "keyName"));
        if (updated.profile_declarations.contains(key) && !prior.emplace(key, n).second)
            return {};
    }
    if (prior.size() != updated.profile_declarations.size())
        return {};
    std::vector<std::vector<RegistryEntry>> out(updated.profile_actions.size());
    bool changed = false;
    for (size_t i = 0; i < updated.profile_actions.size(); ++i) {
        const auto &a = updated.profile_actions[i];
        const auto key = lower(a.name);
        auto n = prior.at(key);
        if (alias_hash(n, expected) == updated.profile_declarations.at(key))
            continue;
        // Only the data of plain values may differ: the same values with the
        // same types in the same order, no security, no runtime paths.
        if (!a.security.empty() || a.entries.empty() || !only_attrs(n, {"keyName"}))
            return {};
        size_t index = 0;
        for (auto v = xmlFirstElementChild(n); v; v = xmlNextElementSibling(v), ++index) {
            if (index >= a.entries.size() || !is(v, asm3, "registryValue") || xmlFirstElementChild(v) ||
                !only_attrs(v, {"name", "value", "valueType"}) || !xmlHasProp(v, BAD_CAST "value"))
                return {};
            const auto &e = a.entries[index];
            RegistryEntry was{attr(v, "name"), attr(v, "valueType"), attr(v, "value"), {}, false};
            if (e.mutable_default || !e.hint.empty() || was.name != e.name || was.type != e.type ||
                was.value.find("$(") != S::npos || e.value.find("$(") != S::npos)
                return {};
            out[i].push_back(std::move(was));
        }
        if (index != a.entries.size())
            return {};
        changed = true;
    }
    if (!changed)
        return {};
    return out;
}
bool same_profile_keys(std::span<const uint8_t> raw, const CsiIdentity &expected,
                       const std::set<S> &keys) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    if (reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() != expected.store_name())
        return false;
    auto group = unique(root, asm3, "registryKeys", false);
    std::set<S> found;
    for (auto n = xmlFirstElementChild(group); n; n = xmlNextElementSibling(n)) {
        auto key = empty_profile_key(n);
        if (!key.empty() && keys.contains(key) && !found.insert(key).second)
            return false;
    }
    return found == keys;
}
std::optional<FirewallRegistration> registered_firewall(std::span<const uint8_t> raw, const CsiIdentity &expected) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    FirewallRegistration prior;
    if (reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() != expected.store_name())
        return {};
    for (auto n = xmlFirstElementChild(root); n; n = xmlNextElementSibling(n)) {
        if (is(n, asm3, "firewallRule") && !read_firewall_rule(n, prior))
            return {};
        // Mirror the component parse: a reservation the firewall model does not
        // read (WMPNSS: two service-SID URLs) is an inherited declaration instead,
        // and only the native build registers one.
        if (is(n, asm3, "HTTPAI") && native_arch(expected.arch)) {
            auto probe = prior;
            if (read_http_reservation(n, probe))
                prior = std::move(probe);
        }
    }
    return prior;
}
bool same_firewall_registration(std::span<const uint8_t> raw, const CsiIdentity &expected,
                                const FirewallRegistration &updated) {
    auto prior = registered_firewall(raw, expected);
    return prior && *prior == updated;
}
bool same_mutable_file(std::span<const uint8_t> raw, const CsiIdentity &old, const ComponentFile &file,
                       bool changed) {
    return file.mutable_system_data &&
           same_registered_file(raw, old, file.name,
                                changed ? file.mutable_shape : file.mutable_declaration, changed);
}
bool same_registered_file(std::span<const uint8_t> raw, const CsiIdentity &old, const S &leaf,
                          const std::array<uint8_t, 32> &signature, bool shape) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    if (reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() != old.store_name())
        return false;
    unsigned matches = 0;
    for (auto n = xmlFirstElementChild(root); n; n = xmlNextElementSibling(n))
        if (is(n, asm3, "file") && lower(attr(n, "name")) == lower(leaf)) {
            if ((shape ? shape_hash(n, old) : alias_hash(n, old)) != signature)
                return false;
            ++matches;
        }
    return matches == 1;
}
bool manifest_owns_file(std::span<const uint8_t> raw, const S &leaf) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    for (auto f = xmlFirstElementChild(root); f; f = xmlNextElementSibling(f))
        if (is(f, asm3, "file") && lower(attr(f, "name")) == lower(leaf))
            return true;
    return false;
}
bool manifest_projects_file(std::span<const uint8_t> raw, const S &store, const S &file, const S &dest,
                            std::span<const uint8_t> bytes, const S &arch) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    auto id = reference_identity(unique(root, asm3, "assemblyIdentity"));
    // No architecture given: the image's native one (arm64, or amd64 on x64).
    const bool native = arch.empty() && (id.arch == "arm64" || id.arch == "amd64");
    if (!native && ((arch!="arm64" && arch!="arm64.x86" && arch!="arm64.arm" && arch!="x86" && arch!="arm" && arch!="msil" && arch!="amd64" && arch!="wow64") || id.arch!=arch))
        return false;
    // The .NET Framework's components have its assemblies' tokens.
    if ((id.token != "31bf3856ad364e35" && id.token != "b03f5f7f11d50a3a" && id.token != "b77a5c561934e089") ||
        id.store_name() != store)
        return false;
    xmlNode *member = nullptr;
    for (auto n = xmlFirstElementChild(root); n; n = xmlNextElementSibling(n))
        if (is(n, asm3, "file") && lower(attr(n, "name")) == file) {
            if (member || lower(attr(n, "destinationPath")) != dest)
                return false;
            member = n;
        }
    if (!member)
        return false;
    auto h = unique(member, asm2, "hash"), tr = unique(unique(h, sig, "Transforms"), sig, "Transform");
    auto sum = digest(bytes);
    unsigned char encoded[45]{};
    return attr(tr, "Algorithm") == "urn:schemas-microsoft-com:HashTransforms.Identity" &&
           attr(unique(h, sig, "DigestMethod"), "Algorithm") == S(sig) + "sha256" &&
           EVP_EncodeBlock(encoded, sum.data(), sum.size()) == 44 &&
           take(xmlNodeGetContent(unique(h, sig, "DigestValue"))) ==
               reinterpret_cast<const char *>(encoded);
}
namespace {
// $(runtime.system32)\wbem\ and $(runtime.wbem)\ name the same directory.
S wbem_path(S path) {
    path = lower(path);
    constexpr std::string_view sys = "$(runtime.system32)\\wbem\\";
    if (path.starts_with(sys))
        path = "$(runtime.wbem)\\" + path.substr(sys.size());
    return path;
}
} // namespace
namespace {
constexpr std::string_view inbox_root =
    "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\appx\\appxalluserstore\\inboxapplications\\";
std::map<S, std::set<S>> inbox_keys(xmlNode *root) {
    std::map<S, std::set<S>> out;
    for (auto g = xmlFirstElementChild(root); g; g = xmlNextElementSibling(g)) {
        if (!is(g, asm3, "registryKeys"))
            continue;
        for (auto k = xmlFirstElementChild(g); k; k = xmlNextElementSibling(k)) {
            auto name = attr(k, "keyName");
            if (!is(k, asm3, "registryKey") || !lower(name).starts_with(inbox_root))
                continue;
            auto leaf = name.substr(inbox_root.size());
            need(!leaf.empty() && leaf.find('\\') == S::npos && !out.contains(leaf),
                 "invalid inbox application registration");
            auto &values = out[leaf];
            for (auto v = xmlFirstElementChild(k); v; v = xmlNextElementSibling(v))
                if (is(v, asm3, "registryValue"))
                    values.insert(lower(attr(v, "name")));
        }
    }
    return out;
}
} // namespace
std::optional<S> declared_service_attribute(std::span<const uint8_t> raw, const S &service, const char *name) {
    auto doc = document(raw, true);
    std::optional<S> found;
    unsigned count = 0;
    auto visit = [&](auto &self, xmlNode *n, unsigned depth) -> void {
        if (depth > 16)
            return;
        for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c)) {
            if (is(c, asm3, "serviceData") && lower(attr(c, "name")) == lower(service)) {
                ++count;
                found = lower(attr(c, name));
            }
            self(self, c, depth + 1);
        }
    };
    visit(visit, xmlDocGetRootElement(doc.get()), 0);
    if (count != 1)
        return {};
    return found;
}
// A system app that numbers its own versions (Microsoft.WindowsAppRuntime.CBS
// 5001.70.1338.0 -> 5001.184.1607.0): its family and version, for the single
// registration of a component whose predecessor carried exactly one too.
std::optional<std::pair<S, std::array<uint32_t, 4>>> inbox_own_family(const S &full) {
    std::vector<S> fields;
    for (size_t p = 0;;) {
        auto q = full.find('_', p);
        fields.push_back(full.substr(p, q == S::npos ? S::npos : q - p));
        if (q == S::npos)
            break;
        p = q + 1;
    }
    if (fields.size() != 5 || fields[0].empty() || fields[4].empty())
        return {};
    std::array<uint32_t, 4> v{};
    size_t p = 0;
    for (unsigned i = 0; i < 4; ++i) {
        auto q = fields[1].find('.', p);
        auto part = fields[1].substr(p, q == S::npos ? S::npos : q - p);
        if (part.empty() || part.size() > 5 || part.find_first_not_of("0123456789") != S::npos ||
            (i < 3) == (q == S::npos))
            return {};
        v[i] = uint32_t(std::stoul(part));
        p = q + 1;
    }
    return std::make_pair(fields[0] + "_*_" + fields[2] + "_" + fields[3] + "_" + fields[4], v);
}
std::optional<S> inbox_package_family(const S &full, const S &version, bool any_version) {
    std::vector<S> fields;
    for (size_t p = 0;;) {
        auto q = full.find('_', p);
        fields.push_back(full.substr(p, q == S::npos ? S::npos : q - p));
        if (q == S::npos)
            break;
        p = q + 1;
    }
    auto parts = [](const S &v) {
        std::vector<S> out;
        for (size_t p = 0;;) {
            auto q = v.find('.', p);
            out.push_back(v.substr(p, q == S::npos ? S::npos : q - p));
            if (q == S::npos)
                break;
            p = q + 1;
        }
        return out;
    };
    if (fields.size() != 5 || fields[0].empty() || fields[4].empty())
        return {};
    auto a = parts(fields[1]), b = parts(version);
    // A 1000.<build>.<n>.0 system app numbers its own revisions (Client.Core
    // 1000.26100.2.0 -> 1000.26100.19.0 in the Microsoft-serviced image).
    // A new app (AIFabric.CBS.1.6 8972: 1.6.951.100) only needs its family.
    if (!any_version && (a.size() != 4 || b.size() != 4 ||
        !(fields[1] == version || (a[1] == b[2] && a[2] == b[3]) || (a[0] == "1000" && a[1] == b[2]))))
        return {};
    fields[1] = "*";
    return fields[0] + "_" + fields[1] + "_" + fields[2] + "_" + fields[3] + "_" + fields[4];
}
std::map<S, std::set<S>> inbox_app_keys(std::span<const uint8_t> raw) {
    auto doc = document(raw, true);
    return inbox_keys(xmlDocGetRootElement(doc.get()));
}
std::optional<S> manifest_wbem_digest(std::span<const uint8_t> raw, const S &file, const S &destination) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    xmlNode *member = nullptr;
    for (auto n = xmlFirstElementChild(root); n; n = xmlNextElementSibling(n))
        if (is(n, asm3, "file") && lower(attr(n, "name")) == file &&
            wbem_path(attr(n, "destinationPath")) == destination) {
            if (member)
                return {};
            member = n;
        }
    if (!member)
        return {};
    auto h = unique(member, asm2, "hash", false);
    auto tr = h ? unique(unique(h, sig, "Transforms", false), sig, "Transform", false) : nullptr;
    if (!tr || attr(tr, "Algorithm") != "urn:schemas-microsoft-com:HashTransforms.Identity" ||
        attr(unique(h, sig, "DigestMethod"), "Algorithm") != S(sig) + "sha256")
        return {};
    auto value = take(xmlNodeGetContent(unique(h, sig, "DigestValue")));
    if (value.size() != 44)
        return {};
    return value;
}
bool same_active_time_zone(std::span<const uint8_t> previous, std::span<const uint8_t> updated,
                           const CsiIdentity &old, const CsiIdentity &next, const S &name) {
    if (name.empty() || name.size() > 128 || name.find_first_of("/\\:$") != S::npos)
        return false;
    const S path = "hkey_local_machine\\software\\microsoft\\windows nt\\currentversion\\time zones\\" +
                   lower(name);
    auto declarations = [&](auto raw, const CsiIdentity &id) {
        auto doc = document(raw, true);
        auto root = xmlDocGetRootElement(doc.get());
        need(reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() == id.store_name(),
             "time zone manifest identity mismatch");
        std::map<S, std::array<uint8_t, 32>> zones;
        for (auto k = xmlFirstElementChild(unique(root, asm3, "registryKeys")); k;
             k = xmlNextElementSibling(k)) {
            auto n = lower(attr(k, "keyName"));
            if (n.ends_with('\\'))
                n.pop_back();
            if (n == path || n.starts_with(path + "\\"))
                need(zones.emplace(n, alias_hash(k, id)).second, "duplicate time zone declaration");
        }
        return zones;
    };
    auto prior = declarations(previous, old);
    return prior.contains(path) && prior == declarations(updated, next);
}
std::set<S> added_wcm_strings(std::span<const uint8_t> raw, const CsiIdentity &expected,
                              const WcmContract &prior) {
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    need(reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() ==
             expected.store_name(),
         "invalid WCM addition identity");
    auto next = schema_contract(root);
    need(next && prior.name_space == next->name_space, "different WCM schema family");
    std::set<S> previous, added;
    for (const auto &v : prior.bindings)
        previous.insert(lower(v.name));
    auto schema = unique(unique(unique(root, asm3, "configuration"), asm3, "configurationSchema"),
                         "http://www.w3.org/2001/XMLSchema", "schema");
    for (auto n = xmlFirstElementChild(schema); n;) {
        auto following = xmlNextElementSibling(n);
        S name = attr(n, "name");
        if (is(n, "http://www.w3.org/2001/XMLSchema", "element") && !previous.contains(lower(name))) {
            need(next->plain_strings.contains(name) && added.size() < 128 && added.insert(name).second,
                 "unsupported new WCM element");
            xmlUnlinkNode(n);
            xmlFreeNode(n);
        }
        n = following;
    }
    auto retained = schema_contract(root);
    need(!added.empty() && retained && retained->digest == prior.digest,
         "WCM inputs changed beyond string additions");
    return added;
}
namespace {
std::set<S> efi_transport_action(xmlNode *root, const CsiIdentity &id) {
    auto bf = unique(root, asm3, "bfsvc", false);
    if (!bf || !only_attrs(bf, {"Flags", "Source"}) || xmlChildElementCount(bf) ||
        attr(bf, "Flags") != "272" || lower(attr(bf, "Source")) != "$(runtime.windows)\\boot" ||
        !native_arch(id.arch) || id.language != "neutral" || id.token != "31bf3856ad364e35" ||
        (id.name != "Microsoft-Windows-Base Technologies-DebuggerTransport-Kdnet" &&
         id.name != "Microsoft-Windows-Base Technologies-DebuggerTransport-Network"))
        return {};
    std::set<S> files;
    for (auto f = xmlFirstElementChild(root); f; f = xmlNextElementSibling(f)) {
        if (!is(f, asm3, "file"))
            continue;
        auto n = lower(attr(f, "name"));
        if (!service_name(n) || !n.starts_with("kd") || !n.ends_with(".dll") ||
            lower(attr(f, "destinationPath")) != "$(runtime.system32)\\")
            return {};
        for (auto link = xmlFirstElementChild(f); link; link = xmlNextElementSibling(link)) {
            if (!is(link, asm3, "link"))
                continue;
            if (!only_attrs(link, {"destination"}) || xmlChildElementCount(link) ||
                lower(attr(link, "destination")) != "$(runtime.windows)\\boot\\efi\\" + n ||
                !files.insert(n).second || files.size() > 128)
                return {};
        }
    }
    return files;
}
} // namespace
bool same_efi_transport_action(std::span<const uint8_t> manifest, const CsiIdentity &expected,
                               const std::set<S> &files) {
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    return !files.empty() &&
           reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() ==
               expected.store_name() &&
           efi_transport_action(root, expected) == files;
}
std::set<S> efi_transport_files(std::span<const uint8_t> manifest, const CsiIdentity &expected) {
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    need(reference_identity(unique(root, asm3, "assemblyIdentity")).store_name() == expected.store_name(),
         "EFI transport predecessor belongs to another manifest");
    return efi_transport_action(root, expected);
}
std::optional<WcmContract> installed_wcm_contract(std::span<const uint8_t> manifest) {
    auto doc = document(manifest, true);
    return schema_contract(xmlDocGetRootElement(doc.get()));
}
namespace {
// XML character references left in a multiString item ("autocheck&#x20;autochk&#x20;*").
std::optional<S> unescape_refs(const S &v) {
    S out;
    for (size_t i = 0; i < v.size();) {
        if (v[i] != '&') {
            out += v[i++];
            continue;
        }
        auto end = v.find(';', i);
        if (end == S::npos || end - i > 12)
            return {};
        auto ref = v.substr(i + 1, end - i - 1);
        static const std::map<S, char> named{{"amp", '&'}, {"lt", '<'}, {"gt", '>'}, {"quot", '"'}, {"apos", '\''}};
        if (auto n = named.find(ref); n != named.end())
            out += n->second;
        else if (ref.size() > 1 && ref[0] == '#') {
            const bool hex = ref[1] == 'x' || ref[1] == 'X';
            unsigned c = 0;
            auto digits = ref.substr(hex ? 2 : 1);
            auto [p, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), c, hex ? 16 : 10);
            if (ec != std::errc{} || p != digits.data() + digits.size() || !c || c > 0x7e)
                return {};
            out += char(c);
        } else
            return {};
        i = end + 1;
    }
    return out;
}
// Kind codes of the WCM compiler (the @_type values of the reference SCHEMA hive).
std::optional<uint32_t> wcm_kind(const S &type) {
    static const std::map<S, uint32_t> kinds{
        {"xsd:boolean", 11},        {"xsd:unsignedInt", 5},  {"xsd:string", 12},       {"xsd:hexBinary", 0x8101},
        {"xsd:int", 6},             {"xsd:integer", 6},      {"xsd:unsignedByte", 1},  {"xsd:unsignedShort", 3},
        {"xsd:positiveInteger", 5}, {"xsd:nonNegativeInteger", 5}, {"xsd:dateTime", 0x13},
        {"xsd:unsignedLong", 7},    {"xsd:long", 8},         {"wcm:multiString", 0xa00c}};
    auto k = kinds.find(type);
    if (k == kinds.end())
        return {};
    return k->second;
}
// A typed value: 0x10000000 | kind, its data as that kind stores it.
std::optional<HiveValue> wcm_value(uint32_t kind, const S &v) {
    HiveValue out{0x10000000 | kind, {}};
    const uint32_t base = kind & 0xff;
    auto number = [&](int64_t &x) {
        const char *p = v.c_str();
        char *end = nullptr;
        errno = 0;
        x = std::strtoll(p, &end, 0);
        return !v.empty() && !errno && end == p + v.size();
    };
    auto put = [&](uint64_t x, unsigned bytes) {
        for (unsigned i = 0; i < bytes; ++i)
            out.bytes.push_back(uint8_t(x >> (8 * i)));
    };
    if (kind & 0x100) {
        if (v.size() % 2 || v.find_first_not_of("0123456789abcdefABCDEF") != S::npos)
            return {};
        for (size_t i = 0; i < v.size(); i += 2)
            out.bytes.push_back(uint8_t(std::stoul(v.substr(i, 2), nullptr, 16)));
    } else if (kind == 0xa00c) {
        // Space-separated items, each NUL-terminated, then a final NUL.
        for (size_t p = 0; !v.empty() && p <= v.size();) {
            auto q = std::min(v.find(' ', p), v.size());
            auto item = unescape_refs(v.substr(p, q - p));
            if (!item)
                return {};
            auto text = reg_utf16(*item);
            out.bytes.insert(out.bytes.end(), text.begin(), text.end());
            p = q + 1;
        }
        out.bytes.resize(out.bytes.size() + 2);
    } else if (base == 0x0b) {
        if (v != "true" && v != "false" && v != "1" && v != "0")
            return {};
        out.bytes = {uint8_t(v == "true" || v == "1")};
    } else if (base == 5 || base == 6 || base == 7 || base == 8 || base == 1 || base == 2 || base == 3 ||
               base == 4) {
        int64_t x;
        if (!number(x))
            return {};
        put(uint64_t(x), base >= 7 ? 8 : base >= 5 ? 4 : base >= 3 ? 2 : 1);
    } else if (base == 0x0c)
        out.bytes = reg_utf16(v);
    else
        return {};
    return out;
}
HiveValue wcm_text(const S &v) {
    return {0x1000000c, reg_utf16(v)};
}
HiveValue wcm_number(uint32_t v, uint32_t type = 0x10000005) {
    auto x = reg_dword(v);
    x.type = type;
    return x;
}
HiveValue wcm_list(const std::vector<S> &items) {
    HiveValue out{0x1000800c, {}};
    for (const auto &i : items) {
        auto text = reg_utf16(i);
        out.bytes.insert(out.bytes.end(), text.begin(), text.end());
    }
    out.bytes.resize(out.bytes.size() + 2);
    return out;
}
} // namespace
bool manifest_has_configuration(std::span<const uint8_t> manifest) {
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    for (auto n = xmlFirstElementChild(root); n; n = xmlNextElementSibling(n))
        if (is(n, asm3, "configuration"))
            return true;
    return false;
}
std::optional<WcmMetadata> wcm_compiled_metadata(std::span<const uint8_t> manifest) {
    constexpr auto wcm = "http://schemas.microsoft.com/WMIConfig/2002/State";
    constexpr auto xsd = "http://www.w3.org/2001/XMLSchema";
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    auto config = unique(root, asm3, "configuration", false);
    auto schema = unique(unique(config, asm3, "configurationSchema", false), xsd, "schema", false);
    if (!schema)
        return {};
    WcmMetadata out;
    auto &meta = out.keys[""];
    std::vector<xmlNode *> elements;
    std::vector<std::pair<S, xmlNode *>> simple, complex_;
    for (auto n = xmlFirstElementChild(schema); n; n = xmlNextElementSibling(n)) {
        if (is(n, xsd, "element"))
            elements.push_back(n);
        else if (is(n, xsd, "simpleType"))
            simple.emplace_back(attr(n, "name"), n);
        else if (is(n, xsd, "complexType"))
            complex_.emplace_back(attr(n, "name"), n);
        else
            return {};
    }
    auto find = [](const auto &list, const S &name) -> xmlNode * {
        for (const auto &[n, node] : list)
            if (n == name)
                return node;
        return nullptr;
    };
    // The type stored for a reference: one in the schema's own namespace
    // drops its prefix (app:YesNo).
    auto local = [](S t) {
        if (auto c = t.find(':'); c != S::npos && !t.starts_with("xsd:") && !t.starts_with("wcm:"))
            t = t.substr(c + 1);
        return t;
    };
    // maxLength 1, enumeration 2, maxInclusive 4, minInclusive 8 (SCHEMA @_hint).
    static const std::map<S, uint32_t> facets{{"maxLength", 1}, {"enumeration", 2}, {"maxInclusive", 4}, {"minInclusive", 8}};
    auto restriction_of = [&](xmlNode *type, uint32_t &kind, uint32_t &hint) -> xmlNode * {
        auto r = xmlFirstElementChild(type);
        if (xmlChildElementCount(type) != 1 || !is(r, xsd, "restriction"))
            return nullptr;
        auto base = wcm_kind(attr(r, "base"));
        if (!base || (*base & 0xff00))
            return nullptr;
        kind = 0x2000 | *base;
        hint = 0;
        for (auto f = xmlFirstElementChild(r); f; f = xmlNextElementSibling(f)) {
            auto bit = facets.find(reinterpret_cast<const char *>(f->name));
            if (!f->ns || !xmlStrEqual(f->ns->href, BAD_CAST xsd) || bit == facets.end() || !only_attrs(f, {"value"}) ||
                xmlChildElementCount(f))
                return nullptr;
            hint |= bit->second;
        }
        return r;
    };
    auto fields = [&](xmlNode *e, std::map<S, HiveValue> &f) {
        if (xmlChildElementCount(e))
            return false;
        auto t = local(attr(e, "type"));
        if (t.empty() || t.find("$(") != S::npos)
            return false;
        f["@xsd:type"] = wcm_text(t);
        std::optional<uint32_t> kind = wcm_kind(t);
        if (!kind) {
            if (auto st = find(simple, t)) {
                uint32_t k, hint;
                if (!restriction_of(st, k, hint))
                    return false;
                kind = k;
                if (hint)
                    f["@_hint"] = wcm_number(hint, 0x10000006);
            } else if (find(complex_, t))
                kind = 0x10;
            else
                return false;
        }
        auto max = attr(e, "maxOccurs");
        f["@_type"] = wcm_number(*kind | (!max.empty() && max != "1" ? 0x4000 : 0));
        for (auto a = e->properties; a; a = a->next) {
            S k(reinterpret_cast<const char *>(a->name));
            S v = take(xmlNodeListGetString(e->doc, a->children, 1));
            if (v.find("$(") != S::npos || v.size() > 65536)
                return false;
            if (a->ns) {
                if (!xmlStrEqual(a->ns->href, BAD_CAST wcm))
                    return false;
                if (k == "default") {
                    auto x = wcm_value(*kind & 0xbfff, v);
                    if (!x)
                        return false;
                    f["@default"] = *x;
                } else if ((k == "visible" || k == "dataOnly") && (v == "true" || v == "false"))
                    f["@" + k] = {0x1000000b, {uint8_t(v == "true")}};
                else
                    f["@" + k] = wcm_text(v);
                continue;
            }
            if (k == "name" || k == "type")
                continue;
            if (k == "default") {
                auto x = wcm_value(*kind & 0xbfff, v);
                if (!x)
                    return false;
                f["@default"] = *x;
            } else if (k == "minOccurs" || k == "maxOccurs") {
                if (v == "1")
                    continue; // the XSD default is not stored
                uint32_t n = UINT32_MAX;
                if (v != "unbounded") {
                    auto [p, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
                    if (ec != std::errc{} || p != v.data() + v.size())
                        return false;
                }
                f["@xsd:" + k] = wcm_number(n, 0x10000006);
            } else if (v == "true" || v == "false")
                f["@xsd:" + k] = {0x1000000b, {uint8_t(v == "true")}};
            else
                f["@xsd:" + k] = wcm_text(v);
        }
        return true;
    };
    auto annotations = [&](xmlNode *type, std::map<S, HiveValue> &f) {
        for (auto a = type->properties; a; a = a->next) {
            S k(reinterpret_cast<const char *>(a->name));
            if (!a->ns) {
                if (k != "name")
                    return false;
                continue;
            }
            if (!xmlStrEqual(a->ns->href, BAD_CAST wcm))
                return false;
            f["@" + k] = wcm_text(take(xmlNodeListGetString(type->doc, a->children, 1)));
        }
        return true;
    };
    std::vector<S> names;
    for (auto e : elements) {
        names.push_back(attr(e, "name"));
        if (!service_name(names.back()) || out.keys.contains("elements\\" + names.back()) ||
            !fields(e, out.keys["elements\\" + names.back()]))
            return {};
    }
    if (!names.empty())
        meta["@_elementsList"] = wcm_list(names);
    out.keys["elements"];
    meta["@_targetNamespace"] = wcm_text(attr(schema, "targetNamespace"));
    for (const auto &[k, v] : {std::pair<S, S>{"wcm", wcm}, {"asmv3", asm3}, {"xsd", xsd},
                               {"xmlns", "http://www.w3.org/2000/xmlns/"}})
        meta["@xmlns:" + k] = wcm_text(v);
    uint32_t handlers = 0;
    bool multistring = false;
    std::vector<xmlNode *> todo{schema};
    while (!todo.empty()) {
        auto n = todo.back();
        todo.pop_back();
        for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c))
            todo.push_back(c);
        if (!is(n, xsd, "element"))
            continue;
        for (auto a = n->properties; a; a = a->next) {
            if (!a->ns || !xmlStrEqual(a->ns->href, BAD_CAST wcm))
                continue;
            S v = take(xmlNodeListGetString(n->doc, a->children, 1));
            if (xmlStrEqual(a->name, BAD_CAST "handler") && (v.starts_with("regkey(") || v.starts_with("regtree(")))
                ++handlers;
            if (xmlStrEqual(a->name, BAD_CAST "accessControl"))
                out.access.insert(v);
        }
        multistring |= attr(n, "type") == "wcm:multiString";
    }
    if (handlers)
        meta["@_legacyHandler"] = wcm_number(handlers);
    if (!simple.empty() || !complex_.empty() || multistring) {
        // Both type keys exist once there is any type, declared or built in.
        out.keys["simpleTypes"];
        out.keys["complexTypes"];
    }
    if (multistring) {
        auto &f = out.keys["simpleTypes\\wcm:multiString"];
        f["@xsd:type"] = wcm_text("xsd:string");
        f["@_type"] = wcm_number(0xa00c);
        out.keys["simpleTypes\\wcm:multiString\\restriction"];
    }
    std::vector<S> simple_names, complex_names;
    for (const auto &[name, st] : simple) {
        uint32_t kind, hint;
        auto r = restriction_of(st, kind, hint);
        if (!r || !service_name(name))
            return {};
        simple_names.push_back(name);
        const S key = "simpleTypes\\" + name;
        auto &f = out.keys[key];
        f["@xsd:type"] = wcm_text(attr(r, "base"));
        f["@_type"] = wcm_number(kind);
        if (!annotations(st, f))
            return {};
        if (hint)
            f["@_hint"] = wcm_number(hint, 0x10000006);
        out.keys[key + "\\restriction"];
        std::map<S, std::vector<S>> values;
        for (auto fct = xmlFirstElementChild(r); fct; fct = xmlNextElementSibling(fct))
            values[reinterpret_cast<const char *>(fct->name)].push_back(attr(fct, "value"));
        for (const auto &[facet, list] : values) {
            auto &slot = out.keys[key + "\\restriction\\" + facet][""];
            if (facet == "enumeration") {
                slot = {0x10008000 | kind, {}};
                for (const auto &v : list) {
                    auto x = wcm_value(kind, v);
                    if (!x)
                        return {};
                    slot.bytes.insert(slot.bytes.end(), x->bytes.begin(), x->bytes.end());
                }
                if ((kind & 0xff) == 0x0c)
                    slot.bytes.resize(slot.bytes.size() + 2);
            } else if (list.size() != 1)
                return {};
            else if (facet == "maxLength") {
                uint32_t n;
                auto [p, ec] = std::from_chars(list[0].data(), list[0].data() + list[0].size(), n);
                if (ec != std::errc{} || p != list[0].data() + list[0].size())
                    return {};
                slot = wcm_number(n);
            } else {
                auto x = wcm_value(kind, list[0]);
                if (!x)
                    return {};
                slot = *x;
            }
        }
    }
    for (const auto &[name, ct] : complex_) {
        if (!service_name(name))
            return {};
        complex_names.push_back(name);
        const S key = "complexTypes\\" + name;
        auto &f = out.keys[key];
        f["@_valid"] = {0x10000001, {0}};
        if (!annotations(ct, f))
            return {};
        std::vector<S> members;
        std::vector<xmlNode *> walk{ct};
        std::vector<xmlNode *> found;
        while (!walk.empty()) { // document order
            auto n = walk.front();
            walk.erase(walk.begin());
            std::vector<xmlNode *> kids;
            for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c))
                kids.push_back(c);
            walk.insert(walk.begin(), kids.begin(), kids.end());
            if (n != ct && is(n, xsd, "element"))
                found.push_back(n);
            else if (n != ct && !is(n, xsd, "sequence") && !is(n, xsd, "all") && !is(n, xsd, "choice"))
                return {};
        }
        for (auto e : found) {
            members.push_back(attr(e, "name"));
            if (!service_name(members.back()) || out.keys.contains(key + "\\" + members.back()) ||
                !fields(e, out.keys[key + "\\" + members.back()]))
                return {};
        }
        f["@_MemberList"] = wcm_list(members);
    }
    if (!simple_names.empty())
        meta["@_simpleTypesList"] = wcm_list(simple_names);
    if (!complex_names.empty())
        meta["@_complexTypesList"] = wcm_list(complex_names);
    if (auto trust = unique(root, asm3, "trustInfo", false)) {
        std::vector<xmlNode *> walk{trust};
        while (!walk.empty()) {
            auto n = walk.back();
            walk.pop_back();
            for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c))
                walk.push_back(c);
            if (is(n, asm3, "securityDescriptorDefinition"))
                out.security[attr(n, "name")] = attr(n, "sddl");
        }
    }
    return out;
}
namespace {
bool read_sysprep_registry(xmlNode *n, CbsComponent &c) {
    if (!is(n, asm3, "imaging") || !only_attrs(n, {}) || xmlChildElementCount(n) != 1 ||
        (!native_arch(c.assembly.arch) && !wow_arch(c.assembly.arch) && c.assembly.arch != "x86") ||
        lower(c.assembly.scope) != "nonsxs" || c.assembly.token != "31bf3856ad364e35" ||
        c.sysprep_registry)
        return false;
    const bool wof = c.assembly.name == "Microsoft-Windows-WofUtil";
    const bool tpm = c.assembly.name == "Microsoft-Windows-TPM-Driver-WMI";
    {
        // Any component: a provider that only deletes files in one stage. Its
        // ActionFiles entry is rebound to the new version when it matches.
        auto info = xmlFirstElementChild(n), provider = info ? xmlFirstElementChild(info) : nullptr;
        auto stage = attr(provider, "stage");
        auto order = provider ? unique(provider, asm3, "sysprepOrder", false) : nullptr,
             files = provider ? unique(provider, asm3, "fileActions", false) : nullptr;
        if (is(info, asm3, "sysprepInformation") && only_attrs(info, {}) && xmlChildElementCount(info) == 1 &&
            is(provider, asm3, "sysprepProvider") && only_attrs(provider, {"stage"}) &&
            (stage == "generalize" || stage == "specialize" || stage == "cleanup") &&
            xmlChildElementCount(provider) == 2 && order && files && only_attrs(order, {"order"}) &&
            !xmlChildElementCount(order) && only_attrs(files, {}) && xmlChildElementCount(files) &&
            xmlChildElementCount(files) <= 128) {
            S cap = stage;
            cap[0] = char(cap[0] - 32);
            SysprepRegistryActions decl{cap, attr(order, "order"), {}, true};
            std::set<S> seen;
            bool ok = true;
            for (auto row = xmlFirstElementChild(files); row && ok; row = xmlNextElementSibling(row)) {
                auto path = attr(row, "path");
                ok = is(row, asm3, "deleteFile") && only_attrs(row, {"path"}) && !xmlChildElementCount(row) &&
                     !path.empty() && path.size() <= 1024 && seen.insert(lower(path)).second;
                decl.entries.emplace_back(path, "");
            }
            if (ok) {
                c.sysprep_registry = std::move(decl);
                c.inherited_xml["imaging"] = alias_hash(n, c.assembly);
                return true;
            }
        }
    }
    if (!wof && !tpm && c.assembly.name != "Microsoft-Windows-ServicingStack") {
        // Any component: one provider with several action groups
        // (DeliveryOptimization's cleanup: serviceActions then fileActions).
        // ActionFiles\<Stage>.xml holds them verbatim; the entry is verified
        // group by group and rebound to the new version.
        auto info = xmlFirstElementChild(n), provider = info ? xmlFirstElementChild(info) : nullptr;
        auto stage = attr(provider, "stage");
        auto order = provider ? xmlFirstElementChild(provider) : nullptr;
        static const std::map<S, std::map<S, std::set<S>>> kinds{
            {"serviceActions", {{"stopService", {"serviceName"}}}},
            {"fileActions", {{"deleteFile", {"path"}}, {"deleteDirectory", {"path"}}}},
            {"registryActions",
             {{"setValue", {"name", "path", "type", "value"}},
              {"deleteValue", {"name", "path"}},
              {"deleteKey", {"path"}}}}};
        if (is(info, asm3, "sysprepInformation") && only_attrs(info, {}) && xmlChildElementCount(info) == 1 &&
            is(provider, asm3, "sysprepProvider") && only_attrs(provider, {"stage"}) &&
            (stage == "generalize" || stage == "specialize" || stage == "cleanup") &&
            xmlChildElementCount(provider) >= 3 && xmlChildElementCount(provider) <= 9 &&
            is(order, asm3, "sysprepOrder") && only_attrs(order, {"order"}) && !xmlChildElementCount(order)) {
            S cap = stage;
            cap[0] = char(cap[0] - 32);
            SysprepRegistryActions decl{cap, attr(order, "order"), {}};
            std::set<S> group_tags;
            bool ok = true;
            std::map<S, std::set<S>> modules;
            for (auto g = xmlNextElementSibling(order); g && ok; g = xmlNextElementSibling(g)) {
                S tag = g->name ? reinterpret_cast<const char *>(g->name) : "";
                // A module callback next to the action groups (EnrollEngine:
                // registryActions, then sysprepModule dmenrollengine.dll).
                if (tag == "sysprepModule" && is(g, asm3, "sysprepModule") &&
                    (only_attrs(g, {"methodName", "moduleName"}) ||
                     (only_attrs(g, {"methodName", "moduleName", "moduleType"}) && attr(g, "moduleType") == "offline")) &&
                    !xmlChildElementCount(g)) {
                    auto method = attr(g, "methodName"), module = attr(g, "moduleName");
                    S leaf = lower(module);
                    constexpr std::string_view sys = "$(runtime.system32)\\";
                    ok = leaf.starts_with(sys) && service_name(leaf.substr(sys.size())) &&
                         leaf.ends_with(".dll") && service_name(method);
                    if (ok) {
                        modules[leaf.substr(sys.size())].insert(method);
                        std::map<S, S> fields{{"methodName", method}, {"moduleName", module}};
                        if (xmlHasProp(g, BAD_CAST "moduleType")) // SysSetup's offline PnP callback
                            fields.emplace("moduleType", attr(g, "moduleType"));
                        decl.groups.push_back({tag, {{S{}, std::move(fields)}}});
                    }
                    continue;
                }
                auto kind = kinds.find(tag);
                ok = kind != kinds.end() && is(g, asm3, tag.c_str()) && only_attrs(g, {}) &&
                     xmlChildElementCount(g) && xmlChildElementCount(g) <= 128 && group_tags.insert(tag).second;
                if (!ok)
                    break;
                auto &rows = decl.groups.emplace_back(tag, decltype(decl.groups)::value_type::second_type{}).second;
                for (auto row = xmlFirstElementChild(g); row && ok; row = xmlNextElementSibling(row)) {
                    S row_tag = reinterpret_cast<const char *>(row->name);
                    auto allowed = kind->second.find(row_tag);
                    ok = allowed != kind->second.end() && is(row, asm3, row_tag.c_str()) &&
                         !xmlChildElementCount(row);
                    std::map<S, S> attrs;
                    for (auto a = row->properties; a && ok; a = a->next) {
                        S key = reinterpret_cast<const char *>(a->name);
                        ok = !a->ns && allowed->second.contains(key);
                        if (ok) {
                            attrs[key] = attr(row, key.c_str());
                            ok = attrs[key].size() <= 1024;
                        }
                    }
                    rows.emplace_back(std::move(row_tag), std::move(attrs));
                }
            }
            if (ok && decl.groups.size() >= 2 && decl.groups.size() > modules.size()) {
                c.sysprep_registry = std::move(decl);
                for (const auto &[leaf, names] : modules)
                    c.setup_exports[leaf].insert(names.begin(), names.end());
                c.inherited_xml["imaging"] = alias_hash(n, c.assembly);
                return true;
            }
        }
    }
    // TPM-Driver-WMI uses the row-verified path too: 9278 changes its rows
    // (OsBootCount, the HealthCert store), which only that path can rebind.
    if (!wof) {
        // The servicing stack keeps its dedicated declaration (it is installed
        // without the manifest dictionary that predecessor verification needs).
        if (c.assembly.name == "Microsoft-Windows-ServicingStack")
            return false;
        // Any component: one provider with only registry actions. Sysprep
        // copies them verbatim into ActionFiles\<Stage>.xml; the entry is
        // verified row by row and rebound to the new version.
        auto info = xmlFirstElementChild(n), provider = info ? xmlFirstElementChild(info) : nullptr;
        auto stage = attr(provider, "stage");
        auto order = provider ? unique(provider, asm3, "sysprepOrder", false) : nullptr,
             list = provider ? unique(provider, asm3, "registryActions", false) : nullptr;
        if (!is(info, asm3, "sysprepInformation") || !only_attrs(info, {}) || xmlChildElementCount(info) != 1 ||
            !is(provider, asm3, "sysprepProvider") || !only_attrs(provider, {"stage"}) ||
            (stage != "generalize" && stage != "specialize" && stage != "cleanup") ||
            xmlChildElementCount(provider) != 2 || !order || !only_attrs(order, {"order"}) ||
            xmlChildElementCount(order) || !list || !only_attrs(list, {}) || !xmlChildElementCount(list) ||
            xmlChildElementCount(list) > 128)
            return false;
        static const std::map<S, std::set<S>> kinds{{"setValue", {"name", "path", "type", "value"}},
                                                    {"deleteValue", {"name", "path"}},
                                                    {"deleteKey", {"path"}}};
        S cap = stage;
        cap[0] = char(cap[0] - 32);
        SysprepRegistryActions decl{cap, attr(order, "order"), {}};
        for (auto row = xmlFirstElementChild(list); row; row = xmlNextElementSibling(row)) {
            S tag = reinterpret_cast<const char *>(row->name);
            auto kind = kinds.find(tag);
            if (!row->ns || !is(row, asm3, tag.c_str()) || kind == kinds.end() || xmlChildElementCount(row))
                return false;
            std::map<S, S> attrs;
            for (auto a = row->properties; a; a = a->next) {
                S key = reinterpret_cast<const char *>(a->name);
                if (a->ns || !kind->second.contains(key))
                    return false;
                attrs[key] = attr(row, key.c_str());
            }
            if (!attrs.contains("path") || attrs["path"].size() > 1024)
                return false;
            decl.entries.emplace_back(attrs["path"], attrs.contains("name") ? attrs["name"] : S{});
            decl.rows.emplace_back(std::move(tag), std::move(attrs));
        }
        c.sysprep_registry = std::move(decl);
        c.inherited_xml["imaging"] = alias_hash(n, c.assembly);
        return true;
    }
    auto info = xmlFirstElementChild(n), provider = xmlFirstElementChild(info);
    if (!is(info, asm3, "sysprepInformation") || !only_attrs(info, {}) ||
        xmlChildElementCount(info) != 1 || !is(provider, asm3, "sysprepProvider") ||
        !only_attrs(provider, {"stage"}) ||
        attr(provider, "stage") != (wof ? "specialize" : "generalize") ||
        xmlChildElementCount(provider) != 2)
        return false;
    auto order = unique(provider, asm3, "sysprepOrder", false),
         list = unique(provider, asm3, "registryActions", false);
    if (!order || !only_attrs(order, {"order"}) || xmlChildElementCount(order) ||
        attr(order, "order") != (wof ? "0x0080" : "0x1500") || !list || !only_attrs(list, {}) ||
        (!xmlChildElementCount(list) || xmlChildElementCount(list) > 128 ||
         (wof && xmlChildElementCount(list) != 2)))
        return false;
    SysprepRegistryActions decl{wof ? "Specialize" : "Generalize", attr(order, "order"), {}};
    std::set<std::pair<S, S>> seen;
    for (auto row = xmlFirstElementChild(list); row; row = xmlNextElementSibling(row)) {
        auto path = attr(row, "path"), name = attr(row, "name");
        const bool erase = is(row, asm3, "deleteKey") && only_attrs(row, {"path"}) && name.empty();
        const bool value =
            is(row, asm3, "deleteValue") && only_attrs(row, {"path", "name"}) && service_name(name);
        if ((!erase && !value) || xmlChildElementCount(row) ||
            !seen.emplace(lower(path), lower(name)).second)
            return false;
        if (wof) {
            if (!value ||
                path != "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\WOF" ||
                (name != "SystemPolicy" && name != "EffectiveFlags"))
                return false;
        } else {
            const S service = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\TPM\\";
            if ((value && path != service + "WMI") || (erase && !path.starts_with(service)))
                return false;
            if (erase) {
                auto leaf = path.substr(service.size());
                if (leaf.starts_with("WMI\\"))
                    leaf.erase(0, 4);
                if (!service_name(leaf) || lower(leaf) == "wmi")
                    return false;
            }
        }
        decl.entries.emplace_back(path, name);
    }
    c.sysprep_registry = std::move(decl);
    c.inherited_xml["imaging"] = alias_hash(n, c.assembly);
    return true;
}
bool read_sysprep_hooks(xmlNode *node, CbsComponent &c) {
    if (!is(node, asm3, "imaging") || !only_attrs(node, {}) || xmlChildElementCount(node) != 1 ||
        (!native_arch(c.assembly.arch) && !wow_arch(c.assembly.arch)) ||
        lower(c.assembly.scope) != "nonsxs" || !c.sysprep_hooks.empty())
        return false;
    auto info = xmlFirstElementChild(node);
    if (!is(info, asm3, "sysprepInformation") || !only_attrs(info, {}) || !xmlChildElementCount(info))
        return false;
    std::map<S, SysprepHook> hooks;
    std::map<S, std::set<S>> owned, external;
    unsigned provider_index = 0;
    for (auto pr = xmlFirstElementChild(info); pr; pr = xmlNextElementSibling(pr), ++provider_index) {
        const auto stage = attr(pr, "stage");
        // A provider with only registry actions next to module providers (RCM:
        // generalize tssysprep.dll, specialize deletes RCM\Secrets). Verify it
        // as its own single-provider declaration.
        if (is(pr, asm3, "sysprepProvider") && xmlChildElementCount(pr) == 2 &&
            unique(pr, asm3, "registryActions", false) && xmlChildElementCount(info) > 1) {
            std::unique_ptr<xmlNode, decltype(&xmlFreeNode)> copy(xmlDocCopyNode(node, node->doc, 1),
                                                                  xmlFreeNode);
            need(copy != nullptr, "cannot copy imaging declaration");
            auto copied_info = xmlFirstElementChild(copy.get());
            unsigned i = 0;
            for (auto other = xmlFirstElementChild(copied_info); other;) {
                auto next = xmlNextElementSibling(other);
                if (i++ != provider_index) {
                    xmlUnlinkNode(other);
                    xmlFreeNode(other);
                }
                other = next;
            }
            if (!read_sysprep_registry(copy.get(), c))
                return false;
            continue;
        }
        const bool pair = stage == "specialize";
        // A generalize provider may also name its validation entry point
        // (AppxSysprep: sysprepValidate before its sysprepModule).
        const bool validated = !pair && unique(pr, asm3, "sysprepValidate", false);
        if (!is(pr, asm3, "sysprepProvider") || !only_attrs(pr, {"stage"}) ||
            (!pair && stage != "generalize" && stage != "cleanup" && stage != "respecialize") ||
            // A specialize provider may name a third, untyped module (IE: Sysprep_Specialize_IE
            // beside the online and offline ones); a generalize provider may only validate
            // (BitLocker: ValidateBitLockerState).
            (pair ? xmlChildElementCount(pr) != 3U && xmlChildElementCount(pr) != 4U
                  : xmlChildElementCount(pr) != (validated ? 3U : 2U) && !(validated && xmlChildElementCount(pr) == 2U)))
            return false;
        auto order = unique(pr, asm3, "sysprepOrder", false);
        if (!order || !only_attrs(order, {"order"}) || xmlChildElementCount(order))
            return false;
        SysprepHook h;
        h.order = attr(order, "order");
        if (!h.order.starts_with("0x"))
            return false;
        unsigned v{};
        auto [end, ec] = std::from_chars(h.order.data() + 2, h.order.data() + h.order.size(), v, 16);
        if (ec != std::errc{} || end != h.order.data() + h.order.size() || !v || v > 65535)
            return false;
        std::set<S> modes;
        for (auto n = xmlFirstElementChild(pr); n; n = xmlNextElementSibling(n)) {
            if (n == order)
                continue;
            const bool validate = validated && is(n, asm3, "sysprepValidate");
            if (validate) {
                if (!only_attrs(n, {"moduleName", "methodName"}) || xmlChildElementCount(n) ||
                    (xmlNextElementSibling(n) == nullptr && xmlChildElementCount(pr) != 2U))
                    return false;
            } else if (!is(n, asm3, "sysprepModule") ||
                       !only_attrs(n, {"moduleName", "methodName", "moduleType"}) || xmlChildElementCount(n))
                return false;
            SysprepModule entry{attr(n, "moduleName"), attr(n, "methodName"), attr(n, "moduleType"), validate};
            if (!service_name(entry.method) || (!validate && !modes.insert(entry.mode).second) ||
                // A specialize pair: offline and online, or offline next to an
                // untyped module (PnPSysprep, SysSetup).
                (pair ? entry.mode != "offline" && entry.mode != "online" && !entry.mode.empty()
                      : xmlHasProp(n, BAD_CAST "moduleType") != nullptr))
                return false;
            S leaf = lower(entry.module);
            constexpr std::string_view sys = "$(runtime.system32)\\";
            if (leaf.starts_with(sys))
                leaf.erase(0, sys.size());
            bool setup = leaf.starts_with("setup\\");
            if (setup) {
                if (!native_arch(c.assembly.arch) || !lower(entry.module).starts_with(sys))
                    return false;
                leaf.erase(0, 6);
            }
            if (!service_name(leaf) || !leaf.ends_with(".dll"))
                return false;
            (setup ? external : owned)[leaf].insert(entry.method);
            h.modules.push_back(std::move(entry));
        }
        if (!hooks.emplace(stage, std::move(h)).second)
            return false;
    }
    c.sysprep_hooks = std::move(hooks);
    for (const auto &[leaf, names] : owned)
        c.setup_exports[leaf].insert(names.begin(), names.end());
    for (auto &[leaf, names] : external) {
        c.external_modules[leaf] = "$(runtime.system32)\\setup\\";
        c.external_setup_exports[leaf].insert(names.begin(), names.end());
    }
    c.inherited_xml["imaging"] = alias_hash(node, c.assembly);
    return true;
}
} // namespace
namespace {
// The parse of one stored manifest (DCM or plain XML): a pure function of its
// bytes, so a package's components can be parsed on several threads.
CbsComponent parse_component(std::vector<uint8_t> stored, std::span<const uint8_t> dictionary,
                            const S &store) {
    need(store.size() <= 255 && store.find_first_of("/\\:") == S::npos, "invalid WinSxS component name");
    std::vector<uint8_t> xml;
    bool packed = stored.size() >= 4 && !memcmp(stored.data(), "DCM\1", 4);
    if (packed)
        xml = decode_manifest(dictionary, stored);
    std::span<const uint8_t> raw =
        packed ? std::span<const uint8_t>(xml) : std::span<const uint8_t>(stored);
    auto doc = document(raw, true);
    auto root = xmlDocGetRootElement(doc.get());
    auto id = unique(root, asm3, "assemblyIdentity");
    CbsComponent out;
    out.assembly = {attr(id, "name"),
                    attr(id, "language"),
                    attr(id, "version"),
                    attr(id, "publicKeyToken"),
                    attr(id, "processorArchitecture"),
                    attr(id, "versionScope"),
                    attr(id, "type"),
                    attr(id, "typeName")};
    need(out.assembly.store_name() == store, "WinSxS name or hash differs from assembly identity");
    out.mui_cache = mui_cache_policy(root, out.assembly);
    out.efi_transports = efi_transport_action(root, out.assembly);
    auto retain_memberships = [&] {
        if (!out.inherited_xml.contains("memberships")) {
            auto hash = installer_groups_hash(root, "memberships", out.assembly);
            need(hash.has_value(), "missing signed membership sections");
            out.inherited_xml.emplace("memberships", *hash);
        }
    };
    out.identity = store;
    auto sum = digest(raw);
    out.stored_manifest = std::move(stored);
    constexpr char hex[] = "0123456789abcdef";
    for (auto b : sum) {
        out.manifest_sha256 += hex[b >> 4];
        out.manifest_sha256 += hex[b & 15];
    }
    if (auto t = unique(root, asm3, "trustInfo", false)) {
        auto security = unique(t, asm3, "security", false);
        auto access = unique(security, asm3, "accessControl", false);
        auto defs = unique(access, asm3, "securityDescriptorDefinitions", false);
        // requestedPrivileges is the executable's run-level declaration (as in an
        // application manifest); component installation does nothing with it.
        bool privileges_ok = true;
        if (auto privileges = unique(security, asm3, "requestedPrivileges", false)) {
            auto level = unique(privileges, asm3, "requestedExecutionLevel", false);
            static const std::set<S> levels{"asInvoker", "highestAvailable", "requireAdministrator"};
            privileges_ok = only_children(privileges, asm3, {"requestedExecutionLevel"}) && level &&
                            only_attrs(level, {"level", "uiAccess", "uiAutomation"}) &&
                            !xmlChildElementCount(level) && levels.contains(attr(level, "level"));
            for (const char *flag : {"uiAccess", "uiAutomation"})
                privileges_ok = privileges_ok && (attr(level, flag).empty() || attr(level, flag) == "false" ||
                                                  attr(level, flag) == "true");
        }
        // Trustees grant capabilities to a virtual service account
        // (SecurityModel-Capabilities: LocalService). Offline servicing leaves
        // no trace of them: the base and the reference 1742 image have none of
        // the SIDs in any hive, and their SECURITY hive is empty.
        bool trustees_ok = true;
        if (auto trustees = unique(access, asm3, "trustees", false)) {
            trustees_ok = only_children(trustees, asm3, {"groupTrustee"});
            for (auto g = trustees->children; trustees_ok && g; g = g->next) {
                if (g->type != XML_ELEMENT_NODE)
                    continue;
                auto caps = unique(g, asm3, "capabilities", false);
                trustees_ok = only_attrs(g, {"description", "name", "type"}) &&
                              attr(g, "type") == "VirtualAccount" && !attr(g, "name").empty() &&
                              only_children(g, asm3, {"capabilities"}) && caps && only_attrs(caps, {}) &&
                              !xmlChildElementCount(caps);
            }
        }
        if (!only_children(t, asm3, {"security"}) ||
            !only_children(security, asm3, {"accessControl", "requestedPrivileges"}) || !privileges_ok ||
            !only_children(access, asm3, {"securityDescriptorDefinitions", "trustees"}) || !trustees_ok ||
            !only_children(defs, asm3, {"securityDescriptorDefinition"}))
            out.other_actions.insert("trust_policy");
        for (auto n = defs ? defs->children : nullptr; n; n = n->next)
            if (is(n, asm3, "securityDescriptorDefinition")) {
                auto key = attr(n, "name"), sddl = attr(n, "sddl");
                need(!key.empty() && out.file_sddl.emplace(key, sddl).second,
                     "duplicate component security descriptor");
            }
    }
    // The GAC directory of a native component's msil module. Fusion installs
    // the whole component file set there (the Microsoft-serviced image has every
    // ConfigCI policy file next to Microsoft.ConfigCI.Commands.dll).
    S native_gac_dir;
    bool multiple_native_gac_dirs = false;
    for (auto f = root->children; f; f = f->next) {
        if (f->type != XML_ELEMENT_NODE)
            continue;
        if (is(f, cmf_ns, "rescache") && out.mui_cache && out.mui_cache->marker)
            continue;
        if (is(f, asm3, "bfsvc")) {
            const auto flags = attr(f, "Flags"), source = lower(attr(f, "Source"));
            const bool boot_service = only_attrs(f, {"Flags", "Source"}) && !xmlChildElementCount(f) &&
                (flags == "16" || flags == "17") &&
                source == "$(runtime.windows)\\boot" &&
                // The x86 PCAT boot manager components declare the same action:
                // it services this image's boot environment, whatever the owner.
                (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch) ||
                 out.assembly.arch == "x86") &&
                out.assembly.token == "31bf3856ad364e35";
            if (boot_service || !out.efi_transports.empty()) {
                out.inherited_xml["bfsvc"] = alias_hash(f, out.assembly);
                continue;
            }
        }
        // BitLocker's boot-manager refresh runs online against a protected
        // volume; offline it must equal the predecessor's declaration.
        if (is(f, asm3, "fveUpdateAI") && only_attrs(f, {"fveCommand"}) && !xmlChildElementCount(f) &&
            attr(f, "fveCommand") == "bootmgr" && unique(root, asm3, "fveUpdateAI") == f &&
            (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch) || out.assembly.arch == "x86")) {
            out.inherited_xml["fveUpdateAI"] = alias_hash(f, out.assembly);
            continue;
        }
        // The time zone resource installer refreshes the cached display names
        // (Display, Std and Dlt of each time zone) from a language's tzres.dll.mui.
        if (is(f, asm3, "timezoneresourceAI") && only_attrs(f, {}) && !xmlChildElementCount(f) &&
            (native_arch(out.assembly.arch) || out.assembly.arch == "amd64") &&
            lower(out.assembly.language) != "neutral" && out.timezone_resources.empty()) {
            out.timezone_resources = "tzres.dll.mui";
            continue;
        }
        if (is(f, asm3, "mvid") && only_attrs(f, {"value"}) && !xmlChildElementCount(f) &&
            (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch) || out.assembly.arch == "amd64") &&
            lower(out.assembly.scope) == "nonsxs" &&
            attr(f, "value") == "00112233445566778899aabbccddeeff" &&
            unique(root, asm3, "mvid") == f) {
            out.inherited_xml["mvid"] = alias_hash(f, out.assembly);
            continue;
        }
        // Firewall rules live in the SYSTEM hive (no WOW view); the x86 build
        // declares its own rules (WMP-In-UDP-x86) for the SysWOW64 binary.
        if ((native_arch(out.assembly.arch) || out.assembly.arch == "amd64" ||
             ((wow_arch(out.assembly.arch) || out.assembly.arch == "wow64") && is(f, asm3, "firewallRule"))) &&
            ((is(f,asm3,"firewallRule") && read_firewall_rule(f,out.firewall)) ||
             (is(f,asm3,"HTTPAI") && read_http_reservation(f,out.firewall))))
            continue;
        if (is(f, asm3, "imaging") && (read_sysprep_hooks(f, out) || read_sysprep_registry(f,out)))
            continue;
        // The x86 build repeats the native Sysprep provider (enrollengine,
        // syssetup); ActionFiles registers it once for the native winner.
        if (is(f, asm3, "imaging") && wow_arch(out.assembly.arch) && unique(root, asm3, "imaging") == f &&
            out.sysprep_hooks.empty() && !out.sysprep_registry) {
            out.inherited_xml["imaging"] = alias_hash(f, out.assembly);
            out.native_contracts.insert("imaging");
            continue;
        }
        if (is(f, asm3, "configuration") && (out.wcm = schema_contract(root)))
            continue;
        if (is(f, asm3, "configuration") && staged_service_schema(root, f, out.assembly)) {
            record_staged(f, out);
            if (auto strings = unique(root, asm3, "localization", false))
                record_staged(strings, out);
            continue;
        }
        if (is(f, asm3, "configuration") && !out.wcm &&
            (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch) ||
             out.assembly.arch == "x86") && // a pure x86 component (IE-PDM-Configuration)
            unique(root, asm3, "configuration") == f) {
            out.opaque_wcm = true;
            out.inherited_xml["configuration"] = configuration_shape_hash(f, out.assembly);
            continue;
        }
        if (is(f, asm3, "languageCategory") && only_attrs(f, {"discoverable"}) &&
            attr(f, "discoverable") == "false" && xmlChildElementCount(f) == 1) {
            auto id = xmlFirstElementChild(f);
            if (is(id, asm3, "id") && !xmlChildElementCount(id) &&
                only_attrs(id, {"name", "version", "publicKeyToken", "buildType", "language",
                                "processorArchitecture"}) &&
                attr(id, "name") == "Microsoft.Windows.base.MinWin-Language-Category" &&
                attr(id, "version") == out.assembly.version && attr(id, "buildType") == "release" &&
                attr(id, "language") == "neutral" && out.assembly.language == "neutral" &&
                attr(id, "processorArchitecture") == out.assembly.arch &&
                attr(id, "publicKeyToken") == out.assembly.token &&
                out.assembly.token == "31bf3856ad364e35" &&
                out.category_groups.emplace(attr(id, "name"), out.assembly.arch).second) {
                out.inherited_xml["languageCategory"] = alias_hash(f, out.assembly);
                continue;
            }
        }
        if (is(f, asm3, "timezoneAI") && only_attrs(f, {}) && !xmlChildElementCount(f) &&
            out.assembly.name == "Microsoft-Windows-International-TimeZones" &&
            (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch) || out.assembly.arch == "amd64" ||
             out.assembly.arch == "wow64")) {
            out.time_zone_update = true;
            if (wow_arch(out.assembly.arch) || out.assembly.arch == "wow64")
                out.native_contracts.insert("timezoneAI");
            out.inherited_xml["timezoneAI"] = alias_hash(f, out.assembly);
            continue;
        }
        // These are Setup pass registrations, never CBS-time commands. The
        // registered predecessor and projected executable are checked before
        // retaining the signed declaration in the new versioned manifest.
        // amd64 and wow64 are an x64 image's native and WOW architectures.
        const bool unattend_wow = wow_arch(out.assembly.arch) || out.assembly.arch == "wow64";
        if (is(f, asm3, "unattendActions") &&
            (native_arch(out.assembly.arch) || out.assembly.arch == "amd64" || unattend_wow) && only_attrs(f, {}) &&
            xmlChildElementCount(f) == 1) {
            auto a = xmlFirstElementChild(f);
            constexpr std::string_view root = "$(runtime.system32)\\";
            auto path = lower(attr(a, "executableName"));
            auto setup_passes = [](const S &list) {
                static const std::set<S> known{"windowsPE", "offlineServicing", "generalize", "specialize",
                                               "auditSystem", "auditUser", "oobeSystem"};
                std::set<S> seen;
                for (size_t p = 0; p <= list.size();) {
                    auto q = std::min(list.find(' ', p), list.size());
                    if (!known.contains(list.substr(p, q - p)) || !seen.insert(list.substr(p, q - p)).second)
                        return false;
                    p = q + 1;
                }
                return !seen.empty();
            };
            // Setup runs the action from the stored manifest in that pass; offline
            // the declaration must equal its predecessor's (inherited_xml).
            if (is(a, asm3, "unattendAction") &&
                only_attrs(a, {"executableName", "arguments", "passes"}) && !xmlChildElementCount(a) &&
                // Any Setup passes (Shell-Setup: specialize auditSystem auditUser oobeSystem).
                setup_passes(attr(a, "passes")) &&
                path == S(root) + "rundll32.exe") {
                auto args = attr(a, "arguments");
                auto sep = args.find(',');
                auto dll = lower(args.substr(0, sep));
                if (sep != S::npos && service_name(dll) && dll.ends_with(".dll") &&
                    service_name(args.substr(sep + 1))) {
                    out.inherited_xml["unattendActions"] = alias_hash(f, out.assembly);
                    out.external_modules["rundll32.exe"] = S(root);
                    if (unattend_wow)
                        out.wow_setup_launchers.insert("rundll32.exe");
                    bool owned = false;
                    for (auto n = xmlFirstElementChild(f->parent); n; n = xmlNextElementSibling(n))
                        owned |= is(n, asm3, "file") && lower(attr(n, "name")) == dll;
                    // Not owned: another component's module, verified as installed.
                    // A WOW copy runs the x86 one in SysWOW64 (mpssvc-svc's
                    // cmifw.dll belongs to the x86 firewall config installer).
                    if (owned || (!native_arch(out.assembly.arch) && out.assembly.arch != "amd64" && !unattend_wow))
                        out.setup_exports[dll].insert(args.substr(sep + 1));
                    else {
                        out.external_modules[dll] = S(root);
                        out.external_setup_exports[dll].insert(args.substr(sep + 1));
                        if (unattend_wow)
                            out.wow_setup_launchers.insert(dll);
                    }
                    continue;
                }
            }
            if (is(a, asm3, "unattendAction") && only_attrs(a, {"executableName", "passes"}) &&
                !xmlChildElementCount(a) && setup_passes(attr(a, "passes")) &&
                path.starts_with(root) && service_name(path.substr(root.size())) &&
                path.ends_with(".exe")) {
                out.inherited_xml["unattendActions"] = alias_hash(f, out.assembly);
                out.external_modules[path.substr(root.size())] = S(root);
                if (unattend_wow)
                    out.native_contracts.insert("unattendActions");
                continue;
            }
        }
        if (is(f, internal_v1, "languagePack") &&
            (out.language_pack = read_language_pack(root, out.assembly)))
            continue;
        // A push-button reset plugin. Reset consumes it online; offline the
        // declaration must equal the predecessor's and its own module must
        // export the method.
        if (is(f, asm3, "pbr") && native_arch(out.assembly.arch) && only_attrs(f, {}) &&
            xmlChildElementCount(f) == 1 && unique(root, asm3, "pbr") == f) {
            auto info = xmlFirstElementChild(f);
            bool ok = is(info, asm3, "pluginInformation") && only_attrs(info, {}) && xmlChildElementCount(info) >= 1 &&
                      xmlChildElementCount(info) <= 8;
            std::vector<std::pair<S, S>> plugins;
            for (auto p = ok ? xmlFirstElementChild(info) : nullptr; p && ok; p = xmlNextElementSibling(p)) {
                auto module = lower(attr(p, "moduleName")), method = attr(p, "methodName");
                constexpr std::string_view sys = "$(runtime.system32)\\";
                ok = is(p, asm3, "plugin") && only_attrs(p, {"methodName", "moduleName"}) && !xmlChildElementCount(p) &&
                     module.starts_with(sys) && service_name(module.substr(sys.size())) &&
                     module.ends_with(".dll") && service_name(method);
                if (ok)
                    plugins.emplace_back(module.substr(sys.size()), method);
            }
            if (ok) {
                for (const auto &[leaf, method] : plugins)
                    out.setup_exports[leaf].insert(method);
                out.inherited_xml["pbr"] = alias_hash(f, out.assembly);
                continue;
            }
        }
        // An empty UpgradeAI / UpgradeAINi marker invokes its advanced installer
        // only during an OS upgrade; offline it installs nothing.
        if ((is(f, asm3, "UpgradeAI") || is(f, asm3, "UpgradeAINi")) && native_arch(out.assembly.arch) &&
            only_attrs(f, {}) && !xmlChildElementCount(f) && !f->children) {
            const char *tag = reinterpret_cast<const char *>(f->name);
            if (unique(root, asm3, tag) == f) {
                out.inherited_xml[tag] = alias_hash(f, out.assembly);
                continue;
            }
        }
        // A Disk Cleanup cache declaration (Defender definition updates). Online
        // cleanup consumes it; offline it must stay unchanged from the predecessor.
        // The WOW copy repeats it (windows-defender-service arm64.x86).
        if (is(f, asm3, "cleanupCache") && (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch)) &&
            only_attrs(f, {"CacheType", "Location", "LocationType"}) && !xmlChildElementCount(f) &&
            unique(root, asm3, "cleanupCache") == f) {
            out.inherited_xml["cleanupCache"] = alias_hash(f, out.assembly);
            continue;
        }
        if (is(f, asm3, "WinsockTransportOnlineInstall") && native_arch(out.assembly.arch)) {
            if (auto t = winsock_transport(f)) {
                out.transports.push_back(std::move(*t));
                continue;
            }
        }
        // The x86 build repeats the native transport declaration: it must be
        // unchanged from its predecessor and equal the native one.
        if (is(f, asm3, "WinsockTransportOnlineInstall") && wow_arch(out.assembly.arch) &&
            winsock_transport(f)) {
            // Hashed over every transport group (a WOW manifest may repeat several).
            out.inherited_xml["WinsockTransportOnlineInstall"] =
                *installer_groups_hash(root, "WinsockTransportOnlineInstall", out.assembly);
            out.native_contracts.insert("WinsockTransportOnlineInstall");
            continue;
        }
        if (native_arch(out.assembly.arch) && is(f, asm3, "WinsockNameSpaceOnlineInstall")) {
            if (auto ns = winsock_namespace(f)) {
                out.namespace_services.push_back(std::move(*ns));
                out.inherited_xml["WinsockNameSpaceOnlineInstall"] =
                    *installer_groups_hash(root, "WinsockNameSpaceOnlineInstall", out.assembly);
                continue;
            }
        }
        // The x86 build repeats the native namespace provider: it must equal the
        // native winner's declaration (like WinsockTransportOnlineInstall).
        if (wow_arch(out.assembly.arch) && is(f, asm3, "WinsockNameSpaceOnlineInstall") &&
            winsock_namespace(f)) {
            out.inherited_xml["WinsockNameSpaceOnlineInstall"] =
                *installer_groups_hash(root, "WinsockNameSpaceOnlineInstall", out.assembly);
            out.native_contracts.insert("WinsockNameSpaceOnlineInstall");
            continue;
        }
        if ((native_arch(out.assembly.arch) || wow_arch(out.assembly.arch)) &&
            !out.winsock_application && is(f, asm3, "WinsockAppPermittedLspCategories") &&
            (out.winsock_application = winsock_app(f))) {
            out.inherited_xml["WinsockAppPermittedLspCategories"] = alias_hash(f, out.assembly);
            if (wow_arch(out.assembly.arch))
                out.native_contracts.insert("WinsockAppPermittedLspCategories");
            continue;
        }
        // An empty instrumentation section (namespace declarations only) registers nothing.
        if (is(f, asm3, "instrumentation") && only_attrs(f, {}) && !xmlChildElementCount(f))
            continue;
        if (is(f, asm3, "instrumentation") && only_attrs(f, {}) && xmlChildElementCount(f)) {
            for (auto g = xmlFirstElementChild(f); g; g = xmlNextElementSibling(g)) {
                if (is(g, "http://schemas.microsoft.com/win/2004/08/events", "events")) {
                    if (!g->children && only_attrs(g, {}))
                        continue;
                    auto marker = xmlFirstElementChild(g);
                    if (only_attrs(g, {}) &&
                        xmlChildElementCount(g) == 1 &&
                        is(marker,"http://schemas.microsoft.com/win/2004/08/events","cmi") &&
                        only_attrs(marker,{}) && !marker->children) {
                        // A CMI compiler marker by itself declares no ETW
                        // publisher, channel, event or localized message.
                        // Beside counters (http-counters 7705) it is just as empty.
                        if (xmlChildElementCount(f) == 1)
                            out.inherited_xml["instrumentation"] = alias_hash(f, out.assembly);
                        continue;
                    }
                    // A publisher whose module lives in ProgramData (Defender's engine:
                    // Definition Updates\Default\MpEngine.dll) is registered already (the
                    // base holds Microsoft-Antimalware-Engine); keep the section equal to the
                    // predecessor's.
                    auto programdata_only = [&] {
                        unsigned providers = 0;
                        for (auto p = xmlFirstElementChild(g); p; p = xmlNextElementSibling(p))
                            if (is(p, "http://schemas.microsoft.com/win/2004/08/events", "provider")) {
                                ++providers;
                                if (!lower(attr(p, "resourceFileName")).starts_with("%programdata%\\"))
                                    return false;
                            }
                        return providers > 0;
                    };
                    if (native_arch(out.assembly.arch) && programdata_only()) {
                        out.inherited_xml["instrumentation"] = alias_hash(f, out.assembly);
                        continue;
                    }
                    if (!read_event_providers(g, out) && !staged_external_events(f, out))
                        out.other_actions.insert("event provider registration");
                } else if (is(g, "http://schemas.microsoft.com/win/2005/12/counters", "counters")) {
                    // An empty counters declaration registers no provider.
                    if (!g->children && only_attrs(g, {"schemaVersion"}))
                        continue;
                    // The x86 build repeats the native provider (Task Manager's
                    // WorkUnit counters); Perflib has one 64-bit registration.
                    if (wow_arch(out.assembly.arch) && xmlChildElementCount(f) == 1) {
                        std::vector<PerfProvider> probe;
                        if (read_perf_providers(g, probe)) {
                            out.native_contracts.insert("instrumentation");
                            out.inherited_xml["instrumentation"] = alias_hash(f, out.assembly);
                            continue;
                        }
                    }
                    if (!native_arch(out.assembly.arch) || !read_perf_providers(g, out.performance))
                        out.other_actions.insert("performance counter registration");
                } else if (is(g, asm3, "counters") && only_attrs(g, {}) && xmlChildElementCount(g) &&
                           native_arch(out.assembly.arch)) {
                    // A counters block in the assembly namespace (w32time) is
                    // not compiled by the Perflib installer from the manifest; the
                    // provider is registered already. Keep the whole section
                    // equal to the predecessor's.
                    out.inherited_xml["instrumentation"] = alias_hash(f, out.assembly);
                } else if (is(g, asm3, "events") && native_arch(out.assembly.arch) && xmlChildElementCount(g)) {
                    // An events block in the assembly namespace (OpenSSH): its publisher
                    // is registered already (the base holds OpenSSH's). Keep the whole
                    // section equal to the predecessor's.
                    out.inherited_xml["instrumentation"] = alias_hash(f, out.assembly);
                } else
                    out.other_actions.insert("instrumentation");
            }
            continue;
        }
        // A pure x86 build (ie-feedsbs, msmq-runtime in the WOW64 packages)
        // repeats the native MOF like an arm64.x86 one.
        if (is(f, asm3, "mof") &&
            (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch) || out.assembly.arch == "x86") &&
            only_attrs(f, {"name"}) && !xmlChildElementCount(f) && out.staged_mofs.empty()) {
            constexpr std::string_view wbem = "$(runtime.wbem)\\";
            auto path = lower(attr(f, "name"));
            if (path.starts_with(wbem) && path.ends_with(".mof") &&
                service_name(path.substr(wbem.size()))) {
                need(out.registered_mofs.size() < 64 &&
                         out.registered_mofs.insert(path.substr(wbem.size())).second,
                     "ambiguous or excessive registered MOF sources");
                out.mof_entries.emplace(path, lower(attr(f, "uninstallmof")));
                if (!out.inherited_xml.contains("mof")) {
                    auto h = installer_groups_hash(root, "mof", out.assembly);
                    need(h.has_value(), "missing signed MOF declarations");
                    out.inherited_xml.emplace("mof", *h);
                }
                if (wow_arch(out.assembly.arch) || out.assembly.arch == "x86")
                    out.native_contracts.insert("mof");
                continue;
            }
        }
        if (is(f, asm3, "mof") && (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch) || out.assembly.arch == "x86") &&
            only_attrs(f, {"name", "uninstallmof"}) && !xmlChildElementCount(f) &&
            out.staged_mofs.empty() && out.registered_mofs.empty()) {
            // WBEM, or System32 (DeliveryOptimizationMIProv.mof).
            const S wbem = lower(attr(f, "name")).starts_with("$(runtime.system32)\\")
                               ? S("$(runtime.system32)\\")
                               : S("$(runtime.wbem)\\");
            std::set<S> files;
            for (auto field : {"name", "uninstallmof"}) {
                auto path = lower(attr(f, field));
                if (path.starts_with(wbem) && path.ends_with(".mof") &&
                    service_name(path.substr(wbem.size())))
                    files.insert(path.substr(wbem.size()));
            }
            if (files.size() == 2) {
                record_staged(f, out);
                // Installed, the same declaration is a retained source: an
                // identical one keeps its predecessor's compilation, a changed
                // one is compiled into the repository (registry_txn).
                auto source = lower(attr(f, "name")).substr(wbem.size());
                bool owned = false;
                for (auto n = xmlFirstElementChild(root); n; n = xmlNextElementSibling(n))
                    owned |= is(n, asm3, "file") && lower(attr(n, "name")) == source &&
                             wbem_path(attr(n, "destinationPath")) == S(wbem);
                if (owned && (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch))) {
                    out.retained_mofs.emplace_back(S(wbem), source);
                    if (!out.inherited_xml.contains("mof")) {
                        auto h = installer_groups_hash(root, "mof", out.assembly);
                        need(h.has_value(), "missing signed MOF declarations");
                        out.inherited_xml.emplace("mof", *h);
                    }
                }
                out.staged_mofs = std::move(files);
                continue;
            }
        }
        // A MOF/MFL source that this component projects into the WBEM
        // directory (or one locale subdirectory of it). It needs no new
        // compilation when the registered predecessor compiled identical bytes;
        // registry_txn compares both signed digests before retaining it.
        if (is(f, asm3, "mof") &&
            (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch) || out.assembly.arch == "amd64" ||
             out.assembly.arch == "wow64" ||
             out.assembly.arch == "x86") && // a pure x86 build's MFL (ie-feedsbs ja-JP, WOW64 package)
            only_attrs(f, {"name", "uninstallmof"}) && !xmlChildElementCount(f)) {
            auto path = wbem_path(attr(f, "name"));
            auto slash = path.rfind('\\');
            S dir = path.substr(0, slash + 1), leaf = path.substr(slash + 1);
            // In WBEM, directly in System32 (psmodulediscoveryprovider.mof) or
            // beside its provider (Defender: ProtectionManagement.mof), or in a
            // language subdirectory of one (their MFLs: wbem\ja-JP\cimwin32.mfl,
            // System32\ja-JP\restartmanager.mfl, Windows Defender\ja-JP).
            bool placed = false;
            for (std::string_view base :
                 {"$(runtime.wbem)\\", "$(runtime.system32)\\", "$(runtime.programfiles)\\windows defender\\"})
                if (dir.starts_with(base)) {
                    auto sub = dir.substr(base.size());
                    placed = sub.empty() || (sub.size() <= 86 && sub.ends_with('\\') &&
                                             service_name(sub.substr(0, sub.size() - 1)));
                    break;
                }
            bool owned = false;
            for (auto n = xmlFirstElementChild(root); n; n = xmlNextElementSibling(n))
                owned |= is(n, asm3, "file") && lower(attr(n, "name")) == leaf &&
                         wbem_path(attr(n, "destinationPath")) == dir;
            if (placed && service_name(leaf) &&
                (leaf.ends_with(".mof") || leaf.ends_with(".mfl")) && owned &&
                out.retained_mofs.size() < 64) {
                out.retained_mofs.emplace_back(dir, leaf);
                if (!out.inherited_xml.contains("mof")) {
                    auto h = installer_groups_hash(root, "mof", out.assembly);
                    need(h.has_value(), "missing signed MOF declarations");
                    out.inherited_xml.emplace("mof", *h);
                }
                continue;
            }
        }
        if (is(f, asm3, "taskScheduler") && read_registered_tasks(f, out.tasks))
            continue;
        if (is(f, asm3, "memberships")) {
            bool understood = only_attrs(f, {}) && only_children(f, asm3, {"categoryMembership"});
            bool staged_membership = false;
            // A membership without a native installer is accepted only when the
            // complete signed memberships declaration equals the registered
            // predecessor's (same_inherited_xml): its effect is then already
            // present on the target. Any change still fails the transaction.
            auto retain_unchanged = [&](size_t service_count) {
                out.services.erase(out.services.begin() + service_count, out.services.end());
                retain_memberships();
            };
            for (auto m = xmlFirstElementChild(f); m && understood; m = xmlNextElementSibling(m)) {
                // A bare SingleInstanceFiles membership (DNS-Client-WMIv2Provider.Resources
                // 8457 zh-CN) names no instance and installs nothing: SOFTWARE and SYSTEM
                // carry no trace of it. Its family's version index has 0x200 (a
                // language pack's new ja-JP resource families: 0x24e in DISM's result).
                if (auto id = xmlFirstElementChild(m);
                    is(m, asm3, "categoryMembership") && only_attrs(m, {}) && xmlChildElementCount(m) == 1 &&
                    is(id, asm3, "id") && !xmlChildElementCount(id) &&
                    only_attrs(id, {"name", "version", "publicKeyToken", "typeName"}) &&
                    attr(id, "name") == "Microsoft.Windows.Categories" && attr(id, "version") == "1.0.0.0" &&
                    attr(id, "publicKeyToken") == "365143bb27e7ac8b" && attr(id, "typeName") == "SingleInstanceFiles") {
                    out.version_index_flags |= 0x200;
                    continue;
                }
                auto service_count = out.services.size();
                if (read_service_membership(m, out)) {
                    auto id = xmlFirstElementChild(m);
                    if (attr(id, "typeName") == "BootCritical")
                        out.version_index_flags |= 0x20;
                    if (attr(id, "name") == "Microsoft.Windows.Categories.Services" &&
                        os_category_version(out.assembly, attr(id, "version")))
                        retain_memberships();
                    if (attr(id, "name") == "Microsoft.Windows.Categories" &&
                        attr(id, "typeName") == "Service" && attr(id, "version") == out.assembly.version)
                        retain_memberships();
                    continue;
                }
                if (auto service = staged_port_service(m, out.assembly)) {
                    need(out.staged_services.insert(*service).second, "duplicate staged service");
                    staged_membership = true;
                    continue;
                }
                if ((installer_groups_hash(root, "networkComponents", out.assembly) && staged_net_services(m, out)) ||
                    staged_shortcut(m, out)) {
                    staged_membership = true;
                    continue;
                }
                if (security_provider_membership(m,out) || provider_order_membership(m, out)) {
                    retain_memberships();
                    continue;
                }
                if (os_loader_membership(m, out.assembly)) {
                    understood = !out.os_loader_group;
                    out.os_loader_group = true;
                    continue;
                }
                auto ident = xmlFirstElementChild(m);
                if (is(ident, asm3, "id") && only_attrs(m, {}) && xmlChildElementCount(m) == 1 &&
                    !xmlChildElementCount(ident) &&
                    only_attrs(ident, {"name", "publicKeyToken", "typeName", "version"}) &&
                    attr(ident, "name") == "Microsoft.Windows.Categories.Services" &&
                    attr(ident, "typeName") == "Service" &&
                    attr(ident, "version") == out.assembly.version &&
                    attr(ident, "publicKeyToken") == "31bf3856ad364e35" &&
                    attr(ident, "publicKeyToken") == out.assembly.token) {
                    // The category has no service instance. Retain exactly
                    // the predecessor declaration; no SCM service is created.
                    retain_memberships();
                    continue;
                }
                const bool mui_category =
                    attr(ident, "name") == "Microsoft.Windows.Multilingual_Components_All" &&
                    out.assembly.language != "neutral" && out.mui_cache && !out.mui_cache->files.empty() &&
                    lower(out.assembly.name).ends_with(".resources");
                // These are versioned grouping labels without their own CSI
                // deployment. Verify the complete predecessor memberships and
                // the absence of an independent category on the target.
                const S category_name = attr(ident, "name");
                const bool inventory_category =
                    category_name == "Desktop Technologies-NLS-Core-Keyboards" ||
                    category_name == "Microsoft-Windows-Computer Management-Configuration Management" ||
                    category_name == "Microsoft-Windows-Desktop Technologies-Speech" ||
                    category_name == "Microsoft-Windows-CMIPluginInstallers";
                if (is(ident, asm3, "id") && only_attrs(m, {}) && xmlChildElementCount(m) == 1 &&
                    !xmlChildElementCount(ident) &&
                    only_attrs(ident, {"name", "version", "publicKeyToken", "buildType", "language",
                                       "processorArchitecture"}) &&
                    (mui_category || inventory_category || attr(ident, "name") == out.assembly.name ||
                     attr(ident, "name") == "Microsoft-Windows-Base Technologies-BCD" ||
                     attr(ident, "name") == "Microsoft-Windows-Base Technologies-File Systems (Core)" ||
                     attr(ident, "name") == "Microsoft-Windows-Storage-PartMgr" ||
                     attr(ident, "name") == "Microsoft-Windows-Base Technologies-DebuggerTransports" ||
                     attr(ident, "name") == "Microsoft-Windows-TransactionManager-Extension-Host") &&
                    attr(ident, "version") == out.assembly.version &&
                    attr(ident, "buildType") == "release" && attr(ident, "language") == "neutral" &&
                    // A language resource may carry one too (DNS-Server-WMIv2Provider.Resources
                    // 8457 zh-CN in Computer Management).
                    (mui_category || inventory_category || out.assembly.language == "neutral") &&
                    !out.assembly.scope.empty() &&
                    attr(ident, "publicKeyToken") == "31bf3856ad364e35" &&
                    attr(ident, "publicKeyToken") == out.assembly.token &&
                    (attr(ident, "processorArchitecture") == out.assembly.arch ||
                     ((mui_category || inventory_category) &&
                      (wow_arch(out.assembly.arch) || out.assembly.arch == "wow64") &&
                      attr(ident, "processorArchitecture") == "x86"))) {
                    if (attr(ident, "name") == out.assembly.name)
                        out.self_category = true;
                    else
                        need(out.category_groups.emplace(attr(ident, "name"), attr(ident, "processorArchitecture")).second,
                             "duplicate versioned CSI category");
                    retain_memberships();
                    continue;
                }
                if (!only_attrs(m, {}) || xmlChildElementCount(m) != 1 || !is(ident, asm3, "id") ||
                    !only_attrs(ident, {"name", "version", "publicKeyToken", "typeName"}) ||
                    xmlChildElementCount(ident) ||
                    lower(attr(ident, "name")) != "microsoft.windows.categories" ||
                    lower(attr(ident, "publicKeyToken")) != "365143bb27e7ac8b" ||
                    attr(ident, "version") != "1.0.0.0") {
                    retain_unchanged(service_count);
                    continue;
                }
                auto kind = lower(attr(ident, "typeName"));
                if (kind == "servicingstackcomponent") {
                    out.stack_member = true;
                    out.version_index_flags |= 0x4000;
                } else if (kind == "rmaware")
                    out.version_index_flags |= 0x800;
                else if (kind == "storecontent")
                    out.version_index_flags |= 0x1000;
                else if (kind == "singleinstancefiles")
                    out.version_index_flags |= 0x200;
                else if (kind == "bootcritical")
                    out.version_index_flags |= 0x20;
                else if (kind == "bootrecovery")
                    out.boot_recovery = out.boot_recovery_member = true;
                else
                    retain_unchanged(service_count);
            }
            for (auto m = xmlFirstElementChild(f); m; m = xmlNextElementSibling(m))
                for (auto in = xmlFirstElementChild(m); in; in = xmlNextElementSibling(in))
                    for (auto n = xmlFirstElementChild(in); n; n = xmlNextElementSibling(n)) {
                        const auto name = lower(attr(n, "name"));
                        if (is(n, asm3, "serviceData") &&
                            std::ranges::none_of(out.services, [&](const auto &s) { return lower(s.name) == name; }) &&
                            std::ranges::none_of(out.staged_services, [&](const auto &s) { return lower(s) == name; }))
                            out.unmodelled_services.insert(name);
                    }
            if (!understood)
                out.other_actions.insert("memberships");
            else if (staged_membership)
                record_staged(f, out);
            continue;
        }
        if (is(f, asm3, "networkComponents") && only_attrs(f, {}) && xmlChildElementCount(f) &&
            only_children(f, asm3, {"netAdapterDriver", "netAdapter", "protocolDriver", "filterDriver", "clientDriver",
                                    "serviceDriver"})) {
            // netAdapter: the virtual interfaces of Microsoft-Windows-Tunnel (Teredo, IP-HTTPS).
            // Only the unchanged declaration is supported (retained below). CSI may
            // split it into sibling sections (Microsoft-Windows-Network-Security
            // 26100.10248 amd64: WfpLwfs's upper and lower filters, then its vSwitch
            // filter); their filters add up and all of them are retained.
            if (native_arch(out.assembly.arch)) {
                if (auto protocols = read_network_protocols(f))
                    out.network_protocols.insert(out.network_protocols.end(), protocols->begin(), protocols->end());
                else if (auto filters = read_network_filters(f))
                    out.network_filters.insert(out.network_filters.end(), filters->begin(), filters->end());
                else
                    out.retained_network_components = true;
                out.inherited_xml["networkComponents"] = *installer_groups_hash(root, "networkComponents", out.assembly);
            }
            record_staged(f, out);
            continue;
        }
        if (is(f, asm3, "ContainerInstallAI") && only_attrs(f, {"name"}) && !xmlChildElementCount(f)) {
            auto name = lower(attr(f, "name"));
            if (service_name(name) && name.ends_with(".xml")) {
                out.staged_container_config = name;
                record_staged(f, out);
                continue;
            }
            if (name == "microsoftwindows.windowssandbox_cw5n1h2txyewy" &&
                lower(out.assembly.name) == "microsoft-windows-containers-disposableclientvm") {
                record_staged(f, out);
                continue;
            }
        }
        // An optional Fusion binding of a win32 assembly to its own satellite
        // resources (language "*"): activation-context data the loader reads
        // from the stored manifest. It is no CBS install edge.
        if (is(f, asm3, "dependency") && lower(out.assembly.type) == "win32" && attr(f, "optional") == "yes") {
            bool attrs = true;
            for (auto a = f->properties; a; a = a->next) {
                S n = reinterpret_cast<const char *>(a->name);
                // cmiv2:discoverable (the asm.v3 prefix of an asm.v1 manifest).
                attrs &= (!a->ns && n == "optional") || n == "discoverable";
            }
            auto dep = xmlFirstElementChild(f);
            auto id = dep ? xmlFirstElementChild(dep) : nullptr;
            if (attrs && xmlChildElementCount(f) == 1 && is(dep, asm3, "dependentAssembly") &&
                only_attrs(dep, {}) && xmlChildElementCount(dep) == 1 && is(id, asm3, "assemblyIdentity") &&
                !xmlChildElementCount(id) &&
                only_attrs(id, {"name", "version", "processorArchitecture", "language", "publicKeyToken", "type"}) &&
                attr(id, "language") == "*" && lower(attr(id, "type")) == "win32" &&
                lower(attr(id, "name")) == lower(out.assembly.name) + ".resources" &&
                attr(id, "processorArchitecture") == out.assembly.arch &&
                attr(id, "publicKeyToken") == out.assembly.token)
                continue;
        }
        // A win32 Fusion binding in an asm.v1 manifest (IsolationAutomation ->
        // IsolationAutomation.ProxyStub, language "*", only cmiv2:discoverable, which
        // the asm.v1 adaptation leaves without its namespace):
        // activation-context data the loader reads from the stored manifest.
        if (is(f, asm3, "dependency") && lower(out.assembly.type) == "win32" && f->properties &&
            !f->properties->next &&
            xmlStrEqual(f->properties->name, BAD_CAST "discoverable") && xmlChildElementCount(f) == 1) {
            auto dep = xmlFirstElementChild(f);
            auto id = dep ? xmlFirstElementChild(dep) : nullptr;
            if (is(dep, asm3, "dependentAssembly") && only_attrs(dep, {}) && xmlChildElementCount(dep) == 1 &&
                is(id, asm3, "assemblyIdentity") && !xmlChildElementCount(id) &&
                only_attrs(id, {"name", "version", "processorArchitecture", "language", "publicKeyToken", "type"}) &&
                attr(id, "language") == "*" && lower(attr(id, "type")) == "win32" &&
                attr(id, "processorArchitecture") == out.assembly.arch &&
                attr(id, "publicKeyToken") == out.assembly.token)
                continue;
        }
        if (is(f, asm3, "dependency")) {
            // offlineInstall="true" only says the edge also applies offline.
            // optional="true" marks a resource satellite that may be absent.
            // name= only labels the edge (Policy-System-Management-Automation-Dependency).
            if (!only_attrs(f, {"discoverable", "resourceType", "offlineInstall", "optional", "name"}) ||
                (xmlHasProp(f, BAD_CAST "offlineInstall") && attr(f, "offlineInstall") != "true") ||
                (xmlHasProp(f, BAD_CAST "optional") && attr(f, "optional") != "false" &&
                 (attr(f, "optional") != "true" || lower(attr(f, "resourceType")) != "resources")) ||
                !only_children(f, asm3, {"dependentAssembly"}))
                out.other_actions.insert("conditional_dependency");
            auto dep = unique(f, asm3, "dependentAssembly");
            if (!only_attrs(dep, {"dependencyType"}) || !only_children(dep, asm3, {"assemblyIdentity"}))
                out.other_actions.insert("conditional_dependency");
            auto i = unique(dep, asm3, "assemblyIdentity");
            auto kind = attr(dep, "dependencyType"), discover = attr(f, "discoverable");
            // Discoverability controls enumeration; an explicit install edge
            // still contributes to this deployment when it is not discoverable.
            need(discover.empty() || discover == "yes" || discover == "no" || discover == "true" ||
                     discover == "false",
                 "invalid component discoverability");
            CbsDependency edge{store_reference(i),
                               kind == "install",
                               kind == "prerequisite" && attr(i, "language") == "*" &&
                                   attr(f, "resourceType") == "Resources",
                               {}};
            // Also a plain prerequisite on a neutral component (IIS
            // ProcessModelLibraries -> SharedLibraries-ServerCommon): it must be
            // present, but this deployment does not own it. offlineInstall="true"
            // on such an edge (PowerShell DSCResources ->
            // DSC.CoreConfigurationProvider) only applies it offline as well.
            const auto prerequisite_language = attr(i, "language");
            if (kind == "prerequisite" &&
                ((attr(f, "offlineInstall") == "true" &&
                  (prerequisite_language == "*" || prerequisite_language == "neutral")) ||
                 (!xmlHasProp(f, BAD_CAST "offlineInstall") && prerequisite_language == "neutral")) &&
                !xmlHasProp(f, BAD_CAST "resourceType") &&
                // NETFX4CLIENTCoreComp (31bf3856ad364e35) requires
                // NetFx4-ServiceModelReg_exe, a .NET Framework component; its
                // wow64 build the x86 one.
                ((attr(i, "processorArchitecture") == out.assembly.arch &&
                  attr(i, "publicKeyToken") == out.assembly.token) ||
                 ((attr(i, "processorArchitecture") == out.assembly.arch ||
                   (attr(i, "processorArchitecture") == "x86" && out.assembly.arch == "wow64")) &&
                  attr(i, "publicKeyToken") == "b03f5f7f11d50a3a")) &&
                !xmlChildElementCount(i)) {
                // The neutral component this one requires next to it offline.
                CsiIdentity required = reference_identity(i);
                required.language = "neutral";
                edge.identity = required.store_name();
                edge.payload_prerequisite = true;
                edge.prerequisite = required;
            }
            bool winhttp_resource = attr(i, "name") == "Microsoft.Windows.WinHTTP.Resources" &&
                                    winhttp_version(out.assembly, attr(i, "version"), "6.0.");
            // Discoverability only affects enumeration of the resource family.
            if (!discover.empty() && (kind.empty() || lower(kind) == "prerequisite") &&
                lower(attr(f, "resourceType")) == "resources" && attr(i, "language") == "*" &&
                out.assembly.language == "neutral" &&
                (attr(i, "version") == out.assembly.version || winhttp_resource) &&
                // Managed satellites of a native component are msil (Microsoft.Ink.Resources).
                (attr(i, "processorArchitecture") == out.assembly.arch ||
                 (attr(i, "processorArchitecture") == "msil" &&
                  (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch))) ||
                 // A WOW component names its x86/arm satellites, stored as arm64.x86 / arm64.arm.
                 (attr(i, "processorArchitecture") == "x86" &&
                  (out.assembly.arch == "arm64.x86" || out.assembly.arch == "wow64")) ||
                 (attr(i, "processorArchitecture") == "arm" && out.assembly.arch == "arm64.arm")) &&
                attr(i, "publicKeyToken") == out.assembly.token &&
                (lower(attr(i, "name")) == lower(out.assembly.name) + ".resources" ||
                 // Assembly names may contain parentheses ("...-(MDAC)-SQLXML-Rll.Resources"),
                 // and a family may localize under its own name (TerminalServices-
                 // RemoteApplications). Such aliases are checked against the
                 // predecessor's declaration (resource_aliases).
                 [&] {
                     auto n = attr(i, "name");
                     return !n.empty() && n.size() <= 255 &&
                            n.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                                                "0123456789-._()") == S::npos;
                 }()) &&
                !xmlChildElementCount(i) &&
                only_attrs(i, {"name", "language", "processorArchitecture", "publicKeyToken", "version",
                               "versionScope", "buildType"}) &&
                (attr(i, "buildType").empty() || attr(i, "buildType") == "release")) {
                edge.localized_family = CsiIdentity{attr(i, "name"),
                                                    "*",
                                                    attr(i, "version"),
                                                    out.assembly.token,
                                                    attr(i, "processorArchitecture") == "x86" &&
                                                            (out.assembly.arch == "arm64.x86" || out.assembly.arch == "wow64")
                                                        ? S("arm64.x86")
                                                    : attr(i, "processorArchitecture") == "arm" &&
                                                            out.assembly.arch == "arm64.arm"
                                                        ? S("arm64.arm")
                                                        : attr(i, "processorArchitecture"),
                                                    attr(i, "versionScope"),
                                                    {},
                                                    {}};
                edge.resource_satellite = true;
                if (winhttp_resource ||
                    lower(attr(i, "name")) != lower(out.assembly.name) + ".resources") {
                    need(
                        out.resource_aliases.emplace(lower(attr(i, "name")), alias_hash(f, out.assembly))
                            .second,
                        "ambiguous localized resource alias");
                }
            }
            out.dependencies.push_back(std::move(edge));
            continue;
        }
        if (is(f, asm3, "migration"))
            out.migration_manifest = true;
        if (is(f, asm3, "migration") && collection_migration(f, out.assembly))
            continue;
        if (is(f, asm3, "migration") && (out.data_migration = data_migration(f, out.assembly))) {
            need(unique(root, asm3, "migration") == f, "duplicate data migration contract");
            out.inherited_migration = upgrade_migration(root);
            continue;
        }
        if (is(f, asm3, "migration") && (out.inherited_migration = upgrade_migration(root)))
            continue;
        if (is(f, asm3, "migration") && out.assembly.name == "Microsoft-Windows-ServicingStack" &&
            only_attrs(f, {"offlineApply", "scope", "settingsVersion"}) &&
            attr(f, "offlineApply") == "No" && attr(f, "scope") == "Upgrade,Data" &&
            !attr(f, "settingsVersion").empty()) {
            // migXml is deliberately in no namespace. It is an upgrade/data
            // migration script explicitly excluded from offline apply.
            bool valid = true, script = false;
            for (auto n = xmlFirstElementChild(f); n; n = xmlNextElementSibling(n)) {
                if (!n->ns && xmlStrEqual(n->name, BAD_CAST "migXml") && !script) {
                    script = true;
                    continue;
                }
                if (!is(n, asm3, "supportedComponents"))
                    valid = false;
            }
            if (valid && script)
                continue;
        }
        // Migration rules are read from the manifest by Windows Setup's
        // migration engine during an upgrade; CBS never executes them when it
        // installs a component. The signed manifest itself is stored as is.
        if (is(f, asm3, "migration"))
            continue;
        if (is(f, asm3, "imaging") && only_attrs(f, {}) && xmlChildElementCount(f) == 1 &&
            native_arch(out.assembly.arch) && out.assembly.name != "Microsoft-Windows-ServicingStack") {
            // A staged optional component does not enroll its callbacks in
            // the active generalize/specialize lists. Preserve its declaration
            // only if every module belongs to it and both lists agree.
            auto info = unique(f, asm3, "sysprepInformation", false);
            std::map<S, std::set<S>> stages;
            bool ok = info && only_attrs(info, {}) && only_children(info, asm3, {"sysprepProvider"});
            for (auto pr = xmlFirstElementChild(info); pr && ok; pr = xmlNextElementSibling(pr)) {
                auto stage = attr(pr, "stage");
                ok = only_attrs(pr, {"stage"}) && (stage == "generalize" || stage == "specialize") &&
                     !stages.contains(stage) &&
                     only_children(pr, asm3, {"sysprepOrder", "sysprepModule"});
                auto order = unique(pr, asm3, "sysprepOrder", false);
                auto value = attr(order, "order");
                unsigned ordinal = 0;
                if (!order || !only_attrs(order, {"order"}) || xmlChildElementCount(order) ||
                    !value.starts_with("0x")) {
                    ok = false;
                    break;
                }
                auto [end, ec] =
                    std::from_chars(value.data() + 2, value.data() + value.size(), ordinal, 16);
                if (ec != std::errc{} || end != value.data() + value.size() || !ordinal) {
                    ok = false;
                    break;
                }
                auto &modules = stages[stage];
                for (auto n = xmlFirstElementChild(pr); n && ok; n = xmlNextElementSibling(n)) {
                    if (n == order)
                        continue;
                    constexpr std::string_view sys = "$(runtime.system32)\\";
                    auto module = lower(attr(n, "moduleName")), kind = attr(n, "moduleType");
                    ok = only_attrs(n, {"methodName", "moduleName", "moduleType"}) &&
                         !xmlChildElementCount(n) && service_name(attr(n, "methodName")) &&
                         module.starts_with(sys) && module.ends_with(".dll") &&
                         service_name(module.substr(sys.size())) &&
                         (kind.empty() || kind == "offline" || kind == "online");
                    if (ok)
                        modules.insert(module.substr(sys.size()));
                }
                if (modules.empty())
                    ok = false;
            }
            if (ok && !stages.empty()) {
                record_staged(f, out);
                out.staged_sysprep = std::move(stages);
                continue;
            }
        }
        if (is(f, asm3, "imaging") && out.assembly.name == "Microsoft-Windows-ServicingStack" &&
            only_attrs(f, {}) && only_children(f, asm3, {"sysprepInformation"})) {
            auto info = unique(f, asm3, "sysprepInformation", false);
            auto pr = unique(info, asm3, "sysprepProvider", false);
            auto order = unique(pr, asm3, "sysprepOrder", false),
                 actions = unique(pr, asm3, "registryActions", false);
            auto del = unique(actions, asm3, "deleteValue", false);
            if (info && pr && order && actions && del && only_attrs(info, {}) &&
                xmlChildElementCount(info) == 1 && only_attrs(pr, {"stage"}) &&
                attr(pr, "stage") == "specialize" && xmlChildElementCount(pr) == 2 &&
                only_attrs(order, {"order"}) && attr(order, "order") == "0x1c00" &&
                !xmlChildElementCount(order) && only_attrs(actions, {}) &&
                xmlChildElementCount(actions) == 1 && only_attrs(del, {"name", "path"}) &&
                !xmlChildElementCount(del) && attr(del, "name") == "DecompressOverride" &&
                attr(del, "path") ==
                    "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SideBySide") {
                out.specialize_policy = true;
                continue;
            }
        }
        if (is(f, asm3, "directories")) {
            bool deferred = false;
            bool inherited = false;
            for (auto d = f->children; d; d = d->next) {
                if (d->type != XML_ELEMENT_NODE)
                    continue;
                auto ownership = lower(attr(d, "owner"));
                // An unqualified MSIL directory outside Program Files is only
                // supported for a staged assembly. Program Files directories
                // (PSReadLine's module tree) resolve in the native view like any
                // other component's, and are applied only when it is live.
                if (out.assembly.arch == "msil" && !xmlHasProp(d, BAD_CAST "owner") &&
                    !lower(attr(d, "destinationPath")).starts_with("$(runtime.programfiles)\\") &&
                    is(d, asm3, "directory") && only_attrs(d, {"destinationPath"}) &&
                    !attr(d, "destinationPath").empty() &&
                    only_children(d, asm3, {"securityDescriptor"})) {
                    deferred = true;
                    {
                        auto sd = xmlFirstElementChild(d);
                        out.deferred_directories.emplace_back(attr(d, "destinationPath"),
                                                              sd ? attr(sd, "name") : S{});
                    }
                    continue;
                }
                unsigned attributes = 0;
                if (xmlHasProp(d, BAD_CAST "attributes")) {
                    auto policy = attr(d, "attributes");
                    size_t start = 0;
                    while (start <= policy.size()) {
                        auto end = policy.find(' ', start);
                        auto word = policy.substr(start, end - start);
                        unsigned bit = word == "readOnly"            ? 1
                                       : word == "hidden"            ? 2
                                       : word == "system"            ? 4
                                       : word == "notContentIndexed" ? 0x2000
                                                                     : 0;
                        if (!bit || (attributes & bit)) {
                            attributes = UINT32_MAX;
                            break;
                        }
                        attributes |= bit;
                        if (end == S::npos)
                            break;
                        start = end + 1;
                    }
                }
                bool implicit = !xmlHasProp(d, BAD_CAST "owner") &&
                                only_attrs(d, {"destinationPath", "attributes"}) &&
                                xmlChildElementCount(d) <= 1 &&
                                (!xmlChildElementCount(d) ||
                                 is(xmlFirstElementChild(d), asm3, "securityDescriptor"));
                if (!is(d, asm3, "directory") || attributes == UINT32_MAX ||
                    !only_attrs(d, {"owner", "destinationPath", "compression", "attributes"}) ||
                    (xmlHasProp(d, BAD_CAST "compression") && attr(d, "compression") != "none") ||
                    (ownership != "true" && ownership != "false" && !implicit) ||
                    attr(d, "destinationPath").empty()) {
                    out.other_actions.insert("directory_action");
                    continue;
                }
                auto security = unique(d, asm3, "securityDescriptor", false);
                // Legacy WRP protection behaviour of the directory (see files).
                auto protection = unique(d, asm3, "systemProtection", false);
                if (protection && (!only_attrs(protection, {"behavior"}) || xmlChildElementCount(protection))) {
                    out.other_actions.insert("directory_action");
                    continue;
                }
                if (xmlChildElementCount(d) != (security ? 1U : 0U) + (protection ? 1U : 0U) ||
                    (security && (!only_attrs(security, {"name"}) || xmlChildElementCount(security) ||
                                  attr(security, "name").empty()))) {
                    out.other_actions.insert("directory_action");
                    continue;
                }
                if (attr(d, "compression") == "none")
                    out.uncompressed_directories.insert(attr(d, "destinationPath"));
                if (attributes)
                    out.directory_attributes.emplace(attr(d, "destinationPath"), attributes);
                if (implicit)
                    inherited = true;
                if (ownership == "false" || implicit)
                    out.borrowed_directories.insert(attr(d, "destinationPath"));
                need(out.directories.emplace(attr(d, "destinationPath"), attr(security, "name")).second,
                     "duplicate component directory declaration");
            }
            if (deferred)
                record_staged(f, out);
            if (inherited)
                out.inherited_directories = directory_contract(root);
            continue;
        }
        if (is(f, asm3, "registryKeys")) {
            bool staged_mutable = false;
            if (!only_attrs(f, {}))
                out.other_actions.insert("registry_group_attributes");
            for (auto k = f->children; k; k = k->next) {
                if (k->type != XML_ELEMENT_NODE)
                    continue;
                if (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch)) {
                    auto profile = empty_profile_key(k);
                    if (!profile.empty()) {
                        need(out.retained_profile_keys.insert(profile).second,
                             "duplicate per-user template key");
                        continue;
                    }
                }
                if (is(k, asm3, "registryKey") && only_attrs(k, {"keyName"}) && !xmlChildElementCount(k)) {
                    auto path = lower(attr(k, "keyName"));
                    if (path.ends_with('\\'))
                        path.pop_back();
                    if (path == "hkey_local_machine\\software") {
                        out.requires_software_hive = true;
                        continue;
                    }
                    if (path == "hkey_local_machine\\system" ||
                        path == "hkey_local_machine\\system\\currentcontrolset") {
                        out.requires_control_set = true;
                        continue;
                    }
                }
                // mapDesiredAccessToMaxAllowedAccess="False" restates the default.
                bool disable_recurse =
                    only_attrs(k, {"keyName", "perUserVirtualization", "mapDesiredAccessToMaxAllowedAccess"}) &&
                    (!xmlHasProp(k, BAD_CAST "mapDesiredAccessToMaxAllowedAccess") ||
                     lower(attr(k, "mapDesiredAccessToMaxAllowedAccess")) == "false") &&
                    attr(k, "perUserVirtualization") == "DisableRecurse" &&
                    // SYSTEM\CurrentControlSet\Policies carries the flags too (base, reference).
                    (lower(attr(k, "keyName")).starts_with("hkey_local_machine\\software\\") ||
                     lower(attr(k, "keyName")).starts_with("hkey_local_machine\\system\\"));
                // An owned key (`owner="true"`, CSI's default): optional single
                // <securityDescriptor> (in any child position) plus <registryValue>s.
                // SAM keys still require an existing owner on disk; HKLM/HKCR keys
                // create normally with their declared security descriptor (e.g.
                // AppUpdateCSP in KB5143899).
                const auto folded_key = lower(attr(k, "keyName"));
                bool owned = only_attrs(k, {"keyName", "owner"}) && attr(k, "owner") == "true" &&
                             (folded_key.starts_with("hkey_local_machine\\") ||
                              folded_key.starts_with("hkey_classes_root\\")) &&
                             xmlChildElementCount(k) >= 1;
                if (owned) {
                    size_t sd_count = 0;
                    for (auto c = xmlFirstElementChild(k); c; c = xmlNextElementSibling(c)) {
                        if (is(c, asm3, "securityDescriptor"))
                            ++sd_count;
                        else if (!is(c, asm3, "registryValue"))
                            owned = false;
                    }
                    owned = owned && sd_count <= 1;
                }
                const bool owned_sam = owned && folded_key.starts_with("hkey_local_machine\\sam\\");
                const bool shared_order =
                    only_attrs(k, {"keyName", "owner"}) && attr(k, "owner") == "false" &&
                    lower(attr(k, "keyName")) ==
                        "hkey_local_"
                        "machine\\system\\currentcontrolset\\control\\serviceprovider\\order" &&
                    xmlChildElementCount(k) > 0 && only_children(k, asm3, {"registryValue"});
                // Non-recursive "Disable": the key itself must already carry
                // REG_KEY_DONT_VIRTUALIZE (checked against the target hive).
                const bool disable_virtualization =
                    only_attrs(k, {"keyName", "perUserVirtualization"}) &&
                    attr(k, "perUserVirtualization") == "Disable" &&
                    lower(attr(k, "keyName")).starts_with("hkey_local_machine\\software\\");
                // A shared key the component writes values into without taking
                // ownership: no security of its own, otherwise an ordinary key.
                const bool shared_values =
                    !shared_order && only_attrs(k, {"keyName", "owner"}) && attr(k, "owner") == "false" &&
                    xmlChildElementCount(k) > 0 && only_children(k, asm3, {"registryValue"});
                if (!is(k, asm3, "registryKey") ||
                    (!only_attrs(k, {"keyName"}) && !disable_recurse && !owned && !shared_order &&
                     !disable_virtualization && !shared_values)) {
                    out.other_actions.insert("registry_key_policy");
                    continue;
                }
                RegistryKeyAction action{attr(k, "keyName"), {}};
                if (lower(action.name) ==
                    "hkey_local_machine\\system\\currentcontrolset\\control\\lsa") {
                    for (auto v = xmlFirstElementChild(k); v; v = xmlNextElementSibling(v))
                        if (is(v, asm3, "registryValue") &&
                            lower(attr(v, "name")) == "authentication packages" &&
                            attr(v, "valueType") == "REG_MULTI_SZ")
                            out.inherited_xml["registryKeys"] = alias_hash(f, out.assembly);
                }
                if (owned_sam || shared_order) {
                    action.require_existing_owner = true;
                    action.shared_provider_order = shared_order;
                    out.inherited_xml["registryKeys"] = alias_hash(f, out.assembly);
                }
                action.disable_recurse = disable_recurse;
                action.disable_virtualization = disable_virtualization;
                for (auto v = k->children; v; v = v->next) {
                    if (v->type != XML_ELEMENT_NODE)
                        continue;
                    // Overridable describes a provider policy without a value
                    // to materialize. Retain its declaration without inventing one.
                    if (is(v, asm3, "overridable") && only_attrs(v, {"name", "scope", "type"}) &&
                        !xmlFirstElementChild(v) && !attr(v, "name").empty() &&
                        attr(v, "scope") == "Microsoft" &&
                        registry_override_type(attr(v, "type")).has_value()) {
                        // A schema declaration with no value must not
                        // replace the existing machine setting.
                        const bool stack =
                            out.assembly.name == "Microsoft-Windows-ServicingStack" &&
                            attr(v, "name") == "DisableKernelTransactions" &&
                            attr(v, "type") == "REG_DWORD" &&
                            lower(action.name) ==
                                "hkey_local_"
                                "machine\\software\\microsoft\\windows\\currentversion\\sidebyside";
                        // No default is declared here. For other components
                        // require an actual compiled WCM binding for this name.
                        // A per-user key's override (OneDriveSetup in HKCU\...\Run) binds no
                        // machine setting; the profile template keeps its value.
                        if (!stack && !user_template_key(action.name))
                            out.registry_policies.push_back(
                                {action.name, attr(v, "name"), attr(v, "type")});
                        continue;
                    }
                    if (is(v, asm3, "securityDescriptor") &&
                        (only_attrs(v, {"name"}) ||
                         (only_attrs(v, {"name", "offline"}) && attr(v, "offline") == "true")) &&
                        !xmlFirstElementChild(v) && action.security.empty()) {
                        action.security = attr(v, "name");
                        action.retain_offline_dacl = xmlHasProp(v, BAD_CAST "offline") != nullptr;
                        need(!action.security.empty(), "unnamed registry security descriptor");
                        continue;
                    }
                    // Legacy WRP marker: this key is not resource-protected and
                    // keeps default virtualization. Nothing is stored offline.
                    if (is(v, asm3, "systemProtection") &&
                        only_attrs(v, {"behavior", "perUserVirtualization"}) && !xmlFirstElementChild(v) &&
                        attr(v, "behavior") == "notProtected" &&
                        (!xmlHasProp(v, BAD_CAST "perUserVirtualization") ||
                         attr(v, "perUserVirtualization") == "Default"))
                        continue;
                    // IEDownlevelValue (Internet Settings zones) is a hint for
                    // down-level IE; the image stores value= ("Computer").
                    bool mutable_default = is(v, asm3, "registryValue") &&
                                           attr(v, "mutable") == "true" &&
                                           only_attrs(v, {"name", "value", "valueType", "mutable"});
                    // A value's WRP marker (the language pack's MUI\UILanguages\<lang>
                    // values: readOnlyFailWrites) stores nothing offline; the DISM
                    // reference has the plain values.
                    auto value_protection = [](xmlNode *v) {
                        auto p = xmlFirstElementChild(v);
                        return p && !xmlNextElementSibling(p) && is(p, asm3, "systemProtection") &&
                               !xmlFirstElementChild(p) &&
                               only_attrs(p, {"behavior", "noJournaling", "noPerUserVirtualization"}) &&
                               attr(p, "behavior") == "readOnlyFailWrites" && attr(p, "noJournaling") == "false" &&
                               attr(p, "noPerUserVirtualization") == "false";
                    };
                    if (!is(v, asm3, "registryValue") ||
                        (!mutable_default &&
                         !only_attrs(v, {"name", "value", "valueType", "operationHint", "IEDownlevelValue"})) ||
                        (xmlFirstElementChild(v) && !value_protection(v)) || !xmlHasProp(v, BAD_CAST "value")) {
                        out.other_actions.insert("registry_key_security_or_operation");
                        continue;
                    }
                    // A REG_MULTI_SZ whose only item is the empty string ("")
                    // is not stored: the Microsoft-serviced 1742 image has no
                    // RasMan\Parameters\CustomDLL although rasmanservice declares it.
                    if (attr(v, "valueType") == "REG_MULTI_SZ" && attr(v, "value") == "\"\"" &&
                        attr(v, "operationHint").empty() && !mutable_default)
                        continue;
                    staged_mutable |= mutable_default;
                    action.entries.push_back({attr(v, "name"), attr(v, "valueType"), attr(v, "value"),
                                              attr(v, "operationHint"), mutable_default});
                }
                // HKCU\Software\Microsoft is not redirected for x86 code on ARM64:
                // a WOW component declares the same user template keys. A native
                // AMD64 one is checked against the template the same way
                // (Microsoft-OneCore-SecurityModel-Capabilities 2454, re-registered
                // by KB5143899: HKCU\Software\Microsoft\TabletTip\1.7 with an
                // owner/group descriptor).
                if ((native_arch(out.assembly.arch) || wow_arch(out.assembly.arch) ||
                     out.assembly.arch == "amd64") &&
                    user_template_key(action.name) &&
                    only_attrs(k, {"keyName"}) && !action.disable_recurse &&
                    !action.require_existing_owner && !action.retain_offline_dacl &&
                    std::all_of(action.entries.begin(), action.entries.end(), [](const auto &e) {
                        // A string may name a runtime path (AppEvents DispFileName
                        // "@$(runtime.system32)\..."); it is compared expanded.
                        return e.hint.empty() &&
                               (e.value.find("$(") == S::npos || e.type == "REG_SZ" || e.type == "REG_EXPAND_SZ") &&
                               (e.type == "REG_SZ" || e.type == "REG_EXPAND_SZ" || e.type == "REG_BINARY" ||
                                e.type == "REG_DWORD");
                    })) {
                    need(
                        out.profile_declarations.emplace(lower(action.name), alias_hash(k, out.assembly))
                            .second,
                        "duplicate profile registry declaration");
                    if (!action.security.empty())
                        out.inherited_xml["trustInfo"] =
                            trust_hash(unique(root, asm3, "trustInfo"), out.assembly);
                    out.profile_actions.push_back(std::move(action));
                } else
                    out.registry.push_back(std::move(action));
            }
            if (staged_mutable) {
                out.inherited_xml["registryKeys"] = alias_hash(f, out.assembly);
                record_staged(f, out);
            }
            continue;
        }
        if (is(f, asm3, "Transforms") && read_transform(f, out.transform_versions))
            continue;
        // Offline, AppX registration of an inbox app is its versioned
        // InboxApplications entry (registryKeys); AppX registers the package
        // from that list at logon. The factory image has no AppX repository.
        if (is(f, asm3, "appxRegistration") && only_attrs(f, {}) && !xmlChildElementCount(f) &&
            native_arch(out.assembly.arch)) {
            auto keys = inbox_keys(root);
            if (!keys.empty() && keys.size() <= 64 &&
                std::all_of(keys.begin(), keys.end(), [&](const auto &k) {
                    return inbox_package_family(k.first, out.assembly.version).has_value() ||
                           (keys.size() == 1 && inbox_own_family(k.first).has_value());
                })) {
                out.appx_inbox = true;
                continue;
            }
        }
        // An application compatibility section (supportedOS GUIDs, as in an
        // application manifest) is read by the loader, not by an installer.
        if (f->ns && xmlStrEqual(f->ns->href, BAD_CAST "urn:schemas-microsoft-com:compatibility.v1") &&
            xmlStrEqual(f->name, BAD_CAST "compatibility") && !f->properties) {
            bool ok = xmlChildElementCount(f) == 1;
            auto app = xmlFirstElementChild(f);
            ok = ok && xmlStrEqual(app->name, BAD_CAST "application") && !app->properties &&
                 app->ns == f->ns && xmlChildElementCount(app) <= 16;
            for (auto os = ok ? xmlFirstElementChild(app) : nullptr; ok && os; os = xmlNextElementSibling(os)) {
                std::array<uint8_t, 16> g{};
                ok = os->ns == f->ns && xmlStrEqual(os->name, BAD_CAST "supportedOS") &&
                     only_attrs(os, {"Id"}) && !xmlChildElementCount(os) &&
                     parse_windows_guid(attr(os, "Id"), g);
            }
            if (ok)
                continue;
        }
        // Licensing: the component projects its XrML licenses into
        // spp\tokens. Neither the factory nor the base image has a token
        // store (spp\store\2.0\tokens.dat); sppsvc builds it from the
        // projected licenses on first start, so nothing else is installed.
        if (f->ns && xmlStrEqual(f->ns->href, BAD_CAST "urn:schemas-microsoft-com:spp:installer") &&
            xmlStrEqual(f->name, BAD_CAST "sppInstaller") && !f->properties && !xmlChildElementCount(f)) {
            bool licenses = false;
            for (auto n = xmlFirstElementChild(root); n; n = xmlNextElementSibling(n))
                licenses |= is(n, asm3, "file") &&
                            lower(attr(n, "destinationPath")).starts_with("$(runtime.system32)\\spp\\tokens\\") &&
                            lower(attr(n, "name")).ends_with(".xrm-ms");
            if (licenses)
                continue;
        }
        // Fusion activation-context flag; nothing is registered for it.
        // (WinHTTP.Resources declares it without a win32 type.)
        if (is(f, asm3, "noInheritable") &&
            only_attrs(f, {}) && !xmlChildElementCount(f))
            continue;
        if (is(f, asm3, "deconstructionTool") && out.assembly.type == "dualModeDriver" &&
            only_attrs(f, {"version"}) && attr(f, "version") == "10.0.0.0" && !xmlChildElementCount(f))
            continue;
        if (is(f, asm3, "deployment") && (xmlChildElementCount(f) || !only_attrs(f, {})))
            out.other_actions.insert("deployment_policy");
        if (!is(f, asm3, "file")) {
            if (is(f, asm3, "SecureBoot") && only_attrs(f, {"UpdateType"}) && !xmlChildElementCount(f) &&
                !attr(f, "UpdateType").empty() && unique(root, asm3, "SecureBoot") == f &&
                (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch) ||
                 // x64 too: isolatedusermode-policy 10248 under KB5143899; DISM's
                 // SYSTEM has AvailableUpdates 0x402 before and after.
                 out.assembly.arch == "amd64")) {
                out.secure_boot = true;
                continue;
            }
            // Declarative installers whose whole input is the declaration: an
            // update that carries the registered predecessor's identical
            // declaration (same_inherited_xml) needs no new installer run.
            static const std::set<S> declarative{"application", "feature",           "SetupMpdwAI",
                                                 "HTTPAI",            "languageCategory",
                                                 "satelliteCategory",
                                                 // An empty element; its installer stamps HKLM\Software\Microsoft\Internet
                                                 // Explorer\Migration "IE Installed Date"; base and reference differ.
                                                 "SetIEInstalledDateAI",
                                                 // An empty marker (PolicyDefinition-Start: PolicyManager defaults).
                                                 "containsSettings",
                                                 // A display-only category (Branding-Base-Client: "Base Branding Resources").
                                                 "categoryDefinitions"};
            const S tag = reinterpret_cast<const char *>(f->name);
            if (declarative.contains(tag) && is(f, asm3, tag.c_str()) &&
                (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch) || out.assembly.arch == "wow64") &&
                unique(root, asm3, tag.c_str()) == f) {
                if (tag == "feature" && only_attrs(f, {}) && !xmlChildElementCount(f) &&
                    unique(root, asm3, "deployment", false) != nullptr) {
                    bool blank = true;
                    for (auto ch = f->children; ch; ch = ch->next)
                        if (ch->type != XML_COMMENT_NODE &&
                            !(ch->type == XML_TEXT_NODE && xmlIsBlankNode(ch))) {
                            blank = false;
                            break;
                        }
                    if (blank)
                        out.empty_feature = true;
                }
                out.inherited_xml[tag] = alias_hash(f, out.assembly);
                continue;
            }
            // An empty <application/> marker installs nothing itself: the app's
            // shortcut is a file and its InboxApp value a registry key of the
            // same manifest (ProblemStepsRecorder 26100.7920 amd64).
            if (tag == "application" && is(f, asm3, "application") && only_attrs(f, {}) &&
                !xmlChildElementCount(f) && unique(root, asm3, "application") == f)
                continue;
            // The CLR image version of a .NET Framework assembly (NetFx4 satellites:
            // imageVersion v4.0.30319; WPF 3.0: v2.0.50727): read by the loader,
            // nothing installs it.
            const bool clr_image_version = is(f, asm2, "runtime") && only_attrs(f, {"imageVersion"}) &&
                                           !xmlChildElementCount(f) && !f->children &&
                                           (attr(f, "imageVersion") == "v4.0.30319" ||
                                            attr(f, "imageVersion") == "v2.0.50727");
            if (!is(f, asm3, "assemblyIdentity") && !is(f, asm3, "deployment") &&
                !is(f, asm3, "localization") && !is(f, asm3, "trustInfo") && !clr_image_version)
                out.other_actions.insert(tag);
            continue;
        }
        // A writable system file: CSI keeps the signed template in the store
        // and a separate working copy at the destination (never a hardlink).
        auto plain_leaf = [](const S &s) {
            return !s.empty() && s.size() <= 255 && s != "." && s != ".." && !s.ends_with('.') &&
                   !s.ends_with(' ') && s.find_first_of("\\/:*?\"<>|") == S::npos &&
                   std::all_of(s.begin(), s.end(), [](unsigned char c) { return c >= 32 && c < 127; });
        };
        const bool system_data = attr(f, "writeableType") == "systemData" &&
                                 !xmlHasProp(f, BAD_CAST "compress") &&
                                 (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch) ||
                                  out.assembly.arch == "amd64" || // a ja-JP Perflib 0411 template
                                  out.assembly.arch == "wow64" || // PowerShell PSGet resources (ja-JP)
                                  out.assembly.arch == "x86" || // vulkan-loader 7705 (WOW64 package)
                                  out.assembly.arch == "msil") &&
                                 !attr(f, "destinationPath").empty() &&
                                 // .NET's dfsvc keeps a second dfsvc.exe.config under GAC\ in its store.
                                 plain_leaf(attr(f, "name").starts_with("GAC\\") ? attr(f, "name").substr(4)
                                                                                 : attr(f, "name")) &&
                                 only_attrs(f, {"name", "destinationPath", "sourceName", "sourcePath",
                                                "importPath", "writeableType", "attributes", "destinationName",
                                                "hash", "hashalg"}) &&
                                 // A working copy under another name (MSDTC.BIN as MSDTC.LOG).
                                 (!xmlHasProp(f, BAD_CAST "destinationName") || plain_leaf(attr(f, "destinationName")));
        // A .NET Framework file has a SHA-1 (hash, hashalg) besides the SHA-256 its
        // payload is checked against. The arm64 build of a file whose directory is
        // shared is stored as ARM64_CasPol.exe and projected as CasPol.exe.
        const bool renamed = xmlHasProp(f, BAD_CAST "destinationName");
        if ((!system_data && !only_attrs(f, {"name", "destinationPath", "sourceName", "sourcePath", "importPath",
                                             "compress", "attributes", "destinationName", "hash", "hashalg"})) ||
            (!attr(f, "compress").empty() && attr(f, "compress") != "false") ||
            (xmlHasProp(f, BAD_CAST "hashalg") && attr(f, "hashalg") != "SHA1") ||
            (renamed && (!plain_leaf(attr(f, "destinationName")) || attr(f, "destinationPath").empty() ||
                         attr(f, "name").find_first_of("\\/") != S::npos)))
            out.other_actions.insert("file_attributes");
        ComponentFile file;
        S gac_version; // managedversion of a .NET 4 GAC installation
        S gac_culture; // managedculture of a satellite (resources) assembly in the GAC
        S gac_name; // the GAC directory name a native module declares (clrarch arm64)
        bool gac_native = false; // a native component's arm64 module (GAC_Arm64)
        bool gac_msil = false; // a native component's msil module (GAC_MSIL)
        bool gac_amd64 = false; // a native component's x64 module (GAC_64)
        S legacy_gac_version;  // managedversion of a CLR 2 GAC installation
        bool legacy_gac_amd64 = false; // its x64 module (GAC_64)
        S gac_assembly;                // its name in gac_assemblies
        S linked_gac;          // a fileCopy="false" satellite's GAC_MSIL link (lowercase)
        if (xmlHasProp(f, BAD_CAST "attributes")) {
            const S flags = attr(f, "attributes");
            size_t pos = 0;
            for (;;) {
                auto sep = flags.find(' ', pos);
                auto item = flags.substr(pos, sep == S::npos ? sep : sep - pos);
                uint32_t bit = item == "readOnly" ? 1 : item == "hidden" ? 2 : item == "system" ? 4 : 0;
                if (!bit || (file.dos_attributes & bit)) {
                    out.other_actions.insert("file_attributes");
                    break;
                }
                file.dos_attributes |= bit;
                if (sep == S::npos)
                    break;
                pos = sep + 1;
            }
        }
        bool deferred_clr = staged_clr_file(f, out);
        for (auto child = f->children; child; child = child->next) {
            // Perflib base counter template marker; checked with the mutable
            // template metadata below.
            if (is(child, asm3, "lodctrDat") && attr(f, "writeableType") == "systemData")
                continue;
            if (is(child, asm3, "lodctr") && only_attrs(child, {}) && !xmlChildElementCount(child) &&
                native_arch(out.assembly.arch) && out.classic_counter_inis.size() < 8) {
                auto leaf = lower(attr(f, "name")), dest = lower(attr(f, "destinationPath"));
                if (service_name(leaf) && leaf.ends_with(".ini") &&
                    dest.starts_with("$(runtime.inf)\\") && dest.ends_with("\\0000\\")) {
                    need(out.classic_counter_inis.emplace(leaf, alias_hash(f, out.assembly)).second,
                         "duplicate classic counter INI");
                    continue;
                }
            }
            // A localized counter text INI ($(runtime.inf)\<service>\<lcid>\).
            if (is(child, asm3, "lodctr") && only_attrs(child, {}) && !xmlChildElementCount(child) &&
                (native_arch(out.assembly.arch) || out.assembly.arch == "amd64") &&
                out.assembly.language != "neutral" && out.retained_counter_inis.size() < 32) {
                auto leaf = lower(attr(f, "name")), dest = lower(attr(f, "destinationPath"));
                constexpr std::string_view inf = "$(runtime.inf)\\";
                auto rest = dest.starts_with(inf) ? dest.substr(inf.size()) : S();
                auto slash = rest.find('\\');
                auto lcid = slash == S::npos ? S() : rest.substr(slash + 1);
                // The counter set's directory: a service name, or a .NET one
                // (".NET Data Provider for SqlServer", "SMSvcHost 4.0.0.0").
                auto counter_dir = [](const S &d) {
                    return !d.empty() && d.size() <= 128 && d != "." && d != ".." && !d.ends_with(' ') &&
                           !d.ends_with('.') && !d.starts_with(' ') &&
                           d.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789 ._-") == S::npos;
                };
                if (service_name(leaf) && leaf.ends_with(".ini") && slash != S::npos &&
                    counter_dir(rest.substr(0, slash)) && lcid.size() == 5 && lcid.back() == '\\' &&
                    lcid.find_first_not_of("0123456789abcdef") == 4 && lcid.substr(0, 4) != "0000") {
                    out.retained_counter_inis.emplace_back(dest, leaf);
                    continue;
                }
            }
            if (is(child, cmf_ns, "resfile") &&
                out.mui_cache && out.mui_cache->files.contains(lower(attr(f, "name"))))
                continue;
            // The serialized file dependency list is not an installer: it is empty,
            // or names assemblies the file's installer runs after (OfflineFiles.mof:
            // WMI-Feature-Core and WMI-Mof) to order the work.
            auto ordering_only = [&] {
                for (auto d = xmlFirstElementChild(child); d; d = xmlNextElementSibling(d)) {
                    auto id = xmlFirstElementChild(d);
                    if (!is(d, asm3, "dependentAssembly") || !only_attrs(d, {}) || xmlChildElementCount(d) != 1 ||
                        !is(id, asm3, "assemblyIdentity") || xmlChildElementCount(id))
                        return false;
                }
                return true;
            };
            if (is(child, asm3, "dependencies") && only_attrs(child, {}) && (!child->children || ordering_only()))
                continue;
            // A .NET 4 GAC member of an msil component is also projected into
            // the GAC below (a live install); NGEN stays deferred.
            // So is a native module's (NapCrypt 9278: System32 and GAC_Arm64 share one file).
            const bool projected_gac = is(child, asm3, "gac") &&
                                       (out.assembly.arch == "msil" ||
                                        ((native_arch(out.assembly.arch) || wow_arch(out.assembly.arch)) &&
                                         lower(attr(f, "name")).ends_with(".dll") &&
                                         attr(f, "name").find('\\') == S::npos &&
                                         service_name(lower(attr(f, "name"))))) &&
                                       only_attrs(child, {"clrversion", "managedversion"}) &&
                                       attr(child, "clrversion") == "4.0" &&
                                       lower(out.assembly.language) == "neutral";
            if (deferred_clr && (is(child, asm3, "ngen") || (is(child, asm3, "gac") && !projected_gac)))
                continue;
            if (child->type != XML_ELEMENT_NODE || is(child, asm2, "hash") ||
                is(child, asm3, "securityDescriptor"))
                continue;
            if (is(child, asm3, "link") && only_attrs(child, {"destination"}) &&
                !xmlChildElementCount(child)) {
                auto path = attr(child, "destination");
                need(!path.empty() && !path.ends_with('/') && !path.ends_with('\\') &&
                         file.links.size() < 128,
                     "invalid component hardlink declaration");
                file.links.push_back(std::move(path));
                continue;
            }
            // A descriptor that only waives page hashes, or names the signing Appx
            // package family (UserExperience-AOT: MicrosoftWindows.Client.CBS), adds
            // no catalog requirement; the manifest digest still binds the file.
            if (is(child, asm3, "signatureInfo") && only_attrs(child, {}) && xmlChildElementCount(child) == 1) {
                auto desc = xmlFirstElementChild(child);
                const auto family = attr(desc, "PackageFamilyName");
                if (is(desc, asm3, "signatureDescriptor") && !desc->children &&
                    ((only_attrs(desc, {"pageHash"}) && attr(desc, "pageHash") == "false") ||
                     (only_attrs(desc, {"PackageFamilyName"}) && family.size() <= 128 &&
                      family.find('_') != S::npos &&
                      family.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") ==
                          S::npos)))
                    continue;
            }
            if (is(child, asm3, "signatureInfo") && only_attrs(child, {}) &&
                xmlChildElementCount(child) == 2) {
                // Some manifests express pageHash and PETrust as two
                // descriptors. Both requirements apply to the same PE.
                bool pages = false, image = false, valid = true;
                for (auto desc = xmlFirstElementChild(child); desc; desc = xmlNextElementSibling(desc)) {
                    if (!is(desc, asm3, "signatureDescriptor") || desc->children)
                        valid = false;
                    else if (!pages && only_attrs(desc, {"pageHash"}) && attr(desc,"pageHash")=="true")
                        pages = true;
                    else if (!image && only_attrs(desc, {"PETrust"}) && attr(desc,"PETrust")=="true")
                        image = true;
                    else
                        valid = false;
                }
                if (valid && pages && image && unique(f, asm3, "signatureInfo") == child) {
                    file.pe_trust = PeCatalogTrust::image_and_pages;
                    continue;
                }
            }
            if (is(child, asm3, "signatureInfo") && only_attrs(child, {}) &&
                xmlChildElementCount(child) == 1) {
                auto desc = xmlFirstElementChild(child);
                const auto trust = attr(desc, "PETrust"), pages = attr(desc, "pageHash");
                const bool drm = xmlHasProp(desc, BAD_CAST "DRMLevel");
                if (is(desc, asm3, "signatureDescriptor") &&
                    only_attrs(desc, {"PETrust", "pageHash", "DRMLevel"}) && !desc->children &&
                    (!xmlHasProp(desc, BAD_CAST "PETrust") || trust == "true") &&
                    (!xmlHasProp(desc, BAD_CAST "pageHash") || pages == "true") &&
                    (trust == "true" || pages == "true" || drm)) {
                    need(file.pe_trust == PeCatalogTrust::none, "duplicate PE trust declaration");
                    if (drm) {
                        auto s = attr(desc, "DRMLevel");
                        uint32_t level = 0;
                        auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), level);
                        need(ec == std::errc{} && p == s.data() + s.size() && s == std::to_string(level),
                             "invalid signed PE DRM level");
                        file.drm_level = level;
                    }
                    file.pe_trust =
                        pages == "true" ? PeCatalogTrust::image_and_pages : PeCatalogTrust::image;
                    continue;
                }
            }
            // Side-by-side (Fusion) activation data: the loader reads it from
            // the stored manifest when it builds an activation context.
            // Installing the assembly registers nothing for it.
            const bool fusion_activation =
                lower(out.assembly.type) == "win32" && child->ns &&
                (xmlStrEqual(child->ns->href, BAD_CAST "urn:schemas-microsoft-com:asm.v1") ||
                 xmlStrEqual(child->ns->href, BAD_CAST asm3)) &&
                (xmlStrEqual(child->name, BAD_CAST "windowClass") ||
                 xmlStrEqual(child->name, BAD_CAST "comClass") ||
                 xmlStrEqual(child->name, BAD_CAST "typelib") ||
                 // IsolationAutomation.ProxyStub's sxsoaps.dll (IActCtx)
                 xmlStrEqual(child->name, BAD_CAST "comInterfaceProxyStub"));
            if (fusion_activation)
                continue;
            // Legacy WRP protection behaviour. Offline, the file's protection
            // is its declared security descriptor, applied on projection.
            if (is(child, asm3, "systemProtection") && only_attrs(child, {"behavior", "perUserVirtualization"}) &&
                !xmlChildElementCount(child))
                continue;
            // .NET 4 GAC installation projects the assembly into the GAC
            // directory (set below). NGEN only queues native image generation,
            // which the .NET optimization service performs after boot; stale
            // native images are ignored by the runtime meanwhile.
            // A native component can install a managed module with clrarch
            // "msil" (Microsoft.ConfigCI.Commands); it lands in GAC_MSIL.
            const bool msil_module = is(child, asm3, "gac") && attr(child, "clrarch") == "msil" &&
                                     (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch));
            if (is(child, asm3, "gac") && attr(child, "clrversion") == "2.0")
                out.clr2_gac = true;
            // A CLR 2 GAC member of a native component (Microsoft.Ink: no
            // clrversion): \Windows\assembly\GAC_Arm64\<name>\<ver>__<token>\.
            // (GAC_32 for the WOW build, as in the Microsoft-serviced image.)
            // A managed (msil) CLR 2 assembly lands in GAC_MSIL, a satellite in
            // <ver>_<culture>_<token> (Microsoft.ManagementConsole[.Resources], as in
            // the reference 1742 image).
            if (is(child, asm3, "gac") &&
                (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch) || out.assembly.arch == "msil" ||
                 out.assembly.arch == "x86") &&
                // x64 mscorlib, System.Data, System.Web and WPF 3.0 name their clrarch
                // (on arm64 too: \Windows\assembly\GAC_64).
                (only_attrs(child, {"managedversion", "managedculture"}) ||
                 (only_attrs(child, {"managedversion", "clrarch"}) && attr(child, "clrarch") == "amd64" &&
                  native_arch(out.assembly.arch))) &&
                !xmlChildElementCount(child) &&
                (lower(out.assembly.language) == "neutral") == attr(child, "managedculture").empty() &&
                gac_version.empty() && legacy_gac_version.empty()) {
                legacy_gac_amd64 = attr(child, "clrarch") == "amd64" || out.assembly.arch == "amd64";
                legacy_gac_version = attr(child, "managedversion");
                gac_culture = attr(child, "managedculture");
                need(gac_culture.size() <= 32 && gac_culture.find_first_not_of(
                                                     "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-") == S::npos,
                     "invalid GAC managed culture");
                need(!legacy_gac_version.empty() && legacy_gac_version.size() <= 32 &&
                         legacy_gac_version.find_first_not_of("0123456789.") == S::npos,
                     "invalid GAC managed version");
                continue;
            }
            if (is(child, asm3, "ngen") && !legacy_gac_version.empty() &&
                only_attrs(child, {"managedversion", "parameter"}) && !xmlChildElementCount(child))
                continue;
            // A native arm64 module (Microsoft.GroupPolicy.Interop 9278: clrarch arm64,
            // name) lands in GAC_Arm64 under its declared name; an x86 one in GAC_32.
            // On an x64 image the component's own clrarch is amd64 (GAC_64).
            const bool native_module = is(child, asm3, "gac") && attr(child, "clrarch") == out.assembly.arch &&
                                       native_arch(out.assembly.arch) && service_name(attr(child, "name"));
            // An x64 module of a native component (GroupPolicy.Interop 7019: clrarch
            // amd64, from x64DllsForArm64) lands in GAC_64, as KeyDistributionService
            // .Cmdlets does in the reference 1742 image.
            const bool amd64_module = is(child, asm3, "gac") && attr(child, "clrarch") == "amd64" &&
                                      out.assembly.arch == "arm64";
            // The CLR 4 mixed-mode assemblies of an x64 image name their own architecture
            // but no GAC directory: CustomMarshalers in GAC_64, its x86 build in GAC_32.
            const bool own_module =
                is(child, asm3, "gac") && !xmlHasProp(child, BAD_CAST "name") &&
                ((out.assembly.arch == "amd64" && attr(child, "clrarch") == "amd64") ||
                 ((out.assembly.arch == "x86" || wow_x86_arch(out.assembly.arch)) &&
                  attr(child, "clrarch") == "x86"));
            const bool gac_arch = out.assembly.arch == "msil" || wow_x86_arch(out.assembly.arch) || own_module ||
                                  out.assembly.arch == "x86" || native_module || (gac_native && is(child, asm3, "ngen")) ||
                                  msil_module || (gac_msil && is(child, asm3, "ngen")) || amd64_module ||
                                  (gac_amd64 && is(child, asm3, "ngen")) ||
                                  // A mixed-mode arm64 assembly (AdmTmplEditor 9278) lands in GAC_Arm64.
                                  (native_arch(out.assembly.arch) && is(child, asm3, "gac") &&
                                   !xmlHasProp(child, BAD_CAST "clrarch")) ||
                                  // An x64 (or WOW) satellite lands in GAC_64 (GAC_32): the
                                  // ja-JP AppvClientComConsumer.Resources in the DISM reference.
                                  ((out.assembly.arch == "amd64" || out.assembly.arch == "wow64") &&
                                   is(child, asm3, "gac") && !xmlHasProp(child, BAD_CAST "clrarch") &&
                                   !attr(child, "managedculture").empty()) ||
                                  (native_arch(out.assembly.arch) && !gac_version.empty() && is(child, asm3, "ngen"));
            if (is(child, asm3, "gac") &&
                (msil_module    ? only_attrs(child, {"clrversion", "managedversion", "clrarch", "managedculture"})
                 : native_module ? only_attrs(child, {"clrversion", "managedversion", "clrarch", "name"})
                 : own_module    ? only_attrs(child, {"clrversion", "managedversion", "clrarch"})
                 : amd64_module  ? only_attrs(child, {"clrversion", "managedversion", "clrarch", "managedculture", "name"})
                                 : only_attrs(child, {"clrversion", "managedversion", "managedculture", "parameter"})) &&
                !xmlChildElementCount(child) && attr(child, "clrversion") == "4.0" && gac_arch &&
                (lower(out.assembly.language) == "neutral") == attr(child, "managedculture").empty() &&
                gac_version.empty()) {
                // A satellite (Appx Commands.Resources zh-CN: managedculture zh-HANS)
                // lands in v4.0_<version>_<culture>_<token>.
                gac_culture = attr(child, "managedculture");
                need(gac_culture.size() <= 32 && gac_culture.find_first_not_of(
                                                     "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-") == S::npos,
                     "invalid GAC managed culture");
                gac_msil = msil_module;
                gac_native = native_module;
                gac_amd64 = amd64_module;
                // An x64 satellite names its GAC directory (ActiveDirectory.Management
                // ARM64X.Resources 8115: Microsoft.ActiveDirectory.Management.Resources).
                gac_name = native_module || amd64_module ? attr(child, "name") : S();
                need(gac_name.empty() || service_name(gac_name), "invalid GAC directory name");
                gac_version = attr(child, "managedversion");
                need(!gac_version.empty() && gac_version.size() <= 32 &&
                         gac_version.find_first_not_of("0123456789.") == S::npos,
                     "invalid GAC managed version");
                continue;
            }
            // The CLR's own files (clr.dll: parameter "IssueNgenUpdate") and assemblies
            // outside the GAC (native_images below has the others) add nothing to the
            // queue of their own.
            if (is(child, asm3, "ngen") && only_attrs(child, {"managedversion", "parameter", "win64targetarch"}) &&
                !xmlChildElementCount(child))
                continue;
            // A .NET Framework 4 satellite (NetFx4 ja-JP: System.Workflow.ComponentModel
            // .resources): fileCopy="false", its GAC_MSIL copy one of its own links,
            // checked below once the links are read. The framework's own msil
            // assemblies declare the same (Accessibility: v4.0_4.0.0.0__<token>).
            if (is(child, asm3, "gac") &&
                (native_arch(out.assembly.arch) || out.assembly.arch == "wow64" || out.assembly.arch == "x86") &&
                only_attrs(child, {"clrarch", "clrversion", "fileCopy", "managedculture", "managedversion"}) &&
                !xmlChildElementCount(child) && attr(child, "clrarch") == "msil" &&
                attr(child, "clrversion") == "4.0" && attr(child, "fileCopy") == "false" &&
                (lower(out.assembly.language) == "neutral") == attr(child, "managedculture").empty() &&
                linked_gac.empty() && gac_version.empty() && legacy_gac_version.empty()) {
                const auto culture = attr(child, "managedculture"), version = attr(child, "managedversion");
                need(culture.size() <= 32 &&
                         culture.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-") ==
                             S::npos &&
                         !version.empty() && version.size() <= 32 &&
                         version.find_first_not_of("0123456789.") == S::npos,
                     "invalid linked GAC satellite");
                linked_gac = lower("$(runtime.windows)\\Microsoft.NET\\assembly\\GAC_MSIL\\" + out.assembly.name +
                                   "\\v4.0_" + version + "_" + culture + "_" + out.assembly.token + "\\" +
                                   attr(f, "name"));
                // Fusion spells it as the file, with "Resources" (DISM ja-JP:
                // Microsoft.JScript.Resources for Microsoft.JScript.resources.dll of
                // the Microsoft.Jscript.resources manifest; GAC satellites with their
                // own copy, SrpUxSnapIn.resources, keep the manifest's spelling).
                auto fusion_name = attr(f, "name");
                if (lower(fusion_name).ends_with(".dll"))
                    fusion_name.resize(fusion_name.size() - 4);
                if (lower(fusion_name) != lower(out.assembly.name))
                    fusion_name = out.assembly.name;
                if (lower(fusion_name).ends_with(".resources"))
                    fusion_name.replace(fusion_name.size() - 9, 9, "Resources");
                gac_assembly = fusion_name + "," + version + "," + culture + "," + out.assembly.token + ",msil";
                out.gac_assemblies[gac_assembly] = true;
                continue;
            }
            if (is(child, asm3, "infFile") && !xmlChildElementCount(child) && only_attrs(child, {}) &&
                out.assembly.type == "dualModeDriver") {
                need(!file.inf_file, "duplicate driver INF marker");
                file.inf_file = true;
            } else
                out.other_actions.insert("file installer " +
                                         S(reinterpret_cast<const char *>(child->name)) + " (" +
                                         attr(f, "name") + ")");
        }
        file.name = attr(f, "name");
        auto key = lower(file.name);
        std::replace(key.begin(), key.end(), '\\', '/');
        need(!key.empty() && key.size() <= 1024 && !key.starts_with('/') && !key.ends_with('/') &&
                 key.find(':') == S::npos,
             "invalid component filename");
        for (size_t start = 0; start < key.size();) {
            auto slash = key.find('/', start);
            auto part = key.substr(start, slash - start);
            need(!part.empty() && part != "." && part != "..", "invalid component filename");
            if (slash == S::npos)
                break;
            start = slash + 1;
        }
        file.destination = attr(f, "destinationPath");
        file.live_name = attr(f, "destinationName");
        if (!linked_gac.empty() &&
            (file.destination.empty() || file.name.find('\\') != S::npos ||
             std::ranges::none_of(file.links, [&](const S &l) { return lower(l) == linked_gac; })))
            out.other_actions.insert("gac (" + file.name + ")");
        if (!legacy_gac_version.empty()) {
            const bool legacy_gac_x86 = wow_x86_arch(out.assembly.arch) || out.assembly.arch == "x86";
            auto stem = file.name.substr(0, file.name.rfind('.'));
            // A managed executable too (SMSvcHost.exe 10.0.27000.405, KB5137299).
            need((lower(file.name).ends_with(".dll") || lower(file.name).ends_with(".exe")) && service_name(stem) &&
                     file.name.find('\\') == S::npos,
                 "unsupported GAC file name: " + out.identity + "/" + file.name);
            const S dir = "$(runtime.windows)\\assembly\\" +
                          S(out.assembly.arch == "msil" ? "GAC_MSIL"
                            : legacy_gac_x86           ? "GAC_32"
                            : legacy_gac_amd64         ? "GAC_64"
                                                       : "GAC_Arm64") +
                          "\\" + (gac_culture.empty() ? stem : out.assembly.name) + "\\" + legacy_gac_version + "_" +
                          gac_culture + "_" + out.assembly.token + "\\";
            gac_assembly = (gac_culture.empty() ? stem : out.assembly.name) + "," + legacy_gac_version + "," +
                           gac_culture + "," + out.assembly.token + "," +
                           (out.assembly.arch == "msil" ? "msil"
                            : legacy_gac_x86           ? "x86"
                            : legacy_gac_amd64         ? "amd64"
                                                       : "arm64");
            out.gac_assemblies.emplace(gac_assembly, false);
            // A managed assembly without its own destination lives in the GAC only.
            if (file.destination.empty())
                file.destination = dir;
            else
                file.links.push_back(dir + file.name);
        }
        if (!gac_version.empty()) {
            // Microsoft.NET\assembly\GAC_MSIL\<name>\v4.0_<version>__<token>\<file>
            // (GAC_32 for the x86 build), as in the Microsoft-serviced image.
            // A native module may sit in a store subdirectory (GroupPolicy.Interop: arm64).
            const auto leaf = gac_native ? file.name.substr(file.name.rfind('\\') + 1) : file.name;
            auto stem = leaf.substr(0, leaf.rfind('.'));
            // A managed executable too (Hyper-V vmconnect.exe 10248, amd64).
            need((lower(leaf).ends_with(".dll") || lower(leaf).ends_with(".exe")) && service_name(stem) &&
                     leaf.find('\\') == S::npos,
                 "unsupported GAC file name: " + out.identity + "/" + file.name);
            const S dir = "$(runtime.windows)\\Microsoft.NET\\assembly\\" +
                          S(out.assembly.arch == "msil" || gac_msil      ? "GAC_MSIL"
                            : gac_amd64 || out.assembly.arch == "amd64"  ? "GAC_64"
                            : gac_native || native_arch(out.assembly.arch) ? "GAC_Arm64"
                                                                         : "GAC_32") +
                          "\\" +
                          // A satellite directory is named as the assembly (MiguiControls.Resources
                          // for MIGUIControls.resources.dll in the reference), a native module as
                          // it declares.
                          (gac_native || !gac_name.empty() ? gac_name : gac_culture.empty() ? stem : out.assembly.name) +
                          "\\v4.0_" + gac_version + "_" + gac_culture + "_" + out.assembly.token + "\\";
            gac_assembly = (gac_native || !gac_name.empty() ? gac_name
                            : gac_culture.empty()           ? stem
                                                            : out.assembly.name) +
                           "," + gac_version + "," + gac_culture + "," + out.assembly.token + "," +
                           (out.assembly.arch == "msil" || gac_msil        ? "msil"
                            : gac_amd64 || out.assembly.arch == "amd64"    ? "amd64"
                            : gac_native || native_arch(out.assembly.arch) ? "arm64"
                                                                           : "x86");
            out.gac_assemblies[gac_assembly] = true;
            // Every file of a satellite is linked into its GAC directory as well
            // (the reference keeps Appx.psd1 beside Commands.Resources.dll).
            // A native component may also carry several distinct MSIL GAC modules
            // (e.g. ConfigCI 26100.10068), each already placed in its own GAC dir above.
            if (gac_msil || !gac_culture.empty()) {
                if (native_gac_dir.empty())
                    native_gac_dir = dir;
                else if (lower(native_gac_dir) != lower(dir))
                    multiple_native_gac_dirs = true;
            }
            if (file.destination.empty())
                file.destination = dir;
            else
                file.links.push_back(dir + (gac_native ? leaf : file.name));
        }
        // "IssueNgenUpdate" (clr.dll) asks for no image of its own.
        if (auto ngen = unique(f, asm3, "ngen", false); ngen && !gac_assembly.empty() &&
            attr(ngen, "parameter").starts_with("/NoDependencies"))
            out.native_images[gac_assembly] = {attr(ngen, "parameter"), attr(ngen, "win64targetarch") == "64bitOnly"};
        // A dual-mode print driver's architecture subdirectory: arm64\ for
        // the native driver, I386\ for the x86 one staged for x86 clients
        // (x86_dual_ntprint.inf, spool\drivers\w32x86\3).
        const S nest = out.assembly.arch == "amd64" ? "amd64"
                       : native_arch(out.assembly.arch) ? "arm64"
                       : out.assembly.arch == "arm" ? "arm"
                       : out.assembly.arch == "x86" ? "i386" : "";
        if (!nest.empty() && out.assembly.type == "dualModeDriver" &&
            out.assembly.token == "31bf3856ad364e35" && key.starts_with(nest + "/") &&
            lower(file.name) == nest + "\\" + lower(attr(f, "sourceName")) && !file.inf_file &&
            !system_data && file.links.empty() && !out.boot_recovery) {
            auto leaf = key.substr(nest.size() + 1), dest = lower(file.destination);
            const S spool = nest == "arm64" ? "arm64" : nest == "amd64" ? "x64" : nest == "arm" ? "arm" : "w32x86";
            file.nested_print_file = leaf.size() <= 255 && service_name(leaf) && !leaf.ends_with('.') &&
                                     (dest == "$(runtime.system32)\\" ||
                                      dest == "$(runtime.system32)\\spool\\drivers\\" + spool + "\\3\\" ||
                                      dest == "$(runtime.system32)\\spool\\drivers\\%ws\\3\\");
        }
        file.descriptor = attr(unique(f, asm3, "securityDescriptor", false), "name");
        if (system_data) {
            // securityDescriptor and hash, plus signatureInfo for a signed PE
            // template, plus lodctrDat for a Perflib base counter template.
            if (auto marker = unique(f, asm3, "lodctrDat", false);
                marker && only_attrs(marker, {}) && !xmlChildElementCount(marker) && !marker->children)
                file.lodctr_dat = true;
            if (file.descriptor.empty() || !file.links.empty() ||
                xmlChildElementCount(f) !=
                    (file.pe_trust != PeCatalogTrust::none ? 3U : 2U) + (file.lodctr_dat ? 1U : 0U))
                throw std::runtime_error("unsupported mutable template metadata: " + out.assembly.name + "/" +
                                         file.name + " (" + std::to_string(xmlChildElementCount(f)) +
                                         " children, " + std::to_string(file.links.size()) + " links)");
            file.mutable_system_data = true;
            file.mutable_declaration = alias_hash(f, out.assembly);
            file.mutable_shape = shape_hash(f, out.assembly);
        }
        auto h = unique(f, asm2, "hash");
        auto tr = unique(unique(h, sig, "Transforms"), sig, "Transform");
        need(attr(tr, "Algorithm") == "urn:schemas-microsoft-com:HashTransforms.Identity" &&
                 attr(unique(h, sig, "DigestMethod"), "Algorithm") == S(sig) + "sha256",
             "unsupported component file hash transform");
        S b64 = take(xmlNodeGetContent(unique(h, sig, "DigestValue")));
        std::array<uint8_t, 33> data{};
        std::array<uint8_t, 45> canon{};
        need(b64.size() == 44 &&
                 EVP_DecodeBlock(data.data(), reinterpret_cast<const uint8_t *>(b64.data()), 44) == 33 &&
                 EVP_EncodeBlock(canon.data(), data.data(), 32) == 44 &&
                 b64 == reinterpret_cast<char *>(canon.data()),
             "invalid component file digest");
        std::copy_n(data.begin(), 32, file.digest.begin());
        need(out.files.emplace(key, std::move(file)).second, "ambiguous component filename");
    }
    if (!native_gac_dir.empty() && !multiple_native_gac_dirs)
        for (auto &[key, file] : out.files)
            // A file with its own destination already links into the GAC directory
            // (IpamApi.Resources zh-CN 8457: System32\zh-HANS plus GAC_MSIL).
            if (lower(file.destination) != lower(native_gac_dir) &&
                std::none_of(file.links.begin(), file.links.end(), [&](const S &l) {
                    return lower(l) == lower(native_gac_dir + file.name);
                })) {
                need(key.find('/') == S::npos && !file.mutable_system_data,
                     "unsupported file in a native GAC component");
                file.links.push_back(native_gac_dir + file.name);
            }
    // Fully parsed component, SHA-256/identity file hashes, all file streams
    // staged. Only read_component's supported hash/projection forms reach here.
    for (const auto &[name, dir] : out.staged_shortcut_files) {
        auto f = out.files.find(name);
        need(f != out.files.end() && lower(f->second.destination) == dir,
             "staged shell shortcut or target not owned at the declared path");
    }
    for (const auto &mof : out.registered_mofs) {
        auto it = out.files.find(mof);
        if (it == out.files.end() || lower(it->second.destination) != "$(runtime.wbem)\\")
            out.other_actions.insert("MOF source not owned in WBEM");
    }
    if (!out.retained_security_provider.empty()) {
        auto it = out.files.find(out.retained_security_provider);
        if (it == out.files.end() || lower(it->second.destination) != "$(runtime.system32)\\")
            out.other_actions.insert("security provider module not owned in System32");
    }
    for (const auto &mof : out.staged_mofs) {
        auto f = out.files.find(mof);
        need(f != out.files.end() && (wbem_path(f->second.destination) == "$(runtime.wbem)\\" ||
                                      lower(f->second.destination) == "$(runtime.system32)\\"),
             "MOF not owned at the declared WBEM path");
    }
    for (const auto &[_, modules] : out.staged_sysprep)
        for (const auto &module : modules) {
            auto f = out.files.find(module);
            if (f == out.files.end() || lower(f->second.destination) != "$(runtime.system32)\\")
                out.other_actions.insert("external Sysprep module");
        }
    // The placeholder MVID marks a component with one System32 module, a DLL or
    // an executable (ddodiag.exe 9278); it
    // may ship other files next to it (PNPXAssoc.mof in WBEM).
    if (!out.timezone_resources.empty() &&
        (!out.files.contains(out.timezone_resources) ||
         lower(out.files.at(out.timezone_resources).destination) !=
             "$(runtime.system32)\\" + lower(out.assembly.language) + "\\"))
        out.other_actions.insert("timezoneresourceAI");
    auto system32_modules = [&](const char *ext) {
        return std::count_if(out.files.begin(), out.files.end(), [&](const auto &e) {
            return e.first.ends_with(ext) && lower(e.second.destination) == "$(runtime.system32)\\";
        });
    };
    // A language's resources (fdPHost.Resources ja-JP): only MUI files, no
    // module for the placeholder MVID to name, so its installer has no work.
    if (out.inherited_xml.contains("mvid") && lower(out.assembly.language) != "neutral" && !out.files.empty() &&
        std::ranges::all_of(out.files, [&](const auto &e) {
            return e.first.ends_with(".mui") &&
                   lower(e.second.destination).ends_with("\\" + lower(out.assembly.language) + "\\");
        }))
        out.inherited_xml.erase("mvid");
    if (out.inherited_xml.contains("mvid") &&
        (out.assembly.arch == "amd64" ||
         (system32_modules(".dll") != 1 && !(system32_modules(".dll") == 0 && system32_modules(".exe") == 1)))) {
        out.inherited_xml.erase("mvid");
        out.other_actions.insert("mvid");
    }
    for (const auto &task : out.tasks) {
        if(task.canonical_task) {
            // The WOW build repeats the native task declaration; TaskCache holds
            // the native registration. Bind the x86 copy to the native winner.
            if (wow_arch(out.assembly.arch) || out.assembly.arch == "wow64") { // wow64: RemoteAssistance
                out.native_contracts.insert("taskScheduler");
                out.inherited_xml["taskScheduler"] =
                    *installer_groups_hash(root, "taskScheduler", out.assembly); // may be several groups
            } else if (!native_arch(out.assembly.arch) && out.assembly.arch != "amd64") // amd64: an x64 image's own
                out.other_actions.insert("retained task needs a native owner");
            continue;
        }
        if (task.boot_repair) {
            need(native_arch(out.assembly.arch) && task.module == "bcdboot.exe" &&
                     task.arguments == "%windir% /sysrepair",
                 "invalid BootEnvironment servicing task");
            out.external_modules[task.module] = "$(runtime.system32)\\";
            continue;
        }
        if (task.system_trigger == RegisteredTask::SystemTrigger::expired_time) {
            // The WOW build repeats the native declaration; bind it to the native winner.
            if (wow_arch(out.assembly.arch) && task.module == "cmd.exe" && task.arguments.empty()) {
                out.native_contracts.insert("taskScheduler");
                out.inherited_xml["taskScheduler"] = *installer_groups_hash(root, "taskScheduler", out.assembly);
                continue;
            }
            need(native_arch(out.assembly.arch) && task.module == "cmd.exe" && task.arguments.empty(),
                 "unrecognized expired task command");
            out.external_modules[task.module] = "$(runtime.system32)\\";
            continue;
        }
        if (!task.subscription.empty()) {
            out.external_modules[task.module] = "$(runtime.system32)\\";
            if (wow_arch(out.assembly.arch)) {
                out.native_contracts.insert("taskScheduler");
                out.inherited_xml["taskScheduler"] =
                    *installer_groups_hash(root, "taskScheduler", out.assembly); // may be several groups
            } else {
                need(native_arch(out.assembly.arch), "unknown event task architecture");
                out.setup_exports[task.callback_dll].insert(task.callback_export);
            }
            continue;
        }
        if (!task.com_class.empty()) {
            need(native_arch(out.assembly.arch), "system COM task requires a native handler");
            out.setup_exports[task.module].insert("DllGetClassObject");
        }
        auto f = out.files.find(task.module);
        need(f != out.files.end() && lower(f->second.destination) == "$(runtime.system32)\\",
             "scheduled task command is not an owned system executable");
    }
    if (!out.staged_container_config.empty())
        need(out.files.contains(out.staged_container_config) &&
                 std::all_of(out.files.begin(), out.files.end(),
                             [](const auto &entry) {
                                 return entry.second.destination.empty() && entry.second.links.empty();
                             }),
             "staged container configuration must contain only versioned files");
    if (out.data_migration) {
        auto f = out.files.find(out.data_migration->module);
        need(f != out.files.end() && lower(f->second.destination) == "$(runtime.system32)\\migration\\",
             "setup migration plug-in is not an owned file at its declared destination");
    }
    for (auto &svc : out.services) {
        if(!svc.protected_executable.empty()){
            auto member=out.files.find(svc.protected_executable);
            if(member==out.files.end() || lower(member->second.destination)!="$(runtime.system32)\\")
                out.other_actions.insert("protected service executable outside owned component");
            else
                out.inherited_xml["memberships"]=alias_hash(unique(root,asm3,"memberships"),out.assembly);
        }
        if (!svc.alias.empty()) {
            auto key = lower("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\" + svc.name);
            unsigned matches = 0;
            for (const auto &a : out.registry)
                if (lower(a.name) == key)
                    for (const auto &v : a.entries)
                        if (lower(v.name) == "alias" && v.type == "REG_SZ" &&
                            lower(v.value) == lower(svc.alias) && v.hint.empty() && !v.mutable_default)
                            ++matches;
            need(matches == 1, "service category does not match a unique signed SCM alias");
            retain_memberships();
            out.inherited_xml["registryKeys"] =
                alias_hash(unique(root, asm3, "registryKeys"), out.assembly);
        }
        auto d = out.file_sddl.find(svc.descriptor);
        if (d != out.file_sddl.end() && d->second.find("((A;") != S::npos) {
            // Some signed DNS client manifests repeat an ACE opening
            // delimiter. This form may only verify an unchanged installed ACL.
            svc.verify_legacy_acl = true;
            out.inherited_xml["trustInfo"] = trust_hash(unique(root, asm3, "trustInfo"), out.assembly);
            retain_memberships();
        }
    }
    if (std::any_of(out.services.begin(), out.services.end(), [](const auto &s) {
            return s.inherited_driver || s.verify_existing_service || s.display.empty() ||
                   (s.tag && s.group.empty()) || s.inherited_recovery_defaults || s.default_driver_path;
        }))
        retain_memberships();
    if (std::any_of(out.network_protocols.begin(), out.network_protocols.end(), [&](const auto &t) {
            auto file = out.files.find(t.module);
            auto dest=t.kind==NetworkProtocol::Kind::protocol?"$(runtime.drivers)\\":"$(runtime.system32)\\";
            return file == out.files.end() || lower(file->second.destination) != dest;
        })) {
        out.network_protocols.clear();
        out.inherited_xml.erase("networkComponents");
    }
    if (std::any_of(out.network_filters.begin(), out.network_filters.end(), [&](const auto &filter) {
            auto mod = out.files.find(filter.module), inf = out.files.find(lower(filter.inf));
            // The INF may belong to another component (netpacer.inf for
            // ms_pacer); NetSetup records only its name.
            return mod == out.files.end() || lower(mod->second.destination) != "$(runtime.drivers)\\" ||
                   (inf != out.files.end() && lower(inf->second.destination) != "$(runtime.inf)\\");
        })) {
        out.network_filters.clear();
        out.inherited_xml.erase("networkComponents");
    }
    for (auto &filter : out.network_filters)
        filter.inf_owned = out.files.contains(lower(filter.inf));
    if (!out.retained_network_provider.empty() &&
        std::none_of(out.network_protocols.begin(), out.network_protocols.end(), [&](const auto &p) {
            return p.kind == NetworkProtocol::Kind::client &&
                   lower(p.bind_name) == lower(out.retained_network_provider);
        }))
        out.other_actions.insert("network provider without an owned client");
    for (auto it = out.setup_exports.begin(); it != out.setup_exports.end();) {
        const auto &[module, methods] = *it;
        auto file = out.files.find(module);
        // A Sysprep hook may call into a System32 DLL of another component
        // (eventlog's wevtapi.dll): verify it as an installed external module.
        if (file == out.files.end() &&
            (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch)) && !methods.empty() &&
            out.inherited_xml.contains("imaging") && !out.sysprep_hooks.empty()) {
            out.external_modules[module] = "$(runtime.system32)\\";
            out.external_setup_exports[module].insert(methods.begin(), methods.end());
            // A WOW provider's module is the x86 copy in SysWOW64.
            if (wow_arch(out.assembly.arch))
                out.wow_setup_launchers.insert(module);
            it = out.setup_exports.erase(it);
            continue;
        }
        if (file == out.files.end() || lower(file->second.destination) != "$(runtime.system32)\\" ||
            methods.empty())
            out.other_actions.insert("setup callback outside the native component");
        ++it;
    }
    if (out.event_message_table) {
        out.inherited_xml["instrumentation"] =
            alias_hash(unique(root, asm3, "instrumentation"), out.assembly);
        out.inherited_xml["localization"] = alias_hash(unique(root, asm3, "localization"), out.assembly);
    }
    for (auto &p : out.event_providers) {
        // A publisher that only imports a channel may share its resource
        // module with other publishers without embedding its own template.
        // The transaction verifies this against both module generations and
        // the registered owning publisher before accepting that layout.
        p.check_shared_import =
            native_arch(out.assembly.arch) && p.channels.size() == 1 && p.channels[0].imported &&
            p.channels[0].id == UINT32_MAX && !p.compiled_message && p.inherited_message_refs.empty() &&
            p.control_guid.empty() && (p.parameters.empty() || lower(p.parameters) == lower(p.module)) &&
            std::any_of(out.event_providers.begin(), out.event_providers.end(), [&](const auto &peer) {
                return peer.guid != p.guid && lower(peer.module) == lower(p.module) &&
                       std::any_of(peer.channels.begin(), peer.channels.end(),
                                   [](const auto &ch) { return !ch.imported; });
            });
        if (p.check_shared_import) {
            for (auto &peer : out.event_providers)
                if (peer.guid != p.guid && lower(peer.module) == lower(p.module) &&
                    std::any_of(peer.channels.begin(), peer.channels.end(),
                                [](const auto &ch) { return !ch.imported; }))
                    peer.check_template = true;
            out.inherited_xml["instrumentation"] =
                alias_hash(unique(root, asm3, "instrumentation"), out.assembly);
            if (auto loc = unique(root, asm3, "localization", false))
                out.inherited_xml["localization"] = alias_hash(loc, out.assembly);
        }
        if (p.has_code_namespace || p.compiled_message || p.inherited_channel_access || !p.inherited_message_refs.empty() ||
            !p.control_guid.empty() || out.native_contracts.contains("instrumentation"))
            out.inherited_xml["instrumentation"] =
                alias_hash(unique(root, asm3, "instrumentation"), out.assembly);
        if (!p.inherited_message_refs.empty()) {
            if (auto loc = unique(root, asm3, "localization", false))
                out.inherited_xml["localization"] = alias_hash(loc, out.assembly);
            else
                out.no_event_localization = true;
        }
        auto path = event_system_path(p.module);
        auto file = out.files.find(path.substr(path.rfind('\\') + 1));
        const bool external = file == out.files.end();
        // A system app's own message DLL (AgenticPlatform 8972:
        // SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\ApplicationLogMessages.dll)
        // ships in the app package, not in a component; DISM registers its
        // Admin channels as declared, next to the Operational ones.
        const bool system_app = path.starts_with("%systemroot%\\systemapps\\");
        const bool external_allowed =
            path.find('\\') != S::npos && !p.channels.empty() &&
            std::all_of(p.channels.begin(), p.channels.end(), [&](const auto &ref) {
                return !ref.imported && (ref.type == 1 || (system_app && ref.type == 0));
            });
        bool correct_path = false;
        if (!external) {
            auto start = path.find('\\');
            if (start == S::npos) {
                // A bare resource DLL is recorded verbatim in WINEVT. It
                // must be this component's own native System32 projection.
                correct_path = native_arch(out.assembly.arch) && path == lower(file->second.name) &&
                               lower(file->second.destination) == "$(runtime.system32)\\";
            } else {
                // A module under Program Files (PhotoAcq.dll, WMPMediaSharing.dll).
                constexpr std::string_view pf = "%programfiles%\\";
                const bool arm_wow = out.assembly.arch == "arm64.arm" || out.assembly.arch == "arm";
                S expected = path.starts_with(pf)
                                 ? (arm_wow ? "/program files (arm)"
                                            : wow_x86_arch(out.assembly.arch) || out.assembly.arch == "x86"
                                                  ? "/program files (x86)"
                                                  : "/program files") +
                                       path.substr(pf.size() - 1)
                                 : "/windows" + path.substr(start);
                std::replace(expected.begin(), expected.end(), '\\', '/');
                try {
                    auto dir = lower(component_destination(file->second.destination, out.assembly.arch));
                    if (!dir.ends_with('/'))
                        dir += '/';
                    constexpr std::string_view win32 = "/windows/system32/";
                    constexpr std::string_view uus_arch = "/windows/uus/%processor_architecture%/";
                    if ((out.assembly.arch == "arm64.x86" || out.assembly.arch == "x86") &&
                        expected.starts_with(win32))
                        expected.replace(0, win32.size(), "/windows/syswow64/");
                    else if (arm_wow && expected.starts_with(win32))
                        expected.replace(0, win32.size(), "/windows/sysarm32/");
                    else if (native_arch(out.assembly.arch) && expected.starts_with(uus_arch))
                        expected.replace(0, uus_arch.size(), "/windows/uus/" + out.assembly.arch + "/");
                    correct_path = dir + lower(file->second.name) == expected;
                } catch (const std::runtime_error &) {
                    correct_path = false;
                }
            }
        }
        constexpr std::string_view native_dir = "%systemroot%\\system32\\";
        // A native module of another component: System32 or System32\oobe,
        // a DLL or a control panel applet (wscui.cpl).
        S native_sub;
        const bool native_module = [&] {
            if (!path.starts_with(native_dir))
                return false;
            auto rel = path.substr(native_dir.size());
            // Or a UMDF driver's user-mode module (USB-CCID: drivers\UMDF\UsbccidDriver.dll).
            if (rel.starts_with("drivers\\umdf\\")) {
                native_sub = "drivers\\umdf\\";
                return service_name(rel.substr(13)) && rel.ends_with(".dll");
            }
            if (rel.starts_with("oobe\\")) {
                native_sub = "oobe\\";
                rel = rel.substr(5);
            }
            // A service executable too (SPP-Event publishes from sppsvc.exe).
            return service_name(rel) && (rel.ends_with(".dll") || rel.ends_with(".cpl") || rel.ends_with(".exe"));
        }();
        // Own Analytic channels, possibly next to imported system channels
        // (SPP-Event: Application imported, Security-SPP/Perf on sppsvc.exe).
        bool native_analytic = external && native_module && !p.channels.empty() &&
                               std::all_of(p.channels.begin(), p.channels.end(),
                                           [](const auto &ch) { return ch.imported || ch.type == 2; }) &&
                               std::any_of(p.channels.begin(), p.channels.end(),
                                           [](const auto &ch) { return !ch.imported; });
        auto channel_less_native = external && p.channels.empty() && native_module;
        // A shared message DLL may define an operational channel and import
        // system channels from other publishers. Bind to its actual native
        // WinSxS owner and verify the PE template and the imported channel IDs.
        const bool mixed_native =
            external && native_arch(out.assembly.arch) && path.starts_with(native_dir) &&
            service_name(path.substr(native_dir.size())) && path.ends_with(".dll") &&
            p.control_guid.empty() && p.inherited_message_refs.empty() &&
            std::any_of(p.channels.begin(), p.channels.end(),
                        [](const auto &ch) { return ch.imported; }) &&
            std::any_of(p.channels.begin(), p.channels.end(),
                        [](const auto &ch) { return !ch.imported; }) &&
            std::all_of(p.channels.begin(), p.channels.end(),
                        [](const auto &ch) { return ch.imported || ch.type == 1; });
        // Own channels of any type (printing spooler: Admin, Operational, Debug)
        // on another component's native module: the unchanged declaration
        // (inherited_xml) means the channels are already registered; the
        // transaction verifies them and binds the module to its native owner.
        // Imported system channels may sit beside them, or be all there is
        // (Hyper-V-Hypervisor, IsolatedUserMode, System-Events): an unchanged
        // declaration registered those imports as well.
        const bool own_native = external && !external_allowed && native_arch(out.assembly.arch) && native_module &&
                                p.control_guid.empty() && p.inherited_message_refs.empty() &&
                                !p.channels.empty();
        constexpr std::string_view driver_dir = "%systemroot%\\system32\\drivers\\";
        bool external_driver = external && path.starts_with(driver_dir) &&
                               service_name(path.substr(driver_dir.size())) && path.ends_with(".sys");
        if (native_analytic || channel_less_native || mixed_native || own_native || external_driver) {
            out.external_modules[path.substr(path.rfind('\\') + 1)] =
                external_driver ? S("$(runtime.drivers)\\") : "$(runtime.system32)\\" + native_sub;
            out.inherited_xml["instrumentation"] =
                alias_hash(unique(root, asm3, "instrumentation"), out.assembly);
        }
        // A WOW copy that repeats the native publisher (native contract) registers
        // nothing itself: the native winner's declaration is verified instead
        // (timezone-sync's tzsyncres.dll).
        if ((wow_arch(out.assembly.arch) || out.assembly.arch == "x86") &&
            out.native_contracts.contains("instrumentation"))
            continue;
        if (external
                ? (!external_allowed && !native_analytic && !channel_less_native && !mixed_native && !own_native &&
                   !external_driver)
                : !correct_path)
            out.other_actions.insert("event_publisher_resource");
    }
    for (auto &perf : out.performance) {
        auto leaf = lower(perf.module.substr(perf.module.rfind('\\') + 1));
        auto f = out.files.find(leaf);
        const S destination = leaf.ends_with(".sys") ? "$(runtime.drivers)\\" : "$(runtime.system32)\\";
        // A user-mode provider of another component may name its System32 module
        // bare (VidPerfProvider: vid.dll); Perflib keeps the name as declared.
        const auto module = event_system_path(perf.module);
        if (f == out.files.end() && perf.user_mode && leaf.ends_with(".dll") &&
            (module == leaf || module == "%systemroot%\\system32\\" + leaf))
            out.external_modules[leaf] = destination;
        else if (f == out.files.end() && !perf.user_mode &&
            (event_system_path(perf.module).starts_with("%systemroot%\\system32\\drivers\\") ||
             // or a System32 resource module (MPTF-Counters: microsoft-windows-mptf-events.dll)
             (leaf.ends_with(".dll") && module == "%systemroot%\\system32\\" + leaf)))
            out.external_modules[leaf] = destination;
        else if (f == out.files.end() || lower(f->second.destination) != destination)
            out.other_actions.insert("performance provider module");
    }
    for (auto &t : out.transports) {
        auto file = out.files.find(lower(t.helper.substr(t.helper.rfind('\\') + 1)));
        if (file == out.files.end() || lower(file->second.destination) != "$(runtime.system32)\\")
            out.other_actions.insert("Winsock helper resource");
    }
    if (out.winsock_application) {
        auto f = out.files.find(out.winsock_application->executable);
        if (f == out.files.end())
            out.external_modules[out.winsock_application->executable] = "$(runtime.system32)\\";
        else if (lower(f->second.destination) != "$(runtime.system32)\\")
            out.other_actions.insert("Winsock application executable");
    }
    for (auto &key : out.registry) {
        auto sd = out.file_sddl.find(key.security);
        if (key.retain_offline_dacl) {
            // D:P(...), or with owner and group in front (SPP's
            // WRP_KEY_DEFAULT_PLUS_SPPSVC_*_SDDL); the protected DACL is compared.
            auto dacl = sd == out.file_sddl.end() ? S::npos : sd->second.find("D:P(");
            // Or an unprotected DACL (mpssvc's "D:AI(...)") ahead of the
            // inherited ACEs (matches_unprotected_registry_dacl).
            const bool unprotected = sd != out.file_sddl.end() &&
                                     (sd->second.starts_with("D:AI(") || sd->second.starts_with("D:(")) &&
                                     sd->second.find(':', 2) == S::npos;
            if (!unprotected && (dacl == S::npos || (dacl && !sd->second.starts_with("O:")) ||
                                 sd->second.find("S:", dacl) != S::npos)) {
                out.other_actions.insert("registry_key_security_or_operation");
                continue;
            }
            out.inherited_xml["registryKeys"] = alias_hash(unique(root, asm3, "registryKeys"), out.assembly);
            out.inherited_xml["trustInfo"] = trust_hash(unique(root, asm3, "trustInfo"), out.assembly);
        }
        if (sd != out.file_sddl.end() && sd->second.find(";;;LA)") != S::npos) {
            key.retain_local_admin_acl = true;
            out.inherited_xml["registryKeys"] =
                alias_hash(unique(root, asm3, "registryKeys"), out.assembly);
            out.inherited_xml["trustInfo"] = trust_hash(unique(root, asm3, "trustInfo"), out.assembly);
        }
    }
    for (auto &[key, name, type] : out.registry_policies) {
        bool declared =
            out.wcm &&
            std::any_of(out.wcm->bindings.begin(), out.wcm->bindings.end(), [&](const WcmBinding &b) {
                return lower(b.handler) == lower("regkey('" + key + "')") &&
                       lower(b.legacy_name_present ? b.legacy_name : b.name) == lower(name) &&
                       (b.legacy_type == type ||
                        (type == "REG_DWORD" && b.legacy_type.empty() &&
                         (b.xsd_type == "xsd:boolean" || b.xsd_type == "xsd:unsignedInt")));
            });
        for (const auto &action : out.registry)
            if (lower(action.name) == lower(key)) {
                for (const auto &entry : action.entries)
                    if (lower(entry.name) == lower(name) && entry.type == type)
                        declared = true;
            }
        for (const auto &svc : out.services)
            if (lower(name) == "start" &&
                lower(key) ==
                    "hkey_local_machine\\system\\currentcontrolset\\services\\" + lower(svc.name))
                declared = true;
        if (!declared)
            out.inherited_policies.push_back({key, name, type});
    }
    for (auto &svc : out.services)
        if (svc.type == 1 || svc.type == 2 || svc.type == 8) {
            auto name = svc.default_driver_path || svc.no_image_path ?lower(svc.name) + ".sys"
                                                : lower(svc.command.substr(svc.command.rfind('\\') + 1));
            auto f = out.files.find(name);
            bool owned = f != out.files.end() &&
                         (lower(f->second.destination) == "$(runtime.drivers)\\" ||
                          (native_arch(out.assembly.arch) &&
                           lower(f->second.destination) == "$(runtime.system32)\\drivers\\"));
            if (svc.paired_display_driver) {
                owned = f != out.files.end() && lower(f->second.destination) == "$(runtime.system32)\\";
                retain_memberships();
            }
            // The service of a driver binary that another component ships (tcpip
            // registers System32\drivers\tcpip.sys): bind it to the installed,
            // manifest-verified native projection instead.
            // The x86 build of a kernel driver component repeats the service of
            // the one native driver (dam.sys); bind it the same way.
            const bool external_driver =
                !owned && f == out.files.end() &&
                (native_arch(out.assembly.arch) || wow_arch(out.assembly.arch)) && !svc.paired_display_driver &&
                !svc.default_driver_path &&
                (svc.no_image_path || lower(svc.command) == "system32\\drivers\\" + name) &&
                name.ends_with(".sys") && service_name(name);
            if (external_driver)
                out.external_modules[name] = "$(runtime.drivers)\\";
            else if (!owned)
                out.other_actions.insert("driver service module");
        }
    // A boot recovery declaration of a component without files (e.g. an empty
    // arm64.x86 resource assembly) has nothing to keep for recovery.
    if (out.boot_recovery && out.files.empty())
        out.boot_recovery = false;
    out.version_index_flags |= 0x2 | 0x4 | 0x40;
    if (out.dependencies.empty())
        out.version_index_flags |= 0x8;
    if (unique(root, asm3, "deployment", false))
        out.version_index_flags |= 0x10;
    if (out.files.empty())
        out.version_index_flags |= 0x2000;
    // A Win32 side-by-side assembly is installed by its store payload and its
    // SideBySide winner (select_winner); it is never projected.
    // So is a scopeless assembly declaring an explicit CLR 2 GAC (the PowerShell
    // 1.0.0.0 satellites, <gac clrversion="2.0">: 0x44e in DISM's ja-JP and the
    // base's zh-CN); a legacy <gac> without clrversion (NetFx 2.0/3.x
    // satellites) keeps 0x4e.
    if (lower(out.assembly.type) == "win32" ||
        (out.assembly.arch == "msil" && out.assembly.scope.empty() && out.clr2_gac))
        out.version_index_flags |= 0x400;
    return out;
}
} // namespace
CbsComponent read_component(const PackageMetadata &meta, std::span<const uint8_t> dictionary,
                            const S &store) {
    need(store.size() <= 255 && store.find_first_of("/\\:") == S::npos, "invalid WinSxS component name");
    return parse_component(meta.read(store + ".manifest", 32U << 20), dictionary, store);
}

CbsPayload resolve_payload(const PackageMetadata &meta, std::span<const uint8_t> dictionary,
                           const std::string &owner, bool servicing_stack,
                           const std::map<S, uint32_t> *selection) {
    need(!owner.empty() && owner.size() <= 510 && owner.find_first_of("/\\:") == owner.npos,
         "invalid CBS package name");
    meta.prefetch_members({owner + ".mum", owner + ".cat"});
    auto mum = meta.read(owner + ".mum", 32U << 20);
    auto catalog = meta.catalog(owner);
    CatalogLookup hashes(catalog);
    need(hashes.contains(digest(mum)), "package MUM missing from catalog subject list");
    auto doc = document(mum);
    auto root = xmlDocGetRootElement(doc.get());
    auto id = unique(root, asm3, "assemblyIdentity");
    // CBS spells a language package as its MUM does (DISM's deployment marks
    // for Telnet-Client-Opt-Package~...~zh-CN~10.0.26100.1).
    auto lang = attr(id, "language");
    auto full = attr(id, "name") + "~" + attr(id, "publicKeyToken") + "~" +
                attr(id, "processorArchitecture") + "~" + (lower(lang) == "neutral" ? "" : lang) + "~" +
                attr(id, "version");
    need(lower(full) == lower(owner), "package MUM identity mismatch");
    std::vector<S> work;
    std::map<S, S> drivers;
    std::set<S> device_installs;
    std::vector<CbsDeployment> roots;
    std::set<std::pair<S, S>> seen_roots;
    std::set<S> selected_names;
    need(only_children(root, asm3, {"assemblyIdentity", "package"}),
         "package contains another installer");
    auto pkg = unique(root, asm3, "package");
    for (auto u = pkg->children; u; u = u->next) {
        if (u->type != XML_ELEMENT_NODE)
            continue;
        if (servicing_stack && is(u, asm3, "installerAssembly") &&
            lower(attr(u, "name")) == "microsoft-windows-servicingstack" &&
            lower(attr(u, "publicKeyToken")) == "31bf3856ad364e35" &&
            lower(attr(u, "processorArchitecture")) == lower(attr(id, "processorArchitecture")))
            continue;
        // The planner has already matched parents and accepted only display
        // metadata (content_graph); they hold no file work (OpenSSH-ServerOnly,
        // and Edge-WebView-FOD 28000.1199's localizedStrings in KB5068860).
        if (is(u, asm3, "parent") || is(u, asm3, "customInformation") || is(u, asm3, "localizedStrings") ||
            (selection && is(u, asm3, "declareCapability")))
            continue;
        // <packageExtended packageSize="11973"/>: size metadata only (an FOD
        // language package's, StepsRecorder wow64 zh-CN 26100.1).
        if (is(u, asm3, "packageExtended") && only_attrs(u, {"packageSize"}) && !xmlChildElementCount(u))
            continue;
        need(is(u, asm3, "update"), "package requires non-file CBS processing: " + owner + " <" +
                                        reinterpret_cast<const char *>(u->name) + ">");
        const auto up = attr(u, "name");
        bool live = true;
        if (selection) {
            auto sel = selection->find(up);
            if (sel == selection->end())
                continue;
            need(sel->second == 64 || sel->second == 112, "invalid selected deployment state");
            live = sel->second == 112;
            need(selected_names.insert(up).second, "duplicate selected MUM update name");
        } else
            need(xmlChildElementCount(u) == 1, "package has another update operation");
        size_t before = roots.size();
        bool skipped_stack_child = false;
        for (auto c = xmlFirstElementChild(u); c; c = xmlNextElementSibling(c)) {
            auto driver = is(c, asm3, "driver") ? c : nullptr;
            if (!driver && !is(c, asm3, "component")) {
                if (servicing_stack && !selection && is(c, asm3, "package") &&
                    attr(c, "integrate") == "hidden") {
                    skipped_stack_child = true;
                    continue;
                }
                need(selection && (is(c, asm3, "package") || is(c, asm3, "applicable") ||
                                   is(c, asm3, "selectable") || is(c, asm3, "customInformation")),
                     "unhandled selected CBS update operation");
                continue;
            }
            auto ref = unique(c, asm3, "assemblyIdentity");
            auto name = store_reference(ref);
            if (driver) {
                auto inf = lower(attr(driver, "inf"));
                auto declared = lower(attr(ref, "name"));
                bool matches = declared == "dual_" + inf;
                auto split = declared.find("__dual_");
                if (!matches && declared.starts_with("product-") && split != S::npos && split > 8 &&
                    split < 80 && declared.substr(split + 7) == inf) {
                    auto product = declared.substr(8, split - 8);
                    matches = product.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") ==
                              product.npos;
                }
                need(only_attrs(driver, {"inf", "ranking"}) && (attr(driver, "ranking") == "normal" || attr(driver, "ranking") == "force") &&
                         inf.ends_with(".inf") &&
                         only_children(driver, asm3, {"assemblyIdentity", "driverExtended"}) &&
                         attr(ref, "type") == "dualModeDriver" && matches && inf.size() <= 128 &&
                         inf.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789._-") == inf.npos,
                     "unsupported or ambiguous inbox driver declaration (inf " + inf + ", name " + declared +
                         ", type " + attr(ref, "type") + ", ranking " + attr(driver, "ranking") + ")");
                if (auto extra = unique(driver, asm3, "driverExtended", false)) {
                    need(only_attrs(extra, {"deviceInstallRequired"}) && !xmlChildElementCount(extra) &&
                             attr(extra, "deviceInstallRequired") == "true",
                         "unsupported extended driver installation policy");
                    device_installs.insert(name);
                }
                auto [it, fresh] = drivers.emplace(name, inf);
                need(fresh || it->second == inf, "conflicting driver declaration");
            }
            need(!up.empty() && seen_roots.emplace(name, up).second,
                 "duplicate deployment root in update");
            bool by_component = false;
            for (auto a = xmlFirstElementChild(u); a; a = xmlNextElementSibling(a))
                for (auto g = is(a, asm3, "applicable") ? xmlFirstElementChild(a) : nullptr; g;
                     g = xmlNextElementSibling(g))
                    by_component = by_component || is(g, asm3, "updateComponent");
            roots.push_back({name, up, live, reference_identity(ref), by_component});
            work.push_back(name);
        }
        need(roots.size() != before || skipped_stack_child, "selected update contains no deployment");
    }
    need(!work.empty() && (!selection || selected_names.size() == selection->size()),
         "missing selected CBS deployment");
    CbsPayload result;
    result.deployment_roots = std::move(roots);
    result.package_identity = full;
    auto self_update = attr(pkg, "selfUpdate");
    need(self_update.empty() || self_update == "false" || self_update == "true",
         "invalid CBS selfUpdate flag");
    result.self_update = self_update == "true";
    result.mum = std::move(mum);
    result.catalog = std::move(catalog);
    size_t stored_bytes = 0;
    std::set<S> seen;
    while (!work.empty()) {
        std::vector<S> batch, members;
        work.swap(batch);
        // Solid WIM compression can place thousands of related manifests
        // in one 64 MiB block. Decode each dependency wave in physical order.
        std::vector<std::pair<S, S>> declared;
        for (auto &k : batch) {
            if (!seen.insert(k).second)
                continue;
            need(seen.size() <= 16384, "excessive component dependencies");
            const auto &name = k;
            if (!meta.contains(name + ".manifest")) {
                result.external_dependencies.insert(k);
                continue;
            }
            declared.emplace_back(k, name);
            members.push_back(name + ".manifest");
        }
        meta.prefetch_members(members);
        // Read the stored manifests in order (the metadata reader is not
        // Read and parse component manifests in parallel (meta.read is thread-safe).
        // Results and the first error are taken in declaration order, as a sequential parse would.
        std::vector<std::optional<CbsComponent>> parsed(declared.size());
        std::vector<std::exception_ptr> failed(declared.size());
        {
            const unsigned threads = std::clamp(std::thread::hardware_concurrency(), 1U, 6U);
            wt_spill::parallel_for(declared.size(), threads, [&](size_t i) {
                try {
                    const auto &name = declared[i].second;
                    need(name.size() <= 255 && name.find_first_of("/\\:") == S::npos,
                         "invalid WinSxS component name");
                    auto raw = meta.read(name + ".manifest", 32U << 20);
                    parsed[i] = parse_component(std::move(raw), dictionary, name);
                } catch (...) {
                    failed[i] = std::current_exception();
                }
            });
        }
        for (size_t index = 0; index < declared.size(); ++index) {
            const auto &[k, name] = declared[index];
            if (failed[index])
                std::rethrow_exception(failed[index]);
            auto c = std::move(*parsed[index]);
            std::array<uint8_t, 32> hash{};
            const auto &s = c.manifest_sha256;
            for (unsigned i = 0; i < 32; ++i)
                hash[i] = uint8_t(std::stoi(s.substr(2 * i, 2), nullptr, 16));
            need(hashes.contains(hash), "component manifest not present in owning catalog: " + name);
            if (auto found = drivers.find(k); found != drivers.end()) {
                const auto &inf = found->second;
                auto file = c.files.find(inf);
                // An INF the package names without the infFile marker (tsprint.inf 9278:
                // only its hash, no destination) is still that driver's INF.
                if (file != c.files.end() && !file->second.inf_file && c.assembly.type == "dualModeDriver" &&
                    file->second.destination.empty() && file->first.ends_with(".inf") && file->first.find('/') == S::npos)
                    file->second.inf_file = true;
                need(file != c.files.end() && file->second.inf_file,
                     "driver not represented by a matching INF file: " + name + " (" + inf + ")");
                c.driver_inf = inf;
                c.device_install = device_installs.contains(k);
                S active, repository;
                for (const auto &key : c.registry) {
                    auto path = lower(key.name);
                    if (path == "hkey_local_machine\\system\\driverdatabase\\driverinffiles\\" + inf)
                        for (const auto &v : key.entries)
                            if (lower(v.name) == "active" && v.type == "REG_SZ") {
                                need(active.empty(), "driver declares multiple active repository names");
                                active = lower(v.value);
                            }
                }
                bool declares_database = false;
                for (const auto &key : c.registry)
                    declares_database |= lower(key.name).find("driverdatabase") != S::npos;
                if (active.empty() && !declares_database) {
                    // tsprint.inf (base and 9278) declares neither DriverDatabase keys
                    // nor destinations: its store entry is derived from the INF.
                    need(c.assembly.type == "dualModeDriver" &&
                             std::all_of(c.files.begin(), c.files.end(),
                                         [](const auto &f) { return f.second.destination.empty(); }),
                         "driver without DriverDatabase registration is not INF-staged: " + name);
                    c.inf_staged_driver = true;
                } else {
                    auto prefix = inf + "_" + lower(c.assembly.arch) + "_";
                    if (!(active.starts_with(prefix) && active.size() == prefix.size() + 16 &&
                          active.find_first_not_of("0123456789abcdef", prefix.size()) == active.npos)) {
                        S keys;
                        for (const auto &key : c.registry)
                            if (lower(key.name).find("driverdatabase") != S::npos) {
                                keys += " [" + key.name;
                                for (const auto &v : key.entries)
                                    keys += " " + v.name + "=" + v.value.substr(0, 60);
                                keys += "]";
                            }
                        throw std::runtime_error("invalid driver repository identity: " + name + " (" + active + ", " +
                                                 c.assembly.arch + ")" + keys.substr(0, 1500));
                    }
                    for (const auto &key : c.registry)
                        if (lower(key.name) ==
                            "hkey_local_machine\\system\\driverdatabase\\driverpackages\\" + active) {
                            for (const auto &v : key.entries)
                                if (v.name.empty() && v.type == "REG_SZ")
                                    repository = lower(v.value);
                        }
                    auto expected = "$(runtime.system32)\\driverstore\\filerepository\\" + active + "\\";
                    need(repository == inf && lower(file->second.destination) == expected,
                         "INF path and driver database do not agree");
                    c.driver_repository = std::move(active);
                }
            }
            for (auto &dep : c.dependencies) {
                if (dep.install)
                    work.push_back(dep.identity);
                else if (dep.payload_prerequisite)
                    continue; // checked once every component is loaded
                else if (!dep.resource_satellite ||
                         (!dep.localized_family && c.driver_inf.empty() && !c.stack_member))
                    c.other_actions.insert("conditional_dependency");
            }
            stored_bytes += c.stored_manifest.size();
            need(stored_bytes <= 256U << 20, "component metadata exceeds memory limit");
            result.components.push_back(std::move(c));
        }
    }
    std::map<S, const CbsComponent *> by_identity;
    for (const auto &c : result.components)
        by_identity.emplace(c.identity, &c);
    // A prerequisite names a minimum version: a later build of the same
    // component in the payload satisfies it.
    auto version_parts = [](const S &v) {
        std::array<uint64_t, 4> out{};
        size_t i = 0;
        for (size_t p = 0; i < 4 && p <= v.size(); ++i) {
            auto q = std::min(v.find('.', p), v.size());
            std::from_chars(v.data() + p, v.data() + q, out[i]);
            p = q + 1;
        }
        return out;
    };
    // The dependency identity omits versionScope, so its hash (the store name's
    // last field) may differ from the component's: compare the stem before it.
    auto satisfied = [&](const CbsDependency &dep) {
        if (by_identity.contains(dep.identity))
            return true;
        // CBS applies the whole update in one transaction: a prerequisite this
        // update ships in another of its packages is satisfied as well.
        if (auto cut = dep.identity.rfind('_');
            cut != S::npos && meta.has_manifest_stem(lower(dep.identity.substr(0, cut))))
            return true;
        if (!dep.prerequisite)
            return false;
        const auto &want = *dep.prerequisite;
        return std::any_of(result.components.begin(), result.components.end(), [&](const auto &other) {
            const auto &a = other.assembly;
            return lower(a.name) == lower(want.name) && a.arch == want.arch && a.token == want.token &&
                   lower(a.language) == "neutral" && version_parts(a.version) >= version_parts(want.version);
        });
    };
    // Otherwise the prerequisite must already be installed in the image; the
    // transaction checks its family (the update does not ship it). Offline
    // CBS does not enforce the minimum version: the Microsoft-serviced 1742
    // image has wmi-core 1150 while its prerequisites (wbemess-dll and others,
    // declared at 1150) stay at 26100.1.
    for (auto &c : result.components)
        for (auto &dep : c.dependencies)
            if (dep.payload_prerequisite && !satisfied(dep)) {
                if (dep.prerequisite)
                    dep.installed_prerequisite = true;
                else
                    c.other_actions.insert("conditional_dependency (payload prerequisite " + dep.identity + ")");
            }
    if (std::ranges::all_of(result.deployment_roots, &CbsDeployment::by_component))
        for (auto &c : result.components) {
            c.component_update = true;
            // The version index of a .NET Framework rollup's side-by-side assembly
            // (no versionScope) with files lacks 0x4: all 729 of KB5137282 on x64,
            // and no other of its components.
            if (c.assembly.scope.empty() && !c.files.empty())
                c.version_index_flags &= ~0x4U;
        }
    std::vector<S> live;
    for (const auto &root : result.deployment_roots)
        if (root.live)
            live.push_back(root.identity);
    while (!live.empty()) {
        auto key = std::move(live.back());
        live.pop_back();
        auto it = by_identity.find(key);
        if (it == by_identity.end())
            continue;
        const auto &c = *it->second;
        if (!result.live_components.insert(c.identity).second)
            continue;
        for (const auto &edge : c.dependencies)
            if (edge.install)
                live.push_back(edge.identity);
    }
    return result;
}

bool mum_names_deployment(std::span<const uint8_t> bytes, const S &package, const S &update,
                          const S &deployment) {
    struct ParsedMum {
        S package_lower;
        std::map<S, std::set<S>> updates;
    };
    struct MumKey {
        size_t size = 0;
        std::array<uint8_t, 32> sha{};
        bool operator<(const MumKey &o) const {
            return size != o.size ? size < o.size : sha < o.sha;
        }
    };
    MumKey key{bytes.size(), {}};
    unsigned len = 0;
    need(EVP_Digest(bytes.data(), bytes.size(), key.sha.data(), &len, EVP_sha256(), nullptr) && len == 32,
         "SHA-256 failed");

    static std::mutex mu;
    static std::list<std::pair<MumKey, std::shared_ptr<const ParsedMum>>> lru;
    static std::map<MumKey, decltype(lru)::iterator> by_key;

    std::shared_ptr<const ParsedMum> parsed;
    {
        std::lock_guard lk(mu);
        if (auto it = by_key.find(key); it != by_key.end()) {
            lru.splice(lru.begin(), lru, it->second);
            parsed = it->second->second;
        }
    }
    if (!parsed) {
        auto doc = document(bytes);
        auto root = xmlDocGetRootElement(doc.get());
        auto id = unique(root, asm3, "assemblyIdentity");
        S lang = attr(id, "language");
        S name = attr(id, "name") + "~" + attr(id, "publicKeyToken") + "~" +
                 attr(id, "processorArchitecture") + "~" + (lower(lang) == "neutral" ? "" : lang) + "~" +
                 attr(id, "version");
        auto built = std::make_shared<ParsedMum>();
        built->package_lower = lower(name);
        auto pkg = unique(root, asm3, "package");
        for (auto u = pkg->children; u; u = u->next) {
            if (!is(u, asm3, "update"))
                continue;
            auto &deps = built->updates[lower(attr(u, "name"))];
            for (auto c = u->children; c; c = c->next)
                if (is(c, asm3, "component") || is(c, asm3, "driver")) {
                    auto i = unique(c, asm3, "assemblyIdentity");
                    CsiIdentity identity{attr(i, "name"),
                                         attr(i, "language"),
                                         attr(i, "version"),
                                         attr(i, "publicKeyToken"),
                                         attr(i, "processorArchitecture"),
                                         attr(i, "versionScope"),
                                         attr(i, "type"),
                                         attr(i, "typeName")};
                    deps.insert(identity.deployment_name());
                }
        }
        parsed = built;
        std::lock_guard lk(mu);
        if (auto it = by_key.find(key); it != by_key.end()) {
            lru.splice(lru.begin(), lru, it->second);
        } else {
            if (lru.size() >= 16) {
                by_key.erase(lru.back().first);
                lru.pop_back();
            }
            lru.emplace_front(key, parsed);
            by_key.emplace(key, lru.begin());
        }
    }
    if (parsed->package_lower != lower(package))
        return false;
    auto uit = parsed->updates.find(lower(update));
    return uit != parsed->updates.end() && uit->second.contains(lower(deployment));
}

std::string component_destination(const S &path, const S &arch) {
    static const auto defaults = CsiPaths::canonical();
    return defaults.destination(path, arch);
}
std::optional<SysprepRegistryActions> declared_sysprep_registry(std::span<const uint8_t> manifest) {
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    auto n = unique(root, asm3, "imaging", false);
    if (!n)
        return {};
    CbsComponent c;
    c.assembly = reference_identity(unique(root, asm3, "assemblyIdentity"));
    if (!read_sysprep_registry(n, c))
        return {};
    return c.sysprep_registry;
}
std::map<std::string, SysprepHook> declared_sysprep_hooks(std::span<const uint8_t> manifest) {
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    auto n = unique(root, asm3, "imaging", false);
    if (!n)
        return {};
    CbsComponent c;
    c.assembly = reference_identity(unique(root, asm3, "assemblyIdentity"));
    if (!read_sysprep_hooks(n, c))
        return {};
    return c.sysprep_hooks;
}
std::vector<std::string> install_dependencies(std::span<const uint8_t> manifest) {
    constexpr std::string_view edge = "dependencyType";
    std::vector<S> names;
    if (std::search(manifest.begin(), manifest.end(), edge.begin(), edge.end()) == manifest.end())
        return names;
    auto doc = document(manifest, true);
    for (auto n = xmlFirstElementChild(xmlDocGetRootElement(doc.get())); n; n = xmlNextElementSibling(n)) {
        if (!is(n, asm3, "dependency"))
            continue;
        for (auto d = xmlFirstElementChild(n); d; d = xmlNextElementSibling(d)) {
            if (!is(d, asm3, "dependentAssembly") || attr(d, "dependencyType") != "install")
                continue;
            auto id = unique(d, asm3, "assemblyIdentity");
            // Language satellites: a deployment owns none of them through '*'.
            if (attr(id, "language") != "*")
                names.push_back(store_reference(id));
        }
    }
    return names;
}
std::optional<std::vector<std::pair<std::string, std::string>>> http_reservations(std::span<const uint8_t> manifest) {
    auto doc = document(manifest, true);
    auto root = xmlDocGetRootElement(doc.get());
    auto group = unique(root, asm3, "HTTPAI", false);
    if (!group || !only_attrs(group, {}))
        return {};
    std::vector<std::pair<S, S>> rows;
    for (auto n = xmlFirstElementChild(group); n; n = xmlNextElementSibling(n)) {
        const auto url = attr(n, "url"), sddl = attr(n, "sddl");
        if (!is(n, asm3, "AddUrl") || !only_attrs(n, {"url", "sddl"}) || xmlChildElementCount(n) ||
            !(url.starts_with("http://+:") || url.starts_with("https://+:")) || !url.ends_with('/') ||
            url.size() > 256 || !sddl.starts_with("D:") || rows.size() >= 16 ||
            std::ranges::any_of(rows, [&](const auto &r) { return lower(r.first) == lower(url); }))
            return {};
        rows.emplace_back(url, sddl);
    }
    return rows;
}
void preload_execution_metadata(
    const PackageMetadata &meta, std::span<const uint8_t> dictionary,
    const std::vector<std::string> &packages,
    const std::vector<std::string> &extra_packages,
    const std::map<std::string, std::set<std::string>> *selected_updates,
    const std::function<void(const std::string &component, const std::string &file_name)> &on_file) {
    // Wave 0: all selected packages' .mum + .cat (plus wrappers' .mum + .cat).
    std::vector<S> wave0;
    wave0.reserve((packages.size() + extra_packages.size()) * 2 + 1);
    auto add_pkg = [&](const S &p) {
        wave0.push_back(p + ".mum");
        if (meta.contains(p + ".cat"))
            wave0.push_back(p + ".cat");
    };
    for (const auto &p : packages)
        add_pkg(p);
    for (const auto &p : extra_packages)
        add_pkg(p);
    if (meta.contains("update.cat"))
        wave0.push_back("update.cat");
    meta.preload_members(wave0);

    // Wave 1: deployment root manifests declared in the selected packages' .mum files.
    std::set<S> seen;
    std::set<S> selected_comps;
    std::vector<S> wave;
    for (const auto &p : packages) {
        if (!meta.contains(p + ".mum"))
            continue;
        const std::set<S> *want_updates = nullptr;
        if (selected_updates) {
            auto it = selected_updates->find(p);
            if (it != selected_updates->end())
                want_updates = &it->second;
        }
        try {
            auto mum = meta.read(p + ".mum", 32U << 20);
            auto doc = document(mum);
            auto root = xmlDocGetRootElement(doc.get());
            auto pkg = unique(root, asm3, "package", false);
            if (!pkg)
                continue;
            for (auto u = pkg->children; u; u = u->next) {
                if (u->type != XML_ELEMENT_NODE || !is(u, asm3, "update"))
                    continue;
                const bool sel_u = !want_updates || want_updates->contains(attr(u, "name"));
                for (auto c = xmlFirstElementChild(u); c; c = xmlNextElementSibling(c)) {
                    if (!is(c, asm3, "component") && !is(c, asm3, "driver"))
                        continue;
                    auto ref = unique(c, asm3, "assemblyIdentity", false);
                    if (!ref)
                        continue;
                    auto name = store_reference(ref);
                    if (sel_u)
                        selected_comps.insert(name);
                    if (seen.insert(name).second && meta.contains(name + ".manifest"))
                        wave.push_back(name);
                }
            }
        } catch (...) {
        }
    }

    // Subsequent waves: walk <dependency><dependentAssembly><assemblyIdentity> transitively.
    const unsigned threads = std::clamp(std::thread::hardware_concurrency(), 1U, 4U);
    for (unsigned depth = 0; depth < 6 && !wave.empty(); ++depth) {
        std::vector<S> members;
        members.reserve(wave.size());
        for (const auto &name : wave)
            members.push_back(name + ".manifest");
        meta.preload_members(members);

        std::vector<std::vector<uint8_t>> raw(wave.size());
        for (size_t i = 0; i < wave.size(); ++i) {
            try {
                raw[i] = meta.read(wave[i] + ".manifest", 32U << 20);
            } catch (...) {
            }
        }
        std::vector<std::vector<S>> discovered(wave.size());
        std::vector<std::vector<S>> files_in_manifest(wave.size());
        std::atomic<size_t> next{0};
        auto worker = [&] {
            for (size_t i; (i = next.fetch_add(1)) < wave.size();) {
                if (raw[i].empty())
                    continue;
                const bool collect_files = bool(on_file) && (!selected_updates || selected_comps.contains(wave[i]));
                try {
                    auto bytes = std::move(raw[i]);
                    if (bytes.size() >= 4 && !memcmp(bytes.data(), "DCM\1", 4))
                        bytes = decode_manifest(dictionary, bytes);
                    auto doc = document(bytes);
                    auto root = xmlDocGetRootElement(doc.get());
                    if (!root)
                        continue;
                    for (auto n = root->children; n; n = n->next) {
                        if (n->type != XML_ELEMENT_NODE)
                            continue;
                        if (collect_files && is(n, asm3, "file")) {
                            auto fn = attr(n, "name");
                            if (!fn.empty()) {
                                auto imp = attr(n, "importPath");
                                if (imp.empty()) {
                                    auto src = attr(n, "sourceName");
                                    if (!src.empty())
                                        fn = std::move(src);
                                }
                                std::replace(fn.begin(), fn.end(), '\\', '/');
                                files_in_manifest[i].push_back(lower(fn));
                            }
                            continue;
                        }
                        if (!is(n, asm3, "dependency"))
                            continue;
                        for (auto d = n->children; d; d = d->next) {
                            if (d->type != XML_ELEMENT_NODE || !is(d, asm3, "dependentAssembly"))
                                continue;
                            auto ref = unique(d, asm3, "assemblyIdentity", false);
                            if (!ref)
                                continue;
                            discovered[i].push_back(store_reference(ref));
                        }
                    }
                } catch (...) {
                }
            }
        };
        std::vector<std::thread> pool;
        for (unsigned t = 1; t < threads && t < wave.size(); ++t)
            pool.emplace_back(worker);
        worker();
        for (auto &t : pool)
            t.join();

        if (on_file) {
            for (size_t i = 0; i < wave.size(); ++i) {
                for (const auto &fn : files_in_manifest[i])
                    on_file(wave[i], fn);
            }
        }
        std::vector<S> next_wave;
        for (size_t i = 0; i < discovered.size(); ++i) {
            const bool parent_sel = !selected_updates || selected_comps.contains(wave[i]);
            for (auto &name : discovered[i]) {
                if (parent_sel)
                    selected_comps.insert(name);
                if (seen.insert(name).second && meta.contains(name + ".manifest"))
                    next_wave.push_back(std::move(name));
            }
        }
        wave.swap(next_wave);
    }
    meta.finish_preload();
}

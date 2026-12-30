#include "perf_counter.hpp"
#include "file_security.hpp"
#include <algorithm>
#include <charconv>
#include <map>
#include <set>
#include <stdexcept>
#include <string_view>
#include <openssl/evp.h>
namespace {
using S = std::string;
using B = std::vector<uint8_t>;
constexpr auto ns = "http://schemas.microsoft.com/win/2005/12/counters";
bool tag(xmlNode *n, const char *key) {
    return n && n->ns && xmlStrEqual(n->ns->href, BAD_CAST ns) && xmlStrEqual(n->name, BAD_CAST key);
}
S attr(xmlNode *n, const char *key) {
    auto p = xmlGetProp(n, BAD_CAST key);
    if (!p)
        return {};
    S s(reinterpret_cast<const char *>(p));
    xmlFree(p);
    return s;
}
bool attrs(xmlNode *n, std::initializer_list<std::string_view> names) {
    for (auto a = n->properties; a; a = a->next)
        if (a->ns || std::find(names.begin(), names.end(), reinterpret_cast<const char *>(a->name)) ==
                         names.end())
            return false;
    return true;
}
S fold(S s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}
bool label(const S &s) {
    return !s.empty() && s.size() <= 512 &&
           std::none_of(s.begin(), s.end(), [](unsigned char b) { return b < 32; });
}
bool guid(const S &s) {
    if (s.size() != 38 || s[0] != '{' || s.back() != '}')
        return false;
    for (size_t i = 1; i < 37; i++)
        if ((i == 9 || i == 14 || i == 19 || i == 24) ? s[i] != '-'
                                                      : S("0123456789abcdef").find(s[i]) == S::npos)
            return false;
    return true;
}
bool number(xmlNode *n, const char *key, uint32_t &out, bool optional = false) {
    auto s = attr(n, key);
    if (s.empty() && !xmlHasProp(n, BAD_CAST key) && optional) {
        out = UINT32_MAX;
        return true;
    }
    auto [p, e] = std::from_chars(s.data(), s.data() + s.size(), out);
    return e == std::errc{} && p == s.data() + s.size() && out != UINT32_MAX;
}
void dw(B &b, uint32_t n) {
    for (unsigned i = 0; i < 4; i++)
        b.push_back(n >> (8 * i));
}
S fingerprint(xmlNode *root, bool descendants = true) {
    // Symbols, field/structure bindings, and localized resource IDs are also
    // inputs to the compiled provider, even if not present in CounterBlock.
    S text;
    auto field = [&](const S &s) {
        if (s.size() > 1U << 20 || text.size() > 8U << 20)
            throw std::runtime_error("oversized Perflib declaration");
        text += std::to_string(s.size()) + ":" + s;
    };
    auto visit = [&](auto &self, xmlNode *n, unsigned depth) -> void {
        if (depth > 32 || !n->ns || !xmlStrEqual(n->ns->href, BAD_CAST ns))
            throw std::runtime_error("unknown Perflib subtree");
        field(reinterpret_cast<const char *>(n->name));
        std::map<S, S> props;
        for (auto a = n->properties; a; a = a->next) {
            if (a->ns)
                throw std::runtime_error("unknown Perflib attribute namespace");
            auto k = S(reinterpret_cast<const char *>(a->name));
            props.emplace(k, attr(n, k.c_str()));
        }
        for (auto &[k, v] : props) {
            field(k);
            field(v);
        }
        field("/");
        for (auto c = n->children; c; c = c->next) {
            if (c->type == XML_ELEMENT_NODE) {
                if (descendants)
                    self(self, c, depth + 1);
            } else if (!xmlIsBlankNode(c) && c->type != XML_COMMENT_NODE)
                throw std::runtime_error("mixed Perflib content");
        }
        field(";");
    };
    visit(visit, root, 0);
    unsigned char b[32];
    unsigned n = 0;
    if (!EVP_Digest(text.data(), text.size(), b, &n, EVP_sha256(), nullptr) || n != 32)
        throw std::runtime_error("cannot hash performance provider");
    return S(reinterpret_cast<const char *>(b), 32);
}
bool resource_label(xmlNode *n, const char *field, uint32_t id, std::map<uint32_t, S> &texts) {
    if (id == UINT32_MAX)
        return true;
    auto text = attr(n, field);
    if (!id || text.empty() || text.size() > 32767 || texts.size() > 32768)
        return false;
    // Windows RC truncates STRINGTABLE IDs to 16 bits (e.g. 21H2 LSA's
    // nameID="571120" compiles into RT_STRING 46832 = 571120 & 0xFFFF while
    // CounterBlock keeps the full 32-bit value).
    const uint32_t res_id = id & 0xFFFFu;
    if (!res_id)
        return false;
    auto [it, fresh] = texts.emplace(res_id, text);
    return fresh || it->second == text;
}
// implicit: schema 1.0 assigns name/description resource IDs in declaration
// order (set 1/3, counters 5/7, 9/11, ...), as the installed CounterBlock shows.
bool counter_block(xmlNode *set, PerfSet &s, bool user_mode, std::map<uint32_t, S> &texts, bool &exact,
                   uint32_t *implicit = nullptr, bool declared_ids_ignored = false) {
    static const std::map<S, uint32_t> types = {
        {"perf_counter_bulk_count", 0x10410500},  {"perf_counter_counter", 0x10410400},
        {"perf_average_bulk", 0x40020500},        {"perf_average_base", 0x40030402},
        {"perf_average_timer", 0x30020400},       {"perf_counter_rawcount", 0x10000},
        {"perf_counter_rawcount_hex", 0},         {"perf_counter_large_delta", 0x400500},
        // Hex display drops the decimal flag (HvStats 0x100 in the base image).
        {"perf_counter_large_rawcount_hex", 0x100},
        {"perf_counter_large_rawcount", 0x10100}, {"perf_counter_100ns_queuelen_type", 0x550500},
        {"perf_sample_fraction", 0x20c20400},     {"perf_sample_base", 0x40030401},
        {"perf_100nsec_timer", 0x20510500},       {"perf_large_raw_fraction", 0x20020500},
        {"perf_large_raw_base", 0x40030500},      {"perf_counter_timer", 0x20410500},
        // winperf.h: inverse 100ns timer, elapsed time, precision 100ns timer
        // (Processor Information in System-Counters 4202).
        {"perf_100nsec_timer_inv", 0x21510500},   {"perf_elapsed_time", 0x30240500},
        {"perf_precision_100ns_timer", 0x20570500}};
    std::set<S> structs;
    std::map<uint32_t, uint32_t> counters;
    std::vector<std::pair<uint32_t, uint32_t>> bases;
    // perf_elapsed_time names the counters holding its timestamp and frequency
    // (system-counters ElapsedTime: perfTimeID 29, perfFreqID 28).
    std::vector<uint32_t> clocks;
    for (auto n = xmlFirstElementChild(set); n; n = xmlNextElementSibling(n)) {
        if (tag(n, "structs") && attrs(n, {}) && structs.empty()) {
            for (auto t = xmlFirstElementChild(n); t; t = xmlNextElementSibling(t)) {
                if (!tag(t, "struct") || !attrs(t, {"name", "type"}) || !label(attr(t, "type")) ||
                    !label(attr(t, "name")) || xmlChildElementCount(t) ||
                    !structs.insert(attr(t, "name")).second)
                    return false;
            }
            continue;
        }
        if (!tag(n, "counter") ||
            !attrs(n, {"description", "descriptionID", "id", "type", "nameID", "name", "symbol", "uri",
                       "detailLevel", "field", "struct", "baseID", "defaultScale", "aggregate", "perfTimeID",
                       "perfFreqID"}) ||
            !label(attr(n, "uri")) ||
            // PERF_AGGREGATE_*: undefined 0, sum 1, avg 2, min 3, max 4
            // (umpoext.dll's Power Meter counters in the installed block).
            (xmlHasProp(n, BAD_CAST "aggregate") && attr(n, "aggregate") != "undefined" &&
             attr(n, "aggregate") != "sum" && attr(n, "aggregate") != "avg" && attr(n, "aggregate") != "min" &&
             attr(n, "aggregate") != "max") ||
            (attr(n, "detailLevel") != "standard" && attr(n, "detailLevel") != "advanced"))
            return false;
        uint32_t attributes = 0;
        auto list = xmlFirstElementChild(n);
        if (xmlChildElementCount(n) > 1 ||
            (list && (!tag(list, "counterAttributes") || !attrs(list, {}))))
            return false;
        if (user_mode) {
            if (!structs.empty() || xmlHasProp(n, BAD_CAST "struct") || xmlHasProp(n, BAD_CAST "field"))
                return false;
        } else {
            // With exactly one declared structure, Perflib permits specifying
            // just the field. An explicit selector still has to name it.
            bool implied = !xmlHasProp(n, BAD_CAST "struct") && structs.size() == 1;
            if ((!implied && !structs.contains(attr(n, "struct"))) || !label(attr(n, "field")))
                return false;
        }
        for (auto a = xmlFirstElementChild(list); a; a = xmlNextElementSibling(a)) {
            auto kind = attr(a, "name");
            uint32_t flag =
                kind == "reference"                                                               ? 1u
                : kind == "noDisplay"                                                             ? 2u
                : kind == "displayAsReal"                                                         ? 8u
                                                                                                  : 0u;
            if (!tag(a, "counterAttribute") || !attrs(a, {"name"}) || xmlChildElementCount(a) || !flag ||
                (attributes & flag))
                return false;
            attributes |= flag;
        }
        // Kernel providers may mark a counter by reference too (fvevol.sys).
        // A user-mode bulk average may be displayed as real (umpoext.dll), a
        // kernel counter of any type with its reference (spaceport.sys timers).
        // A counter of any type may be hidden (Hyper-V HvStats; the kernel
        // system-counters provider hides two large rawcounts).
        if (list && (user_mode ? (!(attributes & 1) &&
                                  attributes != 2 &&
                                  !(attributes == 8 && attr(n, "type") == "perf_average_bulk"))
                               : !(attributes == 9 || // spaceport.sys: timers and fractions too
                                   attributes == 2 ||
                                   attributes == 1)))
            return false;
        auto type = types.find(attr(n, "type"));
        uint32_t id, name, desc, base, time, freq;
        if (type == types.end() || !number(n, "id", id) || !number(n, "nameID", name, true) ||
            !number(n, "descriptionID", desc, true) || !number(n, "baseID", base, true) ||
            !number(n, "perfTimeID", time, true) || !number(n, "perfFreqID", freq, true))
            return false;
        if (implicit) {
            if ((!declared_ids_ignored &&
                 (xmlHasProp(n, BAD_CAST "nameID") || xmlHasProp(n, BAD_CAST "descriptionID"))) ||
                attr(n, "name").empty() != attr(n, "description").empty())
                return false;
            // A counter without texts (a hidden sample base) takes no resource ids
            // (RemoteFX Network 119 in the reference: name and help -1).
            if (attr(n, "name").empty())
                name = desc = UINT32_MAX;
            else {
                name = *implicit;
                desc = *implicit + 2;
                *implicit += 4;
            }
        }
        if (
            (name == UINT32_MAX) != attr(n, "name").empty() ||
            (desc == UINT32_MAX) != attr(n, "description").empty() ||
            !counters.emplace(id, type->second).second || counters.size() > 4096)
            return false;
        exact &= resource_label(n, "name", name, texts) && resource_label(n, "description", desc, texts);
        if (base != UINT32_MAX)
            bases.emplace_back(base, type->second == types.at("perf_sample_fraction")
                                         ? types.at("perf_sample_base")
                                     : type->second == types.at("perf_large_raw_fraction") ||
                                               // a precision timer's timestamp (Hyper-V HvStats)
                                               type->second == types.at("perf_precision_100ns_timer")
                                         ? types.at("perf_large_raw_base")
                                         : types.at("perf_average_base"));
        int32_t scale = 0;
        if (xmlHasProp(n, BAD_CAST "defaultScale")) {
            auto value = attr(n, "defaultScale");
            auto [p, ec] = std::from_chars(value.data(), value.data() + value.size(), scale);
            if (ec != std::errc{} || p != value.data() + value.size())
                return false;
        }
        const auto aggregate = attr(n, "aggregate");
        const uint32_t aggregation = !xmlHasProp(n, BAD_CAST "aggregate") ? (s.instance_type == 6 ? 1U : 0U)
                                     : aggregate == "sum"                 ? 1U
                                     : aggregate == "avg"                 ? 2U
                                     : aggregate == "min"                 ? 3U
                                     : aggregate == "max"                 ? 4U
                                                                          : 0U;
        for (auto val : {id, type->second, attributes, 0U,
                         attr(n, "detailLevel") == "advanced" ? 200U : 100U, uint32_t(scale), name, desc,
                         aggregation, base, time, freq, UINT32_MAX, 0U})
            dw(s.block, val);
        for (auto clock : {time, freq})
            if (clock != UINT32_MAX)
                clocks.push_back(clock);
    }
    for (auto clock : clocks)
        if (!counters.contains(clock))
            return false;
    for (auto [base, type] : bases)
        if (!counters.contains(base) || counters.at(base) != type)
            return false;
    return !counters.empty();
}
void need(bool ok, const S &s) {
    if (!ok)
        throw std::runtime_error("Perflib: " + s);
}
uint32_t word(const std::optional<HiveValue> &v) {
    need(v && v->type == 4 && v->bytes.size() == 4, "invalid allocated counter index");
    const auto &b = v->bytes;
    return b[0] | uint32_t(b[1]) << 8 | uint32_t(b[2]) << 16 | uint32_t(b[3]) << 24;
}
} // namespace
bool read_perf_providers(xmlNode *group, std::vector<PerfProvider> &out) {
    // WinRM's provider still declares schema 1.0; Perflib registers it in the
    // same _V2Providers form (checked against the installed CounterBlock).
    // Schema 1.1 (smbdirect.sys) numbers its resources the same way as 1.0.
    if (!tag(group, "counters") || !attrs(group, {"schemaVersion"}) ||
        // Without schemaVersion (azman) the resources are numbered as in 1.0.
        (attr(group, "schemaVersion") != "2.0" && attr(group, "schemaVersion") != "1.0" &&
         xmlHasProp(group, BAD_CAST "schemaVersion") &&
         attr(group, "schemaVersion") != "1.1") ||
        !out.empty())
        return false;
    const bool schema1 = attr(group, "schemaVersion") != "2.0";
    // Schema 1.1 may declare nameID/descriptionID; Perflib still numbers the
    // resources itself (RemoteFX-UMTS-perfcounters 8737 declares 3/5, 101/103 and
    // 197/199; the DISM reference registers 1/3, 41/43 and 137/139).
    const bool declared_ids_ignored = attr(group, "schemaVersion") == "1.1";
    uint32_t next_id = 1;
    std::vector<PerfProvider> parsed;
    std::set<S> providers, sets;
    for (auto p = xmlFirstElementChild(group); p; p = xmlNextElementSibling(p)) {
        if (!tag(p, "provider") ||
            !attrs(p, {"applicationIdentity", "providerGuid", "providerType", "callback", "providerName",
                       "symbol"}) ||
            (attr(p, "providerType") != "kernelMode" && attr(p, "providerType") != "userMode" &&
             // Omitted, it is a user-mode provider (fwpuclnt.dll in network-security-counters).
             xmlHasProp(p, BAD_CAST "providerType")))
            return false;
        PerfProvider item;
        item.user_mode = attr(p, "providerType") != "kernelMode";
        item.name = attr(p, "providerName");
        item.unnamed_callback = attr(p, "callback") == "custom" && item.name.empty();
        if ((xmlHasProp(p, BAD_CAST "providerName") && !label(item.name)) ||
            (xmlHasProp(p, BAD_CAST "callback") && attr(p, "callback") != "custom"))
            return false;
        item.guid = fold(attr(p, "providerGuid"));
        item.module = attr(p, "applicationIdentity");
        constexpr std::string_view sys = "%systemroot%\\system32\\",
                                   drivers = "%systemroot%\\system32\\drivers\\";
        auto module = fold(item.module);
        // Perflib manifests use either Windows directory macro. Keep the
        // signed spelling in item.module for the installed registry check.
        if (module.starts_with("%windir%\\"))
            module.replace(0, 8, "%systemroot%");
        bool driver = module.starts_with(drivers) && module.ends_with(".sys");
        bool bare = item.user_mode && module.ends_with(".dll") && module.find('\\') == S::npos;
        // A user-mode provider's resource module may be its executable (Taskmgr.exe).
        bool native = module.starts_with(sys) && (module.ends_with(".dll") || (item.user_mode && module.ends_with(".exe")));
        if (!guid(item.guid) || !providers.insert(item.guid).second || (driver && item.user_mode) ||
            (!driver && !bare && !native))
            return false;
        auto leaf = module.substr(bare ? 0 : driver ? drivers.size() : sys.size());
        if (leaf.empty() || leaf.size() > 255 ||
            leaf.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-_.") != S::npos)
            return false;
        for (auto n = xmlFirstElementChild(p); n; n = xmlNextElementSibling(n)) {
            if (!tag(n, "counterSet") || !attrs(n, {"description", "descriptionID", "guid", "instances",
                                                    "name", "nameID", "symbol", "uri"}))
                return false;
            PerfSet s;
            s.guid = fold(attr(n, "guid"));
            s.name = attr(n, "name");
            auto style = attr(n, "instances");
            if (style == "multipleAggregate")
                s.instance_type = 6;
            else if (style == "single")
                s.instance_type = 0;
            else if (style == "globalAggregate") // PERF_COUNTERSET_SINGLE_AGGREGATE (http.sys: HTTP Service)
                s.instance_type = 4;
            else if (style == "multiple")
                s.instance_type = 2;
            else
                return false;
            bool ids = schema1 ? declared_ids_ignored ||
                                     (!xmlHasProp(n, BAD_CAST "nameID") && !xmlHasProp(n, BAD_CAST "descriptionID"))
                               : number(n, "nameID", s.name_id) && number(n, "descriptionID", s.description_id);
            if (schema1 && ids) {
                s.name_id = next_id;
                s.description_id = next_id + 2;
                next_id += 4;
            }
            if (!guid(s.guid) || !sets.insert(s.guid).second || !label(s.name) ||
                !label(attr(n, "uri")) || !ids ||
                !counter_block(n, s, item.user_mode, item.resource_texts, item.exact_texts,
                               schema1 ? &next_id : nullptr, declared_ids_ignored))
                return false;
            item.exact_texts &= resource_label(n, "name", s.name_id, item.resource_texts) &&
                                resource_label(n, "description", s.description_id, item.resource_texts);
            s.declaration = fingerprint(n);
            item.sets.push_back(std::move(s));
        }
        if (item.sets.empty())
            return false;
        item.declaration = fingerprint(p);
        item.header = fingerprint(p, false);
        parsed.push_back(std::move(item));
    }
    if (parsed.empty())
        return false;
    out = std::move(parsed);
    return true;
}
void verify_perf_provider(const HiveEdit &sw, const PerfProvider &p, bool live) {
    const S root = "Microsoft\\Windows NT\\CurrentVersion\\Perflib",
            key = root + "\\_V2Providers\\" + p.guid;
    if (!live && !sw.has_key(key))
        return;
    auto module = sw.read(key, "ApplicationIdentity");
    need(module && module->type == 2 && fold(reg_text(*module)) == fold(p.module) &&
             sw.read(key, "InstallType") == reg_dword(1) &&
             sw.read(key, "ProviderType") == reg_dword(p.user_mode ? 0 : 1) &&
             sw.children(key).size() == p.sets.size() &&
             (p.name.empty() ? ((!p.user_mode && !p.unnamed_callback) || !sw.read(key, "ProviderName"))
                             : sw.read(key, "ProviderName") == reg_string(p.name)),
         "installed provider differs: " + p.guid);
    auto limit = word(sw.read(root, "Last Counter"));
    for (auto &s : p.sets) {
        S k = key + "\\" + s.guid;
        uint32_t first = word(sw.read(k, "First Counter")), last = word(sw.read(k, "Last Counter"));
        uint32_t count = s.block.size() / 56;
        need(first && !(first % 2) && last >= first && last <= limit && last - first == 2 * count &&
                 sw.read(k, "NameResource") == reg_dword(s.name_id) &&
                 sw.read(k, "ExplainResource") == reg_dword(s.description_id) &&
                 sw.read(k, "NeutralName") == reg_string(s.name) &&
                 sw.read(k, "InstanceType") == reg_dword(s.instance_type) &&
                 sw.read(k, "CounterCount") == reg_dword(count) &&
                 sw.read(k, "CounterBlock") == HiveValue{3, s.block},
             "counter set or allocated range differs: " + s.guid);
    }
}

// A changed provider is registered again as a whole: the reference 1742 image
// gives every set of the updated tcpip.sys provider a new range after the old
// Last Counter, in declaration order, unchanged sets included (3c8cb362 moves
// from 5488 to 11032 next to the new c962f5c8 and 9ec6d7ee). Its sets may gain
// counters or change their texts (bthserv, vidperf), but none may disappear.
void check_perf_expansion(const PerfProvider &before, const PerfProvider &after) {
    need(before.guid == after.guid && before.header == after.header && !before.sets.empty() &&
             before.sets.size() <= after.sets.size() && after.sets.size() <= 512 && after.exact_texts &&
             !after.resource_texts.empty() && before.declaration != after.declaration,
         "not an update to an existing provider");
    for (const auto &s : before.sets)
        need(std::any_of(after.sets.begin(), after.sets.end(), [&](const auto &t) { return t.guid == s.guid; }),
             "existing counter set removed");
}

static bool existed(const PerfProvider &p, const S &set) {
    return std::any_of(p.sets.begin(), p.sets.end(), [&](const auto &s) { return s.guid == set; });
}

void register_perf_expansions(HiveEdit &sw, const HiveEdit &sys, const S &cs,
                              const std::vector<PerfExpansion> &changes) {
    if (changes.empty())
        return;
    const S root = "Microsoft\\Windows NT\\CurrentVersion\\Perflib", providers = root + "\\_V2Providers";
    const uint32_t base = word(sw.read(root, "Base Index")), limit = word(sw.read(root, "Last Counter"));
    need((base & 1) && !(limit & 1) && limit > base && limit < UINT32_MAX &&
             sw.read(root, "Last Help") == reg_dword(limit + 1) &&
             sw.read(root, "Supports Metadata") == reg_dword(1) &&
             sw.read(root, "Version") == reg_dword(65537),
         "unknown Perflib V2 allocator");
    for (const auto &lang : sw.children(root)) {
        if (lang == "_V2Providers")
            continue;
        // This offline store loads V2 strings from its signed provider module.
        // A hive with resident legacy string tables needs separate maintenance.
        need(lang.size() >= 3 && lang.size() <= 4 &&
                 lang.find_first_not_of("0123456789abcdefABCDEF") == S::npos &&
                 !sw.read(root + "\\" + lang, "Counter") && !sw.read(root + "\\" + lang, "Help"),
             "unsupported resident performance language table");
    }
    std::vector<std::pair<uint32_t, uint32_t>> ranges;
    std::set<S> all_sets, planned;
    auto record = [&](const HiveEdit &h, const S &key) {
        auto lo = word(h.read(key, "First Counter")), hi = word(h.read(key, "Last Counter"));
        need(lo > base && !(lo & 1) && !(hi & 1) && lo <= hi && hi <= limit && ranges.size() < 65536,
             "invalid or out-of-range registered performance counter allocation");
        ranges.emplace_back(lo, hi);
    };
    auto entries = sw.children(providers);
    need(!entries.empty() && entries.size() <= 16384, "invalid V2 provider inventory");
    for (auto &p : entries) {
        need(guid(fold(p)), "invalid installed V2 provider GUID");
        auto path = providers + "\\" + p;
        for (auto &s : sw.children(path)) {
            need(guid(fold(s)) && all_sets.insert(fold(s)).second,
                 "duplicate installed performance set");
            record(sw, path + "\\" + s);
        }
    }
    auto services = cs + "\\Services";
    auto groups = sys.children(services);
    need(!groups.empty() && groups.size() <= 65536, "invalid legacy performance service inventory");
    for (auto &service : groups) {
        auto path = services + "\\" + service + "\\Performance";
        if (sys.read(path, "First Counter") || sys.read(path, "Last Counter"))
            record(sys, path);
    }
    std::sort(ranges.begin(), ranges.end());
    for (size_t i = 1; i < ranges.size(); i++)
        need(ranges[i - 1].second < ranges[i].first, "overlapping existing V1/V2 performance ranges");
    // Validate every provider and reserve its new GUIDs before editing either
    // the sets or the shared allocation cursor. Holes left by old ranges are
    // not reused, even when a later package is serviced on a customized image.
    uint64_t last = limit;
    for (const auto &change : changes) {
        const auto &p = change.after;
        const bool fresh = change.before.guid.empty();
        if (fresh) {
            // A new provider (MPTF-Counters 5074) gets its sets' ranges the same
            // way, after the provider key itself is created.
            need(!p.sets.empty() && p.sets.size() <= 512 && p.exact_texts && !p.resource_texts.empty() &&
                     !sw.has_key(providers + "\\" + p.guid),
                 "new performance provider already registered");
        } else {
            check_perf_expansion(change.before, p);
            verify_perf_provider(sw, change.before, true);
        }
        need(planned.insert(p.guid).second, "duplicate provider expansion in transaction");
        for (size_t i = 0; i < p.sets.size(); ++i) {
            const auto &s = p.sets[i];
            if (!existed(change.before, s.guid))
                need(all_sets.insert(s.guid).second, "new counter set already registered");
            need(!s.block.empty() && s.block.size() % 56 == 0, "malformed compiled counter set");
            last += 2 * (1 + s.block.size() / 56);
            need(last < UINT32_MAX, "performance counter index space exhausted");
        }
    }
    uint32_t cursor = limit;
    for (const auto &change : changes) {
        const S key = providers + "\\" + change.after.guid;
        if (change.before.guid.empty()) {
            // As an online x64 26100 store registers MPTF-Counters: the module,
            // InstallType 1, the provider type and its name.
            const auto &p = change.after;
            sw.ensure(key);
            need(same_file_security(sw.security(providers + "\\" + entries.front()), sw.security(key)),
                 "new performance provider failed to inherit the provider security");
            sw.set(key, "ApplicationIdentity", {2, reg_string(p.module).bytes});
            sw.set(key, "InstallType", reg_dword(1));
            sw.set(key, "ProviderType", reg_dword(p.user_mode ? 0 : 1));
            if (!p.name.empty())
                sw.set(key, "ProviderName", reg_string(p.name));
        }
        for (size_t i = 0; i < change.after.sets.size(); ++i) {
            const auto &s = change.after.sets[i];
            auto path = key + "\\" + s.guid;
            auto count = uint32_t(s.block.size() / 56);
            uint32_t first = cursor + 2;
            cursor = first + 2 * count;
            if (!existed(change.before, s.guid)) {
                need(!sw.has_key(path), "new performance key already exists");
                sw.ensure(path);
                need(same_file_security(sw.security(key), sw.security(path)),
                     "new counter set failed to inherit its provider security");
            }
            sw.set(path, "NameResource", reg_dword(s.name_id));
            sw.set(path, "ExplainResource", reg_dword(s.description_id));
            sw.set(path, "NeutralName", reg_string(s.name));
            sw.set(path, "InstanceType", reg_dword(s.instance_type));
            sw.set(path, "CounterCount", reg_dword(count));
            sw.set(path, "CounterBlock", {3, s.block});
            sw.set(path, "First Counter", reg_dword(first));
            sw.set(path, "Last Counter", reg_dword(cursor));
        }
    }
    need(cursor == last, "performance allocation accounting mismatch");
    sw.set(root, "Last Counter", reg_dword(cursor));
    sw.set(root, "Last Help", reg_dword(cursor + 1));
    for (const auto &change : changes)
        verify_perf_provider(sw, change.after, true);
}

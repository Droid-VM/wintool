#include "cbs.hpp"
#include "catalog.hpp"
#include "csi_mark.hpp"
#include "csi_identity.hpp"
#include <openssl/evp.h>
#include "update_metadata.hpp"
#include <libxml/parser.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <map>
#include <memory>
#include <set>
#include <optional>
#include <stdexcept>

namespace {
using S = std::string;
constexpr auto ns = "urn:schemas-microsoft-com:asm.v3";
void need(bool ok, const S &why) {
    if (!ok)
        throw std::runtime_error(why);
}
bool is(xmlNode *n, const char *name) {
    return n && n->type == XML_ELEMENT_NODE && n->ns && xmlStrEqual(n->ns->href, BAD_CAST ns) &&
           xmlStrEqual(n->name, BAD_CAST name);
}
std::vector<xmlNode *> children(xmlNode *p, const char *key) {
    std::vector<xmlNode *> out;
    for (auto n = p ? p->children : nullptr; n; n = n->next)
        if (is(n, key))
            out.push_back(n);
    return out;
}
xmlNode *one(xmlNode *p, const char *key) {
    auto items = children(p, key);
    need(items.size() == 1, S("expected one CBS ") + key);
    return items[0];
}
S attr(xmlNode *n, const char *key) {
    auto p = xmlGetProp(n, BAD_CAST key);
    if (!p)
        return {};
    S s(reinterpret_cast<char *>(p));
    xmlFree(p);
    return s;
}
S lower(S s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}
using Version = std::array<uint32_t, 4>;
Version version(const S &s) {
    Version v{};
    size_t pos = 0;
    for (int i = 0; i < 4; ++i) {
        size_t end = i == 3 ? s.size() : s.find('.', pos);
        need(end != s.npos && end > pos, "invalid CBS version");
        auto [p, ec] = std::from_chars(s.data() + pos, s.data() + end, v[i]);
        need(ec == std::errc{} && p == s.data() + end, "invalid CBS version");
        pos = end + 1;
    }
    return v;
}
struct Identity {
    S family, ver;
    S str() const {
        return family + "~" + ver;
    }
};
Identity id(xmlNode *n) {
    auto a = attr(n, "name"), t = attr(n, "publicKeyToken"), arch = attr(n, "processorArchitecture"),
         lang = attr(n, "language"), v = attr(n, "version");
    for (const auto *field : {&a, &t, &arch, &lang})
        need(!field->empty() && field->size() <= 255 && field->find_first_of("~/\\:") == S::npos,
             "invalid CBS identity");
    version(v);
    return {lower(a + "~" + t + "~" + arch + "~" + (lower(lang) == "neutral" ? "" : lang)), v};
}
S mum_digest(std::span<const uint8_t> data) {
    std::array<uint8_t, 32> bytes{};
    unsigned size = 0;
    need(EVP_Digest(data.data(), data.size(), bytes.data(), &size, EVP_sha256(), nullptr) == 1 &&
             size == bytes.size(),
         "cannot hash package manifest");
    static constexpr char digits[] = "0123456789abcdef";
    S text;
    for (auto b : bytes) {
        text += digits[b >> 4];
        text += digits[b & 15];
    }
    return text;
}
using Doc = std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)>;
struct Mum {
    Doc doc{nullptr, xmlFreeDoc};
    xmlNode *pkg = nullptr;
    Identity identity;
    explicit Mum(std::vector<uint8_t> raw) {
        constexpr std::string_view doctype = "<!DOCTYPE";
        need(raw.size() <= (32U << 20) &&
                 std::search(raw.begin(), raw.end(), doctype.begin(), doctype.end()) == raw.end(),
             "invalid CBS XML");
        doc.reset(xmlReadMemory(reinterpret_cast<char *>(raw.data()), int(raw.size()), nullptr, nullptr,
                                XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING));
        need(doc && !doc->intSubset && !doc->extSubset, "invalid CBS XML");
        auto root = xmlDocGetRootElement(doc.get());
        need(is(root, "assembly") && attr(root, "manifestVersion") == "1.0", "invalid CBS assembly");
        identity = id(one(root, "assemblyIdentity"));
        pkg = one(root, "package");
    }
};
enum class Match { absent, staged, other, installed };
using Versions = std::map<S, std::vector<std::pair<Version, uint32_t>>>;
bool installed_state(uint32_t value) {
    return value == 112 || value == 128; // CBS Installed or Permanent
}
Match inventory_match(uint32_t state) {
    // A superseded package (0x50) is still present through its newer
    // version: parent applicability treats it as installed (the KB5129195
    // SSU names the edition package at 10.0.26100.1).
    return installed_state(state) || state == 0x50 ? Match::installed : state == 64 ? Match::staged : Match::other;
}
Match required_together(Match a, Match b) {
    if (a == Match::absent || b == Match::absent)
        return Match::absent;
    if (a == Match::other || b == Match::other)
        return Match::other;
    return a == Match::staged || b == Match::staged ? Match::staged : Match::installed;
}
Match wrapper_group(xmlNode *p, const Versions &installed, unsigned depth) {
    need(depth < 16, "excessive CBS wrapper parent depth");
    need(attr(p, "integrate") == "standalone" && attr(p, "disposition") == "detect" &&
             attr(p, "revisionCompare") == "GE",
         "unsupported CBS rollup applicability rule");
    for (auto prop = p->properties; prop; prop = prop->next) {
        S k(reinterpret_cast<const char *>(prop->name));
        need(!prop->ns && (k == "integrate" || k == "disposition" || k == "revisionCompare"),
             "unhandled CBS parent predicate");
    }
    Match alternatives = Match::absent, requirements = Match::absent;
    bool has_identity = false, has_nested = false;
    for (auto n = p->children; n; n = n->next) {
        if (n->type != XML_ELEMENT_NODE)
            continue;
        if (is(n, "parent")) {
            has_nested = true;
            requirements = std::max(requirements, wrapper_group(n, installed, depth + 1));
            continue;
        }
        need(is(n, "assemblyIdentity"), "unsupported child in CBS wrapper predicate");
        has_identity = true;
        auto wanted = id(n);
        auto f = installed.find(wanted.family);
        if (f == installed.end())
            continue;
        auto v = version(wanted.ver);
        for (auto &[w, state] : f->second) {
            if (w[0] != v[0] || w[1] != v[1] || w[2] != v[2] || w[3] < v[3] || !state)
                continue;
            alternatives = std::max(alternatives, inventory_match(state));
        }
    }
    need(has_identity, "empty CBS parent alternative group");
    return has_nested ? required_together(alternatives, requirements) : alternatives;
}
Match parents(xmlNode *pkg, const Versions &installed) {
    return wrapper_group(one(pkg, "parent"), installed, 0);
}
bool attributes(xmlNode *n, std::initializer_list<std::string_view> allowed) {
    for (auto p = n->properties; p; p = p->next)
        if (p->ns || std::find(allowed.begin(), allowed.end(),
                               reinterpret_cast<const char *>(p->name)) == allowed.end())
            return false;
    return true;
}
bool rollup_size_metadata(xmlNode *n) {
    if (!is(n, "packageExtended") || !attributes(n, {"completelyOfflineCapable", "packageSize"}) ||
        attr(n, "completelyOfflineCapable") != "undetermined")
        return false;
    for (auto c = n->children; c; c = c->next)
        if (!xmlIsBlankNode(c))
            return false;
    auto value = attr(n, "packageSize");
    uint64_t size = 0;
    auto [p, ec] = std::from_chars(value.data(), value.data() + value.size(), size);
    return ec == std::errc{} && p == value.data() + value.size() && size > 0;
}
bool ekb_size_metadata(xmlNode *n) {
    if (!is(n, "packageExtended") || !attributes(n, {"completelyOfflineCapable", "packageSize"}))
        return false;
    auto cap = attr(n, "completelyOfflineCapable");
    if (cap != "undetermined" && cap != "no")
        return false;
    for (auto c = n->children; c; c = c->next)
        if (!xmlIsBlankNode(c))
            return false;
    auto value = attr(n, "packageSize");
    uint64_t size = 0;
    auto [p, ec] = std::from_chars(value.data(), value.data() + value.size(), size);
    return ec == std::errc{} && p == value.data() + value.size() && size > 0;
}
// A Feature on Demand root's <packageExtended packageSize=/>: the download
// size Windows Update shows. It carries no servicing state.
bool feature_size_metadata(xmlNode *n) {
    if (!is(n, "packageExtended") || !attributes(n, {"packageSize"}))
        return false;
    for (auto c = n->children; c; c = c->next)
        if (!xmlIsBlankNode(c))
            return false;
    auto value = attr(n, "packageSize");
    uint64_t size = 0;
    auto [p, ec] = std::from_chars(value.data(), value.data() + value.size(), size);
    return ec == std::errc{} && p == value.data() + value.size() && size > 0;
}
// Compare two small declarative CSI subtrees without relying on XML prefix,
// attribute ordering or indentation. Unknown mixed content is not a proof.
bool same_declaration(xmlNode *a, xmlNode *b, unsigned depth = 0, bool server_text = false) {
    if (!a || !b || depth > 12 || !a->ns || !b->ns || !xmlStrEqual(a->ns->href, b->ns->href) ||
        !xmlStrEqual(a->name, b->name))
        return false;
    size_t left = 0, right = 0;
    for (auto x = a->properties; x; x = x->next) {
        if (x->ns || !xmlHasProp(b, x->name))
            return false;
        S key(reinterpret_cast<const char *>(x->name));
        if (!(server_text && is(a, "ServerComponent") &&
              (key == "Description" || key == "DisplayName")) &&
            attr(a, key.c_str()) != attr(b, key.c_str()))
            return false;
        ++left;
    }
    for (auto x = b->properties; x; x = x->next) {
        if (x->ns)
            return false;
        ++right;
    }
    if (left != right)
        return false;
    auto allowed = [](xmlNode *n) {
        for (auto x = n->children; x; x = x->next)
            if (x->type != XML_ELEMENT_NODE && x->type != XML_COMMENT_NODE && !xmlIsBlankNode(x))
                return false;
        return true;
    };
    if (!allowed(a) || !allowed(b))
        return false;
    auto x = xmlFirstElementChild(a), y = xmlFirstElementChild(b);
    while (x && y) {
        if (!same_declaration(x, y, depth + 1, server_text))
            return false;
        x = xmlNextElementSibling(x);
        y = xmlNextElementSibling(y);
    }
    return !x && !y;
}
// A package's <localizedStrings> (28000 FOD and language-feature packages) is
// display text per language, read from the manifest when packages are listed.
// Microsoft's serviced 28000.2269 image keeps none of it in SOFTWARE, so it
// carries no servicing state. Only <string language= displayName= description=/>.
bool localized_strings(xmlNode *n) {
    if (!is(n, "localizedStrings") || !attributes(n, {}))
        return false;
    size_t strings = 0;
    for (auto c = n->children; c; c = c->next) {
        if (c->type != XML_ELEMENT_NODE) {
            if (!xmlIsBlankNode(c))
                return false;
            continue;
        }
        if (!is(c, "string") || !attributes(c, {"language", "displayName", "description"}) ||
            attr(c, "language").empty() || xmlChildElementCount(c))
            return false;
        for (auto t = c->children; t; t = t->next)
            if (!xmlIsBlankNode(t))
                return false;
        ++strings;
    }
    return strings > 0;
}
// These declarations describe the feature's UI or the targeted OS partition.
// The MUM itself retains them. None is authority to enable a Windows feature.
// The features a language pack's feature package localizes (MSXML6 ja-JP:
// <featureDependencies><feature name="Microsoft-Win2-Feature"/>). CBS keeps it
// in the package metadata; installing the package records nothing more.
bool language_feature_dependencies(xmlNode *n) {
    if (!is(n, "featureDependencies") || !attributes(n, {}) || !xmlChildElementCount(n))
        return false;
    for (auto c = n->children; c; c = c->next) {
        if (c->type != XML_ELEMENT_NODE)
            continue;
        auto name = attr(c, "name");
        if (!is(c, "feature") || !attributes(c, {"name"}) || xmlChildElementCount(c) || name.empty() ||
            name.size() > 200)
            return false;
    }
    return true;
}
bool desktop_metadata(xmlNode *n) {
    if (is(n, "FodInformation")) {
        auto id = attr(n, "Id");
        return attributes(n, {"Id"}) && !xmlChildElementCount(n) && !id.empty() && id.size() <= 10 &&
               id.find_first_not_of("0123456789") == S::npos;
    }
    if (is(n, "phoneInformation")) {
        // Phone build labels are not desktop feature switches. A Test label
        // also occurs on components installed by Microsoft's desktop image.
        // Accept it only alongside an explicit, exclusive MainOS partition.
        auto release = attr(n, "phoneRelease");
        auto partitions = children(n->parent, "applicablePartitions");
        bool mainos = partitions.size() == 1 && desktop_metadata(partitions[0]);
        return !xmlChildElementCount(n) && (release == "Production" || (release == "Test" && mainos)) &&
               attr(n, "phoneOwner") == "Microsoft" && attr(n, "phoneOwnerType") == "Microsoft" &&
               attributes(n, {"phoneRelease", "phoneOwner", "phoneOwnerType", "phoneComponent",
                              "phoneSubComponent", "phoneGroupingKey"});
    }
    if (is(n, "applicablePartitions")) {
        auto partitions = children(n, "partition");
        return attributes(n, {}) && xmlChildElementCount(n) == 1 && partitions.size() == 1 &&
               attributes(partitions[0], {"name"}) && !xmlChildElementCount(partitions[0]) &&
               lower(attr(partitions[0], "name")) == "mainos";
    }
    if (!is(n, "OptionalFeatures") || !attributes(n, {"SchemaVersion"}) ||
        attr(n, "SchemaVersion") != "1.0")
        return false;
    bool settings = false, dism = false;
    for (auto c = n->children; c; c = c->next) {
        if (c->type != XML_ELEMENT_NODE)
            continue;
        if (xmlChildElementCount(c))
            return false;
        auto visibility = attr(c, "Visibility");
        if (!settings && is(c, "SettingsPageOptions") &&
            attributes(c, {"Visibility", "FeatureType", "ManageFeatureSettings"}) &&
            (visibility == "hidden" || visibility == "installed" || visibility == "all")) {
            auto type = attr(c, "FeatureType"), manage = attr(c, "ManageFeatureSettings");
            if ((type != "default" && type != "language" && !type.empty()) ||
                (!manage.empty() && manage != "page=SettingsPageTimeRegionLanguage"))
                return false;
            settings = true;
        } else if (!dism && is(c, "DismOptions") && attributes(c, {"Visibility"}) &&
                   visibility == "hidden")
            dism = true;
        else
            return false;
    }
    return settings;
}
using Ids = std::set<S>;
// Sibling parent blocks are alternatives. Within a block, at least one
// assembly identity and (if present) one nested parent block must match.
// cbs_revision: an unspecified revisionCompare is GE, as CBS evaluates it
// ("VersionComp: EQ, BuildComp: EQ, RevisionComp: GE" for a bare <parent
// integrate="delegate">: OpenSSH-ServerOnly 26100.1 detects Client-Features
// 26100.1 through the installed 26100.9457).
Match nested_group(xmlNode *p, const Versions &inventory, const Versions &planned, unsigned depth,
                   bool cbs_revision = false) {
    need(depth < 16, "excessive nested CBS parent depth");
    if (!attributes(p, {"disposition", "integrate", "distributionCompare", "serviceCompare",
                        "buildCompare", "revisionCompare", "set"}))
        return Match::other;
    if (auto set = attr(p, "set"); !set.empty()) {
        auto refs = children(p, "assemblyIdentity");
        auto pkg = p->parent;
        if (set != "languageResources" || !is(pkg, "package") || !is(pkg->parent, "assembly") ||
            attr(p, "disposition") != "detect" || attr(p, "integrate") != "separate" ||
            refs.size() != 1 || xmlChildElementCount(p) != 1)
            return Match::other;
        auto self = one(pkg->parent, "assemblyIdentity"), parent = refs.front();
        for (auto field : {"name", "processorArchitecture", "publicKeyToken", "version"})
            if (lower(attr(self, field)) != lower(attr(parent, field)))
                return Match::other;
        if (lower(attr(self, "language")) == "neutral" || lower(attr(parent, "language")) != "neutral")
            return Match::other;
    }
    auto disp = attr(p, "disposition"), mode = attr(p, "integrate");
    if ((!disp.empty() && disp != "detect") ||
        (mode != "" && mode != "delegate" && mode != "separate" && mode != "standalone"))
        return Match::other;
    constexpr const char *fields[] = {"distributionCompare", "serviceCompare", "buildCompare",
                                      "revisionCompare"};
    std::array<S, 4> cmp;
    for (unsigned i = 0; i < 4; ++i) {
        cmp[i] = attr(p, fields[i]);
        if (!cmp[i].empty() && cmp[i] != "EQ" && cmp[i] != "GE")
            return Match::other;
    }
    Match group = Match::absent, nested = Match::absent;
    bool identities = false, blocks = false;
    for (auto n = p->children; n; n = n->next) {
        if (n->type != XML_ELEMENT_NODE)
            continue;
        if (is(n, "parent")) {
            blocks = true;
            nested = std::max(nested, nested_group(n, inventory, planned, depth + 1, cbs_revision));
            continue;
        }
        if (!is(n, "assemblyIdentity"))
            return Match::other;
        identities = true;
        auto i = id(n);
        auto v = version(i.ver);
        // A language package's own neutral package (same name) is satisfied by a
        // newer neutral revision: the reference 1742 image keeps
        // All-Client-Ge-Beta-Version-EKB en-US 712 installed under neutral 1742.
        bool own_neutral = false;
        if (cmp[3].empty() && is(p->parent, "package") && p->parent->parent &&
            is(p->parent->parent, "assembly")) {
            auto self = one(p->parent->parent, "assemblyIdentity");
            own_neutral = lower(attr(self, "name")) == lower(attr(n, "name")) &&
                          lower(attr(n, "language")) == "neutral" && lower(attr(self, "language")) != "neutral";
        }
        for (const auto *facts : {&inventory, &planned}) {
            auto it = facts->find(i.family);
            if (it == facts->end())
                continue;
            for (auto &[actual, state] : it->second) {
                if (!state)
                    continue;
                bool accepted = true;
                for (size_t k = 0; k < 4; ++k)
                    if (v[k] != actual[k]) {
                        accepted = (cmp[k] == "GE" || (k == 3 && (own_neutral || (cbs_revision && cmp[3].empty())))) &&
                                   actual[k] > v[k];
                        break;
                    }
                if (accepted)
                    group = std::max(group, inventory_match(state));
            }
        }
    }
    if (!identities)
        return Match::other;
    return blocks ? required_together(group, nested) : group;
}
Match nested_parents(xmlNode *pkg, const Versions &inventory, const Versions &planned,
                     bool cbs_revision = false) {
    auto all = children(pkg, "parent");
    if (all.empty())
        return Match::installed;
    Match result = Match::absent;
    for (auto p : all)
        result = std::max(result, nested_group(p, inventory, planned, 0, cbs_revision));
    return result;
}
// Delegate parents without a disposition name owners, not an applicability
// condition: the reference 1742 image installs the EKB wrappers (parents
// Ge-Client-Server-Beta-Version-Enablement, absent, or Foundation 1742, still
// .1) that All-Client EKB requires.
bool only_names_owners(const std::vector<xmlNode *> &parents) {
    return !parents.empty() && std::all_of(parents.begin(), parents.end(), [](xmlNode *p) {
        return attr(p, "disposition").empty() && attr(p, "integrate") == "delegate";
    });
}
// Some inbox updates retain an installed package's parent declarations but
// restamp *all* revisions (including Foundation, which the LCU does not
// replace). Preserve the binding only for an actual upgrade by a proven
// owner. New or changed predicates still have to match on their own.
bool same_parent_node(xmlNode *old, xmlNode *next, const Version &from, const Version &to,
                      unsigned depth) {
    if (depth >= 16 || (!(is(old, "parent") && is(next, "parent")) &&
                        !(is(old, "assemblyIdentity") && is(next, "assemblyIdentity"))))
        return false;
    size_t count = 0, after = 0;
    for (auto a = old->properties; a; a = a->next) {
        if (a->ns)
            return false;
        auto name = reinterpret_cast<const char *>(a->name);
        if (!xmlHasProp(next, a->name))
            return false;
        auto left = attr(old, name), right = attr(next, name);
        if (left != right) {
            if (!is(old, "assemblyIdentity") || S(name) != "version")
                return false;
            auto l = version(left), r = version(right);
            // The new binding names a release up to its own: SecureStartup zh-CN
            // 8973 binds its neutral package at 8972. So may the old one: the
            // VersionInfo EKB wrappers 8037 bind Foundation at 8036 (and 10253 at 10248).
            if (l[0] != r[0] || l[1] != r[1] || l[2] != r[2] || l[2] != from[2] || l[3] > from[3] ||
                r[3] <= from[3] || r[3] > to[3])
                return false;
        }
        ++count;
    }
    for (auto a = next->properties; a; a = a->next) {
        if (a->ns)
            return false;
        ++after;
    }
    if (count != after)
        return false;
    auto a = xmlFirstElementChild(old), b = xmlFirstElementChild(next);
    while (a && b) {
        if (!same_parent_node(a, b, from, to, depth + 1))
            return false;
        a = xmlNextElementSibling(a);
        b = xmlNextElementSibling(b);
    }
    return !a && !b;
}

class OwnerUpgrades {
    const CbsPackages &packages;
    const CbsOwners &owners;
    const CbsReader &read;
    PackageMetadata &archive;
    std::map<std::pair<S, S>, S> labels;
    const Versions &inventory;
    const Ids independent;
    std::map<S, std::map<S, unsigned>> incoming;
    std::map<S, bool> checked;
    size_t bytes = 0;
    S predecessor(const Identity &next) const {
        S found;
        auto target = version(next.ver);
        for (const auto &[name, state] : packages) {
            auto pos = name.rfind('~');
            if (pos == name.npos || lower(name.substr(0, pos)) != next.family)
                continue;
            auto old = version(name.substr(pos + 1));
            if (old[0] != target[0] || old[1] != target[1] || old[2] != target[2])
                continue;
            if (installed_state(state)) {
                if (old >= target || !found.empty())
                    return {};
                found = name;
            } else if (state != 0 && state != 80 && !(state == 64 && old < target))
                // An older staged version beside the installed one does not change
                // the predecessor (VersionInfo-Dynamic-EKB-Wrapper 1742 staged, 8037
                // installed, upgraded to 10253; checked against DISM).
                return {};
        }
        return found;
    }

    bool moved(const S &child, const S &prior, const Ids &active) {
        auto current = incoming.find(child);
        auto old = owners.find(lower(prior));
        if (current == incoming.end() || old == owners.end())
            return false;
        // A split may move a child two levels (Package0011 under Package00 to
        // Package0111 under Package01): the old and the new owner meet at a
        // common ancestor up to two hidden edges above them.
        auto parents_of = [&](const S &node) {
            Ids up;
            if (auto links = incoming.find(node); links != incoming.end())
                for (const auto &[p, m] : links->second)
                    if (m == 3 && active.contains(p))
                        up.insert(p);
            return up;
        };
        auto ancestors_of = [&](const S &node) {
            Ids all = parents_of(node);
            for (const auto &p : Ids(all))
                for (const auto &q : parents_of(p))
                    all.insert(q);
            return all;
        };
        auto owned_within = [&](const S &pkg, const S &owner) {
            auto direct = owners.find(pkg);
            if (direct == owners.end())
                return false;
            for (const auto &[o, flags] : direct->second) {
                if (flags != 0x30070)
                    continue;
                if (o == owner)
                    return true;
                if (auto up = owners.find(o); up != owners.end())
                    if (auto hit = up->second.find(owner); hit != up->second.end() && hit->second == 0x30070)
                        return true;
            }
            return false;
        };
        auto split = [](const S &key) {
            auto cut = key.rfind('~');
            return Identity{key.substr(0, cut), key.substr(cut + 1)};
        };
        // The installed package key as CBS spells it.
        auto actual = [&](const S &key) -> S {
            for (const auto &[k, state] : packages)
                if (lower(k) == key && installed_state(state))
                    return k;
            return {};
        };
        // An installed package's manifest, verified against its catalog.
        auto installed_mum = [&](const S &key) {
            auto path = "/Windows/servicing/Packages/" + key;
            auto raw = read(path + ".mum"), cat = read(path + ".cat");
            bytes += raw.size() + cat.size();
            need(bytes <= 192U << 20, "excessive package owner metadata");
            (void)verify_cbs_package_metadata(key, raw, cat);
            return Mum(std::move(raw));
        };
        // The new version of an installed owner family, if active and placed
        // under the common ancestor.
        auto successor = [&](const S &installed, const S &ancestor) -> S {
            const S family = installed.substr(0, installed.rfind('~') + 1);
            for (auto it = incoming.lower_bound(family); it != incoming.end() && it->first.starts_with(family);
                 ++it) {
                if (!active.contains(it->first) || !ancestors_of(it->first).contains(ancestor))
                    continue;
                if (lower(predecessor(split(it->first))) == installed)
                    return it->first;
            }
            return {};
        };
        // Split packages name their edges by a content hash that covers the
        // owner (Client-Features-Package05 1742 -> Package04 9457 for
        // TS-OptionalComponents): two hashes are the same role.
        auto hashed = [](const S &s) {
            return s.size() == 64 && std::all_of(s.begin(), s.end(), [](char c) {
                       return std::isxdigit(static_cast<unsigned char>(c));
                   });
        };
        // The hidden edges of `m` to `family`: exactly one to `expected`, or
        // none when `expected` is empty.
        auto named_edge = [&](const Mum &m, const S &family, const S &expected, const S &label) {
            unsigned references = 0;
            for (auto u : children(m.pkg, "update"))
                for (auto ref : children(u, "package")) {
                    auto i = id(one(ref, "assemblyIdentity"));
                    if (i.family != family)
                        continue;
                    if (expected.empty() || i.str() != expected ||
                        (attr(u, "name") != label && !(hashed(attr(u, "name")) && hashed(label))) ||
                        xmlChildElementCount(u) != 1 || !attributes(ref, {"integrate", "contained"}) ||
                        attr(ref, "integrate") != "hidden" || !attr(ref, "contained").empty())
                        return false;
                    ++references;
                }
            return expected.empty() ? !references : references == 1;
        };
        const S child_family = child.substr(0, child.rfind('~'));
        for (const auto &[parent, mode] : current->second) {
            if (mode != 3 || !active.contains(parent))
                continue;
            auto label = labels.at({child, parent});
            if (label.empty())
                continue;
            for (const auto &ancestor : ancestors_of(parent)) {
                auto previous = predecessor(split(ancestor));
                if (previous.empty())
                    continue;
                for (const auto &[from, flags] : old->second) {
                    if (flags != 0x30070 ||
                        from.substr(0, from.rfind('~')) == parent.substr(0, parent.rfind('~')) ||
                        !owned_within(from, lower(previous)))
                        continue;
                    // The old owner's new version no longer names the child.
                    if (auto next = successor(from, ancestor); !next.empty()) {
                        Mum before = installed_mum(predecessor(split(next)));
                        Mum after(archive.read(next + ".mum", 32U << 20));
                        need(after.identity.str() == next, "owner transfer manifest mismatch");
                        if (named_edge(before, child_family, lower(prior), label) &&
                            named_edge(after, child_family, {}, label))
                            return true;
                        continue;
                    }
                    // The old owner left the split: its own owner's new version no
                    // longer names it (Package0011 zh-CN, dropped by Package00 4768).
                    auto holders = owners.find(from);
                    if (holders == owners.end())
                        continue;
                    const S from_family = from.substr(0, from.rfind('~'));
                    if (auto any = incoming.lower_bound(from_family + "~");
                        any != incoming.end() && any->first.starts_with(from_family + "~"))
                        continue;
                    for (const auto &[holder, mark] : holders->second) {
                        if (mark != 0x30070)
                            continue;
                        auto next = successor(holder, ancestor);
                        if (next.empty())
                            continue;
                        Mum gone = installed_mum(predecessor(split(next)));
                        Mum after(archive.read(next + ".mum", 32U << 20));
                        need(after.identity.str() == next, "owner transfer manifest mismatch");
                        auto original = actual(from);
                        if (original.empty())
                            continue;
                        Mum before = installed_mum(original);
                        if (named_edge(before, child_family, lower(prior), label) &&
                            named_edge(after, from_family, {}, label) &&
                            !named_edge(gone, from_family, {}, label))
                            return true;
                    }
                }
            }
        }
        return false;
    }

  public:
    OwnerUpgrades(const CbsPackages &p, const CbsOwners &o, const CbsReader &r, const Versions &inv,
                  const Json::Value &roots, PackageMetadata &meta)
        : packages(p), owners(o), read(r), archive(meta), inventory(inv), independent([&] {
              Ids ids;
              for (const auto &k : roots)
                  ids.insert(k.asString());
              return ids;
          }()) {}
    void edge(const S &child, const Identity &owner, const S &mode, const S &update) {
        auto [it, fresh] = labels.emplace(std::make_pair(child, owner.str()), update);
        if (!fresh && it->second != update)
            it->second.clear();
        incoming[child].emplace(owner.str(), mode == "hidden" ? 3 : mode == "visible" ? 2 : 4);
    }
    bool qualifies(const Mum &next, const Ids &active) {
        if (!read)
            return false;
        auto key = next.identity.str();
        if (auto hit = checked.find(key); hit != checked.end())
            return hit->second;
        auto prior = predecessor(next.identity);
        if (prior.empty())
            return false;
        auto own = owners.find(lower(prior));
        if (own == owners.end())
            return false;
        auto held = [&](const S &owner, unsigned mode) {
            auto m = own->second.find(lower(owner));
            return m != own->second.end() && (m->second >> 16) == mode &&
                   installed_state(m->second & 0xffff);
        };
        bool upgrading = independent.contains(key) && held(prior, 2);
        // A wrapper delivers its payload root with mode 4: the predecessor
        // owned that way by an installed wrapper (Telnet-Client-FOD 1742 by
        // its 1742 wrapper) is upgraded by the applicable new wrapper.
        if (!upgrading && independent.contains(key))
            for (const auto &[owner, value] : own->second)
                if (owner.find("-wrapper~") != S::npos && (value >> 16) == 4 && installed_state(value & 0xffff)) {
                    upgrading = true;
                    break;
                }
        for (const auto &[owner, mode] : incoming[key]) {
            auto pos = owner.rfind('~');
            Identity parent{owner.substr(0, pos), owner.substr(pos + 1)};
            S previous = predecessor(parent);
            if (!previous.empty() && held(previous, mode)) {
                upgrading = true;
                break;
            }
        }
        // Additional owner edges may still be discovered on the next pass.
        if (!upgrading && !moved(key, prior, active))
            return false;
        need(checked.size() < 2048, "excessive package upgrade proofs");
        auto path = "/Windows/servicing/Packages/" + prior;
        auto raw = read(path + ".mum"), cat = read(path + ".cat");
        bytes += raw.size() + cat.size();
        need(bytes <= 192U << 20, "excessive previous CBS metadata");
        (void)verify_cbs_package_metadata(prior, raw, cat);
        Mum old(std::move(raw));
        auto first = children(old.pkg, "parent"), second = children(next.pkg, "parent");
        auto from = version(old.identity.ver), to = version(next.identity.ver);
        // Parents that only name owners may change: the 26H2 EKB wrappers 10068 add
        // Ge-Client-Server-26320-Version-Enablement to the two parents of 8972.
        const bool owners_only = only_names_owners(first) && only_names_owners(second);
        bool valid = !first.empty() && (owners_only || first.size() == second.size()) &&
                     attr(old.pkg, "identifier") == attr(next.pkg, "identifier") &&
                     attr(old.pkg, "releaseType") == attr(next.pkg, "releaseType") &&
                     (nested_parents(old.pkg, inventory, {}) == Match::installed ||
                      // An installed predecessor upgraded the same way on an earlier
                      // checkpoint (Telnet-Client-FOD 1742 over .1, then 9457 over 1742;
                      // its Telnet-Client-Package parent stays at .1).
                      [&] {
                          auto it = packages.find(prior);
                          return it != packages.end() && installed_state(it->second);
                      }());
        for (size_t i = 0; valid && !owners_only && i < first.size(); ++i)
            valid = same_parent_node(first[i], second[i], from, to, 0);
        return checked.emplace(key, valid).first->second;
    }
};
// Edition-limited selectable updates on an already installed desktop. An
// unchanged binding and an exclusive, installed owner prove that its previous
// setting can carry forward on a SKU where it is not user-selectable.
class FixedEditionFeatures {
    struct Binding {
        Ids editions;
        Identity child;
    };
    S edition;
    const CbsPackages &packages;
    const CbsOwners &owners;
    const CbsReader &read;
    const CbsFeatures &features;
    std::map<S, std::unique_ptr<Mum>> previous, target;
    PackageMetadata &archive;
    std::map<S, Ids> available_families;
    std::map<std::pair<S, S>, bool> stable_index;
    size_t bytes = 0;
    std::unique_ptr<HiveEdit> components;
    std::map<std::pair<S, S>, std::optional<uint32_t>> observed;
    std::optional<Binding> binding(xmlNode *u) const {
        if (!u || xmlChildElementCount(u) != 2 || !attributes(u, {"name"}))
            return {};
        auto selectable = children(u, "selectable"), packages = children(u, "package");
        if (selectable.size() != 1 || packages.size() != 1)
            return {};
        auto sel = selectable[0], pkg = packages[0];
        if (xmlChildElementCount(sel) != 2 || !attributes(sel, {"disposition"}) ||
            attr(sel, "disposition") != "absent" || !attributes(pkg, {"contained", "integrate"}) ||
            attr(pkg, "contained") != "false" || attr(pkg, "integrate") != "hidden" ||
            xmlChildElementCount(pkg) != 1)
            return {};
        auto defaults = children(sel, "detectNone"), ci = children(sel, "customInformation");
        if (defaults.size() != 1 || !attributes(defaults[0], {"default"}) ||
            attr(defaults[0], "default") != "true" || xmlChildElementCount(defaults[0]) ||
            ci.size() != 1 || !attributes(ci[0], {}) || xmlChildElementCount(ci[0]) != 1)
            return {};
        auto group = children(ci[0], "EnableSelectabilityForEditions");
        if (group.size() != 1 || !attributes(group[0], {}))
            return {};
        Ids allowed;
        for (auto n = group[0]->children; n; n = n->next) {
            if (n->type != XML_ELEMENT_NODE)
                continue;
            auto k = lower(attr(n, "name"));
            if (!is(n, "EnableSelectabilityForEdition") || !attributes(n, {"name"}) ||
                xmlChildElementCount(n) || !k.starts_with("microsoft-windows-") ||
                !k.ends_with("edition") || k.size() > 128 || !allowed.insert(k).second)
                return {};
        }
        if (allowed.empty() || allowed.contains(edition))
            return {};
        return Binding{std::move(allowed), id(one(pkg, "assemblyIdentity"))};
    }
    static xmlNode *named_update(const Mum &m, const S &name) {
        xmlNode *found = nullptr;
        for (auto u : children(m.pkg, "update"))
            if (lower(attr(u, "name")) == lower(name)) {
                if (found)
                    return nullptr;
                found = u;
            }
        return found;
    }
    void charge(size_t n) {
        need(n <= (128U << 20) - bytes, "excessive edition feature metadata");
        bytes += n;
    }

    const Mum *predecessor(const Mum &m) {
        S source;
        if (!read)
            return nullptr;
        auto wanted = version(m.identity.ver);
        for (const auto &[key, state] : packages) {
            if (!installed_state(state))
                continue;
            auto at = key.rfind('~');
            if (at == key.npos || lower(key.substr(0, at)) != m.identity.family)
                continue;
            auto v = version(key.substr(at + 1));
            if (v[0] != wanted[0] || v[1] != wanted[1] || v[2] != wanted[2])
                continue;
            if (v >= wanted || !source.empty())
                return nullptr;
            source = key;
        }
        if (source.empty())
            return nullptr;
        auto &old = previous[source];
        if (!old) {
            need(previous.size() <= 128, "excessive edition feature predecessors");
            auto path = "/Windows/servicing/Packages/" + source;
            auto mum = read(path + ".mum"), cat = read(path + ".cat");
            charge(mum.size() + cat.size());
            (void)verify_cbs_package_metadata(source, mum, cat);
            old = std::make_unique<Mum>(std::move(mum));
        }
        if (attr(old->pkg, "identifier") != attr(m.pkg, "identifier") ||
            attr(old->pkg, "releaseType") != attr(m.pkg, "releaseType"))
            return nullptr;
        return old.get();
    }
    static CsiIdentity assembly(xmlNode *a) {
        return {attr(a, "name"),
                attr(a, "language"),
                attr(a, "version"),
                attr(a, "publicKeyToken"),
                attr(a, "processorArchitecture"),
                attr(a, "versionScope"),
                attr(a, "type"),
                attr(a, "typeName")};
    }
    void index_archive() {
        if (!available_families.empty())
            return;
        for (const auto &file : archive.names(".mum")) {
            auto k = lower(file.substr(0, file.size() - 4));
            auto pos = k.rfind('~');
            if (pos != k.npos)
                available_families[k.substr(0, pos)].insert(k);
        }
    }
    bool same_registered_selector(const Mum &now, const Mum &old, const S &feature, bool in_parent,
                                  unsigned depth = 0, std::set<std::pair<S, S>> visiting = {}) {
        if (depth > 12)
            return false;
        if (!read)
            return false;
        auto named = lower(feature);
        S owner;
        for (const auto &[source, opts] : features) {
            if (!opts.contains(named))
                continue;
            bool installed = false;
            for (const auto &[actual, state] : packages)
                if (lower(actual) == source && installed_state(state)) {
                    installed = true;
                    break;
                }
            if (!installed)
                continue;
            if (!owner.empty())
                return false;
            owner = source;
        }
        if (owner.empty())
            return false;
        auto family = owner.substr(0, owner.rfind('~'));
        auto in_scope = [&](const Mum &m) {
            if (!in_parent)
                return m.identity.family == family;
            for (auto p : children(m.pkg, "parent"))
                for (auto a : children(p, "assemblyIdentity"))
                    if (id(a).family == family)
                        return true;
            return false;
        };
        if (!in_scope(old) || !in_scope(now))
            return false;
        auto cachekey = std::make_pair(owner, named);
        if (!visiting.insert(cachekey).second)
            return false;
        if (auto c = stable_index.find(cachekey); c != stable_index.end())
            return c->second;
        S actual;
        for (const auto &[name, state] : packages)
            if (lower(name) == owner)
                actual = name;
        auto &base = previous[actual];
        if (!base) {
            need(previous.size() <= 256, "excessive selectable owners");
            auto path = "/Windows/servicing/Packages/" + actual;
            auto mum = read(path + ".mum"), cat = read(path + ".cat");
            charge(mum.size() + cat.size());
            (void)verify_cbs_package_metadata(actual, mum, cat);
            base = std::make_unique<Mum>(std::move(mum));
        }
        auto before = named_update(*base, named);
        auto selector = children(before, "selectable");
        if (!before || selector.size() != 1)
            return false;
        index_archive();
        // Every supplied version of the controlling package has to retain
        // this selector; absence in the MSU means the old definition stays.
        bool stable = true;
        auto f = available_families.find(family);
        if (f != available_families.end())
            for (const auto &identity : f->second) {
                auto &candidate = target[identity];
                if (!candidate) {
                    need(target.size() <= 256, "excessive selectable manifests");
                    auto raw = archive.read(identity + ".mum", 32U << 20);
                    charge(raw.size());
                    candidate = std::make_unique<Mum>(std::move(raw));
                    need(candidate->identity.str() == identity, "selectable package identity mismatch");
                }
                auto u = named_update(*candidate, named);
                auto sel = children(u, "selectable");
                auto pre = children(before, "applicable"), post = children(u, "applicable");
                if (!u || sel.size() != 1 || !same_declaration(selector[0], sel[0]) ||
                    pre.size() != post.size() || post.size() > 1 ||
                    (!post.empty() &&
                     (!same_declaration(pre[0], post[0]) ||
                      !stable_controls(*candidate, *base, post[0], depth + 1, visiting)))) {
                    stable = false;
                    break;
                }
            }
        return stable_index.emplace(cachekey, stable).first->second;
    }
    bool stable_controls(const Mum &now, const Mum &old, xmlNode *policy, unsigned depth,
                         std::set<std::pair<S, S>> &visiting) {
        if (depth > 12)
            return false;
        // Each parent element names one package; a feature package may name several
        // (PAW-Feature: the Hyper-V and SecureStartup edition packages and Foundation).
        auto parents_of = [&](const Mum &m) -> std::optional<std::vector<Identity>> {
            auto p = children(m.pkg, "parent");
            if (p.empty() || p.size() > 16)
                return {};
            std::vector<Identity> out;
            for (auto e : p) {
                auto a = children(e, "assemblyIdentity");
                if (xmlChildElementCount(e) != 1 || a.size() != 1)
                    return {};
                out.push_back(id(a[0]));
            }
            return out;
        };
        for (auto guard : children(policy, "detectUpdate"))
            for (auto ref = xmlFirstElementChild(guard); ref; ref = xmlNextElementSibling(ref)) {
                auto feature = attr(ref, "name");
                if (same_registered_selector(now, old, feature, is(ref, "parent"), depth, visiting))
                    continue;
                std::vector<std::pair<const Mum *, const Mum *>> definitions;
                bool several = false, unsupplied = false;
                if (!is(ref, "parent"))
                    definitions.emplace_back(&old, &now);
                else {
                    auto lhs_all = parents_of(old), rhs_all = parents_of(now);
                    if (!lhs_all || !rhs_all || lhs_all->size() != rhs_all->size())
                        return false;
                    several = lhs_all->size() > 1;
                    index_archive();
                    for (size_t i = 0; i < lhs_all->size(); ++i) {
                        const auto &lhs = (*lhs_all)[i], &rhs = (*rhs_all)[i];
                        if (lhs.family != rhs.family)
                            return false;
                        // The parent as installed: the named version, or (several
                        // parents) a later revision the image carries instead
                        // (PAW-Feature 7623 names Hyper-V-ClientEdition 7623, 8037 is
                        // installed). A parent not installed decides nothing.
                        S installed;
                        const auto want = version(lhs.ver);
                        for (const auto &[k, v] : packages) {
                            auto at = k.rfind('~');
                            if (!installed_state(v) || at == k.npos || lower(k.substr(0, at)) != lhs.family)
                                continue;
                            auto have = version(k.substr(at + 1));
                            if (lower(k) == lhs.str() ||
                                (several && have[0] == want[0] && have[1] == want[1] && have[2] == want[2] &&
                                 have > want))
                                installed = lower(k);
                        }
                        if (installed.empty()) {
                            if (!several)
                                return false;
                            continue;
                        }
                        auto supplied = available_families.find(rhs.family);
                        if (supplied == available_families.end()) {
                            unsupplied = true;
                            continue;
                        }
                        for (const auto &candidate : supplied->second) {
                            auto &entry = target[candidate];
                            if (!entry) {
                                need(target.size() <= 256, "excessive feature parents");
                                auto raw = archive.read(candidate + ".mum", 32U << 20);
                                charge(raw.size());
                                entry = std::make_unique<Mum>(std::move(raw));
                                need(entry->identity.str() == candidate,
                                     "conditional parent identity mismatch");
                            }
                            auto before = predecessor(*entry);
                            if (!before || before->identity.str() != installed)
                                return false;
                            definitions.emplace_back(before, entry.get());
                        }
                    }
                    if (several && definitions.empty() && !unsupplied)
                        return false;
                }
                bool declared = false;
                for (auto [then, next] : definitions) {
                    auto a = named_update(*next, feature), b = named_update(*then, feature);
                    // Of several parents only those declaring the feature count.
                    if (several && !a && !b)
                        continue;
                    if (!a || !b)
                        return false;
                    declared = true;
                    auto key = std::make_pair(next->identity.str(), lower(feature));
                    if (!visiting.insert(key).second)
                        return false;
                    bool policy = false;
                    for (auto kind : {"applicable", "selectable"}) {
                        auto x = children(a, kind), y = children(b, kind);
                        if (x.size() != y.size() || x.size() > 1)
                            return false;
                        if (!x.empty()) {
                            if (!same_declaration(x[0], y[0]))
                                return false;
                            policy = true;
                            if (is(x[0], "applicable") &&
                                !stable_controls(*next, *then, x[0], depth + 1, visiting))
                                return false;
                        }
                    }
                    visiting.erase(key);
                    if (!policy) {
                        // Some detectUpdate entries name a mandatory payload
                        // update (a hidden child package, or a component such as
                        // NetFx4 / NetFx4Extended in NetFx4-US-OC-Package). Prove
                        // the unchanged edge and actual installed owner; presence
                        // of the package alone is insufficient.
                        // Unchanged display metadata may sit beside the edge (SecureStartup's
                        // BitLocker update carries a ServerComponent customInformation).
                        auto ca = children(a, "customInformation"), cb = children(b, "customInformation");
                        if (ca.size() != cb.size() || ca.size() > 1 ||
                            (!ca.empty() && !same_declaration(ca[0], cb[0])) ||
                            xmlChildElementCount(a) != 1 + ca.size() || xmlChildElementCount(b) != 1 + cb.size())
                            return false;
                        auto x = children(a, "package"), y = children(b, "package");
                        auto cx = children(a, "component"), cy = children(b, "component");
                        if (x.size() == 1 && y.size() == 1) {
                            for (auto op : {x[0], y[0]})
                                if (!attributes(op, {"contained", "integrate"}) ||
                                    attr(op, "integrate") != "hidden" || attr(op, "contained") != "false" ||
                                    xmlChildElementCount(op) != 1)
                                    return false;
                            auto next_child = id(one(x[0], "assemblyIdentity")),
                                 old_child = id(one(y[0], "assemblyIdentity"));
                            auto v = version(old_child.ver), w = version(next_child.ver);
                            if (next_child.family != old_child.family || v[0] != w[0] || v[1] != w[1] ||
                                v[2] != w[2] || v > w)
                                return false;
                            auto claims = owners.find(old_child.str());
                            if (claims == owners.end())
                                return false;
                            auto owner = claims->second.find(then->identity.str());
                            if (owner == claims->second.end() || owner->second != 0x30070)
                                return false;
                            bool live = false;
                            for (const auto &[n, st] : packages)
                                if (lower(n) == old_child.str() && installed_state(st))
                                    live = true;
                            if (!live || !archive.contains(next_child.str() + ".mum") &&
                                             old_child.str() != next_child.str())
                                return false;
                        } else if (cx.size() == 1 && cy.size() == 1) {
                            for (auto op : {cx[0], cy[0]})
                                if (!attributes(op, {}) || xmlChildElementCount(op) != 1 ||
                                    children(op, "assemblyIdentity").size() != 1)
                                    return false;
                            auto next_node = one(cx[0], "assemblyIdentity"),
                                 old_node = one(cy[0], "assemblyIdentity");
                            auto next_id = id(next_node), old_id = id(old_node);
                            auto next_asm = assembly(next_node), old_asm = assembly(old_node);
                            auto v = version(old_id.ver), w = version(next_id.ver);
                            if (next_id.family != old_id.family || old_asm.scope != next_asm.scope ||
                                old_asm.type != next_asm.type || old_asm.type_name != next_asm.type_name ||
                                v[0] != w[0] || v[1] != w[1] || v[2] != w[2] || v > w)
                                return false;
                            if (!components)
                                components = std::make_unique<HiveEdit>(read("/Windows/System32/config/COMPONENTS"));
                            auto path = "CanonicalData\\Deployments\\" + old_asm.deployment_name();
                            auto app = old_asm.app_id();
                            if (components->read(path, "appid") != HiveValue{3, {app.begin(), app.end()}})
                                return false;
                            uint32_t vote = 0;
                            for (auto &n : components->values(path)) {
                                if (!n.starts_with("s!CBS_"))
                                    continue;
                                auto value = components->read(path, n);
                                if (!value)
                                    continue;
                                auto mark = CbsSourceMark::parse(n, *value);
                                if (!mark || lower(mark->package) != then->identity.str() ||
                                    lower(mark->update) != lower(feature))
                                    continue;
                                auto i = n;
                                i[0] = 'i';
                                auto live = components->read(path, i);
                                if (vote || (live && live != value))
                                    return false;
                                vote = live ? 112 : 64;
                            }
                            if (!installed_state(vote))
                                return false;
                            if (old_asm.store_name() != next_asm.store_name() &&
                                !archive.contains(next_asm.store_name() + ".manifest"))
                                return false;
                        } else {
                            return false;
                        }
                    }
                }
                // A feature no installed parent declares, before or after (PAW's
                // BitLocker guard: SecureStartup carries no such update), detects
                // nothing either way.
                (void)declared;
            }
        return true;
    }
    // True when `policy` (<applicable disposition="detect">) contains a
    // single-parent <detectUpdate><parent name="P"/></detectUpdate> that no
    // installed <parent> of `old` declares. Since stable_controls() already
    // proved `old` and `m` share the exact same parent families and every
    // installed parent is stable, the conjunction is provably false on both
    // predecessor and target, so CBS leaves the update's hidden child absent (0).
    bool unsatisfied_detect_guard(const Mum &old, xmlNode *policy) {
        if (attr(policy, "disposition") != "detect")
            return false;
        auto parents = children(old.pkg, "parent");
        if (parents.empty() || parents.size() > 16)
            return false;
        std::vector<const Mum *> installed_parents;
        for (auto p : parents) {
            auto a = children(p, "assemblyIdentity");
            if (xmlChildElementCount(p) != 1 || a.size() != 1)
                return false;
            auto pid = id(a[0]);
            const auto want = version(pid.ver);
            for (const auto &[k, st] : packages) {
                auto at = k.rfind('~');
                if (!installed_state(st) || at == k.npos || lower(k.substr(0, at)) != pid.family)
                    continue;
                auto have = version(k.substr(at + 1));
                if (lower(k) != pid.str() &&
                    !(parents.size() > 1 && have[0] == want[0] && have[1] == want[1] &&
                      have[2] == want[2] && have > want))
                    continue;
                auto &base = previous[k];
                if (!base) {
                    need(previous.size() <= 256, "excessive applicable parents");
                    auto path = "/Windows/servicing/Packages/" + k;
                    auto mum = read(path + ".mum"), cat = read(path + ".cat");
                    charge(mum.size() + cat.size());
                    (void)verify_cbs_package_metadata(k, mum, cat);
                    base = std::make_unique<Mum>(std::move(mum));
                }
                installed_parents.push_back(base.get());
            }
        }
        if (installed_parents.empty())
            return false;
        for (auto g : children(policy, "detectUpdate")) {
            auto refs = children(g, "parent");
            if (xmlChildElementCount(g) != 1 || refs.size() != 1)
                continue;
            auto want_name = attr(refs[0], "name");
            if (want_name.empty())
                continue;
            bool declared = false;
            for (const Mum *pm : installed_parents)
                if (named_update(*pm, want_name)) {
                    declared = true;
                    break;
                }
            if (!declared)
                return true;
        }
        return false;
    }
    // Preserve only an unchanged selectable declaration with an explicit
    // stored effect. A staged owner claim is per parent/child; a CSI mark is
    // per package/update/deployment. Other owners cannot cast this vote.
    std::optional<uint32_t> recorded(const Mum &m, const S &feature) {
        auto u = named_update(m, feature);
        if (!u || !read)
            return {};
        auto selectors = children(u, "selectable"), predicates = children(u, "applicable");
        if (selectors.size() > 1 || predicates.size() > 1 || (selectors.empty() && predicates.empty()))
            return {};
        auto old = predecessor(m);
        if (!old || !named_update(*old, feature))
            return {};
        auto before = named_update(*old, feature);
        auto same_policy = [&](const char *tag, const std::vector<xmlNode *> &now) {
            auto was = children(before, tag);
            return was.size() == now.size() &&
                   (now.empty() || same_declaration(was.front(), now.front()));
        };
        if (!same_policy("selectable", selectors) || !same_policy("applicable", predicates))
            return {};
        if (!selectors.empty()) {
            auto policy = selectors.front();
            auto disp = attr(policy, "disposition");
            auto defaults = children(policy, "detectNone");
            if (!attributes(policy, {"disposition"}) || (disp != "staged" && disp != "absent") ||
                defaults.size() != 1 || xmlChildElementCount(policy) != 1 ||
                xmlChildElementCount(defaults[0]) || !attributes(defaults[0], {"default"}) ||
                (attr(defaults[0], "default") != "true" && attr(defaults[0], "default") != "false"))
                return {};
        }
        if (!predicates.empty()) {
            auto policy = predicates.front();
            auto disp = attr(policy, "disposition");
            auto guards = children(policy, "detectUpdate");
            if (!attributes(policy, {"disposition"}) || (disp != "detect" && disp != "staged") ||
                guards.empty() || guards.size() > 32 || guards.size() != xmlChildElementCount(policy))
                return {};
            for (auto g : guards) {
                if (!attributes(g, {}) || !xmlChildElementCount(g))
                    return {};
                for (auto ref = xmlFirstElementChild(g); ref; ref = xmlNextElementSibling(ref))
                    if ((!is(ref, "parent") && !is(ref, "update")) || !attributes(ref, {"name"}) ||
                        attr(ref, "name").empty() || xmlChildElementCount(ref))
                        return {};
            }
            std::set<std::pair<S, S>> visiting{{m.identity.str(), lower(feature)}};
            if (!stable_controls(m, *old, policy, 0, visiting))
                return {};
        }
        auto extra = children(u, "customInformation"),
             prior_extra = children(before, "customInformation");
        if (extra.size() != prior_extra.size() || extra.size() > 1 ||
            (!extra.empty() && !same_declaration(extra.front(), prior_extra.front())))
            return {};
        using Effects = std::map<std::pair<S, S>, xmlNode *>;
        auto effects = [](xmlNode *update, Effects &out) {
            for (auto n = xmlFirstElementChild(update); n; n = xmlNextElementSibling(n)) {
                if (is(n, "selectable") || is(n, "applicable") || is(n, "customInformation"))
                    continue;
                if (!is(n, "component") && !is(n, "package") && !is(n, "driver"))
                    return false;
                auto ids = children(n, "assemblyIdentity");
                if (ids.size() != 1 || xmlChildElementCount(n) != 1)
                    return false;
                if (!out.emplace(std::make_pair(S(reinterpret_cast<const char *>(n->name)),
                                                id(ids[0]).family),
                                 n)
                         .second)
                    return false;
            }
            return !out.empty();
        };
        Effects was, now;
        if (!effects(before, was) || !effects(u, now) || was.size() != now.size())
            return {};
        std::optional<uint32_t> result;
        for (auto &[key, node] : was) {
            auto found = now.find(key);
            if (found == now.end())
                return {};
            auto a = one(node, "assemblyIdentity"), b = one(found->second, "assemblyIdentity");
            auto src = id(a), dst = id(b);
            auto v = version(src.ver), w = version(dst.ver);
            if (v[0] != w[0] || v[1] != w[1] || v[2] != w[2] || v > w)
                return {};
            uint32_t vote = 0;
            bool absent = false;
            if (is(node, "package")) {
                for (auto op : {node, found->second})
                    if (!attributes(op, {"contained", "integrate"}) ||
                        attr(op, "contained") != "false" || attr(op, "integrate") != "hidden")
                        return {};
                auto single_edge = [&](const Mum &package) {
                    size_t references = 0;
                    for (auto row : children(package.pkg, "update"))
                        for (auto op : children(row, "package"))
                            if (id(one(op, "assemblyIdentity")).family == src.family)
                                ++references;
                    return references == 1;
                };
                if (!single_edge(*old) || !single_edge(m))
                    return {};
                auto edges = owners.find(src.str());
                if (edges == owners.end()) {
                    bool any_present = false;
                    for (const auto &[pk, pst] : packages) {
                        auto at = pk.rfind('~');
                        if (at != pk.npos && lower(pk.substr(0, at)) == src.family && pst != 0) {
                            any_present = true;
                            break;
                        }
                    }
                    if (!any_present && !predicates.empty() &&
                        unsatisfied_detect_guard(*old, predicates.front())) {
                        vote = 0;
                        absent = true;
                    } else
                        return {};
                } else {
                    auto mark = edges->second.find(old->identity.str());
                    if (mark == edges->second.end() || (mark->second >> 16) != 3)
                        return {};
                    vote = mark->second & 0xffff;
                }
            } else {
                auto previous = assembly(a), next = assembly(b);
                if (previous.scope != next.scope || previous.type != next.type ||
                    previous.type_name != next.type_name ||
                    attr(node, "inf") != attr(found->second, "inf") ||
                    attr(node, "ranking") != attr(found->second, "ranking"))
                    return {};
                if (!components)
                    components = std::make_unique<HiveEdit>(read("/Windows/System32/config/COMPONENTS"));
                auto path = "CanonicalData\\Deployments\\" + previous.deployment_name();
                auto app = previous.app_id();
                if (components->read(path, "appid") != HiveValue{3, {app.begin(), app.end()}})
                    return {};
                for (auto &n : components->values(path)) {
                    if (!n.starts_with("s!CBS_"))
                        continue;
                    auto value = components->read(path, n);
                    if (!value)
                        continue;
                    auto mark = CbsSourceMark::parse(n, *value);
                    if (!mark || lower(mark->package) != old->identity.str() ||
                        lower(mark->update) != lower(feature))
                        continue;
                    auto i = n;
                    i[0] = 'i';
                    auto live = components->read(path, i);
                    if (vote || (live && live != value))
                        return {};
                    vote = live ? 112 : 64;
                }
            }
            if (installed_state(vote))
                vote = 112;
            if ((!absent && vote != 64 && vote != 112) || (result && *result != vote))
                return {};
            result = vote;
        }
        return result;
    }

  public:
    FixedEditionFeatures(const S &sku, const CbsPackages &pk, const CbsOwners &ow,
                         const CbsReader &reader, PackageMetadata &meta, const CbsFeatures &index)
        : edition(sku.empty() ? S{} : "microsoft-windows-" + lower(sku) + "edition"), packages(pk),
          owners(ow), read(reader), features(index), archive(meta) {}
    bool mandatory_on_this_edition(xmlNode *update) const {
        if (edition.empty())
            return false;
        auto decl = binding(update);
        if (!decl)
            return false;
        // EnableSelectabilityForEditions governs the existence of the switch,
        // not whether its payload is applicable. With no matching edition CBS
        // uses the ordinary applicable state for this unconditional hidden edge.
        bool current = false;
        for (const auto &[name, state] : packages) {
            if (!installed_state(state))
                continue;
            auto fields = lower(name);
            auto end = fields.find('~');
            if (end == fields.npos)
                continue;
            auto token = fields.find('~', end + 1);
            if (token == fields.npos || fields.substr(end + 1, token - end - 1) != "31bf3856ad364e35")
                continue;
            auto lang = fields.find('~', token + 1);
            if (lang == fields.npos || lang + 1 >= fields.size() || fields[lang + 1] != '~')
                continue;
            auto sku = fields.substr(0, end);
            if (decl->editions.contains(sku))
                return false;
            if (sku == edition)
                current = true;
        }
        return current;
    }
    std::optional<uint32_t> state(const Mum &m, const S &name) {
        if (edition.empty() || !read)
            return {};
        auto now = binding(named_update(m, name));
        if (!now)
            return {};
        auto old = predecessor(m);
        if (!old)
            return {};
        auto source = old->identity.str();
        auto prior = binding(named_update(*old, name));
        if (!prior || prior->editions != now->editions || prior->child.family != now->child.family ||
            version(prior->child.ver) > version(now->child.ver))
            return {};
        auto child = prior->child.str();
        auto claims = owners.find(child);
        if (claims == owners.end())
            return {};
        auto caller = claims->second.find(lower(source));
        if (caller == claims->second.end() || caller->second != 0x30070)
            return {};
        for (const auto &[other, mark] : claims->second)
            if (other != caller->first && installed_state(mark & 0xffff))
                return {};
        for (const auto &[key, state] : packages)
            if (lower(key) == child && installed_state(state))
                return state;
        return {};
    }
    // An unchanged language/edition package can mention components which
    // this SKU never acquired. Only reuse that decision for the *identical*
    // unconditional, versioned edge, never for an absent new version.
    bool historical_server_metadata(const Mum &m, xmlNode *u, xmlNode *ci) {
        if (edition.empty())
            return false;
        auto count = xmlChildElementCount(ci);
        if (!count) {
            // A help link alone (SoftBlockLink, or FWLink on NetFx3 zh-CN 8457).
            if (!(attributes(ci, {"SoftBlockLink"}) && !attr(ci, "SoftBlockLink").empty()) &&
                !(attributes(ci, {"FWLink"}) && !attr(ci, "FWLink").empty()))
                return false;
        } else {
            auto server = children(ci, "ServerComponent"), version = children(ci, "Version");
            if (!attributes(ci, {}) || server.size() != 1 || version.size() > 1 ||
                count != server.size() + version.size())
                return false;
            if (!version.empty() &&
                (!attributes(version[0], {"Major", "Minor"}) || xmlChildElementCount(version[0])))
                return false;
        }
        auto old = predecessor(m);
        if (!old)
            return false;
        auto previous = named_update(*old, attr(u, "name"));
        if (!previous)
            return false;
        auto infos = children(previous, "customInformation");
        return infos.size() == 1 && same_declaration(infos[0], ci, 0, true);
    }
    bool historical_capability(const Mum &m, xmlNode *u, xmlNode *cap) {
        if (edition.empty())
            return false;
        auto ids = children(cap, "capabilityIdentity");
        if (!attributes(cap, {}) || xmlChildElementCount(cap) != 1 || ids.size() != 1 ||
            !attributes(ids[0], {"name", "language", "version"}) || attr(ids[0], "name").empty() ||
            xmlChildElementCount(ids[0]))
            return false;
        auto old = predecessor(m);
        if (!old)
            return false;
        auto previous = named_update(*old, attr(u, "name"));
        if (!previous)
            return false;
        auto caps = children(previous, "capability");
        return caps.size() == 1 && same_declaration(caps[0], cap);
    }
    bool unchanged_alias(const Mum &m, xmlNode *update) {
        if (xmlChildElementCount(update) != 1)
            return false;
        auto a = children(update, "applicable");
        if (a.size() != 1 || !attributes(a[0], {"disposition"}) || attr(a[0], "disposition") != "detect")
            return false;
        auto guards = children(a[0], "detectUpdate");
        if (xmlChildElementCount(a[0]) != 1 || guards.size() != 1 || !attributes(guards[0], {}) ||
            xmlChildElementCount(guards[0]) != 1)
            return false;
        auto link = xmlFirstElementChild(guards[0]);
        if (!is(link, "parent") || !attributes(link, {"name"}) || xmlChildElementCount(link) ||
            attr(link, "name") != attr(update, "name"))
            return false;
        auto old = predecessor(m);
        if (!old)
            return false;
        auto was = named_update(*old, attr(update, "name"));
        std::set<std::pair<S, S>> visiting;
        return was && same_declaration(was, update) && stable_controls(m, *old, a[0], 0, visiting);
    }
    bool unchanged_group(const Mum &m, xmlNode *update) {
        auto sel = children(update, "selectable");
        if (sel.size() != 1 || !attributes(sel[0], {"disposition"}) ||
            attr(sel[0], "disposition") != "staged")
            return false;
        auto def = children(sel[0], "detectNone");
        if (def.size() != 1 || xmlChildElementCount(sel[0]) != 1 || !attributes(def[0], {"default"}) ||
            xmlChildElementCount(def[0]))
            return false;
        for (auto n = xmlFirstElementChild(update); n; n = xmlNextElementSibling(n))
            if (!is(n, "selectable") && !is(n, "customInformation") && !is(n, "applicable"))
                return false;
        auto old = predecessor(m);
        if (!old || !same_registered_selector(m, *old, attr(update, "name"), false))
            return false;
        auto before = named_update(*old, attr(update, "name"));
        return before && same_declaration(before, update);
    }
    bool same_package_edge(const Mum &m, xmlNode *update, xmlNode *edge) {
        auto ci = children(update, "customInformation");
        if (ci.size() > 1 || (!ci.empty() && !historical_server_metadata(m, update, ci[0])))
            return false;
        if (xmlChildElementCount(update) != 1 + ci.size() || !is(edge, "package") ||
            xmlChildElementCount(edge) != 1 || !attributes(edge, {"integrate", "contained"}))
            return false;
        auto old = predecessor(m);
        if (!old)
            return false;
        auto was = named_update(*old, attr(update, "name"));
        if (!was || xmlChildElementCount(was) != 1 + ci.size())
            return false;
        auto refs = children(was, "package");
        if (refs.size() != 1)
            return false;
        auto other = refs.front();
        if (!is(other, "package") || !attributes(other, {"integrate", "contained"}) ||
            xmlChildElementCount(other) != 1 || attr(other, "integrate") != attr(edge, "integrate") ||
            attr(other, "contained") != attr(edge, "contained"))
            return false;
        return id(one(other, "assemblyIdentity")).str() == id(one(edge, "assemblyIdentity")).str();
    }
    bool installed_predecessor_declares(const Mum &m, xmlNode *n) {
        auto old = predecessor(m);
        if (!old)
            return false;
        for (auto ci : children(old->pkg, "customInformation"))
            for (auto child : children(ci, reinterpret_cast<const char *>(n->name)))
                if (attributes(ci, {}) && attributes(child, {}) && !xmlChildElementCount(child))
                    return true;
        return false;
    }
    std::optional<uint32_t> configured(const Mum &m, const S &name) {
        auto key = std::make_pair(m.identity.str(), lower(name));
        auto [it, fresh] = observed.emplace(key, std::nullopt);
        if (fresh)
            it->second = recorded(m, name);
        return it->second;
    }
    std::optional<uint32_t> parent_state(PackageMetadata &meta, const Mum &m, const S &name) {
        std::optional<uint32_t> found;
        // Several parents may be named (the ADAM-Client FOD package: its optional
        // feature package and Foundation); only those declaring `name` give
        // evidence, and they must agree.
        auto parents = children(m.pkg, "parent");
        if (parents.empty() || parents.size() > 8)
            return {};
        for (auto parent : parents)
            if (xmlChildElementCount(parent) != 1)
                return {};
        for (auto parent : parents)
            for (auto ref : children(parent, "assemblyIdentity")) {
                auto key = id(ref).str();
                if (!meta.contains(key + ".mum"))
                    continue;
                auto &owner = target[key];
                if (!owner) {
                    need(target.size() <= 128, "excessive edition feature parents");
                    auto bytes = meta.read(key + ".mum", 32U << 20);
                    charge(bytes.size());
                    owner = std::make_unique<Mum>(std::move(bytes));
                    need(owner->identity.str() == key, "unexpected edition feature parent");
                }
                auto proof = state(*owner, name);
                if (!proof)
                    proof = configured(*owner, name);
                if (proof) {
                    if (found && *found != *proof)
                        return {};
                    found = proof;
                }
            }
        return found;
    }
};
void parent_index(CbsPackageAction &action, xmlNode *parent) {
    const auto m = attr(parent, "integrate");
    if (m == "standalone")
        return; // no PackageDetect entry for standalone applicability
    unsigned mode = m.empty() || m == "separate" ? 2 : m == "delegate" ? 3 : m == "subsume" ? 4 : 0;
    need(mode, "unhandled PackageDetect mode");
    for (auto a : children(parent, "assemblyIdentity")) {
        const auto f = id(a).family;
        auto [it, fresh] = action.detect_packages.emplace(f, mode);
        need(fresh || it->second == mode, "conflicting PackageDetect declarations: " + f);
    }
}
std::pair<S, S> capability_identity(xmlNode *node) {
    need(is(node, "capabilityIdentity") && attributes(node, {"name", "language", "version"}) &&
             !xmlChildElementCount(node),
         "invalid capability identity");
    const auto name = attr(node, "name");
    need(!name.empty() && name.size() <= 220 &&
             name.find_first_not_of(
                 "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-") == S::npos,
         "invalid capability name");
    auto lang = lower(attr(node, "language"));
    if (lang == "neutral")
        lang.clear();
    need(lang.size() <= 35 && lang.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") == S::npos,
         "invalid capability language");
    for (size_t pos = 0; pos < lang.size();) {
        auto dash = lang.find('-', pos), end = dash == S::npos ? lang.size() : dash;
        need(pos < end && end - pos <= 8 && (dash == S::npos || dash + 1 < lang.size()),
             "invalid capability language tag");
        if (pos && (end - pos == 2 || end - pos == 4))
            for (auto j = pos; j < (end - pos == 2 ? end : pos + 1); ++j)
                if (lang[j] >= 'a' && lang[j] <= 'z')
                    lang[j] -= 32;
        pos = end + 1;
    }
    S v = attr(node, "version");
    if (!v.empty()) {
        auto dots = std::count(v.begin(), v.end(), '.');
        need(dots < 4, "invalid capability version");
        while (dots++ < 3)
            v = "0." + v;
        auto parts = version(v);
        v.clear();
        for (auto n : parts) {
            need(n <= 65535, "invalid capability version field");
            if (!v.empty())
                v += ".";
            v += std::to_string(n);
        }
    }
    return {name, name + "~~~" + lang + "~" + v};
}
void capability_declaration(xmlNode *n, CbsPackageAction *action, Ids &provided) {
    // osVersionMustMatch="true" (the 26100.10248 LA57, StorageManagement and other
    // FoD packages) changes nothing offline: DISM installs them with the LCU like any
    // other capability package (checked on .38 against SOFTWARE before and after).
    const bool os_match = xmlHasProp(n, BAD_CAST "osVersionMustMatch");
    need(attributes(n, {"osVersionMustMatch"}) && (!os_match || attr(n, "osVersionMustMatch") == "true") &&
             children(n, "capability").size() == 1,
         "unsupported capability declaration");
    for (auto d = xmlFirstElementChild(n); d; d = xmlNextElementSibling(d)) {
        need(attributes(d, {}), "unhandled capability declaration attribute");
        if (is(d, "satelliteInfo")) {
            for (auto ref = xmlFirstElementChild(d); ref; ref = xmlNextElementSibling(ref))
                need((is(ref, "require") || is(ref, "applyTo") || is(ref, "declare")) &&
                         attributes(ref, {"type", "value"}) && !xmlChildElementCount(ref) &&
                         (attr(ref, "type") == "language" || attr(ref, "type") == "arch") &&
                         !attr(ref, "value").empty(),
                     "unhandled capability satellite requirement");
            continue;
        }
        bool provider = is(d, "capability");
        need((provider || is(d, "dependency")) && xmlChildElementCount(d) == 1,
             "unhandled capability action");
        auto [name, identity] = capability_identity(one(d, "capabilityIdentity"));
        if (provider)
            provided.insert(name);
        if (action) {
            auto &index = provider ? action->capabilities : action->capability_dependencies;
            auto [it, added] = index.emplace(name, identity);
            need(added || it->second == identity, "ambiguous package capability registration");
        }
    }
}
// Resolve content needed to keep an optional package staged. These edges
// authorize storing content only; they never select live files or features.
Json::Value content_graph(PackageMetadata &meta, const Versions &inventory, const Ids &roots,
                          std::map<S, Ids> &pending, bool inspect_roots = false, bool install = false,
                          const CbsOwners &owners = {}, CbsExecution *execution = nullptr) {
    Json::Value result;
    result["roots"] = Json::Value(Json::arrayValue);
    for (const auto &root : roots)
        result["roots"].append(root);
    std::vector<S> queue(roots.begin(), roots.end());
    std::map<S, Ids> edges;
    Ids existing, leaves;
    // Install only: hidden children a newer installed version supersedes (owner
    // edge only), and children whose parents are all absent (not applicable).
    std::map<S, Ids> superseded;
    Ids inapplicable;
    size_t budget = 0;
    while (!queue.empty()) {
        std::vector<S> wave;
        queue.swap(wave);
        meta.prefetch_mums(wave);
        for (const auto &name : wave) {
            if (edges.contains(name) || existing.contains(name))
                continue;
            auto pos = name.rfind('~');
            auto v = version(name.substr(pos + 1));
            auto family = inventory.find(name.substr(0, pos));
            if (!(inspect_roots && roots.contains(name)) && family != inventory.end() &&
                std::any_of(family->second.begin(), family->second.end(), [&](const auto &x) {
                    return x.first == v && (installed_state(x.second) || (!install && x.second == 64));
                })) {
                existing.insert(name);
                continue;
            }
            need(edges.size() + existing.size() < 16384, "excessive staged CBS graph");
            auto &deps = edges[name];
            if (!meta.contains(name + ".mum")) {
                pending["missing_staged_content"].insert(name);
                continue;
            }
            auto raw = meta.read(name + ".mum", 32U << 20);
            budget += raw.size();
            need(budget <= 128U << 20, "excessive staged CBS metadata");
            CbsPackageAction *action = nullptr;
            if (execution) {
                auto [it, add] = execution->packages.try_emplace(name);
                if (add) {
                    action = &it->second;
                    action->state = 64;
                    action->mum_sha256 = mum_digest(raw);
                }
            }
            Mum m(std::move(raw));
            need(m.identity.str() == name, "staged package identity mismatch");
            if (install) {
                auto a = xmlDocGetRootElement(m.doc.get());
                need(xmlChildElementCount(a) == 2 && children(a, "assemblyIdentity").size() == 1 &&
                         children(a, "package").size() == 1,
                     "unhandled package assembly actions");
            }
            if (install && nested_parents(m.pkg, inventory, {}, true) != Match::installed)
                pending["unproved_install_parent"].insert(name);
            bool leaf = false;
            const bool feature_root = install && inspect_roots && roots.contains(name);
            for (auto n = m.pkg->children; n; n = n->next) {
                if (n->type != XML_ELEMENT_NODE)
                    continue;
                if (is(n, "parent")) {
                    if (action) {
                        std::vector<xmlNode *> parents{n};
                        for (size_t j = 0; j < parents.size(); ++j) {
                            for (auto nested : children(parents[j], "parent"))
                                parents.push_back(nested);
                            parent_index(*action, parents[j]);
                        }
                    }
                    continue;
                }
                if (is(n, "customInformation") && attributes(n, {})) {
                    // A staged Feature on Demand's DetachedOC marker does nothing
                    // until the package is installed (SmbDirect-FOD under a Home
                    // image's staged wrapper: only its package record, 0x40).
                    auto detached = [&](xmlNode *c) {
                        return !install && is(c, "DetachedOC") && attributes(c, {}) && !xmlChildElementCount(c);
                    };
                    for (auto c = n->children; c; c = c->next)
                        if (c->type == XML_ELEMENT_NODE && !desktop_metadata(c) &&
                            !language_feature_dependencies(c) && !detached(c))
                            pending["staged_metadata"].insert(name);
                    continue;
                }
                // A Feature on Demand or Update (EKB) root also names its
                // capability, display strings, servicing stack installer, PSFX
                // package metadata, and advisory download size.
                if (feature_root &&
                    (localized_strings(n) || feature_size_metadata(n) || ekb_size_metadata(n)))
                    continue;
                if (feature_root && is(n, "customInformation") && !xmlChildElementCount(n) &&
                    attributes(n, {"Version", "PackageFormat", "PSFXVersion", "PSFXDeltaFormat",
                                   "ExpressType"}))
                    continue;
                if (feature_root && is(n, "installerAssembly") && !xmlChildElementCount(n) &&
                    attr(n, "name") == "Microsoft-Windows-ServicingStack" &&
                    attr(n, "publicKeyToken") == "31bf3856ad364e35")
                    continue;
                // Any staged package may declare one (Client-Desktop-Required-
                // WOW64's arm64.x86 satellite under a staged ProfessionalEdition).
                if (is(n, "declareCapability")) {
                    Ids provided;
                    capability_declaration(n, nullptr, provided);
                    continue;
                }
                // A staged package's detected updates are indexed as an installed
                // one's (DISM ja-JP: UpdateDetect\NetFx2 names the staged NetFx2-OC
                // ja-JP, MicrosoftWindowsPowerShellV2 PowerShell-V2-Client ja-JP).
                if (action && is(n, "update"))
                    for (auto policy : children(n, "applicable"))
                        for (auto g : children(policy, "detectUpdate"))
                            for (auto ref : children(g, "parent"))
                                action->detect_updates.insert(attr(ref, "name"));
                // A staged package's selectable features are recorded undecided
                // (Updates\<feature> 255: Hyper-V-ClientEdition's seven under a
                // Home image's staged ProfessionalEdition). An update that only
                // declares such a feature has nothing else to stage.
                if (!install && is(n, "update")) {
                    if (action && !children(n, "selectable").empty())
                        action->selectable.insert(attr(n, "name"));
                    bool declaration = true;
                    for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c))
                        declaration = declaration &&
                                      (is(c, "selectable") || is(c, "applicable") || is(c, "customInformation"));
                    if (declaration && xmlChildElementCount(n))
                        continue;
                }
                // A noAutoMerge marker only keeps the child a distinct planner node
                // (Hyper-V's Undocked-Hypervisor-* edges in KB5129195).
                xmlNode *op = nullptr;
                if (is(n, "update") && xmlChildElementCount(n) == 1)
                    op = xmlFirstElementChild(n);
                else if (is(n, "update") && xmlChildElementCount(n) == 2) {
                    auto info = xmlFirstElementChild(n);
                    auto markers = is(info, "customInformation") && attributes(info, {}) &&
                                           xmlChildElementCount(info) == 1
                                       ? children(info, "noAutoMerge")
                                       : std::vector<xmlNode *>{};
                    if (markers.size() == 1 && attributes(markers[0], {}) && !xmlChildElementCount(markers[0]))
                        op = xmlNextElementSibling(info);
                }
                if (!op && !install && is(n, "update")) {
                    std::vector<xmlNode *> ops;
                    for (auto c = xmlFirstElementChild(n); c; c = xmlNextElementSibling(c))
                        if (!is(c, "customInformation") && !is(c, "applicable") && !is(c, "selectable"))
                            ops.push_back(c);
                    if (ops.empty())
                        continue;
                    if (std::all_of(ops.begin(), ops.end(),
                                    [](xmlNode *c) { return is(c, "component") || is(c, "driver"); })) {
                        for (auto c : ops)
                            (void)id(one(c, "assemblyIdentity"));
                        if (action)
                            action->component_updates[attr(n, "name")] = 64;
                        leaf = true;
                        continue;
                    }
                    if (ops.size() == 1)
                        op = ops[0];
                }
                if (!op) {
                    pending["staged_update_schema"].insert(name);
                    continue;
                }
                if (is(op, "component") || is(op, "driver")) {
                    (void)id(one(op, "assemblyIdentity"));
                    if (action)
                        action->component_updates[attr(n, "name")] = 64;
                    leaf = true;
                    continue;
                }
                // A plain or integrate="visible" edge is visible (relation 2):
                // Editions-Professional's Licenses-Professional under a Home
                // image's staged edition (0x40, Visibility 1, owner mark
                // 0x20040), and a staged ProfessionalEdition's Foundation edge
                // (Foundation 26100.1 keeps 0x70 and gains 0x20040).
                const bool plain =
                    !install && is(op, "package") && xmlChildElementCount(op) == 1 &&
                    (attributes(op, {}) ||
                     (attributes(op, {"integrate", "contained"}) && attr(op, "integrate") == "visible" &&
                      (attr(op, "contained") == "" || attr(op, "contained") == "false")));
                if (!plain &&
                    (!is(op, "package") || !attributes(op, {"integrate", "contained"}) ||
                     attr(op, "integrate") != "hidden" || xmlChildElementCount(op) != 1 ||
                     (attr(op, "contained") != "" && attr(op, "contained") != "true" &&
                      attr(op, "contained") != "false"))) {
                    pending["staged_package_edge"].insert(name);
                    continue;
                }
                auto child = id(one(op, "assemblyIdentity")).str();
                if (install) {
                    // A hidden edge can point to a feature whose content stays
                    // staged even when its owner is installed. Only promote a
                    // staged child along the same edge that staged its parent.
                    auto split = child.rfind('~');
                    auto target = version(child.substr(split + 1));
                    auto f = inventory.find(child.substr(0, split));
                    // A newer installed version supersedes the child: CBS keeps its
                    // state and records only the owner edge (DISM /Add-Package of
                    // the OpenSSH-Server 26100.1 FOD on 26100.9457 left LibreSSL
                    // and OpenSSH-Common 26100.1 Superseded beside 26100.9168/9444).
                    if (f != inventory.end() &&
                        std::any_of(f->second.begin(), f->second.end(), [&](const auto &x) {
                            return x.first > target && installed_state(x.second);
                        })) {
                        if (std::none_of(f->second.begin(), f->second.end(),
                                         [&](const auto &x) { return x.first == target; }))
                            pending["unregistered_superseded_dependency"].insert(child);
                        superseded[name].insert(child);
                        continue;
                    }
                    // A new child whose parents are all absent is not applicable:
                    // DISM neither stages nor registers it (OpenSSH-ServerOnly-
                    // AllowGroups needs ServerCore-Server-Common-Features).
                    if (f == inventory.end() && meta.contains(child + ".mum")) {
                        auto bytes = meta.read(child + ".mum", 32U << 20);
                        budget += bytes.size();
                        need(budget <= 128U << 20, "excessive staged CBS metadata");
                        Mum c(std::move(bytes));
                        need(c.identity.str() == child, "staged package identity mismatch");
                        if (nested_parents(c.pkg, inventory, {}, true) == Match::absent) {
                            inapplicable.insert(child);
                            continue;
                        }
                    }
                    if (f != inventory.end())
                        for (const auto &[v, state] : f->second) {
                            if (state == 0 || state == 80 || installed_state(state))
                                continue;
                            auto claims = owners.find(child);
                            bool ours = false;
                            if (claims != owners.end()) {
                                auto held = claims->second.find(name);
                                bool parent_was_staged =
                                    family != inventory.end() &&
                                    std::any_of(family->second.begin(), family->second.end(),
                                                [&](const auto &old) {
                                                    return old.first == version(m.identity.ver) &&
                                                           old.second == 64;
                                                });
                                ours = parent_was_staged && held != claims->second.end() &&
                                       held->second == 0x30040;
                            }
                            if (v != target || state != 64 || !ours)
                                pending["unproved_install_dependency"].insert(child);
                        }
                }
                if (action)
                    action->children.emplace(child, CbsOwnership{plain ? 2U : 3U, 64});
                if (deps.insert(child).second)
                    queue.push_back(child);
            }
            // A package with no content at all is a payload with nothing to
            // stage (Client-Features-Package010 7920 under a Home image's staged
            // ProfessionalEdition: an empty Feature Pack).
            const bool empty = [&] {
                for (auto n = xmlFirstElementChild(m.pkg); n; n = xmlNextElementSibling(n))
                    if (!is(n, "parent"))
                        return false;
                return true;
            }();
            if ((leaf || empty) && deps.empty())
                leaves.insert(name);
            // A staged package may carry its own components and staged children
            // together (NetFx3-OnDemand zh-CN 8457: NetFx3-FOD and NetFx3-WPF).
            else if (deps.empty())
                pending["staged_mixed_or_empty_package"].insert(name);
        }
    }
    // Return children before owners; an executor must verify existing packages
    // on its target disk before recording any owner edge.
    Ids visiting, done;
    result["packages"] = Json::Value(Json::arrayValue);
    auto order = [&](auto &self, const S &key, size_t depth) -> void {
        if (existing.contains(key) || done.contains(key))
            return;
        need(depth < 256 && visiting.insert(key).second, "cyclic or excessively deep staged CBS graph");
        Json::Value row;
        row["package"] = key;
        row["kind"] = leaves.contains(key) ? "payload" : "container";
        row["children"] = Json::Value(Json::arrayValue);
        for (const auto &child : edges.at(key)) {
            self(self, child, depth + 1);
            row["children"].append(child);
        }
        if (auto s = superseded.find(key); s != superseded.end())
            for (const auto &child : s->second)
                row["superseded"].append(child);
        visiting.erase(key);
        done.insert(key);
        result["packages"].append(std::move(row));
    };
    for (const auto &root : roots)
        order(order, root, 0);
    result["existing_identities"] = Json::Value(Json::arrayValue);
    for (const auto &name : existing)
        result["existing_identities"].append(name);
    result["existing_packages"] = Json::UInt64(existing.size());
    result["not_applicable"] = Json::Value(Json::arrayValue);
    for (const auto &name : inapplicable)
        result["not_applicable"].append(name);
    return result;
}
// Over-approximate package families reachable in this locked update. Do
// not inspect conditions here: a feature decision can only shrink this set.
Ids possible_families(PackageMetadata &meta, const Json::Value &roots) {
    Ids reached;
    std::vector<S> next;
    for (const auto &n : roots)
        next.push_back(n.asString());
    size_t budget = 0;
    while (!next.empty()) {
        std::vector<S> wave;
        for (auto &key : next)
            if (reached.insert(key).second && meta.contains(key + ".mum"))
                wave.push_back(std::move(key));
        next.clear();
        need(reached.size() <= 32768, "excessive potential package closure");
        meta.prefetch_mums(wave);
        for (auto &key : wave) {
            auto bytes = meta.read(key + ".mum", 32U << 20);
            budget += bytes.size();
            need(budget <= 256U << 20, "excessive potential package metadata");
            Mum package(std::move(bytes));
            need(package.identity.str() == key, "unexpected potential package identity");
            for (auto u : children(package.pkg, "update"))
                for (auto ref : children(u, "package"))
                    next.push_back(id(one(ref, "assemblyIdentity")).str());
        }
    }
    Ids families;
    for (const auto &name : reached)
        families.insert(name.substr(0, name.rfind('~')));
    return families;
}
bool absent_satellite(const Mum &m, const Versions &inventory, const Ids &reachable) {
    auto parents = children(m.pkg, "parent");
    if (parents.size() != 1)
        return false;
    auto p = parents[0];
    if (!attributes(p, {"integrate", "disposition", "set"}) || attr(p, "disposition") != "detect" ||
        (!attr(p, "integrate").empty() && attr(p, "integrate") != "separate") ||
        (!attr(p, "set").empty() && attr(p, "set") != "languageResources") ||
        xmlChildElementCount(p) != 1)
        return false;
    auto refs = children(p, "assemblyIdentity");
    if (refs.size() != 1)
        return false;
    auto parent = id(refs[0]);
    auto neutral = m.identity.family.substr(0, m.identity.family.rfind('~') + 1);
    return m.identity.family != neutral && parent.family == neutral && parent.ver == m.identity.ver &&
           !inventory.contains(m.identity.family) && !inventory.contains(neutral) &&
           !reachable.contains(neutral);
}
Json::Value payload_graph(PackageMetadata &meta, const Versions &inventory, const Json::Value &roots,
                          const CbsFeatures &features, const CbsOwners &owners, const Identity &rollup,
                          const CbsPackages &packages, const CbsReader &base_metadata, const S &edition,
                          CbsPackages *required, const Json::Value *potential_roots,
                          CbsExecution *execution, bool new_roots = false,
                          const Json::Value *staged_payloads = nullptr) {
    FixedEditionFeatures edition_features(edition, packages, owners, base_metadata, meta, features);
    OwnerUpgrades upgrades(packages, owners, base_metadata, inventory, roots, meta);
    std::vector<S> work;
    for (auto &n : roots)
        work.push_back(n.asString());
    Ids seen, components, drivers, external, separate, introduced, active, disabled, conditional,
        capabilities;
    // A language pack's packages are new to the image: each root whose family
    // the image lacks is introduced, as a new hidden split of an LCU is.
    if (new_roots)
        for (auto &n : roots) {
            auto key = n.asString();
            if (!inventory.contains(key.substr(0, key.rfind('~'))))
                introduced.insert(key);
        }
    std::map<S, Ids> pending, retained;
    struct FeatureDeclaration {
        Identity owner;
        S identifier, release;
        Ids features;
    };
    std::map<S, FeatureDeclaration> inherited;
    auto feature_names = [&](xmlNode *group) {
        Ids names;
        if (!is(group, "featureDependencies") || !attributes(group, {}))
            return names;
        for (auto c = group->children; c; c = c->next) {
            if (c->type != XML_ELEMENT_NODE)
                continue;
            auto name = lower(attr(c, "name"));
            if (!is(c, "feature") || !attributes(c, {"name"}) || xmlChildElementCount(c) ||
                name.empty() || name.size() > 200 ||
                name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.-") != S::npos ||
                !names.insert(name).second)
                return Ids{};
        }
        return names;
    };
    std::map<S, std::unique_ptr<Mum>> waiting;
    Versions planned;
    uint64_t budget = 0;
    auto same_state = [&](const Identity &i, bool exact, uint32_t state) {
        auto f = inventory.find(i.family);
        if (f == inventory.end())
            return false;
        auto v = version(i.ver);
        return std::any_of(f->second.begin(), f->second.end(), [&](auto &s) {
            return (state == 112 ? installed_state(s.second) : s.second == state) &&
                   (exact
                        ? s.first == v
                        : s.first[0] == v[0] && s.first[1] == v[1] && s.first[2] == v[2] && s.first < v);
        });
    };
    // A package edge with no integration attributes may reuse an existing
    // visible ownership relationship. Require an installed predecessor on
    // both ends from this OS branch, with its actual SOFTWARE owner marker.
    auto prior_visible_edge = [&](const Identity &parent, const Identity &child) {
        auto predecessor = [&](const S &full, const Identity &next) {
            auto pos = full.rfind('~');
            if (pos == S::npos || full.substr(0, pos) != next.family)
                return false;
            Identity prior{next.family, full.substr(pos + 1)};
            auto a = version(prior.ver), b = version(next.ver);
            return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a <= b &&
                   same_state(prior, true, 112);
        };
        bool found = false;
        auto prefix = child.family + "~";
        for (auto it = owners.lower_bound(prefix); it != owners.end() && it->first.starts_with(prefix);
             ++it) {
            if (!predecessor(it->first, child))
                continue;
            for (const auto &[name, mark] : it->second)
                if (predecessor(name, parent)) {
                    if ((mark >> 16) != 2 || !installed_state(mark & 0xffff))
                        return false;
                    found = true;
                }
        }
        return found;
    };
    // An installed version of this package recorded the update as following
    // its default selection (255).
    auto recorded_default = [&](const Mum &m, const S &name) {
        const auto &family = m.identity.family;
        for (auto it = features.lower_bound(family + "~"); it != features.end() && it->first.starts_with(family + "~");
             ++it) {
            Identity owner{family, it->first.substr(family.size() + 1)};
            if (!same_state(owner, true, 112))
                continue;
            auto hit = it->second.find(lower(name));
            if (hit != it->second.end() && hit->second == 255)
                return true;
        }
        return false;
    };
    auto feature_state = [&](const Mum &m, const S &name, bool &ambiguous) -> std::optional<uint32_t> {
        Ids families{m.identity.family};
        for (auto p : children(m.pkg, "parent"))
            for (auto ref : children(p, "assemblyIdentity"))
                families.insert(id(ref).family);
        std::optional<uint32_t> state;
        for (auto &family : families) {
            auto it = features.lower_bound(family + "~");
            for (; it != features.end() && it->first.starts_with(family + "~"); ++it) {
                Identity owner{family, it->first.substr(family.size() + 1)};
                if (!same_state(owner, true, 112))
                    continue;
                auto hit = it->second.find(lower(name));
                if (hit == it->second.end() || hit->second == 255)
                    continue;
                if (state && *state != hit->second) {
                    ambiguous = true;
                    return {};
                }
                state = hit->second;
            }
        }
        return state;
    };
    // The state of update `feature` of the installed packages a package names as
    // parents, from the image's own MUMs: a recorded selection, the selection's
    // default, an unconditional update (installed with its package), or an
    // applicability that detects its own parent's update (Browser-Package's
    // SMB1Browser detects SMB1-Package's SMB1Protocol).
    // The state of update `feature` of the installed packages a package names as
    // parents, from the image's own MUMs (language packs only). An update's state
    // is its recorded selection, else its default selection; one selected (or
    // with no selection) follows its applicability: installed when any detection
    // finds an installed update, of its own package or of a parent
    // (Browser-Package's SMB1Browser detects SMB1-Package's SMB1Protocol), and
    // staged when all of them are resolved and none is.
    std::map<S, std::shared_ptr<Mum>> installed_mums;
    std::function<std::optional<uint32_t>(xmlNode *, const S &, unsigned)> installed_feature;
    std::function<std::optional<uint32_t>(const S &, const Mum &, const S &, unsigned)> update_state =
        [&](const S &owner_key, const Mum &owner, const S &feature, unsigned depth) -> std::optional<uint32_t> {
        if (depth > 8)
            return {};
        if (auto f = features.find(owner_key); f != features.end())
            if (auto h = f->second.find(lower(feature)); h != f->second.end() && h->second != 255)
                return h->second;
        xmlNode *u = nullptr;
        for (auto c : children(owner.pkg, "update"))
            if (lower(attr(c, "name")) == lower(feature))
                u = c;
        if (!u)
            return {};
        auto sel = children(u, "selectable"), app = children(u, "applicable");
        if (sel.size() > 1 || app.size() > 1)
            return {};
        if (sel.size() == 1) {
            auto dn = children(sel[0], "detectNone");
            if (xmlChildElementCount(sel[0]) != 1 || dn.size() != 1 || !attributes(dn[0], {"default"}))
                return {};
            if (attr(dn[0], "default") != "true")
                return 64;
        }
        if (app.empty())
            return 112;
        if (attr(app[0], "disposition") != "detect" && attr(app[0], "disposition") != "staged")
            return {};
        bool unresolved = false;
        for (auto d = xmlFirstElementChild(app[0]); d; d = xmlNextElementSibling(d)) {
            if (!is(d, "detectUpdate") || xmlChildElementCount(d) != 1)
                return {};
            auto ref = xmlFirstElementChild(d);
            auto name = attr(ref, "name");
            std::optional<uint32_t> r;
            if (is(ref, "update"))
                r = update_state(owner_key, owner, name, depth + 1);
            else if (is(ref, "parent"))
                r = installed_feature(owner.pkg, name, depth + 1);
            else
                return {};
            if (r && installed_state(*r))
                return 112;
            if (!r)
                unresolved = true;
        }
        if (unresolved)
            return {};
        return 64;
    };
    installed_feature = [&](xmlNode *pkg, const S &feature, unsigned depth) -> std::optional<uint32_t> {
        if (depth > 8 || !base_metadata)
            return {};
        std::optional<uint32_t> found;
        for (auto p : children(pkg, "parent"))
            for (auto ref : children(p, "assemblyIdentity")) {
                const auto family = id(ref).family;
                for (const auto &[name, st] : packages) {
                    auto low = lower(name);
                    if (!installed_state(st) || !low.starts_with(family + "~") ||
                        low.find('~', family.size() + 1) != S::npos)
                        continue;
                    auto &owner = installed_mums[low];
                    if (!owner) {
                        std::vector<uint8_t> bytes;
                        try {
                            bytes = base_metadata("/Windows/servicing/Packages/" + name + ".mum");
                        } catch (const std::exception &) {
                            continue;
                        }
                        need(installed_mums.size() <= 4096, "excessive installed feature parents");
                        owner = std::make_shared<Mum>(std::move(bytes));
                    }
                    // A parent without the update passes the detection on to its own
                    // parents (NetFx4-WCF-US-OC's NetFx4-AdvSrvs is NetFx4-US-OC's).
                    bool declared = false;
                    for (auto c : children(owner->pkg, "update"))
                        declared = declared || lower(attr(c, "name")) == lower(feature);
                    auto s = declared ? update_state(low, *owner, feature, depth)
                                      : installed_feature(owner->pkg, feature, depth + 1);
                    if (!s)
                        continue;
                    if (found && *found != *s)
                        return {};
                    found = s;
                }
            }
        return found;
    };
    // A detected update declared by a parent the image only stages (every version
    // 0x40, none installed) cannot be installed, so its content stays staged:
    // ADAM-Client-Package is staged on the arm64 26100.1 client, and the x64
    // reference stages every ADAM-Client-OptGroup package even with it installed.
    auto staged_parent_feature = [&](xmlNode *pkg, const S &feature) -> std::optional<uint32_t> {
        if (!base_metadata)
            return {};
        std::optional<uint32_t> found;
        for (auto p : children(pkg, "parent"))
            for (auto ref : children(p, "assemblyIdentity")) {
                const auto family = id(ref).family;
                bool installed = false;
                S staged;
                for (const auto &[name, st] : packages) {
                    auto low = lower(name);
                    if (!low.starts_with(family + "~") || low.find('~', family.size() + 1) != S::npos)
                        continue;
                    if (installed_state(st))
                        installed = true;
                    else if (st == 64)
                        staged = name;
                }
                if (installed || staged.empty())
                    continue;
                std::vector<uint8_t> bytes;
                try {
                    bytes = base_metadata("/Windows/servicing/Packages/" + staged + ".mum");
                } catch (const std::exception &) {
                    continue;
                }
                Mum owner(std::move(bytes));
                bool declared = false;
                for (auto c : children(owner.pkg, "update"))
                    declared = declared || lower(attr(c, "name")) == lower(feature);
                if (!declared)
                    continue;
                found = 64;
            }
        return found;
    };
    CbsExecution draft;
    // Feature states decided per package family and lowercase update name: a
    // language package detects its neutral parent's decision, even when the
    // parent it names (ServerCommon 8457) ships as a later version (9457).
    std::map<std::pair<S, S>, uint32_t> decided;
    std::map<S, S> hashes;
    auto edge = [&](CbsPackageAction *action, const S &child, unsigned kind, unsigned request) {
        if (!action)
            return;
        auto [i, inserted] = action->children.emplace(child, CbsOwnership{kind, request});
        need(inserted || i->second.relation == kind, "inconsistent package ownership mode");
        i->second.request = std::max(i->second.request, request);
    };
    Ids staged_roots, staged_components, staged_drivers;
    // Rollup payloads whose wrapper's parent the image only stages (a Core
    // image's ProfessionalEdition and SmbDirect-FOD): CBS stages the whole
    // subtree, as the 26200.8037 Home image records it.
    if (staged_payloads)
        for (const auto &p : *staged_payloads)
            staged_roots.insert(p.asString());
    auto consider = [&](const Identity &i, bool other_package, bool new_hidden_edge, bool promote_staged = false) {
        auto key = i.str();
        if (same_state(i, true, 112)) {
            external.insert(key);
            return;
        }
        bool supplied = meta.contains(key + ".mum");
        if (other_package) {
            // A checkpoint may split a new payload out of an installed
            // parent. Only admit an explicitly required hidden package whose
            // family was absent and whose MUM is actually in this MSU. Its own
            // parent predicates and payload still have to pass independently.
            // A language pack supplies every package it names: each is new and
            // its own parents decide whether it is installed or staged.
            if (supplied && (new_hidden_edge || new_roots) &&
                (!inventory.contains(i.family) || (promote_staged && same_state(i, false, 64))))
                introduced.insert(key);
            else if (!supplied || !same_state(i, false, 112)) {
                if (supplied && (same_state(i, true, 64) || same_state(i, false, 64)))
                    staged_roots.insert(key);
                else
                    pending["external_package_state"].insert(key);
                return;
            } else
                separate.insert(key);
        }
        // A new package contained in an admitted parent (KB5129195's
        // RecDisc-SDP-removable) may carry its own required hidden children
        // (BootEnvironment-Dvd), like a new hidden split.
        if (!other_package && supplied && !inventory.contains(i.family))
            introduced.insert(key);
        if (supplied)
            work.push_back(key);
        else
            pending["missing_package_manifest"].insert(key);
    };
    bool consult_owners = false;
    bool defer_languages = true;
    for (;;) {
        meta.prefetch_mums(work);
        while (!work.empty()) {
            auto key = std::move(work.back());
            work.pop_back();
            if (!seen.insert(key).second)
                continue;
            need(seen.size() <= 16384, "excessive CBS payload graph");
            auto bytes = meta.read(key + ".mum", 32U << 20);
            budget += bytes.size();
            need(budget <= 256U << 20, "excessive CBS payload metadata");
            auto digest = execution ? mum_digest(bytes) : S{};
            auto m = std::make_unique<Mum>(std::move(bytes));
            need(m->identity.str() == key, "unexpected CBS payload identity");
            if (execution)
                hashes.emplace(key, std::move(digest));
            waiting.emplace(key, std::move(m));
        }
        bool made_progress = false;
        bool deferred = false;
        for (auto it = waiting.begin(); it != waiting.end();) {
            auto &[key, ptr] = *it;
            auto &m = *ptr;
            // A language package detects feature decisions of its neutral
            // package (IIS-ASP-ServerCommon); admit the neutral one first.
            if (defer_languages && !m.identity.family.ends_with("~")) {
                auto prefix = m.identity.family.substr(0, m.identity.family.rfind('~') + 1) + "~";
                if (auto n = waiting.lower_bound(prefix); n != waiting.end() && n->first.starts_with(prefix)) {
                    deferred = true;
                    ++it;
                    continue;
                }
            }
            // Likewise a package detecting a feature of a parent named with
            // disposition="detect" (ADAM-Client-FOD arm64.x86 of its arm64 package)
            // waits until that parent decided it.
            if (defer_languages) {
                bool parent_waiting = false;
                for (auto p : children(m.pkg, "parent"))
                    if (attr(p, "disposition") == "detect")
                        for (auto ref : children(p, "assemblyIdentity"))
                            if (auto k = id(ref).str(); k != key && waiting.contains(k))
                                parent_waiting = true;
                if (parent_waiting) {
                    deferred = true;
                    ++it;
                    continue;
                }
            }
            if (nested_parents(m.pkg, inventory, planned) != Match::installed) {
                if (introduced.contains(key) && only_names_owners(children(m.pkg, "parent")))
                    retained["owner_delegated_parent"].insert(key);
                else if (!consult_owners || !upgrades.qualifies(m, active)) {
                    ++it;
                    continue;
                } else
                    retained["upgraded_installed_parent_binding"].insert(key);
            }
            auto action = execution ? &draft.packages[key] : nullptr;
            if (action) {
                action->mum_sha256 = hashes.at(key);
                auto root = xmlDocGetRootElement(m.doc.get());
                need(xmlChildElementCount(root) == 2 && children(root, "package").size() == 1 &&
                         children(root, "assemblyIdentity").size() == 1,
                     "unhandled assembly action");
                auto parents = children(m.pkg, "parent");
                for (size_t j = 0; j < parents.size(); ++j) {
                    auto pp = parents[j];
                    for (auto nested : children(pp, "parent"))
                        parents.push_back(nested);
                    parent_index(*action, pp);
                }
            }
            active.insert(key);
            planned[m.identity.family].emplace_back(version(m.identity.ver), 112);
            made_progress = true;
            for (auto n = m.pkg->children; n; n = n->next) {
                if (n->type != XML_ELEMENT_NODE || is(n, "parent"))
                    continue;
                if (is(n, "declareCapability")) {
                    capability_declaration(n, action, capabilities);
                    continue;
                }
                if (localized_strings(n)) {
                    retained["package:localizedStrings"].insert(key);
                    continue;
                }
                if (!is(n, "update")) {
                    if (is(n, "customInformation")) {
                        for (auto c = n->children; c; c = c->next)
                            if (c->type == XML_ELEMENT_NODE) {
                                auto tag = S(reinterpret_cast<const char *>(c->name));
                                if (new_roots && !inventory.contains(m.identity.family) &&
                                    is(c, "featureDependencies") && !feature_names(c).empty()) {
                                    retained["new_language_feature_requirements"].insert(key);
                                    continue;
                                }
                                if (base_metadata && is(c, "featureDependencies") && attributes(n, {}) &&
                                    (attr(m.pkg, "releaseType") == "Feature Pack" ||
                                     (attr(m.pkg, "releaseType") == "Language Pack" &&
                                      !m.identity.family.ends_with("~"))) &&
                                    children(m.pkg, "customInformation").size() == 1 &&
                                    children(n, "featureDependencies").size() == 1) {
                                    auto names = feature_names(c);
                                    if (!names.empty()) {
                                        inherited.emplace(key, FeatureDeclaration{
                                                                   m.identity, attr(m.pkg, "identifier"),
                                                                   attr(m.pkg, "releaseType"),
                                                                   std::move(names)});
                                        continue;
                                    }
                                }
                                bool language_ui =
                                    attributes(n, {"LPType", "LPTargetSPLevel"}) &&
                                    attr(n, "LPType") == "Client" &&
                                    // KB5043080 left the level unexpanded; KB5129195 says 0.
                                    (attr(n, "LPTargetSPLevel") == "$(build.lptargetsplevel)" ||
                                     attr(n, "LPTargetSPLevel") == "0") &&
                                    attr(m.pkg, "releaseType") == "Language Pack" &&
                                    is(c, "OptionalFeatures");
                                if (attributes(n, {}) && is(c, "DetachedOC") && attributes(c, {}) &&
                                    !xmlChildElementCount(c) &&
                                    edition_features.installed_predecessor_declares(m, c))
                                    retained["unchanged_detached_optional_component"].insert(key);
                                else if ((attributes(n, {}) || language_ui) && desktop_metadata(c))
                                    retained[tag].insert(key);
                                else
                                    pending["metadata:" + tag].insert(key);
                            }
                    } else
                        pending["package:" + S(reinterpret_cast<const char *>(n->name))].insert(key);
                    continue;
                }
                const S update_name = attr(n, "name");
                need(!update_name.empty() && update_name.size() <= 2048,
                     "missing or invalid CBS update name");
                if (action) {
                    for (auto policy : children(n, "applicable"))
                        for (auto g : children(policy, "detectUpdate"))
                            for (auto ref : children(g, "parent"))
                                action->detect_updates.insert(attr(ref, "name"));
                    if (!children(n, "selectable").empty() &&
                        !edition_features.mandatory_on_this_edition(n))
                        action->selectable.insert(update_name);
                }
                S feature;
                std::optional<uint32_t> fixed_state;
                bool detect_parent = false, staged_applicable = false, default_installed = false,
                     ekb_enabled = false;
                // A language pack's new package: each conditional update follows
                // the installed updates it detects (NetFx4-WCF ja-JP's
                // WCF-HTTP-Activation45 detects its own WCF-Services45 and
                // NetFx4's NetFx4-AdvSrvs), and its descriptions are display data.
                const bool new_language_package = new_roots && !inventory.contains(m.identity.family);
                bool language_decided = false;
                if (new_language_package &&
                    (!children(n, "applicable").empty() || !children(n, "selectable").empty())) {
                    if (auto st = update_state(key, m, attr(n, "name"), 0)) {
                        feature = attr(n, "name");
                        fixed_state = st;
                        language_decided = true;
                        retained["language_update_detection"].insert(key + " / " + feature);
                    }
                }
                std::vector<S> staged_detects;
                bool supported = true, no_merge = false, fixed_required = false;
                // Applicable and selectable can occur on the SAME update.
                // Retain the joint effect only after comparing both original
                // predicates and the receipts of every affected deployment.
                if (edition_features.unchanged_alias(m, n)) {
                    retained["unchanged_feature_alias"].insert(key + " / " + attr(n, "name"));
                    continue;
                }
                const bool joint = !language_decided &&
                    children(n, "applicable").size() == 1 && children(n, "selectable").size() == 1;
                if (joint) {
                    auto name = attr(n, "name");
                    if (edition_features.unchanged_group(m, n))
                        retained["unchanged_feature_group"].insert(key + " / " + name);
                    else if (auto proof = edition_features.configured(m, name)) {
                        feature = name;
                        fixed_state = proof;
                    } else if (auto sel = children(n, "selectable").front(); !inventory.contains(m.identity.family) &&
                               attr(sel, "disposition") == "staged" && attributes(sel, {"disposition"}) &&
                               xmlChildElementCount(sel) == 1 && children(sel, "detectNone").size() == 1 &&
                               attributes(children(sel, "detectNone")[0], {"default"}) &&
                               attr(children(sel, "detectNone")[0], "default") == "false" &&
                               !xmlChildElementCount(children(sel, "detectNone")[0])) {
                        // A feature new to this image that is not selected by default
                        // stays staged whatever its applicability (Sysmon-Service,
                        // ActiveDirectory-DS-LDS-Tools).
                        feature = name;
                        fixed_state = 64;
                        retained["new_feature_default"].insert(key + " / " + name);
                    } else {
                        pending["combined_feature_state"].insert(key + " / " + name);
                        continue;
                    }
                }
                for (auto x = n->children; x; x = x->next) {
                    if (x->type != XML_ELEMENT_NODE || is(x, "package") || is(x, "component") ||
                        is(x, "driver"))
                        continue;
                    if (joint && (is(x, "applicable") || is(x, "selectable")))
                        continue;
                    if (language_decided && (is(x, "applicable") || is(x, "selectable")))
                        continue;
                    if (new_language_package && is(x, "customInformation")) {
                        retained["language_update_description"].insert(key + " / " + attr(n, "name"));
                        continue;
                    }
                    if (is(x, "customInformation") &&
                        edition_features.historical_server_metadata(m, n, x)) {
                        retained["unchanged_server_feature_description"].insert(key);
                        continue;
                    }
                    if (is(x, "capability") && edition_features.historical_capability(m, n, x)) {
                        retained["unchanged_feature_capability"].insert(key + " / " + attr(n, "name"));
                        continue;
                    }
                    // A language package may add the Server Manager description of
                    // its neutral package's feature as an update of its own with
                    // nothing else (Telnet-Client zh-CN 7309, TelnetClient): it
                    // carries no content and no applicability. A package new to this
                    // image (Sysmon) has no earlier description to compare.
                    if (is(x, "customInformation") &&
                        ((xmlChildElementCount(n) == 1 && !m.identity.family.ends_with("~")) ||
                         !inventory.contains(m.identity.family)) &&
                        attributes(x, {}) &&
                        children(x, "ServerComponent").size() == 1 && xmlChildElementCount(x) == 1) {
                        retained["language_server_component_description"].insert(key + " / " + attr(n, "name"));
                        continue;
                    }
                    if (is(x, "customInformation") && attributes(x, {}) &&
                        xmlChildElementCount(x) == 1) {
                        auto markers = children(x, "noAutoMerge");
                        if (markers.size() == 1 && attributes(markers[0], {}) &&
                            !xmlChildElementCount(markers[0])) {
                            // The planner keeps each owning package as a distinct node.
                            retained["noAutoMerge"].insert(key);
                            no_merge = true;
                            continue;
                        }
                    }
                    // Staged applicability over several detections (the 25h2 EKB
                    // wrappers: one block per Enablement package, or one block naming
                    // both).
                    if (is(x, "applicable") && attr(x, "disposition") == "staged" &&
                        attributes(x, {"disposition"}) && (staged_applicable || feature.empty()) &&
                        (xmlChildElementCount(x) > 1 || !staged_detects.empty())) {
                        std::vector<S> names;
                        for (auto d = xmlFirstElementChild(x); d; d = xmlNextElementSibling(d)) {
                            auto p = children(d, "parent");
                            if (!is(d, "detectUpdate") || !attributes(d, {}) || xmlChildElementCount(d) != 1 ||
                                p.size() != 1 || !attributes(p[0], {"name"}) || xmlChildElementCount(p[0]) ||
                                attr(p[0], "name").empty()) {
                                names.clear();
                                break;
                            }
                            names.push_back(attr(p[0], "name"));
                        }
                        if (!names.empty()) {
                            if (feature.empty())
                                feature = names.front();
                            detect_parent = staged_applicable = true;
                            staged_detects.insert(staged_detects.end(), names.begin(), names.end());
                            continue;
                        }
                    }
                    if (is(x, "applicable") &&
                        (attr(x, "disposition") == "detect" || attr(x, "disposition") == "staged") &&
                        attributes(x, {"disposition"})) {
                        auto ds = children(x, "detectUpdate");
                        if (ds.size() == 1 && xmlChildElementCount(x) == 1 &&
                            xmlChildElementCount(ds[0]) == 1 && attributes(ds[0], {})) {
                            auto local = children(ds[0], "update");
                            if (local.size() == 1 && attributes(local[0], {"name"}) &&
                                !xmlChildElementCount(local[0]) && feature.empty() &&
                                attr(x, "disposition") == "detect") {
                                feature = attr(local[0], "name");
                                if (!feature.empty()) {
                                    fixed_state = edition_features.configured(m, feature);
                                    // An unconditional update of this package (no selectable
                                    // or applicable: NetFx4 for AutoNgenEnable_3_5) is
                                    // installed with the package; CBS records no state for it.
                                    if (!fixed_state)
                                        for (auto u : children(m.pkg, "update"))
                                            if (attr(u, "name") == feature && children(u, "selectable").empty() &&
                                                children(u, "applicable").empty()) {
                                                fixed_state = 112;
                                                retained["unconditional_local_update"].insert(key + " / " + feature);
                                            }
                                    continue;
                                }
                            }
                            auto p = children(ds[0], "parent");
                            if (p.size() == 1 && attributes(p[0], {"name"}) &&
                                !xmlChildElementCount(p[0]) && feature.empty()) {
                                feature = attr(p[0], "name");
                                detect_parent = !feature.empty();
                                staged_applicable = attr(x, "disposition") == "staged";
                                if (staged_applicable)
                                    staged_detects.push_back(feature);
                                if (detect_parent)
                                    continue;
                            }
                        }
                    }
                    if (is(x, "applicable") && feature.empty()) {
                        auto proof = edition_features.configured(m, attr(n, "name"));
                        if (proof) {
                            fixed_state = proof;
                            feature = attr(n, "name");
                            retained["unchanged_conditional_effect"].insert(key + " / " + feature);
                            continue;
                        }
                    }
                    if (is(x, "selectable") && feature.empty()) {
                        if (edition_features.mandatory_on_this_edition(n)) {
                            retained["nonselectable_on_installed_edition"].insert(key + " / " +
                                                                                  attr(n, "name"));
                            fixed_required = true;
                            continue;
                        }
                        if (edition_features.unchanged_group(m, n)) {
                            retained["unchanged_feature_group"].insert(key + " / " + attr(n, "name"));
                            continue;
                        }
                        auto proof = edition_features.configured(m, attr(n, "name"));
                        if (proof) {
                            fixed_state = proof;
                            feature = attr(n, "name");
                            continue;
                        }
                        auto name = attr(n, "name");
                        fixed_state = edition_features.state(m, name);
                        if (fixed_state) {
                            feature = name;
                            continue;
                        }
                        // Evaluate only the simple already-configured feature case.
                        auto ds = children(x, "detectNone");
                        if (ds.size() == 1 && xmlChildElementCount(x) == 1 &&
                            attr(ds[0], "default") == "true" && attr(x, "disposition") == "absent" &&
                            attributes(x, {"disposition"}) && attributes(ds[0], {"default"}) &&
                            !xmlChildElementCount(ds[0])) {
                            feature = attr(n, "name");
                            if (!feature.empty())
                                continue;
                        }
                        // A feature new to this image takes its default: RSAT
                        // ServerManager-Tools (default false) arrives staged, Recall 1591
                        // (default true, installed in the reference 1742 image) installed.
                        // An installed predecessor that recorded the default (Updates
                        // value 255: Recall 1591 -> 9457) keeps following it.
                        if (ds.size() == 1 && xmlChildElementCount(x) == 1 &&
                            (attr(ds[0], "default") == "false" || attr(ds[0], "default") == "true") &&
                            (attr(x, "disposition") == "staged" ||
                             (attr(x, "disposition") == "absent" && attr(ds[0], "default") == "false")) &&
                            attributes(x, {"disposition"}) && attributes(ds[0], {"default"}) &&
                            !xmlChildElementCount(ds[0]) &&
                            (!inventory.contains(m.identity.family) || recorded_default(m, attr(n, "name"))) &&
                            !attr(n, "name").empty()) {
                            feature = attr(n, "name");
                            fixed_state = attr(ds[0], "default") == "true" ? 112
                                          : attr(x, "disposition") == "absent" ? 0
                                                                               : 64;
                            default_installed = *fixed_state == 112;
                            retained["new_feature_default"].insert(key + " / " + feature);
                            continue;
                        }
                    }
                    pending["update:" + S(reinterpret_cast<const char *>(x->name))].insert(key);
                    supported = false;
                }
                if (!supported)
                    continue;
                if (!feature.empty()) {
                    bool ambiguous = false;
                    auto state = feature_state(m, feature, ambiguous);
                    if (ambiguous) {
                        pending["conflicting_feature_state"].insert(key + " / " + feature);
                        continue;
                    }
                    if (detect_parent && !fixed_state && !state)
                        fixed_state = edition_features.parent_state(meta, m, feature);
                    if (new_roots && detect_parent && !fixed_state && !state) {
                        fixed_state = installed_feature(m.pkg, feature, 0);
                        if (fixed_state)
                            retained["installed_parent_feature"].insert(key + " / " + feature);
                    }
                    if (detect_parent && !fixed_state && !state) {
                        fixed_state = staged_parent_feature(m.pkg, feature);
                        if (fixed_state)
                            retained["staged_parent_feature"].insert(key + " / " + feature);
                    }
                    if (detect_parent && !fixed_state && !state)
                        for (auto p : children(m.pkg, "parent"))
                            for (auto ref : children(p, "assemblyIdentity"))
                                if (auto d = decided.find({id(ref).family, lower(feature)}); d != decided.end()) {
                                    fixed_state = d->second;
                                    retained["parent_feature_decision"].insert(key + " / " + feature);
                                }
                    if (!state && !fixed_state && detect_parent) {
                        fixed_state = edition_features.configured(m, attr(n, "name"));
                        if (fixed_state)
                            retained["unchanged_conditional_effect"].insert(key + " / " +
                                                                            attr(n, "name"));
                    }
                    // A staged applicability whose detection names a Version
                    // Enablement update declared by an installed parent (e.g.
                    // KB5073122/KB5054156 installed before the LCU) promotes
                    // the gated EKB payload to installed (112).
                    if (staged_applicable && detect_parent) {
                        if (!state && !fixed_state) {
                            for (const S &name : staged_detects) {
                                if (lower(name).find("enablement") == S::npos)
                                    continue;
                                auto r = installed_feature(m.pkg, name, 0);
                                if (r && installed_state(*r)) {
                                    fixed_state = 112;
                                    ekb_enabled = true;
                                    retained["installed_parent_feature"].insert(key + " / " + name);
                                    break;
                                }
                            }
                        } else if ((state && installed_state(*state)) ||
                                   (fixed_state && installed_state(*fixed_state))) {
                            for (const S &name : staged_detects) {
                                if (lower(name).find("enablement") != S::npos) {
                                    ekb_enabled = true;
                                    break;
                                }
                            }
                        }
                    }
                    // A staged applicability whose detection names an update no
                    // installed or planned parent records (the Enablement package's,
                    // absent here) leaves the content staged: the reference keeps
                    // the Ge-Beta-Version EKB packages at 64 under their wrappers.
                    if (!state && !fixed_state && staged_applicable &&
                        std::all_of(staged_detects.begin(), staged_detects.end(), [&](const S &name) {
                            bool unclear = false;
                            return !feature_state(m, name, unclear) && !unclear;
                        })) {
                        fixed_state = 64;
                        retained["undetected_staged_update"].insert(key + " / " + feature);
                    }
                    if (!state && !fixed_state && !detect_parent)
                        fixed_state = edition_features.configured(m, attr(n, "name"));
                    if (fixed_state) {
                        if (state && *state != *fixed_state) {
                            pending["conflicting_feature_state"].insert(key + " / " + feature);
                            continue;
                        }
                        state = fixed_state;
                        retained["preserved_feature_selection"].insert(key + " / " + feature);
                    }
                    if (!state || (!installed_state(*state) && *state != 64 && *state != 0)) {
                        pending["optional_feature_state"].insert(key + " / " + feature);
                        continue;
                    }
                    conditional.insert(key + " / " + feature);
                    decided[{m.identity.family, lower(attr(n, "name"))}] = *state;
                    if (!installed_state(*state)) {
                        disabled.insert(key + " / " + feature);
                        if (*state == 64) {
                            for (auto op = xmlFirstElementChild(n); op; op = xmlNextElementSibling(op)) {
                                if (is(op, "component") || is(op, "driver")) {
                                    if (action)
                                        action->component_updates[update_name] = 64;
                                    auto c = id(one(op, "assemblyIdentity")).str();
                                    (is(op, "driver") ? staged_drivers : staged_components).insert(c);
                                } else if (is(op, "package")) {
                                    auto child = id(one(op, "assemblyIdentity"));
                                    if (!attributes(op, {"integrate", "contained"}) ||
                                        attr(op, "integrate") != "hidden" ||
                                        xmlChildElementCount(op) != 1)
                                        pending["staged_feature_edge"].insert(child.str());
                                    else {
                                        edge(action, child.str(), 3, 64);
                                        if (!same_state(child, true, 112))
                                            staged_roots.insert(child.str());
                                    }
                                }
                            }
                        }
                        continue;
                    }
                }
                for (auto x = n->children; x; x = x->next) {
                    if (is(x, "driver") || is(x, "component")) {
                        auto i = id(one(x, "assemblyIdentity"));
                        if (action)
                            action->component_updates[update_name] = 112;
                        (is(x, "driver") ? drivers : components).insert(i.str());
                        continue;
                    }
                    if (!is(x, "package"))
                        continue;
                    auto i = id(one(x, "assemblyIdentity"));
                    auto contained = attr(x, "contained"), mode = attr(x, "integrate");
                    if (mode.empty() && attributes(x, {}) && xmlChildElementCount(x) == 1 && new_roots &&
                        !inventory.contains(i.family)) {
                        mode = "visible";
                        retained["language_visible_edge"].insert(i.str());
                    }
                    if (mode.empty() && attributes(x, {}) && xmlChildElementCount(x) == 1 &&
                        prior_visible_edge(m.identity, i)) {
                        mode = "visible";
                        retained["visible_owner_upgrade"].insert(i.str());
                    }
                    // A plain edge to a family the image only stages installs it
                    // visibly: a Home image's Editions-Core 8037 gains Licenses-
                    // Professional, staged at 1742 under Editions-Professional
                    // (0x40); 8037 is 0x70, Visibility 1, owner mark 0x20070.
                    if (mode.empty() && attributes(x, {}) && xmlChildElementCount(x) == 1) {
                        auto f = inventory.find(i.family);
                        if (f != inventory.end() && !f->second.empty() &&
                            std::all_of(f->second.begin(), f->second.end(),
                                        [](const auto &s) { return s.second == 64; })) {
                            mode = "visible";
                            retained["staged_family_visible_edge"].insert(i.str());
                        }
                    }
                    if ((mode != "visible" && mode != "hidden" && mode != "liberate") ||
                        (contained != "" && contained != "true" && contained != "false")) {
                        pending["integration_mode"].insert(i.str());
                        continue;
                    }
                    if (!attributes(x, {"integrate", "contained"}) || xmlChildElementCount(x) != 1) {
                        pending["package_edge_schema"].insert(i.str());
                        continue;
                    }
                    const auto exact = i.str();
                    if (!meta.contains(exact + ".mum") && !same_state(i, true, 112) &&
                        edition_features.same_package_edge(m, n, x)) {
                        if (!inventory.contains(i.family)) {
                            retained["unchanged_absent_reference"].insert(exact);
                            continue;
                        }
                        if (same_state(i, true, 64)) {
                            edge(action, exact, mode == "hidden" ? 3 : mode == "visible" ? 2 : 4, 112);
                            staged_roots.insert(exact);
                            continue;
                        }
                    }
                    const bool active_detect_split =
                        staged_applicable && detect_parent && !inventory.contains(i.family) &&
                        meta.contains(exact + ".mum");
                    const size_t expected_children =
                        (no_merge ? 1U : 0U) +
                        (fixed_required || default_installed ? 1U : 0U) +
                        ((ekb_enabled || active_detect_split) ? children(n, "applicable").size() : 0U) +
                        ((ekb_enabled || active_detect_split) ? children(n, "package").size() : 1U);
                    const bool required_split =
                        mode == "hidden" &&
                        (feature.empty() || default_installed || ekb_enabled || active_detect_split) &&
                        xmlChildElementCount(n) == expected_children &&
                        (same_state(m.identity, false, 112) || introduced.contains(key) || ekb_enabled);
                    upgrades.edge(i.str(), m.identity, mode,
                                  contained.empty() && xmlChildElementCount(n) == 1 ? attr(n, "name")
                                                                                    : S{});
                    edge(action, exact, mode == "hidden" ? 3 : mode == "visible" ? 2 : 4, 112);
                    consider(i, contained == "false", required_split, ekb_enabled);
                }
            }
            it = waiting.erase(it);
        }
        if (work.empty() && !made_progress) {
            if (deferred) {
                defer_languages = false;
                continue;
            }
            if (consult_owners || waiting.empty())
                break;
            consult_owners = true;
            defer_languages = true;
        } else {
            consult_owners = false;
            defer_languages = true;
        }
    }
    // An absent edition/capability can be a valid negative applicability
    // result. Prove it against a superset: assume *every* named package in
    // this locked LCU could be installed. Unknown syntax and possible cycles
    // remain blockers. Never use this optimistic set to qualify a package.
    Ids inapplicable, satellites;
    if (!waiting.empty()) {
        auto reachable = potential_roots ? possible_families(meta, *potential_roots) : Ids{};
        // A parent declared with disposition="staged" stages its package
        // when it does not apply (NetFx2-OC ja-JP, whose neutral NetFx2-OC
        // package a client does not carry).
        auto parents_staged = [](const Mum &m) {
            auto all = children(m.pkg, "parent");
            if (all.empty())
                return false;
            for (auto p : all)
                if (attr(p, "disposition") != "staged")
                    return false;
            return true;
        };
        auto build_possible = [&] {
            Versions p = planned;
            p[rollup.family].emplace_back(version(rollup.ver), 112);
            // Planning reached a fixpoint: only the planned packages and the ones
            // still waiting (not yet proved inapplicable) can be installed by this
            // LCU. A MUM that no root reached (Foundation-Package 9457 on a client
            // whose Foundation stays at .1) cannot satisfy a parent, so it does
            // not keep a package ambiguous.
            for (const auto &[name, waiting_mum] : waiting) {
                if (inapplicable.contains(name))
                    continue;
                auto pos = name.rfind('~');
                p[name.substr(0, pos)].emplace_back(version(name.substr(pos + 1)), 112);
            }
            return p;
        };
        auto staged_only = [&](const S &family) {
            auto f = inventory.find(family);
            if (f == inventory.end() || f->second.empty())
                return false;
            return std::all_of(f->second.begin(), f->second.end(),
                               [](const auto &e) { return e.second != 0 && !installed_state(e.second); });
        };
        auto parents_not_installed = [&](xmlNode *pkg, const Versions &possible) {
            if (nested_parents(pkg, inventory, possible) == Match::installed)
                return false;
            for (auto p : children(pkg, "parent"))
                for (auto ref : children(p, "assemblyIdentity")) {
                    auto fam = id(ref).family;
                    for (const auto *facts : {&inventory, &possible})
                        if (auto f = facts->find(fam); f != facts->end())
                            for (const auto &[v, st] : f->second)
                                if (installed_state(st))
                                    return false;
                }
            return true;
        };
        // Prune provably inapplicable waiting packages to a fixpoint so a
        // dependent in `waiting` (e.g. a language pack whose neutral parent is
        // also in `waiting` and absent) sees its parent gone, while genuine
        // cycles remain in `possible` and fail closed.
        for (;;) {
            Versions possible = build_possible();
            bool pruned = false;
            for (auto &[key, m] : waiting) {
                if (inapplicable.contains(key))
                    continue;
                if (((new_roots && !inventory.contains(m->identity.family)) || staged_only(m->identity.family)) &&
                    parents_staged(*m))
                    continue;
                if (potential_roots && absent_satellite(*m, inventory, reachable)) {
                    satellites.insert(key);
                    inapplicable.insert(key);
                    pruned = true;
                } else if (!same_state(m->identity, false, 112) &&
                           nested_parents(m->pkg, inventory, possible) == Match::absent) {
                    inapplicable.insert(key);
                    pruned = true;
                }
            }
            if (!pruned)
                break;
        }
        Versions possible = build_possible();
        for (auto &[key, m] : waiting) {
            if (inapplicable.contains(key))
                continue;
            if (((new_roots && !inventory.contains(m->identity.family)) || staged_only(m->identity.family)) &&
                parents_staged(*m) && parents_not_installed(m->pkg, possible)) {
                staged_roots.insert(key);
                retained["staged_parent_disposition"].insert(key);
            }
            // A language pack's package whose neutral package is only staged
            // (Hyper-V, MSMQ, Containers on a client) is staged with it.
            else if (new_roots && !inventory.contains(m->identity.family) && [&] {
                         auto match = nested_parents(m->pkg, inventory, possible);
                         if (match == Match::staged)
                             return true;
                         bool any = false;
                         for (auto p : children(m->pkg, "parent"))
                             for (auto ref : children(p, "assemblyIdentity")) {
                                 auto f = inventory.find(id(ref).family);
                                 if (f == inventory.end())
                                     continue;
                                 any = true;
                                 for (auto &[v, st] : f->second)
                                     if (installed_state(st))
                                         return false;
                             }
                         return any;
                     }()) {
                staged_roots.insert(key);
                retained["staged_neutral_parent"].insert(key);
            } else
                pending["unsatisfied_or_ambiguous_parent"].insert(key);
        }
    }
    Json::Value report;
    report["staged_content"] = content_graph(meta, inventory, staged_roots, pending, false, false, {},
                                             execution ? &draft : nullptr);
    size_t attested_bytes = 0;
    need(inherited.size() <= 256, "excessive predecessor feature declarations");
    for (const auto &[key, declaration] : inherited) {
        // Desktop media can carry phone feature-graph names which were never
        // CBS packages in this edition. Preserve an already-installed feature
        // pack only if its catalog-backed predecessor declares the exact same
        // names and none has a runtime package in this inventory/transaction.
        bool unchanged = true;
        for (const auto &dep : declaration.features) {
            auto prefix = dep + "~";
            for (auto *table : {&inventory, static_cast<const Versions *>(&planned)}) {
                auto it = table->lower_bound(prefix);
                if (it != table->end() && it->first.starts_with(prefix))
                    unchanged = false;
            }
            for (const auto &row : report["staged_content"]["packages"])
                if (row["package"].asString().starts_with(prefix))
                    unchanged = false;
        }
        S previous;
        size_t matches = 0;
        auto target = version(declaration.owner.ver);
        for (const auto &[name, state] : packages) {
            auto pos = name.rfind('~');
            if (!installed_state(state) || pos == name.npos ||
                lower(name.substr(0, pos)) != declaration.owner.family)
                continue;
            auto old = version(name.substr(pos + 1));
            if (old[0] != target[0] || old[1] != target[1] || old[2] != target[2] || old >= target)
                continue;
            ++matches;
            previous = name;
        }
        if (unchanged && matches == 1) {
            const S path = "/Windows/servicing/Packages/" + previous;
            auto mum = base_metadata(path + ".mum"), cat = base_metadata(path + ".cat");
            attested_bytes += mum.size() + cat.size();
            need(attested_bytes <= (128U << 20), "excessive predecessor metadata");
            (void)verify_cbs_package_metadata(previous, mum, cat);
            Mum old(std::move(mum));
            auto groups = children(old.pkg, "customInformation");
            auto deps = groups.size() == 1 ? children(groups[0], "featureDependencies")
                                           : std::vector<xmlNode *>{};
            unchanged = attr(old.pkg, "releaseType") == declaration.release &&
                        attr(old.pkg, "identifier") == declaration.identifier && deps.size() == 1 &&
                        feature_names(deps[0]) == declaration.features;
        } else
            unchanged = false;
        if (unchanged)
            retained["unchanged_desktop_feature_requirements"].insert(key);
        else
            pending["metadata:featureDependencies"].insert(key);
    }
    if (required) {
        for (const auto &p : report["staged_content"]["packages"])
            required->emplace(p["package"].asString(), 64);
        for (const auto &p : report["staged_content"]["existing_identities"]) {
            auto key = p.asString(), family = key.substr(0, key.rfind('~'));
            Identity id{family, key.substr(key.rfind('~') + 1)};
            required->emplace(key, same_state(id, true, 112) ? 112 : 64);
        }
        for (const auto &name : active)
            (*required)[name] = 112;
        for (const auto &name : external)
            (*required)[name] = 112;
    }
    if (execution && pending.empty()) {
        need(required, "missing package state contract");
        for (auto &[owner, node] : draft.packages) {
            for (auto it = node.children.begin(); it != node.children.end();) {
                if (inapplicable.contains(it->first)) {
                    it = node.children.erase(it);
                    continue;
                }
                auto state = required->find(it->first);
                need(state != required->end(), "no decision for child of " + owner + ": " + it->first);
                it->second.required = state->second;
                ++it;
            }
        }
        Ids visiting, done;
        auto visit = [&](auto &self, const S &name, unsigned depth) -> void {
            if (done.contains(name))
                return;
            need(depth < 256 && visiting.insert(name).second, "cyclic rollup package ownership");
            for (auto &[child, _] : draft.packages.at(name).children)
                if (draft.packages.contains(child))
                    self(self, child, depth + 1);
            visiting.erase(name);
            done.insert(name);
            draft.order.push_back(name);
        };
        for (auto &[name, _] : draft.packages)
            visit(visit, name, 0);
        *execution = std::move(draft);
    }
    report["scope"] = "package_transaction_candidates";
    report["package_nodes"] = Json::UInt64(seen.size());
    report["absent_neutral_satellites"] = Json::UInt64(satellites.size());
    report["inapplicable_parents"] = Json::UInt64(inapplicable.size());
    report["qualified_packages"] = Json::UInt64(active.size());
    report["introduced_hidden_packages"] = Json::UInt64(introduced.size());
    report["separately_supplied_upgrades"] = Json::UInt64(separate.size());
    report["component_references"] = Json::UInt64(components.size());
    report["driver_references"] = Json::UInt64(drivers.size());
    report["capability_declarations"] = Json::UInt64(capabilities.size());
    report["resolved_feature_conditions"] = Json::UInt64(conditional.size());
    report["staged_component_references"] = Json::UInt64(staged_components.size());
    report["staged_driver_references"] = Json::UInt64(staged_drivers.size());
    report["inactive_features"] = Json::UInt64(disabled.size());
    report["installed_external_packages"] = Json::UInt64(external.size());
    report["retained_metadata"] = Json::Value(Json::objectValue);
    for (const auto &[tag, packages] : retained)
        report["retained_metadata"][tag] = Json::UInt64(packages.size());
    report["unresolved_rules"] = Json::Value(Json::objectValue);
    for (auto &[kind, ids] : pending) {
        auto &v = report["unresolved_rules"][kind];
        v["count"] = Json::UInt64(ids.size());
        v["example"] = *ids.begin();
        v["packages"] = Json::Value(Json::arrayValue); // the first 64, for diagnosis
        for (const auto &id : ids)
            if (v["packages"].size() < 64)
                v["packages"].append(id);
    }
    return report;
}
} // namespace
bool verify_cbs_package_metadata(const std::string &identity, const std::vector<uint8_t> &bytes,
                                 const std::vector<uint8_t> &catalog) {
    std::array<uint8_t, 32> hash{};
    unsigned len = 0;
    need(EVP_Digest(bytes.data(), bytes.size(), hash.data(), &len, EVP_sha256(), nullptr) &&
             len == hash.size() && catalog_contains_subject(catalog, hash),
         "package MUM is not in catalog: " + identity);
    Mum mum(bytes);
    need(mum.identity.str() == lower(identity), "unexpected CBS package identity");
    auto self = attr(mum.pkg, "selfUpdate");
    need(self.empty() || self == "true" || self == "false", "invalid package selfUpdate");
    return self == "true";
}
CbsPackageAction package_indexes(const std::vector<uint8_t> &bytes, bool *on_demand, S *identity) {
    Mum m(bytes);
    CbsPackageAction action;
    if (identity) {
        // As named in servicing\Packages and CBS (OpenSSH-Server-Package~...).
        auto n = one(xmlDocGetRootElement(m.doc.get()), "assemblyIdentity");
        auto lang = attr(n, "language");
        *identity = attr(n, "name") + "~" + attr(n, "publicKeyToken") + "~" + attr(n, "processorArchitecture") +
                    "~" + (lower(lang) == "neutral" ? S{} : lang) + "~" + attr(n, "version");
    }
    auto all = children(m.pkg, "parent");
    std::map<S, S> spelled; // PackageDetect keys as the parent declarations spell them
    for (size_t j = 0; j < all.size(); ++j) {
        need(all.size() <= 256, "excessive parent declarations");
        for (auto nested : children(all[j], "parent"))
            all.push_back(nested);
        parent_index(action, all[j]);
        for (auto a : children(all[j], "assemblyIdentity")) {
            auto lang = attr(a, "language");
            auto name = attr(a, "name") + "~" + attr(a, "publicKeyToken") + "~" + attr(a, "processorArchitecture") +
                        "~" + (lower(lang) == "neutral" ? S{} : lang);
            spelled.emplace(id(a).family, name); // the first spelling, as CBS keeps an existing key's
        }
    }
    // DISM's new PackageDetect key for OpenSSH-ServerOnly's delegate parent is
    // Microsoft-OneCore-OpenSSH-Deploy-Package~31bf3856ad364e35~arm64~~0.0.0.0.
    std::map<S, uint32_t> detect;
    for (const auto &[family, mode] : action.detect_packages)
        detect.emplace(spelled.contains(family) ? spelled.at(family) : family, mode);
    action.detect_packages = std::move(detect);
    Ids provided;
    for (auto n : children(m.pkg, "declareCapability"))
        capability_declaration(n, &action, provided);
    if (on_demand)
        *on_demand = attr(m.pkg, "releaseType") == "OnDemand Pack";
    return action;
}
Json::Value select_package_content(PackageMetadata &metadata, const CbsPackages &packages, const S &name,
                                   bool install, const CbsOwners &owners) {
    Versions inventory;
    for (const auto &[k, state] : packages) {
        auto pos = k.rfind('~');
        if (pos != k.npos)
            inventory[lower(k.substr(0, pos))].emplace_back(version(k.substr(pos + 1)), state);
    }
    std::map<S, Ids> pending;
    auto key = lower(name);
    need(key.size() <= 250 && std::count(key.begin(), key.end(), '~') == 4 &&
             key.find_first_of("/\\:") == key.npos,
         "invalid staged CBS package name");
    auto result = content_graph(metadata, inventory, {key}, pending, true, install, owners);
    if (!pending.empty())
        throw std::runtime_error(pending.begin()->first + ": " + *pending.begin()->second.begin());
    return result;
}
Json::Value select_cbs_roots(PackageMetadata &metadata, const CbsPackages &packages,
                             const std::string &kb, const std::string &target, const std::string &arch,
                             const CbsFeatures &features, const CbsOwners &owners,
                             const CbsReader &base_metadata, const S &edition, CbsPackages *required,
                             CbsExecution *execution) {
    Versions inventory;
    for (auto &[k, state] : packages) {
        auto pos = k.rfind('~');
        if (pos == S::npos)
            continue;
        inventory[lower(k.substr(0, pos))].emplace_back(version(k.substr(pos + 1)), state);
    }
    Mum root(metadata.read("update.mum", 32U << 20));
    auto ci = one(root.pkg, "customInformation");
    need(root.identity.family == lower("Package_for_RollupFix~31bf3856ad364e35~" + arch + "~") &&
             attr(root.pkg, "identifier") == kb && attr(ci, "Version") == target &&
             attr(ci, "PackageFormat") == "PSFX",
         "CBS rollup identity does not match locked CompDB");
    need(parents(root.pkg, inventory) == Match::installed, "no installed edition matches the rollup");
    Json::Value out;
    out["rollup"] = root.identity.str();
    out["installed_parent_children"] = Json::Value(Json::arrayValue);
    out["staged_parent_children"] = Json::Value(Json::arrayValue);
    out["applicable_wrappers"] = Json::Value(Json::arrayValue);
    unsigned absent = 0, other = 0, seen = 0;
    std::set<S> children_seen;
    std::vector<S> wrappers;
    for (auto update : children(root.pkg, "update")) {
        need(++seen <= 16000, "CBS rollup exceeds wrapper limit");
        auto ref = one(update, "package");
        need(attr(ref, "integrate") == "hidden", "unsupported CBS root edge");
        auto wrap = id(one(ref, "assemblyIdentity")).str();
        need(children_seen.insert(wrap).second, "duplicate CBS wrapper");
        wrappers.push_back(std::move(wrap));
    }
    metadata.prefetch_mums(wrappers);
    for (const auto &wrap : wrappers) {
        Mum child(metadata.read(wrap + ".mum", 4U << 20));
        need(child.identity.str() == wrap && attr(child.pkg, "identifier") == kb,
             "mismatched CBS wrapper");
        auto match = parents(child.pkg, inventory);
        if (match == Match::absent) {
            ++absent;
            continue;
        }
        if (match == Match::other) {
            ++other;
            continue;
        }
        auto payload = one(one(child.pkg, "update"), "package");
        need(attr(payload, "integrate") == "liberate", "unsupported CBS wrapper edge");
        auto name = id(one(payload, "assemblyIdentity")).str();
        need(metadata.contains(name + ".mum"), "missing CBS payload package: " + name);
        out[match == Match::installed ? "installed_parent_children" : "staged_parent_children"].append(
            name);
        Json::Value link;
        link["package"] = wrap;
        link["payload"] = name;
        link["state"] = match == Match::installed ? 112 : 64;
        out["applicable_wrappers"].append(std::move(link));
    }
    need(seen != 0, "empty CBS rollup");
    auto potential = out["installed_parent_children"];
    for (const auto &p : out["staged_parent_children"])
        potential.append(p);
    out["payload_graph"] = payload_graph(metadata, inventory, out["installed_parent_children"], features,
                                         owners, root.identity, packages, base_metadata, edition,
                                         required, other ? nullptr : &potential, execution, false,
                                         &out["staged_parent_children"]);
    out["wrappers"] = seen;
    out["absent_parent_wrappers"] = absent;
    out["other_parent_states"] = other;
    return out;
}

Json::Value select_language_pack(PackageMetadata &metadata, const CbsPackages &packages, const S &root_name,
                                 const CbsFeatures &features, const CbsOwners &owners,
                                 const CbsReader &base_metadata, const S &edition, CbsPackages *required,
                                 CbsExecution *execution) {
    Versions inventory;
    for (auto &[k, state] : packages) {
        auto pos = k.rfind('~');
        if (pos == S::npos)
            continue;
        inventory[lower(k.substr(0, pos))].emplace_back(version(k.substr(pos + 1)), state);
    }
    Mum root(metadata.read(root_name + ".mum", 32U << 20));
    need(root.identity.str() == lower(root_name), "language pack identity mismatch");
    need(attr(root.pkg, "releaseType") == "Language Pack", "not a language pack");
    Json::Value out;
    out["root"] = root.identity.str();
    out["root_parents"] = int(nested_parents(root.pkg, inventory, {}, true));
    out["installed_parent_children"] = Json::Value(Json::arrayValue);
    out["staged_parent_children"] = Json::Value(Json::arrayValue);
    out["absent_parent_children"] = Json::Value(Json::arrayValue);
    out["other_parent_children"] = Json::Value(Json::arrayValue);
    std::vector<S> children_ids;
    for (auto update : children(root.pkg, "update")) {
        auto ref = one(update, "package");
        need(attr(ref, "integrate") == "hidden", "unsupported language pack edge");
        children_ids.push_back(id(one(ref, "assemblyIdentity")).str());
    }
    metadata.prefetch_mums(children_ids);
    for (const auto &name : children_ids) {
        Mum child(metadata.read(name + ".mum", 4U << 20));
        need(child.identity.str() == name, "language pack child identity mismatch");
        auto match = nested_parents(child.pkg, inventory, {}, true);
        const char *bucket = match == Match::installed ? "installed_parent_children"
                             : match == Match::staged  ? "staged_parent_children"
                             : match == Match::absent  ? "absent_parent_children"
                                                       : "other_parent_children";
        out[bucket].append(name);
    }
    auto potential = out["installed_parent_children"];
    for (const auto &p : out["staged_parent_children"])
        potential.append(p);
    for (const auto &p : out["other_parent_children"])
        potential.append(p);
    // Every package the pack names, but for those of absent neutral packages, is
    // a root: its own parents decide whether it is installed or staged.
    out["payload_graph"] = payload_graph(metadata, inventory, potential, features, owners,
                                         root.identity, packages, base_metadata, edition, required, &potential,
                                         execution, true);
    return out;
}
namespace {
// A .NET rollup package's <parent>, as DISM evaluates it (x64 KB5137282 on Pro
// 26200.8037): version and build equal, revision not older; any identity of the
// block will do; an absent parent of disposition="staged" stages the package
// (NetFx2-OC on a client); a nested block, the editions, has to be installed.
Match dotnet_parent(xmlNode *p, const Versions &inventory, unsigned depth) {
    need(depth < 4, "excessive nested CBS parent depth");
    const auto disposition = attr(p, "disposition"), mode = attr(p, "integrate");
    need(attributes(p, {"buildCompare", "integrate", "disposition"}) && attr(p, "buildCompare") == "EQ" &&
             (mode == "separate" || mode == "standalone") && (disposition == "detect" || disposition == "staged"),
         "unsupported .NET rollup parent");
    Match own = Match::absent, nested = Match::absent;
    bool identities = false, blocks = false;
    for (auto n = xmlFirstElementChild(p); n; n = xmlNextElementSibling(n)) {
        if (is(n, "parent")) {
            blocks = true;
            nested = std::max(nested, dotnet_parent(n, inventory, depth + 1));
            continue;
        }
        need(is(n, "assemblyIdentity"), "unsupported .NET rollup parent");
        identities = true;
        const auto wanted = id(n);
        const auto v = version(wanted.ver);
        if (auto it = inventory.find(wanted.family); it != inventory.end())
            for (const auto &[actual, state] : it->second)
                if (state && std::equal(v.begin(), v.begin() + 3, actual.begin()) && actual[3] >= v[3])
                    own = std::max(own, inventory_match(state));
    }
    need(identities, "empty .NET rollup parent");
    if (own == Match::absent && disposition == "staged")
        own = Match::staged;
    return blocks ? required_together(own, nested) : own;
}
Match dotnet_parents(xmlNode *pkg, const Versions &inventory) {
    Match result = Match::absent;
    auto all = children(pkg, "parent");
    need(!all.empty(), "a .NET rollup package names no parent");
    for (auto p : all)
        result = std::max(result, dotnet_parent(p, inventory, 0));
    need(result != Match::other, "unsupported state of a .NET rollup parent");
    return result;
}
bool servicing_stack_installer(xmlNode *n, const S &arch) {
    return is(n, "installerAssembly") && attr(n, "name") == "Microsoft-Windows-ServicingStack" &&
           attr(n, "publicKeyToken") == "31bf3856ad364e35" && attr(n, "processorArchitecture") == arch &&
           !xmlChildElementCount(n);
}
} // namespace
Json::Value select_dotnet_rollup(PackageMetadata &metadata, const CbsPackages &packages, const S &root_name,
                                 const S &arch, const std::function<bool(const CsiIdentity &)> &installed_component,
                                 CbsExecution &execution) {
    Versions inventory;
    for (const auto &[k, state] : packages)
        if (auto pos = k.rfind('~'); pos != S::npos)
            inventory[lower(k.substr(0, pos))].emplace_back(version(k.substr(pos + 1)), state);
    Mum root(metadata.read(root_name + ".mum", 32U << 20));
    need(root.identity.str() == lower(root_name) && attr(root.pkg, "releaseType") == "Update",
         "not a .NET rollup");
    if (auto it = inventory.find(root.identity.family); it != inventory.end())
        for (const auto &[v, state] : it->second)
            need(!installed_state(state) || v < version(root.identity.ver),
                 "the image already has this .NET update or a newer one");
    need(dotnet_parents(root.pkg, inventory) == Match::installed, "the .NET update does not apply to this edition");
    std::vector<S> names;
    for (auto n = xmlFirstElementChild(root.pkg); n; n = xmlNextElementSibling(n)) {
        // packageExtended is the download size and "not completely offline
        // capable"; customInformation Dependency="Language Pack" has no effect
        // in DISM's registration.
        if (is(n, "parent") || servicing_stack_installer(n, arch) ||
            (is(n, "packageExtended") && attributes(n, {"completelyOfflineCapable", "packageSize"}) &&
             !xmlChildElementCount(n)) ||
            (is(n, "customInformation") && attributes(n, {"Dependency"}) && !xmlChildElementCount(n)))
            continue;
        need(is(n, "update") && xmlChildElementCount(n) == 1, "unhandled .NET rollup operation");
        auto ref = one(n, "package");
        need(attributes(ref, {"integrate"}) && attr(ref, "integrate") == "hidden" && xmlChildElementCount(ref) == 1,
             "unexpected .NET rollup ownership mode");
        names.push_back(id(one(ref, "assemblyIdentity")).str());
    }
    metadata.prefetch_mums(names);
    CbsExecution plan;
    Json::Value out;
    out["packages"] = Json::Value(Json::objectValue);
    out["absent_parent_packages"] = Json::Value(Json::arrayValue);
    for (const auto &name : names) {
        auto bytes = metadata.read(name + ".mum", 32U << 20);
        auto action = package_indexes(bytes);
        action.mum_sha256 = mum_digest(bytes);
        Mum m(std::move(bytes));
        need(m.identity.str() == name, "mismatched .NET rollup package");
        const auto match = dotnet_parents(m.pkg, inventory);
        if (match == Match::absent) {
            out["absent_parent_packages"].append(name);
            continue;
        }
        action.state = match == Match::installed ? 112 : 64;
        unsigned counts[2]{};
        for (auto n = xmlFirstElementChild(m.pkg); n; n = xmlNextElementSibling(n)) {
            if (is(n, "parent") || servicing_stack_installer(n, arch))
                continue;
            need(is(n, "update") && xmlChildElementCount(n) == 2 && children(n, "component").size() == 1,
                 "unhandled .NET rollup operation in " + name);
            auto applicable = one(n, "applicable");
            auto update = one(applicable, "updateComponent");
            const auto up = attr(n, "name");
            need(!up.empty() && attributes(applicable, {"disposition"}) &&
                     attr(applicable, "disposition") == "staged" && xmlChildElementCount(applicable) == 1 &&
                     attributes(update, {"elevate"}) && attr(update, "elevate") == "build" &&
                     xmlChildElementCount(update) >= 1 &&
                     children(update, "assemblyIdentity").size() == xmlChildElementCount(update),
                 "unsupported .NET component condition in " + name + " / " + up);
            // An update of a component the image has installed is installed with
            // its package; else its components are staged (570 and 66 updates in
            // the reference).
            bool applies = false;
            for (auto a : children(update, "assemblyIdentity")) {
                CsiIdentity c{attr(a, "name"),           attr(a, "language"),
                              attr(a, "version"),        attr(a, "publicKeyToken"),
                              attr(a, "processorArchitecture"), attr(a, "versionScope"),
                              attr(a, "type"),           attr(a, "typeName")};
                applies = applies || installed_component(c);
                const auto v = version(c.version);
                const auto detected = c.version + "@8";
                c.version = lower(c.scope) == "nonsxs"
                                ? S("0.0.0.0")
                                : std::to_string(v[0]) + "." + std::to_string(v[1]) + ".0.0";
                action.detect_components[c.store_name()][up] = detected;
            }
            const uint32_t state = applies && action.state == 112 ? 112 : 64;
            need(action.component_updates.emplace(up, state).second, "duplicate update in " + name);
            ++counts[state == 112];
        }
        need(!action.component_updates.empty(), "empty .NET rollup package: " + name);
        auto &row = out["packages"][name];
        row["state"] = action.state;
        row["installed_updates"] = counts[1];
        row["staged_updates"] = counts[0];
        plan.order.push_back(name);
        need(plan.packages.emplace(name, std::move(action)).second, "duplicate .NET rollup package");
    }
    need(!plan.order.empty(), "the .NET update applies to nothing in this image");
    execution = std::move(plan);
    return out;
}
// Execution accepts the documented static PSFX rollup shape. Diagnostics
// may inspect more graphs, but no unknown installer is run or discarded.
void verify_rollup_container(PackageMetadata &meta, const S &name, bool root, const S &arch) {
    S member = root ? "update" : name;
    auto raw = meta.read(member + ".mum", 32U << 20);
    auto cat = meta.catalog(member);
    (void)verify_cbs_package_metadata(name, raw, cat);
    Mum m(std::move(raw));
    bool extended = false;
    for (auto n = xmlFirstElementChild(m.pkg); n; n = xmlNextElementSibling(n)) {
        if (is(n, "parent"))
            continue; // evaluated by select_cbs_roots
        if (is(n, "packageExtended")) {
            // The size is advisory. "undetermined" grants no servicing capability:
            // each selected operation must still pass the offline installer's checks.
            need(root && !extended && rollup_size_metadata(n), "unsupported rollup packageExtended");
            extended = true;
            continue;
        }
        if (root && is(n, "customInformation")) {
            need(!xmlChildElementCount(n) &&
                     attributes(n, {"Version", "PackageFormat", "PSFXVersion", "PSFXDeltaFormat",
                                    "ExpressType"}) &&
                     attr(n, "PackageFormat") == "PSFX" && attr(n, "PSFXVersion") == "2",
                 "unsupported rollup format");
            continue;
        }
        if (is(n, "installerAssembly")) {
            need(attr(n, "name") == "Microsoft-Windows-ServicingStack" &&
                     attr(n, "publicKeyToken") == "31bf3856ad364e35" &&
                     attr(n, "processorArchitecture") == arch && !xmlChildElementCount(n),
                 "unhandled rollup installer");
            continue;
        }
        need(is(n, "update") && xmlChildElementCount(n) == 1, "unhandled rollup operation");
        auto ref = one(n, "package");
        need(attributes(ref, {"integrate"}) && xmlChildElementCount(ref) == 1 &&
                 attr(ref, "integrate") == (root ? "hidden" : "liberate"),
             "unexpected rollup ownership mode");
    }
}
StackPlan select_stack_packages(PackageMetadata &stack, const CbsPackages &installed, const S &arch,
                                const S &expected) {
    auto read_mum = [&](const S &file, const S &name = S{}) {
        auto bytes = stack.read(file + ".mum", 16U << 20);
        const auto subjects = catalog_subjects(stack.read(file + ".cat", 64U << 20));
        std::array<uint8_t, 32> hash{};
        unsigned len = 0;
        need(EVP_Digest(bytes.data(), bytes.size(), hash.data(), &len, EVP_sha256(), nullptr) == 1 &&
                 len == hash.size() && subjects.contains(hash),
             "SSU package manifest absent from corresponding catalog: " + file);
        Mum m(std::move(bytes));
        need(name.empty() || m.identity.str() == name, "SSU referenced package identity differs");
        need(attr(m.pkg, "selfUpdate") == "true" && attr(m.pkg, "permanence") == "permanent",
             "unsupported SSU package policy");
        return m;
    };
    auto root = read_mum("update");
    Versions inv;
    for (const auto &[name, state] : installed) {
        auto pos = name.rfind('~');
        if (pos != name.npos)
            inv[lower(name.substr(0, pos))].emplace_back(version(name.substr(pos + 1)), state);
    }
    need(!arch.empty() && root.identity.family.starts_with("package_for_servicingstack_") &&
             root.identity.family.ends_with("~31bf3856ad364e35~" + arch + "~"),
         "invalid servicing stack root");
    auto v = version(expected), rv = version(root.identity.ver);
    need(
        v[0] == 10 && v[1] == 0 && rv[0] == v[2] && rv[1] == v[3] &&
            root.identity.family.starts_with("package_for_servicingstack_" + std::to_string(v[3]) + "~"),
        "servicing stack root does not match selected CompDB");
    // The edition parents name revision 1 with only buildCompare="EQ": an installed
    // edition at a later revision applies, as for any package install (the 26100.10248
    // SSU on a 26200.8037 image).
    need(nested_parents(root.pkg, inv, {}, true) == Match::installed,
         "servicing stack has no applicable edition");
    StackPlan plan{root.identity.str(), expected, {}, {}};
    std::set<S> seen, leaves;
    auto edges = [](Mum &m, bool allow_components, bool *has_components = nullptr) {
        std::vector<std::pair<S, S>> result;
        for (auto n = m.pkg->children; n; n = n->next) {
            if (n->type != XML_ELEMENT_NODE)
                continue;
            if (is(n, "parent") || is(n, "packageExtended"))
                continue;
            if (is(n, "installerAssembly")) {
                need(lower(attr(n, "name")) == "microsoft-windows-servicingstack" &&
                         lower(attr(n, "publicKeyToken")) == "31bf3856ad364e35",
                     "unknown SSU installer assembly");
                continue;
            }
            need(is(n, "update") && xmlChildElementCount(n) == 1, "unsupported SSU package operation");
            if (allow_components && !children(n, "component").empty()) {
                (void)id(one(one(n, "component"), "assemblyIdentity"));
                if (has_components)
                    *has_components = true;
                continue;
            }
            auto child = one(n, "package");
            need(attr(child, "integrate") == "hidden", "unsupported SSU integration mode");
            result.emplace_back(id(one(child, "assemblyIdentity")).str(), attr(n, "name"));
        }
        need((!result.empty() || (has_components && *has_components)) && result.size() <= 4096,
             "invalid SSU package edge count");
        return result;
    };
    for (auto &[name, _] : edges(root, false)) {
        need(seen.insert(name).second, "duplicate SSU wrapper");
        auto wrapper = read_mum(name, name);
        auto match = nested_parents(wrapper.pkg, inv, {}, true);
        if (match == Match::absent || match == Match::staged)
            continue;
        need(match == Match::installed, "unresolved SSU wrapper applicability");
        plan.wrappers.push_back(name);
        plan.contents[plan.root].push_back(name);
        bool wrapper_has_components = false;
        for (auto &[leaf, __] : edges(wrapper, true, &wrapper_has_components)) {
            plan.contents[name].push_back(leaf);
            if (!leaves.insert(leaf).second)
                continue;
            auto m = read_mum(leaf, leaf);
            need(children(m.pkg, "parent").empty(), "additional SSU payload applicability required");
            plan.payloads.push_back(leaf);
        }
        if (wrapper_has_components && leaves.insert(name).second)
            plan.payloads.push_back(name);
    }
    need(!plan.payloads.empty() && !plan.wrappers.empty(), "no applicable SSU payload package");
    return plan;
}

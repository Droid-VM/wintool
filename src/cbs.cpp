#include "cbs.hpp"
#include "hive_edit.hpp"
#include "psf.hpp"
#include "spill_store.hpp"
#include "update_metadata.hpp"
#include <openssl/evp.h>
#include <array>
#include <hivex.h>
#include <bit>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <sys/mman.h>
#include <unistd.h>

namespace {
using Hive = std::unique_ptr<hive_h, decltype(&hivex_close)>;
using Key = hive_node_h;
void need(bool ok, const char *why) {
    if (!ok)
        throw std::runtime_error(why);
}
Hive hive_from(const std::vector<uint8_t> &raw) {
    need(raw.size() >= 4096 && !memcmp(raw.data(), "regf", 4) &&
             !memcmp(raw.data() + 4, raw.data() + 8, 4),
         "dirty or invalid offline registry hive");
    // Copy via HIVEX_OPEN_WRITE=0 is borrowed, so allocate owned copy inside hivex
    // only if caller drops `raw` while `Hive` lives; here `hive()` returns `Hive`
    // after `raw` temporary dies, so open via HIVEX_OPEN_WRITE (in-memory copy).
    Hive h(hivex_open_mem(raw.data(), raw.size(), HIVEX_OPEN_WRITE), hivex_close);
    need(bool(h), "invalid offline registry hive");
    return h;
}
Hive hive(const CbsReader &read, const char *name) {
    return hive_from(read(std::string("/Windows/System32/config/") + name));
}
Key path(hive_h *h, std::initializer_list<const char *> names) {
    auto node = hivex_root(h);
    for (auto n : names) {
        node = hivex_node_get_child(h, node, n);
        need(node, "missing offline registry key");
    }
    return node;
}
auto value(hive_h *h, Key key, const char *name, hive_type expected) {
    auto v = hivex_node_get_value(h, key, name);
    hive_type type;
    size_t size;
    need(v && hivex_value_type(h, v, &type, &size) == 0 && type == expected,
         "invalid offline registry value");
    return v;
}
std::string string_value(hive_h *h, Key k, const char *n) {
    std::unique_ptr<char, decltype(&free)> s(hivex_value_string(h, value(h, k, n, hive_t_string)), free);
    need(bool(s), "invalid registry string");
    return s.get();
}
uint32_t dword(hive_h *h, Key k, const char *n) {
    auto v = value(h, k, n, hive_t_dword);
    errno = 0;
    auto d = hivex_value_dword(h, v);
    need(!errno, "cannot read CBS registry DWORD");
    return std::bit_cast<uint32_t>(d);
}
bool present(hive_h *h, Key key, const char *name) {
    errno = 0;
    auto k = hivex_node_get_child(h, key, name);
    need(k || !errno || errno == ENOENT, "cannot query CBS state");
    return k != 0;
}
std::string folded(std::string s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}
uint32_t le32(const uint8_t *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
} // namespace
Json::Value read_cbs_identity(const CbsReader &read, const std::string &language, CbsPackages *packages,
                              CbsFeatures *features, CbsOwners *owners) {
    Json::Value out;
    {
        auto h = hive(read, "SOFTWARE");
        auto cv = path(h.get(), {"Microsoft", "Windows NT", "CurrentVersion"});
        auto build = string_value(h.get(), cv, "CurrentBuildNumber");
        need(!build.empty() && build.size() <= 10 && build.find_first_not_of("0123456789") == build.npos,
             "invalid installed build number");
        out["version"] = "10.0." + build + "." + std::to_string(dword(h.get(), cv, "UBR"));
        out["edition"] = string_value(h.get(), cv, "EditionID");
        auto cbs =
            path(h.get(), {"Microsoft", "Windows", "CurrentVersion", "Component Based Servicing"});
        if (packages) {
            auto pk = path(h.get(), {"Microsoft", "Windows", "CurrentVersion",
                                     "Component Based Servicing", "Packages"});
            need(hivex_node_nr_children(h.get(), pk) <= 100000, "CBS package inventory too large");
            std::unique_ptr<hive_node_h, decltype(&free)> names(hivex_node_children(h.get(), pk), free);
            need(bool(names), "cannot enumerate installed packages");
            size_t owner_count = 0;
            for (auto n = names.get(); *n; ++n) {
                std::unique_ptr<char, decltype(&free)> name(hivex_node_name(h.get(), *n), free);
                need(bool(name), "invalid CBS package key");
                (*packages)[name.get()] = dword(h.get(), *n, "CurrentState");
                if (owners && present(h.get(), *n, "Owners")) {
                    auto key = hivex_node_get_child(h.get(), *n, "Owners");
                    auto count = hivex_node_nr_values(h.get(), key);
                    need(count <= 65536 && count <= 1000000 - owner_count,
                         "excessive CBS ownership inventory");
                    owner_count += count;
                    std::unique_ptr<hive_value_h, decltype(&free)> values(
                        hivex_node_values(h.get(), key), free);
                    need(bool(values), "cannot enumerate CBS package owners");
                    auto &claims = (*owners)[folded(name.get())];
                    for (auto v = values.get(); *v; ++v) {
                        std::unique_ptr<char, decltype(&free)> owner(hivex_value_key(h.get(), *v), free);
                        need(bool(owner), "invalid CBS owner name");
                        hive_type type;
                        size_t size;
                        need(hivex_value_type(h.get(), *v, &type, &size) == 0,
                             "cannot query CBS owner value");
                        if (type == hive_t_dword && size == 4)
                            claims.emplace(folded(owner.get()), dword(h.get(), key, owner.get()));
                    }
                }
                if (features) {
                    // Optional feature state is scoped to its owning package.
                    // Never treat absence of a value as an enabled feature.
                    auto updates = hivex_node_get_child(h.get(), *n, "Updates");
                    if (!updates)
                        continue;
                    need(hivex_node_nr_children(h.get(), updates) <= 65536,
                         "excessive optional feature inventory");
                    std::unique_ptr<hive_node_h, decltype(&free)> list(
                        hivex_node_children(h.get(), updates), free);
                    need(bool(list), "cannot enumerate optional features");
                    std::string owner = name.get();
                    for (char &c : owner)
                        if (c >= 'A' && c <= 'Z')
                            c += 32;
                    // The 0xff named DWORD is a declaration of a selectable
                    // update, NOT its enabled state. Keep it as provenance
                    // until a matching CSI/owner receipt supplies the state.
                    auto &declared = (*features)[owner];
                    need(hivex_node_nr_values(h.get(), updates) <= 65536,
                         "excessive feature declarations");
                    std::unique_ptr<hive_value_h, decltype(&free)> markers(
                        hivex_node_values(h.get(), updates), free);
                    need(bool(markers), "cannot enumerate feature declarations");
                    for (auto v = markers.get(); *v; ++v) {
                        hive_type type;
                        size_t size;
                        need(hivex_value_type(h.get(), *v, &type, &size) == 0,
                             "invalid optional update marker");
                        if (type != hive_t_dword || size != 4)
                            continue;
                        std::unique_ptr<char, decltype(&free)> n(hivex_value_key(h.get(), *v), free);
                        need(bool(n), "invalid selectable update name");
                        if (dword(h.get(), updates, n.get()) == 255)
                            declared.emplace(folded(n.get()), 255);
                    }
                    for (auto item = list.get(); *item; ++item) {
                        if (!hivex_node_get_value(h.get(), *item, "CurrentState"))
                            continue;
                        std::unique_ptr<char, decltype(&free)> uname(hivex_node_name(h.get(), *item),
                                                                     free);
                        need(bool(uname), "invalid optional feature name");
                        std::string feature = uname.get();
                        for (char &c : feature)
                            if (c >= 'A' && c <= 'Z')
                                c += 32;
                        declared[feature] = dword(h.get(), *item, "CurrentState");
                    }
                }
            }
        }
        out["reboot_pending"] = present(h.get(), cbs, "RebootPending");
        out["packages_pending"] = present(h.get(), cbs, "PackagesPending");
    }
    {
        auto h = hive(read, "SYSTEM");
        unsigned selected = dword(h.get(), path(h.get(), {"Select"}), "Current");
        need(selected > 0 && selected <= 999, "invalid selected control set");
        char set[15];
        snprintf(set, sizeof(set), "ControlSet%03u", selected);
        auto k = path(h.get(), {set, "Control", "MUI", "UILanguages"});
        out["requested_ui_language_installed"] =
            !language.empty() && present(h.get(), k, language.c_str());
    }
    auto loader = read("/Windows/System32/winload.efi");
    need(loader.size() >= 64 && !memcmp(loader.data(), "MZ", 2), "invalid Windows loader");
    size_t pe = le32(loader.data() + 60);
    need(pe <= loader.size() - 6 && !memcmp(loader.data() + pe, "PE\0\0", 4),
         "invalid Windows PE header");
    auto machine = loader[pe + 4] | (unsigned(loader[pe + 5]) << 8);
    need(machine == 0xaa64 || machine == 0x8664, "unsupported installed architecture");
    out["architecture"] = machine == 0xaa64 ? "arm64" : "amd64";
    return out;
}
Json::Value read_cbs_identity(int fd, const std::string &language, CbsPackages *packages,
                              CbsFeatures *features, CbsOwners *owners) {
    return read_cbs_identity([fd](const std::string &p) { return read_disk_basis(fd, p); }, language,
                             packages, features, owners);
}
namespace {
// The parsed COMPONENTS hive of the last call, reused while its bytes are
// unchanged: a batch install verifies registered components many times per
// package, and parsing the hive and recoding every component name each time
// dominated large packages. Components whose S256H was already checked
// against their manifest under this snapshot are not hashed again.
struct ParsedComponents {
    std::array<uint8_t, 32> sha256{};
    size_t byte_size = 0;
    Hive h{nullptr, hivex_close};
    Key deployments = 0;
    std::map<std::string, Key> by_name; // folded store name; 0 when ambiguous
    std::set<std::string> verified;
};
ParsedComponents &parsed_components_slot() {
    static ParsedComponents cache;
    return cache;
}
ParsedComponents &parsed_components(const CbsReader &read) {
    auto &cache = parsed_components_slot();
    auto raw = read("/Windows/System32/config/COMPONENTS");
    std::array<uint8_t, 32> digest{};
    unsigned dlen = 0;
    need(EVP_Digest(raw.data(), raw.size(), digest.data(), &dlen, EVP_sha256(), nullptr) && dlen == 32,
         "cannot hash COMPONENTS hive");
    if (cache.h && cache.byte_size == raw.size() && cache.sha256 == digest)
        return cache;
    cache = ParsedComponents{};
    auto h = hive_from(raw);
    auto components = path(h.get(), {"DerivedData", "Components"});
    cache.deployments = path(h.get(), {"CanonicalData", "Deployments"});
    need(hivex_node_nr_children(h.get(), components) <= 200000, "excessive COMPONENTS inventory");
    std::unique_ptr<hive_node_h, decltype(&free)> keys(hivex_node_children(h.get(), components), free);
    need(bool(keys), "cannot enumerate COMPONENTS");
    for (auto entry = keys.get(); *entry; ++entry) {
        std::unique_ptr<char, decltype(&free)> name(hivex_node_name(h.get(), *entry), free);
        need(bool(name), "invalid COMPONENTS identity");
        std::string full = name.get();
        for (char &c : full)
            if (c >= 'A' && c <= 'Z')
                c += 32;
        if (full.size() < 17 || full[full.size() - 17] != '_' ||
            full.find_first_not_of("0123456789abcdef", full.size() - 16) != full.npos)
            continue;
        auto [it, fresh] = cache.by_name.emplace(full, *entry);
        if (!fresh)
            it->second = 0;
    }
    cache.h = std::move(h);
    cache.sha256 = digest;
    cache.byte_size = raw.size();
    return cache;
}
} // namespace
std::map<std::string, std::string> verify_registered_components(const CbsReader &read,
                                                                const std::set<std::string> &identities,
                                                                std::span<const uint8_t> dictionary) {
    std::map<std::string, std::string> result;
    if (identities.empty())
        return result;
    auto &parsed = parsed_components(read);
    auto *h = parsed.h.get();
    for (const auto &key : identities) {
        auto found = parsed.by_name.find(key);
        if (found == parsed.by_name.end())
            continue;
        need(found->second != 0, "ambiguous installed component identity");
        const auto entry = found->second;
        const auto &full = found->first;
        result.emplace(key, full);
        need(hivex_node_nr_values(h, entry) <= 100000, "excessive component owner table");
        std::unique_ptr<hive_value_h, decltype(&free)> vals(hivex_node_values(h, entry), free);
        need(bool(vals), "cannot enumerate component owners");
        unsigned owners = 0;
        for (auto it = vals.get(); *it; ++it) {
            std::unique_ptr<char, decltype(&free)> owner(hivex_value_key(h, *it), free);
            need(bool(owner), "invalid component owner value");
            std::string_view k(owner.get());
            if (!k.starts_with("c!"))
                continue;
            auto deployment = hivex_node_get_child(h, parsed.deployments, owner.get() + 2);
            need(deployment && hivex_node_get_value(h, deployment, "appid"),
                 "orphaned component deployment owner");
            ++owners;
        }
        need(owners > 0, "component has no canonical deployment owner");
        auto hv = hivex_node_get_value(h, entry, "S256H");
        need(hv, "missing installed component manifest hash");
        hive_type type;
        size_t length = 0;
        std::unique_ptr<char, decltype(&free)> hash(hivex_value_value(h, hv, &type, &length), free);
        need(hash && type == hive_t_binary && length == 32, "invalid installed component manifest hash");
        const std::string checked = full + ":" + std::string(hash.get(), 32);
        if (parsed.verified.contains(checked))
            continue;
        auto data = read("/Windows/WinSxS/Manifests/" + full + ".manifest");
        if (data.size() > 4 && !memcmp(data.data(), "DCM\1", 4))
            data = decode_manifest(dictionary, data);
        std::array<uint8_t, 32> digest;
        unsigned n = 0;
        need(EVP_Digest(data.data(), data.size(), digest.data(), &n, EVP_sha256(), nullptr) && n == 32 &&
                 !memcmp(digest.data(), hash.get(), 32),
             "installed component manifest differs from COMPONENTS hive");
        parsed.verified.insert(checked);
    }
    need(result.size() == identities.size(), "referenced assembly missing from COMPONENTS hive");
    return result;
}
// The same checks against an already parsed COMPONENTS hive: a registry
// transaction holds one, and re-parsing the hive for every referenced
// assembly dominated large packages. Manifests verified once are not hashed
// again (they are immutable store files).
std::map<std::string, std::string> verify_registered_components(const HiveEdit &components,
                                                                const CbsReader &read,
                                                                const std::set<std::string> &identities,
                                                                std::span<const uint8_t> dictionary) {
    if (auto &pc = parsed_components_slot(); pc.h) {
        pc = ParsedComponents{};
        wt_spill::trim_heap();
    }
    static std::set<std::string> verified;
    std::map<std::string, std::string> result;
    for (const auto &key : identities) {
        std::string full = key;
        for (char &c : full)
            if (c >= 'A' && c <= 'Z')
                c += 32;
        if (full.size() < 17 || full[full.size() - 17] != '_' ||
            full.find_first_not_of("0123456789abcdef", full.size() - 16) != full.npos)
            continue;
        const std::string path = "DerivedData\\Components\\" + full;
        if (!components.has_key(path))
            continue;
        result.emplace(key, full);
        auto names = components.values(path);
        need(names.size() <= 100000, "excessive component owner table");
        unsigned owners = 0;
        for (const auto &name : names) {
            if (!name.starts_with("c!"))
                continue;
            need(bool(components.read("CanonicalData\\Deployments\\" + name.substr(2), "appid")),
                 "orphaned component deployment owner");
            ++owners;
        }
        need(owners > 0, "component has no canonical deployment owner");
        auto hash = components.read(path, "S256H");
        need(bool(hash), "missing installed component manifest hash");
        need(hash->type == 3 && hash->bytes.size() == 32, "invalid installed component manifest hash");
        const std::string checked = full + ":" + std::string(hash->bytes.begin(), hash->bytes.end());
        if (verified.contains(checked))
            continue;
        auto data = read("/Windows/WinSxS/Manifests/" + full + ".manifest");
        if (data.size() > 4 && !memcmp(data.data(), "DCM\1", 4))
            data = decode_manifest(dictionary, data);
        std::array<uint8_t, 32> digest;
        unsigned n = 0;
        need(EVP_Digest(data.data(), data.size(), digest.data(), &n, EVP_sha256(), nullptr) && n == 32 &&
                 !memcmp(digest.data(), hash->bytes.data(), 32),
             "installed component manifest differs from COMPONENTS hive");
        verified.insert(checked);
    }
    for (const auto &key : identities)
        if (!result.contains(key))
            throw std::runtime_error("referenced assembly missing from COMPONENTS hive: " + key);
    return result;
}

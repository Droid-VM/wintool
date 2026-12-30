#include "hive_edit.hpp"
#include "mem_budget.hpp"
#include "spill_store.hpp"
#include "windows_guid.hpp"
#include "file_security.hpp"
#include <array>
#include <hivex.h>
#include <iconv.h>
#include <cctype>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <map>
#include <set>
#include <stdexcept>
#include <system_error>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <memory>

extern "C" int wt_hive_transfer_only_subkey(hive_h *, hive_node_h, hive_node_h, hive_node_h);
extern "C" int wt_hive_get_security(hive_h *, hive_node_h, void *, size_t);
extern "C" int wt_hive_set_security(hive_h *, hive_node_h, const void *, size_t);
extern "C" int wt_hive_virtualization_flags(hive_h *, hive_node_h);
extern "C" int wt_hive_set_virtualization_flags(hive_h *, hive_node_h, int);
extern "C" int wt_hive_node_name_hash_ci(hive_h *, hive_node_h, uint64_t *);
extern "C" int wt_hive_node_name_eq_ci(hive_h *, hive_node_h, const char *, size_t);
namespace {
void need(bool ok, const char *why) {
    if (!ok)
        throw std::runtime_error(why);
}
void sys(bool ok, const char *why) {
    if (!ok)
        throw std::system_error(errno, std::generic_category(), why);
}
// hivex_node_get_child scans and recodes every child name on each lookup;
// with tens of thousands of subkeys (COMPONENTS, CLSID) that dominated whole
// installs. Store a compact 16-byte/entry (64-bit ASCII-ci hash, node) index
// per parent (~560 KiB for 35k subkeys) with LRU eviction by parent so hot keys
// like COMPONENTS\DerivedData\Components stay cached for the hive's lifetime.
class NodeIndex {
    static constexpr size_t kMaxCachedEntries = 262144; // ~4 MiB max
    struct ChildEntry {
        uint64_t hash;
        hive_node_h node;
    };
    struct ParentCache {
        std::vector<ChildEntry> sorted;
        std::vector<ChildEntry> recent;
        uint64_t tick = 0;
        size_t size() const noexcept { return sorted.size() + recent.size(); }
    };
    hive_h *h;
    std::unordered_map<hive_node_h, ParentCache> kids;
    size_t total_entries = 0;
    uint64_t clock = 0;

    static uint64_t hash_ascii_ci(const char *s) noexcept {
        uint64_t v = 14695981039346656037ULL;
        for (const unsigned char *p = reinterpret_cast<const unsigned char *>(s); *p; ++p) {
            unsigned char c = *p;
            if (c >= 'A' && c <= 'Z')
                c = static_cast<unsigned char>(c - 'A' + 'a');
            v ^= c;
            v *= 1099511628211ULL;
        }
        return v;
    }
    static bool eq_ascii_ci(const char *a, const std::string &b) noexcept {
        size_t i = 0;
        for (; a[i] && i < b.size(); ++i) {
            unsigned char ca = static_cast<unsigned char>(a[i]);
            unsigned char cb = static_cast<unsigned char>(b[i]);
            if (ca >= 'A' && ca <= 'Z')
                ca = static_cast<unsigned char>(ca - 'A' + 'a');
            if (cb >= 'A' && cb <= 'Z')
                cb = static_cast<unsigned char>(cb - 'A' + 'a');
            if (ca != cb)
                return false;
        }
        return a[i] == '\0' && i == b.size();
    }
    bool node_matches(hive_node_h node, const std::string &name) const {
        int fast = wt_hive_node_name_eq_ci(h, node, name.data(), name.size());
        if (fast >= 0)
            return fast != 0;
        std::unique_ptr<char, decltype(&free)> actual(hivex_node_name(h, node), free);
        return actual && eq_ascii_ci(actual.get(), name);
    }
    void evict_until(size_t target_entries, hive_node_h keep) {
        while (total_entries > target_entries && !kids.empty()) {
            auto victim = kids.end();
            for (auto it = kids.begin(); it != kids.end(); ++it) {
                if (it->first == keep)
                    continue;
                if (victim == kids.end() || it->second.tick < victim->second.tick)
                    victim = it;
            }
            if (victim == kids.end())
                break;
            total_entries -= victim->second.size();
            kids.erase(victim);
        }
    }
    ParentCache &children(hive_node_h k) {
        auto existing = kids.find(k);
        if (existing != kids.end()) {
            existing->second.tick = ++clock;
            return existing->second;
        }
        if (total_entries >= kMaxCachedEntries)
            evict_until(kMaxCachedEntries / 2, k);
        auto [it, fresh] = kids.try_emplace(k);
        it->second.tick = ++clock;
        if (fresh) {
            errno = 0;
            std::unique_ptr<hive_node_h, decltype(&free)> list(hivex_node_children(h, k), free);
            if (!list) {
                kids.erase(it);
                sys(false, "list registry subkeys");
            }
            size_t count = 0;
            for (auto p = list.get(); *p; ++p)
                ++count;
            auto &vec = it->second.sorted;
            vec.reserve(count);
            for (auto p = list.get(); *p; ++p) {
                uint64_t h64 = 0;
                if (wt_hive_node_name_hash_ci(h, *p, &h64)) {
                    vec.push_back({h64, *p});
                    continue;
                }
                std::unique_ptr<char, decltype(&free)> name(hivex_node_name(h, *p), free);
                if (!name) {
                    kids.erase(k);
                    sys(false, "read registry subkey name");
                }
                vec.push_back({hash_ascii_ci(name.get()), *p});
            }
            std::stable_sort(vec.begin(), vec.end(),
                             [](const ChildEntry &a, const ChildEntry &b) { return a.hash < b.hash; });
            total_entries += vec.size();
        }
        return it->second;
    }

  public:
    explicit NodeIndex(hive_h *hive) : h(hive) {}
    hive_node_h child(hive_node_h parent, const std::string &name) {
        auto &cache = children(parent);
        const uint64_t h64 = hash_ascii_ci(name.c_str());
        auto it = std::lower_bound(cache.sorted.begin(), cache.sorted.end(), h64,
                                   [](const ChildEntry &e, uint64_t v) { return e.hash < v; });
        for (; it != cache.sorted.end() && it->hash == h64; ++it) {
            if (node_matches(it->node, name))
                return it->node;
        }
        for (const auto &e : cache.recent) {
            if (e.hash == h64 && node_matches(e.node, name))
                return e.node;
        }
        return 0;
    }
    // A deleted key: its parent forgets it, and every node of its subtree forgets
    // its own children (hivex may reuse their cells).
    void removed(hive_node_h parent, hive_node_h node, const std::vector<hive_node_h> &subtree) {
        if (auto it = kids.find(parent); it != kids.end()) {
            size_t before = it->second.size();
            std::erase_if(it->second.sorted, [&](const ChildEntry &e) { return e.node == node; });
            std::erase_if(it->second.recent, [&](const ChildEntry &e) { return e.node == node; });
            total_entries -= (before - it->second.size());
        }
        for (auto n : subtree) {
            if (auto it = kids.find(n); it != kids.end()) {
                total_entries -= it->second.size();
                kids.erase(it);
            }
        }
    }
    void added(hive_node_h parent, const std::string &name, hive_node_h node) {
        if (auto it = kids.find(parent); it != kids.end()) {
            it->second.tick = ++clock;
            it->second.recent.push_back({hash_ascii_ci(name.c_str()), node});
            ++total_entries;
            if (it->second.recent.size() >= 64) {
                auto &s = it->second.sorted;
                s.insert(s.end(), it->second.recent.begin(), it->second.recent.end());
                it->second.recent.clear();
                std::stable_sort(s.begin(), s.end(),
                                 [](const ChildEntry &a, const ChildEntry &b) { return a.hash < b.hash; });
            }
        }
    }
};
std::unordered_map<hive_h *, NodeIndex> &node_indexes() {
    static std::unordered_map<hive_h *, NodeIndex> all;
    return all;
}
NodeIndex &node_index(hive_h *h) {
    return node_indexes().try_emplace(h, h).first->second;
}
void forget_index(hive_h *h) {
    node_indexes().erase(h);
}
// Delete a key and its subtree, keeping the rest of the lookup index.
void delete_key(hive_h *h, hive_node_h k, const char *what) {
    need(k != 0, "missing registry key");
    need(k != hivex_root(h), "cannot delete the root of a registry hive");
    errno = 0;
    auto parent = hivex_node_parent(h, k);
    sys(parent != 0, "read registry parent");
    std::vector<hive_node_h> subtree, todo{k};
    while (!todo.empty()) {
        auto n = todo.back();
        todo.pop_back();
        subtree.push_back(n);
        std::unique_ptr<hive_node_h, decltype(&free)> list(hivex_node_children(h, n), free);
        sys(bool(list), "list registry subkeys");
        for (auto p = list.get(); *p; ++p)
            todo.push_back(*p);
    }
    sys(hivex_node_delete_child(h, k) == 0, what);
    node_index(h).removed(parent, k, subtree);
}
void close_hive(hive_h *h) {
    forget_index(h);
    hivex_close(h);
}
using Hive = std::unique_ptr<hive_h, decltype(&close_hive)>;
// A hive written back to NTFS is compacted and stays within 256 MiB
// (wt_replace_hive). A working image may be larger before compaction: a batch
// of trial transactions leaves the freed cells of a live hive in place
// (KB5129195: COMPONENTS serializes to 394 MB before compaction, the reference
// image's is 52 MB).
constexpr size_t working_hive_limit = size_t(1) << 30;
void header(std::span<const uint8_t> image) {
    need(image.size() >= 4096 && image.size() <= working_hive_limit && !memcmp(image.data(), "regf", 4) &&
             !memcmp(image.data() + 4, image.data() + 8, 4),
         "invalid registry hive or pending log replay");
    auto dword = [&](size_t p) {
        return uint32_t(image[p]) | uint32_t(image[p + 1]) << 8 | uint32_t(image[p + 2]) << 16 |
               uint32_t(image[p + 3]) << 24;
    };
    uint32_t sum = 0;
    for (size_t i = 0; i < 508; i += 4)
        sum ^= dword(i);
    // The registry reserves zero and all-ones checksums.
    need(dword(508) == sum || (sum == 0 && dword(508) == 1) ||
             (sum == UINT32_MAX && dword(508) == UINT32_MAX - 1),
         "registry header checksum mismatch");
}
hive_node_h find(hive_h *h, const std::string &path, bool create = false) {
    auto k = hivex_root(h);
    need(k, "missing registry root");
    if (path == HiveEdit::root)
        return k;
    need(!path.empty() && path.size() <= 8192 && !path.ends_with('\\') && path.find('\0') == path.npos,
         "invalid registry key path");
    for (size_t off = 0; off < path.size();) {
        auto end = path.find('\\', off);
        auto part = path.substr(off, end - off);
        need(!part.empty() && part.size() <= 1024, "invalid registry key segment");
        auto child = node_index(h).child(k, part);
        if (!child) {
            if (!create)
                return 0;
            // The index has no child of this name: skip hivex's sibling scan.
            child = hivex_node_add_new_child(h, k, part.c_str());
            sys(child != 0, "create registry key");
            node_index(h).added(k, part, child);
        }
        k = child;
        if (end == path.npos)
            break;
        off = end + 1;
    }
    return k;
}
std::optional<HiveValue> get(hive_h *h, hive_node_h k, const std::string &name) {
    if (!k)
        return {};
    errno = 0;
    auto v = hivex_node_get_value(h, k, name.c_str());
    if (!v) {
        // Android Scudo's free() inside hivex_node_get_value can invoke madvise
        // and leave errno=EAGAIN on a clean not-found return; hivex itself never
        // sets EAGAIN.
        if (errno == EAGAIN) {
            errno = 0;
            v = hivex_node_get_value(h, k, name.c_str());
            if (!v && errno == EAGAIN)
                return {};
        }
        if (!v) {
            sys(!errno || errno == ENOENT, "look up registry value");
            return {};
        }
    }
    hive_type type;
    size_t n = 0;
    sys(hivex_value_type(h, v, &type, &n) == 0, "read registry type");
    need(n <= 32U << 20, "registry value exceeds limit");
    HiveValue out{static_cast<uint32_t>(type), {}};
    if (n) {
        std::unique_ptr<char, decltype(&free)> raw(hivex_value_value(h, v, &type, &n), free);
        sys(bool(raw), "read registry data");
        out.bytes.assign(raw.get(), raw.get() + n);
    }
    return out;
}
std::vector<uint8_t> key_security(hive_h *h, const std::string &path) {
    auto key = find(h, path);
    need(key, "missing secured registry key");
    uint8_t buf[65536];
    int n = wt_hive_get_security(h, key, buf, sizeof(buf));
    sys(n >= 20, "read registry security cell");
    return std::vector<uint8_t>(buf, buf + n);
}
} // namespace
// Registry paths compare case-insensitively: two declarations of one key may
// spell it differently (Wow6432Node\Microsoft\Wbem\Scripting and
// WOW6432Node\Microsoft\WBEM\Scripting).
struct PathLess {
    bool operator()(const std::string &a, const std::string &b) const {
        return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end(), [](unsigned char x, unsigned char y) {
            return (x >= 'A' && x <= 'Z' ? x + 32 : x) < (y >= 'A' && y <= 'Z' ? y + 32 : y);
        });
    }
};
struct HiveEdit::Impl {
    Hive h{nullptr, close_hive};
    size_t changes = 0;
    size_t total_changes = 0;
    size_t base_size = 0;
    size_t since_check = 0;
    bool open_transaction = false; // begin_transaction() .. end_transaction()
    std::map<std::string, hive_node_h> moved;
    std::set<std::string> removed;
    std::set<std::pair<std::string, std::string>> removed_values;
    std::set<std::string> disable_recurse, disable_virtualization;
    std::set<std::string> keys;
    std::map<std::string, std::vector<uint8_t>, PathLess> descriptors;
    // Security before this transaction first touched the key, and every
    // descriptor components declared for it.
    std::map<std::string, std::vector<uint8_t>, PathLess> original_descriptors;
    std::map<std::string, std::vector<std::vector<uint8_t>>, PathLess> declared_descriptors;
    std::map<std::pair<std::string, std::string>, HiveValue> wanted;
    Impl() = default;
    explicit Impl(std::span<const uint8_t> bytes) : base_size(bytes.size()) {
        header(bytes);
        h.reset(hivex_open_mem(bytes.data(), bytes.size(), HIVEX_OPEN_WRITE));
        sys(bool(h), "open writable hive copy");
    }
    explicit Impl(const wt_spill::SpillBlob &blob) : base_size(blob.size()) {
        need(blob.size() >= 4096 && blob.size() <= working_hive_limit,
             "invalid registry hive or pending log replay");
        std::array<uint8_t, 4096> hdr{};
        blob.pread_exact(0, hdr.data(), hdr.size());
        header(hdr);
        h.reset(hivex_open_mem_owned(blob.read_all_malloc(), blob.size(), HIVEX_OPEN_WRITE));
        sys(bool(h), "open writable hive copy");
    }
    explicit Impl(void *owned_malloc_buf, size_t len) : base_size(len) {
        if (!owned_malloc_buf || len < 4096 || len > working_hive_limit) {
            free(owned_malloc_buf);
            throw std::runtime_error("invalid registry hive or pending log replay");
        }
        try {
            header(std::span<const uint8_t>(static_cast<const uint8_t *>(owned_malloc_buf), len));
        } catch (...) {
            free(owned_malloc_buf);
            throw;
        }
        h.reset(hivex_open_mem_owned(owned_malloc_buf, len, HIVEX_OPEN_WRITE));
        sys(bool(h), "open writable hive copy");
    }
    void maybe_compact(size_t observed_offset, bool force_check = false) {
        if (!h)
            return;
        const size_t cur_size = hivex_raw_size(h.get());
        const bool offset_high = observed_offset > base_size + (12U << 20) || cur_size > base_size + (12U << 20);
        const bool rss_high = force_check && since_check >= 256 && wt_spill::current_rss_mib() >= 330;
        if (!offset_high && !rss_high)
            return;
        if (cur_size <= base_size + (8U << 20)) {
            since_check = 0;
            return;
        }
        // Never overlap compact working set + raw hive if RSS would approach 512 MiB.
        const bool use_detach = cur_size >= (32U << 20) ||
                                wt_spill::current_rss_mib() + wt_mem::hive_compact_extra_mib(cur_size, true, false) >= 445;
        const size_t need_extra = wt_mem::hive_compact_extra_mib(cur_size, true, use_detach);
        if (wt_spill::current_rss_mib() + need_extra > 455) {
            since_check = 0;
            return;
        }
        // Verify moved subtree handles before compacting so their invariant holds across compaction.
        for (const auto &[key, id] : moved)
            need(find(h.get(), key) == id, "component index subtree changed during relocation");
        size_t raw_size = 0;
        const void *raw_ptr = hivex_commit_mem(h.get(), &raw_size);
        sys(raw_ptr != nullptr && raw_size >= 4096, "serialize hive for inline compaction");
        // For large hives or tight RSS, compress & release h->addr (with MADV_DONTNEED)
        // before running streaming HiveCompactor so raw + compactor + output never overlap.
        std::shared_ptr<const wt_spill::SpillBlob> compact_blob;
        if (use_detach) {
            auto raw_blob = wt_spill::SpillBlob::from_span_releasing(
                std::span<const uint8_t>(static_cast<const uint8_t *>(raw_ptr), raw_size), true);
            h.reset();
            wt_spill::trim_heap_deep();
            compact_blob = compact_hive_blob_streaming(*raw_blob);
            raw_blob.reset();
            wt_spill::trim_heap_deep();
        } else {
            compact_blob =
                compact_hive_to_blob(std::span<const uint8_t>(static_cast<const uint8_t *>(raw_ptr), raw_size));
            h.reset();
            wt_spill::trim_heap();
        }
        const size_t csize = compact_blob->size();
        void *owned = compact_blob->read_all_malloc();
        compact_blob.reset();
        wt_spill::trim_heap();
        h.reset(hivex_open_mem_owned(owned, csize, HIVEX_OPEN_WRITE));
        sys(bool(h), "reopen compacted hive");
        for (auto &[key, id] : moved) {
            id = find(h.get(), key);
            need(id != 0, "relocated component index subtree lost during compaction");
        }
        base_size = csize;
        total_changes = 0;
        since_check = 0;
        if (const char *e = std::getenv("WINTOOL_MEM_LOG"); e && *e && *e != '0')
            fprintf(stderr, "[mem] hive:inline_compact raw=%zuMiB compact=%zuMiB moved=%zu\n",
                    raw_size >> 20, base_size >> 20, moved.size());
        wt_spill::log_rss("hive:inline_compact");
    }
};
HiveEdit::HiveEdit(std::span<const uint8_t> image) : impl(std::make_unique<Impl>(image)) {}
HiveEdit::HiveEdit(const wt_spill::SpillBlob &blob) : impl(std::make_unique<Impl>(blob)) {}
HiveEdit::HiveEdit(void *owned_malloc_buf, size_t len) : impl(std::make_unique<Impl>(owned_malloc_buf, len)) {}
HiveEdit::HiveEdit(std::unique_ptr<Impl> copy) : impl(std::move(copy)) {}
std::unique_ptr<HiveEdit> HiveEdit::clone() const {
    need(!impl->open_transaction, "cannot copy a hive inside a registry transaction");
    auto copy = std::make_unique<Impl>();
    copy->h.reset(hivex_dup(impl->h.get()));
    sys(bool(copy->h), "copy an open registry hive");
    copy->changes = impl->changes;
    copy->base_size = impl->base_size;
    return std::unique_ptr<HiveEdit>(new HiveEdit(std::move(copy)));
}
HiveEdit::~HiveEdit() = default;
bool HiveEdit::has_key(const std::string &key) const {
    return find(impl->h.get(), key) != 0;
}
std::vector<std::string> HiveEdit::children(const std::string &path,
                                            const std::string &with_value) const {
    auto h = impl->h.get();
    auto k = path.empty() ? hivex_root(h) : find(h, path);
    if (!k)
        return {};
    need(hivex_node_nr_children(h, k) <= 250000, "excessive registry child count");
    std::unique_ptr<hive_node_h, decltype(&free)> nodes(hivex_node_children(h, k), free);
    sys(bool(nodes), "enumerate registry keys");
    std::vector<std::string> names;
    for (auto p = nodes.get(); *p; ++p) {
        if (!with_value.empty() && !hivex_node_get_value(h, *p, with_value.c_str()))
            continue;
        std::unique_ptr<char, decltype(&free)> s(hivex_node_name(h, *p), free);
        sys(bool(s), "read registry key name");
        names.emplace_back(s.get());
    }
    return names;
}
std::vector<std::string> HiveEdit::children_with_dword_mask(const std::string &path,
                                                            const std::string &value_prefix,
                                                            uint32_t mask) const {
    auto h = impl->h.get();
    auto k = find(h, path);
    if (!k)
        return {};
    need(hivex_node_nr_children(h, k) <= 250000, "excessive registry key count");
    std::unique_ptr<hive_node_h, decltype(&free)> nodes(hivex_node_children(h, k), free);
    sys(bool(nodes), "enumerate registry keys");
    std::vector<std::string> names;
    for (auto p = nodes.get(); *p; ++p) {
        std::unique_ptr<hive_value_h, decltype(&free)> vals(hivex_node_values(h, *p), free);
        if (!vals)
            continue;
        bool matched = false;
        for (auto vp = vals.get(); *vp; ++vp) {
            hive_type type{};
            size_t len = 0;
            if (hivex_value_type(h, *vp, &type, &len) != 0 || type != 4 || len != 4)
                continue;
            errno = 0;
            int32_t dw = hivex_value_dword(h, *vp);
            if (errno || (static_cast<uint32_t>(dw) & mask) == 0)
                continue;
            if (!value_prefix.empty()) {
                std::unique_ptr<char, decltype(&free)> vn(hivex_value_key(h, *vp), free);
                if (!vn || std::string_view(vn.get()).substr(0, value_prefix.size()) != value_prefix)
                    continue;
            }
            matched = true;
            break;
        }
        if (matched) {
            std::unique_ptr<char, decltype(&free)> s(hivex_node_name(h, *p), free);
            sys(bool(s), "read registry key name");
            names.emplace_back(s.get());
        }
    }
    return names;
}
std::vector<std::pair<std::string, std::vector<std::string>>>
HiveEdit::child_values(const std::string &path, const std::string &prefix) const {
    auto h = impl->h.get();
    auto k = find(h, path);
    if (!k)
        return {};
    need(hivex_node_nr_children(h, k) <= 250000, "excessive registry key count");
    std::unique_ptr<hive_node_h, decltype(&free)> nodes(hivex_node_children(h, k), free);
    sys(bool(nodes), "enumerate registry keys");
    std::vector<std::pair<std::string, std::vector<std::string>>> out;
    for (auto p = nodes.get(); *p; ++p) {
        std::unique_ptr<char, decltype(&free)> s(hivex_node_name(h, *p), free);
        sys(bool(s), "read registry key name");
        auto &names = out.emplace_back(s.get(), std::vector<std::string>()).second;
        std::unique_ptr<hive_value_h, decltype(&free)> vals(hivex_node_values(h, *p), free);
        sys(bool(vals), "enumerate registry values");
        for (auto v = vals.get(); *v; ++v) {
            std::unique_ptr<char, decltype(&free)> n(hivex_value_key(h, *v), free);
            sys(bool(n), "read registry value name");
            if (std::string_view(n.get()).starts_with(prefix))
                names.emplace_back(n.get());
        }
    }
    return out;
}
std::vector<std::string> HiveEdit::values(const std::string &path) const {
    auto h = impl->h.get();
    auto k = find(h, path);
    if (!k)
        return {};
    need(hivex_node_nr_values(h, k) <= 250000, "excessive registry value count");
    std::unique_ptr<hive_value_h, decltype(&free)> vals(hivex_node_values(h, k), free);
    sys(bool(vals), "enumerate registry values");
    std::vector<std::string> names;
    for (auto p = vals.get(); *p; ++p) {
        std::unique_ptr<char, decltype(&free)> s(hivex_value_key(h, *p), free);
        sys(bool(s), "read registry value name");
        names.emplace_back(s.get());
    }
    return names;
}
std::optional<HiveValue> HiveEdit::read(const std::string &k, const std::string &n) const {
    return get(impl->h.get(), find(impl->h.get(), k), n);
}
std::vector<uint8_t> HiveEdit::security(const std::string &path) const {
    return key_security(impl->h.get(), path);
}
void HiveEdit::set_security(const std::string &path, std::span<const uint8_t> sd) {
    ensure(path);
    const auto &original = impl->original_descriptors.try_emplace(path, security(path)).first->second;
    auto [it, inserted] = impl->descriptors.try_emplace(path, sd.begin(), sd.end());
    if (!inserted && !same_file_security(it->second, sd)) {
        // Two components declare different security for one key (wlidcli's
        // ADMIN__FULL_ACCESS and wlidsvc's IdentityCRL_SDDL on
        // Microsoft\IdentityCRL). CBS keeps the existing descriptor when it
        // is one of the declarations, as the base and the Microsoft-serviced
        // image show; any other conflict is rejected.
        auto &declared = impl->declared_descriptors[path];
        if (declared.empty())
            declared.push_back(it->second);
        declared.emplace_back(sd.begin(), sd.end());
        // Compared by DACL: the existing key keeps its owner (SYSTEM) where
        // the declaration names none, and stores no empty SACL.
        auto dacl = [](std::span<const uint8_t> d) -> std::span<const uint8_t> {
            if (d.size() < 20 || d[0] != 1 || !(d[2] & 4))
                return {};
            uint32_t off = d[16] | d[17] << 8 | d[18] << 16 | uint32_t(d[19]) << 24;
            if (!off || off + 8 > d.size())
                return {};
            size_t size = d[off + 2] | d[off + 3] << 8;
            return size >= 8 && off + size <= d.size() ? d.subspan(off, size) : std::span<const uint8_t>{};
        };
        auto owner_sid = [](std::span<const uint8_t> d) -> std::span<const uint8_t> {
            if (d.size() < 20 || d[0] != 1)
                return {};
            const size_t off = size_t(d[4]) | size_t(d[5]) << 8 | size_t(d[6]) << 16 | size_t(d[7]) << 24;
            if (!off || off + 8 > d.size() || d[off] != 1)
                return {};
            const size_t len = 8 + 4u * d[off + 1];
            return off + len <= d.size() ? d.subspan(off, len) : std::span<const uint8_t>{};
        };
        auto kept = dacl(original);
        auto matches_kept_dacl = [&](std::span<const uint8_t> dec) -> bool {
            if (std::ranges::equal(dec, kept))
                return true;
            // A CREATOR OWNER (S-1-3-0) inheriting ACE without INHERIT_ONLY is
            // expanded by Windows RtlNewSecurityObject into an effective ACE
            // for the key's owner plus an inherit-only CO ACE (e.g. 26H1
            // Microsoft\WBEM\Scripting).
            auto owner = owner_sid(original);
            if (owner.empty() || dec.size() < 8 || kept.size() < 8)
                return false;
            static constexpr uint8_t kCreatorOwner[12] = {1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0};
            std::vector<uint8_t> expanded(dec.begin(), dec.begin() + 8);
            const uint16_t count = uint16_t(dec[4] | (dec[5] << 8));
            uint32_t out_count = 0;
            size_t pos = 8;
            bool changed = false;
            for (uint16_t i = 0; i < count; ++i) {
                if (pos + 4 > dec.size())
                    return false;
                const uint8_t type = dec[pos], flags = dec[pos + 1];
                const uint16_t asize = uint16_t(dec[pos + 2] | (dec[pos + 3] << 8));
                if (asize < 8 || pos + asize > dec.size())
                    return false;
                const auto ace = dec.subspan(pos, asize);
                pos += asize;
                if ((type == 0 || type == 1) && (flags & 0x03) && !(flags & 0x08) &&
                    asize == 8 + sizeof(kCreatorOwner) &&
                    std::equal(kCreatorOwner, kCreatorOwner + sizeof(kCreatorOwner), ace.begin() + 8)) {
                    const size_t eff_size = 8 + owner.size();
                    if (eff_size > 0xffff || expanded.size() + eff_size + asize > 0xffff || out_count + 2 > 0xffff)
                        return false;
                    expanded.push_back(type);
                    expanded.push_back(0);
                    expanded.push_back(uint8_t(eff_size & 0xff));
                    expanded.push_back(uint8_t(eff_size >> 8));
                    expanded.insert(expanded.end(), ace.begin() + 4, ace.begin() + 8);
                    expanded.insert(expanded.end(), owner.begin(), owner.end());
                    const size_t io_at = expanded.size();
                    expanded.insert(expanded.end(), ace.begin(), ace.end());
                    expanded[io_at + 1] = uint8_t(flags | 0x08);
                    out_count += 2;
                    changed = true;
                } else {
                    if (expanded.size() + asize > 0xffff || out_count + 1 > 0xffff)
                        return false;
                    expanded.insert(expanded.end(), ace.begin(), ace.end());
                    ++out_count;
                }
            }
            if (!changed || pos != dec.size())
                return false;
            expanded[2] = uint8_t(expanded.size() & 0xff);
            expanded[3] = uint8_t(expanded.size() >> 8);
            expanded[4] = uint8_t(out_count & 0xff);
            expanded[5] = uint8_t(out_count >> 8);
            return std::ranges::equal(expanded, kept);
        };
        if (kept.empty() || std::none_of(declared.begin(), declared.end(), [&](const auto &d) {
                return matches_kept_dacl(dacl(d)) && ((d[3] ^ original[3]) & 0x10) == 0;
            })) {
            auto hex = [](std::span<const uint8_t> b) {
                std::string s;
                for (auto c : b) {
                    s += "0123456789abcdef"[c >> 4];
                    s += "0123456789abcdef"[c & 15];
                }
                return s;
            };
            std::string detail = " kept=" + hex(kept);
            for (const auto &d : declared)
                detail += " declared=" + hex(dacl(d));
            throw std::runtime_error("conflicting registry security in transaction: " + path + detail);
        }
        it->second = original;
        sd = it->second;
    }
    if (same_file_security(security(path), sd))
        return;
    auto node = find(impl->h.get(), path);
    sys(wt_hive_set_security(impl->h.get(), node, sd.data(), sd.size()) == 0,
        "write registry security cell");
    ++impl->changes;
    if ((++impl->since_check & 63) == 0)
        impl->maybe_compact(size_t(node), true);
}
void HiveEdit::apply_disable_recurse(const std::string &path) {
    ensure(path); // a key new to the image gets its policy as it is created
    auto h = impl->h.get();
    auto node = find(h, path);
    int flags = node ? wt_hive_virtualization_flags(h, node) : -1;
    need(flags >= 0, "missing registry key for its virtualization policy");
    if ((flags & ~0x4) != 0xa) {
        sys(wt_hive_set_virtualization_flags(h, node, (flags & 0x4) | 0xa) == 0, "set key virtualization policy");
        ++impl->changes;
    }
    impl->disable_recurse.insert(path);
}
void HiveEdit::require_disable_virtualization(const std::string &path) {
    auto h = impl->h.get();
    auto node = find(h, path);
    if (!node) {
        // A key new to the image gets the policy as it is created (netfx4
        // ja-JP: WOW6432Node\...\DevDiv\netfx\Servicing\4\extendedlp\1041 is
        // 0x2 in the DISM reference).
        ensure(path);
        node = find(h, path);
        int fresh = node ? wt_hive_virtualization_flags(h, node) : -1;
        need(fresh >= 0, "missing registry key for its virtualization policy");
        if (!(fresh & 0x2)) {
            sys(wt_hive_set_virtualization_flags(h, node, fresh | 0x2) == 0, "set key virtualization policy");
            ++impl->changes;
        }
    }
    int flags = node ? wt_hive_virtualization_flags(h, node) : -1;
    need(flags >= 0 && (flags & 0x2), "existing registry key lacks the no-virtualization policy");
    impl->disable_virtualization.insert(path);
}
void HiveEdit::ensure(const std::string &path) {
    auto h = impl->h.get();
    hive_node_h created = 0;
    if (!find(h, path)) {
        created = find(h, path, true);
        ++impl->changes;
        // A key a step deleted and a later step writes again stands (image
        // set-input-locale with the image's own TIPs: their CTF\TIP\{clsid}
        // keys are deleted, then registered anew).
        auto lower = [](std::string s) {
            for (auto &c : s)
                c = (char)std::tolower((unsigned char)c);
            return s;
        };
        const auto p = lower(path);
        std::erase_if(impl->removed, [&](const std::string &r) {
            const auto l = lower(r);
            return p == l || (p.size() > l.size() && p.starts_with(l) && p[l.size()] == '\\');
        });
    }
    impl->keys.insert(path);
    if (created) {
        ++impl->since_check;
        impl->maybe_compact(size_t(created), (impl->since_check & 63) == 0);
    }
}
void HiveEdit::replace(const std::string &path, const std::string &name, const HiveValue &value) {
    impl->wanted.erase(std::pair{path, name});
    set(path, name, value);
}
void HiveEdit::set(const std::string &path, const std::string &name, const HiveValue &value) {
    need(name.size() <= 16383 && name.find('\0') == name.npos && value.bytes.size() <= 32U << 20,
         "invalid registry value");
    ensure(path);
    auto h = impl->h.get();
    auto k = find(h, path);
    auto old = get(h, k, name);
    auto [it, inserted] = impl->wanted.emplace(std::pair{path, name}, value);
    if (!inserted && it->second != value)
        throw std::runtime_error("inconsistent writes to registry value: " + path + " / " + name);
    // A value an earlier step retired (an unowned PnP resource) can be written
    // again by a later driver of the same transaction: the write stands
    // (BTHPort\Parameters\PnpId BTHPAN, Package0611 9457).
    std::erase_if(impl->removed_values, [&](const auto &r) {
        auto same = [](const std::string &a, const std::string &b) {
            return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
                       return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
                   });
        };
        return same(r.first, path) && same(r.second, name);
    });
    if (old && *old == value)
        return;
    char empty = 0;
    hive_set_value set{
        const_cast<char *>(name.c_str()), static_cast<hive_type>(value.type), value.bytes.size(),
        value.bytes.empty() ? &empty
                            : reinterpret_cast<char *>(const_cast<uint8_t *>(value.bytes.data()))};
    sys(hivex_node_set_value(h, k, &set, 0) == 0, "write offline registry value");
    ++impl->changes;
    if ((++impl->since_check & 63) == 0) {
        size_t off = 0;
        if (auto v = hivex_node_get_value(h, k, name.c_str()))
            off = size_t(v);
        impl->maybe_compact(off, true);
    }
}
void HiveEdit::retire_publisher_leaf(const std::string &guid,
                                     const std::map<std::string, HiveValue> &expected) {
    std::array<uint8_t, 16> parsed;
    const std::string path = "Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers\\" + guid;
    need(parse_windows_guid(guid, parsed) && expected.size() == 3 && expected.contains("") &&
             expected.contains("MessageFileName") && expected.contains("ResourceFileName") &&
             has_key(path) && children(path).empty() && values(path).size() == expected.size(),
         "refusing to retire a nonstandard WINEVT publisher");
    for (const auto &[name, value] : expected)
        need(read(path, name) == value, "existing publisher differs from its signed registration");
    auto h = impl->h.get();
    delete_key(h, find(h, path), "retire previous generated event publisher");
    impl->removed.insert(path);
    ++impl->changes;
}
void HiveEdit::retire_channel_references(const std::string &guid) {
    std::array<uint8_t, 16> parsed;
    const std::string path =
        "Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers\\" + guid + "\\ChannelReferences";
    need(parse_windows_guid(guid, parsed) && has_key(path), "missing WINEVT channel references");
    // Only the generated table: Count, and numbered slots holding a name, Id and Flags.
    for (const auto &name : values(path))
        need(name == "Count", "refusing to retire nonstandard WINEVT channel references");
    for (const auto &slot : children(path)) {
        need(!slot.empty() && slot.size() <= 3 && slot.find_first_not_of("0123456789") == std::string::npos &&
                 children(path + "\\" + slot).empty(),
             "refusing to retire nonstandard WINEVT channel references");
        for (const auto &name : values(path + "\\" + slot))
            need(name.empty() || name == "Id" || name == "Flags",
                 "refusing to retire nonstandard WINEVT channel references");
    }
    auto h = impl->h.get();
    delete_key(h, find(h, path), "retire WINEVT channel references");
    // The caller rewrites the table at once: it is replaced, not retired.
    ++impl->changes;
}
void HiveEdit::retire_schema_key(const std::string &path) {
    need(path.starts_with("wcm://") && path.find("\\metadata\\") != std::string::npos && has_key(path) &&
             children(path).empty(),
         "refusing to retire a nonleaf or foreign WCM schema key");
    auto h = impl->h.get();
    delete_key(h, find(h, path), "retire WCM schema key");
    impl->removed.insert(path);
    ++impl->changes;
}
void HiveEdit::retire_event_channel(const std::string &name, const std::string &owner) {
    const std::string path = "Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\" + name;
    need(!name.empty() && name.size() <= 255 && has_key(path) && children(path).empty(),
         "refusing to retire a nonleaf WINEVT channel");
    auto owning = read(path, "OwningPublisher");
    auto folded = [](std::string s) {
        for (auto &c : s)
            if (c >= 'A' && c <= 'Z')
                c += 32;
        return s;
    };
    need(owning && owning->type == 1 && folded(reg_text(*owning)) == folded(owner),
         "refusing to retire another publisher's WINEVT channel");
    auto h = impl->h.get();
    delete_key(h, find(h, path), "retire WINEVT channel");
    impl->removed.insert(path);
    ++impl->changes;
}
void HiveEdit::retire_service_triggers(const std::string &path) {
    need(path.size() > 12 && path.ends_with("\\TriggerInfo") && has_key(path) && values(path).empty(),
         "refusing to retire a nonstandard service trigger table");
    // Numbered triggers holding Type, Action, GUID and DataTypeN/DataN pairs only.
    for (const auto &slot : children(path)) {
        need(!slot.empty() && slot.size() <= 3 && slot.find_first_not_of("0123456789") == std::string::npos &&
                 children(path + "\\" + slot).empty(),
             "refusing to retire a nonstandard service trigger table");
        for (const auto &name : values(path + "\\" + slot)) {
            auto digits = name.starts_with("DataType") ? name.substr(8) : name.starts_with("Data") ? name.substr(4) : "";
            need(name == "Type" || name == "Action" || name == "GUID" ||
                     (!digits.empty() && digits.size() <= 2 &&
                      digits.find_first_not_of("0123456789") == std::string::npos),
                 "refusing to retire a nonstandard service trigger table");
        }
    }
    auto h = impl->h.get();
    delete_key(h, find(h, path), "retire service trigger table");
    // The caller rewrites the table at once: it is replaced, not retired.
    ++impl->changes;
}
void HiveEdit::retire_versioned_key(const std::string &path, const std::set<std::string> &names) {
    need(has_key(path) && children(path).empty(), "refusing to retire a nonleaf versioned key");
    std::set<std::string> present;
    for (auto name : values(path)) {
        for (auto &c : name)
            if (c >= 'A' && c <= 'Z')
                c += 32;
        present.insert(name);
    }
    need(present == names, "superseded key differs from its signed registration");
    auto h = impl->h.get();
    delete_key(h, find(h, path), "retire superseded versioned key");
    impl->removed.insert(path);
    ++impl->changes;
}
void HiveEdit::retire_driver_package(const std::string &repo) {
    auto pos = repo.find(".inf_");
    auto tail = pos == std::string::npos ? std::string::npos : repo.find('_', pos + 5);
    need(pos != std::string::npos && pos > 0 && tail != std::string::npos && repo.size() == tail + 17 &&
             repo.size() <= 255 &&
             repo.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789._-") == std::string::npos &&
             repo.find_first_not_of("0123456789abcdef", tail + 1) == std::string::npos,
         "invalid superseded driver repository");
    const std::string path = "DriverDatabase\\DriverPackages\\" + repo;
    need(has_key(path), "missing superseded driver package");
    auto inf = read(path, "");
    auto text = inf && (inf->type == 1 || inf->type == 2) ? reg_text(*inf) : std::string();
    for (auto &c : text)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    need(text == repo.substr(0, pos + 4),
         "superseded driver package belongs to another INF");
    auto h = impl->h.get();
    delete_key(h, find(h, path), "retire superseded driver package");
    impl->removed.insert(path);
    ++impl->changes;
}
void HiveEdit::delete_tree(const std::string &path) {
    auto h = impl->h.get();
    auto k = find(h, path);
    need(k != 0 && path.find('\\') != std::string::npos, "cannot delete registry key");
    delete_key(h, k, "delete registry key");
    impl->removed.insert(path);
    ++impl->changes;
}
void HiveEdit::delete_key_tree(const std::string &path) {
    auto h = impl->h.get();
    auto k = find(h, path); // never the root: the path is not empty
    need(k != 0 && k != hivex_root(h), "cannot delete registry key");
    delete_key(h, k, "delete registry key");
    impl->removed.insert(path);
    ++impl->changes;
}
bool HiveEdit::delete_empty_key(const std::string &path) {
    auto h = impl->h.get();
    auto k = find(h, path);
    if (!k || path.find('\\') == std::string::npos || hivex_node_nr_children(h, k) ||
        hivex_node_nr_values(h, k))
        return false;
    delete_key(h, k, "delete emptied registry key");
    impl->removed.insert(path);
    ++impl->changes;
    return true;
}
bool HiveEdit::retire_value(const std::string &path, const std::string &name, bool keep_empty_key) {
    auto h = impl->h.get();
    auto k = find(h, path);
    if (!k)
        return false;
    auto fold = [](std::string s) {
        for (auto &c : s)
            if (c >= 'A' && c <= 'Z')
                c += 32;
        return s;
    };
    for (const auto &[loc, _] : impl->wanted)
        need(fold(loc.first) != fold(path) || fold(loc.second) != fold(name),
             "retiring a registry value this transaction wrote");
    auto names = values(path);
    std::vector<std::string> keep;
    bool found = false;
    for (const auto &n : names) {
        if (fold(n) == fold(name))
            found = true;
        else
            keep.push_back(n);
    }
    if (!found)
        return false;
    if (!keep_empty_key && keep.empty() && hivex_node_nr_children(h, k) == 0 &&
        path.find('\\') != std::string::npos) {
        delete_key(h, k, "retire unowned PnP resource key");
        // An emptied key is removed as a side effect, not retired: a later write
        // in the same transaction may create it again (UserExperience-Desktop 9457:
        // TargetingInfo, DynamicInstalled, OSClient.sxs.arm64).
    } else {
        std::vector<HiveValue> data;
        for (const auto &n : keep)
            data.push_back(*get(h, k, n));
        std::vector<hive_set_value> set;
        char empty = 0;
        for (size_t i = 0; i < keep.size(); ++i)
            set.push_back({const_cast<char *>(keep[i].c_str()), static_cast<hive_type>(data[i].type),
                           data[i].bytes.size(),
                           data[i].bytes.empty() ? &empty : reinterpret_cast<char *>(data[i].bytes.data())});
        sys(hivex_node_set_values(h, k, set.size(), set.data(), 0) == 0, "retire unowned PnP resource value");
        impl->removed_values.emplace(path, name);
    }
    ++impl->changes;
    return true;
}
void HiveEdit::retire_list(const std::string &path, const std::string &name) {
    std::erase_if(impl->wanted, [&](const auto &w) {
        auto same = [](const std::string &a, const std::string &b) {
            return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
                       return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
                   });
        };
        return same(w.first.first, path) && same(w.first.second, name);
    });
    need(retire_value(path, name, true), "emptied registry list is not registered");
}
void HiveEdit::retire_tree(const std::string &path) {
    auto below = [&](const std::string &key) {
        return key.size() >= path.size() && (key.size() == path.size() || key[path.size()] == '\\') &&
               std::equal(path.begin(), path.end(), key.begin(), [](char x, char y) {
                   return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
               });
    };
    std::erase_if(impl->keys, below);
    std::erase_if(impl->wanted, [&](const auto &w) { return below(w.first.first); });
    std::erase_if(impl->descriptors, [&](const auto &d) { return below(d.first); });
    delete_tree(path);
}
void HiveEdit::carry_driver_config(const std::string &old_repo, const std::string &new_repo,
                                   const std::string &cfg, const std::set<std::string> &rewritten,
                                   const std::set<std::string> &skipped) {
    auto family = [](const std::string &repo) {
        auto pos = repo.find(".inf_arm64_");
        need(pos != std::string::npos && pos > 0 && repo.size() == pos + 11 + 16 && repo.size() <= 255 &&
                 repo.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789._-") ==
                     std::string::npos &&
                 repo.find_first_not_of("0123456789abcdef", pos + 11) == std::string::npos,
             "invalid driver repository in configuration transfer");
        return repo.substr(0, pos + 11);
    };
    need(family(old_repo) == family(new_repo) && !cfg.empty() && cfg.size() <= 255 &&
             cfg.find_first_not_of(
                 "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == cfg.npos &&
             cfg != "." && cfg != "..",
         "invalid configuration transfer");
    const std::string root = "DriverDatabase\\DriverPackages\\", sub = "\\Configurations\\" + cfg;
    const auto source = root + old_repo + sub, dest = root + new_repo + sub;
    need(has_key(source), "missing selected source driver configuration");
    auto old_group = root + old_repo + "\\Configurations",
         new_group = root + new_repo + "\\Configurations";
    need(values(old_group).empty(), "unrecognized values in driver configuration parent");
    auto group_sd = security(old_group);
    if (has_key(new_group))
        need(values(new_group).empty() && same_file_security(security(new_group), group_sd),
             "conflicting driver configuration parent");
    else {
        ensure(new_group);
        set_security(new_group, group_sd);
    }
    const bool exists = has_key(dest);
    std::vector<std::pair<std::string, size_t>> todo{{"", 0}};
    size_t values_seen = 0, bytes = 0;
    for (size_t i = 0; i < todo.size(); ++i) {
        const auto [relative, depth] = todo[i];
        {
            // A key the new INF no longer declares is left out with its subtree.
            std::string key = relative.empty() ? relative : relative.substr(1);
            for (auto &ch : key)
                ch = char(std::tolower(static_cast<unsigned char>(ch)));
            if (!key.empty() && skipped.contains(key))
                continue;
        }
        auto before = source + relative, after = dest + relative;
        auto names = values(before), subs = children(before);
        need(depth <= 32 && todo.size() + subs.size() <= 4096 && values_seen + names.size() <= 32768,
             "excessive driver configuration");
        values_seen += names.size();
        auto sd = security(before);
        bytes += sd.size();
        need(bytes <= 32U << 20, "driver configuration is too large");
        if (exists) {
            need(has_key(after) && values(after).size() == names.size() &&
                     children(after).size() == subs.size() && same_file_security(security(after), sd),
                 "conflicting existing compiled driver configuration");
        } else {
            ensure(after);
            set_security(after, sd);
        }
        // A key whose values the new manifest declares (a recompiled device
        // property) keeps its security here; its values are written by the caller.
        std::string folded_relative = relative.empty() ? relative : relative.substr(1);
        for (auto &ch : folded_relative)
            ch = char(std::tolower(static_cast<unsigned char>(ch)));
        if (rewritten.contains(folded_relative)) {
            need(subs.empty(), "rewritten driver configuration key has subkeys");
            continue;
        }
        for (const auto &name : names) {
            auto v = read(before, name);
            need(v.has_value(), "missing source configuration value");
            bytes += v->bytes.size();
            need(bytes <= 32U << 20, "driver configuration is too large");
            if (exists)
                need(read(after, name) == v, "existing driver configuration has a different value");
            else
                set(after, name, *v);
        }
        for (const auto &child : subs) {
            need(!child.empty() && child.size() <= 255 && child.find('\\') == child.npos,
                 "invalid driver configuration subkey");
            todo.emplace_back(relative + "\\" + child, depth + 1);
        }
    }
}
void HiveEdit::move_version_index(const std::string &old_name, const std::string &new_name) {
    const std::string root = "DerivedData\\VersionedIndex";
    auto valid = [](const std::string &s) {
        return !s.empty() && s.size() < 128 &&
               s.find_first_not_of(
                   "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ. ()-_") == s.npos;
    };
    need(valid(old_name) && valid(new_name) && old_name != new_name, "invalid CSI version index name");
    auto before = root + "\\" + old_name, after = root + "\\" + new_name;
    auto handle = impl->h.get();
    auto source = find(handle, before), families = find(handle, before + "\\ComponentFamilies");
    need(source && families && !find(handle, after) &&
             children(before) == std::vector<std::string>{"ComponentFamilies"} && values(before).empty(),
         "unexpected CSI version index layout");
    auto sd = security(before);
    ensure(after);
    set_security(after, sd);
    auto dest = find(handle, after);
    sys(wt_hive_transfer_only_subkey(handle, source, dest, families) == 0,
        "move component families to the new servicing stack");
    sys(hivex_node_delete_child(handle, source) == 0, "retire previous CSI index name");
    forget_index(handle);
    impl->moved.emplace(after + "\\ComponentFamilies", families);
    impl->removed.insert(before);
    ++impl->changes;
}
void HiveEdit::move_wcm_schema(const std::string &before, const std::string &after) {
    auto check = [](const auto &s) {
        return s.starts_with("wcm://") && s.ends_with("&scope=allUsers") && s.size() <= 1024 &&
               s.find('\\') == s.npos && s.find('?') != s.npos;
    };
    need(check(before) && check(after) && before != after, "invalid WCM schema relocation");
    auto h = impl->h.get();
    auto src = find(h, before), data = find(h, before + "\\metadata");
    need(src && data && !find(h, after) && children(before) == std::vector<std::string>{"metadata"} &&
             values(before).empty(),
         "unexpected compiled WCM schema layout");
    auto sd = security(before);
    ensure(after);
    set_security(after, sd);
    sys(wt_hive_transfer_only_subkey(h, src, find(h, after), data) == 0, "relocate WCM metadata");
    forget_index(h);
    sys(hivex_node_delete_child(h, src) == 0, "retire previous WCM schema registration");
    forget_index(h);
    impl->moved.emplace(after + "\\metadata", data);
    impl->removed.insert(before);
    ++impl->changes;
}
size_t HiveEdit::changed() const {
    return impl->changes;
}
size_t HiveEdit::total_changed() const {
    return impl->total_changes + impl->changes;
}
size_t HiveEdit::raw_size() const {
    return impl && impl->h ? hivex_raw_size(impl->h.get()) : 0;
}
std::span<const uint8_t> HiveEdit::commit_raw_span() const {
    size_t sz = 0;
    const void *ptr = hivex_commit_mem(impl->h.get(), &sz);
    sys(ptr != nullptr, "serialize registry transaction");
    if (sz < 4096 || sz > working_hive_limit)
        throw std::runtime_error("invalid serialized registry size: " + std::to_string(sz));
    return {static_cast<const uint8_t *>(ptr), sz};
}
std::shared_ptr<const wt_spill::SpillBlob> HiveEdit::commit_and_detach_to_blob() {
    auto span = commit_raw_span();
    auto blob = wt_spill::SpillBlob::from_span_releasing(span, true);
    impl->h.reset();
    wt_spill::trim_heap_deep();
    return blob;
}
// Read-only path lookup for a hive that no longer changes (the readback in
// finish()). hivex_node_get_child scans and recodes every child name per
// lookup; on keys with tens of thousands of children (COMPONENTS, CLSID) the
// readback dominated whole package installs. Each node's children are listed
// once and matched ASCII case-insensitively, as hivex does.
class ChildIndex {
    hive_h *h;
    std::unordered_map<hive_node_h, std::unordered_map<std::string, hive_node_h>> kids;
    static std::string fold(std::string s) {
        for (auto &c : s)
            if (c >= 'A' && c <= 'Z')
                c = char(c - 'A' + 'a');
        return s;
    }
    const std::unordered_map<std::string, hive_node_h> &children(hive_node_h k) {
        auto [it, fresh] = kids.try_emplace(k);
        if (fresh) {
            errno = 0;
            std::unique_ptr<hive_node_h, decltype(&free)> list(hivex_node_children(h, k), free);
            sys(bool(list), "list registry subkeys");
            for (auto p = list.get(); *p; ++p) {
                std::unique_ptr<char, decltype(&free)> name(hivex_node_name(h, *p), free);
                sys(bool(name), "read registry subkey name");
                it->second.try_emplace(fold(name.get()), *p);
            }
        }
        return it->second;
    }

  public:
    explicit ChildIndex(hive_h *hive) : h(hive) {}
    hive_node_h find(const std::string &path) {
        auto k = hivex_root(h);
        need(k, "missing registry root");
        if (path == HiveEdit::root)
            return k;
        need(!path.empty() && path.size() <= 8192 && !path.ends_with('\\') && path.find('\0') == path.npos,
             "invalid registry key path");
        for (size_t off = 0; off < path.size();) {
            auto end = path.find('\\', off);
            auto part = path.substr(off, end - off);
            need(!part.empty() && part.size() <= 1024, "invalid registry key segment");
            const auto &map = children(k);
            auto hit = map.find(fold(part));
            if (hit == map.end())
                return 0;
            k = hit->second;
            if (end == path.npos)
                break;
            off = end + 1;
        }
        return k;
    }
};
void HiveEdit::begin_transaction() {
    need(!impl->open_transaction, "nested live registry transaction");
    impl->open_transaction = true;
    impl->changes = 0;
    impl->moved.clear();
    impl->removed.clear();
    impl->removed_values.clear();
    impl->disable_recurse.clear();
    impl->disable_virtualization.clear();
    impl->keys.clear();
    impl->descriptors.clear();
    impl->original_descriptors.clear();
    impl->declared_descriptors.clear();
    impl->wanted.clear();
}
void HiveEdit::end_transaction() {
    impl->total_changes += impl->changes;
    impl->open_transaction = false;
    impl->moved.clear();
    impl->removed.clear();
    impl->removed_values.clear();
    impl->disable_recurse.clear();
    impl->disable_virtualization.clear();
    impl->keys.clear();
    impl->descriptors.clear();
    impl->original_descriptors.clear();
    impl->declared_descriptors.clear();
    impl->wanted.clear();
}
void HiveEdit::verify_open() const {
    auto h = impl->h.get();
    for (const auto &[key, id] : impl->moved)
        need(find(h, key) == id, "component index subtree changed during relocation");
    for (const auto &key : impl->removed)
        if (find(h, key))
            throw std::runtime_error("old versioned index still present: " + key);
    for (const auto &[key, name] : impl->removed_values)
        if (get(h, find(h, key), name))
            throw std::runtime_error("retired registry value still present: " + key + " : " + name);
    for (const auto &path : impl->keys)
        need(find(h, path), "registry key lost during commit");
    for (const auto &path : impl->disable_recurse) {
        auto node = find(h, path);
        need(node && (wt_hive_virtualization_flags(h, node) & ~0x4) == 0xa,
             "registry key virtualization policy lost during commit");
    }
    for (const auto &path : impl->disable_virtualization) {
        auto node = find(h, path);
        int flags = node ? wt_hive_virtualization_flags(h, node) : -1;
        need(flags >= 0 && (flags & 0x2), "registry key virtualization policy lost during commit");
    }
    for (const auto &[loc, value] : impl->wanted)
        need(get(h, find(h, loc.first), loc.second) == value, "registry value readback mismatch");
    for (const auto &[path, sd] : impl->descriptors)
        if (!same_file_security(key_security(h, path), sd))
            throw std::runtime_error("registry security readback mismatch: " + path);
}
std::shared_ptr<const wt_spill::SpillBlob> HiveEdit::finish_to_blob(bool verify_readback) const {
    size_t raw_size = 0;
    const void *raw_ptr = hivex_commit_mem(impl->h.get(), &raw_size);
    sys(raw_ptr != nullptr, "serialize registry transaction");
    if (raw_size < 4096 || raw_size > working_hive_limit)
        throw std::runtime_error("invalid serialized registry size: " + std::to_string(raw_size));
    std::span<const uint8_t> raw(static_cast<const uint8_t *>(raw_ptr), raw_size);
    header(raw);
    if (verify_readback &&
        (!impl->moved.empty() || !impl->removed.empty() || !impl->removed_values.empty() ||
         !impl->keys.empty() || !impl->disable_recurse.empty() || !impl->disable_virtualization.empty() ||
         !impl->wanted.empty() || !impl->descriptors.empty())) {
        Hive verify(hivex_open_mem(raw_ptr, raw_size, 0), close_hive);
        sys(bool(verify), "reopen registry transaction");
        ChildIndex index(verify.get());
        for (const auto &[key, id] : impl->moved)
            need(index.find(key) == id, "component index subtree changed during relocation");
        for (const auto &key : impl->removed)
            if (index.find(key))
                throw std::runtime_error("old versioned index still present: " + key);
        for (const auto &[key, name] : impl->removed_values)
            if (get(verify.get(), index.find(key), name))
                throw std::runtime_error("retired registry value still present: " + key + " : " + name);
        for (const auto &path : impl->keys)
            need(index.find(path), "registry key lost during commit");
        for (const auto &path : impl->disable_recurse) {
            auto node = index.find(path);
            need(node && (wt_hive_virtualization_flags(verify.get(), node) & ~0x4) == 0xa,
                 "registry key virtualization policy lost during commit");
        }
        for (const auto &path : impl->disable_virtualization) {
            auto node = index.find(path);
            int flags = node ? wt_hive_virtualization_flags(verify.get(), node) : -1;
            need(flags >= 0 && (flags & 0x2), "registry key virtualization policy lost during commit");
        }
        for (const auto &[loc, value] : impl->wanted)
            need(get(verify.get(), index.find(loc.first), loc.second) == value,
                 "registry value readback mismatch");
        for (const auto &[path, sd] : impl->descriptors)
            if (!same_file_security(key_security(verify.get(), path), sd))
                throw std::runtime_error("registry security readback mismatch after commit: " + path);
    }
    return std::make_shared<const wt_spill::SpillBlob>(raw, "wt-hive-out");
}
std::vector<uint8_t> HiveEdit::finish() const {
    return finish_to_blob()->read_all();
}
std::vector<uint8_t> reg_utf16(const std::string &s) {
    need(s.size() <= 16U << 20 && s.find('\0') == s.npos, "invalid registry string");
    auto cd = iconv_open("UTF-16LE", "UTF-8");
    sys(cd != (iconv_t)-1, "initialize UTF-16 conversion");
    std::vector<uint8_t> b(2 * s.size() + 2);
    size_t left = b.size() - 2, in = s.size();
    char *dst = reinterpret_cast<char *>(b.data()), *src = const_cast<char *>(s.data());
    auto r = iconv(cd, &src, &in, &dst, &left);
    iconv_close(cd);
    need(r != (size_t)-1 && !in, "invalid UTF-8 registry data");
    b.resize(b.size() - left);
    return b;
}
HiveValue reg_dword(uint32_t n) {
    return {4, {uint8_t(n), uint8_t(n >> 8), uint8_t(n >> 16), uint8_t(n >> 24)}};
}
HiveValue reg_string(const std::string &s) {
    return {1, reg_utf16(s)};
}

std::string reg_text(const HiveValue &value) {
    const auto &b = value.bytes;
    need((value.type == 1 || value.type == 2) && b.size() >= 2 && b.size() <= 65536 &&
             b.size() % 2 == 0 && !b[b.size() - 1] && !b[b.size() - 2],
         "invalid registry path string");
    for (size_t i = 0; i + 2 < b.size(); i += 2)
        need(b[i] || b[i + 1], "embedded NUL in registry path");
    auto cd = iconv_open("UTF-8", "UTF-16LE");
    sys(cd != (iconv_t)-1, "initialize guest path conversion");
    size_t in = b.size() - 2;
    std::string result(b.size() * 2, 0);
    size_t room = result.size();
    char *src = (char *)b.data(), *dst = result.data();
    auto ret = iconv(cd, &src, &in, &dst, &room);
    iconv_close(cd);
    need(ret != (size_t)-1 && !in, "invalid Unicode registry path");
    result.resize(result.size() - room);
    return result;
}
namespace {
// Compact open-addressing map (uint32_t old_off -> uint32_t cell index).
// Uses ~8 bytes/slot (~32 MiB for 2M cells) instead of std::unordered_map's ~130 MiB.
class FlatOffsetMap {
    static constexpr uint32_t kEmpty = 0xffffffffU;
    struct Slot {
        uint32_t key = kEmpty;
        uint32_t val = 0;
    };
    std::vector<Slot> table_;
    size_t count_ = 0;

    static uint32_t mix(uint32_t k) noexcept {
        k ^= k >> 16;
        k *= 0x45d9f3bU;
        k ^= k >> 16;
        return k;
    }
    void grow(size_t new_cap) {
        std::vector<Slot> next(new_cap);
        const size_t mask = new_cap - 1;
        for (const auto &s : table_) {
            if (s.key == kEmpty)
                continue;
            size_t pos = mix(s.key) & mask;
            while (next[pos].key != kEmpty)
                pos = (pos + 1) & mask;
            next[pos] = s;
        }
        table_.swap(next);
    }

  public:
    FlatOffsetMap() { table_.resize(1024); }
    void reserve(size_t expected) {
        size_t need_cap = 1024;
        const size_t min_slots = (expected * 100) / 78 + 16;
        while (need_cap < min_slots && need_cap < (1U << 25))
            need_cap <<= 1;
        if (need_cap <= table_.size())
            return;
        if (count_ == 0)
            table_.assign(need_cap, Slot{});
        else
            grow(need_cap);
    }
    uint32_t find(uint32_t key) const noexcept {
        if (key == kEmpty || table_.empty())
            return kEmpty;
        const size_t mask = table_.size() - 1;
        size_t pos = mix(key) & mask;
        while (true) {
            const auto &s = table_[pos];
            if (s.key == key)
                return s.val;
            if (s.key == kEmpty)
                return kEmpty;
            pos = (pos + 1) & mask;
        }
    }
    bool contains(uint32_t key) const noexcept { return find(key) != kEmpty; }
    void emplace(uint32_t key, uint32_t val) {
        if ((count_ + 1) * 100 >= table_.size() * 78)
            grow(table_.size() * 2);
        const size_t mask = table_.size() - 1;
        size_t pos = mix(key) & mask;
        while (table_[pos].key != kEmpty && table_[pos].key != key)
            pos = (pos + 1) & mask;
        if (table_[pos].key == kEmpty)
            ++count_;
        table_[pos] = {key, val};
    }
};

// Segmented array (64K elements/chunk) avoiding std::vector's 2x reallocation peak
// when compacting large hives with >1M cells.
template <typename T>
class PagedVec {
    static constexpr size_t kShift = 16;
    static constexpr size_t kChunk = size_t(1) << kShift;
    static constexpr size_t kMask = kChunk - 1;
    std::vector<std::unique_ptr<T[]>> chunks_;
    size_t size_ = 0;

  public:
    size_t size() const noexcept { return size_; }
    void push_back(const T &v) {
        const size_t ci = size_ >> kShift;
        if (ci == chunks_.size())
            chunks_.push_back(std::make_unique<T[]>(kChunk));
        chunks_[ci][size_ & kMask] = v;
        ++size_;
    }
    T &operator[](size_t i) noexcept { return chunks_[i >> kShift][i & kMask]; }
    const T &operator[](size_t i) const noexcept { return chunks_[i >> kShift][i & kMask]; }
};

// O(1) best-fit bin hole tracker replacing std::multimap<uint32_t, size_t>
// (4 bytes/bin vs 64 bytes/node, zero red-black tree allocations).
class HoleTracker {
    static constexpr size_t kSmallBuckets = 512; // covers 8..4088 bytes (all 4 KiB hbin tails)
    std::array<uint64_t, kSmallBuckets / 64> mask_{};
    std::array<std::vector<uint32_t>, kSmallBuckets> small_{};
    std::vector<std::pair<uint32_t, uint32_t>> large_;

  public:
    void emplace(uint32_t left, uint32_t bin) {
        if (left < kSmallBuckets * 8 && (left & 7U) == 0) {
            const size_t b = left >> 3;
            small_[b].push_back(bin);
            mask_[b >> 6] |= (1ULL << (b & 63));
        } else {
            large_.push_back({left, bin});
        }
    }
    bool take_best_fit(uint32_t size, uint32_t &bin_out) {
        const size_t start = (size + 7U) >> 3;
        if (start < kSmallBuckets) {
            size_t w = start >> 6;
            uint64_t m = mask_[w] & (~0ULL << (start & 63));
            while (!m && ++w < mask_.size())
                m = mask_[w];
            if (m) {
                const size_t b = (w << 6) + size_t(__builtin_ctzll(m));
                bin_out = small_[b].back();
                small_[b].pop_back();
                if (small_[b].empty())
                    mask_[b >> 6] &= ~(1ULL << (b & 63));
                return true;
            }
        }
        size_t best = large_.size();
        for (size_t i = 0; i < large_.size(); ++i) {
            if (large_[i].first >= size && (best == large_.size() || large_[i].first < large_[best].first))
                best = i;
        }
        if (best == large_.size())
            return false;
        bin_out = large_[best].second;
        large_[best] = large_.back();
        large_.pop_back();
        return true;
    }
    void clear() {
        mask_.fill(0);
        for (auto &v : small_) {
            v.clear();
            v.shrink_to_fit();
        }
        large_.clear();
        large_.shrink_to_fit();
    }
};

// Fixed-RAM (4 MiB) 2-way set-associative page cache over a SpillBlob (0 RssFile mmap).
class HiveBlobReader {
    static constexpr size_t kPageShift = 16; // 64 KiB
    static constexpr size_t kPageSize = size_t(1) << kPageShift;
    static constexpr size_t kSets = 32; // 32 sets x 2 ways x 64 KiB = 4 MiB ceiling
    struct Way {
        uint64_t page = UINT64_MAX;
        uint64_t tick = 0;
        size_t valid = 0;
        std::vector<uint8_t> data;
    };
    const wt_spill::SpillBlob *blob_ = nullptr;
    size_t len_ = 0;
    mutable std::array<std::array<Way, 2>, kSets> sets_{};
    mutable uint64_t clock_ = 0;

    const Way &fetch(uint64_t page) const {
        auto &set = sets_[size_t(page & (kSets - 1))];
        if (set[0].page == page) {
            set[0].tick = ++clock_;
            return set[0];
        }
        if (set[1].page == page) {
            set[1].tick = ++clock_;
            return set[1];
        }
        Way &w = (set[0].tick <= set[1].tick) ? set[0] : set[1];
        if (w.data.size() != kPageSize)
            w.data.resize(kPageSize);
        uint64_t off = page << kPageShift;
        size_t want = size_t(std::min<uint64_t>(kPageSize, len_ - off));
        blob_->pread_exact(off, w.data.data(), want);
        w.page = page;
        w.valid = want;
        w.tick = ++clock_;
        return w;
    }

  public:
    HiveBlobReader() = default;
    explicit HiveBlobReader(const wt_spill::SpillBlob &blob) : blob_(&blob), len_(blob.size()) {}
    size_t size() const noexcept { return len_; }
    void read(size_t off, void *dst, size_t n) const {
        need(off <= len_ && n <= len_ - off, "truncated registry hive");
        auto *out = static_cast<uint8_t *>(dst);
        while (n) {
            uint64_t page = uint64_t(off) >> kPageShift;
            size_t in_page = off & (kPageSize - 1);
            const Way &w = fetch(page);
            size_t take = std::min(n, w.valid - in_page);
            memcpy(out, w.data.data() + in_page, take);
            out += take;
            off += take;
            n -= take;
        }
    }
};

// Rebuild a registry hive with only the cells reachable from its root key.
// hivex never reuses freed cells: after a large update the DRIVERS hive grew
// from 1 MiB to 184 MiB. Cells keep their sizes; every offset is translated.
// The one exception is a big value: hivex writes it as one cell, but in a hive
// of version 1.4 or later Windows wants more than 16344 bytes in segments
// behind a "db" cell. It takes one cell for damage, deletes the value when it
// loads the hive and logs Kernel-General event 5 (SYSTEM's ProductPolicy).
class HiveCompactor {
    std::span<const uint8_t> in_span;
    std::optional<HiveBlobReader> in_reader;
    size_t in_size = 0;
    // The NEW_ roles have no cell in the input: old_off is their split_values index.
    enum Role : uint8_t { NK, SK, VALUE_LIST, VK, DATA, DB, DB_LIST, LEAF_LIST, INDEX_ROOT, CLASS,
                          NEW_DB, NEW_DB_LIST, NEW_SEGMENT };
    struct Cell {
        uint32_t old_off;
        uint32_t new_off;
        uint32_t size_and_role; // low 28 bits = cell size (<= 256 MiB), high 4 bits = Role (0..12)
        uint32_t size() const noexcept { return size_and_role & 0x0fffffffU; }
        Role role() const noexcept { return Role(size_and_role >> 28); }
    };
    static_assert(sizeof(Cell) == 12);
    // A value split here: its cells follow each other as "db", list, segments.
    struct SplitValue {
        uint32_t source, length, first_segment, key, value; // the last two: old nk and vk offsets
    };
    static constexpr uint32_t segment_size = 16344;
    std::vector<SplitValue> split_values;
    bool big_data = false; // the hive's version has "db" cells
    PagedVec<Cell> cells;
    FlatOffsetMap seen;                        // old offset -> cells index
    std::vector<uint32_t> sk_order;            // old sk offsets, first-use order
    std::unordered_map<uint32_t, uint32_t> sk_refs;
    uint32_t total_end = 0;
    std::vector<std::pair<uint32_t, uint32_t>> bins; // offset, size
    std::vector<uint32_t> cursors;                   // per bin: end of its last cell
    HoleTracker holes;                               // room left -> bin
    static constexpr uint32_t none = 0xffffffffU;

    void read_in(size_t p, void *dst, size_t n) const {
        need(p <= in_size && n <= in_size - p, "truncated registry hive");
        if (in_reader)
            in_reader->read(p, dst, n);
        else
            memcpy(dst, in_span.data() + p, n);
    }
    uint32_t rd32(size_t p) const {
        uint8_t b[4];
        read_in(p, b, 4);
        return uint32_t(b[0]) | uint32_t(b[1]) << 8 | uint32_t(b[2]) << 16 | uint32_t(b[3]) << 24;
    }
    uint16_t rd16(size_t p) const {
        uint8_t b[2];
        read_in(p, b, 2);
        return uint16_t(b[0] | b[1] << 8);
    }
    static uint32_t buf_rd32(std::span<const uint8_t> b, size_t p) noexcept {
        return uint32_t(b[p]) | uint32_t(b[p + 1]) << 8 | uint32_t(b[p + 2]) << 16 | uint32_t(b[p + 3]) << 24;
    }
    static uint16_t buf_rd16(std::span<const uint8_t> b, size_t p) noexcept {
        return uint16_t(b[p] | b[p + 1] << 8);
    }
    static void wr32(std::span<uint8_t> b, size_t p, uint32_t v) noexcept {
        for (unsigned i = 0; i < 4; ++i)
            b[p + i] = uint8_t(v >> (8 * i));
    }
    // File position of a cell's data (after its 4-byte size).
    size_t data(uint32_t off) const {
        return 4096 + size_t(off) + 4;
    }
    uint32_t cell_size(uint32_t off) const {
        int32_t s = int32_t(rd32(4096 + size_t(off)));
        need(s < 0 && uint32_t(-s) >= 8 && uint32_t(-s) % 8 == 0 && 4096 + size_t(off) + uint32_t(-s) <= in_size,
             "invalid registry cell");
        return uint32_t(-s);
    }
    // Reserve a new position for a cell, packing 4 KiB hbins: the bin with the
    // least room that still holds it (best fit), else a new bin. Filling only
    // the newest bin left the tail of every earlier one free (COMPONENTS after
    // the ja-JP language pack: 794 KB free in bins against DISM's 101 KB).
    uint32_t place(uint32_t off, uint32_t size, Role role) {
        need(size <= 0x0fffffffU, "registry cell too large");
        uint32_t bin = 0;
        if (!holes.take_best_fit(size, bin)) {
            uint32_t span = std::max<uint32_t>(4096, (size + 32 + 4095) & ~4095U);
            need(total_end <= UINT32_MAX - span, "registry hive too large");
            bins.push_back({total_end, span});
            cursors.push_back(total_end + 32);
            total_end += span;
            bin = uint32_t(bins.size() - 1);
        }
        const uint32_t at = cursors[bin];
        cursors[bin] += size;
        // Cell sizes and bin offsets are multiples of 8: any room left holds a free cell.
        if (uint32_t left = bins[bin].first + bins[bin].second - cursors[bin])
            holes.emplace(left, bin);
        need(cells.size() < none, "too many registry cells");
        cells.push_back({off, at, size | (uint32_t(role) << 28)});
        return uint32_t(cells.size() - 1);
    }
    void take(uint32_t off, Role role) {
        if (uint32_t idx = seen.find(off); idx != none) {
            need(cells[idx].role() == role, "registry cell reused in another role");
            return;
        }
        seen.emplace(off, place(off, cell_size(off), role));
    }
    // Lay a big value out as Windows does. Every segment cell is full size: the
    // value is dropped as well when the last one is only as long as its data.
    void split(uint32_t source, uint32_t length, uint32_t key, uint32_t value) {
        need(!seen.contains(source), "registry cell reused in another role");
        const uint32_t count = (length - 1) / segment_size + 1;
        need(count <= UINT16_MAX, "registry value too large");
        const auto id = uint32_t(split_values.size());
        seen.emplace(source, place(id, 16, NEW_DB));
        place(id, (4 + 4 * count + 7) & ~7U, NEW_DB_LIST);
        split_values.push_back({source, length, uint32_t(cells.size()), key, value});
        for (uint32_t i = 0; i < count; ++i)
            place(id, segment_size + 8, NEW_SEGMENT);
    }
    void list(uint32_t off) {
        auto d = data(off);
        auto sig = rd16(d);
        uint16_t n = rd16(d + 2);
        if (sig == 0x6972) { // "ri"
            take(off, INDEX_ROOT);
            for (unsigned i = 0; i < n; ++i)
                list(rd32(d + 4 + 4 * i));
            return;
        }
        need(sig == 0x666c || sig == 0x686c || sig == 0x696c, "unknown registry subkey list");
        take(off, LEAF_LIST);
        const unsigned stride = sig == 0x696c ? 4 : 8;
        for (unsigned i = 0; i < n; ++i)
            key(rd32(d + 4 + stride * i));
    }
    void key(uint32_t off) {
        need(rd16(data(off)) == 0x6b6e, "invalid registry key cell");
        take(off, NK);
        auto d = data(off);
        if (auto cls = rd32(d + 48); cls != none && rd16(d + 74))
            take(cls, CLASS);
        auto sk = rd32(d + 44);
        need(sk != none && rd16(data(sk)) == 0x6b73, "invalid registry security cell");
        if (!seen.contains(sk)) {
            take(sk, SK);
            sk_order.push_back(sk);
        }
        ++sk_refs[sk];
        if (uint32_t count = rd32(d + 36); count) {
            auto values = rd32(d + 40);
            take(values, VALUE_LIST);
            for (uint32_t i = 0; i < count; ++i) {
                auto vk = rd32(data(values) + 4 * i);
                need(rd16(data(vk)) == 0x6b76, "invalid registry value cell");
                take(vk, VK);
                uint32_t len = rd32(data(vk) + 4), where = rd32(data(vk) + 8);
                if ((len & 0x80000000U) || !len || where == none)
                    continue;
                if (len <= cell_size(where) - 4) { // all of it in this cell
                    if (len > segment_size && big_data)
                        split(where, len, off, vk);
                    else
                        take(where, DATA);
                } else if (len > segment_size && rd16(data(where)) == 0x6264) { // "db"
                    take(where, DB);
                    uint16_t segments = rd16(data(where) + 2);
                    auto seglist = rd32(data(where) + 4);
                    take(seglist, DB_LIST);
                    for (unsigned s = 0; s < segments; ++s)
                        take(rd32(data(seglist) + 4 * s), DATA);
                } else
                    take(where, DATA);
            }
        }
        if (rd32(d + 20))
            list(rd32(d + 28));
    }
    uint32_t map(uint32_t off) const {
        if (off == none)
            return none;
        uint32_t idx = seen.find(off);
        need(idx != none, "dangling registry cell reference");
        return cells[idx].new_off;
    }

    template <typename EmitFn>
    void stream_compacted(uint32_t total, EmitFn &&emit) {
        // Free layout structures no longer needed during emission.
        holes.clear();
        cursors.clear();
        cursors.shrink_to_fit();

        struct SkFixup {
            uint32_t next, prev, refs;
        };
        std::unordered_map<uint32_t, SkFixup> sk_fixup;
        sk_fixup.reserve(sk_order.size());
        for (size_t i = 0; i < sk_order.size(); ++i) {
            sk_fixup.emplace(sk_order[i], SkFixup{
                map(sk_order[(i + 1) % sk_order.size()]),
                map(sk_order[(i + sk_order.size() - 1) % sk_order.size()]),
                sk_refs[sk_order[i]],
            });
        }
        sk_order.clear();
        sk_order.shrink_to_fit();
        sk_refs.clear();

        // Sort cell indices by new_off so we can emit one hbin at a time sequentially.
        std::vector<uint32_t> order(cells.size());
        for (size_t i = 0; i < cells.size(); ++i)
            order[i] = uint32_t(i);
        std::sort(order.begin(), order.end(),
                  [&](uint32_t a, uint32_t b) { return cells[a].new_off < cells[b].new_off; });

        // Emit 4096-byte regf header first.
        std::array<uint8_t, 4096> hdr{};
        read_in(0, hdr.data(), 4096);
        wr32(hdr, 0x24, map(buf_rd32(hdr, 0x24)));
        wr32(hdr, 0x28, total);
        uint32_t sum = 0;
        for (size_t i = 0; i < 508; i += 4)
            sum ^= uint32_t(hdr[i]) | uint32_t(hdr[i + 1]) << 8 | uint32_t(hdr[i + 2]) << 16 |
                   uint32_t(hdr[i + 3]) << 24;
        if (sum == 0)
            sum = 1;
        else if (sum == UINT32_MAX)
            sum = UINT32_MAX - 1;
        wr32(hdr, 0x1fc, sum);
        emit(hdr.data(), hdr.size());

        // Emit each hbin in order using a small reusable buffer (0 RssFile mmap).
        std::vector<uint8_t> hbin;
        size_t pos = 0;
        for (auto [start, size] : bins) {
            hbin.assign(size, 0);
            memcpy(hbin.data(), "hbin", 4);
            wr32(hbin, 4, start);
            wr32(hbin, 8, size);
            // A single free cell fills every bin first; allocated cells split it below.
            wr32(hbin, 32, size - 32);
            uint32_t max_end = start + 32;
            const uint32_t bin_end = start + size;
            while (pos < order.size() && cells[order[pos]].new_off < bin_end) {
                const uint32_t index = order[pos++];
                const Cell &c = cells[index];
                const uint32_t csize = c.size();
                const Role crole = c.role();
                const size_t dst = size_t(c.new_off - start);
                if (crole < NEW_DB)
                    read_in(4096 + size_t(c.old_off), hbin.data() + dst, csize);
                else {
                    std::fill_n(hbin.begin() + ptrdiff_t(dst), csize, uint8_t(0));
                    wr32(hbin, dst, 0U - csize);
                }
                const size_t d = dst + 4;
                switch (crole) {
                case NEW_DB: {
                    const auto &v = split_values[c.old_off];
                    const uint32_t count = (v.length - 1) / segment_size + 1;
                    wr32(hbin, d, 0x6264U | count << 16);
                    wr32(hbin, d + 4, cells[index + 1].new_off);
                    break;
                }
                case NEW_DB_LIST: {
                    const auto &v = split_values[c.old_off];
                    for (uint32_t i = 0; i * segment_size < v.length; ++i)
                        wr32(hbin, d + 4 * i, cells[v.first_segment + i].new_off);
                    break;
                }
                case NEW_SEGMENT: {
                    const auto &v = split_values[c.old_off];
                    const uint32_t at = (index - v.first_segment) * segment_size;
                    read_in(data(v.source) + at, hbin.data() + d, std::min(segment_size, v.length - at));
                    break;
                }
                case NK: {
                    auto parent = buf_rd32(hbin, d + 16);
                    if (uint32_t pidx = seen.find(parent); pidx != none)
                        wr32(hbin, d + 16, cells[pidx].new_off);
                    // hivex leaves the list behind when it deletes the last subkey.
                    wr32(hbin, d + 28, buf_rd32(hbin, d + 20) ? map(buf_rd32(hbin, d + 28)) : none);
                    wr32(hbin, d + 32, none);
                    wr32(hbin, d + 40, buf_rd32(hbin, d + 36) ? map(buf_rd32(hbin, d + 40)) : none);
                    wr32(hbin, d + 44, map(buf_rd32(hbin, d + 44)));
                    if (auto cls = buf_rd32(hbin, d + 48); cls != none && buf_rd16(hbin, d + 74))
                        wr32(hbin, d + 48, map(cls));
                    break;
                }
                case SK: {
                    const auto &sk = sk_fixup.at(c.old_off);
                    wr32(hbin, d + 4, sk.next);
                    wr32(hbin, d + 8, sk.prev);
                    wr32(hbin, d + 12, sk.refs);
                    break;
                }
                case VALUE_LIST:
                case DB_LIST:
                    for (size_t i = 4; i + 4 <= csize; i += 4) {
                        auto v = buf_rd32(hbin, dst + i);
                        if (uint32_t vidx = seen.find(v); vidx != none)
                            wr32(hbin, dst + i, cells[vidx].new_off);
                    }
                    break;
                case VK: {
                    uint32_t len = buf_rd32(hbin, dst + 8), where = buf_rd32(hbin, dst + 12);
                    if (!(len & 0x80000000U) && len && where != none)
                        wr32(hbin, d + 8, map(where));
                    break;
                }
                case DB:
                    wr32(hbin, d + 4, map(buf_rd32(hbin, dst + 8)));
                    break;
                case LEAF_LIST:
                case INDEX_ROOT: {
                    uint16_t sig = buf_rd16(hbin, dst + 4), n = buf_rd16(hbin, dst + 6);
                    const unsigned stride = sig == 0x696c || sig == 0x6972 ? 4 : 8;
                    for (unsigned i = 0; i < n; ++i)
                        wr32(hbin, d + 4 + stride * i, map(buf_rd32(hbin, dst + 8 + stride * i)));
                    break;
                }
                default:
                    break;
                }
                max_end = std::max(max_end, c.new_off + csize);
            }
            if (max_end < bin_end)
                wr32(hbin, size_t(max_end - start), bin_end - max_end);
            emit(hbin.data(), hbin.size());
        }
    }

  public:
    explicit HiveCompactor(std::span<const uint8_t> image) : in_span(image), in_size(image.size()) {}
    explicit HiveCompactor(const wt_spill::SpillBlob &blob) : in_reader(blob), in_size(blob.size()) {}
    // A key's or value's name as UTF-8: one byte or one UTF-16 unit a character.
    std::string name_at(size_t p, uint16_t length, bool bytes) const {
        std::string out;
        for (size_t i = 0; i + (bytes ? 0 : 1) < length; i += bytes ? 1 : 2) {
            uint32_t c = 0;
            if (bytes) {
                uint8_t b;
                read_in(p + i, &b, 1);
                c = b;
            } else if (c = rd16(p + i); c >= 0xd800 && c < 0xdc00 && i + 3 < length) {
                if (uint32_t low = rd16(p + i + 2); low >= 0xdc00 && low < 0xe000) {
                    c = 0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00);
                    i += 2;
                }
            }
            if (c >= 0xd800 && c < 0xe000)
                c = 0xfffd;
            if (c < 0x80)
                out += char(c);
            else if (c < 0x800)
                (out += char(0xc0 | c >> 6)) += char(0x80 | (c & 63));
            else if (c < 0x10000)
                ((out += char(0xe0 | c >> 12)) += char(0x80 | (c >> 6 & 63))) += char(0x80 | (c & 63));
            else
                (((out += char(0xf0 | c >> 18)) += char(0x80 | (c >> 12 & 63))) += char(0x80 | (c >> 6 & 63))) +=
                    char(0x80 | (c & 63));
        }
        return out;
    }
    std::string key_path(uint32_t off) const {
        std::string path;
        const uint32_t root = rd32(0x24);
        for (unsigned depth = 0; off != root; off = rd32(data(off) + 16)) {
            need(++depth <= 512 && seen.contains(off), "invalid registry key parent");
            const auto d = data(off);
            const auto name = name_at(d + 76, rd16(d + 72), rd16(d + 2) & 0x20);
            path = path.empty() ? name : name + "\\" + path;
        }
        return path;
    }
    // Give every cell reachable from the root its new place.
    void lay_out() {
        uint8_t magic[4];
        need(in_size >= 8192, "invalid registry hive");
        read_in(0, magic, 4);
        need(!memcmp(magic, "regf", 4), "invalid registry hive");
        const size_t est_cells = std::clamp<size_t>(in_size / 128, 1024, 2U << 20);
        seen.reserve(est_cells);
        big_data = rd32(0x18) > 3; // minor version
        key(rd32(0x24));
    }
    std::vector<uint8_t> run() {
        lay_out();
        const uint32_t total = total_end;
        std::vector<uint8_t> out;
        out.reserve(4096 + size_t(total));
        stream_compacted(total, [&](const uint8_t *p, size_t n) { out.insert(out.end(), p, p + n); });
        return out;
    }
    std::shared_ptr<const wt_spill::SpillBlob> run_to_blob() {
        lay_out();
        const uint32_t total = total_end;
        wt_spill::SpillFile out;
        stream_compacted(total, [&](const uint8_t *p, size_t n) {
            (void)out.append(std::span<const uint8_t>(p, n));
        });
        return wt_spill::SpillBlob::from_file(std::move(out));
    }
    std::vector<UnsplitValue> unsplit() {
        lay_out();
        std::vector<UnsplitValue> out;
        for (const auto &v : split_values) {
            const auto d = data(v.value);
            out.push_back({key_path(v.key), name_at(d + 20, rd16(d + 2), rd16(d + 16) & 1), v.length});
        }
        return out;
    }
};
} // namespace
std::vector<UnsplitValue> unsplit_big_values(std::span<const uint8_t> image) {
    return HiveCompactor(image).unsplit();
}
size_t add_payload_marks(HiveEdit &components) {
    const std::string root = "CanonicalData\\Deployments";
    size_t added = 0;
    if (!components.has_key(root))
        return 0;
    for (const auto &deployment : components.children(root)) {
        const auto key = root + "\\" + deployment;
        const auto names = components.values(key);
        const std::set<std::string> present(names.begin(), names.end());
        for (const auto &name : names) {
            if (!name.starts_with("s!CBS_") || present.contains("p" + name.substr(1)))
                continue;
            components.set(key, "p" + name.substr(1), *components.read(key, name));
            ++added;
        }
    }
    return added;
}
std::vector<uint8_t> compact_hive(std::span<const uint8_t> image) {
    return HiveCompactor(image).run();
}
std::shared_ptr<const wt_spill::SpillBlob> compact_hive_to_blob(std::span<const uint8_t> image) {
    return HiveCompactor(image).run_to_blob();
}
std::shared_ptr<const wt_spill::SpillBlob> compact_hive_blob_streaming(const wt_spill::SpillBlob &blob) {
    return HiveCompactor(blob).run_to_blob();
}
std::shared_ptr<const wt_spill::SpillBlob> compact_hive_blob(const wt_spill::SpillBlob &blob) {
    // Materialize into flat RAM only for small hives when ample RSS headroom exists;
    // otherwise stream directly through HiveBlobReader (4 MiB cache) so peak stays bounded.
    const size_t blob_mib = (blob.size() + (1U << 20) - 1) >> 20;
    const size_t flat_extra = wt_mem::hive_compact_extra_mib(blob.size(), true, false);
    if (blob.size() <= (48U << 20) &&
        wt_spill::current_rss_mib() + blob_mib + flat_extra < 445) {
        auto raw = blob.read_all();
        return HiveCompactor(raw).run_to_blob();
    }
    return HiveCompactor(blob).run_to_blob();
}
std::optional<std::string> try_current_control_set(const HiveEdit &system) {
    if (!system.has_key("Select"))
        return std::nullopt;
    const auto current = system.read("Select", "Current");
    if (!current || current->type != 4 || current->bytes.size() != 4)
        return std::nullopt;
    const uint32_t n = uint32_t(current->bytes[0]) | (uint32_t(current->bytes[1]) << 8) |
                       (uint32_t(current->bytes[2]) << 16) | (uint32_t(current->bytes[3]) << 24);
    if (n < 1 || n > 999)
        return std::nullopt;
    char cs[24];
    std::snprintf(cs, sizeof cs, "ControlSet%03u", n);
    return std::string(cs);
}
std::string current_control_set(const HiveEdit &system) {
    if (!system.has_key("Select"))
        throw std::runtime_error("image has no current control set");
    const auto current = system.read("Select", "Current");
    if (!current || current->type != 4 || current->bytes.size() != 4)
        throw std::runtime_error("image has no current control set");
    const uint32_t n = uint32_t(current->bytes[0]) | (uint32_t(current->bytes[1]) << 8) |
                       (uint32_t(current->bytes[2]) << 16) | (uint32_t(current->bytes[3]) << 24);
    if (n < 1 || n > 999)
        throw std::runtime_error("invalid current control set");
    char cs[24];
    std::snprintf(cs, sizeof cs, "ControlSet%03u", n);
    return std::string(cs);
}

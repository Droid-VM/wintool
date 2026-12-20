#include "uup_image.hpp"
#include "cabinet.hpp"
#include "spill_store.hpp"
#include <openssl/evp.h>
#include <deque>
#include <map>
#include <set>
#include <strings.h>
#include <array>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using Handle = std::unique_ptr<WIMStruct, decltype(&wimlib_free)>;
void checked(int status, const char *what) {
    if (status)
        throw std::runtime_error(std::string(what) + ": " +
                                 wimlib_get_error_string(static_cast<wimlib_error_code>(status)));
}
Handle open_image(int fd) {
    WIMStruct *p = nullptr;
    auto name = "/proc/self/fd/" + std::to_string(fd);
    checked(wimlib_open_wim(name.c_str(), WIMLIB_OPEN_FLAG_ERROR_IF_SPLIT, &p),
            "open cached WIM resource");
    return Handle(p, wimlib_free);
}
using Hash = std::array<uint8_t, 20>;
using Consumer = int (*)(const void *, size_t, void *);
struct CabBlob {
    Cabinet *cab;
    size_t index;
};
extern "C" int wt_wim_reference_blob(WIMStruct *, const uint8_t *, uint64_t, uint64_t, void *,
                                     int (*)(void *, uint64_t, Consumer, void *));
int read_cab_blob(void *source, uint64_t size, Consumer consume, void *ctx) noexcept {
    auto &b = *static_cast<CabBlob *>(source);
    try {
        b.cab->stream(b.index, [&](auto data) {
            auto n = std::min<uint64_t>(size, data.size());
            if (n) {
                if (auto err = consume(data.data(), n, ctx))
                    throw err;
                size -= n;
            }
        });
        return size ? WIMLIB_ERR_READ : 0;
    } catch (int code) {
        return code;
    } catch (...) {
        return WIMLIB_ERR_READ;
    }
}
struct Streams {
    uint64_t entries = 0, missing = 0;
    Hash first_missing{};
    std::set<Hash> *wanted = nullptr;
};
int count_streams(const wimlib_dir_entry *entry, void *context) {
    auto &s = *static_cast<Streams *>(context);
    ++s.entries;
    for (uint64_t i = 0; i <= entry->num_named_streams; i++) {
        const auto &res = entry->streams[i].resource;
        if (res.is_missing) {
            Hash h;
            std::copy_n(res.sha1_hash, h.size(), h.begin());
            if (s.missing++ == 0)
                s.first_missing = h;
            if (s.wanted) {
                try {
                    s.wanted->insert(h);
                } catch (...) {
                    return WIMLIB_ERR_NOMEM;
                }
                if (s.wanted->size() > 1000000)
                    return WIMLIB_ERR_NOMEM;
            }
        }
    }
    return 0;
}
} // namespace
struct UupImage::Impl {
    std::vector<Handle> sources;
    std::vector<std::unique_ptr<Cabinet>> cabinets;
    std::deque<CabBlob> external;
    Handle image{nullptr, wimlib_free};
    wimlib_wim_info info{};
    std::string prop(unsigned i, const char *k) const {
        auto *v = wimlib_get_image_property(image.get(), i, k);
        return v ? v : "";
    }
};
UupImage::UupImage(std::span<const int> fds) : impl(std::make_unique<Impl>()) {
    if (fds.empty())
        throw std::runtime_error("missing metadata WIM");
    auto &s = *impl;
    s.image = open_image(fds.front());
    checked(wimlib_get_wim_info(handle(), &s.info), "inspect cached WIM");
    std::vector<WIMStruct *> refs;
    for (auto fd : fds.subspan(1)) {
        s.sources.push_back(open_image(fd));
        refs.push_back(s.sources.back().get());
    }
    if (!refs.empty())
        checked(wimlib_reference_resources(handle(), refs.data(), refs.size(), 0),
                "attach UUP resource WIMs");
}
UupImage::~UupImage() = default;
WIMStruct *UupImage::handle() const {
    return impl->image.get();
}
unsigned UupImage::select(const std::string &arch, const std::string &edition,
                          const std::string &language, const std::string &version) const {
    unsigned found = 0;
    for (unsigned i = 1; i <= impl->info.image_count; i++) {
        auto p = [&](const char *k) { return impl->prop(i, k); };
        auto a = p("WINDOWS/ARCH");
        if (!((a == "12" && arch == "arm64") || (a == "9" && arch == "amd64")) ||
            strcasecmp(p("WINDOWS/EDITIONID").c_str(), edition.c_str()) ||
            strcasecmp(p("WINDOWS/LANGUAGES/DEFAULT").c_str(), language.c_str()))
            continue;
        auto v = p("WINDOWS/VERSION/MAJOR") + "." + p("WINDOWS/VERSION/MINOR") + "." +
                 p("WINDOWS/VERSION/BUILD") + "." + p("WINDOWS/VERSION/SPBUILD");
        if (v != version)
            continue;
        if (found)
            throw std::runtime_error("ambiguous installed OS image");
        found = i;
    }
    if (!found)
        throw std::runtime_error(
            "no installed OS index matches CompDB architecture, edition, language and base version " +
            version);
    return found;
}
void UupImage::attach_cabinets(unsigned index, std::span<const int> cabs, UupProgress progress) {
    std::set<Hash> wanted;
    Streams scan;
    scan.wanted = &wanted;
    checked(wimlib_iterate_dir_tree(handle(), index, "/", WIMLIB_ITERATE_DIR_TREE_FLAG_RECURSIVE,
                                    count_streams, &scan),
            "enumerate missing WIM resources");
    if (wanted.empty() || cabs.empty())
        return;
    struct CabMatch {
        Hash h;
        size_t member;
        uint64_t size;
    };
    struct CabScan {
        std::unique_ptr<Cabinet> cab;
        std::vector<CabMatch> matches;
        uint64_t expanded = 0;
        std::exception_ptr err;
    };
    std::vector<CabScan> results(cabs.size());
    std::atomic<uint64_t> total_expanded{0};
    std::atomic<size_t> completed{0};
    std::mutex prog_mu;
    const unsigned threads = std::clamp(std::thread::hardware_concurrency(), 1U, 4U);
    wt_spill::parallel_for(cabs.size(), threads, [&](size_t n) {
        try {
            auto cab = std::make_unique<Cabinet>(cabs[n]);
            std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> sha(EVP_MD_CTX_new(), EVP_MD_CTX_free);
            if (!sha)
                throw std::bad_alloc();
            std::vector<CabMatch> local;
            uint64_t exp = 0;
            for (size_t i = 0; i < cab->count(); i++) {
                auto size = cab->length(i);
                if (!size)
                    continue;
                exp += size;
                if (total_expanded.fetch_add(size, std::memory_order_relaxed) + size > (32ULL << 30))
                    throw std::runtime_error("CAB resources exceed expanded size limit");
                if (EVP_DigestInit_ex(sha.get(), EVP_sha1(), nullptr) != 1)
                    throw std::runtime_error("cannot initialize WIM resource digest");
                cab->stream(i, [&](auto chunk) {
                    if (EVP_DigestUpdate(sha.get(), chunk.data(), chunk.size()) != 1)
                        throw std::runtime_error("cannot hash CAB member");
                });
                Hash h;
                unsigned length;
                if (EVP_DigestFinal_ex(sha.get(), h.data(), &length) != 1 || length != h.size())
                    throw std::runtime_error("cannot finalize CAB member hash");
                if (wanted.contains(h))
                    local.push_back({h, i, size});
            }
            if (!local.empty()) {
                results[n].cab = std::move(cab);
                results[n].matches = std::move(local);
            }
            results[n].expanded = exp;
        } catch (...) {
            results[n].err = std::current_exception();
        }
        size_t done_n = completed.fetch_add(1, std::memory_order_relaxed) + 1;
        if (progress) {
            std::lock_guard<std::mutex> lk(prog_mu);
            progress("index_cabinets", done_n, cabs.size());
        }
    });
    for (size_t n = 0; n < cabs.size() && !wanted.empty(); ++n) {
        if (results[n].err)
            std::rethrow_exception(results[n].err);
        if (!results[n].cab)
            continue;
        auto before = impl->external.size();
        for (const auto &m : results[n].matches) {
            if (!wanted.erase(m.h))
                continue;
            auto &b = impl->external.emplace_back(CabBlob{results[n].cab.get(), m.member});
            checked(wt_wim_reference_blob(handle(), m.h.data(), m.size, impl->external.size(), &b,
                                          read_cab_blob),
                    "attach CAB member to WIM");
        }
        if (impl->external.size() != before)
            impl->cabinets.push_back(std::move(results[n].cab));
    }
}
Json::Value UupImage::inspect(unsigned index) const {
    auto &image = impl->image;
    auto &info = impl->info;
    if (index == 0 || index > info.image_count)
        throw std::runtime_error("invalid metadata WIM index (image count " +
                                 std::to_string(info.image_count) + ")");
    Streams streams;
    checked(wimlib_iterate_dir_tree(image.get(), index, "/", WIMLIB_ITERATE_DIR_TREE_FLAG_RECURSIVE,
                                    count_streams, &streams),
            "inspect UUP stream references");
    Json::Value result;
    result["index"] = index;
    result["image_count"] = info.image_count;
    auto prop = [&](const char *k) {
        auto p = wimlib_get_image_property(image.get(), index, k);
        return p ? std::string(p) : std::string();
    };
    result["name"] = prop("NAME");
    result["edition"] = prop("WINDOWS/EDITIONID");
    result["language"] = prop("WINDOWS/LANGUAGES/DEFAULT");
    result["base_build"] = prop("WINDOWS/VERSION/BUILD");
    auto arch = prop("WINDOWS/ARCH");
    result["architecture"] = arch == "12" ? "arm64" : arch == "9" ? "amd64" : arch == "0" ? "x86" : arch;
    result["attached_resource_files"] = Json::UInt64(impl->sources.size());
    result["cab_resource_blobs"] = Json::UInt64(impl->external.size());
    result["tree_entries"] = Json::UInt64(streams.entries);
    result["missing_stream_references"] = Json::UInt64(streams.missing);
    result["wim_resources_complete"] = streams.missing == 0;
    if (streams.missing) {
        std::string h;
        for (auto n : streams.first_missing) {
            constexpr char d[] = "0123456789abcdef";
            h += d[n >> 4];
            h += d[n & 15];
        }
        result["first_missing_wim_blob_sha1"] = std::move(h);
    }
    result["missing_boot_paths"] = Json::arrayValue;
    for (auto p : {"/Windows/Boot/EFI/bootmgfw.efi", "/Windows/System32/config/BCD-Template",
                   "/Windows/System32/winload.efi"}) {
        auto noop = +[](const wimlib_dir_entry *, void *) { return 0; };
        int status = wimlib_iterate_dir_tree(
            image.get(), index, p, WIMLIB_ITERATE_DIR_TREE_FLAG_RESOURCES_NEEDED, noop, nullptr);
        if (status == WIMLIB_ERR_PATH_DOES_NOT_EXIST || status == WIMLIB_ERR_RESOURCE_NOT_FOUND)
            result["missing_boot_paths"].append(p);
        else
            checked(status, "inspect UEFI boot inputs");
    }
    // Resource lookup cannot establish servicing, the applied build/UBR or first boot.
    result["deployment_status"] = streams.missing ? "missing_wim_resources" : "deployment_not_validated";
    result["deployable"] = false;
    return result;
}

extern "C" int wt_wim_read_blob(WIMStruct *, const uint8_t *, void *, size_t);
extern "C" int wt_wim_read_blobs(WIMStruct *, const uint8_t (*)[20], const size_t *, void *const *, size_t);
void UupImage::read_wbem_all(
    unsigned index, const std::function<void(const std::string &, std::span<const uint8_t>)> &visit) const {
    auto fold = [](unsigned char c) -> char { return c >= 'A' && c <= 'Z' ? char(c + 32) : char(c); };
    auto lower = [&](std::string_view sv) {
        std::string s;
        s.reserve(sv.size());
        for (unsigned char c : sv)
            s.push_back(fold(c));
        return s;
    };
    auto resolve_dir = [&](const std::string &parent, std::string_view want) -> std::string {
        struct Match {
            std::string_view want;
            std::string name;
            unsigned count = 0;
        } m{want, {}, 0};
        auto cb = +[](const wimlib_dir_entry *e, void *ptr) {
            auto &m = *static_cast<Match *>(ptr);
            if (!e->filename || !(e->attributes & WIMLIB_FILE_ATTRIBUTE_DIRECTORY) ||
                (e->attributes & WIMLIB_FILE_ATTRIBUTE_REPARSE_POINT))
                return 0;
            std::string_view c(e->filename);
            if (c.size() != m.want.size())
                return 0;
            for (size_t i = 0; i < c.size(); ++i) {
                auto a = static_cast<unsigned char>(c[i]);
                auto b = static_cast<unsigned char>(m.want[i]);
                if ((a >= 'A' && a <= 'Z' ? a + 32 : a) != (b >= 'A' && b <= 'Z' ? b + 32 : b))
                    return 0;
            }
            if (++m.count == 1)
                m.name.assign(c);
            return 0;
        };
        if (wimlib_iterate_dir_tree(handle(), index, parent.c_str(), WIMLIB_ITERATE_DIR_TREE_FLAG_CHILDREN, cb, &m) != 0 ||
            m.count != 1)
            return {};
        return (parent.size() > 1 ? parent + "/" : "/") + m.name;
    };
    auto d_win = resolve_dir("/", "windows");
    auto d_sys = d_win.empty() ? std::string() : resolve_dir(d_win, "system32");
    auto d_wbem = d_sys.empty() ? std::string() : resolve_dir(d_sys, "wbem");
    if (d_wbem.empty())
        return;
    struct Entry {
        std::string canonical_path;
        std::array<uint8_t, 20> hash{};
        size_t size = 0;
        bool in_wim = false;
    };
    std::vector<Entry> entries;
    struct Collect {
        std::vector<Entry> *entries;
        std::string prefix;
        bool repo;
    };
    auto collect_cb = +[](const wimlib_dir_entry *e, void *ptr) {
        auto &c = *static_cast<Collect *>(ptr);
        if (!e->filename || (e->attributes & (WIMLIB_FILE_ATTRIBUTE_DIRECTORY | WIMLIB_FILE_ATTRIBUTE_REPARSE_POINT)))
            return 0;
        const auto &r = e->streams[0].resource;
        if (r.is_missing || !r.uncompressed_size)
            return 0;
        std::string low;
        for (const char *p = e->filename; *p; ++p) {
            auto ch = static_cast<unsigned char>(*p);
            low.push_back(ch >= 'A' && ch <= 'Z' ? char(ch + 32) : char(ch));
        }
        std::string canonical;
        if (!c.repo) {
            if (!low.ends_with(".mof") || low == ".mof" || r.uncompressed_size > (1U << 20))
                return 0;
            canonical = c.prefix + low;
        } else {
            static constexpr std::pair<std::string_view, const char *> kRepo[] = {
                {"mapping1.map", "MAPPING1.MAP"},
                {"mapping2.map", "MAPPING2.MAP"},
                {"mapping3.map", "MAPPING3.MAP"},
                {"index.btr", "INDEX.BTR"},
                {"objects.data", "OBJECTS.DATA"},
            };
            const char *exact = nullptr;
            for (auto [k, v] : kRepo)
                if (low == k) {
                    exact = v;
                    break;
                }
            if (!exact || r.uncompressed_size > (256U << 20))
                return 0;
            canonical = c.prefix + exact;
        }
        Entry ent;
        ent.canonical_path = std::move(canonical);
        std::copy_n(r.sha1_hash, 20, ent.hash.begin());
        ent.size = size_t(r.uncompressed_size);
        ent.in_wim = (r.part_number != 0);
        c.entries->push_back(std::move(ent));
        return 0;
    };
    Collect c1{&entries, "/Windows/System32/wbem/", false};
    (void)wimlib_iterate_dir_tree(handle(), index, d_wbem.c_str(),
                                  WIMLIB_ITERATE_DIR_TREE_FLAG_CHILDREN | WIMLIB_ITERATE_DIR_TREE_FLAG_RESOURCES_NEEDED,
                                  collect_cb, &c1);
    if (auto d_repo = resolve_dir(d_wbem, "repository"); !d_repo.empty()) {
        Collect c2{&entries, "/Windows/System32/wbem/Repository/", true};
        (void)wimlib_iterate_dir_tree(handle(), index, d_repo.c_str(),
                                      WIMLIB_ITERATE_DIR_TREE_FLAG_CHILDREN | WIMLIB_ITERATE_DIR_TREE_FLAG_RESOURCES_NEEDED,
                                      collect_cb, &c2);
    }
    if (entries.empty())
        return;
    // Read unique blobs in bounded batches (<= 48 MiB) so peak RSS stays tiny.
    // Separate WIM-resident blobs (eligible for wt_wim_read_blobs) from external
    // CAB blobs (BLOB_IN_WT_SOURCE, read via wt_wim_read_blob).
    std::map<std::array<uint8_t, 20>, std::pair<size_t, bool>> uniq;
    for (const auto &e : entries)
        uniq.try_emplace(e.hash, e.size, e.in_wim);
    size_t loaded = 0;
    std::vector<std::pair<std::array<uint8_t, 20>, size_t>> wim_blobs, ext_blobs;
    for (const auto &[h, info] : uniq) {
        if (info.second)
            wim_blobs.emplace_back(h, info.first);
        else
            ext_blobs.emplace_back(h, info.first);
    }
    auto emit_blob = [&](const std::array<uint8_t, 20> &h, std::span<const uint8_t> data) {
        std::array<uint8_t, 20> digest{};
        unsigned n = 0;
        if (!EVP_Digest(data.data(), data.size(), digest.data(), &n, EVP_sha1(), nullptr) || n != 20 ||
            digest != h)
            return;
        for (const auto &e : entries)
            if (e.hash == h) {
                visit(e.canonical_path, data);
                ++loaded;
            }
    };
    for (size_t idx = 0; idx < wim_blobs.size();) {
        std::vector<std::array<uint8_t, 20>> hashes;
        std::vector<size_t> sizes;
        std::vector<std::vector<uint8_t>> bufs;
        size_t batch_bytes = 0;
        for (; idx < wim_blobs.size() && hashes.size() < 4096 &&
               (hashes.empty() || batch_bytes + wim_blobs[idx].second <= (48U << 20));
             ++idx) {
            hashes.push_back(wim_blobs[idx].first);
            sizes.push_back(wim_blobs[idx].second);
            bufs.emplace_back(wim_blobs[idx].second);
            batch_bytes += wim_blobs[idx].second;
        }
        std::vector<void *> ptrs;
        ptrs.reserve(bufs.size());
        for (auto &b : bufs)
            ptrs.push_back(b.data());
        using Raw = uint8_t[20];
        if (wt_wim_read_blobs(handle(), reinterpret_cast<const Raw *>(hashes.data()), sizes.data(),
                              ptrs.data(), hashes.size()) == 0) {
            for (size_t bi = 0; bi < hashes.size(); ++bi)
                emit_blob(hashes[bi], bufs[bi]);
        } else {
            for (size_t bi = 0; bi < hashes.size(); ++bi)
                if (wt_wim_read_blob(handle(), hashes[bi].data(), bufs[bi].data(), bufs[bi].size()) == 0)
                    emit_blob(hashes[bi], bufs[bi]);
        }
    }
    for (const auto &[h, sz] : ext_blobs) {
        std::vector<uint8_t> buf(sz);
        if (wt_wim_read_blob(handle(), h.data(), buf.data(), buf.size()) == 0)
            emit_blob(h, buf);
    }
    if (const char *p = std::getenv("WINTOOL_PROFILE"); p && *p && *p != '0')
        fprintf(stderr, "[prof] wbem_preload=%zu/%zu (wim=%zu ext=%zu)\n",
                loaded, entries.size(), wim_blobs.size(), ext_blobs.size());
}
std::vector<uint8_t> UupImage::read_wbem_source(unsigned index, const std::string &path,
                                                size_t limit) const {
    constexpr std::string_view root = "/Windows/System32/wbem/";
    if (!path.starts_with(root) || path.size() > 512 || path.back() == '/')
        throw std::runtime_error("invalid canonical WBEM resource path");
    // Deployment paths have Windows case semantics; Unix wimlib can use
    // case-sensitive lookup. Resolve each component without admitting two
    // case aliases, or following a reparse point in the canonical image.
    std::string exact = "/";
    for (size_t pos = 1; pos < path.size();) {
        auto end = path.find('/', pos);
        auto wanted = path.substr(pos, end == path.npos ? end : end - pos);
        if (wanted.empty() || wanted == "." || wanted == ".." || wanted.size() > 255 ||
            wanted.find_first_not_of(
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != wanted.npos)
            throw std::runtime_error("invalid canonical WBEM resource name");
        struct Match {
            const std::string &want;
            char name[256]{};
            unsigned count = 0;
            bool directory;
        };
        Match m{wanted, {}, 0, end != path.npos};
        auto find = +[](const wimlib_dir_entry *e, void *ptr) {
            auto &m = *static_cast<Match *>(ptr);
            if (!e->filename)
                return 0;
            const std::string_view candidate(e->filename);
            auto fold = [](unsigned char c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; };
            if (candidate.size() != m.want.size() ||
                !std::equal(candidate.begin(), candidate.end(), m.want.begin(),
                            [&](auto x, auto y) { return fold(x) == fold(y); }))
                return 0;
            if (++m.count != 1 || (e->attributes & WIMLIB_FILE_ATTRIBUTE_REPARSE_POINT) ||
                bool(e->attributes & WIMLIB_FILE_ATTRIBUTE_DIRECTORY) != m.directory)
                return int(WIMLIB_ERR_INVALID_METADATA_RESOURCE);
            std::copy(candidate.begin(), candidate.end(), m.name);
            return 0;
        };
        checked(wimlib_iterate_dir_tree(handle(), index, exact.c_str(),
                                        WIMLIB_ITERATE_DIR_TREE_FLAG_CHILDREN, find, &m),
                "resolve canonical WBEM resource");
        if (m.count != 1)
            throw std::runtime_error("canonical WBEM resource missing: " + path);
        if (exact.size() > 1)
            exact += '/';
        exact += m.name;
        if (end == path.npos)
            break;
        pos = end + 1;
    }
    return read(index, exact, limit);
}
std::vector<uint8_t> UupImage::read(unsigned index, const std::string &path, size_t limit) const {
    wimlib_resource_entry res{};
    auto capture = +[](const wimlib_dir_entry *entry, void *ctx) {
        if (entry->attributes & (WIMLIB_FILE_ATTRIBUTE_DIRECTORY | WIMLIB_FILE_ATTRIBUTE_REPARSE_POINT))
            return int(WIMLIB_ERR_NOT_A_REGULAR_FILE);
        *static_cast<wimlib_resource_entry *>(ctx) = entry->streams[0].resource;
        return 0;
    };
    checked(wimlib_iterate_dir_tree(handle(), index, path.c_str(),
                                    WIMLIB_ITERATE_DIR_TREE_FLAG_RESOURCES_NEEDED, capture, &res),
            "locate installed UUP member");
    if (res.is_missing || !res.uncompressed_size || res.uncompressed_size > limit)
        throw std::runtime_error("missing or oversized installed UUP member: " + path);
    std::vector<uint8_t> data(res.uncompressed_size);
    checked(wt_wim_read_blob(handle(), res.sha1_hash, data.data(), data.size()),
            "read installed UUP member");
    std::array<uint8_t, 20> digest;
    unsigned n = 0;
    if (!EVP_Digest(data.data(), data.size(), digest.data(), &n, EVP_sha1(), nullptr) || n != 20 ||
        !std::equal(digest.begin(), digest.end(), res.sha1_hash))
        throw std::runtime_error("installed UUP member hash mismatch: " + path);
    return data;
}

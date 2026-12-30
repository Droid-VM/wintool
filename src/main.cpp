#include "vhdx_chain.hpp"
#include "crc32.hpp"
#include "disk.hpp"
#include "media.hpp"
#include "bcd.hpp"
#include "boot_diag.hpp"
#include "driver_sig.hpp"
#include "disk_ops.hpp"
#include "ext2_fs.hpp"
#include "volumes.h"
#include "ntfs_bcache.h"
#include "jobs.hpp"
#include "uup.hpp"
#include "error_json.hpp"
#include "partition_nodes.hpp"
#include "serve.hpp"
#include "uup_image.hpp"
#include "psf.hpp"
#include "servicing_disk.hpp"
#include "mof_compiler.hpp"
#include "wmi_baseline.hpp"
#include "mof_compiler.hpp"
#include "task_registration.hpp"
#include "catdb.hpp"
#include "csi_paths.hpp"
#include "hive_edit.hpp"
#include "hive_log.hpp"
#include "update_metadata.hpp"
#include "mem_budget.hpp"
#include "cabinet.hpp"
#include "mumx.hpp"
#include "update_catalog.hpp"
#include "image_export.hpp"
#include "spill_store.hpp"
#include <sys/mman.h>
#include <sys/syscall.h>
#include <atomic>
#include <map>
#include <set>
#include <array>
#include <cctype>
#include "delta.hpp"
#include "reversal.hpp"
#include "file_security.hpp"
#include "receipt.hpp"
#include <wimlib.h>
#include <openssl/evp.h>
#include <json/json.h>
#include <malloc.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <cerrno>
#include <algorithm>
#include <charconv>
#include <chrono>
#include <clocale>
#include <cstring>
#include <sys/random.h>
#include <filesystem>
#include <vector>
#include <tuple>
#include <unordered_map>
#include <memory>
#include <poll.h>
#include <sys/resource.h>
#include <sys/ioctl.h>
#include <linux/fs.h>
#include <fstream>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <system_error>

namespace fs = std::filesystem;
static Source *input;
static Layout *target;
static bool readonly = false;
extern "C" int wt_readonly() {
    return readonly;
}
static std::string failure;
static const char *active_phase = "inspect";
static int device_error;
static volatile sig_atomic_t stop_requested;
static void stop(int) {
    stop_requested = 1;
}
static void checked() {
    if (stop_requested)
        throw std::runtime_error("cancelled");
}
static const Slice &part(int i) {
    return i == WT_ESP ? target->esp : target->windows;
}
extern "C" uint64_t wt_size(int i) {
    return part(i).size;
}
extern "C" uint64_t wt_start(int i) {
    return part(i).start;
}
extern "C" uint32_t wt_sector_size() {
    return target->sector;
}
// A failed NTFS file replacement, with the device layer's own reason when it
// threw (the trial overlay's budget surfaces only as EIO otherwise).
[[noreturn]] static void replace_failed(const std::string &what) {
    const int code = errno;
    throw std::system_error(code, std::generic_category(), what + (failure.empty() ? "" : " (" + failure + ")"));
}
template <class F> static int adapter(F f) noexcept {
    try {
        f();
        return 0;
    } catch (const std::system_error &e) {
        failure = e.what();
        device_error = errno = e.code().value();
    } catch (const std::exception &e) {
        failure = e.what();
        errno = EIO;
    }
    return -1;
}
extern "C" int wt_read(int i, uint64_t o, void *p, size_t n) {
    return adapter([&] { part(i).read(o, p, n); });
}
static int wt_ntfs_raw_write(void *, uint64_t o, const void *p, size_t n) {
    return adapter([&] {
        checked();
        part(WT_NTFS).write(o, p, n);
    });
}
extern "C" int wt_write(int i, uint64_t o, const void *p, size_t n) {
    if (i == WT_NTFS)
        return wt_ntfs_bcache_pwrite(o, p, n, wt_ntfs_raw_write, nullptr);
    return adapter([&] {
        checked();
        part(i).write(o, p, n);
    });
}
extern "C" int wt_sync() {
    int rc = adapter([&] { target->esp.disk.sync(); });
    if (rc)
        wt_ntfs_bcache_invalidate();
    return rc;
}
extern "C" int wt_media_dup_fd() {
    if (input->fd >= 0)
        return fcntl(input->fd, F_DUPFD_CLOEXEC, 3);
    return open("/dev/null", O_RDONLY | O_CLOEXEC);
}
extern "C" uint64_t wt_media_size() {
    return input->image->size;
}
extern "C" int wt_media_pread(void *p, size_t n, off_t o) {
    return adapter([&] {
        checked();
        input->image->read(o, p, n);
    });
}
static std::string json(const Json::Value &v) {
    Json::StreamWriterBuilder b;
    b["indentation"] = "";
    return Json::writeString(b, v);
}
static void phase(const char *name, uint64_t done = 0, uint64_t total = 0) {
    active_phase = name;
    Json::Value v;
    v["phase"] = name;
    v["done"] = Json::UInt64(done);
    v["total"] = total ? Json::Value(Json::UInt64(total)) : Json::Value();
    std::cout << json(v) << '\n' << std::flush;
}
// With WINTOOL_ESP_PERMIT_FD the caller decides, by a '1' from there, when a build into partitions may begin
// to write the EFI system partition, which can hold the boot files of other systems: from then on it must not
// be killed. Anything else, or the end of the file, cancels.
static void ask_esp_permit(int fd) {
    phase("esp_permit");
    // A signal must end the wait, whether it comes before or during it.
    sigset_t both, before;
    sigemptyset(&both);
    sigaddset(&both, SIGINT);
    sigaddset(&both, SIGTERM);
    sigprocmask(SIG_BLOCK, &both, &before);
    pollfd p{fd, POLLIN, 0};
    int ready = 0;
    while (!stop_requested && (ready = ppoll(&p, 1, nullptr, &before)) < 0 && errno == EINTR) {
    }
    sigprocmask(SIG_SETMASK, &before, nullptr);
    char c = 0;
    if (stop_requested || ready != 1 || read(fd, &c, 1) != 1 || c != '1' || stop_requested) {
        stop_requested = 1;
        checked();
    }
}
static void wc(int r, const char *where) {
    if (r)
        throw std::runtime_error(std::string(where) + ": " +
                                 wimlib_get_error_string((wimlib_error_code)r) +
                                 (failure.empty() ? "" : "; " + failure));
}
static wimlib_progress_status progress(wimlib_progress_msg m, union wimlib_progress_info *i, void *) {
    if (stop_requested)
        return WIMLIB_PROGRESS_STATUS_ABORT;
    static auto prev = std::chrono::steady_clock::time_point{};
    auto now = std::chrono::steady_clock::now();
    if (m == WIMLIB_PROGRESS_MSG_EXTRACT_STREAMS && now - prev >= std::chrono::seconds(1)) {
        prev = now;
        phase("apply_windows", i->extract.completed_bytes, i->extract.total_bytes);
    }
    return WIMLIB_PROGRESS_STATUS_CONTINUE;
}
struct Wim {
    WIMStruct *w = nullptr;
    wimlib_wim_info info{};
    bool own = true;
    Source *previous_input = nullptr;
    explicit Wim(WIMStruct *borrowed) : w(borrowed), own(false) {
        wc(wimlib_get_wim_info(w, &info), "inspect UUP OS");
    }
    explicit Wim(Source &s) : previous_input(input) {
        input = &s;
        try {
            wc(wimlib_open_wim("wintool:source", WIMLIB_OPEN_FLAG_ERROR_IF_SPLIT, &w), "open image");
            wc(wimlib_get_wim_info(w, &info), "inspect");
        } catch (...) {
            if (w)
                wimlib_free(w);
            input = previous_input;
            throw;
        }
    }
    ~Wim() {
        if (own) {
            wimlib_free(w);
            input = previous_input;
        }
    }
    std::string prop(int i, const char *k) {
        auto *p = wimlib_get_image_property(w, i, k);
        return p ? p : "";
    }
    Json::Value describe(int i) {
        Json::Value v;
        v["index"] = i;
        v["name"] = prop(i, "NAME");
        v["edition"] = prop(i, "WINDOWS/EDITIONID");
        auto a = prop(i, "WINDOWS/ARCH");
        v["arch"] = a == "12" ? "arm64" : a == "9" ? "x64" : a;
        v["language"] = prop(i, "WINDOWS/LANGUAGES/DEFAULT");
        v["build"] = prop(i, "WINDOWS/VERSION/BUILD");
        v["expanded_bytes"] = prop(i, "TOTALBYTES");
        return v;
    }
};
extern "C" int wt_wim_read_blob(WIMStruct *, const uint8_t *, void *, size_t);
extern "C" int wt_wim_stream_blob(WIMStruct *, const uint8_t *, uint64_t, uint64_t,
                                  int (*)(const void *, size_t, void *), void *);

struct MemReader final : Reader {
    std::span<const uint8_t> data;
    explicit MemReader(std::span<const uint8_t> d) : data(d) { size = d.size(); }
    void read(uint64_t off, void *buf, size_t n) override {
        if (off > data.size() || n > data.size() - off)
            throw std::runtime_error("memory WIM read past end");
        if (n)
            memcpy(buf, data.data() + off, n);
    }
};
struct SpillReader final : Reader {
    const wt_spill::SpillFile *file;
    explicit SpillReader(const wt_spill::SpillFile &f) : file(&f) { size = f.size(); }
    void read(uint64_t off, void *buf, size_t n) override { file->pread_exact(off, buf, n); }
};
// Stream a single WIM member directly to an in-memory chunked SpillFile while verifying SHA-1.
static wt_spill::SpillFile read_wim_file_to_spill(Source &view, const char *path, size_t limit,
                                                  const char *tag) {
    Wim w(view);
    wimlib_resource_entry resource{};
    auto entry = +[](const wimlib_dir_entry *e, void *p) {
        *static_cast<wimlib_resource_entry *>(p) = e->streams[0].resource;
        return 0;
    };
    if (w.info.image_count != 1)
        throw std::runtime_error(std::string("ambiguous WIM holding ") + path);
    wc(wimlib_iterate_dir_tree(w.w, 1, path, WIMLIB_ITERATE_DIR_TREE_FLAG_RESOURCES_NEEDED, entry,
                               &resource),
       "find WIM member");
    if (!resource.uncompressed_size || resource.uncompressed_size > limit)
        throw std::runtime_error(std::string("invalid WIM member size: ") + path);

    wt_spill::SpillFile spill(tag);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> md(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!md || !EVP_DigestInit_ex(md.get(), EVP_sha1(), nullptr))
        throw std::runtime_error("cannot initialize SHA-1 verifier");
    struct StreamCtx {
        wt_spill::SpillFile *spill;
        EVP_MD_CTX *md;
        std::exception_ptr err;
    } sctx{&spill, md.get(), nullptr};
    auto consume = +[](const void *chunk, size_t len, void *raw) -> int {
        auto *c = static_cast<StreamCtx *>(raw);
        try {
            if (len) {
                (void)c->spill->append(std::span<const uint8_t>(static_cast<const uint8_t *>(chunk), len));
                if (!EVP_DigestUpdate(c->md, chunk, len))
                    throw std::runtime_error("SHA-1 update failed");
            }
            return 0;
        } catch (...) {
            c->err = std::current_exception();
            return WIMLIB_ERR_WRITE;
        }
    };
    int rc = wt_wim_stream_blob(w.w, resource.sha1_hash, resource.uncompressed_size, 0, consume, &sctx);
    if (sctx.err)
        std::rethrow_exception(sctx.err);
    wc(rc, "stream WIM member");
    uint8_t digest[EVP_MAX_MD_SIZE];
    unsigned length = 0;
    if (!EVP_DigestFinal_ex(md.get(), digest, &length) || length != sizeof(resource.sha1_hash) ||
        memcmp(digest, resource.sha1_hash, length))
        throw std::runtime_error(std::string("WIM resource hash mismatch: ") + path);
    return spill;
}
static wt_spill::SpillFile read_wim_file_to_spill(int fd, uint64_t offset, uint64_t size, const char *path,
                                                  size_t limit, const char *tag) {
    Source view(fd, offset, size);
    return read_wim_file_to_spill(view, path, limit, tag);
}

std::shared_ptr<wt_spill::SpillFile> read_express_index_spill(int fd, uint64_t offset, uint64_t size) {
    return std::make_shared<wt_spill::SpillFile>(
        read_wim_file_to_spill(fd, offset, size, "/express.psf.cix.xml", 256U << 20, "wt-cix"));
}

// Whether an MSU's .mumx.esd holds a MumX v2 collection. Reads only the first
// 8 bytes of /collection.mumx instead of decompressing hundreds of MiB.
bool mumx_container_v2(int fd, UpdateRange esd) {
    Source view(fd, esd.offset, esd.length);
    Wim w(view);
    wimlib_resource_entry resource{};
    auto entry = +[](const wimlib_dir_entry *e, void *p) {
        *static_cast<wimlib_resource_entry *>(p) = e->streams[0].resource;
        return 0;
    };
    if (w.info.image_count != 1)
        throw std::runtime_error("ambiguous WIM holding /collection.mumx");
    wc(wimlib_iterate_dir_tree(w.w, 1, "/collection.mumx", WIMLIB_ITERATE_DIR_TREE_FLAG_RESOURCES_NEEDED,
                               entry, &resource),
       "find MumX collection");
    if (resource.uncompressed_size < 8 || resource.uncompressed_size > (512U << 20))
        throw std::runtime_error("invalid MumX container: size");
    std::vector<uint8_t> head;
    head.reserve(8);
    auto consume = +[](const void *chunk, size_t len, void *raw) -> int {
        auto *buf = static_cast<std::vector<uint8_t> *>(raw);
        const auto *p = static_cast<const uint8_t *>(chunk);
        size_t take = std::min<size_t>(len, 8 - buf->size());
        buf->insert(buf->end(), p, p + take);
        return 0;
    };
    wc(wt_wim_stream_blob(w.w, resource.sha1_hash, resource.uncompressed_size, 8, consume, &head),
       "read MumX header");
    if (head.size() < 8 || memcmp(head.data(), "MUMX", 4))
        throw std::runtime_error("invalid MumX container: signature");
    const uint32_t version =
        uint32_t(head[4]) << 24 | uint32_t(head[5]) << 16 | uint32_t(head[6]) << 8 | head[7];
    if (version != 1 && version != 2)
        throw std::runtime_error("invalid MumX container: version");
    return version == 2;
}
// collection.mumx of a MumX v2 update's .mumx.esd, in the MSU or stored on NTFS.
static std::shared_ptr<const MumxCollection> mumx_collection(int fd, UpdateRange esd) {
    Source view(fd, esd.offset, esd.length);
    Wim w(view);
    wimlib_resource_entry resource{};
    auto entry = +[](const wimlib_dir_entry *e, void *p) {
        *static_cast<wimlib_resource_entry *>(p) = e->streams[0].resource;
        return 0;
    };
    if (w.info.image_count != 1)
        throw std::runtime_error("ambiguous WIM holding /collection.mumx");
    wc(wimlib_iterate_dir_tree(w.w, 1, "/collection.mumx", WIMLIB_ITERATE_DIR_TREE_FLAG_RESOURCES_NEEDED,
                               entry, &resource),
       "find MumX collection");
    if (!resource.uncompressed_size || resource.uncompressed_size > (512U << 20))
        throw std::runtime_error("invalid WIM member size: /collection.mumx");
    if (!resource.packed && resource.uncompressed_size == resource.compressed_size &&
        resource.offset <= esd.length && resource.uncompressed_size <= esd.length - resource.offset) {
        // Zero-RAM path: /collection.mumx is stored uncompressed inside the .mumx.esd WIM.
        // Verify its SHA-1 once in 256 KiB chunks and read blocks on demand from fd!
        auto slice = wt_spill::SpillBlob::from_input_slice(fd, esd.offset + resource.offset,
                                                           resource.uncompressed_size, false);
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> md(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        if (!md || !EVP_DigestInit_ex(md.get(), EVP_sha1(), nullptr))
            throw std::runtime_error("cannot initialize SHA-1 verifier");
        std::vector<uint8_t> buf(262144);
        for (uint64_t off = 0; off < resource.uncompressed_size;) {
            size_t take = std::min<size_t>(buf.size(), size_t(resource.uncompressed_size - off));
            slice->pread_exact(off, buf.data(), take);
            if (!EVP_DigestUpdate(md.get(), buf.data(), take))
                throw std::runtime_error("SHA-1 update failed");
            off += take;
        }
        uint8_t digest[EVP_MAX_MD_SIZE];
        unsigned length = 0;
        if (!EVP_DigestFinal_ex(md.get(), digest, &length) || length != sizeof(resource.sha1_hash) ||
            memcmp(digest, resource.sha1_hash, length))
            throw std::runtime_error("WIM resource hash mismatch: /collection.mumx");
        return std::make_shared<MumxCollection>(std::move(slice));
    }
    return std::make_shared<MumxCollection>(
        read_wim_file_to_spill(view, "/collection.mumx", 512U << 20, "wt-mumx-raw"));
}
static std::shared_ptr<const MumxCollection> mumx_collection(std::span<const uint8_t> esd) {
    Source view(std::make_unique<MemReader>(esd));
    return std::make_shared<MumxCollection>(
        read_wim_file_to_spill(view, "/collection.mumx", 512U << 20, "wt-mumx-raw"));
}
namespace {
std::string member_key(std::string name) {
    for (char &c : name)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return name;
}
} // namespace
extern "C" int wt_wim_read_blobs(WIMStruct *, const uint8_t (*)[20], const size_t *, void *const *,
                                 size_t);
extern "C" void wt_wim_set_chunk_cache_budget(WIMStruct *, size_t);
extern "C" void wt_wim_clear_chunk_cache(WIMStruct *);
extern "C" void wt_wim_chunk_cache_stats(WIMStruct *, uint64_t *, uint64_t *, size_t *);
struct UpdateMetadata::Impl {
    std::optional<Source> source;
    std::optional<Wim> wim;
    struct MemberEntry {
        uint32_t name_off = 0;
        uint16_t name_len = 0;
        std::array<uint8_t, 20> hash{};
        uint64_t length = 0;
    };
    std::string name_arena;
    std::vector<MemberEntry> members;
    std::map<std::array<uint8_t, 20>, std::vector<uint8_t>> cached;
    size_t cached_bytes = 0;
    // Single-pass compressed store for all .mum/.cat/.manifest blobs so each
    // 64 MiB solid LZMS chunk in the metadata WIM is decompressed only once.
    struct SpillEntry {
        std::array<uint8_t, 20> hash{};
        uint64_t offset = 0;
        uint32_t length = 0;
    };
    wt_spill::SpillFile spill_cache;
    std::vector<SpillEntry> spill_index;
    std::exception_ptr error;
    std::shared_ptr<const MumxCollection> mumx; // MumX v2: the .mum/.cat the WIM lacks
    mutable std::mutex wim_mu;
    size_t chunk_cache_budget = 64U << 20;
    mutable uint64_t pressure_checks = 0;
    mutable std::chrono::steady_clock::time_point last_pressure_check{};

    void maybe_shrink_chunk_cache_locked() const {
        constexpr size_t kBase = 64U << 20;
        if (chunk_cache_budget <= kBase || !wim)
            return;
        const auto now = std::chrono::steady_clock::now();
        if ((++pressure_checks & 31U) != 0 &&
            last_pressure_check != std::chrono::steady_clock::time_point{} &&
            now - last_pressure_check < std::chrono::milliseconds(200))
            return;
        last_pressure_check = now;
        const size_t avail = wt_mem::mem_available_mib();
        const size_t rss = wt_spill::current_rss_mib();
        const size_t target_budget = wt_mem::clamp_active_chunk_cache_budget(chunk_cache_budget, avail, rss);
        if (target_budget < chunk_cache_budget) {
            const size_t prev = chunk_cache_budget;
            const_cast<Impl *>(this)->chunk_cache_budget = target_budget;
            if (target_budget <= kBase || rss >= 400)
                wt_wim_clear_chunk_cache(wim->w);
            wt_wim_set_chunk_cache_budget(wim->w, target_budget);
            wt_spill::trim_heap();
            if (const char *p = std::getenv("WINTOOL_PROFILE"); p && *p && *p != '0') {
                fprintf(stderr,
                        "[prof] wim_chunk_cache_shrink budget=%zuMiB->%zuMiB avail=%zuMiB rss=%zuMiB\n",
                        prev >> 20, target_budget >> 20, avail, wt_spill::current_rss_mib());
            }
        }
    }

    const SpillEntry *find_spill(const std::array<uint8_t, 20> &h) const noexcept {
        if (spill_index.empty())
            return nullptr;
        auto it = std::lower_bound(spill_index.begin(), spill_index.end(), h,
                                   [](const SpillEntry &e, const std::array<uint8_t, 20> &k) {
                                       return e.hash < k;
                                   });
        if (it == spill_index.end() || it->hash != h)
            return nullptr;
        return &*it;
    }

    std::string_view entry_name(const MemberEntry &e) const noexcept {
        return std::string_view(name_arena.data() + e.name_off, e.name_len);
    }
    const MemberEntry *find_member(std::string_view key) const noexcept {
        auto it = std::lower_bound(members.begin(), members.end(), key,
                                   [&](const MemberEntry &e, std::string_view k) { return entry_name(e) < k; });
        if (it == members.end() || entry_name(*it) != key)
            return nullptr;
        return &*it;
    }

    Impl(int fd, UpdateRange range, UpdateRange container) {
        source.emplace(fd, range.offset, range.length);
        wim.emplace(*source);
        if (wim->info.image_count != 1)
            throw std::runtime_error("invalid servicing metadata WIM");
        auto scan = +[](const wimlib_dir_entry *e, void *ctx) {
            auto &self = *static_cast<Impl *>(ctx);
            try {
                if (!e->filename || !*e->filename)
                    return 0;
                if (e->attributes &
                    (WIMLIB_FILE_ATTRIBUTE_REPARSE_POINT | WIMLIB_FILE_ATTRIBUTE_DIRECTORY))
                    throw std::runtime_error(
                        "unexpected directory or reparse point in CBS metadata WIM");
                const auto &r = e->streams[0].resource;
                auto name = member_key(e->filename);
                if (name.size() > 512 || self.members.size() >= 300000 || r.is_missing ||
                    e->num_named_streams || self.name_arena.size() > UINT32_MAX - name.size())
                    throw std::runtime_error("invalid CBS metadata resource");
                MemberEntry ent;
                ent.name_off = uint32_t(self.name_arena.size());
                ent.name_len = uint16_t(name.size());
                std::copy_n(r.sha1_hash, 20, ent.hash.begin());
                ent.length = r.uncompressed_size;
                self.name_arena.append(name);
                self.members.push_back(ent);
                return 0;
            } catch (...) {
                self.error = std::current_exception();
                return 1;
            }
        };
        auto rc =
            wimlib_iterate_dir_tree(wim->w, 1, "/", WIMLIB_ITERATE_DIR_TREE_FLAG_CHILDREN, scan, this);
        if (error)
            std::rethrow_exception(error);
        wc(rc, "index CBS metadata");
        std::sort(members.begin(), members.end(),
                  [&](const MemberEntry &a, const MemberEntry &b) { return entry_name(a) < entry_name(b); });
        for (size_t i = 1; i < members.size(); ++i)
            if (entry_name(members[i - 1]) == entry_name(members[i]))
                throw std::runtime_error("duplicate CBS metadata member");
        members.shrink_to_fit();
        name_arena.shrink_to_fit();
        // Drop wimlib's parsed image-1 dentry tree (~100-120 MiB for 300k files)
        // by reopening the WIM without iterating dir entries; wt_wim_read_blob(s)
        // only needs wim->blob_table.
        wim.reset();
        wt_spill::trim_heap();
        wim.emplace(*source);
        wt_wim_set_chunk_cache_budget(wim->w, chunk_cache_budget);
        wt_spill::log_rss("after_meta_wim_reopen");
        if (container.length)
            mumx = mumx_collection(fd, container);
        wt_spill::log_rss("after_mumx_open");
    }
};
UpdateMetadata::UpdateMetadata(int fd, UpdateRange range, UpdateRange container)
    : impl(std::make_unique<Impl>(fd, range, container)) {}
UpdateMetadata::~UpdateMetadata() = default;
std::shared_ptr<const MumxCollection> UpdateMetadata::mumx_shared() const {
    return impl->mumx;
}
std::unique_ptr<PackageCabinet> open_package_file(int fd) {
    char magic[8]{};
    if (pread(fd, magic, sizeof magic, 0) != ssize_t(sizeof magic) || memcmp(magic, "MSWIM\0\0\0", 8)) {
        auto has = [](const Cabinet &cab, const char *wanted) {
            for (size_t i = 0; i < cab.count(); ++i)
                if (!strcasecmp(cab.name(i), wanted))
                    return true;
            return false;
        };
        std::vector<uint8_t> inner;
        {
            Cabinet cab(fd);
            if (has(cab, "_manifest_.cix.xml"))
                return std::make_unique<PackageCabinet>(expand_cix_cabinet(cab));
            if (!has(cab, "WSUSSCAN.cab"))
                return std::make_unique<PackageCabinet>(fd);
            // The .msu of a .NET Framework update: WSUSSCAN.cab, the package's
            // cabinet and two small text files about it.
            std::string package;
            for (size_t i = 0; i < cab.count(); ++i) {
                const std::string_view name = cab.name(i);
                if (name.size() < 4 || strcasecmp(cab.name(i) + name.size() - 4, ".cab") ||
                    !strcasecmp(cab.name(i), "WSUSSCAN.cab"))
                    continue;
                if (!package.empty())
                    throw std::runtime_error("update holds more than one package cabinet");
                package = name;
            }
            if (package.empty())
                throw std::runtime_error("update holds no package cabinet");
            inner = cab.member(package, 768U << 20);
        }
        Cabinet cab{std::span<const uint8_t>(inner)};
        if (has(cab, "_manifest_.cix.xml"))
            return std::make_unique<PackageCabinet>(expand_cix_cabinet(cab));
        std::map<std::string, std::vector<uint8_t>> files;
        for (size_t i = 0; i < cab.count(); ++i)
            if (!files.emplace(cab.name(i), cab.member(cab.name(i), 1U << 30)).second)
                throw std::runtime_error("duplicate package cabinet member");
        return std::make_unique<PackageCabinet>(std::move(files));
    }
    struct stat st{};
    if (fstat(fd, &st) || st.st_size <= 0)
        throw std::runtime_error("cannot size package WIM");
    Source source(fd, 0, uint64_t(st.st_size));
    Wim wim(source);
    if (wim.info.image_count != 1)
        throw std::runtime_error("a package WIM has one image");
    using Digest = std::array<uint8_t, 20>;
    struct Member {
        std::string name;
        Digest hash;
        uint64_t length;
    };
    struct Scan {
        std::vector<Member> members;
        uint64_t total = 0;
        std::exception_ptr error;
    } scan;
    auto visit = +[](const wimlib_dir_entry *e, void *ctx) {
        auto &s = *static_cast<Scan *>(ctx);
        try {
            if (e->attributes & WIMLIB_FILE_ATTRIBUTE_DIRECTORY)
                return 0;
            const auto &r = e->streams[0].resource;
            if ((e->attributes & WIMLIB_FILE_ATTRIBUTE_REPARSE_POINT) || e->num_named_streams || r.is_missing ||
                !e->full_path)
                throw std::runtime_error("unexpected reparse point, stream or missing resource in package WIM");
            std::string name = e->full_path;
            while (!name.empty() && name.front() == '/')
                name.erase(0, 1);
            s.total += r.uncompressed_size;
            if (name.empty() || name.size() > 1024 || s.total > (1ULL << 30) || s.members.size() >= 262144)
                throw std::runtime_error("package WIM exceeds 1 GiB");
            Member m{std::move(name), {}, r.uncompressed_size};
            std::copy_n(r.sha1_hash, 20, m.hash.begin());
            s.members.push_back(std::move(m));
            return 0;
        } catch (...) {
            s.error = std::current_exception();
            return 1;
        }
    };
    auto rc = wimlib_iterate_dir_tree(wim.w, 1, "/", WIMLIB_ITERATE_DIR_TREE_FLAG_RECURSIVE, visit, &scan);
    if (scan.error)
        std::rethrow_exception(scan.error);
    wc(rc, "index package WIM");
    // Each blob once, read in batches: wt_wim_read_blobs takes ascending digests.
    std::map<Digest, std::vector<uint8_t>> blobs;
    std::map<Digest, size_t> uses;
    for (const auto &m : scan.members)
        if (m.length) {
            blobs[m.hash].resize(m.length);
            ++uses[m.hash];
        }
    constexpr size_t batch_limit = 256U << 20;
    for (auto it = blobs.begin(); it != blobs.end();) {
        std::vector<Digest> hashes;
        std::vector<size_t> sizes;
        std::vector<void *> destinations;
        size_t total = 0;
        for (; it != blobs.end() && hashes.size() < 65536 &&
               (hashes.empty() || total + it->second.size() <= batch_limit);
             ++it) {
            hashes.push_back(it->first);
            sizes.push_back(it->second.size());
            destinations.push_back(it->second.data());
            total += it->second.size();
        }
        using Raw = uint8_t[20];
        wc(wt_wim_read_blobs(wim.w, reinterpret_cast<const Raw *>(hashes.data()), sizes.data(),
                             destinations.data(), hashes.size()),
           "read package WIM");
    }
    std::map<std::string, std::vector<uint8_t>> files;
    for (const auto &m : scan.members) {
        std::vector<uint8_t> data;
        if (m.length)
            data = --uses[m.hash] ? blobs.at(m.hash) : std::move(blobs.at(m.hash));
        if (!files.emplace(m.name, std::move(data)).second)
            throw std::runtime_error("duplicate package WIM member: " + m.name);
    }
    return std::make_unique<PackageCabinet>(std::move(files));
}
extern "C" int wt_wim_read_blobs(WIMStruct *, const uint8_t (*)[20], const size_t *, void *const *,
                                 size_t);
extern "C" void wt_wim_set_chunk_cache_budget(WIMStruct *, size_t);
extern "C" void wt_wim_clear_chunk_cache(WIMStruct *);
extern "C" void wt_wim_chunk_cache_stats(WIMStruct *, uint64_t *, uint64_t *, size_t *);
void UpdateMetadata::set_chunk_cache_budget(size_t bytes) const {
    std::lock_guard<std::mutex> wlk(impl->wim_mu);
    const size_t prev = impl->chunk_cache_budget;
    impl->chunk_cache_budget = bytes;
    if (impl->wim) {
        if (bytes < prev) {
            if (const char *p = std::getenv("WINTOOL_PROFILE"); p && *p && *p != '0') {
                uint64_t hits = 0, misses = 0;
                size_t used = 0;
                wt_wim_chunk_cache_stats(impl->wim->w, &hits, &misses, &used);
                fprintf(stderr,
                        "[prof] wim_chunk_cache_scope budget=%zuMiB->%zuMiB hits=%llu misses=%llu used=%zuMiB rss=%zuMiB\n",
                        prev >> 20, bytes >> 20, (unsigned long long)hits, (unsigned long long)misses,
                        used >> 20, wt_spill::current_rss_mib());
            }
            wt_wim_clear_chunk_cache(impl->wim->w);
            wt_wim_set_chunk_cache_budget(impl->wim->w, bytes);
            wt_spill::trim_heap();
        } else {
            wt_wim_set_chunk_cache_budget(impl->wim->w, bytes);
        }
    }
}
void UpdateMetadata::clear_cache() const {
    if (!impl->cached.empty()) {
        impl->cached.clear();
        impl->cached_bytes = 0;
    }
    if (impl->wim) {
        if (const char *p = std::getenv("WINTOOL_PROFILE"); p && *p && *p != '0') {
            uint64_t hits = 0, misses = 0;
            size_t used = 0;
            wt_wim_chunk_cache_stats(impl->wim->w, &hits, &misses, &used);
            fprintf(stderr, "[prof] wim_chunk_cache hits=%llu misses=%llu used=%zuMiB\n",
                    (unsigned long long)hits, (unsigned long long)misses, used >> 20);
        }
        if (impl->chunk_cache_budget > (64U << 20)) {
            impl->chunk_cache_budget = 64U << 20;
            wt_wim_clear_chunk_cache(impl->wim->w);
            wt_wim_set_chunk_cache_budget(impl->wim->w, impl->chunk_cache_budget);
        } else if (wt_spill::current_rss_mib() >= 340) {
            wt_wim_clear_chunk_cache(impl->wim->w);
        }
    }
    wt_spill::trim_heap();
}
void UpdateMetadata::preload_members(const std::vector<std::string> &members) const {
    if (members.empty())
        return;
    const auto t0 = std::chrono::steady_clock::now();
    struct Want {
        std::array<uint8_t, 20> hash;
        uint32_t length;
    };
    std::vector<Want> wants;
    wants.reserve(members.size());
    for (const auto &name : members) {
        const auto *m = impl->find_member(member_key(name));
        if (!m || !m->length || m->length > (8U << 20) || impl->find_spill(m->hash))
            continue;
        wants.push_back({m->hash, uint32_t(m->length)});
    }
    if (wants.empty())
        return;
    if (!impl->wim) {
        impl->wim.emplace(*impl->source);
        wt_wim_set_chunk_cache_budget(impl->wim->w, impl->chunk_cache_budget);
    }
    std::sort(wants.begin(), wants.end(), [](const Want &a, const Want &b) { return a.hash < b.hash; });
    wants.erase(std::unique(wants.begin(), wants.end(),
                            [](const Want &a, const Want &b) { return a.hash == b.hash; }),
                wants.end());
    impl->spill_index.reserve(impl->spill_index.size() + wants.size());
    constexpr size_t kBatchBytes = 96U << 20;
    constexpr size_t kBatchCount = 65536;
    size_t total_raw = 0;
    for (size_t pos = 0; pos < wants.size();) {
        size_t end = pos;
        size_t batch_bytes = 0;
        while (end < wants.size() && end - pos < kBatchCount &&
               (end == pos || batch_bytes + wants[end].length <= kBatchBytes)) {
            batch_bytes += wants[end].length;
            ++end;
        }
        const size_t cnt = end - pos;
        std::vector<uint8_t> arena(batch_bytes);
        using Digest = uint8_t[20];
        auto hashes = std::make_unique<Digest[]>(cnt);
        std::vector<size_t> sizes(cnt);
        std::vector<void *> dests(cnt);
        size_t off = 0;
        for (size_t i = 0; i < cnt; ++i) {
            const auto &w = wants[pos + i];
            std::copy(w.hash.begin(), w.hash.end(), hashes[i]);
            sizes[i] = w.length;
            dests[i] = arena.data() + off;
            off += w.length;
        }
        wc(wt_wim_read_blobs(impl->wim->w, hashes.get(), sizes.data(), dests.data(), cnt),
           "preload CBS metadata");
        off = 0;
        for (size_t i = 0; i < cnt; ++i) {
            const auto &w = wants[pos + i];
            uint64_t spill_off = impl->spill_cache.append(std::span<const uint8_t>(arena.data() + off, w.length));
            impl->spill_index.push_back({w.hash, spill_off, w.length});
            off += w.length;
        }
        total_raw += batch_bytes;
        pos = end;
    }
    std::sort(impl->spill_index.begin(), impl->spill_index.end(),
              [](const Impl::SpillEntry &a, const Impl::SpillEntry &b) { return a.hash < b.hash; });
    if (const char *p = std::getenv("WINTOOL_PROFILE"); p && *p && *p != '0') {
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::steady_clock::now() - t0)
                      .count();
        fprintf(stderr, "[prof] preload_wave=%lldms added=%zu raw=%zuMiB total_blobs=%zu spill=%zuMiB rss=%zuMiB\n",
                (long long)ms, wants.size(), total_raw >> 20, impl->spill_index.size(),
                impl->spill_cache.compressed_bytes() >> 20, wt_spill::current_rss_mib());
    }
}
void UpdateMetadata::finish_preload() const {
    impl->spill_cache.finalize_chunks();
    impl->spill_index.shrink_to_fit();
    if (impl->wim) {
        wt_wim_set_chunk_cache_budget(impl->wim->w, 0);
        // Release wimlib's blob_table (~30 MiB for 300k entries); reopened
        // lazily on demand only if a non-preloaded blob is ever read.
        impl->wim.reset();
    }
    impl->cached.clear();
    impl->cached_bytes = 0;
    wt_spill::trim_heap();
    if (const char *p = std::getenv("WINTOOL_PROFILE"); p && *p && *p != '0') {
        fprintf(stderr, "[prof] finish_preload blobs=%zu spill=%zuMiB rss=%zuMiB\n",
                impl->spill_index.size(), impl->spill_cache.compressed_bytes() >> 20,
                wt_spill::current_rss_mib());
    }
}
void UpdateMetadata::release_all() const {
    {
        std::lock_guard<std::mutex> lock(impl->wim_mu);
        impl->cached.clear();
        impl->cached_bytes = 0;
        if (impl->wim) {
            wt_wim_set_chunk_cache_budget(impl->wim->w, 0);
            impl->wim.reset();
        }
        impl->source.reset();
        impl->mumx.reset();
        impl->spill_cache.reset();
        impl->spill_index.clear();
        impl->spill_index.shrink_to_fit();
        impl->members.clear();
        impl->members.shrink_to_fit();
        impl->name_arena.clear();
        impl->name_arena.shrink_to_fit();
    }
    PackageMetadata::release_all();
    wt_spill::trim_heap_deep();
}
void UpdateMetadata::prefetch_members(const std::vector<std::string> &members) const {
    if (members.size() < 2)
        return;
    constexpr size_t limit = 12U << 20;
    // Count missing bytes; clear the bounded cache if adding this batch would exceed limit.
    size_t missing_bytes = 0;
    for (const auto &name : members) {
        const auto *blob = impl->find_member(member_key(name));
        if (!blob)
            continue;
        if (!blob->length || blob->length > (8U << 20) || impl->find_spill(blob->hash) ||
            impl->cached.contains(blob->hash))
            continue;
        missing_bytes += blob->length;
    }
    if (!missing_bytes)
        return;
    if (impl->cached_bytes + missing_bytes > limit) {
        impl->cached.clear();
        impl->cached_bytes = 0;
        wt_spill::trim_heap();
    }
    decltype(impl->cached) batch;
    size_t total = impl->cached_bytes;
    for (const auto &name : members) {
        const auto *blob = impl->find_member(member_key(name));
        if (!blob)
            continue;
        if (!blob->length || blob->length > (8U << 20) || blob->length > limit - total ||
            batch.size() >= 65536 || impl->find_spill(blob->hash) || impl->cached.contains(blob->hash) ||
            batch.contains(blob->hash))
            continue;
        batch[blob->hash].resize(blob->length);
        total += blob->length;
    }
    if (batch.empty())
        return;
    if (!impl->wim) {
        impl->wim.emplace(*impl->source);
        wt_wim_set_chunk_cache_budget(impl->wim->w, impl->chunk_cache_budget);
    }
    {
        std::lock_guard<std::mutex> wlk(impl->wim_mu);
        impl->maybe_shrink_chunk_cache_locked();
    }
    using Digest = uint8_t[20];
    auto hashes = std::make_unique<Digest[]>(batch.size());
    std::vector<size_t> sizes;
    std::vector<void *> destinations;
    for (auto &[hash, bytes] : batch) {
        std::copy(hash.begin(), hash.end(), hashes[sizes.size()]);
        sizes.push_back(bytes.size());
        destinations.push_back(bytes.data());
    }
    wc(wt_wim_read_blobs(impl->wim->w, hashes.get(), sizes.data(), destinations.data(), batch.size()),
       "read selected CBS manifests");
    for (auto &[hash, bytes] : batch) {
        impl->cached_bytes += bytes.size();
        impl->cached.emplace(hash, std::move(bytes));
    }
}
std::string UpdateMetadata::exact_manifest(const std::string &prefix) const {
    std::string key = member_key(prefix), match;
    auto it = std::lower_bound(impl->members.begin(), impl->members.end(), std::string_view(key),
                               [&](const Impl::MemberEntry &e, std::string_view k) {
                                   return impl->entry_name(e) < k;
                               });
    for (; it != impl->members.end(); ++it) {
        auto n = impl->entry_name(*it);
        if (!n.starts_with(key))
            break;
        if (!n.ends_with(".manifest") || n.size() != key.size() + 16 + 9)
            continue;
        if (!match.empty())
            throw std::runtime_error("ambiguous WinSxS manifest identity");
        match.assign(n.data(), n.size() - 9);
    }
    return match;
}
bool UpdateMetadata::contains(const std::string &name) const {
    return impl->find_member(member_key(name)) != nullptr || (impl->mumx && impl->mumx->contains(name));
}
std::vector<uint8_t> UpdateMetadata::read(const std::string &name, size_t limit) const {
    const auto *b = impl->find_member(member_key(name));
    if (!b && impl->mumx && impl->mumx->contains(name))
        return impl->mumx->read(name, limit);
    if (!b || !b->length || b->length > limit)
        throw std::runtime_error("missing or oversized CBS metadata: " + name);
    if (const auto *sp = impl->find_spill(b->hash)) {
        std::vector<uint8_t> bytes(sp->length);
        impl->spill_cache.pread_exact(sp->offset, bytes.data(), sp->length);
        return bytes;
    }
    std::lock_guard<std::mutex> wlk(impl->wim_mu);
    if (auto cached = impl->cached.find(b->hash); cached != impl->cached.end())
        return cached->second;
    if (!impl->wim) {
        impl->wim.emplace(*impl->source);
        wt_wim_set_chunk_cache_budget(impl->wim->w, impl->chunk_cache_budget);
    }
    impl->maybe_shrink_chunk_cache_locked();
    std::vector<uint8_t> bytes(b->length);
    wc(wt_wim_read_blob(impl->wim->w, b->hash.data(), bytes.data(), bytes.size()), "read CBS metadata");
    std::array<uint8_t, 20> digest;
    unsigned n = 0;
    if (!EVP_Digest(bytes.data(), bytes.size(), digest.data(), &n, EVP_sha1(), nullptr) || n != 20 ||
        digest != b->hash)
        throw std::runtime_error("damaged CBS metadata: " + name);
    return bytes;
}
std::vector<std::string> UpdateMetadata::names(const std::string &suffix) const {
    std::vector<std::string> ret;
    for (const auto &e : impl->members) {
        auto n = impl->entry_name(e);
        if (n.ends_with(suffix))
            ret.emplace_back(n);
    }
    if (impl->mumx)
        for (auto &n : impl->mumx->names(suffix))
            if (!impl->find_member(n))
                ret.push_back(std::move(n));
    return ret;
}
static int visit(const struct wimlib_dir_entry *, void *) {
    return 0;
}
static void preflight(Wim &w, int i, bool boot) {
    if (i < 1 || (unsigned)i > w.info.image_count)
        throw std::runtime_error("invalid edition index");
    if (!boot)
        return;
    auto arch = w.prop(i, "WINDOWS/ARCH");
    if (arch != "9" && arch != "12")
        throw std::runtime_error("expected x64 or ARM64 Windows");
    for (auto p : {"/Windows/Boot/EFI/bootmgfw.efi", "/Windows/System32/config/BCD-Template",
                   "/Windows/System32/winload.efi"})
        wc(wimlib_iterate_dir_tree(w.w, i, p, 0, visit, nullptr), p);
}
struct Options {
    std::string src, out, format = "qcow2";
    unsigned index = 1, mib = 40960, sector = 512;
    bool boot = true;
    // --output is a block device: it is repartitioned whole, and its size and
    // sector size are the disk's (--size-mib and --sector-size must agree).
    bool overwrite_device = false, mib_given = false, sector_given = false, format_given = false, bootable = false;
    bool dynamic = false; // a VHDX that grows
};
// "--esp DEV --windows DEV [--format-esp]" in place of an output: these two
// partitions, and what else a new disk would need is refused.
static bool reinstall_option(const std::string &k, int argc, char **argv, int &i, wt_parts::Reinstall &r) {
    if (k == "--format-esp")
        return r.format_esp = true;
    if (k != "--esp" && k != "--windows" && k != "--windows-type")
        return false;
    if (i + 1 >= argc)
        argument_missing(k);
    if (k == "--windows-type") {
        if (wt_parts::expected_type())
            argument_repeated(k);
        wt_parts::expect_type(argv[++i]);
        return true;
    }
    auto &path = k == "--esp" ? r.esp : r.windows;
    if (!path.empty())
        argument_repeated(k);
    path = argv[++i];
    return true;
}
static Options options(int argc, char **argv, int start) {
    if (start >= argc)
        argument_missing("SOURCE");
    Options o;
    wt_parts::Reinstall anew{{}, {}, false};
    std::string size;
    o.src = argv[start++];
    for (int i = start; i < argc; i++) {
        std::string k = argv[i];
        if (reinstall_option(k, argc, argv, i, anew))
            continue;
        if (k == "--data-only") {
            o.boot = false;
            continue;
        }
        if (k == "--overwrite-device") {
            o.overwrite_device = true;
            continue;
        }
        if (k == "--bootable") {
            o.bootable = true;
            continue;
        }
        if (k == "--dynamic") {
            o.dynamic = true;
            continue;
        }
        if (k != "--output" && k != "--format" && k != "--index" && k != "--size-mib" && k != "--sector-size")
            argument_unknown(k);
        if (i + 1 >= argc)
            argument_missing(k);
        std::string v = argv[++i];
        if (k == "--output")
            o.out = v;
        else if (k == "--format") {
            if (v != "raw" && v != "qcow2" && v != "vhdx" && v != "wim" && v != "esd" && v != "iso")
                argument_invalid(k, v, "qcow2, raw, vhdx, wim, esd, iso");
            o.format = v, o.format_given = true;
        } else if (k == "--index")
            o.index = unsigned(argument_number(k, v, 0, UINT32_MAX));
        else if (k == "--size-mib")
            size = v, o.mib_given = true;
        else {
            if (v != "512" && v != "4096")
                argument_invalid(k, v, "512, 4096");
            o.sector = v == "512" ? 512 : 4096, o.sector_given = true;
        }
    }
    if (o.dynamic && (o.format != "vhdx" || o.overwrite_device))
        argument_invalid("--format", o.overwrite_device ? "raw" : o.format, "vhdx, which --dynamic is for");
    if (o.mib_given)
        o.mib = unsigned(argument_number("--size-mib", size, 512, max_disk_mib(o.dynamic)));
    if (!anew.esp.empty() || !anew.windows.empty() || anew.format_esp || wt_parts::expected_type()) {
        for (const auto &[given, name] : {std::pair{!o.out.empty(), "--output"}, {o.format_given, "--format"}, {o.mib_given, "--size-mib"},
                                          {o.sector_given, "--sector-size"}, {o.overwrite_device, "--overwrite-device"},
                                          {o.bootable, "--bootable"}, {!o.boot, "--data-only"}})
            if (given)
                argument_unknown(name);
        if (anew.esp.empty())
            argument_missing("--esp");
        if (anew.windows.empty())
            argument_missing("--windows");
        wt_parts::name_pair(anew.esp, anew.windows, true, anew.format_esp);
        o.out = anew.windows;
        o.format = "raw";
    }
    return o;
}
static Bytes file_from_windows(const char *path, size_t limit = 64U << 20) {
    void *ptr = nullptr;
    size_t n = 0;
    if (wt_get_ntfs_file(path, &ptr, &n, limit) || !ptr)
        throw std::runtime_error(std::string("cannot read deployed ") + path);
    std::unique_ptr<void, decltype(&free)> mem(ptr, free);
    return Bytes((uint8_t *)ptr, (uint8_t *)ptr + n);
}
static Layout *ntfs_cached_layout = nullptr;
static Layout *ntfs_bcache_layout = nullptr;
static int flush_ntfs_cache_safe() {
    Layout *saved_target = target;
    bool saved_ro = readonly;
    if (ntfs_cached_layout) {
        target = ntfs_cached_layout;
        readonly = false;
        if (ntfs_bcache_layout != ntfs_cached_layout)
            wt_ntfs_bcache_invalidate(); // blocks of another disk
    }
    int rc = wt_ntfs_cache_flush();
    ntfs_cached_layout = nullptr;
    ntfs_bcache_layout = nullptr;
    target = saved_target;
    readonly = saved_ro;
    return rc;
}
struct TargetScope {
    Layout *old = target;
    bool was_readonly = readonly;
    TargetScope(Layout &layout, bool ro) {
        if (ntfs_cached_layout && ntfs_cached_layout != &layout)
            (void)flush_ntfs_cache_safe();
        if (ntfs_bcache_layout && ntfs_bcache_layout != &layout)
            wt_ntfs_bcache_invalidate();
        ntfs_cached_layout = &layout;
        ntfs_bcache_layout = &layout;
        target = &layout;
        readonly = ro;
    }
    ~TargetScope() {
        target = old;
        readonly = was_readonly;
        if (old && ntfs_bcache_layout && ntfs_bcache_layout != old) {
            wt_ntfs_bcache_invalidate();
            ntfs_bcache_layout = old;
        }
    }
};
struct NtfsCacheGuard {
    NtfsCacheGuard() { wt_ntfs_cache_begin(); }
    ~NtfsCacheGuard() {
        (void)flush_ntfs_cache_safe();
        wt_ntfs_cache_end();
    }
};
namespace {
using ReplayedHiveMap = std::map<
    std::string, std::pair<std::shared_ptr<const wt_spill::SpillBlob>, std::shared_ptr<const wt_spill::SpillBlob>>>;
bool config_hive_path(const std::string &path);
Bytes config_hive_file(const std::string &path, size_t limit, ReplayedHiveMap &replayed);
} // namespace
namespace wt_disk_ops {
void format_slice_fat32(Disk &disk, uint64_t start_bytes, uint64_t size_bytes, uint32_t sector_size,
                        const std::string &label) {
    // Scrub the reserved-sector area first so stale bytes on a previously-used partition
    // never linger in FSInfo or backup boot sectors (which triggers fsck_msdos errors).
    const size_t wipe_sz = static_cast<size_t>(std::min<uint64_t>(size_bytes, 65536ULL));
    if (wipe_sz > 0) {
        std::vector<uint8_t> zeros(wipe_sz, 0);
        disk.write(start_bytes, zeros.data(), zeros.size());
        wt_ntfs_bcache_invalidate();
    }
    Layout layout{{disk, start_bytes, size_bytes}, {disk, start_bytes, size_bytes}, {}, {}, {}, sector_size};
    TargetScope scope(layout, false);
    if (wt_format_fat() != 0)
        throw std::runtime_error("FAT32 format failed" + (failure.empty() ? "" : (": " + failure)));
    // Ensure FSInfo (and backup boot/FSInfo sectors if present) carry valid 0x55AA signatures.
    const uint32_t ss = sector_size >= 512 ? sector_size : 512;
    if (size_bytes >= uint64_t(ss) * 8ULL) {
        std::vector<uint8_t> bpb(ss, 0);
        disk.read(start_bytes, bpb.data(), ss);
        const uint16_t reserved = uint16_t(bpb[14]) | (uint16_t(bpb[15]) << 8);
        const uint16_t fsinfo_sec = uint16_t(bpb[48]) | (uint16_t(bpb[49]) << 8);
        const uint16_t backup_sec = uint16_t(bpb[50]) | (uint16_t(bpb[51]) << 8);
        const uint32_t fat16_secs = uint32_t(bpb[22]) | (uint32_t(bpb[23]) << 8);
        // FatFs has no clock here and gives every volume the same serial number, which is its UUID.
        uint32_t serial = 0;
        if (getrandom(&serial, sizeof serial, 0) == ssize_t(sizeof serial))
            std::memcpy(bpb.data() + (fat16_secs ? 39 : 67), &serial, sizeof serial);
        if (!label.empty()) {
            // FatFs is built without label support. A label is a boot sector field plus the
            // first entry of the root directory, which is still empty here.
            std::array<uint8_t, 32> entry{};
            std::fill_n(entry.begin(), 11, uint8_t(' '));
            for (size_t i = 0; i < std::min<size_t>(label.size(), 11); ++i)
                entry[i] = uint8_t(std::toupper(uint8_t(label[i])));
            entry[11] = 0x08; // volume label attribute
            entry[24] = 0x21; // 1980-01-01, the first valid date
            const uint32_t fat32_secs = uint32_t(bpb[36]) | (uint32_t(bpb[37]) << 8) | (uint32_t(bpb[38]) << 16) |
                                        (uint32_t(bpb[39]) << 24);
            // f_mkfs puts the FAT32 root directory in the first data cluster, where FAT12/16 keep theirs too.
            const uint64_t root = (reserved + uint64_t(bpb[16]) * (fat16_secs ? fat16_secs : fat32_secs)) * ss;
            if (root + entry.size() > size_bytes)
                throw std::runtime_error("FAT32 format failed: root directory outside the partition");
            std::copy_n(entry.begin(), 11, bpb.begin() + (fat16_secs ? 43 : 71));
            disk.write(start_bytes + root, entry.data(), entry.size());
        }
        disk.write(start_bytes, bpb.data(), ss);
        auto ensure_fsinfo = [&](uint16_t sec) {
            if (sec == 0 || sec >= reserved || uint64_t(sec + 1) * ss > size_bytes) return;
            std::vector<uint8_t> fsi(ss, 0);
            disk.read(start_bytes + uint64_t(sec) * ss, fsi.data(), ss);
            const bool lead_ok = fsi[0] == 0x52 && fsi[1] == 0x52 && fsi[2] == 0x61 && fsi[3] == 0x41;
            const bool struct_ok = fsi[484] == 0x72 && fsi[485] == 0x72 && fsi[486] == 0x41 && fsi[487] == 0x61;
            const bool trail_ok = fsi[508] == 0x00 && fsi[509] == 0x00 && fsi[510] == 0x55 && fsi[511] == 0xAA;
            // FatFs names cluster 2 as the next free one, which the root directory already uses.
            const bool stale_hint = !fat16_secs && fsi[492] == 2 && !fsi[493] && !fsi[494] && !fsi[495];
            if (stale_hint) fsi[492] = 3;
            if (!lead_ok || !struct_ok || !trail_ok || stale_hint) {
                if (!lead_ok || !struct_ok) {
                    std::fill(fsi.begin(), fsi.end(), 0);
                    fsi[0] = 0x52; fsi[1] = 0x52; fsi[2] = 0x61; fsi[3] = 0x41; // "RRaA"
                    fsi[484] = 0x72; fsi[485] = 0x72; fsi[486] = 0x41; fsi[487] = 0x61; // "rrAa"
                    fsi[488] = 0xFF; fsi[489] = 0xFF; fsi[490] = 0xFF; fsi[491] = 0xFF; // unknown free count
                    fsi[492] = 0xFF; fsi[493] = 0xFF; fsi[494] = 0xFF; fsi[495] = 0xFF; // unknown next free
                }
                fsi[508] = 0x00; fsi[509] = 0x00; fsi[510] = 0x55; fsi[511] = 0xAA;
                disk.write(start_bytes + uint64_t(sec) * ss, fsi.data(), ss);
            }
        };
        ensure_fsinfo(fsinfo_sec);
        if (backup_sec > 0 && backup_sec + 1 < reserved && uint64_t(backup_sec + 2) * ss <= size_bytes) {
            disk.write(start_bytes + uint64_t(backup_sec) * ss, bpb.data(), ss);
            if (fsinfo_sec == 1) ensure_fsinfo(uint16_t(backup_sec + 1));
        }
        // A FAT32 boot record is three sectors long and Windows signs each of them; without
        // the third, Android's fsck_msdos reports an invalid FSInfo block.
        if (!fat16_secs && fsinfo_sec == 1) {
            const std::array<uint8_t, 2> signature{0x55, 0xAA};
            for (const uint32_t sec : {2u, backup_sec + 2u})
                if ((sec == 2 || backup_sec > 2) && sec < reserved && uint64_t(sec + 1) * ss <= size_bytes)
                    disk.write(start_bytes + uint64_t(sec) * ss + 510, signature.data(), signature.size());
        }
    }
    disk.sync();
}
void format_slice_ntfs(Disk &disk, uint64_t start_bytes, uint64_t size_bytes, uint32_t sector_size,
                       const std::string &label) {
    Layout layout{{disk, start_bytes, size_bytes}, {disk, start_bytes, size_bytes}, {}, {}, {}, sector_size};
    TargetScope scope(layout, false);
    if (wt_format_ntfs(label.c_str()) != 0)
        throw std::runtime_error("NTFS format failed" + (failure.empty() ? "" : (": " + failure)));
    disk.sync();
}
// Free space a Windows system volume needs to stay usable. Windows 10 1903 and
// later keep "reserved storage" (about 7 GiB) that ordinary writes cannot use:
// with less than that free, every write fails as if the disk were full, and the
// user gets an empty desktop. 0 for a volume without Windows. Needs a target.
static int64_t windows_free_space_needed() {
    using ::config_hive_file;
    constexpr int64_t gib = 1LL << 30;
    const std::string hive = "/Windows/System32/config/SOFTWARE";
    if (wt_regular_file_state("/Windows/System32/config", "SOFTWARE") == 0)
        return 0;
    int64_t reserved = 0;
    try {
        ReplayedHiveMap replayed;
        const Bytes raw = config_hive_file(hive, 512U << 20, replayed);
        const HiveEdit software{std::span<const uint8_t>(raw)};
        const std::string key = "Microsoft\\Windows\\CurrentVersion\\ReserveManager";
        auto number = [&](const char *name) -> int64_t {
            const auto v = software.has_key(key) ? software.read(key, name) : std::nullopt;
            if (!v || (v->bytes.size() != 4 && v->bytes.size() != 8))
                return 0;
            uint64_t n = 0;
            std::memcpy(&n, v->bytes.data(), v->bytes.size());
            // Nothing plausible is larger; a damaged value must not overflow the sum.
            return static_cast<int64_t>(std::min<uint64_t>(n, 64ULL << 30));
        };
        if (number("ShippedWithReserves") != 0)
            reserved = number("BaseHardReserveSize") + number("BaseSoftReserveSize");
    } catch (const std::exception &e) {
        fprintf(stderr, "wintool: cannot read the reserved storage settings, assuming 8 GiB: %s\n", e.what());
        reserved = 8 * gib;
    }
    // Tried with Windows 11 26100, hard + soft = 6.5 GiB: 6.5 GiB free gives a
    // normal desktop, 2.3 GiB an empty one. Without a reserve, leave room for
    // the page file and logs.
    return std::max(reserved, 4 * gib);
}
NtfsResizeProbe probe_slice_ntfs(Disk &disk, uint64_t start_bytes, uint64_t size_bytes, uint32_t sector_size) {
    NtfsResizeProbe out;
    Layout layout{{disk, start_bytes, size_bytes}, {disk, start_bytes, size_bytes}, {}, {}, {}, sector_size};
    TargetScope scope(layout, true);
    int dirty = 0, hib = 0;
    char err[512] = {0};
    int rc = wt_ntfs_resize_info(&out.used_bytes, &out.min_bytes, &dirty, &hib, err, sizeof(err));
    if (rc == 0 && out.min_bytes >= 0)
        out.min_bytes += out.windows_free_bytes = windows_free_space_needed();
    out.ok = (rc == 0);
    out.is_dirty = (dirty != 0);
    out.is_hibernated = (hib != 0);
    out.error = err;
    return out;
}
bool slice_has(Disk &disk, uint64_t start_bytes, uint64_t size_bytes, uint32_t sector_size, bool fat, const char *path) {
    const Slice none{disk, 0, 0}, here{disk, start_bytes, size_bytes};
    Layout layout{fat ? here : none, fat ? none : here, {}, {}, {}, sector_size};
    TargetScope scope(layout, true);
    uint64_t bytes = 0;
    if (!(fat ? wt_fat_fs_pread(path, 0, 0, -1, &bytes) : wt_ntfs_fs_pread(path, 0, 0, -1, &bytes)) || errno == EISDIR)
        return true;
    if (errno == ENOENT || errno == ENOTDIR)
        return false;
    throw std::system_error(errno, std::generic_category(), opened_disk_path() + ": cannot read " + path);
}
NtfsDescription describe_slice_ntfs(Disk &disk, uint64_t start_bytes, uint64_t size_bytes, uint32_t sector_size) {
    Layout layout{{disk, start_bytes, size_bytes}, {disk, start_bytes, size_bytes}, {}, {}, {}, sector_size};
    TargetScope scope(layout, true);
    wt_ntfs_volume v{};
    if (wt_ntfs_describe(&v))
        throw std::system_error(errno, std::generic_category(), opened_disk_path() + ": cannot read the NTFS file system");
    NtfsDescription out;
    out.label = v.label;
    out.probe_failed = (v.state & WT_NTFS_UNKNOWN) != 0;
    out.hibernated = (v.state & WT_NTFS_HIBERNATED) != 0;
    out.journal_open = (v.state & WT_NTFS_JOURNAL_OPEN) != 0 ||
                       ((v.state & WT_NTFS_CACHED_LFS2) != 0 && !out.hibernated);
    if (const char *why = wt_ntfs_refused_write_reason(v.state))
        out.refused = why;
    out.needs_check = v.needs_check != 0;
    out.sector_size = v.sector_size;
    out.cluster_size = v.cluster_size;
    out.used_bytes = v.bytes - std::min(v.bytes, v.free_bytes);
    return out;
}
void label_slice_ntfs(Disk &disk, uint64_t start_bytes, uint64_t size_bytes, uint32_t sector_size, const std::string &label) {
    Layout layout{{disk, start_bytes, size_bytes}, {disk, start_bytes, size_bytes}, {}, {}, {}, sector_size};
    TargetScope scope(layout, false);
    if (wt_ntfs_set_label(label.c_str()))
        throw std::system_error(errno, std::generic_category(), opened_disk_path() + ": cannot set the NTFS label");
}
void resize_slice_ntfs(Disk &disk, uint64_t start_bytes, uint64_t layout_size_bytes, uint64_t target_size_bytes, uint32_t sector_size) {
    Layout layout{{disk, start_bytes, layout_size_bytes}, {disk, start_bytes, layout_size_bytes}, {}, {}, {}, sector_size};
    uint8_t boot[512];
    disk.read(start_bytes, boot, sizeof(boot));
    uint64_t sectors = 0;
    std::memcpy(&sectors, boot + 0x28, sizeof(sectors));
    const uint64_t bytes_per_sector = boot[11] | boot[12] << 8;
    if (target_size_bytes / std::max<uint64_t>(bytes_per_sector, 1) < sectors) {
        const auto probe = probe_slice_ntfs(disk, start_bytes, layout_size_bytes, sector_size);
        if (probe.ok && probe.min_bytes > 0 && target_size_bytes < static_cast<uint64_t>(probe.min_bytes))
            throw std::runtime_error("target size (" + std::to_string(target_size_bytes) +
                                     " bytes) is below the smallest safe size (" + std::to_string(probe.min_bytes) +
                                     " bytes)" + (probe.windows_free_bytes > 0
                                                      ? ": Windows needs free space for its reserved storage" : ""));
    }
    TargetScope scope(layout, false);
    char err[512] = {0};
    if (wt_ntfs_resize(target_size_bytes, err, sizeof(err)) != 0)
        throw std::runtime_error(err[0] ? std::string(err) : std::string("NTFS resize failed"));
    disk.sync();
}
bool update_reagent_xml_offset(Disk &disk, const std::string &work_dir, uint64_t ntfs_start, uint64_t ntfs_size,
                               uint32_t sector_size, uint64_t old_rec_offset, uint64_t new_rec_offset) {
    if (old_rec_offset == new_rec_offset || ntfs_size < 4096) return false;
    Layout l{{disk, 0, 0}, {disk, ntfs_start, ntfs_size}, {}, {}, {}, sector_size ? sector_size : 512u};
    TargetScope scope(l, false);
    void *raw = nullptr;
    size_t sz = 0;
    const char *kPath = "/Windows/System32/Recovery/ReAgent.xml";
    if (wt_get_ntfs_file(kPath, &raw, &sz, 1u << 20) != 0 || !raw || sz == 0) {
        free(raw);
        return false;
    }
    std::string xml(static_cast<const char *>(raw), sz);
    free(raw);

    const std::string old_dec = std::to_string(old_rec_offset);
    const std::string new_dec = std::to_string(new_rec_offset);
    bool changed = false;
    for (const std::string &q : {std::string("\""), std::string("'")}) {
        const std::string needle = "offset=" + q + old_dec + q;
        const std::string repl = "offset=" + q + new_dec + q;
        size_t pos = 0;
        while ((pos = xml.find(needle, pos)) != std::string::npos) {
            xml.replace(pos, needle.size(), repl);
            pos += repl.size();
            changed = true;
        }
    }
    if (!changed) return false;

    int tfd = -1;
    std::vector<std::string> dirs;
    if (!work_dir.empty()) dirs.push_back(work_dir);
    dirs.push_back("/data/local/tmp");
    dirs.push_back("/tmp");
    for (const auto &dir : dirs) {
        std::string tmpl = dir + "/.wt_reagent_XXXXXX";
        tfd = mkstemp(tmpl.data());
        if (tfd >= 0) {
            unlink(tmpl.c_str());
            break;
        }
    }
    if (tfd < 0) return false;
    size_t off = 0;
    while (off < xml.size()) {
        const ssize_t w = write(tfd, xml.data() + off, xml.size() - off);
        if (w <= 0) { close(tfd); return false; }
        off += static_cast<size_t>(w);
    }
    if (lseek(tfd, 0, SEEK_SET) != 0) { close(tfd); return false; }
    int overwritten = 0;
    uint64_t written = 0;
    const int rc = wt_ntfs_fs_put(kPath, tfd, 1, &overwritten, &written);
    close(tfd);
    if (rc != 0) return false;
    disk.sync();
    return true;
}
} // namespace wt_disk_ops
template <class F> static Bytes on_readonly_disk(int fd, F read) {
    auto disk = open_disk(fd);
    auto layout = read_layout(*disk);
    TargetScope scope(layout, true);
    return read();
}
Bytes read_disk_basis(int fd, const std::string &path) {
    if (path.empty() || path.front() != '/')
        throw std::runtime_error("expected absolute path inside Windows partition");
    // A hive with uncommitted transaction logs (.LOG1/.LOG2) is read recovered,
    // as ServicingDisk reads it: uup servicing-plan --disk reads the CBS state this way.
    return on_readonly_disk(fd, [&] {
        if (config_hive_path(path)) {
            ReplayedHiveMap replayed;
            return config_hive_file(path, psfx::max_file, replayed);
        }
        return file_from_windows(path.c_str(), psfx::max_file);
    });
}
extern "C" size_t wt_sxs_created(const char *const **names);
// The WinSxS directory names of the current target volume. Enumerating the
// whole store for every basis lookup dominated large packages; the listing is
// cached per volume and extended with the component directories created
// since (an extra name after a rolled-back transaction only fails to open).
// Lowercase name -> name as stored, so a lookup visits only one prefix.
using SxsListing = std::map<std::string, std::string>;
static std::string sxs_fold(std::string s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c = char(c - 'A' + 'a');
    return s;
}
static uint64_t sxs_generation = 0; // bumped whenever the listing is rebuilt
static const SxsListing &sxs_listing() {
    static struct {
        const Disk *disk = nullptr;
        uint64_t start = 0;
        std::array<uint8_t, 16> disk_id{}, os_id{};
        SxsListing names;
        size_t consumed = 0;
    } cache;
    const char *const *created = nullptr;
    const size_t count = wt_sxs_created(&created);
    const bool same = target && cache.disk == &target->windows.disk && cache.start == target->windows.start &&
                      cache.disk_id == target->disk_id && cache.os_id == target->os_id &&
                      count != size_t(-1) && count >= cache.consumed;
    if (!same) {
        SxsListing names;
        auto add = +[](const char *name, void *p) {
            static_cast<SxsListing *>(p)->emplace(sxs_fold(name), name);
            return 0;
        };
        if (wt_visit_entries("/Windows/WinSxS", 1, add, &names))
            throw std::runtime_error("cannot enumerate Windows component store");
        cache.disk = target ? &target->windows.disk : nullptr;
        cache.start = target ? target->windows.start : 0;
        if (target) {
            cache.disk_id = target->disk_id;
            cache.os_id = target->os_id;
        }
        cache.names = std::move(names);
        ++sxs_generation;
        cache.consumed = count == size_t(-1) ? 0 : count;
        if (count == size_t(-1))
            cache.disk = nullptr; // names were lost: enumerate again next time
        return cache.names;
    }
    for (; cache.consumed < count; ++cache.consumed)
        cache.names.emplace(sxs_fold(created[cache.consumed]), created[cache.consumed]);
    return cache.names;
}
struct StoreBasisQuery {
    std::string file;
    std::vector<std::string> matches;
};
static StoreBasisQuery collect_store_basis_matches(const std::string &label) {
    auto slash = label.find('/');
    auto identity = label.substr(0, slash), file = label.substr(slash + 3);
    auto tail = identity.rfind('_');
    auto lang = tail != std::string::npos ? identity.rfind('_', tail - 1) : tail;
    auto version = lang != std::string::npos ? identity.rfind('_', lang - 1) : lang;
    if (version == std::string::npos || !version || tail <= lang + 1 || lang <= version + 1 ||
        file.starts_with('/') || file.ends_with('/') || file.find(':') != file.npos)
        throw std::runtime_error("invalid component identity or relative path");
    for (const auto &part : fs::path(file))
        if (part == "." || part == "..")
            throw std::runtime_error("invalid component path");
    struct Search {
        std::string prefix, lang;
        std::vector<std::string> matches;
        std::exception_ptr error;
    };
    Search query{identity.substr(0, version + 1), identity.substr(lang + 1, tail - lang - 1), {}, {}};
    auto names = +[](const char *name, void *p) {
        auto &q = *static_cast<Search *>(p);
        try {
            std::string id(name);
            for (char &c : id)
                if (c >= 'A' && c <= 'Z')
                    c += 32;
            if (!id.starts_with(q.prefix))
                return 0;
            auto end = id.rfind('_'), start = id.find('_', q.prefix.size());
            if (start == id.npos || end <= start || id.substr(start + 1, end - start - 1) != q.lang)
                return 0;
            if (q.matches.size() >= 128)
                throw std::runtime_error("too many basis candidates");
            q.matches.emplace_back(name);
            return 0;
        } catch (...) {
            q.error = std::current_exception();
            return -1;
        }
    };
    // Only names that start with the identity prefix can match.
    const auto &listing = sxs_listing();
    const auto folded_prefix = sxs_fold(query.prefix);
    for (auto it = listing.lower_bound(folded_prefix); it != listing.end() && it->first.starts_with(folded_prefix); ++it)
        if (names(it->second.c_str(), &query))
            break;
    if (query.error)
        std::rethrow_exception(query.error);
    return {std::move(file), std::move(query.matches)};
}
static Bytes current_store_basis(const std::string &label, std::span<const uint8_t> hash) {
    auto query = collect_store_basis_matches(label);
    const auto &file = query.file;
    // Check newest component versions first (e.g. .1742 before .1 RTM) to avoid
    // reading & hashing stale RTM files on chained cumulative updates.
    std::reverse(query.matches.begin(), query.matches.end());
    size_t scanned = 0;
    // Store files are immutable once projected: remember their digests (per
    // listing generation) so a lookup skips candidates known not to match.
    static struct {
        uint64_t generation = UINT64_MAX;
        std::unordered_map<std::string, std::array<unsigned char, 32>> digests;
    } known;
    if (known.generation != sxs_generation) {
        known.digests.clear();
        known.generation = sxs_generation;
    }
    auto match = [&](const std::string &path, Bytes &result) {
        if (auto seen = known.digests.find(path); seen != known.digests.end() && !std::ranges::equal(hash, seen->second))
            return false;
        void *ptr = nullptr;
        size_t n = 0;
        if (wt_get_ntfs_file(path.c_str(), &ptr, &n, psfx::max_file)) {
            free(ptr);
            return false;
        }
        std::unique_ptr<void, decltype(&free)> mem(ptr, free);
        if (n > (512U << 20) - scanned)
            throw std::runtime_error("basis search exceeded byte limit");
        scanned += n;
        // A staged component keeps its files DCS-compressed; the basis is the
        // expanded file (hvsi-manager-shared 7920 SIPolicy.p7b for KB5143899).
        std::span<const uint8_t> bytes(static_cast<const uint8_t *>(ptr), n);
        Bytes expanded;
        if (psfx::is_dcs(bytes)) {
            expanded = psfx::unpack_dcs(bytes);
            bytes = expanded;
        }
        std::array<unsigned char, 32> d;
        unsigned len = 0;
        if (!EVP_Digest(bytes.data(), bytes.size(), d.data(), &len, EVP_sha256(), nullptr) || len != d.size())
            throw std::runtime_error("cannot hash WinSxS basis");
        known.digests[path] = d;
        if (!std::ranges::equal(hash, d))
            return false;
        result.assign(bytes.begin(), bytes.end());
        return true;
    };
    Bytes result;
    for (const auto &candidate : query.matches)
        if (match("/Windows/WinSxS/" + candidate + "/" + file, result))
            return result;
    // A forward patch may introduce a new filename using an older sibling
    // as its base. Match by digest inside the same component and subdirectory.
    for (const auto &candidate : query.matches) {
        auto parent = "/Windows/WinSxS/" + candidate + "/";
        auto slash = file.rfind('/');
        if (slash != file.npos)
            parent += file.substr(0, slash + 1);
        struct Siblings {
            std::vector<std::string> names;
            std::exception_ptr error;
        } siblings;
        auto collect = +[](const char *n, void *ctx) {
            auto &s = *static_cast<Siblings *>(ctx);
            try {
                if (s.names.size() >= 1024)
                    throw std::runtime_error("too many basis siblings");
                s.names.emplace_back(n);
                return 0;
            } catch (...) {
                s.error = std::current_exception();
                return -1;
            }
        };
        auto status =
            wt_visit_entries(parent.substr(0, parent.size() - 1).c_str(), 0, collect, &siblings);
        if (siblings.error)
            std::rethrow_exception(siblings.error);
        if (status)
            continue;
        for (const auto &n : siblings.names)
            if (n != file.substr(slash + 1) && match(parent + n, result))
                return result;
    }
    // A serviced image can retain the checkpoint only as an r/ sidecar,
    // even though the current projected file has a different digest.
    for (const auto &candidate : query.matches) {
        auto dir = "/Windows/WinSxS/" + candidate + "/";
        void *ptr = nullptr;
        size_t n = 0;
        if (wt_get_ntfs_file((dir + "r/" + file).c_str(), &ptr, &n, psfx::max_file + 65536)) {
            free(ptr);
            continue;
        }
        std::unique_ptr<void, decltype(&free)> mem(ptr, free);
        if (n > (512U << 20) - scanned)
            throw std::runtime_error("reverse basis search exceeded byte limit");
        scanned += n;
        std::span<const uint8_t> rev(static_cast<const uint8_t *>(ptr), n);
        if (psfx::reverse_matches(rev, hash)) {
            // A staged component keeps the file DCS-compressed; the reverse delta
            // applies to its expanded bytes (c..r-manager.resources 4202 zh-cn
            // cmdiag.exe.mui, needed by KB5143899).
            auto installed = file_from_windows((dir + file).c_str(), psfx::max_file);
            if (psfx::is_dcs(installed))
                installed = psfx::unpack_dcs(installed);
            return psfx::restore_reverse(installed, rev);
        }
    }
    std::string wanted;
    for (auto b : hash) {
        char x[3];
        std::snprintf(x, sizeof x, "%02x", b);
        wanted += x;
    }
    throw std::runtime_error("matching basis SHA-256 " + wanted + " not found in WinSxS: " + label);
}
Bytes find_store_basis(int fd, const std::string &label, std::span<const uint8_t> hash) {
    return on_readonly_disk(fd, [&] { return current_store_basis(label, hash); });
}
namespace {
class ChangedSectors final : public Disk {
    Disk &base;
    static constexpr size_t page = 4096;

  public:
    std::map<uint64_t, std::array<uint8_t, page>> dirty;
    wt_spill::HeldMemory held;
    explicit ChangedSectors(Disk &d) : Disk(d.size), base(d) {
        logical_sector = d.logical_sector;
        esp_start = d.esp_start, windows_start = d.windows_start;
    }
    void read(uint64_t pos, void *p, size_t n) override {
        range(pos, n, size);
        auto data = static_cast<uint8_t *>(p);
        while (n) {
            auto i = pos / page, off = pos % page, run = std::min(n, page - off);
            auto it = dirty.find(i);
            if (it == dirty.end())
                base.read(pos, data, run);
            else
                memcpy(data, it->second.data() + off, run);
            pos += run;
            data += run;
            n -= run;
        }
    }
    void write(uint64_t pos, const void *p, size_t n) override {
        range(pos, n, size);
        auto data = static_cast<const uint8_t *>(p);
        while (n) {
            auto i = pos / page, off = pos % page, run = std::min(n, page - off);
            // A language pack (ja-JP: 241 MB of files, its MFLs' WMI repository
            // and every hive rewritten) changes more than 256 MiB.
            if (dirty.size() >= 262144 && !dirty.contains(i))
                throw std::runtime_error("file projection exceeds 1 GiB trial budget");
            auto [it, created] = dirty.try_emplace(i);
            if (created) {
                held.add(page);
                // A block device need not end on a 4 KiB boundary.
                if (run != page)
                    base.read(i * page, it->second.data(), std::min<uint64_t>(page, size - i * page));
            }
            memcpy(it->second.data() + off, data, run);
            pos += run;
            data += run;
            n -= run;
        }
    }
    void sync() override {}
};
} // namespace
struct ServicingDisk::Impl {
    WmiBaseline *wmi_baseline = nullptr;
    HiveCache *hives = nullptr;
    TaskBaseline *task_baseline = nullptr;
    bool provision_new_esp=false;
    bool fast_build = false;
    bool boot_files = false;
    std::set<std::string> efi_files;

    std::optional<CsiPaths> paths;
    std::unique_ptr<Disk> base;
    std::unique_ptr<ChangedSectors> overlay;
    Layout layout;
    std::map<std::array<uint8_t, 32>, std::string> staged;
    std::unique_ptr<CatalogDatabase> trust;
    std::shared_ptr<const wt_spill::SpillBlob> db_before_blob;
    Bytes map_before;
    struct PendingCatalog {
        std::string file;
        uint64_t created = 0;
        uint64_t modified = 0;
    };
    std::vector<PendingCatalog> pending_catalogs;
    std::vector<std::vector<wmi::MofSource>> deferred_retained_mofs;
    std::map<std::string, std::pair<uint64_t, uint64_t>> catalogs;
    // Catalogs whose registration was verified, with the SHA-256 checked: a
    // package verifies its catalog once per signed file otherwise.
    std::map<std::string, std::string> verified_catalogs;
    CatalogBindings bindings;
    // MumX containers in \Windows\servicing\MumX by stored package name, loaded
    // on first use, and the package catalogs only a container holds.
    std::vector<std::pair<std::string, std::shared_ptr<const MumxCollection>>> mumx;
    bool mumx_loaded = false;
    std::set<std::string> container_catalogs;
    // Hives recovered from their transaction logs, by lowercase path: the
    // dirty bytes on disk and the recovered hive read in their place.
    ReplayedHiveMap replayed;
    explicit Impl(int fd)
        : base(open_disk(fd)), overlay(std::make_unique<ChangedSectors>(*base)),
          layout(read_layout(*overlay)) {}
    explicit Impl(const Layout &candidate) : layout(candidate) {}
};
ServicingDisk::ServicingDisk(int fd) : impl(std::make_unique<Impl>(fd)) {}
ServicingDisk::ServicingDisk(const Layout &candidate,bool provision_new_esp) : impl(std::make_unique<Impl>(candidate)) {
    impl->provision_new_esp = provision_new_esp;
    impl->fast_build = true;
}
bool ServicingDisk::fast_build() const noexcept {
    return impl->fast_build;
}
ServicingDisk::~ServicingDisk() {
    if (impl && ntfs_cached_layout == &impl->layout)
        (void)flush_ntfs_cache_safe();
    else if (impl && ntfs_bcache_layout == &impl->layout) {
        wt_ntfs_bcache_invalidate();
        ntfs_bcache_layout = nullptr;
    }
}
ServicingDisk::NtfsCacheScope::NtfsCacheScope() {
    wt_ntfs_cache_begin();
}
ServicingDisk::NtfsCacheScope::~NtfsCacheScope() {
    (void)flush_ntfs_cache_safe();
    wt_ntfs_cache_end();
}
void ServicingDisk::NtfsCacheScope::flush() {
    if (flush_ntfs_cache_safe())
        throw std::runtime_error("failed to flush NTFS volume after servicing");
}
std::string ServicingDisk::destination(const std::string &raw, const std::string &arch) const {
    if (!impl->paths) {
        // A live SOFTWARE hive (install_checkpoint) is read in place, not
        // serialized and parsed again after every committed transaction.
        if (impl->hives && impl->hives->live_edits) {
            auto live = const_cast<ServicingDisk *>(this)->live_hive("SOFTWARE");
            if (live)
                impl->paths = CsiPaths::installed(*live);
        }
        if (!impl->paths)
            impl->paths = CsiPaths::installed(HiveEdit(hive("SOFTWARE")));
    }
    return impl->paths->destination(raw, arch);
}
size_t ServicingDisk::changed_bytes() const {
    if (!impl->overlay)
        throw std::logic_error("changed sector count requires a verification overlay");
    if (ntfs_cached_layout == &impl->layout && flush_ntfs_cache_safe())
        throw std::runtime_error("failed to flush NTFS volume before measuring changed sectors");
    return impl->overlay->dirty.size() * 4096;
}
Bytes ServicingDisk::basis(const std::string &label, std::span<const uint8_t> hash) const {
    TargetScope scope(impl->layout, true);
    if (hash.size() == 32) {
        std::array<uint8_t, 32> key;
        std::copy_n(hash.begin(), 32, key.begin());
        auto found = impl->staged.find(key);
        if (found != impl->staged.end())
            return file_from_windows(found->second.c_str(), psfx::max_file);
    }
    return current_store_basis(label, hash);
}
std::optional<Bytes> ServicingDisk::first_store_basis(const std::string &label) const {
    TargetScope scope(impl->layout, true);
    auto query = collect_store_basis_matches(label);
    for (const auto &candidate : query.matches) {
        auto path = "/Windows/WinSxS/" + candidate + "/" + query.file;
        void *ptr = nullptr;
        size_t n = 0;
        if (wt_get_ntfs_file(path.c_str(), &ptr, &n, psfx::max_file)) {
            free(ptr);
            continue;
        }
        std::unique_ptr<void, decltype(&free)> mem(ptr, free);
        std::span<const uint8_t> bytes(static_cast<const uint8_t *>(ptr), n);
        if (psfx::is_dcs(bytes))
            return psfx::unpack_dcs(bytes);
        return Bytes(bytes.begin(), bytes.end());
    }
    return std::nullopt;
}
bool ServicingDisk::visit_store_bases(const std::string &label,
                                      const std::function<bool(Bytes &&)> &try_basis) const {
    TargetScope scope(impl->layout, true);
    auto query = collect_store_basis_matches(label);
    const auto &file = query.file;
    size_t scanned = 0;
    auto read_candidate = [&](const std::string &path, Bytes &out) -> bool {
        void *ptr = nullptr;
        size_t n = 0;
        if (wt_get_ntfs_file(path.c_str(), &ptr, &n, psfx::max_file)) {
            free(ptr);
            return false;
        }
        std::unique_ptr<void, decltype(&free)> mem(ptr, free);
        if (n > (512U << 20) - scanned)
            throw std::runtime_error("basis search exceeded byte limit");
        scanned += n;
        std::span<const uint8_t> bytes(static_cast<const uint8_t *>(ptr), n);
        if (psfx::is_dcs(bytes))
            out = psfx::unpack_dcs(bytes);
        else
            out.assign(bytes.begin(), bytes.end());
        return true;
    };
    for (const auto &candidate : query.matches) {
        Bytes bytes;
        if (read_candidate("/Windows/WinSxS/" + candidate + "/" + file, bytes) &&
            try_basis(std::move(bytes)))
            return true;
    }
    for (const auto &candidate : query.matches) {
        auto parent = "/Windows/WinSxS/" + candidate + "/";
        auto slash = file.rfind('/');
        if (slash != file.npos)
            parent += file.substr(0, slash + 1);
        struct Siblings {
            std::vector<std::string> names;
            std::exception_ptr error;
        } siblings;
        auto collect = +[](const char *n, void *ctx) {
            auto &s = *static_cast<Siblings *>(ctx);
            try {
                if (s.names.size() >= 1024)
                    throw std::runtime_error("too many basis siblings");
                s.names.emplace_back(n);
                return 0;
            } catch (...) {
                s.error = std::current_exception();
                return -1;
            }
        };
        auto status =
            wt_visit_entries(parent.substr(0, parent.size() - 1).c_str(), 0, collect, &siblings);
        if (siblings.error)
            std::rethrow_exception(siblings.error);
        if (status)
            continue;
        const auto leaf = slash == file.npos ? file : file.substr(slash + 1);
        for (const auto &n : siblings.names) {
            Bytes bytes;
            if (n != leaf && read_candidate(parent + n, bytes) && try_basis(std::move(bytes)))
                return true;
        }
    }
    for (const auto &candidate : query.matches) {
        auto dir = "/Windows/WinSxS/" + candidate + "/";
        void *ptr = nullptr;
        size_t n = 0;
        if (wt_get_ntfs_file((dir + "r/" + file).c_str(), &ptr, &n, psfx::max_file + 65536)) {
            free(ptr);
            continue;
        }
        std::unique_ptr<void, decltype(&free)> mem(ptr, free);
        if (n > (512U << 20) - scanned)
            throw std::runtime_error("reverse basis search exceeded byte limit");
        scanned += n;
        std::span<const uint8_t> rev(static_cast<const uint8_t *>(ptr), n);
        try {
            auto installed = file_from_windows((dir + file).c_str(), psfx::max_file);
            if (psfx::is_dcs(installed))
                installed = psfx::unpack_dcs(installed);
            auto recovered = psfx::restore_reverse(installed, rev);
            if (try_basis(std::move(recovered)))
                return true;
        } catch (const std::exception &) {
            continue;
        }
    }
    return false;
}
// Only the architecture subdirectory named in a dual-mode driver manifest
// can enter this path. Keep ordinary WinSxS member APIs leaf-only otherwise.
static std::pair<std::string, std::string> store_member(const std::string &component,
                                                        const std::string &member) {
    auto sep = member.find('\\');
    if (sep == member.npos)
        return {"", member};
    auto dir = member.substr(0, sep), leaf = member.substr(sep + 1);
    // Printable ASCII an NTFS name may hold, spaces inside included (Edge-WebView
    // 10248: "Trust Protection Lists\manifest.json").
    auto plain = [](const std::string &s) {
        return !s.empty() && s.size() <= 255 && !s.ends_with('.') && !s.ends_with(' ') && !s.starts_with(' ') &&
               s != "." && s != ".." && std::ranges::all_of(s, [](char c) {
                   return c >= 0x20 && c < 0x7f && !std::strchr("<>:\"/\\|?*", c);
               });
    };
    // A system app keeps its package tree in the store (UserExperience-Core:
    // "Core\AdaptiveCards.ObjectModel.Uwp.dll", "Core\Assets\x.png").
    if (!component.starts_with("arm64_dual_") && component.size() <= 255 &&
        component.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789._-") == component.npos) {
        std::string sub;
        size_t pos = 0;
        unsigned depth = 0;
        for (auto next = member.find('\\'); next != member.npos; next = member.find('\\', pos)) {
            auto part = member.substr(pos, next - pos);
            // A manifest naming its file "$(build.nttree)\x.dll" (Application-
            // TargetedFeatureDatabase): CSI keeps that literal directory in the
            // store, as the 26100.1742 reference image shows.
            if ((!plain(part) && part != "$(build.nttree)") || ++depth > 8)
                throw std::runtime_error("unsupported nested store member: " + member);
            sub += "/" + part;
            pos = next + 1;
        }
        auto tail = member.substr(pos);
        if (!plain(tail))
            throw std::runtime_error("unsupported nested store member: " + member);
        return {sub, tail};
    }
    std::string arch = dir;
    for (char &c : arch)
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
    if (arch != "arm64" || component.size() > 255 || !component.starts_with("arm64_dual_") ||
        component.find(".inf_31bf3856ad364e35_") == component.npos ||
        component.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789._-") != component.npos ||
        leaf.empty() || leaf.size() > 255 || leaf.ends_with('.') ||
        leaf.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") !=
            leaf.npos)
        throw std::runtime_error("unsupported nested driver member: " + member);
    return {"/" + arch, leaf};
}
bool ServicingDisk::file_attributes(const std::string &component, const std::string &member,
                                    uint32_t flags, bool newly_created) {
    auto [subdir, leaf] = store_member(component, member);
    auto safe = [](const std::string &s) {
        return !s.empty() && s.size() <= 255 && !s.ends_with('.') && !s.ends_with(' ') &&
               s.find_first_of("/\\:*?\"<>|") == s.npos &&
               std::none_of(s.begin(), s.end(), [](unsigned char ch) { return ch < 32; });
    };
    if (!flags || (flags & ~7U) || !safe(component) || !safe(leaf))
        throw std::runtime_error("invalid DOS attributes or CSI file path");
    const auto dir = "/Windows/WinSxS/" + component + subdir, path = dir + "/" + leaf;
    TargetScope scope(impl->layout, true);
    const int state = wt_regular_file_state(dir.c_str(), leaf.c_str());
    if (!newly_created && state == 0)
        return false;
    if (state != 1)
        throw std::runtime_error("cannot inspect versioned file: " + path);
    uint32_t before = 0;
    if (wt_csi_file_attributes(path.c_str(), &before, 0))
        throw std::runtime_error("cannot read attributes of versioned file: " + path);
    if (newly_created && (before & 7U) != flags) {
        readonly = false;
        if (wt_csi_file_attributes(path.c_str(), &flags, 1))
            throw std::runtime_error("cannot set attributes of new versioned file: " + path);
        readonly = true;
    }
    uint32_t actual = 0;
    if (wt_csi_file_attributes(path.c_str(), &actual, 0) || actual != ((before & ~7U) | flags))
        throw std::runtime_error("versioned file attributes differ: " + path);
    return true;
}
bool ServicingDisk::driver_projection(const std::string &component, const std::string &member,
                                      const std::string &repository, const std::string &live) const {
    const auto [subdir, leaf] = store_member(component, member);
    if (subdir.empty())
        throw std::runtime_error("expected a nested driver member");
    // arm64_dual_<inf> projects into System32 and spool\drivers\arm64\3; an
    // x86_dual_<inf> staged for x86 clients uses the x86 mappings of the same
    // destinations (spool\drivers\w32x86\3). amd64_dual_<inf> uses
    // spool\drivers\x64\3 (x64 8037 ntprint.inf: its Amd64\ members link WinSxS
    // and the repository alone, before and after DISM installs KB5143899).
    const bool x86 = component.starts_with("x86_dual_"), amd64 = component.starts_with("amd64_dual_"),
               arm = component.starts_with("arm_dual_");
    const std::string arch = x86 ? "x86" : amd64 ? "amd64" : arm ? "arm" : "arm64";
    const std::string dual = arch + "_dual_";
    if (!component.starts_with(dual) || component.find(".inf_31bf3856ad364e35_") == component.npos)
        throw std::runtime_error("invalid nested driver projection");
    const auto inf_end = component.find(".inf_31bf3856ad364e35_") + 4;
    const auto prefix = component.substr(dual.size(), inf_end - dual.size()) + "_" + arch + "_";
    const auto system32 = destination("$(runtime.system32)\\", arch),
               spool = destination(std::string("$(runtime.system32)\\spool\\drivers\\") +
                                       (x86 ? "w32x86" : amd64 ? "x64" : arm ? "arm" : "arm64") + "\\3\\",
                                   arch);
    if (!repository.starts_with(prefix) || repository.size() != prefix.size() + 16 ||
        repository.find_first_not_of("0123456789abcdef", prefix.size()) != repository.npos ||
        (live != system32 && live != spool))
        throw std::runtime_error("invalid nested driver projection");
    const auto store = "/Windows/WinSxS/" + component + subdir;
    const auto repo = "/Windows/System32/DriverStore/FileRepository/" + repository + subdir;
    TargetScope scope(impl->layout, true);
    if (wt_same_ntfs_inode((store + "/" + leaf).c_str(), (repo + "/" + leaf).c_str()))
        throw std::runtime_error("missing versioned DriverStore hardlink: " + member);
    int flat = wt_regular_file_state(live.c_str(), leaf.c_str());
    if (flat < 0 || wt_regular_file_state((live + subdir).c_str(), leaf.c_str()) != 0 ||
        (flat && wt_same_ntfs_inode((store + "/" + leaf).c_str(), (live + "/" + leaf).c_str())))
        throw std::runtime_error("unresolved live printer projection: " + leaf);
    return flat != 0;
}
void ServicingDisk::delta_resource(const std::string &component, const std::string &member, char kind,
                                   std::span<const uint8_t> data) {
    const auto [subdir, file] = store_member(component, member);
    if ((kind != 'r' && kind != 'n') || component.empty() || file.empty() || component.size() > 255 ||
        file.size() > 255 || component.find_first_of("/\\:*?\"<>|") != component.npos ||
        file.find_first_of("/\\:*?\"<>|") != file.npos || component.ends_with('.') ||
        file.ends_with('.') || file.ends_with(' '))
        throw std::runtime_error("invalid WinSxS delta path");
    auto dir = "/Windows/WinSxS/" + component + "/" + kind + subdir;
    TargetScope scope(impl->layout, false);
    // A component the store already holds keeps its own reverse delta: DISM
    // leaves amd64_microsoft-windows-http.resources 7705 zh-cn r\http.sys.mui
    // (1313 bytes, from 26200.8037) untouched when KB5143899's Basic-Http-Minio
    // 8117 language package projects that component again. Ours (1410 bytes) is
    // another encoding; both must recover the same basis from the stored file.
    if (wt_store_metadata(dir.c_str(), file.c_str(), data.data(), data.size(), 1, nullptr, 0)) {
        const int saved_err = errno;
        if (kind == 'r' && saved_err == EEXIST) {
            void *ptr = nullptr;
            size_t n = 0;
            if (!wt_get_ntfs_file((dir + "/" + file).c_str(), &ptr, &n, psfx::max_file + 65536)) {
                std::unique_ptr<void, decltype(&free)> mem(ptr, free);
                std::span<const uint8_t> existing(static_cast<const uint8_t *>(ptr), n);
                if (std::ranges::equal(existing, data))
                    return;
                auto installed =
                    file_from_windows(("/Windows/WinSxS/" + component + subdir + "/" + file).c_str(), psfx::max_file);
                if (psfx::is_dcs(installed))
                    installed = psfx::unpack_dcs(installed);
                if (psfx::restore_reverse(installed, existing) != psfx::restore_reverse(installed, data))
                    throw std::runtime_error("stored reverse delta recovers another basis: " + dir + "/" + file);
                return;
            }
        }
        throw std::system_error(saved_err, std::generic_category(),
                                "write verified WinSxS delta " + dir + "/" + file + " (" +
                                    std::to_string(data.size()) + " bytes)");
    }
    readonly = true;
    if (!impl->fast_build && wt_verify_ntfs_file_mem((dir + "/" + file).c_str(), data.data(), data.size()))
        throw std::runtime_error("WinSxS delta NTFS readback failed");
}
void ServicingDisk::delta_resource_blob(const std::string &component, const std::string &member, char kind,
                                        const wt_spill::SpillBlob &blob) {
    const auto [subdir, file] = store_member(component, member);
    if ((kind != 'r' && kind != 'n') || component.empty() || file.empty() || component.size() > 255 ||
        file.size() > 255 || component.find_first_of("/\\:*?\"<>|") != component.npos ||
        file.find_first_of("/\\:*?\"<>|") != file.npos || component.ends_with('.') ||
        file.ends_with('.') || file.ends_with(' '))
        throw std::runtime_error("invalid WinSxS delta path");
    auto dir = "/Windows/WinSxS/" + component + "/" + kind + subdir;
    TargetScope scope(impl->layout, false);
    auto *bctx = const_cast<wt_spill::SpillBlob *>(&blob);
    if (kind == 'r' && !wt_verify_ntfs_file_cb((dir + "/" + file).c_str(), wt_spill::SpillBlob::read_cb, bctx, blob.size()))
        return;
    if (wt_store_metadata_cb_sec(dir.c_str(), file.c_str(), wt_spill::SpillBlob::read_cb, bctx, blob.size(), 1, nullptr, 0))
        throw std::system_error(errno, std::generic_category(),
                                "write verified WinSxS delta " + dir + "/" + file + " (" +
                                    std::to_string(blob.size()) + " bytes)");
    readonly = true;
    if (!impl->fast_build && wt_verify_ntfs_file_cb((dir + "/" + file).c_str(), wt_spill::SpillBlob::read_cb, bctx, blob.size()))
        throw std::runtime_error("WinSxS delta NTFS readback failed");
}
void ServicingDisk::versioned_file(const std::string &component, const std::string &member,
                                   std::span<const uint8_t> data, std::span<const uint8_t> security) {
    auto leaf = [](const std::string &name) {
        return !name.empty() && name.size() <= 255 && !name.ends_with('.') && !name.ends_with(' ') &&
               name.find_first_of("/\\:*?\"<>|") == name.npos &&
               std::all_of(name.begin(), name.end(), [](unsigned char c) { return c >= 32 && c < 127; });
    };
    // A staged nested member keeps its package tree in the store
    // (UserExperience-AIX 9457: Assets\...), as projected members do.
    const auto [subdir, file] = store_member(component, member);
    if (!leaf(component) || !leaf(file))
        throw std::runtime_error("invalid versioned component file");
    auto dir = "/Windows/WinSxS/" + component + subdir;
    TargetScope scope(impl->layout, false);
    if (wt_store_metadata(dir.c_str(), file.c_str(), data.data(), data.size(), 1, security.data(), security.size()))
        throw std::system_error(errno, std::generic_category(),
                                "store versioned component file: " + file);
    readonly = true;
    if (!impl->fast_build) {
        if (!security.empty()) {
            std::vector<uint8_t> stored(65536);
            int n = wt_file_descriptor((dir + "/" + file).c_str(), stored.data(), stored.size());
            if (n <= 0 || !same_file_security(std::span(stored).first(n), security))
                throw std::runtime_error("versioned component security readback mismatch: " + file);
        }
        if (wt_verify_ntfs_file_mem((dir + "/" + file).c_str(), data.data(), data.size()))
            throw std::runtime_error("versioned component file readback mismatch: " + file);
    }
}
void ServicingDisk::versioned_file_blob(const std::string &component, const std::string &member,
                                        const wt_spill::SpillBlob &blob, std::span<const uint8_t> security) {
    auto leaf = [](const std::string &name) {
        return !name.empty() && name.size() <= 255 && !name.ends_with('.') && !name.ends_with(' ') &&
               name.find_first_of("/\\:*?\"<>|") == name.npos &&
               std::all_of(name.begin(), name.end(), [](unsigned char c) { return c >= 32 && c < 127; });
    };
    const auto [subdir, file] = store_member(component, member);
    if (!leaf(component) || !leaf(file))
        throw std::runtime_error("invalid versioned component file");
    auto dir = "/Windows/WinSxS/" + component + subdir;
    TargetScope scope(impl->layout, false);
    auto *bctx = const_cast<wt_spill::SpillBlob *>(&blob);
    if (wt_store_metadata_cb_sec(dir.c_str(), file.c_str(), wt_spill::SpillBlob::read_cb, bctx, blob.size(), 1,
                                 security.data(), security.size()))
        throw std::system_error(errno, std::generic_category(),
                                "store versioned component file: " + file);
    readonly = true;
    if (!impl->fast_build) {
        if (!security.empty()) {
            std::vector<uint8_t> stored(65536);
            int n = wt_file_descriptor((dir + "/" + file).c_str(), stored.data(), stored.size());
            if (n <= 0 || !same_file_security(std::span(stored).first(n), security))
                throw std::runtime_error("versioned component security readback mismatch: " + file);
        }
        if (wt_verify_ntfs_file_cb((dir + "/" + file).c_str(), wt_spill::SpillBlob::read_cb, bctx, blob.size()))
            throw std::runtime_error("versioned component file readback mismatch: " + file);
    }
}
void ServicingDisk::check_recovery_stream(const std::string &component, const std::string &file,
                                          size_t size) const {
    const auto path = "/Windows/WinSxS/" + component + "/" + file;
    TargetScope scope(impl->layout, true);
    if (wt_check_recovery_stream(path.c_str(), size))
        throw std::system_error(errno, std::generic_category(), "unsupported recovery store: " + path);
}
void ServicingDisk::project_efi_transport(const std::string &component, const std::string &file,
                                          std::span<const uint8_t> previous,
                                          std::span<const uint8_t> image) {
    auto simple = [](const std::string &s) {
        return !s.empty() && s.size() <= 255 &&
               s.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_.-") == s.npos && s != "." &&
               s != "..";
    };
    if (!simple(component) || !simple(file) || !file.starts_with("kd") || !file.ends_with(".dll") ||
        previous.empty() || image.empty() || previous.size() > (16U << 20) || image.size() > (16U << 20))
        throw std::runtime_error("invalid native EFI transport projection");
    auto source = "/Windows/WinSxS/" + component + "/" + file, target = "/Windows/Boot/EFI/" + file;
    {
        TargetScope scope(impl->layout, true);
        if (wt_same_ntfs_inode(source.c_str(), target.c_str()) ||
            !std::ranges::equal(file_from_windows(target.c_str(), 16U << 20), image))
            throw std::runtime_error("EFI transport does not match its signed NTFS projection: " + file);
    }
    if (!impl->provision_new_esp) {
        TargetScope scope(impl->layout, false);
        auto rc = wt_fat_refresh_transport(file.c_str(), previous.data(), previous.size(), image.data(),
                                           image.size());
        // FR_NO_PATH: the ESP has no EFI\Microsoft\Boot (x64 8037's applied
        // image: an empty FAT partition, never given a boot environment), so
        // there is no copy to refresh.
        if (rc && rc != 5)
            throw std::runtime_error("cannot refresh verified EFI transport " + file + " (FatFs " +
                                     std::to_string(rc) + ")");
    }
    impl->efi_files.insert(file);
}
const std::set<std::string> &ServicingDisk::efi_transports() const {
    return impl->efi_files;
}
void ServicingDisk::verify_efi_transports(const std::set<std::string> &files) const {
    if (files.empty())
        return;
    TargetScope scope(impl->layout, true);
    if (wt_fat_open())
        throw std::runtime_error("cannot reopen EFI transport store");
    try {
        for (const auto &file : files) {
            auto bytes = file_from_windows(("/Windows/Boot/EFI/" + file).c_str(), 16U << 20);
            void *raw = nullptr;
            size_t size = 0;
            int rc = wt_fat_get(("EFI/Microsoft/Boot/" + file).c_str(), &raw, &size, 16U << 20);
            std::unique_ptr<void, decltype(&free)> hold(raw, free);
            if (rc || size != bytes.size() || !size || memcmp(raw, bytes.data(), size))
                throw std::runtime_error("reopened EFI transport differs from Windows: " + file);
        }
    } catch (...) {
        wt_fat_close();
        throw;
    }
    if (wt_fat_close())
        throw std::runtime_error("cannot close EFI transport store");
}
bool ServicingDisk::has_pending_servicing_xml() const {
    TargetScope scope(impl->layout, true);
    int state = wt_pending_servicing_xml();
    if (state < 0)
        throw std::runtime_error("cannot inspect WinSxS pending.xml on the offline disk");
    return state != 0;
}
bool ServicingDisk::empty_system_mui_cache() const {
    TargetScope scope(impl->layout,true);
    unsigned count=0;
    auto only_merged=[](const char *name,int dir,void *p) {
        return dir && std::string_view(name)=="_merged" && ++*static_cast<unsigned*>(p)==1 ? 0 : -1;
    };
    auto reject=[](const char *,int,void *){return -1;};
    return !wt_visit_boot_dir("/Windows/rescache",only_merged,&count) && count==1 &&
           !wt_visit_boot_dir("/Windows/rescache/_merged",reject,nullptr);
}
std::vector<std::string> ServicingDisk::list_files(const std::string &dir, bool directories, bool include_wof) const {
    if (!dir.starts_with("/Windows/") || dir.find_first_of(":\\") != dir.npos)
        throw std::runtime_error("invalid offline Windows directory");
    for (const auto &part : fs::path(dir))
        if (part == "." || part == "..")
            throw std::runtime_error("invalid offline Windows path");
    TargetScope scope(impl->layout, true);
    std::vector<std::string> names;
    auto collect = [](const char *name, void *p) {
        auto &out = *static_cast<std::vector<std::string> *>(p);
        if (out.size() >= (1U << 20))
            return -1;
        out.emplace_back(name);
        return 0;
    };
    if (wt_visit_entries_wof(dir.c_str(), directories ? 1 : 0, include_wof ? 1 : 0, collect, &names))
        throw std::runtime_error("cannot list offline directory " + dir);
    return names;
}
std::vector<ServicingDisk::TreeFile> ServicingDisk::walk_files(const std::string &dir) const {
    if (!dir.starts_with("/Windows/") || dir.find_first_of(":\\") != dir.npos)
        throw std::runtime_error("invalid offline Windows directory");
    for (const auto &part : fs::path(dir))
        if (part == "." || part == "..")
            throw std::runtime_error("invalid offline Windows path");
    TargetScope scope(impl->layout, true);
    std::vector<TreeFile> files;
    auto collect = [](const char *rel, uint64_t id, unsigned links, uint64_t size, void *p) {
        auto &out = *static_cast<std::vector<TreeFile> *>(p);
        if (out.size() >= (1U << 22))
            return -1;
        out.push_back({rel, id, links, size});
        return 0;
    };
    if (wt_walk_files(dir.c_str(), collect, &files))
        throw std::system_error(errno, std::generic_category(), "cannot walk offline directory " + dir);
    return files;
}
bool ServicingDisk::has_directory(const std::string &dir) const {
    TargetScope scope(impl->layout, true);
    errno = 0;
    if (!wt_check_csi_dir(dir.c_str(), false, false))
        return true;
    if (errno == ENOENT || errno == ENOTDIR)
        return false;
    throw std::system_error(errno ? errno : EIO, std::generic_category(),
                            "cannot check offline directory " + dir);
}
bool ServicingDisk::file_equals(const std::string &path, std::span<const uint8_t> expected, size_t limit) const {
    if (!path.starts_with("/Windows/") || path.find_first_of(":\\") != path.npos)
        throw std::runtime_error("invalid offline Windows path: " + path);
    TargetScope scope(impl->layout, true);
    int equal = 0;
    if (wt_ntfs_file_equals(path.c_str(), expected.data(), expected.size(), limit, &equal))
        throw std::system_error(errno ? errno : EIO, std::generic_category(), "compare offline file " + path);
    return equal != 0;
}
bool ServicingDisk::files_equal(const std::string &path_a, const std::string &path_b, size_t limit) const {
    if (!path_a.starts_with("/Windows/") || path_a.find_first_of(":\\") != path_a.npos)
        throw std::runtime_error("invalid offline Windows path: " + path_a);
    if (!path_b.starts_with("/Windows/") || path_b.find_first_of(":\\") != path_b.npos)
        throw std::runtime_error("invalid offline Windows path: " + path_b);
    TargetScope scope(impl->layout, true);
    int equal = 0;
    if (wt_ntfs_files_equal(path_a.c_str(), path_b.c_str(), limit, &equal))
        throw std::system_error(errno ? errno : EIO, std::generic_category(),
                                "compare offline files " + path_a + " and " + path_b);
    return equal != 0;
}
std::vector<uint8_t> ServicingDisk::directory_security(const std::string &dir) const {
    // /PerfLogs is the one top-level system-drive directory an inbox component
    // owns (CsiPaths::destination accepts it the same way).
    const bool perflogs = dir == "/PerfLogs" || dir.starts_with("/PerfLogs/") || dir == "/inetpub" ||
                          dir.starts_with("/inetpub/") || // and the 2025 empty inetpub folder
                          dir == "/Recovery" || dir.starts_with("/Recovery/"); // WinRE (package06 9457)
    const bool recycle = dir == "/$Recycle.Bin"; // Explorer's boot-drive Recycle Bin root
    // An AppX package folder and its provisioning metadata folder.
    const auto slashes = std::count(dir.begin(), dir.end(), '/');
    const bool appx = dir.starts_with("/Program Files/WindowsApps/") &&
                      (slashes == 3 || (slashes == 4 && dir.ends_with("/microsoft.system.package.metadata")));
    if ((!dir.starts_with("/Windows/") && dir != "/Windows" && !perflogs && !recycle && !appx &&
         (!impl->paths || !impl->paths->permits(dir))) ||
        dir.find_first_of(recycle ? ":\\" : ":$\\") != dir.npos)
        throw std::runtime_error("invalid CSI directory security path: " + dir);
    for (const auto &part : fs::path(dir))
        if (part == "." || part == "..")
            throw std::runtime_error("invalid CSI directory traversal");
    TargetScope scope(impl->layout, true);
    uint8_t old[65536];
    if (wt_check_csi_dir(dir.c_str(), false, false))
        throw std::runtime_error("missing CSI directory for partial security: " + dir);
    int n = wt_file_descriptor(dir.c_str(), old, sizeof(old));
    if (n <= 0)
        throw std::runtime_error("cannot read existing CSI directory security: " + dir);
    return std::vector<uint8_t>(old, old + n);
}
void ServicingDisk::remove_oem_inf(const std::string &name) {
    TargetScope scope(impl->layout, false);
    if (wt_remove_oem_inf(name.c_str()))
        throw std::system_error(errno, std::generic_category(), "remove Windows\\INF\\" + name);
}
void ServicingDisk::remove_oem_catalog(const std::string &name) {
    TargetScope scope(impl->layout, false);
    if (wt_remove_oem_catalog(name.c_str()))
        throw std::system_error(errno, std::generic_category(), "remove CatRoot " + name);
}
void ServicingDisk::remove_driver_binary(const std::string &name) {
    TargetScope scope(impl->layout, false);
    if (wt_remove_driver_binary(name.c_str()))
        throw std::system_error(errno, std::generic_category(), "remove Windows\\System32\\drivers\\" + name);
}
void ServicingDisk::remove_store_entry(int kind, const std::string &name) {
    TargetScope scope(impl->layout, false);
    if (wt_remove_store_entry(kind, name.c_str()))
        throw std::system_error(errno, std::generic_category(), "remove component store entry " + name);
}
void ServicingDisk::remove_appx_custom_data(const std::string &package) {
    TargetScope scope(impl->layout, false);
    if (wt_remove_appx_custom_data(package.c_str()))
        throw std::system_error(errno, std::generic_category(), "remove the custom data of " + package);
}
std::pair<uint64_t, uint64_t> ServicingDisk::link_identical_files(const std::vector<std::string> &paths) {
    TargetScope scope(impl->layout, false);
    std::vector<const char *> p;
    p.reserve(paths.size());
    for (const auto &s : paths)
        p.push_back(s.c_str());
    uint64_t relinked = 0, freed = 0;
    size_t failed = paths.size();
    if (wt_link_identical_files(p.data(), p.size(), &relinked, &freed, &failed))
        throw std::system_error(errno, std::generic_category(),
                                "hardlink identical files" + (failed < paths.size() ? ": " + paths[failed] : std::string()));
    return {relinked, freed};
}
void ServicingDisk::read_files(const std::vector<std::string> &paths, size_t limit,
                               const std::function<void(size_t, std::span<const uint8_t>, int)> &visit) const {
    for (const auto &path : paths)
        if (!path.starts_with("/Windows/") || path.find_first_of(":\\") != path.npos)
            throw std::runtime_error("invalid offline Windows path: " + path);
    TargetScope scope(impl->layout, true);
    std::vector<const char *> p;
    p.reserve(paths.size());
    for (const auto &s : paths)
        p.push_back(s.c_str());
    struct Ctx {
        const std::function<void(size_t, std::span<const uint8_t>, int)> &visit;
        std::exception_ptr error;
    } ctx{visit, nullptr};
    auto trampoline = [](size_t i, const void *data, size_t size, int err, void *c) -> int {
        auto &x = *static_cast<Ctx *>(c);
        try {
            x.visit(i, {static_cast<const uint8_t *>(data), size}, err);
            return 0;
        } catch (...) {
            x.error = std::current_exception();
            return -1;
        }
    };
    int rc = wt_read_files(p.data(), p.size(), limit, trampoline, &ctx);
    if (ctx.error)
        std::rethrow_exception(ctx.error);
    if (rc)
        throw std::system_error(errno, std::generic_category(), "read offline files");
}
void ServicingDisk::read_dir_files(const std::string &dir, const std::string &suffix, size_t limit,
                                   const std::function<void(std::string_view, std::span<const uint8_t>)> &visit) const {
    if (!dir.starts_with("/Windows/") || dir.find_first_of(":\\") != dir.npos)
        throw std::runtime_error("invalid offline Windows path: " + dir);
    TargetScope scope(impl->layout, true);
    struct Ctx {
        const std::function<void(std::string_view, std::span<const uint8_t>)> &visit;
        std::exception_ptr error;
    } ctx{visit, nullptr};
    auto trampoline = [](const char *name, const void *data, size_t size, void *c) -> int {
        auto &x = *static_cast<Ctx *>(c);
        try {
            x.visit(name, {static_cast<const uint8_t *>(data), size});
            return 0;
        } catch (...) {
            x.error = std::current_exception();
            return -1;
        }
    };
    int rc = wt_read_dir_files_by_suffix(dir.c_str(), suffix.c_str(), limit, trampoline, &ctx);
    if (ctx.error)
        std::rethrow_exception(ctx.error);
    if (rc)
        throw std::system_error(errno, std::generic_category(), "read offline directory files: " + dir);
}
static bool appx_path(const std::string &path, bool license_dir) {
    static const std::string apps = "/Program Files/WindowsApps/",
                             licenses = "/ProgramData/Microsoft/Windows/ClipSVC/Install/Apps";
    if (!(path.starts_with(apps) && path.size() > apps.size()) &&
        !(license_dir && (path == licenses || path.starts_with(licenses + "/") ||
                          path == "/ProgramData/Microsoft/Windows/AppxProvisioning.xml")))
        return false;
    if (path.find_first_of(":\\") != path.npos || path.ends_with("/"))
        return false;
    for (const auto &part : fs::path(path))
        if (part == "." || part == "..")
            return false;
    return true;
}
std::vector<uint8_t> ServicingDisk::appx_security(const std::string &path) const {
    if (!appx_path(path, true))
        throw std::runtime_error("invalid AppX path: " + path);
    TargetScope scope(impl->layout, true);
    uint8_t sd[65536];
    int n = wt_file_descriptor(path.c_str(), sd, sizeof(sd));
    if (n <= 0)
        throw std::runtime_error("cannot read the security of " + path);
    return std::vector<uint8_t>(sd, sd + n);
}
std::vector<uint8_t> ServicingDisk::appx_file(const std::string &path, size_t limit, bool *exists) const {
    if (!appx_path(path, true) || limit > (1U << 30))
        throw std::runtime_error("invalid AppX path: " + path);
    if (exists) {
        // Asked first: closing the volume can lose the ENOENT of a failed read.
        const auto slash = path.rfind('/');
        const auto there = has_file(path.substr(0, slash), path.substr(slash + 1));
        if (!there)
            throw std::runtime_error("cannot tell whether " + path + " exists");
        if (!(*exists = *there))
            return {};
    }
    TargetScope scope(impl->layout, true);
    void *ptr = nullptr;
    size_t n = 0;
    errno = 0;
    if (wt_get_ntfs_file(path.c_str(), &ptr, &n, limit) || !ptr)
        throw std::system_error(errno, std::generic_category(), "read " + path);
    std::unique_ptr<void, decltype(&free)> mem(ptr, free);
    return {(uint8_t *)ptr, (uint8_t *)ptr + n};
}
void ServicingDisk::appx_directory(const std::string &dir, std::span<const uint8_t> security) {
    const bool licenses = dir == "/ProgramData/Microsoft/Windows/ClipSVC/Install/Apps";
    if ((!licenses && !appx_path(dir, false)) || security.empty())
        throw std::runtime_error("invalid AppX folder: " + dir);
    if (has_directory(dir))
        throw std::runtime_error("AppX folder already exists: " + dir);
    TargetScope scope(impl->layout, false);
    if (wt_make_csi_dir(dir.c_str(), security.data(), security.size(), false, 0))
        throw std::system_error(errno, std::generic_category(), "create " + dir);
}
void ServicingDisk::replace_appx_state(const std::string &path, std::span<const uint8_t> before,
                                       std::span<const uint8_t> after) {
    if (!appx_path(path, true))
        throw std::runtime_error("invalid AppX state file: " + path);
    TargetScope scope(impl->layout, false);
    if (wt_replace_appx_state(path.c_str(), before.data(), before.size(), after.data(), after.size()))
        throw std::system_error(errno, std::generic_category(), "rewrite " + path);
    readonly = true;
    if (!std::ranges::equal(file_from_windows(path.c_str(), 16U << 20), after))
        throw std::runtime_error("readback mismatch: " + path);
}
void ServicingDisk::remove_default_associations() {
    {
        TargetScope scope(impl->layout, false);
        if (wt_remove_default_associations())
            throw std::system_error(errno, std::generic_category(),
                                    "remove Windows\\System32\\OEMDefaultAssociations.xml");
    }
    for (auto f : list_files("/Windows/System32")) {
        for (auto &ch : f)
            ch = (char)std::tolower((unsigned char)ch);
        if (f == "oemdefaultassociations.xml")
            throw std::runtime_error("OEMDefaultAssociations.xml still present after removal");
    }
}
namespace {
std::string ascii_lower(std::string s);
}
std::vector<std::string> ServicingDisk::user_profile_hives() const {
    std::vector<std::string> names;
    TargetScope scope(impl->layout, true);
    auto collect = [](const char *path, void *p) {
        auto &out = *static_cast<std::vector<std::string> *>(p);
        if (ascii_lower(path) == "/users/default/ntuser.dat")
            out.insert(out.begin(), "NTUSER");
        else
            out.emplace_back(path);
        return 0;
    };
    if (wt_visit_user_profiles(collect, &names))
        throw std::system_error(errno, std::generic_category(), "list the profiles under \\Users");
    return names;
}
uint64_t ServicingDisk::hibernation_file_size() const {
    TargetScope scope(impl->layout, true);
    uint64_t size = 0;
    if (wt_hibernation_file(&size, 0))
        throw std::system_error(errno, std::generic_category(), "read hiberfil.sys");
    return size;
}
void ServicingDisk::remove_hibernation_file() {
    TargetScope scope(impl->layout, false);
    uint64_t size = 0;
    if (wt_hibernation_file(&size, 1))
        throw std::system_error(errno, std::generic_category(), "remove hiberfil.sys");
}
uint64_t ServicingDisk::free_space() const {
    TargetScope scope(impl->layout, true);
    uint64_t total = 0, free = 0;
    if (wt_ntfs_fs_df(&total, &free))
        throw std::system_error(errno, std::generic_category(), "read the free space of the Windows volume");
    return free;
}
uint64_t ServicingDisk::windows_reserve() const {
    TargetScope scope(impl->layout, true);
    return static_cast<uint64_t>(wt_disk_ops::windows_free_space_needed());
}
bool ServicingDisk::read_ntfs_bitmap(uint64_t &part_start, uint64_t &part_size, uint32_t &cluster_size,
                                     uint64_t &nr_clusters, std::vector<uint8_t> &bitmap) const {
    part_start = impl->layout.windows.start;
    part_size = impl->layout.windows.size;
    cluster_size = 0;
    nr_clusters = 0;
    bitmap.clear();
    TargetScope scope(impl->layout, true);
    uint8_t *raw = nullptr;
    size_t len = 0;
    if (wt_ntfs_read_bitmap(&cluster_size, &nr_clusters, &raw, &len) != 0 || !raw)
        return false;
    try {
        bitmap.assign(raw, raw + len);
    } catch (...) {
        free(raw);
        throw;
    }
    free(raw);
    return true;
}
std::optional<bool> ServicingDisk::has_file(const std::string &dir, const std::string &name) const {
    TargetScope scope(impl->layout, true);
    const int state = wt_regular_file_state(dir.c_str(), name.c_str());
    if (state < 0)
        return std::nullopt;
    return state == 1;
}
void ServicingDisk::remove_driver_repository(const std::string &repository) {
    const auto dir = "/Windows/System32/DriverStore/FileRepository/" + repository;
    if (!has_directory(dir))
        throw std::runtime_error("missing superseded driver repository: " + repository);
    TargetScope scope(impl->layout, false);
    if (wt_remove_driver_repository(repository.c_str()))
        throw std::system_error(errno, std::generic_category(), "remove driver repository " + repository);
    if (has_directory(dir))
        throw std::runtime_error("driver repository still present after removal: " + repository);
}
void ServicingDisk::remove_appx_directory(const std::string &name) {
    const auto dir = "/Program Files/WindowsApps/" + name;
    TargetScope scope(impl->layout, false);
    if (wt_remove_appx_dir(name.c_str()))
        throw std::system_error(errno, std::generic_category(), "remove AppX package directory " + name);
    if (has_directory(dir))
        throw std::runtime_error("AppX package directory still present after removal: " + name);
}
void ServicingDisk::directory(const std::string &dir, std::span<const uint8_t> security, bool owned,
                              bool uncompressed, uint32_t attributes) {
    const bool perflogs = dir == "/PerfLogs" || dir.starts_with("/PerfLogs/") || dir == "/inetpub" ||
                          dir.starts_with("/inetpub/") || // and the 2025 empty inetpub folder
                          dir == "/Recovery" || dir.starts_with("/Recovery/"); // WinRE (package06 9457)
    const bool recycle = dir == "/$Recycle.Bin"; // Explorer's boot-drive Recycle Bin root
    // An AppX package's provisioning metadata folder (Set-ProvisionedAppxDataFile).
    const bool appx_metadata = dir.starts_with("/Program Files/WindowsApps/") &&
                               dir.ends_with("/microsoft.system.package.metadata") &&
                               std::count(dir.begin(), dir.end(), '/') == 4;
    if ((!dir.starts_with("/Windows/") && !perflogs && !recycle && !appx_metadata &&
         (!impl->paths || !impl->paths->permits(dir))) ||
        dir.find_first_of(recycle ? ":\\" : ":$\\") != dir.npos)
        throw std::runtime_error("invalid CSI directory path: " + dir);
    for (const auto &part : fs::path(dir))
        if (part == "." || part == "..")
            throw std::runtime_error("invalid CSI directory traversal");
    TargetScope scope(impl->layout, !owned);
    bool resolved = owned ? !wt_make_csi_dir(dir.c_str(), security.data(), security.size(), uncompressed,
                                             attributes)
                          : !wt_check_csi_dir(dir.c_str(), false, 0);
    // CSI creates a declared directory it does not own when it is missing,
    // with the security inherited from its parent; it never takes ownership.
    if (!resolved && !owned && errno == ENOENT && security.empty()) {
        readonly = false;
        resolved = !wt_make_csi_dir(dir.c_str(), nullptr, 0, uncompressed, attributes);
        readonly = true;
        resolved = resolved && !wt_check_csi_dir(dir.c_str(), uncompressed, attributes);
    }
    if (!resolved)
        throw std::system_error(errno, std::generic_category(), "resolve CSI directory " + dir);
    if (owned && (uncompressed || attributes)) {
        readonly = true;
        if (wt_check_csi_dir(dir.c_str(), uncompressed, attributes))
            throw std::system_error(errno, std::generic_category(),
                                    "verify CSI directory attributes: " + dir);
    }
    // CSI applies a directory's security only for its owner. A borrower's
    // declaration can lag the owner's (SystemApps\StartMenuExperienceHost: the
    // owner moved to a conditional-ACE DACL); the owner's write is verified.
    if (!security.empty() && owned) {
        readonly = true;
        std::vector<uint8_t> actual(65536);
        int n = wt_file_descriptor(dir.c_str(), actual.data(), actual.size());
        if (n <= 0 || !stored_directory_security(security, std::span(actual).first(n))) {
            auto hex = [](std::span<const uint8_t> b) {
                std::string s;
                char buf[3];
                for (size_t i = 0; i < b.size() && i < 160; ++i) {
                    snprintf(buf, sizeof buf, "%02x", b[i]);
                    s += buf;
                }
                return s;
            };
            throw std::runtime_error("CSI directory security readback mismatch: " + dir + " (wrote " +
                                     hex(security) + ", read " +
                                     (n > 0 ? hex(std::span(actual).first(n)) : std::string("nothing")) + ")");
        }
    }
}
void ServicingDisk::metadata(const std::string &dir, const std::string &name,
                             std::span<const uint8_t> data) {
    if ((dir != "/Windows/WinSxS/Manifests" && dir != "/Windows/servicing/Packages" &&
         dir != "/Windows/WinSxS/Catalogs") ||
        name.empty() || name.size() > 255 || name.find_first_of("/\\:*?\"<>|") != name.npos ||
        name.ends_with('.') || name.ends_with(' '))
        throw std::runtime_error("invalid offline servicing metadata path");
    // CBS reads a MumX v2 update's .mum from its container and keeps no loose copy.
    if (dir == "/Windows/servicing/Packages" && member_key(name).ends_with(".mum"))
        if (auto held = container_metadata(name); !held.empty() && std::ranges::equal(held, data))
            return;
    TargetScope scope(impl->layout, false);
    if (wt_store_metadata(dir.c_str(), name.c_str(), data.data(), data.size(), 0, nullptr, 0))
        throw std::system_error(errno, std::generic_category(), "store servicing metadata: " + name);
    readonly = true;
    if (!impl->fast_build && !std::ranges::equal(file_from_windows((dir + "/" + name).c_str(), 64U << 20), data))
        throw std::runtime_error("servicing metadata NTFS readback mismatch: " + name);
}
std::vector<uint8_t> ServicingDisk::package_mum(const std::string &id) const {
    if (id.empty() || id.size() > 250 || id.find_first_of("/\\:*?\"<>|") != id.npos)
        throw std::runtime_error("invalid CBS package identity");
    return read("/Windows/servicing/Packages/" + id + ".mum", 32U << 20);
}
std::vector<uint8_t> ServicingDisk::container_metadata(const std::string &name, bool *shared) const {
    if (shared)
        *shared = false;
    auto key = member_key(name);
    if (!key.ends_with(".mum") && !key.ends_with(".cat"))
        return {};
    if (!impl->mumx_loaded) {
        impl->mumx_loaded = true;
        const std::string dir = "/Windows/servicing/MumX";
        if (has_directory(dir))
            for (const auto &file : list_files(dir))
                if (member_key(file).ends_with(".mumx.esd")) {
                    wt_spill::SpillFile esd_mem;
                    auto write_cb = +[](void *ctx, const void *src, size_t n) -> int {
                        try {
                            auto *sf = static_cast<wt_spill::SpillFile *>(ctx);
                            if (sf->size() + n > (1ULL << 30)) {
                                errno = EFBIG;
                                return -1;
                            }
                            (void)sf->append(std::span<const uint8_t>(static_cast<const uint8_t *>(src), n));
                            return 0;
                        } catch (...) {
                            errno = ENOMEM;
                            return -1;
                        }
                    };
                    {
                        TargetScope scope(impl->layout, true);
                        if (wt_ntfs_fs_get_cb((dir + "/" + file).c_str(), write_cb, &esd_mem, nullptr))
                            throw std::system_error(errno, std::generic_category(), "read MumX container " + file);
                    }
                    if (esd_mem.size() == 0 || esd_mem.size() > (1U << 30))
                        throw std::runtime_error("invalid stored MumX container size: " + file);
                    esd_mem.finalize_chunks();
                    Source view(std::make_unique<SpillReader>(esd_mem));
                    impl->mumx.emplace_back(
                        file.substr(0, file.size() - 9),
                        std::make_shared<MumxCollection>(
                            read_wim_file_to_spill(view, "/collection.mumx", 512U << 20, "wt-mumx-raw")));
                }
    }
    auto stem = name.substr(0, name.size() - 4);
    for (const auto &[container, c] : impl->mumx) {
        // The rollup's own catalog is the container's update.cat.
        bool rollup = member_key(stem) == member_key(container);
        if (key.ends_with(".cat") && (rollup || !c->contains(name)) && c->contains(stem + ".mum")) {
            if (shared)
                *shared = true;
            return c->read("update.cat", 64U << 20);
        }
        if (c->contains(name))
            return c->read(name, key.ends_with(".mum") ? 32U << 20 : 64U << 20);
    }
    return {};
}
std::string ServicingDisk::store_mumx_container_fd(const std::string &package, int fd, uint64_t offset,
                                                   uint64_t length,
                                                   std::shared_ptr<const MumxCollection> existing) {
    if (length == 0 || length > (1U << 30))
        throw std::runtime_error("oversized MumX container");
    const std::string dir = "/Windows/servicing/MumX";
    std::shared_ptr<const MumxCollection> collection =
        existing ? std::move(existing) : std::shared_ptr<const MumxCollection>(mumx_collection(fd, UpdateRange{offset, length}));
    auto mum = collection->spelled(package + ".mum");
    if (mum.empty())
        throw std::runtime_error("MumX container lacks its package: " + package);
    auto name = mum.substr(0, mum.size() - 4), file = name + ".mumx.esd";
    if (std::count(name.begin(), name.end(), '~') != 4 || name.size() > 200 ||
        name.find_first_of("/\\:*?\"<>|") != name.npos)
        throw std::runtime_error("invalid MumX container name: " + name);
    (void)container_metadata(mum); // load the containers already stored
    if (!has_directory(dir))
        directory(dir, directory_security("/Windows/servicing/Packages"));
    {
        TargetScope scope(impl->layout, false);
        if (wt_store_metadata_fd(dir.c_str(), file.c_str(), fd, offset, size_t(length)))
            throw std::system_error(errno, std::generic_category(), "store MumX container " + file);
        readonly = true;
        if (wt_verify_ntfs_file_range((dir + "/" + file).c_str(), fd, offset, size_t(length)))
            throw std::runtime_error("MumX container NTFS readback mismatch: " + file);
    }
    if (std::none_of(impl->mumx.begin(), impl->mumx.end(),
                     [&](const auto &c) { return member_key(c.first) == member_key(name); }))
        impl->mumx.emplace_back(name, std::move(collection));
    return name;
}
std::string ServicingDisk::store_mumx_container(const std::string &package, std::span<const uint8_t> esd) {
    if (esd.empty() || esd.size() > (1U << 30))
        throw std::runtime_error("oversized MumX container");
    const std::string dir = "/Windows/servicing/MumX";
    std::shared_ptr<const MumxCollection> collection = mumx_collection(esd);
    auto mum = collection->spelled(package + ".mum");
    if (mum.empty())
        throw std::runtime_error("MumX container lacks its package: " + package);
    auto name = mum.substr(0, mum.size() - 4), file = name + ".mumx.esd";
    if (std::count(name.begin(), name.end(), '~') != 4 || name.size() > 200 ||
        name.find_first_of("/\\:*?\"<>|") != name.npos)
        throw std::runtime_error("invalid MumX container name: " + name);
    (void)container_metadata(mum);
    if (!has_directory(dir))
        directory(dir, directory_security("/Windows/servicing/Packages"));
    {
        TargetScope scope(impl->layout, false);
        struct MemCtx {
            const uint8_t *p;
            size_t len;
        } mctx{esd.data(), esd.size()};
        auto mread = +[](void *ctx, uint64_t off, void *dst, size_t n) -> int {
            auto *m = static_cast<MemCtx *>(ctx);
            if (off > m->len || n > m->len - off) {
                errno = EIO;
                return -1;
            }
            if (n)
                memcpy(dst, m->p + off, n);
            return 0;
        };
        if (wt_store_metadata_cb_sec(dir.c_str(), file.c_str(), mread, &mctx, esd.size(), 0, nullptr, 0))
            throw std::system_error(errno, std::generic_category(), "store MumX container " + file);
        readonly = true;
        if (wt_verify_ntfs_file_mem((dir + "/" + file).c_str(), esd.data(), esd.size()))
            throw std::runtime_error("MumX container NTFS readback mismatch: " + file);
    }
    if (std::none_of(impl->mumx.begin(), impl->mumx.end(),
                     [&](const auto &c) { return member_key(c.first) == member_key(name); }))
        impl->mumx.emplace_back(name, std::move(collection));
    return name;
}
static const std::string cat_db_path =
    "/Windows/System32/catroot2/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/catdb";
static std::string file_digest(std::span<const uint8_t> bytes) {
    std::array<uint8_t, 32> hash{};
    unsigned n = 0;
    if (!EVP_Digest(bytes.data(), bytes.size(), hash.data(), &n, EVP_sha256(), nullptr) ||
        n != hash.size())
        throw std::runtime_error("cannot hash catalog");
    static constexpr char digits[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(64);
    for (auto c : hash) {
        hex += digits[c >> 4];
        hex += digits[c & 15];
    }
    return hex;
}
void ServicingDisk::package_catalog(const std::string &package, std::span<const uint8_t> bytes) {
    // A package a MumX v2 update signs only through its container's update.cat
    // (and the rollup itself) keeps no loose or enrolled catalog.
    bool shared = false;
    if (auto held = container_metadata(package + ".cat", &shared); shared && std::ranges::equal(held, bytes)) {
        impl->container_catalogs.insert(member_key(package + ".cat"));
        return;
    }
    metadata("/Windows/servicing/Packages", package + ".cat", bytes);
    catalog_link(package);
    auto file = package + ".cat";
    TargetScope scope(impl->layout, true);
    uint64_t created, modified;
    if (wt_catalog_times(("/Windows/servicing/Packages/" + file).c_str(), &created, &modified))
        throw std::system_error(errno, std::generic_category(), "read catalog times: " + file);
    if (impl->fast_build) {
        // Defer opening the ~100 MiB CatRoot2 database until flush_catalogs()
        // at checkpoint end (after live hives are flushed), saving ~150 MiB RAM
        // throughout the package loop and allowing full multi-core delta decode.
        impl->pending_catalogs.push_back({file, created, modified});
        impl->catalogs[file] = {created, modified};
        impl->verified_catalogs.erase(file);
        impl->bindings[file].digest = file_digest(bytes);
        return;
    }
    if (!impl->trust) {
        auto db_raw = read(cat_db_path, 256U << 20);
        impl->db_before_blob = std::make_shared<wt_spill::SpillBlob>(db_raw, "wt-catdb-before");
        impl->map_before = read(cat_db_path + ".jfm", 4U << 20);
        impl->trust = std::make_unique<CatalogDatabase>(std::move(db_raw), impl->map_before);
    }
    try {
        impl->trust->enroll(file, bytes, created, modified, !impl->fast_build);
    } catch (const std::exception &e) {
        throw std::runtime_error(file + ": " + e.what());
    }
    impl->catalogs[file] = {created, modified};
    impl->verified_catalogs.erase(file);
    impl->bindings[file].digest = file_digest(bytes);
}
const CatalogBindings &ServicingDisk::catalog_bindings() const {
    return impl->bindings;
}
void ServicingDisk::verify_catalog_bindings(const CatalogBindings &bindings) const {
    if (bindings.empty())
        return;
    CatalogDatabase db(read(cat_db_path, 256U << 20), read(cat_db_path + ".jfm", 4U << 20));
    TargetScope scope(impl->layout, true);
    for (const auto &[name, b] : bindings) {
        auto src = "/Windows/servicing/Packages/" + name;
        auto pub = "/Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/" + name;
        auto bytes = read(src, 64U << 20);
        uint64_t ct = 0, mt = 0;
        if (file_digest(bytes) != b.digest || wt_same_ntfs_inode(src.c_str(), pub.c_str()) ||
            (b.component_store &&
             wt_same_ntfs_inode(src.c_str(),
                                ("/Windows/WinSxS/Catalogs/" + b.digest + ".cat").c_str())) ||
            wt_catalog_times(src.c_str(), &ct, &mt))
            throw std::runtime_error("reopened disk has an invalid catalog binding: " + name);
        db.verify(name, bytes, ct, mt);
    }
}
void ServicingDisk::verify_package_catalog(const std::string &package,
                                           std::span<const uint8_t> bytes) const {
    auto file = package + ".cat";
    if (impl->container_catalogs.contains(member_key(file))) {
        bool shared = false;
        if (!std::ranges::equal(container_metadata(file, &shared), bytes) || !shared)
            throw std::runtime_error("catalog differs from the MumX container: " + file);
        return;
    }
    const auto digest = file_digest(bytes);
    if (auto done = impl->verified_catalogs.find(file);
        done != impl->verified_catalogs.end() && done->second == digest)
        return;
    if (impl->fast_build) {
        auto bit = impl->bindings.find(file);
        if (bit != impl->bindings.end() && bit->second.digest == digest) {
            impl->verified_catalogs[file] = digest;
            return;
        }
    }
    auto it = impl->catalogs.find(file);
    if (!impl->trust || it == impl->catalogs.end())
        throw std::runtime_error("catalog not enrolled: " + file);
    impl->trust->verify(file, bytes, it->second.first, it->second.second);
    impl->verified_catalogs[file] = digest;
}
static void service_existing_boot_files();
void ServicingDisk::service_boot_files() {
    impl->boot_files = true;
}
void ServicingDisk::flush_catalogs(bool last) {
    // Boot file servicing (bfsvc) runs once, after every component of the
    // transaction has projected its \Windows\Boot files. A new ESP is built
    // from those files after servicing, so only an existing one is updated.
    if (last && impl->boot_files) {
        if (!impl->provision_new_esp) {
            TargetScope scope(impl->layout, false);
            service_existing_boot_files();
        }
        impl->boot_files = false;
    }
    if (!impl->pending_catalogs.empty()) {
        const auto t_cat0 = std::chrono::steady_clock::now();
        auto pending = std::move(impl->pending_catalogs);
        impl->pending_catalogs.clear();
        auto db_raw = read(cat_db_path, 256U << 20);
        const size_t old_db_size = db_raw.size();
        std::array<uint8_t, 32> old_db_sha{};
        {
            unsigned dn = 0;
            if (!EVP_Digest(db_raw.data(), db_raw.size(), old_db_sha.data(), &dn, EVP_sha256(), nullptr) || dn != 32)
                throw std::runtime_error("cannot hash CatRoot2 index");
        }
        auto map_before = read(cat_db_path + ".jfm", 4U << 20);
        CatalogDatabase trust(std::move(db_raw), map_before);
        constexpr size_t kChunk = 256;
        std::vector<CatalogDatabase::BatchItem> batch;
        batch.reserve(kChunk);
        for (size_t off = 0; off < pending.size(); off += kChunk) {
            batch.clear();
            const size_t end = std::min(pending.size(), off + kChunk);
            for (size_t i = off; i < end; ++i) {
                const auto &pc = pending[i];
                batch.push_back({pc.file, read("/Windows/servicing/Packages/" + pc.file, 64U << 20), pc.created,
                                 pc.modified});
            }
            trust.enroll_batch(batch, false);
        }
        trust.finalize_batch();
        if (trust.changed_pages()) {
            TargetScope scope(impl->layout, false);
            const auto &after_db = trust.database();
            struct SpanReader {
                const uint8_t *ptr;
                size_t len;
            } rctx{after_db.data(), after_db.size()};
            auto span_read_cb = +[](void *ctx, uint64_t off, void *dst, size_t n) -> int {
                auto *r = static_cast<SpanReader *>(ctx);
                if (off > r->len || n > r->len - off)
                    return -1;
                memcpy(dst, r->ptr + off, n);
                return 0;
            };
            struct ShaVerifyCtx {
                std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> md{EVP_MD_CTX_new(), EVP_MD_CTX_free};
                std::array<uint8_t, 32> expected;
                bool ok = false;
            } vctx;
            vctx.expected = old_db_sha;
            vctx.ok = vctx.md && EVP_DigestInit_ex(vctx.md.get(), EVP_sha256(), nullptr) == 1;
            auto vfeed = +[](void *ctx, const void *src, size_t n) -> int {
                auto *v = static_cast<ShaVerifyCtx *>(ctx);
                if (!v->ok || EVP_DigestUpdate(v->md.get(), src, n) != 1) {
                    v->ok = false;
                    return -1;
                }
                return 0;
            };
            auto vdone = +[](void *ctx) -> int {
                auto *v = static_cast<ShaVerifyCtx *>(ctx);
                std::array<uint8_t, 32> got{};
                unsigned len = 0;
                if (!v->ok || EVP_DigestFinal_ex(v->md.get(), got.data(), &len) != 1 || len != 32 ||
                    got != v->expected)
                    return -1;
                return 0;
            };
            if (wt_replace_catalog_db_checked_cb(0, old_db_size, vfeed, &vctx, vdone,
                                                 span_read_cb, &rctx, after_db.size()))
                throw std::system_error(errno, std::generic_category(), "write CatRoot2 index");
            const auto &after_map = trust.flush_map();
            if (wt_replace_catalog_db(1, map_before.data(), map_before.size(), after_map.data(), after_map.size()))
                throw std::system_error(errno, std::generic_category(), "write CatRoot2 flush map");
        }
        impl->catalogs.clear();
        wt_spill::trim_heap_deep();
        if (const char *p = std::getenv("WINTOOL_PROFILE"); p && *p && *p != '0') {
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - t_cat0)
                          .count();
            fprintf(stderr, "[prof] flush_catalogs_batch=%lldms count=%zu rss=%zuMiB\n",
                    (long long)ms, pending.size(), wt_spill::current_rss_mib());
        }
    }
    if (!impl->trust)
        return;
    if (impl->trust->changed_pages()) {
        TargetScope scope(impl->layout, false);
        for (int m : {0, 1}) {
            Bytes db_before_raw;
            if (!m) {
                db_before_raw = impl->db_before_blob->read_all();
                impl->db_before_blob.reset();
            }
            const auto &before = m ? impl->map_before : db_before_raw;
            const auto &after = m ? impl->trust->flush_map() : impl->trust->database();
            if (wt_replace_catalog_db(m, before.data(), before.size(), after.data(), after.size()))
                throw std::system_error(errno, std::generic_category(), "write CatRoot2 index");
        }
    }
    impl->trust.reset();
    impl->db_before_blob.reset();
    Bytes{}.swap(impl->map_before);
    if (!impl->fast_build) {
        CatalogDatabase reopened(read(cat_db_path, 256U << 20), read(cat_db_path + ".jfm", 4U << 20));
        for (auto &[name, t] : impl->catalogs)
            reopened.verify(name, read("/Windows/servicing/Packages/" + name, 64U << 20), t.first, t.second);
    }
    impl->catalogs.clear();
    wt_spill::trim_heap();
}
static const char *const catroot2_dirs[] = {"", "{127D0A1D-4EF2-11D1-8608-00C04FC295EE}/",
                                             "{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/"};
CatRoot2Files ServicingDisk::catroot2_files() const {
    CatRoot2Files out;
    for (const char *dir : catroot2_dirs)
        for (const auto &f : list_files("/Windows/System32/catroot2/" + std::string(dir)))
            out[dir + f] = read("/Windows/System32/catroot2/" + std::string(dir) + f, 256U << 20);
    return out;
}
void ServicingDisk::write_catroot2_file(const std::string &rel, std::span<const uint8_t> before,
                                        std::span<const uint8_t> after) {
    const std::string root = "/Windows/System32/catroot2", path = root + "/" + rel;
    if (before.empty()) { // a new archived log, as the log's descriptor
        uint8_t sd[64 * 1024];
        int n;
        {
            TargetScope scope(impl->layout, true);
            n = wt_file_descriptor((root + "/edb.log").c_str(), sd, sizeof(sd));
        }
        if (n <= 0 || rel.find('/') != rel.npos)
            throw std::runtime_error("cannot create CatRoot2 log " + rel);
        store_file(root, rel, after, std::span<const uint8_t>(sd, size_t(n)));
        return;
    }
    {
        TargetScope scope(impl->layout, false);
        int rc = after.empty() ? wt_remove_catroot2_log(rel.c_str())
                               : wt_replace_catroot2_file(rel.c_str(), before.data(), before.size(), after.data(),
                                                          after.size());
        if (rc)
            throw std::system_error(errno, std::generic_category(), "write CatRoot2 " + rel);
    }
    if (after.empty()) {
        for (const auto &f : list_files(root + "/"))
            if (f == rel)
                throw std::runtime_error("CatRoot2 log still present after removal: " + rel);
    } else if (read(path, 256U << 20) != Bytes(after.begin(), after.end()))
        throw std::runtime_error("CatRoot2 readback mismatch: " + rel);
}
void ServicingDisk::catalog_link(const std::string &package, const std::string &store_digest) {
    if (package.empty() || package.size() > 250 ||
        std::count(package.begin(), package.end(), '~') != 4 ||
        std::any_of(package.begin(), package.end(),
                    [](unsigned char c) { return c < 32 || c >= 127; }) ||
        package.find_first_of("/\\:*?\"<>|") != package.npos ||
        (!store_digest.empty() &&
         (store_digest.size() != 64 ||
          store_digest.find_first_not_of("0123456789abcdef") != store_digest.npos)))
        throw std::runtime_error("invalid package catalog alias");
    const std::string src = "/Windows/servicing/Packages", file = package + ".cat";
    const std::string dst = store_digest.empty()
                                ? "/Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"
                                : "/Windows/WinSxS/Catalogs",
                      alias = store_digest.empty() ? file : store_digest + ".cat";
    TargetScope scope(impl->layout, false);
    if (wt_link_metadata(src.c_str(), file.c_str(), dst.c_str(), alias.c_str()))
        throw std::system_error(errno, std::generic_category(), "link catalog " + dst + "/" + alias);
    readonly = true;
    if (wt_same_ntfs_inode((src + "/" + file).c_str(), (dst + "/" + alias).c_str()))
        throw std::runtime_error("catalog hardlink readback failed: " + alias);
    if (!store_digest.empty()) {
        auto it = impl->bindings.find(file);
        if(it==impl->bindings.end() || it->second.digest!=store_digest)
            throw std::runtime_error("unexpected component catalog digest: "+file);
        it->second.component_store=true;
    }
}
std::vector<uint8_t> ServicingDisk::catalog(const std::string &thumbprint) const {
    if (thumbprint.size() != 64 ||
        thumbprint.find_first_not_of("0123456789abcdefABCDEF") != thumbprint.npos)
        throw std::runtime_error("invalid CSI catalog name");
    TargetScope scope(impl->layout, true);
    return file_from_windows(("/Windows/WinSxS/Catalogs/" + thumbprint + ".cat").c_str(), 64U << 20);
}
bool ServicingDisk::member_projects_to(const std::string &component, const std::string &file,
                                       const std::string &destination) const {
    auto simple = [](const std::string &s) {
        return !s.empty() && s.size() <= 255 && s != "." && s != ".." &&
               s.find_first_not_of(
                   "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_") == s.npos;
    };
    constexpr std::string_view system32 = "/Windows/System32/";
    bool localized = false;
    if (destination.starts_with(system32)) {
        auto locale = destination.substr(system32.size());
        if(locale.starts_with("drivers/"))locale.erase(0,8);
        localized =
            !locale.empty() && locale.size() <= 85 &&
            locale.find_first_not_of(
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") == locale.npos;
    }
    // An x64 image's own components are amd64_ (driverclasses-core 9818: its INFs);
    // WOW print drivers (x86_dual_ntprint.inf, arm_dual_ntprint.inf) also register in INF.
    const bool native = component.starts_with("arm64_") || component.starts_with("amd64_");
    const bool inf = destination == "/Windows/INF" &&
                     (native || component.starts_with("x86_") || component.starts_with("arm_")) &&
                     file.ends_with(".inf");
    bool perf_inf = false;
    if ((native || component.starts_with("arm64.x86_") || component.starts_with("arm64.arm_") ||
         component.starts_with("wow64_")) &&
        destination.starts_with("/Windows/INF/")) {
        auto sub = destination.substr(sizeof("/Windows/INF/") - 1);
        if (file.ends_with(".ini") && sub.ends_with("/0000"))
            sub.resize(sub.size() - 5);
        // The .NET Framework's have spaces (INF\.NET Memory Cache 4.0) and an .ini
        // beside the .h. ESENT: esentprf.hxx.
        const bool ends = sub.starts_with(' ') || sub.ends_with(' ');
        std::erase(sub, ' ');
        perf_inf = !ends && simple(sub) && (file.ends_with(".ini") || file.ends_with(".h") || file.ends_with(".hxx"));
    }
    const bool wow = ((component.starts_with("arm64.x86_") || component.starts_with("x86_") ||
                       component.starts_with("wow64_")) &&
                      (destination == "/Windows/SysWOW64" ||
                       (destination == "/Windows/SysWOW64/wbem" && file.ends_with(".mof")))) ||
                     ((component.starts_with("arm64.arm_") || component.starts_with("arm_")) &&
                      (destination == "/Windows/SysArm32" ||
                       (destination == "/Windows/SysArm32/wbem" && file.ends_with(".mof"))));
    // Windows Defender's task programs live in Program Files (MpCmdRun.exe,
    // KB5143899's Package03) or ProgramData (SenseTask.exe, Windows-SenseClient-Task).
    const char *native_arch = component.starts_with("amd64_") ? "amd64" : "arm64";
    const bool defender =
        native && impl->paths &&
        (destination == impl->paths->destination("$(runtime.programFiles)\\Windows Defender", native_arch) ||
         destination ==
             impl->paths->destination(
                 "$(runtime.programData)\\Microsoft\\Windows Defender Advanced Threat Protection\\Task",
                 native_arch));
    if (!simple(component) || !simple(file) ||
        (destination != "/Windows/System32" && destination != "/Windows/System32/drivers" &&
         !localized && !inf && !wow && !perf_inf && !defender))
        throw std::runtime_error("invalid external component file reference: " + component + "/" + file + " -> " +
                                 destination);
    TargetScope scope(impl->layout, true);
    return !wt_same_ntfs_inode(("/Windows/WinSxS/" + component + "/" + file).c_str(),
                               (destination + "/" + file).c_str());
}
static bool template_leaf(const std::string &s) {
    return !s.empty() && s.size() <= 255 && s != "." && s != ".." &&
           s.find_first_of("\\/:*?\"<>|") == s.npos &&
           std::all_of(s.begin(), s.end(), [](unsigned char c) { return c >= 32 && c < 127; });
}
std::vector<uint8_t> ServicingDisk::store_file_security(const std::string &component,
                                                        const std::string &file) const {
    const auto [subdir, leaf] = store_member(component, file);
    if (!template_leaf(component) || component.find(' ') != component.npos || !template_leaf(leaf))
        throw std::runtime_error("invalid component store file");
    TargetScope scope(impl->layout, true);
    uint8_t sd[65536];
    int n = wt_file_descriptor(("/Windows/WinSxS/" + component + subdir + "/" + leaf).c_str(), sd, sizeof(sd));
    if (n <= 0)
        throw std::runtime_error("cannot read component store file security: " + component + "/" + file);
    return std::vector<uint8_t>(sd, sd + n);
}
void ServicingDisk::store_file(const std::string &dir, const std::string &file, std::span<const uint8_t> data,
                               std::span<const uint8_t> security) {
    if (!template_leaf(file) || security.empty() || data.size() > (1ULL << 30) || !dir.starts_with("/") ||
        dir.find_first_of(":\\") != dir.npos)
        throw std::runtime_error("invalid stored file: " + dir + "/" + file);
    for (const auto &p : fs::path(dir))
        if (p == "." || p == "..")
            throw std::runtime_error("invalid stored file directory: " + dir);
    TargetScope scope(impl->layout, false);
    if (wt_store_metadata(dir.c_str(), file.c_str(), data.data(), data.size(), 0, security.data(), security.size()))
        throw std::system_error(errno, std::generic_category(), "write " + dir + "/" + file);
    readonly = true;
    if (!impl->fast_build && wt_verify_ntfs_file_mem((dir + "/" + file).c_str(), data.data(), data.size()))
        throw std::runtime_error("stored file readback mismatch: " + dir + "/" + file);
}
void ServicingDisk::replace_file(const std::string &dir, const std::string &file, std::span<const uint8_t> data,
                                 std::span<const uint8_t> security) {
    if (!template_leaf(file) || security.empty() || data.size() > (1ULL << 30) || !dir.starts_with("/") ||
        dir.find_first_of(":\\") != dir.npos)
        throw std::runtime_error("invalid replaced file: " + dir + "/" + file);
    for (const auto &p : fs::path(dir))
        if (p == "." || p == "..")
            throw std::runtime_error("invalid replaced file directory: " + dir);
    std::string existing_name;
    for (const auto &name : list_files(dir))
        if (strcasecmp(name.c_str(), file.c_str()) == 0)
            existing_name = name;
    if (existing_name.empty())
        return store_file(dir, file, data, security);
    const std::string path = dir + "/" + existing_name;
    Bytes live;
    {
        TargetScope scope(impl->layout, true);
        live = file_from_windows(path.c_str(), 1ULL << 30);
    }
    if (std::ranges::equal(live, data))
        return;
    TargetScope scope(impl->layout, false);
    if (wt_replace_working_copy(path.c_str(), live.data(), live.size(), data.data(), data.size())) {
        if (errno != EMLINK)
            throw std::system_error(errno, std::generic_category(), "replace " + path);
        if (wt_replace_hardlinked_file(dir.c_str(), existing_name.c_str(), live.data(), live.size(), data.data(),
                                       data.size(), security.data(), security.size()))
            throw std::system_error(errno, std::generic_category(), "replace hardlinked " + path);
    }
    readonly = true;
    if (!impl->fast_build && wt_verify_ntfs_file_mem(path.c_str(), data.data(), data.size()))
        throw std::runtime_error("replaced file readback mismatch: " + path);
}
void ServicingDisk::store_file_blob(const std::string &dir, const std::string &file,
                                    const wt_spill::SpillBlob &blob, std::span<const uint8_t> security) {
    if (!template_leaf(file) || security.empty() || blob.size() > (1ULL << 30) || !dir.starts_with("/") ||
        dir.find_first_of(":\\") != dir.npos)
        throw std::runtime_error("invalid stored file: " + dir + "/" + file);
    for (const auto &p : fs::path(dir))
        if (p == "." || p == "..")
            throw std::runtime_error("invalid stored file directory: " + dir);
    TargetScope scope(impl->layout, false);
    auto *bctx = const_cast<wt_spill::SpillBlob *>(&blob);
    if (wt_store_metadata_cb_sec(dir.c_str(), file.c_str(), wt_spill::SpillBlob::read_cb, bctx, blob.size(), 0,
                                 security.data(), security.size()))
        throw std::system_error(errno, std::generic_category(), "write " + dir + "/" + file);
    readonly = true;
    if (!impl->fast_build && wt_verify_ntfs_file_cb((dir + "/" + file).c_str(), wt_spill::SpillBlob::read_cb, bctx, blob.size()))
        throw std::runtime_error("stored file readback mismatch: " + dir + "/" + file);
}
void ServicingDisk::working_copy(const std::string &dir, const std::string &file, std::span<const uint8_t> data,
                                 std::span<const uint8_t> security) {
    if (!template_leaf(file) || data.empty() || security.empty() || !dir.starts_with("/") ||
        dir.find_first_of(":\\") != dir.npos || (impl->paths && !impl->paths->permits(dir)))
        throw std::runtime_error("invalid mutable template working copy");
    for (const auto &p : fs::path(dir))
        if (p == "." || p == "..")
            throw std::runtime_error("invalid mutable template working copy");
    TargetScope scope(impl->layout, false);
    if (wt_store_metadata(dir.c_str(), file.c_str(), data.data(), data.size(), 0, security.data(), security.size()))
        throw std::system_error(errno, std::generic_category(), "write mutable template working copy: " + file);
    readonly = true;
    if (!impl->fast_build && wt_verify_ntfs_file_mem((dir + "/" + file).c_str(), data.data(), data.size()))
        throw std::runtime_error("mutable template working copy readback mismatch: " + file);
}
void ServicingDisk::refresh_working_copy(const std::string &dir, const std::string &file,
                                         const std::vector<std::vector<uint8_t>> &earlier,
                                         std::span<const uint8_t> data) {
    if (!template_leaf(file) || data.empty() || !dir.starts_with("/") || dir.find_first_of(":\\") != dir.npos ||
        (impl->paths && !impl->paths->permits(dir)))
        throw std::runtime_error("invalid writable template destination: " + dir + "/" + file);
    const auto path = dir + "/" + file;
    Bytes live;
    {
        TargetScope scope(impl->layout, true);
        try {
            live = file_from_windows(path.c_str());
        } catch (const std::exception &) { // removed by the machine
            return;
        }
    }
    if (live.empty() || std::ranges::equal(live, data) || std::ranges::find(earlier, live) == earlier.end())
        return;
    TargetScope scope(impl->layout, false);
    if (wt_replace_working_copy(path.c_str(), live.data(), live.size(), data.data(), data.size()))
        throw std::system_error(errno, std::generic_category(), "update the live copy of a template: " + path);
    readonly = true;
    if (!impl->fast_build && wt_verify_ntfs_file_mem(path.c_str(), data.data(), data.size()))
        throw std::runtime_error("live template copy readback mismatch: " + path);
}
void ServicingDisk::check_mutable_template(const std::string &component, const std::string &file,
                                          std::span<const uint8_t> sd,
                                          const std::string &working_dir, const std::string &working_name) const {
    const auto [subdir, leaf] = store_member(component, file);
    if (!template_leaf(component) || component.find(' ') != component.npos ||
        !(component.starts_with("arm64_") || component.starts_with("arm64.x86_") || component.starts_with("arm64.arm_") ||
          component.starts_with("msil_") ||
          component.starts_with("amd64_") || // a language pack's Perflib counter templates
          component.starts_with("wow64_") || // and its WOW64 PowerShell resources
          component.starts_with("x86_") || component.starts_with("arm_")) || // a pure x86/arm template
        !template_leaf(leaf) || (!working_name.empty() && !template_leaf(working_name)) ||
        sd.empty() || !working_dir.starts_with("/") || working_dir.find_first_of(":\\") != working_dir.npos)
        throw std::runtime_error("invalid writable system template");
    for (const auto &p : fs::path(working_dir))
        if (p == "." || p == "..")
            throw std::runtime_error("invalid writable system template destination");
    const auto store = "/Windows/WinSxS/" + component + subdir + "/" + leaf;
    const auto working = working_dir + "/" + (working_name.empty() ? leaf : working_name);
    TargetScope scope(impl->layout, true);
    std::vector<uint8_t> actual(65536);
    int n = wt_file_descriptor(store.c_str(), actual.data(), actual.size());
    if (n <= 0 || !same_file_security(std::span(actual).first(n), sd) ||
        wt_check_mutable_template(store.c_str(), working.c_str()))
        throw std::runtime_error("mutable system template has incorrect security or links: " + store);
}
std::vector<std::vector<uint8_t>> ServicingDisk::wmi_mappings() const {
    const std::string root = "/Windows/System32/wbem/Repository";
    std::set<std::string> paths;
    TargetScope scope(impl->layout, true);
    auto visit = [](const char *name, void *ctx) {
        std::string n = name;
        for (char &c : n)
            if (c >= 'A' && c <= 'Z')
                c += 'a' - 'A';
        if (n == "mapping1.map" || n == "mapping2.map" || n == "mapping3.map")
            if (!static_cast<std::set<std::string> *>(ctx)->insert(n).second)
                return -1;
        return 0;
    };
    if (wt_visit_entries(root.c_str(), 0, visit, &paths) || paths.empty())
        throw std::runtime_error("cannot enumerate native WMI page mappings");
    std::vector<std::vector<uint8_t>> maps;
    for (const auto &n : paths)
        maps.push_back(file_from_windows((root + "/" + n).c_str(), 64U << 20));
    return maps;
}
void ServicingDisk::use_task_baseline(TaskBaseline &baseline) {
    if (impl->task_baseline && impl->task_baseline != &baseline)
        throw std::logic_error("cannot replace a bound canonical task hive");
    impl->task_baseline = &baseline;
}
void ServicingDisk::task_rewritten(const std::string &uri) const {
    if (impl->task_baseline)
        impl->task_baseline->rewritten(uri);
}
void ServicingDisk::task_removed(const std::string &uri) const {
    if (impl->task_baseline)
        impl->task_baseline->removed(uri);
}
bool ServicingDisk::task_owned_elsewhere(const RegisteredTask &t) const {
    return impl->task_baseline &&
           (impl->task_baseline->was_rewritten(t.uri) || impl->task_baseline->retained_otherwise(t.uri, t.digest));
}
std::string ServicingDisk::prove_task_retention(const HiveEdit &software,
                                                const RegisteredTask &t) const {
    if (!impl->task_baseline)
        throw std::runtime_error("retained task requires the original canonical image: " + t.uri);
    return impl->task_baseline->verify(software, t);
}
void ServicingDisk::update_feature_tasks(HiveEdit &software, const std::vector<RegisteredTask> &previous,
                                         const std::vector<RegisteredTask> &incoming) {
    if (!impl->task_baseline)
        throw std::runtime_error("FeatureConfig update requires the original SOFTWARE hive");
    {
        TargetScope scope(impl->layout, true);
        const std::string prefix = "\\Microsoft\\Windows\\Flighting\\FeatureConfig\\";
        for (const auto &t : incoming) {
            if (!t.uri.starts_with(prefix))
                throw std::runtime_error("invalid FeatureConfig URI");
            const auto leaf = t.uri.substr(prefix.size());
            if (leaf.empty() || leaf.find_first_of("/\\") != std::string::npos ||
                wt_regular_file_state(
                    "/Windows/System32/Tasks/Microsoft/Windows/Flighting/FeatureConfig", leaf.c_str()) !=
                    0)
                throw std::runtime_error("cannot update a file-backed FeatureConfig task: " + t.uri);
        }
    }
    impl->task_baseline->update_feature_tasks(software, previous, incoming);
}
void ServicingDisk::use_wmi_baseline(WmiBaseline &baseline) {
    if (impl->wmi_baseline && impl->wmi_baseline != &baseline)
        throw std::logic_error("cannot replace a bound canonical WMI source");
    impl->wmi_baseline = &baseline;
}
void ServicingDisk::prove_wmi_retention(const std::string &mof, std::span<const uint8_t> bytes) const {
    if (!impl->wmi_baseline)
        throw std::runtime_error("WMI provider retention requires the original canonical image");
    impl->wmi_baseline->prove(mof, bytes,
                              [&](const std::string &p, size_t limit) { return read(p, limit); });
}
WmiPage ServicingDisk::wmi_page(WmiFile file, uint32_t physical, uint32_t minimum_pages) const {
    TargetScope scope(impl->layout, true);
    WmiPage page{};
    const char *path = file == WmiFile::index ? "/Windows/System32/wbem/Repository/INDEX.BTR"
                                              : "/Windows/System32/wbem/Repository/OBJECTS.DATA";
    if (wt_read_repository_page(path, physical, minimum_pages, page.data()))
        throw std::runtime_error(std::string("invalid or truncated WMI repository page: ") + path);
    return page;
}
std::vector<uint8_t> ServicingDisk::default_user_hive() const {
    auto profile = destination("$(runtime.userprofile)\\", "arm64");
    if (profile.empty() || profile == "/")
        throw std::runtime_error("invalid default user profile path");
    if (impl->hives) {
        std::string low = profile + "/NTUSER.DAT";
        for (auto &c : low)
            if (c >= 'A' && c <= 'Z')
                c = char(c - 'A' + 'a');
        if (low == "/users/default/ntuser.dat")
            return hive("NTUSER");
    }
    TargetScope scope(impl->layout, true);
    return file_from_windows((profile + "/NTUSER.DAT").c_str(), 128U << 20);
}
namespace {
std::string ascii_lower(std::string s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c = char(c - 'A' + 'a');
    return s;
}
// "/Windows/System32/config/<NAME>": a hive file, not a log or a subdirectory.
bool config_hive_path(const std::string &path) {
    constexpr std::string_view prefix = "/windows/system32/config/";
    auto lower = ascii_lower(path);
    return lower.size() > prefix.size() && lower.starts_with(prefix) &&
           lower.find_first_of("/.", prefix.size()) == lower.npos;
}
// A hive Windows did not close cleanly (a hard reset, a watchdog) holds its
// newest data in .LOG1/.LOG2. It is recovered here as the kernel would when
// loading it; the disk keeps the dirty file until a write replaces it with the
// recovered hive, whose sequence numbers are past every logged entry, so
// Windows ignores the old logs. Needs a read-only TargetScope.
Bytes config_hive_file(const std::string &path, size_t limit, ReplayedHiveMap &replayed) {
    auto bytes = file_from_windows(path.c_str(), limit);
    if (!hive_log::dirty(bytes))
        return bytes;
    const auto slash = path.rfind('/');
    const auto dir = path.substr(0, slash), leaf = path.substr(slash + 1);
    auto log = [&](const char *ext) {
        // Absent is an empty log; an unreadable one is never taken for absent.
        const int state = wt_regular_file_state(dir.c_str(), (leaf + ext).c_str());
        if (state < 0)
            throw std::runtime_error("cannot read the transaction log " + path + ext);
        return state ? file_from_windows((path + ext).c_str(), limit) : Bytes();
    };
    hive_log::Replay r;
    try {
        r = hive_log::replay(bytes, log(".LOG1"), log(".LOG2"));
    } catch (const std::exception &e) {
        throw std::runtime_error(path + " was not closed cleanly: " + e.what());
    }
    auto &slot = replayed[ascii_lower(path)];
    if (!slot.second || !slot.second->equals(r.hive))
        fprintf(stderr, "wintool: %s was not closed cleanly; replayed %u transaction log entr%s (sequence %u-%u, %s)\n",
                path.c_str(), r.entries, r.entries == 1 ? "y" : "ies", r.first, r.last, r.logs.c_str());
    slot = {std::make_shared<const wt_spill::SpillBlob>(bytes, "wt-hive-dirty"),
            std::make_shared<const wt_spill::SpillBlob>(r.hive, "wt-hive-replayed")};
    return std::move(r.hive);
}
// Zero-copy NTFS hive loader returning a malloc'd buffer for hivex_open_mem_owned.
void *config_hive_malloc(const std::string &path, size_t limit, ReplayedHiveMap &replayed, size_t &out_len) {
    void *ptr = nullptr;
    size_t len = 0;
    if (wt_get_ntfs_file(path.c_str(), &ptr, &len, limit)) {
        free(ptr);
        throw std::runtime_error("cannot read offline " + path);
    }
    if (!ptr || len < 4096) {
        free(ptr);
        throw std::runtime_error("invalid offline hive " + path);
    }
    if (!hive_log::dirty(std::span<const uint8_t>(static_cast<const uint8_t *>(ptr), len))) {
        out_len = len;
        return ptr;
    }
    Bytes bytes(static_cast<const uint8_t *>(ptr), static_cast<const uint8_t *>(ptr) + len);
    free(ptr);
    const auto slash = path.rfind('/');
    const auto dir = path.substr(0, slash), leaf = path.substr(slash + 1);
    auto log = [&](const char *ext) {
        const int state = wt_regular_file_state(dir.c_str(), (leaf + ext).c_str());
        if (state < 0)
            throw std::runtime_error("cannot read the transaction log " + path + ext);
        return state ? file_from_windows((path + ext).c_str(), limit) : Bytes();
    };
    hive_log::Replay r;
    try {
        r = hive_log::replay(bytes, log(".LOG1"), log(".LOG2"));
    } catch (const std::exception &e) {
        throw std::runtime_error(path + " was not closed cleanly: " + e.what());
    }
    auto &slot = replayed[ascii_lower(path)];
    if (!slot.second || !slot.second->equals(r.hive))
        fprintf(stderr, "wintool: %s was not closed cleanly; replayed %u transaction log entr%s (sequence %u-%u, %s)\n",
                path.c_str(), r.entries, r.entries == 1 ? "y" : "ies", r.first, r.last, r.logs.c_str());
    slot = {std::make_shared<const wt_spill::SpillBlob>(bytes, "wt-hive-dirty"),
            std::make_shared<const wt_spill::SpillBlob>(r.hive, "wt-hive-replayed")};
    void *out = malloc(r.hive.size());
    if (!out)
        throw std::bad_alloc();
    memcpy(out, r.hive.data(), r.hive.size());
    out_len = r.hive.size();
    return out;
}
HiveDigest digest_span(std::span<const uint8_t> data) {
    HiveDigest d;
    d.size = data.size();
    unsigned n = 0;
    if (!EVP_Digest(data.data(), data.size(), d.sha256.data(), &n, EVP_sha256(), nullptr) || n != 32)
        throw std::runtime_error("cannot hash hive");
    return d;
}
// Canonical hive name of a cacheable offline hive path, any case.
std::string cached_hive_name(const std::string &path) {
    std::string lower = path;
    for (auto &c : lower)
        if (c >= 'A' && c <= 'Z')
            c = char(c - 'A' + 'a');
    if (lower == "/windows/system32/smi/store/machine/schema.dat")
        return "SCHEMA";
    if (lower == "/users/default/ntuser.dat")
        return "NTUSER";
    constexpr std::string_view prefix = "/windows/system32/config/";
    if (lower.size() <= prefix.size() || !lower.starts_with(prefix))
        return {};
    auto leaf = lower.substr(prefix.size());
    for (const char *name : {"COMPONENTS", "SOFTWARE", "SYSTEM", "DRIVERS", "DEFAULT", "SAM", "SECURITY"}) {
        std::string folded = name;
        for (auto &c : folded)
            c = char(c - 'A' + 'a');
        if (leaf == folded)
            return name;
    }
    return {};
}
} // namespace
namespace {
// Serialize a live hive committed since its last read. hivex only appends:
// once the hive grew by half (or > 16 MiB) since the last compaction, compact
// it and drop the live HiveEdit so the next transaction opens the compact image.
void materialize_live(HiveCache &cache, const std::string &name, bool verify_readback = true) {
    if (cache.poisoned)
        throw std::runtime_error("offline hive cache abandoned after a failed registry transaction");
    if (!cache.dirty.erase(name))
        return;
    auto &floor = cache.compacted[name];
    if (!floor) {
        auto cit = cache.current.find(name);
        if (cit != cache.current.end() && cit->second)
            floor = cit->second->size();
    }
    auto blob = cache.live.at(name)->finish_to_blob(verify_readback);
    if (!floor)
        floor = blob->size();
    bool compacted = false;
    if (blob->size() > floor + std::min<size_t>(floor / 2, 16U << 20)) {
        // Release the old open HiveEdit AND any other unpinned clean live hives
        // BEFORE compacting so compact_hive_blob never overlaps with another live hive.
        cache.live.erase(name);
        cache.live_tick.erase(name);
        cache.current.erase(name);
        for (auto it = cache.live.begin(); it != cache.live.end();) {
            if (it->second && it->second.use_count() == 1 && !cache.dirty.contains(it->first)) {
                cache.live_tick.erase(it->first);
                it = cache.live.erase(it);
            } else {
                ++it;
            }
        }
        wt_spill::trim_heap();
        blob = compact_hive_blob(*blob);
        floor = blob->size();
        compacted = true;
    }
    cache.current[name] = std::move(blob);
    if (compacted)
        wt_spill::trim_heap();
}
size_t estimated_live_bytes(const HiveCache &cache) {
    size_t sum = 0;
    for (const auto &[k, ptr] : cache.live) {
        if (!ptr)
            continue;
        size_t sz = ptr->raw_size();
        if (!sz) {
            if (auto it = cache.current.find(k); it != cache.current.end() && it->second)
                sz = it->second->size();
            else if (auto fit = cache.compacted.find(k); fit != cache.compacted.end() && fit->second)
                sz = fit->second;
            else
                sz = 32U << 20;
        }
        // libhivex holds the hive buffer + 1/32 bitmap + compact NodeIndex (~1.25x on-disk size).
        sum += sz + sz / 4;
    }
    return sum;
}
void evict_cold_live_hives(HiveCache &cache, const std::string &keep, size_t incoming, size_t max_bytes,
                           bool verify_readback = true) {
    bool evicted_any = false;
    while (estimated_live_bytes(cache) + incoming > max_bytes) {
        std::string victim;
        uint64_t oldest = UINT64_MAX;
        for (const auto &[k, ptr] : cache.live) {
            if (k == keep || !ptr || ptr.use_count() > 1)
                continue;
            uint64_t t = cache.live_tick.contains(k) ? cache.live_tick.at(k) : 0;
            if (t < oldest) {
                oldest = t;
                victim = k;
            }
        }
        if (victim.empty())
            break;
        materialize_live(cache, victim, verify_readback);
        cache.live.erase(victim);
        cache.live_tick.erase(victim);
        evicted_any = true;
    }
    if (evicted_any)
        wt_spill::trim_heap();
}
} // namespace
static std::string offline_hive_file(const std::string &name);
std::shared_ptr<HiveEdit> ServicingDisk::live_hive(const std::string &name) {
    if (!impl->hives || !impl->hives->live_edits ||
        (name != "COMPONENTS" && name != "SOFTWARE" && name != "SYSTEM" && name != "DRIVERS" &&
         name != "SCHEMA" && name != "DEFAULT" && name != "NTUSER"))
        return nullptr;
    if (impl->hives->poisoned)
        throw std::runtime_error("offline hive cache abandoned after a failed registry transaction");
    auto &slot = impl->hives->live[name];
    impl->hives->live_tick[name] = ++impl->hives->live_clock;
    if (!slot) {
        // Keep open libhivex heap bounded on low-memory devices while allowing
        // hot hives to stay live together without thrashing.
        size_t max_live = 280U << 20;
        if (const char *env = std::getenv("WINTOOL_LIVE_HIVE_MIB"); env && *env) {
            unsigned long mib = std::strtoul(env, nullptr, 10);
            if (mib >= 32 && mib <= 2048)
                max_live = size_t(mib) << 20;
        }
        size_t sz = 32U << 20;
        if (auto cit = impl->hives->current.find(name); cit != impl->hives->current.end() && cit->second)
            sz = cit->second->size();
        else if (auto fit = impl->hives->compacted.find(name); fit != impl->hives->compacted.end() && fit->second)
            sz = fit->second;
        size_t incoming = sz + sz / 4;
        evict_cold_live_hives(*impl->hives, name, incoming,
                              wt_spill::current_rss_mib() >= 425 ? 0 : max_live, !impl->fast_build);
        if (auto cit = impl->hives->current.find(name); cit != impl->hives->current.end() && cit->second) {
            slot = std::make_shared<HiveEdit>(*cit->second);
        } else {
            // Direct zero-copy, zero-LZ4 open from NTFS directly into hivex_open_mem_owned.
            const std::string path = offline_hive_file(name);
            size_t raw_len = 0;
            void *raw_buf = nullptr;
            {
                TargetScope scope(impl->layout, true);
                raw_buf = config_hive_malloc(path, 256U << 20, impl->replayed, raw_len);
            }
            if (!impl->hives->on_disk_digest.contains(name)) {
                auto rit = impl->replayed.find(ascii_lower(path));
                if (rit != impl->replayed.end() && rit->second.first) {
                    const auto &disk_blob = *rit->second.first;
                    HiveDigest d;
                    d.size = disk_blob.size();
                    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
                    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
                        free(raw_buf);
                        throw std::runtime_error("cannot hash hive");
                    }
                    std::vector<uint8_t> buf(std::min<size_t>(size_t(disk_blob.size()), 262144));
                    for (uint64_t off = 0; off < disk_blob.size();) {
                        size_t take = std::min<size_t>(buf.size(), size_t(disk_blob.size() - off));
                        disk_blob.pread_exact(off, buf.data(), take);
                        EVP_DigestUpdate(ctx.get(), buf.data(), take);
                        off += take;
                    }
                    unsigned dn = 0;
                    EVP_DigestFinal_ex(ctx.get(), d.sha256.data(), &dn);
                    impl->hives->on_disk_digest[name] = d;
                } else {
                    impl->hives->on_disk_digest[name] =
                        digest_span(std::span<const uint8_t>(static_cast<const uint8_t *>(raw_buf), raw_len));
                }
            }
            if (!impl->hives->compacted[name])
                impl->hives->compacted[name] = raw_len;
            slot = std::make_shared<HiveEdit>(raw_buf, raw_len);
        }
        impl->hives->live_tick[name] = ++impl->hives->live_clock;
        wt_spill::log_rss(("live_hive:" + name).c_str());
    }
    return slot;
}
void ServicingDisk::live_hive_committed(const std::string &name) {
    if (name == "SOFTWARE" && !impl->fast_build)
        impl->paths.reset();
    if (auto cit = impl->hives->current.find(name); cit != impl->hives->current.end() && cit->second) {
        if (!impl->hives->compacted[name])
            impl->hives->compacted[name] = cit->second->size();
        impl->hives->current.erase(cit);
    }
    impl->hives->dirty.insert(name);
}
void ServicingDisk::poison_live_hives() {
    if (!impl->hives)
        return;
    impl->hives->poisoned = true;
    impl->hives->live.clear();
    impl->hives->dirty.clear();
}
std::vector<uint8_t> ServicingDisk::read(const std::string &path, size_t limit) const {
    // \Windows, or another CSI destination root (Program Files\Windows Defender).
    // The roots are loaded again after a committed SOFTWARE hive (a language
    // pack's deferred MFLs, read after its last package).
    if (!path.starts_with("/Windows/") && !impl->paths)
        (void)destination("$(runtime.windows)", "amd64");
    if ((!path.starts_with("/Windows/") && (!impl->paths || !impl->paths->permits(path))) ||
        path.find_first_of(":\\") != path.npos || limit > (1ULL << 30))
        throw std::runtime_error("invalid offline Windows read: " + path);
    for (const auto &p : fs::path(path))
        if (p == "." || p == "..")
            throw std::runtime_error("invalid offline Windows path");
    // A hive changed in the cache is not on NTFS until flush_hives().
    if (impl->hives)
        if (auto name = cached_hive_name(path); !name.empty()) {
            materialize_live(*impl->hives, name, !impl->fast_build);
            if (auto it = impl->hives->current.find(name); it != impl->hives->current.end()) {
                if (it->second->size() > limit)
                    throw std::runtime_error("oversized offline Windows file");
                return it->second->read_all();
            }
        }
    const std::string packages = "/Windows/servicing/Packages/";
    {
        TargetScope scope(impl->layout, true);
        if (config_hive_path(path))
            return config_hive_file(path, limit, impl->replayed);
        try {
            return file_from_windows(path.c_str(), limit);
        } catch (const std::runtime_error &) {
            if (!path.starts_with(packages) || path.find('/', packages.size()) != path.npos)
                throw;
        }
    }
    // A MumX v2 update keeps its package metadata in a container.
    auto held = container_metadata(path.substr(packages.size()));
    if (held.empty() || held.size() > limit)
        throw std::runtime_error("cannot read deployed " + path);
    return held;
}
// The file of an offline hive wintool edits. DEFAULT (HKU\.DEFAULT) and NTUSER,
// the default user profile's NTUSER.DAT, are never in the servicing hive cache.
static std::string offline_hive_file(const std::string &name) {
    char path[1100];
    if (wt_hive_path(name.c_str(), path, sizeof path))
        throw std::runtime_error("cannot read or write registry hive " + name + ": not a hive wintool supports");
    return path;
}
static HiveDigest digest_blob(const wt_spill::SpillBlob &blob) {
    HiveDigest d;
    d.size = blob.size();
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1)
        throw std::runtime_error("cannot hash hive");
    std::vector<uint8_t> buf(std::min<size_t>(size_t(blob.size()), 262144));
    for (uint64_t off = 0; off < blob.size();) {
        size_t take = std::min<size_t>(buf.size(), size_t(blob.size() - off));
        blob.pread_exact(off, buf.data(), take);
        if (EVP_DigestUpdate(ctx.get(), buf.data(), take) != 1)
            throw std::runtime_error("cannot hash hive");
        off += take;
    }
    unsigned n = 0;
    if (EVP_DigestFinal_ex(ctx.get(), d.sha256.data(), &n) != 1 || n != 32)
        throw std::runtime_error("cannot finalize hive hash");
    return d;
}
std::shared_ptr<const wt_spill::SpillBlob> ServicingDisk::hive_blob(const std::string &name) const {
    const std::string path = offline_hive_file(name); // refuses an unknown hive
    if (impl->hives) {
        materialize_live(*impl->hives, name, !impl->fast_build);
        if (auto it = impl->hives->current.find(name); it != impl->hives->current.end())
            return it->second;
    }
    std::vector<uint8_t> bytes;
    {
        TargetScope scope(impl->layout, true);
        bytes = config_hive_file(path, 256U << 20, impl->replayed);
    }
    auto shared = std::make_shared<const wt_spill::SpillBlob>(bytes, "wt-hive-cur");
    bytes.clear();
    bytes.shrink_to_fit();
    if (impl->hives) {
        impl->hives->current[name] = shared;
        auto it = impl->replayed.find(ascii_lower(path));
        const auto &disk_blob = it == impl->replayed.end() ? *shared : *it->second.first;
        impl->hives->on_disk_digest[name] = digest_blob(disk_blob);
    }
    return shared;
}
std::vector<uint8_t> ServicingDisk::hive(const std::string &name) const {
    return hive_blob(name)->read_all();
}
HiveCache *ServicingDisk::hive_cache() const {
    return impl->hives;
}
void ServicingDisk::use_hive_cache(HiveCache *cache) {
    impl->hives = cache;
}
void ServicingDisk::replace_hive_blob(const std::string &name, const wt_spill::SpillBlob &before,
                                      const wt_spill::SpillBlob &after) {
    if (name == "SOFTWARE")
        impl->paths.reset();
    if (impl->hives) {
        auto it = impl->hives->current.find(name);
        if (it == impl->hives->current.end() || !it->second->equals(before))
            throw std::runtime_error("cached " + name + " hive changed underneath the transaction");
        if (after.size() < 4096 || after.size() > (256U << 20))
            throw std::runtime_error("invalid offline " + name + " hive size");
        auto &floor = impl->hives->compacted[name];
        if (!floor)
            floor = before.size();
        if (after.size() > floor + std::min<size_t>(floor / 2, 16U << 20)) {
            auto next = compact_hive_blob(after);
            floor = next->size();
            it->second = std::move(next);
            wt_spill::trim_heap();
        } else {
            it->second = after.clone("wt-hive-cur");
        }
        return;
    }
    const wt_spill::SpillBlob *stored_blob = &before;
    auto replayed = impl->replayed.find(ascii_lower(offline_hive_file(name)));
    if (replayed != impl->replayed.end() && replayed->second.second && replayed->second.second->equals(before))
        stored_blob = replayed->second.first.get();
    {
        TargetScope scope(impl->layout, false);
        failure.clear();
        if (wt_replace_hive_cb(name.c_str(), wt_spill::SpillBlob::read_cb,
                               const_cast<wt_spill::SpillBlob *>(stored_blob), stored_blob->size(),
                               wt_spill::SpillBlob::read_cb, const_cast<wt_spill::SpillBlob *>(&after),
                               after.size()))
            replace_failed("replace offline " + name + " hive");
    }
    if (replayed != impl->replayed.end())
        impl->replayed.erase(replayed);
    if (!impl->fast_build) {
        TargetScope scope(impl->layout, true);
        if (wt_verify_ntfs_file_cb(offline_hive_file(name).c_str(), wt_spill::SpillBlob::read_cb,
                                   const_cast<wt_spill::SpillBlob *>(&after), after.size()))
            throw std::runtime_error("NTFS hive readback mismatch: " + name);
    }
    wt_spill::trim_heap();
}
void ServicingDisk::replace_hive(const std::string &name, std::span<const uint8_t> before,
                                 std::span<const uint8_t> after) {
    wt_spill::SpillBlob b(before, "wt-hive-b"), a(after, "wt-hive-a");
    replace_hive_blob(name, b, a);
}
void ServicingDisk::trim_live_hives(size_t max_bytes, const std::function<void()> &on_work) {
    if (!impl->hives || !impl->hives->live_edits || impl->hives->poisoned)
        return;
    // Periodically compact any live hive that has accumulated append-only
    // libhivex bloat so its in-memory heap stays compact without NTFS churn.
    std::vector<std::string> bloated;
    const bool high_rss = wt_spill::current_rss_mib() >= 430;
    for (const auto &[k, ptr] : impl->hives->live) {
        if (!ptr || ptr.use_count() != 1)
            continue;
        const size_t floor = impl->hives->compacted.contains(k) ? impl->hives->compacted.at(k) : 0;
        const size_t cur_sz = ptr->raw_size();
        if ((floor > 0 && cur_sz > floor + (14U << 20)) ||
            ptr->total_changed() >= 30000 || (high_rss && ptr->total_changed() >= 5000))
            bloated.push_back(k);
    }
    if (!bloated.empty() && on_work)
        on_work();
    for (const auto &k : bloated) {
        auto it = impl->hives->live.find(k);
        if (it == impl->hives->live.end() || !it->second || it->second.use_count() != 1)
            continue;
        const size_t cur_sz = it->second->raw_size();
        const size_t cur_changes = it->second->total_changed();
        // Make room by evicting other cold hives before compacting a large hive.
        if (wt_spill::current_rss_mib() + (cur_sz >> 20) > 425)
            evict_cold_live_hives(*impl->hives, k, cur_sz, 0, !impl->fast_build);
        auto edit = std::move(it->second);
        impl->hives->live.erase(k);
        impl->hives->live_tick.erase(k);
        auto raw = edit->commit_raw_span();
        auto &floor = impl->hives->compacted[k];
        if (!floor)
            floor = raw.size();
        if (const char *e = std::getenv("WINTOOL_MEM_LOG"); e && *e && *e != '0')
            fprintf(stderr, "[mem] trim_bloat:%s raw=%zuMiB floor=%zuMiB changes=%zu\n",
                    k.c_str(), raw.size() >> 20, floor >> 20, cur_changes);
        std::shared_ptr<const wt_spill::SpillBlob> compact_blob;
        if (raw.size() >= (32U << 20) ||
            wt_spill::current_rss_mib() + wt_mem::hive_compact_extra_mib(raw.size(), true, false) >= 445) {
            auto raw_blob = edit->commit_and_detach_to_blob();
            edit.reset();
            impl->hives->current.erase(k);
            wt_spill::trim_heap_deep();
            compact_blob = compact_hive_blob_streaming(*raw_blob);
            raw_blob.reset();
            wt_spill::trim_heap_deep();
        } else {
            compact_blob = compact_hive_to_blob(raw);
            edit.reset();
            impl->hives->current.erase(k);
            wt_spill::trim_heap_deep();
        }
        floor = compact_blob->size();
        const bool keep_live = (k == "COMPONENTS" || k == "SOFTWARE") &&
                               wt_spill::current_rss_mib() + (floor >> 20) <= 385;
        if (keep_live) {
            void *buf = compact_blob->read_all_malloc();
            compact_blob.reset();
            impl->hives->live[k] = std::make_shared<HiveEdit>(buf, floor);
            impl->hives->live_tick[k] = ++impl->hives->live_clock;
            impl->hives->dirty.insert(k);
        } else {
            impl->hives->current[k] = std::move(compact_blob);
            impl->hives->dirty.erase(k);
        }
        wt_spill::trim_heap();
    }
    evict_cold_live_hives(*impl->hives, "", 0, max_bytes, !impl->fast_build);
}
void ServicingDisk::clear_checkpoint_caches() {
    if (!impl->fast_build) {
        impl->staged.clear();
        ++sxs_generation;
    }
    impl->verified_catalogs.clear();
    wt_spill::trim_heap();
}
void ServicingDisk::release_live_hives() {
    if (!impl->hives)
        return;
    if (impl->hives->poisoned)
        throw std::runtime_error("offline hive cache abandoned after a failed registry transaction");
    for (auto it = impl->hives->live.begin(); it != impl->hives->live.end();) {
        if (!impl->hives->dirty.contains(it->first)) {
            impl->hives->live_tick.erase(it->first);
            it = impl->hives->live.erase(it);
        } else {
            ++it;
        }
    }
    wt_spill::trim_heap();
    std::vector<std::string> dirty_order(impl->hives->dirty.begin(), impl->hives->dirty.end());
    std::sort(dirty_order.begin(), dirty_order.end(), [&](const std::string &a, const std::string &b) {
        size_t sa = impl->hives->live.contains(a) && impl->hives->live.at(a) ? impl->hives->live.at(a)->raw_size() : 0;
        size_t sb = impl->hives->live.contains(b) && impl->hives->live.at(b) ? impl->hives->live.at(b)->raw_size() : 0;
        return sa < sb;
    });
    for (const auto &name : dirty_order) {
        impl->hives->dirty.erase(name);
        auto edit = std::move(impl->hives->live.at(name));
        impl->hives->live.erase(name);
        impl->hives->live_tick.erase(name);
        auto blob = edit->finish_to_blob(!impl->fast_build);
        edit.reset();
        impl->hives->current[name] = std::move(blob);
        wt_spill::trim_heap_deep();
    }
    impl->hives->live.clear();
    impl->hives->live_tick.clear();
    wt_spill::trim_heap_deep();
}
void ServicingDisk::flush_hives(bool force_compact) {
    if (!impl->hives)
        return;
    if (impl->hives->poisoned)
        throw std::runtime_error("offline hive cache abandoned after a failed registry transaction");
    auto write_hive_span = [&](const std::string &name, std::span<const uint8_t> data, HiveDigest &stored,
                               const HiveDigest &cur_digest) {
        struct SpanReader {
            const uint8_t *ptr;
            size_t len;
        } rctx{data.data(), data.size()};
        auto span_read_cb = +[](void *ctx, uint64_t off, void *dst, size_t n) -> int {
            auto *r = static_cast<SpanReader *>(ctx);
            if (off > r->len || n > r->len - off)
                return -1;
            memcpy(dst, r->ptr + off, n);
            return 0;
        };
        {
            TargetScope scope(impl->layout, false);
            failure.clear();
            struct ShaVerifyCtx {
                std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> md{EVP_MD_CTX_new(), EVP_MD_CTX_free};
                std::array<uint8_t, 32> expected;
                bool ok = false;
            } vctx;
            vctx.expected = stored.sha256;
            vctx.ok = vctx.md && EVP_DigestInit_ex(vctx.md.get(), EVP_sha256(), nullptr) == 1;
            auto vfeed = +[](void *ctx, const void *src, size_t n) -> int {
                auto *v = static_cast<ShaVerifyCtx *>(ctx);
                if (!v->ok || EVP_DigestUpdate(v->md.get(), src, n) != 1) {
                    v->ok = false;
                    return -1;
                }
                return 0;
            };
            auto vdone = +[](void *ctx) -> int {
                auto *v = static_cast<ShaVerifyCtx *>(ctx);
                std::array<uint8_t, 32> got{};
                unsigned len = 0;
                if (!v->ok || EVP_DigestFinal_ex(v->md.get(), got.data(), &len) != 1 || len != 32 ||
                    got != v->expected)
                    return -1;
                return 0;
            };
            if (wt_replace_hive_checked_cb(name.c_str(), size_t(stored.size), vfeed, &vctx, vdone,
                                           span_read_cb, &rctx, data.size()))
                replace_failed("replace offline " + name + " hive");
        }
        impl->replayed.erase(ascii_lower(offline_hive_file(name)));
        if (!impl->fast_build) {
            TargetScope scope(impl->layout, true);
            if (wt_verify_ntfs_file_mem(offline_hive_file(name).c_str(), data.data(), data.size()))
                throw std::runtime_error("NTFS hive readback mismatch: " + name);
        }
        stored = cur_digest;
    };
    auto write_hive_blob = [&](const std::string &name, const wt_spill::SpillBlob &blob, HiveDigest &stored,
                               const HiveDigest &cur_digest) {
        {
            TargetScope scope(impl->layout, false);
            failure.clear();
            struct ShaVerifyCtx {
                std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> md{EVP_MD_CTX_new(), EVP_MD_CTX_free};
                std::array<uint8_t, 32> expected;
                bool ok = false;
            } vctx;
            vctx.expected = stored.sha256;
            vctx.ok = vctx.md && EVP_DigestInit_ex(vctx.md.get(), EVP_sha256(), nullptr) == 1;
            auto vfeed = +[](void *ctx, const void *src, size_t n) -> int {
                auto *v = static_cast<ShaVerifyCtx *>(ctx);
                if (!v->ok || EVP_DigestUpdate(v->md.get(), src, n) != 1) {
                    v->ok = false;
                    return -1;
                }
                return 0;
            };
            auto vdone = +[](void *ctx) -> int {
                auto *v = static_cast<ShaVerifyCtx *>(ctx);
                std::array<uint8_t, 32> got{};
                unsigned len = 0;
                if (!v->ok || EVP_DigestFinal_ex(v->md.get(), got.data(), &len) != 1 || len != 32 ||
                    got != v->expected)
                    return -1;
                return 0;
            };
            if (wt_replace_hive_checked_cb(name.c_str(), size_t(stored.size), vfeed, &vctx, vdone,
                                           wt_spill::SpillBlob::read_cb,
                                           const_cast<wt_spill::SpillBlob *>(&blob), blob.size()))
                replace_failed("replace offline " + name + " hive");
        }
        impl->replayed.erase(ascii_lower(offline_hive_file(name)));
        if (!impl->fast_build) {
            TargetScope scope(impl->layout, true);
            if (wt_verify_ntfs_file_cb(offline_hive_file(name).c_str(), wt_spill::SpillBlob::read_cb,
                                       const_cast<wt_spill::SpillBlob *>(&blob), blob.size()))
                throw std::runtime_error("NTFS hive readback mismatch: " + name);
        }
        stored = cur_digest;
    };
    // Drop clean live hives first to maximize compaction headroom.
    for (auto it = impl->hives->live.begin(); it != impl->hives->live.end();) {
        if (!impl->hives->dirty.contains(it->first)) {
            impl->hives->live_tick.erase(it->first);
            it = impl->hives->live.erase(it);
        } else {
            ++it;
        }
    }
    wt_spill::trim_heap();
    // Flush dirty live hives SMALLEST-FIRST so smaller hives (SCHEMA, DRIVERS,
    // SYSTEM, COMPONENTS) are written and freed before compacting 100+ MiB SOFTWARE,
    // and stream compacted output into an LZ4 SpillBlob instead of a second flat buffer.
    std::vector<std::string> dirty_order(impl->hives->dirty.begin(), impl->hives->dirty.end());
    std::sort(dirty_order.begin(), dirty_order.end(), [&](const std::string &a, const std::string &b) {
        size_t sa = impl->hives->live.contains(a) && impl->hives->live.at(a) ? impl->hives->live.at(a)->raw_size() : 0;
        size_t sb = impl->hives->live.contains(b) && impl->hives->live.at(b) ? impl->hives->live.at(b)->raw_size() : 0;
        return sa < sb;
    });
    std::set<std::string> flushed_live;
    for (const auto &name : dirty_order) {
        impl->hives->dirty.erase(name);
        auto edit = std::move(impl->hives->live.at(name));
        impl->hives->live.erase(name);
        impl->hives->live_tick.erase(name);
        impl->hives->current.erase(name);
        auto raw = edit->commit_raw_span();
        auto &stored = impl->hives->on_disk_digest.at(name);
        auto cur_digest = digest_span(raw);
        if (stored.size != cur_digest.size || stored.sha256 != cur_digest.sha256) {
            size_t &floor = impl->hives->compacted[name];
            if (!floor)
                floor = size_t(stored.size);
            const bool need_compact =
                force_compact ? (raw.size() != floor)
                              : (floor > 0 && raw.size() > floor + (12U << 20));
            if (need_compact) {
                std::shared_ptr<const wt_spill::SpillBlob> compact_blob;
                if (raw.size() >= (32U << 20) ||
                    wt_spill::current_rss_mib() + wt_mem::hive_compact_extra_mib(raw.size(), true, false) >= 445) {
                    auto raw_blob = edit->commit_and_detach_to_blob();
                    edit.reset();
                    wt_spill::trim_heap_deep();
                    compact_blob = compact_hive_blob_streaming(*raw_blob);
                    raw_blob.reset();
                    wt_spill::trim_heap_deep();
                } else {
                    compact_blob = compact_hive_to_blob(raw);
                    edit.reset();
                    wt_spill::trim_heap_deep();
                }
                floor = compact_blob->size();
                cur_digest = digest_blob(*compact_blob);
                wt_spill::log_rss(("flush_hives:compact:" + name).c_str());
                write_hive_blob(name, *compact_blob, stored, cur_digest);
            } else {
                write_hive_span(name, raw, stored, cur_digest);
                edit.reset();
            }
        } else {
            edit.reset();
        }
        flushed_live.insert(name);
        wt_spill::trim_heap_deep();
    }
    impl->hives->live.clear();
    impl->hives->live_tick.clear();
    wt_spill::log_rss("flush_hives:live_cleared");
    for (auto &[name, current] : impl->hives->current) {
        if (flushed_live.contains(name) || !current)
            continue;
        auto &stored = impl->hives->on_disk_digest.at(name);
        auto cur_digest = digest_blob(*current);
        if (stored.size == cur_digest.size && stored.sha256 == cur_digest.sha256)
            continue;
        size_t &floor = impl->hives->compacted[name];
        if (!floor)
            floor = size_t(stored.size);
        const bool need_compact =
            force_compact ? (current->size() != floor)
                          : (floor > 0 && current->size() > floor + (12U << 20));
        if (need_compact) {
            auto compact_blob = compact_hive_blob(*current);
            current.reset();
            wt_spill::trim_heap_deep();
            floor = compact_blob->size();
            cur_digest = digest_blob(*compact_blob);
            wt_spill::log_rss(("flush_hives:compact:" + name).c_str());
            write_hive_blob(name, *compact_blob, stored, cur_digest);
            current = std::move(compact_blob);
            wt_spill::trim_heap();
            continue;
        }
        write_hive_blob(name, *current, stored, cur_digest);
        wt_spill::trim_heap();
    }
    if (!impl->fast_build)
        (void)flush_ntfs_cache_safe();
}
size_t ServicingDisk::estimated_flush_extra_mib() const {
    if (!impl->hives || impl->hives->poisoned)
        return 0;
    const bool force_compact = !impl->fast_build;
    // Account for clean live hives that flush_hives() drops before compacting,
    // plus smaller dirty live hives flushed and freed smallest-first.
    size_t freed_before_mib = 0;
    for (const auto &[name, ptr] : impl->hives->live) {
        if (ptr && !impl->hives->dirty.contains(name))
            freed_before_mib += (ptr->raw_size() >> 20);
    }
    struct DirtyItem {
        std::string name;
        size_t raw_size;
    };
    std::vector<DirtyItem> dirty_live;
    for (const auto &name : impl->hives->dirty) {
        auto it = impl->hives->live.find(name);
        if (it != impl->hives->live.end() && it->second)
            dirty_live.push_back({name, it->second->raw_size()});
    }
    std::sort(dirty_live.begin(), dirty_live.end(),
              [](const DirtyItem &a, const DirtyItem &b) { return a.raw_size < b.raw_size; });
    size_t max_net_extra = 0;
    for (const auto &item : dirty_live) {
        size_t floor = impl->hives->compacted.contains(item.name) ? impl->hives->compacted.at(item.name) : 0;
        if (!floor && impl->hives->on_disk_digest.contains(item.name))
            floor = size_t(impl->hives->on_disk_digest.at(item.name).size);
        const bool need_compact =
            force_compact ? (item.raw_size != floor) : (floor > 0 && item.raw_size > floor + (12U << 20));
        if (need_compact) {
            const bool detach = item.raw_size >= (32U << 20);
            const size_t extra = wt_mem::hive_compact_extra_mib(item.raw_size, true, detach);
            const size_t net = extra > freed_before_mib ? (extra - freed_before_mib) : 0;
            max_net_extra = std::max(max_net_extra, net);
        }
        freed_before_mib += (item.raw_size >> 20);
    }
    for (const auto &[name, current] : impl->hives->current) {
        if (!current || impl->hives->dirty.contains(name))
            continue;
        size_t floor = impl->hives->compacted.contains(name) ? impl->hives->compacted.at(name) : 0;
        if (!floor && impl->hives->on_disk_digest.contains(name))
            floor = size_t(impl->hives->on_disk_digest.at(name).size);
        const bool need_compact =
            force_compact ? (current->size() != floor) : (floor > 0 && current->size() > floor + (12U << 20));
        if (need_compact) {
            const size_t extra = wt_mem::hive_compact_extra_mib(current->size(), false, true);
            const size_t net = extra > freed_before_mib ? (extra - freed_before_mib) : 0;
            max_net_extra = std::max(max_net_extra, net);
        }
    }
    return max_net_extra;
}
void ServicingDisk::flush_hives_and_clear(bool force_compact) {
    flush_hives(force_compact || !impl->fast_build);
    if (!impl->hives)
        return;
    impl->hives->current.clear();
    // Preserve impl->hives->compacted so future mid-checkpoint flushes and
    // trim_live_hives keep the exact compacted floor and prevent SOFTWARE bloat!
    impl->hives->on_disk_digest.clear();
    wt_spill::trim_heap_deep();
    wt_spill::log_rss("flush_hives:cleared_all");
}
void ServicingDisk::replace_wmi_file(const std::string &leaf, std::span<const uint8_t> before,
                                     std::span<const uint8_t> after) {
    {
        TargetScope scope(impl->layout, false);
        failure.clear();
        if (wt_replace_wmi(leaf.c_str(), before.data(), before.size(), after.data(), after.size()))
            replace_failed("replace WMI repository file " + leaf + " (" + std::to_string(before.size()) + " -> " +
                           std::to_string(after.size()) + " bytes)");
    }
    if (!impl->fast_build && !std::ranges::equal(read("/Windows/System32/wbem/Repository/" + leaf, 256U << 20), after))
        throw std::runtime_error("WMI repository readback mismatch: " + leaf);
    if (impl->wmi_baseline)
        impl->wmi_baseline->committed(leaf, after);
}
void ServicingDisk::replace_wmi_file_checked(const std::string &leaf, size_t old_size,
                                             const std::array<uint8_t, 32> &old_sha256,
                                             std::span<const uint8_t> after) {
    {
        TargetScope scope(impl->layout, false);
        failure.clear();
        struct SpanReader {
            const uint8_t *ptr;
            size_t len;
        } rctx{after.data(), after.size()};
        auto span_read_cb = +[](void *ctx, uint64_t off, void *dst, size_t n) -> int {
            auto *r = static_cast<SpanReader *>(ctx);
            if (off > r->len || n > r->len - off)
                return -1;
            memcpy(dst, r->ptr + off, n);
            return 0;
        };
        struct ShaVerifyCtx {
            std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> md{EVP_MD_CTX_new(), EVP_MD_CTX_free};
            std::array<uint8_t, 32> expected;
            bool ok = false;
        } vctx;
        vctx.expected = old_sha256;
        vctx.ok = vctx.md && EVP_DigestInit_ex(vctx.md.get(), EVP_sha256(), nullptr) == 1;
        auto vfeed = +[](void *ctx, const void *src, size_t n) -> int {
            auto *v = static_cast<ShaVerifyCtx *>(ctx);
            if (!v->ok || EVP_DigestUpdate(v->md.get(), src, n) != 1) {
                v->ok = false;
                return -1;
            }
            return 0;
        };
        auto vdone = +[](void *ctx) -> int {
            auto *v = static_cast<ShaVerifyCtx *>(ctx);
            if (!v->ok)
                return -1;
            uint8_t got[32];
            unsigned dn = 0;
            if (EVP_DigestFinal_ex(v->md.get(), got, &dn) != 1 || dn != 32)
                return -1;
            return memcmp(got, v->expected.data(), 32) == 0 ? 0 : -1;
        };
        if (wt_replace_wmi_checked_cb(leaf.c_str(), old_size, vfeed, &vctx, vdone, span_read_cb, &rctx,
                                      after.size()))
            replace_failed("replace WMI repository file " + leaf + " (" + std::to_string(old_size) + " -> " +
                           std::to_string(after.size()) + " bytes)");
    }
    if (!impl->fast_build && !std::ranges::equal(read("/Windows/System32/wbem/Repository/" + leaf, 256U << 20), after))
        throw std::runtime_error("WMI repository readback mismatch: " + leaf);
    if (impl->wmi_baseline)
        impl->wmi_baseline->committed(leaf, after);
}
void ServicingDisk::defer_retained_mof_batch(std::vector<wmi::MofSource> &&batch) {
    if (!batch.empty())
        impl->deferred_retained_mofs.push_back(std::move(batch));
}
bool ServicingDisk::has_deferred_retained_mofs() const {
    return !impl->deferred_retained_mofs.empty();
}
void ServicingDisk::flush_retained_mofs(const std::map<std::string, std::vector<uint8_t>> *preloaded) {
    if (impl->deferred_retained_mofs.empty())
        return;
    auto batches = std::move(impl->deferred_retained_mofs);
    impl->deferred_retained_mofs.clear();
    const std::string root = "/Windows/System32/wbem/Repository/";
    auto run_with = [&](wmi::Repository &repo) {
        for (const auto &mofs : batches) {
            if (mofs.empty())
                continue;
            std::vector<const wmi::MofSource *> order;
            order.reserve(mofs.size());
            for (const auto &m : mofs)
                order.push_back(&m);
            auto report = wmi::compile_mof_classes(repo, order, 0);
            if (!(report.added == 0 || (report.changed == 0 && report.unchanged == 0)))
                throw std::runtime_error("retained MOF classes are missing from the WMI repository");
        }
    };
    if (preloaded) {
        wmi::Repository repo({preloaded->at("MAPPING1.MAP"), preloaded->at("MAPPING2.MAP"),
                              preloaded->at("MAPPING3.MAP")},
                             preloaded->at("INDEX.BTR"), preloaded->at("OBJECTS.DATA"));
        run_with(repo);
    } else {
        auto file = [&](const char *leaf) { return read(root + leaf, 256U << 20); };
        wmi::Repository repo({file("MAPPING1.MAP"), file("MAPPING2.MAP"), file("MAPPING3.MAP")},
                             file("INDEX.BTR"), file("OBJECTS.DATA"));
        run_with(repo);
    }
}
void ServicingDisk::replace_start_menu(const std::string &relative, std::span<const uint8_t> before,
                                       std::span<const uint8_t> after) {
    TargetScope scope(impl->layout, false);
    if (wt_replace_start_menu(relative.c_str(), before.data(), before.size(), after.data(), after.size()))
        throw std::system_error(errno, std::generic_category(), "update Start Menu file " + relative);
    if (!std::ranges::equal(read("/ProgramData/Microsoft/Windows/Start Menu/Programs/" + relative, 1U << 20), after))
        throw std::runtime_error("Start Menu file readback mismatch: " + relative);
}
void ServicingDisk::replace_sysprep(const std::string &stage,std::span<const uint8_t> before, std::span<const uint8_t> after) {
    TargetScope scope(impl->layout, false);
    if (wt_replace_sysprep(stage.c_str(),before.data(), before.size(), after.data(), after.size()))
        throw std::system_error(errno, std::generic_category(), "update offline Sysprep registration");
    if (!std::ranges::equal(read("/Windows/System32/Sysprep/ActionFiles/"+stage+".xml", 4U << 20),
                            after))
        throw std::runtime_error("Sysprep registration readback mismatch");
}
void ServicingDisk::replace_unattend(std::span<const uint8_t> before, std::span<const uint8_t> after) {
    TargetScope scope(impl->layout, false);
    if (wt_replace_unattend(before.data(), before.size(), after.data(), after.size()))
        throw std::system_error(errno, std::generic_category(), "update the offline answer file");
    if (!std::ranges::equal(read("/Windows/Panther/unattend.xml", 4U << 20), after))
        throw std::runtime_error("answer file readback mismatch");
}
// Setup reads WinSxS\migration.xml (<migrationManifests><file>NAME</file>...,
// no whitespace) for the installed manifests that carry migration rules; CBS
// appends a manifest it installs.
size_t ServicingDisk::add_migration_manifests(const std::vector<std::string> &names) {
    return edit_migration_manifests(names, true);
}
size_t ServicingDisk::remove_migration_manifests(const std::vector<std::string> &names) {
    return edit_migration_manifests(names, false);
}
size_t ServicingDisk::edit_migration_manifests(const std::vector<std::string> &names, bool add) {
    if (names.empty())
        return 0;
    auto lowercase = [](std::string v) {
        for (auto &ch : v)
            ch = (char)std::tolower((unsigned char)ch);
        return v;
    };
    const std::string path = "/Windows/WinSxS/migration.xml", close = "</migrationManifests>";
    auto before = read(path, 16U << 20);
    std::string text(before.begin(), before.end());
    if (!text.starts_with("<migrationManifests>") || !text.ends_with(close))
        throw std::runtime_error("unexpected WinSxS migration list");
    size_t n = 0;
    for (const auto &name : names) {
        if (name.empty() || name.find_first_of("<>&") != std::string::npos)
            throw std::runtime_error("invalid migration manifest name");
        const auto entry = "<file>" + name + "</file>";
        const auto at = lowercase(text).find(lowercase(entry));
        if (add && at == std::string::npos) {
            text.insert(text.size() - close.size(), entry);
            ++n;
        } else if (!add && at != std::string::npos) {
            text.erase(at, entry.size());
            ++n;
        }
    }
    if (!n)
        return 0;
    std::vector<uint8_t> after(text.begin(), text.end());
    TargetScope scope(impl->layout, false);
    if (wt_replace_migration_list(before.data(), before.size(), after.data(), after.size()))
        throw std::system_error(errno, std::generic_category(), "update WinSxS migration.xml");
    if (!std::ranges::equal(read(path, 16U << 20), after))
        throw std::runtime_error("WinSxS migration.xml readback mismatch");
    return n;
}
// A staged store file gets its whole declared descriptor before it is projected.
static void complete_staged_security(const std::string &path, std::span<const uint8_t> security) {
    uint8_t actual[65536];
    const int n = wt_file_descriptor(path.c_str(), actual, sizeof(actual));
    if (n < 0 || !staged_file_security(std::span<const uint8_t>(actual, size_t(n)), security))
        return;
    readonly = false;
    const int rc = wt_set_store_file_security(path.c_str(), security.data(), security.size());
    const int saved = errno;
    readonly = true;
    if (rc)
        throw std::system_error(saved, std::generic_category(), "NTFS set manifest file security: " + path);
}
// A staged component keeps its files compressed (DCS) in WinSxS; CBS expands the store
// copy when the component is installed, then links it. `content`: the expanded file.
static void expand_store_file(const std::string &store, const std::string &file, std::span<const uint8_t> security,
                              const std::function<std::vector<uint8_t>()> &content) {
    const auto path = store + "/" + file;
    void *packed = nullptr;
    size_t packed_size = 0;
    if (wt_get_ntfs_file(path.c_str(), &packed, &packed_size, psfx::max_file) || !packed)
        return;
    std::unique_ptr<void, decltype(&free)> mem(packed, free);
    const std::span<const uint8_t> stored((const uint8_t *)packed, packed_size);
    if (!psfx::is_dcs(stored))
        return;
    const auto data = content();
    if (std::ranges::equal(stored, data))
        return;
    if (!std::ranges::equal(psfx::unpack_dcs(stored), data))
        throw std::runtime_error("conflicting compressed file in existing component: " + path);
    readonly = false;
    if (wt_expand_store_file(store.c_str(), file.c_str(), stored.data(), stored.size(), data.data(), data.size(),
                             security.data(), security.size()))
        throw std::system_error(errno, std::generic_category(), "NTFS expand store file: " + path);
    readonly = true;
}
void ServicingDisk::put(const std::string &component, const std::string &member, const std::string &dir,
                        std::span<const uint8_t> data, std::span<const uint8_t> security,
                        const std::string &target_name, std::span<const uint8_t> known_sha256) {
    const auto [subdir, file] = store_member(component, member);
    const auto &alias = target_name.empty() ? file : target_name;
    auto valid_leaf = [](const std::string &s) {
        return !s.empty() && s.size() <= 255 && !s.ends_with('.') && !s.ends_with(' ') &&
               s.find_first_of("/\\:*?\"<>|") == s.npos &&
               std::none_of(s.begin(), s.end(), [](unsigned char c) { return c < 32; });
    };
    if (!valid_leaf(component) || !valid_leaf(file) || !valid_leaf(alias))
        throw std::runtime_error("invalid projected filename");
    if (impl->paths ? !impl->paths->permits(dir)
                    : !(CsiPaths::canonical().permits(dir) &&
                        (dir == "/Windows" || dir.starts_with("/Windows/"))))
        throw std::runtime_error("invalid component projection path");
    std::string store = "/Windows/WinSxS/" + component + subdir;
    TargetScope scope(impl->layout, true);
    auto a = store + "/" + file, b = dir + "/" + alias;
    std::array<uint8_t, 32> digest;
    if (known_sha256.size() == 32) {
        std::copy_n(known_sha256.data(), 32, digest.data());
    } else {
        unsigned n = 0;
        if (!EVP_Digest(data.data(), data.size(), digest.data(), &n, EVP_sha256(), nullptr) ||
            n != digest.size())
            throw std::runtime_error("cannot index a verified projection");
    }
    auto verify_security = [&](bool existing = false) {
        if (security.empty())
            return;
        uint8_t actual[65536];
        int n = wt_file_descriptor(a.c_str(), actual, sizeof(actual));
        bool ok = n >= 0 && same_file_security(std::span<const uint8_t>(actual, size_t(n)), security);
        if (!ok && existing && n >= 20 && security.size() >= 20) {
            // Windows DISM/NTFS sets SE_DACL_AUTO_INHERITED (0x04) and/or
            // SE_SACL_AUTO_INHERITED (0x08) on existing base-image files even
            // when the manifest SDDL omits "AI" (e.g. .NET 4.8.1 System.Web.dll).
            const uint8_t extra_ai = uint8_t((actual[3] & ~security[3]) & 0x0c);
            if (extra_ai) {
                std::vector<uint8_t> norm(actual, actual + n);
                norm[3] &= uint8_t(~extra_ai);
                ok = same_file_security(norm, security);
            }
        }
        if (!ok) {
            auto hex = [](std::span<const uint8_t> v) {
                std::string s;
                for (auto c : v.first(std::min<size_t>(v.size(), 160))) {
                    s += "0123456789abcdef"[c >> 4];
                    s += "0123456789abcdef"[c & 15];
                }
                return s;
            };
            throw std::runtime_error("component file security readback mismatch: " + a + " -> " + b + " (has " +
                                     hex(std::span<const uint8_t>(actual, size_t(std::max(n, 0)))) + ", wants " +
                                     hex(security) + ")");
        }
    };
    auto driver_installed = [&] {
        uint8_t actual[65536];
        int got = security.empty() ? -1 : wt_file_descriptor(a.c_str(), actual, sizeof(actual));
        if (got < 20 || security.size() < 20)
            return false;
        auto sacl_offset = [](const uint8_t *p) { return p[12] | p[13] << 8 | p[14] << 16 | (uint32_t)p[15] << 24; };
        if ((actual[2] & 0x10) && !sacl_offset(actual) && !(security[2] & 0x10))
            return true;
        const auto key = member_key(component);
        return key.find("_dual_") != key.npos && key.find(".inf_") != key.npos &&
               !same_file_security(std::span<const uint8_t>(actual, size_t(got)), security);
    };
    const auto content = [&] { return std::vector<uint8_t>(data.begin(), data.end()); };
    // Whether the WinSxS store member `a` has two names: a second link, or the DOS name
    // of a long one. A staged telnet.exe has one, like no file at all in this check.
    // Over 95% of LCU projections create a brand new versioned component file.
    if (!wt_same_ntfs_inode(a.c_str(), a.c_str())) {
        if (!wt_same_ntfs_inode(a.c_str(), b.c_str())) {
            if (wt_verify_ntfs_file_mem(a.c_str(), data.data(), data.size()))
                throw std::runtime_error("conflicting file in existing component: " + a);
            if (!driver_installed())
                verify_security(true);
            impl->staged.try_emplace(digest, a);
            return;
        }
        expand_store_file(store, file, security, content);
        if (driver_installed()) {
            if (!data.empty() && wt_single_named_file(b.c_str()) == 1 &&
                !wt_verify_ntfs_file_mem(b.c_str(), data.data(), data.size())) {
                impl->staged.try_emplace(digest, a);
                return;
            }
            bool live_absent = (errno == ENOENT);
            if (!live_absent) {
                int st = wt_regular_file_state(dir.c_str(), alias.c_str());
                live_absent = (st == 0);
            }
            if (live_absent && has_directory(dir)) {
                const auto key = member_key(alias);
                const auto names = list_files(dir);
                if (std::none_of(names.begin(), names.end(), [&](const auto &n) { return member_key(n) == key; })) {
                    if (wt_verify_ntfs_file_mem(a.c_str(), data.data(), data.size()))
                        throw std::runtime_error("conflicting file in existing component: " + a);
                    impl->staged.try_emplace(digest, a);
                    return;
                }
            }
        }
        if (!security.empty()) {
            complete_staged_security(a, security);
            verify_security();
        }
    } else {
        expand_store_file(store, file, security, content);
        complete_staged_security(a, security);
    }
    readonly = false;
    const char *step = nullptr;
    if (wt_project_file(store.c_str(), file.c_str(), dir.c_str(), alias.c_str(), data.data(),
                        data.size(), security.data(), security.size(), &step))
        throw std::system_error(errno, std::generic_category(), std::string("NTFS ") + step + ": " + b);
    readonly = true;
    if (!impl->fast_build) {
        if (wt_same_ntfs_inode(a.c_str(), b.c_str()) ||
            wt_verify_ntfs_file_mem(a.c_str(), data.data(), data.size()))
            throw std::runtime_error("NTFS hardlink or content readback failed: " + b);
        verify_security();
    }
    impl->staged.try_emplace(digest, a);
}
void ServicingDisk::put_blob(const std::string &component, const std::string &member, const std::string &dir,
                             const wt_spill::SpillBlob &blob, std::span<const uint8_t> security,
                             const std::string &target_name, std::span<const uint8_t> known_sha256) {
    const auto [subdir, file] = store_member(component, member);
    const auto &alias = target_name.empty() ? file : target_name;
    auto valid_leaf = [](const std::string &s) {
        return !s.empty() && s.size() <= 255 && !s.ends_with('.') && !s.ends_with(' ') &&
               s.find_first_of("/\\:*?\"<>|") == s.npos &&
               std::none_of(s.begin(), s.end(), [](unsigned char c) { return c < 32; });
    };
    if (!valid_leaf(component) || !valid_leaf(file) || !valid_leaf(alias))
        throw std::runtime_error("invalid projected filename");
    if (impl->paths ? !impl->paths->permits(dir)
                    : !(CsiPaths::canonical().permits(dir) &&
                        (dir == "/Windows" || dir.starts_with("/Windows/"))))
        throw std::runtime_error("invalid component projection path");
    std::string store = "/Windows/WinSxS/" + component + subdir;
    TargetScope scope(impl->layout, true);
    auto a = store + "/" + file, b = dir + "/" + alias;
    std::array<uint8_t, 32> digest;
    if (known_sha256.size() == 32) {
        std::copy_n(known_sha256.data(), 32, digest.data());
    } else {
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        unsigned n = 0;
        if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1)
            throw std::runtime_error("cannot index a verified projection");
        std::vector<uint8_t> buf(std::min<size_t>(blob.size(), 262144));
        for (size_t off = 0; off < blob.size();) {
            size_t take = std::min(buf.size(), blob.size() - off);
            blob.pread_exact(off, buf.data(), take);
            if (EVP_DigestUpdate(ctx.get(), buf.data(), take) != 1)
                throw std::runtime_error("cannot index a verified projection");
            off += take;
        }
        if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &n) != 1 || n != digest.size())
            throw std::runtime_error("cannot index a verified projection");
    }
    auto verify_security = [&](bool existing = false) {
        if (security.empty())
            return;
        uint8_t actual[65536];
        int n = wt_file_descriptor(a.c_str(), actual, sizeof(actual));
        bool ok = n >= 0 && same_file_security(std::span<const uint8_t>(actual, size_t(n)), security);
        if (!ok && existing && n >= 20 && security.size() >= 20) {
            const uint8_t extra_ai = uint8_t((actual[3] & ~security[3]) & 0x0c);
            if (extra_ai) {
                std::vector<uint8_t> norm(actual, actual + n);
                norm[3] &= uint8_t(~extra_ai);
                ok = same_file_security(norm, security);
            }
        }
        if (!ok)
            throw std::runtime_error("component file security readback mismatch: " + a + " -> " + b);
    };
    auto *bctx = const_cast<wt_spill::SpillBlob *>(&blob);
    const auto content = [&] {
        std::vector<uint8_t> data(blob.size());
        if (!data.empty())
            blob.pread_exact(0, data.data(), data.size());
        return data;
    };
    if (!wt_same_ntfs_inode(a.c_str(), a.c_str())) {
        if (!wt_same_ntfs_inode(a.c_str(), b.c_str())) {
            if (wt_verify_ntfs_file_cb(a.c_str(), wt_spill::SpillBlob::read_cb, bctx, blob.size()))
                throw std::runtime_error("conflicting file in existing component: " + a);
            verify_security(true);
            impl->staged.try_emplace(digest, a);
            return;
        }
        expand_store_file(store, file, security, content);
        auto driver_installed = [&] {
            uint8_t actual[65536];
            int got = security.empty() ? -1 : wt_file_descriptor(a.c_str(), actual, sizeof(actual));
            if (got < 20 || security.size() < 20)
                return false;
            auto sacl_offset = [](const uint8_t *p) { return p[12] | p[13] << 8 | p[14] << 16 | (uint32_t)p[15] << 24; };
            if ((actual[2] & 0x10) && !sacl_offset(actual) && !(security[2] & 0x10))
                return true;
            const auto key = member_key(component);
            return key.find("_dual_") != key.npos && key.find(".inf_") != key.npos &&
                   !same_file_security(std::span<const uint8_t>(actual, size_t(got)), security);
        };
        if (driver_installed() && blob.size() && wt_single_named_file(b.c_str()) == 1 &&
            !wt_verify_ntfs_file_cb(b.c_str(), wt_spill::SpillBlob::read_cb, bctx, blob.size())) {
            impl->staged.try_emplace(digest, a);
            return;
        }
        if (!security.empty()) {
            complete_staged_security(a, security);
            verify_security();
        }
    } else {
        expand_store_file(store, file, security, content);
        complete_staged_security(a, security);
    }
    readonly = false;
    const char *step = nullptr;
    if (wt_project_file_cb(store.c_str(), file.c_str(), dir.c_str(), alias.c_str(),
                           wt_spill::SpillBlob::read_cb, bctx, blob.size(), security.data(),
                           security.size(), &step))
        throw std::system_error(errno, std::generic_category(), std::string("NTFS ") + step + ": " + b);
    readonly = true;
    if (!impl->fast_build) {
        if (wt_same_ntfs_inode(a.c_str(), b.c_str()) ||
            wt_verify_ntfs_file_cb(a.c_str(), wt_spill::SpillBlob::read_cb, bctx, blob.size()))
            throw std::runtime_error("NTFS hardlink or content readback failed: " + b);
        verify_security();
    }
    impl->staged.try_emplace(digest, a);
}
void ServicingDisk::remove_projection(const std::string &component, const std::string &member,
                                      const std::string &dir, const std::string &name,
                                      const std::vector<std::vector<uint8_t>> &earlier) {
    const auto [subdir, file] = store_member(component, member);
    if (name.empty() || name.size() > 255 || name.find_first_of("/\\:*?\"<>|") != name.npos ||
        (impl->paths ? !impl->paths->permits(dir) : !CsiPaths::canonical().permits(dir)))
        throw std::runtime_error("invalid projection to remove: " + dir + "/" + name);
    TargetScope scope(impl->layout, true);
    const auto a = "/Windows/WinSxS/" + component + subdir + "/" + file, b = dir + "/" + name;
    // The default profile can hold a copy instead of a link (an online x64
    // 26100.9974 has single-link .lnk files under Users/Default); the copy
    // must then hold the store file's bytes.
    bool copy = false;
    if (wt_same_ntfs_inode(a.c_str(), b.c_str()) && wt_single_named_file(b.c_str()) == 1) {
        errno = 0;
        Bytes live;
        try {
            live = file_from_windows(b.c_str());
        } catch (const std::exception &) {
            live.clear();
        }
        copy = !live.empty() && (std::ranges::find(earlier, live) != earlier.end() ||
                                 live == file_from_windows(a.c_str()));
        if (!live.empty() && !copy && !earlier.empty())
            return;
    }
    readonly = false;
    int rc = wt_unlink_projection(a.c_str(), dir.c_str(), name.c_str(), copy);
    readonly = true;
    if (rc < 0)
        throw std::system_error(errno, std::generic_category(), "NTFS unlink old projection: " + b);
}
static void fatok(int r) {
    if (r)
        throw std::runtime_error("FatFs error " + std::to_string(r));
}
static void copy_boot_tree(const std::string &source, const std::string &dest, bool required, bool verify = false,
                           bool sync = false) {
    struct Entry {
        std::string name;
        bool dir;
    };
    std::vector<std::string> dirs{""};
    size_t count = 0;
    for (size_t i = 0; i < dirs.size(); ++i) {
        const auto suffix = dirs[i];
        std::vector<Entry> entries;
        auto collect = [](const char *name, int dir, void *ctx) noexcept {
            auto &items = *static_cast<std::vector<Entry> *>(ctx);
            if (items.size() >= 4096) {
                errno = E2BIG;
                return -1;
            }
            try {
                items.push_back({name, dir != 0});
                return 0;
            } catch (...) {
                errno = ENOMEM;
                return -1;
            }
        };
        if (wt_visit_boot_dir((source + suffix).c_str(), collect, &entries)) {
            if (i == 0 && !required && errno == ENOENT)
                return;
            throw std::system_error(errno, std::generic_category(),
                                    "enumerate deployed boot directory " + source + suffix);
        }
        count += entries.size();
        if (count > 4096)
            throw std::runtime_error("excessive Windows boot resources");
        if(!verify) fatok(wt_fat_dir((dest + suffix).c_str()));
        std::set<std::string> names;
        for (const auto &e : entries) {
            checked();
            auto folded = e.name;
            for (char &c : folded)
                if (c >= 'A' && c <= 'Z')
                    c += 32;
            if (!names.insert(folded).second)
                throw std::runtime_error("duplicate Windows boot filename");
            auto rel = suffix + "/" + e.name;
            if (rel.size() > 1024)
                throw std::runtime_error("excessive Windows boot path length");
            if (e.dir)
                dirs.push_back(rel);
            else if (!suffix.empty() || folded != "bcd") {
                auto bytes = file_from_windows((source + rel).c_str());
                if(verify) {
                    void *raw=nullptr;size_t size=0;
                    fatok(wt_fat_get((dest+rel).c_str(),&raw,&size,64U<<20));
                    std::unique_ptr<void,decltype(&free)> hold(raw,free);
                    if(size!=bytes.size() || (size && memcmp(raw,bytes.data(),size)))
                        throw std::runtime_error("serviced EFI resource differs from Windows: "+rel);
                } else if (sync)
                    fatok(wt_fat_sync((dest + rel).c_str(), bytes.data(), bytes.size()));
                else
                    fatok(wt_fat_put((dest + rel).c_str(), bytes.data(), bytes.size()));
            }
        }
    }
}
// The bfsvc action on an existing boot environment: refresh the boot manager,
// its resources and fonts from \Windows\Boot, and the removable-media fallback
// loader when it is the Microsoft boot manager this ESP carried. The BCD store
// is not modified. Without a BCD there is no boot environment to service.
static void service_existing_boot_files() {
    constexpr int fat_no_file = 4; // FR_NO_FILE
    auto get = [](const char *p, Bytes &out) {
        void *raw = nullptr;
        size_t size = 0;
        int rc = wt_fat_get(p, &raw, &size, 64U << 20);
        std::unique_ptr<void, decltype(&free)> hold(raw, free);
        if (!rc)
            out.assign(static_cast<uint8_t *>(raw), static_cast<uint8_t *>(raw) + size);
        return rc;
    };
    fatok(wt_fat_open());
    try {
        Bytes bcd, bootmgr;
        int rc = get("EFI/Microsoft/Boot/BCD", bcd);
        if (rc == fat_no_file) {
            fatok(wt_fat_close());
            return;
        }
        fatok(rc);
        if (bcd.size() < 4096 || memcmp(bcd.data(), "regf", 4))
            throw std::runtime_error("boot file servicing found an invalid BCD store");
        fatok(get("EFI/Microsoft/Boot/bootmgfw.efi", bootmgr));
        std::vector<std::string> fallbacks;
        for (auto p : {"EFI/BOOT/BOOTAA64.EFI", "EFI/BOOT/BOOTX64.EFI"}) {
            Bytes current;
            rc = get(p, current);
            if (rc == fat_no_file)
                continue;
            fatok(rc);
            if (current == bootmgr)
                fallbacks.push_back(p);
        }
        copy_boot_tree("/Windows/Boot/EFI", "EFI/Microsoft/Boot", true, false, true);
        copy_boot_tree("/Windows/Boot/Fonts", "EFI/Microsoft/Boot/Fonts", false, false, true);
        copy_boot_tree("/Windows/Boot/Resources", "EFI/Microsoft/Boot/Resources", false, false, true);
        auto serviced = file_from_windows("/Windows/Boot/EFI/bootmgfw.efi");
        for (const auto &p : fallbacks)
            fatok(wt_fat_sync(p.c_str(), serviced.data(), serviced.size()));
        Bytes after;
        fatok(get("EFI/Microsoft/Boot/BCD", after));
        if (after != bcd)
            throw std::runtime_error("boot file servicing changed the BCD store");
        fatok(wt_fat_close());
    } catch (...) {
        wt_fat_close();
        throw;
    }
    // Independent readback through a new FAT mount.
    fatok(wt_fat_open());
    try {
        copy_boot_tree("/Windows/Boot/EFI", "EFI/Microsoft/Boot", true, true);
        copy_boot_tree("/Windows/Boot/Fonts", "EFI/Microsoft/Boot/Fonts", false, true);
        copy_boot_tree("/Windows/Boot/Resources", "EFI/Microsoft/Boot/Resources", false, true);
    } catch (...) {
        wt_fat_close();
        throw;
    }
    fatok(wt_fat_close());
}
// Windows' boot files on an EFI system partition that other systems use too:
// \EFI\Microsoft is made anew. The loader the firmware starts by itself is
// replaced only when it is Windows' own or there is none. Returns what became of
// it: "replaced", "created" or "kept".
static const char *make_way_for_boot(bool is_arm64) {
    constexpr int fat_no_file = 4, fat_no_path = 5;
    auto get = [](const char *p, Bytes &out) {
        void *raw = nullptr;
        size_t size = 0;
        const int rc = wt_fat_get(p, &raw, &size, 64U << 20);
        std::unique_ptr<void, decltype(&free)> hold(raw, free);
        if (rc == fat_no_file || rc == fat_no_path)
            return false;
        fatok(rc);
        out.assign(static_cast<uint8_t *>(raw), static_cast<uint8_t *>(raw) + size);
        return true;
    };
    Bytes fallback, bootmgr;
    fatok(wt_fat_open());
    bool there = false, windows = false;
    try {
        there = get(is_arm64 ? "EFI/BOOT/BOOTAA64.EFI" : "EFI/BOOT/BOOTX64.EFI", fallback);
        if (there && get("EFI/Microsoft/Boot/bootmgfw.efi", bootmgr))
            windows = fallback == bootmgr;
    } catch (...) {
        wt_fat_close();
        throw;
    }
    fatok(wt_fat_close());
    auto names = [&](std::u16string_view text) {
        const auto *p = reinterpret_cast<const uint8_t *>(text.data());
        return std::search(fallback.begin(), fallback.end(), p, p + text.size() * 2) != fallback.end();
    };
    windows |= there && names(u"Microsoft Corporation") && (names(u"bootmgr.exe") || names(u"bootmgfw.efi"));
    uint64_t removed = 0;
    if (wt_fat_fs_rm("/EFI/Microsoft", 1, &removed) && errno != ENOENT)
        throw std::system_error(errno, std::generic_category(), "remove the old Windows boot files");
    return !there ? "created" : windows ? "replaced" : "kept";
}
static void install_boot(const std::string &img_name, bool is_arm64, const Layout &l, bool fallback = true) {
    auto efi = file_from_windows("/Windows/Boot/EFI/bootmgfw.efi");
    auto tpl = file_from_windows("/Windows/System32/config/BCD-Template");
    auto bcd = make_bcd(tpl, l, img_name);
    fatok(wt_fat_open());
    for (auto p : {"EFI", "EFI/BOOT", "EFI/Microsoft", "EFI/Microsoft/Boot"})
        fatok(wt_fat_dir(p));
    copy_boot_tree("/Windows/Boot/EFI", "EFI/Microsoft/Boot", true);
    copy_boot_tree("/Windows/Boot/Fonts", "EFI/Microsoft/Boot/Fonts", false);
    copy_boot_tree("/Windows/Boot/Resources", "EFI/Microsoft/Boot/Resources", false);
    if (fallback)
        fatok(wt_fat_sync(is_arm64 ? "EFI/BOOT/BOOTAA64.EFI"
                                   : "EFI/BOOT/BOOTX64.EFI",
                          efi.data(), efi.size()));
    fatok(wt_fat_put("EFI/Microsoft/Boot/BCD", bcd.data(), bcd.size()));
    fatok(wt_fat_close());
}
static void verify_geometry(const Layout &l) {
    uint8_t h[512];
    l.esp.disk.read(l.sector, h, 512);
    if (memcmp(h, "EFI PART", 8))
        disk_damaged("gpt_primary", "missing", "no GPT partition table at the start of the disk");
    // Of partitions that were there before, the table and the FAT are not ours.
    const bool ours = !wt_parts::pair_named();
    l.esp.disk.read(l.esp.disk.size - l.sector, h, 512);
    if (ours && memcmp(h, "EFI PART", 8))
        disk_damaged("gpt_backup", "missing", "no backup GPT partition table at the end of the disk");
    l.esp.read(0, h, sizeof h);
    if (memcmp(h + 82, "FAT32", 5) && (ours || memcmp(h + 54, "FAT", 3)))
        throw std::runtime_error("missing ESP FAT32");
    l.windows.read(0, h, sizeof h);
    if (memcmp(h + 3, "NTFS    ", 8))
        throw std::runtime_error("missing NTFS");
}
struct Output {
    int fd = -1, dir = -1;
    bool device = false; // a block device written in place, not a new file
    bool published = false;
    std::string name;
    std::string tmp_name; // non-empty when using staging file fallback (Android/FUSE)
    Output(const std::string &path, bool overwrite_device) {
        if (path.empty())
            throw std::runtime_error("--output required");
        struct stat dev{};
        if (stat(path.c_str(), &dev) == 0 && S_ISBLK(dev.st_mode)) {
            if (!overwrite_device)
                throw std::runtime_error("output is a block device: add --overwrite-device to repartition all of it");
            // create_device_disk() claims it exclusively.
            fd = open(path.c_str(), O_RDWR | O_CLOEXEC);
            if (fd < 0)
                throw std::system_error(errno, std::generic_category(), "open output device");
            device = true;
            name = path;
            return;
        }
        if (overwrite_device)
            throw std::runtime_error("--overwrite-device needs a block device as --output");
        fs::path f(path);
        name = f.filename();
        if (name.empty() || name == "." || name == "..")
            throw std::runtime_error("invalid output filename");
        dir = open((f.has_parent_path() ? f.parent_path() : fs::path(".")).c_str(),
                   O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dir < 0)
            throw std::system_error(errno, std::generic_category(), "open output directory");
        struct stat st{};
        if (fstatat(dir, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
            close(dir);
            throw std::runtime_error("target already exists or is inaccessible");
        }
        // On Android SELinux, linkat(/proc/self/fd/N) to publish an O_TMPFILE
        // is denied (EACCES), and FUSE (/sdcard) lacks O_TMPFILE altogether.
        // Use a hidden staging file in the target directory on Android or when
        // O_TMPFILE is unavailable, and publish atomically without overwrite.
#ifndef __ANDROID__
        fd = openat(dir, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
#endif
        if (fd < 0) {
            static std::atomic<uint64_t> seq{0};
            for (unsigned attempt = 0; attempt < 64 && fd < 0; ++attempt) {
                std::string cand = ".wintool-" + std::to_string(getpid()) + "-" +
                                   std::to_string(++seq) + ".tmp";
                int cfd = openat(dir, cand.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
                if (cfd >= 0) {
                    fd = cfd;
                    tmp_name = std::move(cand);
                    break;
                }
                if (errno != EEXIST)
                    break;
            }
            if (fd < 0) {
                int e = errno;
                close(dir);
                throw std::system_error(e, std::generic_category(), "create temporary output file");
            }
        }
    }
    // Gives up the exclusive claim on an output device, so it can be verified by name.
    void release() {
        if (fd >= 0)
            close(fd);
        fd = -1;
    }
    void publish() {
        checked();
        if (device)
            return; // written in place and synced before verification
        if (!tmp_name.empty()) {
            struct stat st{};
            if (fstatat(dir, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0)
                throw std::system_error(EEXIST, std::generic_category(), "publish without overwrite");
            long rc = -1;
#ifdef SYS_renameat2
            rc = syscall(SYS_renameat2, dir, tmp_name.c_str(), dir, name.c_str(), 1U /* RENAME_NOREPLACE */);
#endif
            if (rc < 0 && (errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP || errno == EPERM))
                rc = renameat(dir, tmp_name.c_str(), dir, name.c_str());
            if (rc < 0)
                throw std::system_error(errno, std::generic_category(), "publish without overwrite");
            published = true;
            tmp_name.clear();
        } else {
            auto src = "/proc/self/fd/" + std::to_string(fd);
            if (linkat(AT_FDCWD, src.c_str(), dir, name.c_str(), AT_SYMLINK_FOLLOW) < 0)
                throw std::system_error(errno, std::generic_category(), "publish without overwrite");
            published = true;
        }
        if (fsync(dir) < 0 && errno != EINVAL && errno != EROFS)
            throw std::system_error(errno, std::generic_category(),
                                    "output linked but directory sync failed");
    }
    ~Output() {
        if (fd >= 0)
            close(fd);
        if (dir >= 0) {
            if (!published && !tmp_name.empty())
                unlinkat(dir, tmp_name.c_str(), 0);
            close(dir);
        }
    }
};
static Json::Value verify_file(const char *, bool, bool = false, bool fallback = true);
// Everything that can be known to fail before the two partitions are erased.
static void check_room(Wim &w, const Options &o, Layout &layout, const UupServicing *servicing) {
    auto too_small = [](const std::string &path, const char *what, uint64_t required, uint64_t update, uint64_t reserve, uint64_t available) {
        // The names and their order are those of an update that does not fit.
        throw UserError("insufficient_space",
                        "insufficient_space: required=" + std::to_string(required) + " update=" + std::to_string(update) + " reserve=" +
                            std::to_string(reserve) + " available=" + std::to_string(available) + ": " + path + ", the " + what +
                            " partition, is too small",
                        {{"path", path}, {"partition", what}, {"required", required}, {"available", available}});
    };
    const auto &r = *wt_parts::reinstall();
    auto count = [&](const char *name) { return std::strtoull(w.prop(int(o.index), name).c_str(), nullptr, 10); };
    // Files once, rounded up to clusters, with their records.
    const uint64_t files = count("TOTALBYTES") - std::min(count("HARDLINKBYTES"), count("TOTALBYTES")) +
                           (count("FILECOUNT") + count("DIRCOUNT")) * 3072;
    const uint64_t update = servicing ? servicing->space : 0, reserve = 4ULL << 30;
    if (layout.windows.size < files + update + reserve)
        too_small(r.windows, "Windows", files + update + reserve, update, reserve, layout.windows.size);

    uint64_t boot = 0;
    auto add = [](const wimlib_dir_entry *e, void *sum) {
        if (!(e->attributes & WIMLIB_FILE_ATTRIBUTE_DIRECTORY))
            *static_cast<uint64_t *>(sum) += (e->streams[0].resource.uncompressed_size + 65535) / 65536 * 65536;
        return 0;
    };
    for (const char *p : {"/Windows/Boot/EFI", "/Windows/Boot/Fonts", "/Windows/Boot/Resources"})
        wc(wimlib_iterate_dir_tree(w.w, int(o.index), p, WIMLIB_ITERATE_DIR_TREE_FLAG_RECURSIVE, add, &boot), p);
    boot += boot / 2 + (4ULL << 20); // an update can bring larger ones; the BCD store
    uint64_t room = layout.esp.size;
    if (r.format_esp) {
        // As `volume format`: FAT32 has at least 65525 clusters of a sector.
        const uint64_t least = (65525 + 64 + 2 * (65527 * 4 / layout.sector + 1)) * uint64_t(layout.sector);
        boot = std::max(boot, least);
    } else {
        TargetScope scope(layout, true);
        uint64_t total = 0, old = 0;
        room = 0;
        if (wt_fat_fs_df(&total, &room))
            throw UserError("disk_layout_unsupported",
                            r.esp + ": its FAT file system cannot be read (" + strerror(errno) + "); --format-esp makes a new one",
                            {{"path", r.esp}, {"expected", "a FAT file system, or --format-esp to make one"}, {"found", strerror(errno)}});
        std::vector<std::string> dirs{"/EFI/Microsoft"};
        struct Seen {
            std::vector<std::string> *dirs;
            std::string at;
            uint64_t *bytes;
        };
        for (size_t i = 0; i < dirs.size() && i < 4096; ++i) {
            Seen seen{&dirs, dirs[i], &old};
            auto add_entry = [](const char *name, int dir, uint64_t size, uint64_t, uint32_t, void *ctx) {
                auto &s = *static_cast<Seen *>(ctx);
                *s.bytes += size;
                if (dir)
                    s.dirs->push_back(s.at + "/" + name);
                return 0;
            };
            (void)wt_fat_fs_ls(seen.at.c_str(), add_entry, &seen);
        }
        room += old; // it is removed first
    }
    if (room < boot)
        too_small(r.esp, "EFI system", boot, 0, 0, room);
}
static uint64_t host_write_bytes() {
    std::ifstream f("/proc/self/io");
    std::string key;
    uint64_t value;
    while (f >> key >> value)
        if (key == "write_bytes:")
            return value;
    return 0;
}
static Json::Value build_disk(Wim &w, const Options &o, Json::Value origin = Json::nullValue,
                              const UupServicing *servicing = nullptr) {
    auto begin = std::chrono::steady_clock::now();
    auto before = host_write_bytes();
    preflight(w, o.index, o.boot);
    const std::string boot_name = w.prop(o.index, "NAME");
    const bool boot_arm64 = w.prop(o.index, "WINDOWS/ARCH") == "12";
    checked();
    const auto *anew = wt_parts::reinstall();
    if (const char *permit = anew ? getenv("WINTOOL_ESP_PERMIT_FD") : nullptr) {
        const int fd = int(argument_number("WINTOOL_ESP_PERMIT_FD", permit, 0, INT_MAX));
        wt_parts::before_esp([fd] { ask_esp_permit(fd); });
    }
    const char *fallback = "replaced";
    Output dst(o.out, o.overwrite_device || anew);
    CatalogBindings catalog_bindings;
    std::set<std::string> efi_transports;
    uint64_t disk_bytes = 0;
    {
        auto disk = anew ? open_writable_disk(dst.fd) : dst.device ? create_device_disk(dst.fd) : create_disk(dst.fd, uint64_t(o.mib) << 20, o.format, o.sector,
                                            [](uint64_t done, uint64_t total) {
                                                checked();
                                                phase("allocate", done, total);
                                            }, o.dynamic);
        disk_bytes = disk->size;
        if (dst.device) {
            if (o.format_given && o.format != "raw")
                throw std::runtime_error("a block device output is written raw (--format raw)");
            if (o.mib_given && uint64_t(o.mib) << 20 != disk->size)
                throw std::runtime_error("--size-mib differs from the device size (" + std::to_string(disk->size) +
                                         " bytes); leave it out");
            if (o.sector_given && o.sector != disk->logical_sector)
                throw std::runtime_error("--sector-size differs from the device's logical sector size (" +
                                         std::to_string(disk->logical_sector) + "); leave it out");
        }
        const uint32_t sector = dst.device ? disk->logical_sector : o.sector;
        // Every NTFS operation remounts the volume and its unmount syncs the disk:
        // a fsync per file operation dominated a serviced build (most of 85 min on
        // btrfs). The O_TMPFILE output is discarded on any failure, so sync for
        // durability once, before verification and publishing.
        disk->deferred_durability = true;
        if (!anew)
            phase("partition");
        auto layout = anew ? read_layout(*disk) : partition_disk(*disk, sector);
        if (anew) {
            if (!o.boot)
                throw std::logic_error("a reinstallation without boot files");
            check_room(w, o, layout, servicing);
            checked();
            // Up to here nothing was written.
            phase("erase");
        }
        TargetScope disk_scope(layout, false);
        if (anew) {
            // What the old file system leaves at either end could be taken for it later.
            const std::vector<uint8_t> zeros(1 << 20);
            layout.windows.write(0, zeros.data(), zeros.size());
            layout.windows.write(layout.windows.size - zeros.size(), zeros.data(), zeros.size());
            wt_ntfs_bcache_invalidate();
        }
        phase("format");
        // Windows' own partition first: until it is complete, what else starts from
        // the EFI system partition still does.
        if (!anew)
            fatok(wt_format_esp());
        if (wt_format_ntfs("Windows"))
            throw std::runtime_error("NTFS quick format failed: " + failure);
        phase("apply_windows");
        wimlib_register_progress_function(w.w, progress, nullptr);
        wc(wimlib_extract_image(w.w, o.index, "wintool:windows", WIMLIB_EXTRACT_FLAG_NTFS), "apply WIM");
        if (wt_ntfs_mark_root())
            throw std::runtime_error(std::string("cannot set the attributes of the root directory: ") + strerror(errno));
        if (servicing && servicing->release_source) {
            servicing->release_source();
            w.w = nullptr;
        }
        if (servicing) {
            if (!servicing->apply != !servicing->verify || !servicing->provision != !servicing->verify_apps)
                throw std::logic_error("incomplete offline servicing transaction");
            phase("service_windows");
            {
                NtfsCacheGuard ntfs_cache;
                ServicingDisk private_disk(layout,o.boot);
                if (servicing->apply)
                    origin["checkpoints"] = servicing->apply(private_disk);
                if (servicing->provision)
                    origin["apps"] = servicing->provision(private_disk);
                private_disk.flush_catalogs();
                catalog_bindings=private_disk.catalog_bindings();
                efi_transports=private_disk.efi_transports();
                if (flush_ntfs_cache_safe())
                    throw std::runtime_error("failed to flush NTFS volume after servicing");
            }
            checked();
        }
        if (o.boot) {
            wt_parts::ask_for_esp();
            phase("configure_boot");
            {
                NtfsCacheGuard ntfs_cache;
                if (anew && anew->format_esp) {
                    // The size decides about the clusters, unlike that of a new disk.
                    const int rc = layout.esp.size < (260ULL << 20) ? wt_format_fat() : wt_format_esp();
                    fatok(rc);
                    fallback = "created";
                } else if (anew)
                    fallback = make_way_for_boot(boot_arm64);
                install_boot(boot_name, boot_arm64, layout, strcmp(fallback, "kept") != 0);
                if (flush_ntfs_cache_safe())
                    throw std::runtime_error("failed to flush NTFS volume after boot config");
            }
        }
        phase("verify");
        disk->deferred_durability = false;
        disk->sync();
    }
    auto self = "/proc/self/fd/" + std::to_string(dst.fd);
    if (dst.device) {
        dst.release();
        self = o.out;
    }
    (void)verify_file(self.c_str(), o.boot, servicing != nullptr, strcmp(fallback, "kept") != 0);
    if (servicing) {
        phase("verify_serviced_image");
        int fd = dst.device ? open(o.out.c_str(), O_RDONLY | O_CLOEXEC) : dst.fd;
        if (fd < 0)
            throw std::system_error(errno, std::generic_category(), "reopen output device");
        struct CloseDevice {
            int fd;
            bool own;
            ~CloseDevice() {
                if (own)
                    close(fd);
            }
        } close_device{fd, dst.device};
        ServicingDisk reopened(fd);
        {
            NtfsCacheGuard ntfs_cache;
            if (servicing->verify)
                servicing->verify(reopened);
            if (servicing->verify_apps)
                servicing->verify_apps(reopened);
            reopened.verify_catalog_bindings(catalog_bindings);
            reopened.verify_efi_transports(efi_transports);
            (void)flush_ntfs_cache_safe();
        }
        origin["verified_efi_transports"]=Json::UInt64(efi_transports.size());
        origin["verified_catalog_bindings"]=Json::UInt64(catalog_bindings.size());
        origin["servicing_applied"] = bool(servicing->apply);
    }
    checked();
    struct stat identity{};
    if (dst.device ? stat(o.out.c_str(), &identity) : fstat(dst.fd, &identity))
        throw std::system_error(errno, std::generic_category(), "stat finished image");
    active_phase = "commit";
    Json::Value receipt;
    receipt["phase"] = active_phase;
    receipt["identity"] = file_identity(identity.st_dev, identity.st_ino, identity.st_size);
    std::cout << json(receipt) << '\n' << std::flush;
    if (const char *ack = getenv("WINTOOL_COMMIT_FD")) {
        int fd = int(argument_number("WINTOOL_COMMIT_FD", ack, 0, INT_MAX));
        pollfd p{fd, POLLIN, 0};
        char c = 0;
        if (poll(&p, 1, 30000) != 1 || read(fd, &c, 1) != 1 || c != 'Y')
            throw std::runtime_error("commit not acknowledged");
    }
    dst.publish();
    Json::Value v;
    if (anew) {
        v["esp_formatted"] = anew->format_esp;
        v["fallback_boot"] = fallback;
    } else if (dst.device) {
        // Let the kernel see the new partitions (/dev/sdX3 for the Windows volume).
        // It does not while the disk is claimed.
        release_block_devices();
        int fd = open(o.out.c_str(), O_RDONLY | O_CLOEXEC);
        v["partitions_reread"] = fd >= 0 && ioctl(fd, BLKRRPART) == 0;
        if (fd >= 0)
            close(fd);
        v["device_bytes"] = Json::UInt64(disk_bytes);
    }
    v["phase"] = "complete";
    if (anew) {
        v["output"]["esp"] = anew->esp;
        v["output"]["windows"] = anew->windows;
    } else
        v["output"] = o.out;
    v["boot_configured"] = o.boot;
    v["host_write_bytes"] = Json::UInt64(host_write_bytes() - before);
    v["allocated_bytes"] = Json::UInt64(uint64_t(identity.st_blocks) * 512);
    v["elapsed_ms"] = Json::Int64(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begin)
            .count());
    struct rusage usage{};
    if (!getrusage(RUSAGE_SELF, &usage))
        v["peak_rss_kib"] = Json::Int64(usage.ru_maxrss);
    if (!origin.isNull())
        v["source"] = std::move(origin);
    return v;
}
static void build(const Options &o) {
    Source source(o.src);
    Wim w(source);
    if (o.index < 1 || o.index > w.info.image_count)
        throw std::runtime_error("invalid image index");
    if (o.format == "wim" || o.format == "esd") {
        if (o.out.empty())
            throw std::runtime_error("missing --output");
        std::cout << json(export_wim_or_esd(w.w, o.index, o.out, o.format, {}, phase, &stop_requested, o.bootable)) << '\n';
        return;
    }
    if (o.format == "iso") {
        if (o.out.empty())
            throw std::runtime_error("missing --output");
        std::cout << json(export_iso_from_wim(&source, w.w, o.index, o.out, {}, phase, &stop_requested)) << '\n';
        return;
    }
    std::cout << json(build_disk(w, o)) << '\n';
}
Json::Value write_uup_disk(WIMStruct *image, unsigned index, const std::string &output,
                           unsigned size_mib, unsigned sector, Json::Value origin,
                           const UupServicing *servicing, const std::string &format, bool dynamic) {
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
    Wim w(image);
    if (format == "wim" || format == "esd" || format == "iso") {
        if (!servicing) {
            if (format == "iso")
                return export_iso_from_wim(nullptr, w.w, index, output, std::move(origin), phase,
                                           &stop_requested);
            return export_wim_or_esd(w.w, index, output, format, std::move(origin), phase, &stop_requested);
        }
        // Serviced UUP export: stage to a temporary sparse raw disk, apply LCU servicing,
        // then capture the serviced NTFS partition into the requested WIM/ESD/ISO.
        std::string stage_raw = output + ".stage." + std::to_string(getpid()) + ".raw";
        struct StageRawGuard {
            std::string path;
            ~StageRawGuard() { unlink(path.c_str()); }
        } stage_guard{stage_raw};
        std::string img_name = w.prop(int(index), "NAME");
        bool is_arm64 = w.prop(int(index), "WINDOWS/ARCH") == "12";
        Options so;
        so.index = index;
        so.out = stage_raw;
        so.format = "raw";
        so.mib = size_mib;
        so.sector = sector;
        Json::Value staged = build_disk(w, so, std::move(origin), servicing);
        int fd = open(stage_raw.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            throw std::system_error(errno, std::generic_category(), "open staged disk");
        struct FdCloser {
            int fd;
            ~FdCloser() { close(fd); }
        } closer{fd};
        auto d = open_disk(fd);
        auto l = read_layout(*d);
        TargetScope scope(l, true);
        if (format == "iso")
            return export_iso_from_ntfs(img_name, is_arm64, output, staged["source"], phase, &stop_requested);
        return export_wim_or_esd_from_ntfs(img_name, output, format, staged["source"], phase, &stop_requested);
    }
    Options o;
    o.index = index;
    o.out = output;
    o.format = format.empty() ? "qcow2" : format;
    o.dynamic = dynamic;
    o.mib = size_mib;
    o.sector = sector;
    return build_disk(w, o, std::move(origin), servicing);
}
// One file of a disk image's ESP, for `wintool bcd` on a disk: a raw or wintool
// QCOW2 disk; a write is in place and read back.
Bytes read_esp_file(const std::string &disk, const std::string &path, BcdDiskIds *ids) {
    int f = open(disk.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk");
    struct Close {
        int fd;
        ~Close() { close(fd); }
    } closefd{f};
    auto d = open_disk(f);
    auto l = read_layout(*d);
    if (ids)
        *ids = {l.disk_id, l.esp_id, l.os_id};
    TargetScope scope(l, true);
    fatok(wt_fat_open());
    void *raw = nullptr;
    size_t size = 0;
    int rc = wt_fat_get(path.c_str(), &raw, &size, 64U << 20);
    std::unique_ptr<void, decltype(&free)> hold(raw, free);
    wt_fat_close();
    fatok(rc);
    return Bytes(static_cast<uint8_t *>(raw), static_cast<uint8_t *>(raw) + size);
}
void write_esp_file(const std::string &disk, const std::string &path, const Bytes &data) {
    int f = open(disk.c_str(), O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk for writing");
    struct Close {
        int fd;
        ~Close() { close(fd); }
    } closefd{f};
    auto d = open_writable_disk(f);
    auto l = read_layout(*d);
    {
        TargetScope scope(l, false);
        fatok(wt_fat_open());
        std::string norm = path;
        std::replace(norm.begin(), norm.end(), '\\', '/');
        if (!norm.empty() && norm[0] == '/')
            norm.erase(0, 1);
        for (size_t slash = norm.find('/'); slash != std::string::npos; slash = norm.find('/', slash + 1)) {
            int drc = wt_fat_dir(norm.substr(0, slash).c_str());
            if (drc) {
                wt_fat_close();
                fatok(drc);
            }
        }
        int rc = wt_fat_sync(norm.c_str(), data.data(), data.size());
        int closed = wt_fat_close();
        fatok(rc);
        fatok(closed);
    }
    d->sync();
}
std::optional<Bytes> read_esp_file_opt(const std::string &disk, const std::string &path) {
    int f = open(disk.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk");
    struct Close {
        int fd;
        ~Close() { close(fd); }
    } closefd{f};
    auto d = open_disk(f);
    auto l = read_layout(*d);
    TargetScope scope(l, true);
    fatok(wt_fat_open());
    void *raw = nullptr;
    size_t size = 0;
    int rc = wt_fat_get(path.c_str(), &raw, &size, 64U << 20);
    std::unique_ptr<void, decltype(&free)> hold(raw, free);
    wt_fat_close();
    if (rc == 4 || rc == 5) // FatFs FR_NO_FILE / FR_NO_PATH
        return std::nullopt;
    fatok(rc);
    return Bytes(static_cast<uint8_t *>(raw), static_cast<uint8_t *>(raw) + size);
}
bool remove_esp_file(const std::string &disk, const std::string &path) {
    int f = open(disk.c_str(), O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk for writing");
    struct Close {
        int fd;
        ~Close() { close(fd); }
    } closefd{f};
    auto d = open_writable_disk(f);
    auto l = read_layout(*d);
    uint64_t removed = 0;
    int rc = 0;
    {
        TargetScope scope(l, false);
        std::string norm = path;
        std::replace(norm.begin(), norm.end(), '\\', '/');
        if (!norm.empty() && norm[0] != '/')
            norm.insert(norm.begin(), '/');
        rc = wt_fat_fs_rm(norm.c_str(), 0, &removed);
    }
    if (rc == ENOENT || (rc < 0 && errno == ENOENT))
        return false;
    if (rc != 0)
        throw std::system_error(rc < 0 ? errno : rc, std::generic_category(), "remove ESP file " + path);
    d->sync();
    return removed > 0;
}
std::optional<Bytes> read_ntfs_file_opt(const std::string &disk, const std::string &path) {
    int f = open(disk.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk");
    struct Close {
        int fd;
        ~Close() { close(fd); }
    } closefd{f};
    auto d = open_disk(f);
    auto l = read_layout(*d);
    TargetScope scope(l, true);
    Bytes out;
    auto cb = [](void *ctx, const void *buf, size_t n) -> int {
        auto *dst = static_cast<Bytes *>(ctx);
        if (dst->size() + n > (64U << 20))
            return EFBIG;
        const auto *p = static_cast<const uint8_t *>(buf);
        dst->insert(dst->end(), p, p + n);
        return 0;
    };
    uint64_t total = 0;
    int rc = wt_ntfs_fs_get_cb(path.c_str(), cb, &out, &total);
    if (rc == ENOENT || (rc < 0 && errno == ENOENT))
        return std::nullopt;
    if (rc != 0)
        throw std::system_error(rc < 0 ? errno : rc, std::generic_category(), "read NTFS file " + path);
    return out;
}
void write_ntfs_file(const std::string &disk, const std::string &path, const Bytes &data) {
    int f = open(disk.c_str(), O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk for writing");
    struct Close {
        int fd;
        ~Close() { close(fd); }
    } closefd{f};
    FILE *tmp = std::tmpfile();
    if (!tmp)
        throw std::system_error(errno, std::generic_category(), "tmpfile");
    struct TmpClose {
        FILE *fp;
        ~TmpClose() { std::fclose(fp); }
    } tmp_guard{tmp};
    if (!data.empty() && std::fwrite(data.data(), 1, data.size(), tmp) != data.size())
        throw std::runtime_error("failed writing temp buffer for " + path);
    std::fflush(tmp);
    std::rewind(tmp);
    auto d = open_writable_disk(f);
    auto l = read_layout(*d);
    {
        TargetScope scope(l, false);
        auto slash = path.rfind('/');
        if (slash != std::string::npos && slash > 0) {
            int created = 0;
            int mrc = wt_ntfs_fs_mkdir(path.substr(0, slash).c_str(), 1, &created);
            if (mrc != 0 && mrc != EEXIST)
                throw std::system_error(mrc, std::generic_category(), "mkdir NTFS " + path.substr(0, slash));
        }
        int overwritten = 0;
        uint64_t written = 0;
        int rc = wt_ntfs_fs_put(path.c_str(), fileno(tmp), 1, &overwritten, &written);
        if (rc != 0)
            throw std::system_error(rc, std::generic_category(), "write NTFS file " + path);
    }
    d->sync();
}
bool remove_ntfs_file(const std::string &disk, const std::string &path) {
    int f = open(disk.c_str(), O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk for writing");
    struct Close {
        int fd;
        ~Close() { close(fd); }
    } closefd{f};
    auto d = open_writable_disk(f);
    auto l = read_layout(*d);
    uint64_t removed = 0;
    int rc = 0;
    {
        TargetScope scope(l, false);
        rc = wt_ntfs_fs_rm(path.c_str(), 0, &removed);
    }
    if (rc == ENOENT || (rc < 0 && errno == ENOENT))
        return false;
    if (rc != 0)
        throw std::system_error(rc < 0 ? errno : rc, std::generic_category(), "remove NTFS file " + path);
    d->sync();
    return removed > 0;
}
BootDiagDiskIds boot_diag_disk_ids(const std::string &disk) {
    int f = open(disk.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk");
    struct Close {
        int fd;
        ~Close() { close(fd); }
    } closefd{f};
    auto d = open_disk(f);
    auto l = read_layout(*d);
    BootDiagDiskIds ids;
    ids.valid = true;
    ids.has_esp = l.esp.size > 0;
    ids.disk_id = l.disk_id;
    ids.esp_id = l.esp_id;
    ids.os_id = l.os_id;
    // Enumerate every non-zero GPT partition GUID on the disk so BCD repair
    // can distinguish stale/deleted partitions from valid alternate partitions.
    const uint64_t ss = l.sector ? uint64_t(l.sector) : 512ULL;
    if (d->size >= 2ULL * ss) {
        std::vector<uint8_t> hdr(ss, 0);
        d->read(ss, hdr.data(), ss);
        if (std::memcmp(hdr.data(), "EFI PART", 8) == 0) {
            auto r32 = [&](size_t o) -> uint32_t {
                return uint32_t(hdr[o]) | (uint32_t(hdr[o + 1]) << 8) |
                       (uint32_t(hdr[o + 2]) << 16) | (uint32_t(hdr[o + 3]) << 24);
            };
            auto r64 = [&](size_t o) -> uint64_t {
                return uint64_t(r32(o)) | (uint64_t(r32(o + 4)) << 32);
            };
            const uint64_t ent_lba = r64(72);
            const uint32_t num_ent = std::min<uint32_t>(r32(80), 256u);
            const uint32_t ent_sz = r32(84);
            if (ent_sz >= 128 && ent_sz <= 512 && ent_lba <= d->size / ss &&
                uint64_t(num_ent) * ent_sz <= d->size - ent_lba * ss) {
                std::vector<uint8_t> ent(ent_sz);
                for (uint32_t i = 0; i < num_ent; ++i) {
                    d->read(ent_lba * ss + uint64_t(i) * ent_sz, ent.data(), ent_sz);
                    bool type_zero = true;
                    for (int j = 0; j < 16; ++j)
                        if (ent[j]) {
                            type_zero = false;
                            break;
                        }
                    if (type_zero)
                        continue;
                    std::array<uint8_t, 16> pguid{};
                    std::copy(ent.begin() + 16, ent.begin() + 32, pguid.begin());
                    if (std::any_of(pguid.begin(), pguid.end(), [](uint8_t b) { return b != 0; }))
                        ids.all_part_ids.push_back(pguid);
                }
            }
        }
    }
    return ids;
}
BootDiagNtfsState boot_diag_probe_ntfs_state(const std::string &disk) {
    int f = open(disk.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk");
    struct Close {
        int fd;
        ~Close() { close(fd); }
    } closefd{f};
    auto d = open_disk(f);
    auto l = read_layout(*d);
    TargetScope scope(l, true);
    BootDiagNtfsState st;
    st.in_use_state = wt_ntfs_in_use();
    uint64_t hiber_size = 0;
    if (wt_hibernation_file(&hiber_size, 0) == 0 && hiber_size > 0) {
        st.hiberfil_present = true;
        st.hiberfil_bytes = hiber_size;
    } else if (wt_regular_file_state("/", "hiberfil.sys") == 1) {
        st.hiberfil_present = true;
        st.hiberfil_bytes = hiber_size;
    }
    return st;
}
static std::string ntfs_state_label(int state) {
    if (state & WT_NTFS_UNKNOWN)
        return "unknown";
    const bool hib = (state & WT_NTFS_HIBERNATED) != 0;
    const bool jrn = (state & WT_NTFS_JOURNAL_OPEN) != 0;
    const bool lfs2 = (state & WT_NTFS_CACHED_LFS2) != 0;
    if (hib && jrn)
        return "hibernated_journal_open";
    if (jrn)
        return "journal_open";
    if (hib)
        return "hibernated";
    if (lfs2)
        return "journal_open";
    return "clean";
}
BootDiagClearDirtyResult boot_diag_clear_ntfs_dirty(const std::string &disk, bool discard_hibernation,
                                                    bool discard_journal) {
    int f = open(disk.c_str(), O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk for writing");
    struct Close {
        int fd;
        ~Close() { close(fd); }
    } closefd{f};
    auto d = open_writable_disk(f);
    auto l = read_layout(*d);
    int prev_state = WT_NTFS_CLOSED;
    int hiber_removed = 0;
    int journal_reset = 0;
    {
        TargetScope scope(l, false);
        if (wt_ntfs_clear_dirty_opts(&prev_state, &hiber_removed, &journal_reset,
                                     discard_hibernation ? 1 : 0, discard_journal ? 1 : 0) != 0) {
            if (prev_state & WT_NTFS_UNKNOWN) {
                throw UserError("ntfs_probe_failed",
                                "cannot verify NTFS $LogFile / hibernation state on " + disk +
                                    "; refusing to modify the volume",
                                {{"path", disk}, {"previous_state", "unknown"}});
            }
            const bool hib = (prev_state & WT_NTFS_HIBERNATED) != 0;
            const bool has_jrn = (prev_state & WT_NTFS_JOURNAL_OPEN) != 0;
            const bool needs_jrn = has_jrn || ((prev_state & WT_NTFS_CACHED_LFS2) != 0 && !hib);
            if (hib && !discard_hibernation) {
                if (has_jrn) {
                    throw UserError(
                        "ntfs_journal_open",
                        "Windows on " + disk +
                            " is hibernated and its NTFS journal ($LogFile) has not been replayed; refusing to modify "
                            "the volume without discarding both hibernation and the journal",
                        {{"path", disk},
                         {"previous_state", ntfs_state_label(prev_state)},
                         {"hibernated", true},
                         {"journal_open", true},
                         {"reason", discard_journal ? "hibernation_not_discarded" : "journal_not_replayed"}});
                }
                throw UserError(
                    "ntfs_hibernated",
                    "Windows on " + disk + " is hibernated (hiberfil.sys is active); refusing to modify the volume "
                                           "without discarding hibernation",
                    {{"path", disk},
                     {"previous_state", ntfs_state_label(prev_state)},
                     {"hibernated", true},
                     {"journal_open", false},
                     {"reason", "hibernation_not_discarded"}});
            }
            if (needs_jrn && !discard_journal) {
                throw UserError(
                    "ntfs_journal_open",
                    "NTFS journal ($LogFile) on " + disk +
                        " has not been replayed; refusing to discard it without --discard-journal",
                    {{"path", disk},
                     {"previous_state", ntfs_state_label(prev_state)},
                     {"hibernated", hib},
                     {"journal_open", true},
                     {"reason", "journal_not_replayed"}});
            }
            throw std::system_error(errno ? errno : EIO, std::generic_category(), "clear NTFS dirty state");
        }
    }
    d->sync();
    return {prev_state, hiber_removed != 0, journal_reset != 0};
}
std::vector<BootDiagNtfsEntry> boot_diag_list_ntfs_dir(const std::string &disk, const std::string &path) {
    int f = open(disk.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk");
    struct Close {
        int fd;
        ~Close() { close(fd); }
    } closefd{f};
    auto d = open_disk(f);
    auto l = read_layout(*d);
    TargetScope scope(l, true);
    std::vector<BootDiagNtfsEntry> out;
    auto cb = +[](const char *name, int is_dir, uint64_t size, uint64_t mtime, uint32_t, void *ctx) -> int {
        static_cast<std::vector<BootDiagNtfsEntry> *>(ctx)->push_back({name, is_dir != 0, size, mtime});
        return 0;
    };
    int rc = wt_ntfs_fs_ls(path.c_str(), cb, &out);
    if (rc != 0) {
        const int err = rc < 0 ? errno : rc;
        if (err == ENOENT || err == ENOTDIR)
            return {};
        throw std::system_error(err, std::generic_category(), "list NTFS dir " + path);
    }
    return out;
}
std::optional<Bytes> boot_diag_read_ntfs_prefix(const std::string &disk, const std::string &path, size_t max_bytes) {
    int f = open(disk.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk");
    struct Close {
        int fd;
        ~Close() { close(fd); }
    } closefd{f};
    FILE *tmp = std::tmpfile();
    if (!tmp)
        throw std::system_error(errno, std::generic_category(), "tmpfile");
    struct TmpClose {
        FILE *fp;
        ~TmpClose() { std::fclose(fp); }
    } tmp_guard{tmp};
    auto d = open_disk(f);
    auto l = read_layout(*d);
    uint64_t got = 0;
    {
        TargetScope scope(l, true);
        int rc = wt_ntfs_fs_pread(path.c_str(), 0, max_bytes, fileno(tmp), &got);
        if (rc != 0) {
            const int err = rc < 0 ? errno : rc;
            if (err == ENOENT || err == EISDIR)
                return std::nullopt;
            throw std::system_error(err, std::generic_category(), "pread NTFS file " + path);
        }
    }
    std::fflush(tmp);
    std::rewind(tmp);
    Bytes out;
    out.resize(static_cast<size_t>(got));
    if (got > 0 && std::fread(out.data(), 1, out.size(), tmp) != out.size())
        throw std::runtime_error("failed reading temp buffer for " + path);
    return out;
}
Json::Value rebuild_esp_bcd(const std::string &disk, const std::string &description) {
    int f = open(disk.c_str(), O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk for BCD rebuild");
    struct Close {
        int fd;
        ~Close() { close(fd); }
    } closefd{f};
    auto d = open_writable_disk(f);
    auto l = read_layout(*d);
    bool backed_up = false;
    uint64_t backup_bytes = 0;
    std::string backup_path;
    Json::Value verified;
    size_t bcd_bytes = 0;
    {
        TargetScope scope(l, false);
        auto tpl = file_from_windows("/Windows/System32/config/BCD-Template");
        auto bcd = make_bcd(tpl, l, description.empty() ? "Windows" : description);
        verified = verify_bcd(bcd, l);
        bcd_bytes = bcd.size();
        fatok(wt_fat_open());
        try {
            void *old_raw = nullptr;
            size_t old_sz = 0;
            int grc = wt_fat_get("EFI/Microsoft/Boot/BCD", &old_raw, &old_sz, 64U << 20);
            std::unique_ptr<void, decltype(&free)> old_hold(old_raw, free);
            if (grc == 0) {
                for (auto p : {"EFI", "EFI/Microsoft", "EFI/Microsoft/Boot"})
                    fatok(wt_fat_dir(p));
                // Never overwrite an existing BCD.bak: pick BCD.bak, BCD.bak2, BCD.bak3, ...
                constexpr int fat_no_file = 4; // FR_NO_FILE
                for (int n = 1; n <= 99; ++n) {
                    std::string cand = (n == 1)
                        ? "EFI/Microsoft/Boot/BCD.bak"
                        : ("EFI/Microsoft/Boot/BCD.bak" + std::to_string(n));
                    void *probe = nullptr;
                    size_t probe_sz = 0;
                    int prc = wt_fat_get(cand.c_str(), &probe, &probe_sz, 64U << 20);
                    free(probe);
                    if (prc == fat_no_file) {
                        backup_path = cand;
                        break;
                    }
                }
                if (backup_path.empty()) {
                    backup_path = "EFI/Microsoft/Boot/BCD.bak99";
                }
                fatok(wt_fat_sync(backup_path.c_str(), old_raw, old_sz));
                backed_up = true;
                backup_bytes = old_sz;
            }
            for (auto p : {"EFI", "EFI/Microsoft", "EFI/Microsoft/Boot"})
                fatok(wt_fat_dir(p));
            fatok(wt_fat_sync("EFI/Microsoft/Boot/BCD", bcd.data(), bcd.size()));
            fatok(wt_fat_close());
        } catch (...) {
            wt_fat_close();
            throw;
        }
    }
    d->sync();
    Json::Value out(Json::objectValue);
    out["rebuilt"] = true;
    out["backed_up"] = backed_up;
    if (backed_up) {
        out["backup_path"] = backup_path;
        out["backup_bytes"] = Json::UInt64(backup_bytes);
    }
    out["bcd_bytes"] = Json::UInt64(bcd_bytes);
    out["default_loader"] = verified["default_loader"];
    out["loader_description"] = verified["loader_description"];
    return out;
}
static Json::Value verify_file(const char *path, bool boot, bool verify_resources, bool fallback) {
    int f = open(path, O_RDONLY | O_CLOEXEC);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk");
    struct Close {
        int fd;
        ~Close() {
            close(fd);
        }
    } closefd{f};
    auto disk = open_disk(f);
    auto l = read_layout(*disk);
    TargetScope verification_scope(l, true);
    verify_geometry(l);
    Json::Value result;
    result["gpt"] = "both copies valid";
    result["ntfs_bytes"] = Json::UInt64(l.windows.size);
    if (boot) {
        fatok(wt_fat_open());
        if(verify_resources){
            copy_boot_tree("/Windows/Boot/EFI","EFI/Microsoft/Boot",true,true);
            copy_boot_tree("/Windows/Boot/Fonts","EFI/Microsoft/Boot/Fonts",false,true);
            copy_boot_tree("/Windows/Boot/Resources","EFI/Microsoft/Boot/Resources",false,true);
        }

        auto get = [](const char *p) {
            void *b = nullptr;
            size_t n = 0;
            fatok(wt_fat_get(p, &b, &n, 64 << 20));
            std::unique_ptr<void, decltype(&free)> hold(b, free);
            return Bytes((uint8_t *)b, (uint8_t *)b + n);
        };
        auto bcd = get("EFI/Microsoft/Boot/BCD");
        result["bcd"] = verify_bcd(bcd, l);
        auto bootmgr = get("EFI/Microsoft/Boot/bootmgfw.efi");
        if (bootmgr.size() < 64 || memcmp(bootmgr.data(), "MZ", 2))
            throw std::runtime_error("invalid boot manager");
        uint32_t pe = 0;
        memcpy(&pe, bootmgr.data() + 0x3c, 4);
        range(pe, 6, bootmgr.size());
        if (memcmp(bootmgr.data() + pe, "PE\0\0", 4))
            throw std::runtime_error("invalid EFI executable");
        uint16_t machine = 0;
        memcpy(&machine, bootmgr.data() + pe + 4, 2);
        if (machine != 0xaa64 && machine != 0x8664)
            throw std::runtime_error("unsupported EFI machine");
        result["arch"] = machine == 0xaa64 ? "arm64" : "x64";
        if (fallback && get(machine == 0xaa64 ? "EFI/BOOT/BOOTAA64.EFI" : "EFI/BOOT/BOOTX64.EFI") != bootmgr)
            throw std::runtime_error("fallback bootloader mismatch");
        fatok(wt_fat_close());
        auto loader = file_from_windows("/Windows/System32/winload.efi");
        if (loader.size() < 64 || memcmp(loader.data(), "MZ", 2))
            throw std::runtime_error("invalid winload.efi");
        uint32_t off;
        memcpy(&off, loader.data() + 0x3c, 4);
        range(off, 6, loader.size());
        if (memcmp(loader.data() + off, "PE\0\0", 4) || memcmp(loader.data() + off + 4, &machine, 2))
            throw std::runtime_error("EFI/Windows loader architecture mismatch");
    }
    result["boot_files_verified"] = boot;
    return result;
}
static Json::Value partition_estimate(unsigned mib) {
    Json::Value a(Json::arrayValue);
    auto add = [&](const char *kind, uint64_t start, uint64_t bytes) {
        Json::Value p;
        p["kind"] = kind;
        p["offset"] = Json::UInt64(start);
        p["bytes"] = Json::UInt64(bytes);
        a.append(p);
    };
    add("esp-fat32", 1ULL << 20, 260ULL << 20);
    add("msr", 261ULL << 20, 16ULL << 20);
    add("windows-ntfs", 277ULL << 20, uint64_t(mib - 278) << 20);
    return a;
}
static int usage(bool requested = false) {
    auto &out = requested ? std::cout : std::cerr;
    out << "Usage: wintool COMMAND ...\n"
           "\n"
           "Windows image (WIM, ESD or ISO to a bootable disk):\n"
           "  inspect SOURCE                        list the images of a source\n"
           "  plan SOURCE [OPTIONS]                 check a build without writing it\n"
           "  build SOURCE --output FILE [OPTIONS]  write a disk\n"
           "      OPTIONS: --index N  --size-mib N  --format raw|qcow2|vhdx|wim|esd|iso  --data-only\n"
           "               --dynamic: a VHDX that starts small and grows, up to 2097152 MiB (else 262144)\n"
           "               --sector-size 512|4096 (4096: GPT, FAT and NTFS for a 4Kn device, e.g. UFS)\n"
           "               --overwrite-device: FILE is a block device, repartitioned whole in place; its\n"
           "               size and sector size are used (raw), and it must not be in use\n"
           "  build SOURCE --esp DEV --windows DEV [--windows-type GUID] [--index N] [--format-esp]\n"
           "                                        install into two partitions there are, and touch no other.\n"
           "                                        The Windows partition is erased. Other systems' files on\n"
           "                                        the EFI system partition stay without --format-esp.\n"
           "                                        Its GPT type is basic data or recovery, or exactly GUID.\n"
           "                                        plan and uup build take the same options\n"
           "  verify DISK [--data-only]             check GPT, NTFS, BCD and boot files\n"
           "\n"
           "Offline image (DISM equivalents):\n"
           "  image packages DISK                   /Get-Packages\n"
           "  image package-info DISK PACKAGE       /Get-PackageInfo\n"
           "  image features DISK                   /Get-Features\n"
           "  image feature-info DISK FEATURE       /Get-FeatureInfo\n"
           "  image info DISK                       /Get-CurrentEdition (edition, version, UBR)\n"
           "  image drivers DISK [--all]            /Get-Drivers\n"
           "  image driver-info DISK DRIVER         /Get-DriverInfo (oemN.inf, an inbox INF name or a host path)\n"
           "  image default-app-associations DISK   /Get-DefaultAppAssociations (OEMDefaultAssociations.xml)\n"
           "  image import-default-app-associations DISK FILE\n"
           "                                        /Import-DefaultAppAssociations (copied as is)\n"
           "  image remove-default-app-associations DISK\n"
           "                                        /Remove-DefaultAppAssociations\n"
           "  image appx DISK                       /Get-ProvisionedAppxPackages\n"
           "  image remove-appx DISK PACKAGE...     /Remove-ProvisionedAppxPackage\n"
           "  image add-appx DISK PACKAGE (--license FILE|--skip-license) [--dependency FILE]... [--stub]\n"
           "                                        /Add-ProvisionedAppxPackage (a .msixbundle, with the\n"
           "                                        packages it does not hold beside it, or one .msix)\n"
           "  image gen-langini DISK DISTRIBUTION   /Gen-LangIni (writes DISTRIBUTION/sources/lang.ini)\n"
           "  image set-setup-ui-lang DISK LANG DISTRIBUTION\n"
           "                                        /Set-SetupUILang\n"
           "  image set-appx-data-file DISK PACKAGE FILE\n"
           "                                       /Set-ProvisionedAppxDataFile (the family's main package)\n"
           "  image optimize-appx DISK              /Optimize-ProvisionedAppxPackages (hardlink identical files)\n"
           "  image nonremovable-apps DISK          /Get-NonRemovableAppPolicy\n"
           "  image set-nonremovable-app DISK FAMILY 0|1\n"
           "                                       /Set-NonRemovableAppPolicy\n"
           "  image intl DISK                       /Get-Intl\n"
           "  image set-user-locale DISK LOCALE     /Set-UserLocale (default user and .DEFAULT)\n"
           "  image set-sys-locale DISK LOCALE      /Set-SysLocale (code pages, fonts: fontsetup.inf)\n"
           "  image set-ui-lang DISK LANGUAGE       /Set-UILang (an installed language: fonts, time zone names)\n"
           "  image set-input-locale DISK INPUTS    /Set-InputLocale (LANGID:KLID;LANGID:{TIP}{profile}, or a locale)\n"
           "  image set-all-intl DISK LANGUAGE      /Set-AllIntl (input, system, user locale and UI language)\n"
           "  image set-sys-ui-lang DISK LANGUAGE   /Set-SysUILang (MUI\\Settings PreferredUILanguages)\n"
           "  image set-layered-driver DISK 1-6     /Set-LayeredDriver (i8042prt keyboard layer)\n"
           "  image target-editions DISK            /Get-TargetEditions\n"
           "  image reserved-storage DISK           /Get-ReservedStorageState\n"
           "  image set-reserved-storage DISK enabled|disabled\n"
           "                                        /Set-ReservedStorageState\n"
           "  image set-timezone DISK ZONE          /Set-TimeZone (\"Pacific Standard Time\")\n"
           "  image cleanup-components DISK [--check|--reset-base]\n"
           "                                        /StartComponentCleanup [/ResetBase]\n"
           "  image analyze-components DISK         /AnalyzeComponentStore\n"
           "  image check-health DISK               /Cleanup-Image /CheckHealth (ScanHealth's marker)\n"
           "  image scan-health DISK [--no-write]   /Cleanup-Image /ScanHealth (WinSxS payload hashes)\n"
           "  image check-services DISK             services whose ImagePath names no file\n"
           "  image sp-superseded DISK [--hide-sp]  /Cleanup-Image /SPSuperseded (no SP backup exists)\n"
           "  image revert-pending DISK             /Cleanup-Image /RevertPendingActions (at next boot)\n"
           "  image add-driver DISK INF|DIR|CAB|ZIP [--recurse] [--force]\n"
           "                                        /Add-Driver /ForceUnsigned (ARM64, x64 or x86 image);\n"
           "                                        a .cab or .zip is unpacked and searched recursively;\n"
           "                                        --force: its devices get it even if theirs is newer\n"
           "  image add-driver-pack DISK DIR... [--only ID]... [--force] [--no-certificates]\n"
           "      [--no-root-devices] [--progress]\n"
           "                                        the drivers of folders (manifest.json optional),\n"
           "                                        their certificates and root devices, all or nothing;\n"
           "                                        those that a driver replaces are removed\n"
           "  image add-catalog-driver DISK UPDATE_ID\n"
           "                                        download a driver update from the Microsoft Update\n"
           "                                        Catalog (catalog search) and add its INFs\n"
           "  image remove-driver DISK oemN.inf...  /Remove-Driver\n"
           "  image add-root-device DISK HWID       devcon install: ROOT\\NAME\\0000 for HWID ROOT\\NAME,\n"
           "                                        which PnP binds to a staged driver at first boot\n"
           "  image set-boot-disk DISK --partition GUID --path PATH [--format vhdx] [--read-only|--writable] [--update-only]\n"
           "                                        Windows starts from this disk image on a partition of the\n"
           "                                        machine; winvdisks must have been added (add-driver)\n"
           "  image export-driver DISK DEST [oemN.inf...]\n"
           "                                        /Export-Driver\n"
           "  image add-package DISK PACKAGE [--ignore-reserve] [--progress]\n"
           "                                        /Add-Package of a complete CBS package cabinet or ESD,\n"
           "                                        e.g. a UUP Feature on Demand (OpenSSH-Server-Package~...cab)\n"
           "                                        or language pack (...Client-LanguagePack-Package~...esd),\n"
           "                                        or of an update .msu (a cumulative update with its\n"
           "                                        servicing stack, as catalog download fetches it), which\n"
           "                                        needs 2.5 times its size free plus the reserved storage\n"
           "                                        of Windows; --ignore-reserve leaves out the latter\n"
           "  image capabilities DISK               /Get-Capabilities (the image's CapabilityIndex)\n"
           "  image capability-info DISK CAPABILITY [--language LANG]\n"
           "                                       /Get-CapabilityInfo (state, FOD metadata strings, sizes)\n"
           "  image add-capability DISK NAME SOURCE /Add-Capability /Source:SOURCE /LimitAccess: the\n"
           "                                        cabinet under SOURCE declaring NAME (OpenSSH.Server,\n"
           "                                        or OpenSSH.Server~~~~0.0.1.0), dependencies first\n"
           "  image remove-capability DISK NAME [--plan]\n"
           "                                        /Remove-Capability: uninstall and purge its packages\n"
           "                                        and store entries (--plan: list them only)\n"
           "  image remove-package DISK PACKAGE [--plan]\n"
           "                                        /Remove-Package of a capability's package (removes\n"
           "                                        the capability, as DISM does)\n"
           "  image enable-feature DISK FEATURE     /Enable-Feature of a feature whose content the\n"
           "                                        image stages (TelnetClient)\n"
           "  image disable-feature DISK FEATURE    /Disable-Feature of a feature whose content is\n"
           "                                        installed (TFTP, WorkFolders-Client)\n"
           "  image retire-superseded DISK [--check]\n"
           "                                        uninstall what only superseded packages still hold,\n"
           "                                        as an update does, and complete the deployments'\n"
           "                                        component marks; for an image an older wintool\n"
           "                                        updated and that has not booted yet (--check: report\n"
           "                                        only)\n"
           "  image set-registry DISK KEY NAME TYPE DATA\n"
           "                                        reg add KEY /v NAME /t TYPE /d DATA /f; REG_SZ,\n"
           "                                        REG_EXPAND_SZ, REG_DWORD, REG_QWORD, REG_MULTI_SZ\n"
           "                                        (items split by \\0), REG_BINARY (hex)\n"
           "  image reg-list DISK KEY              reg query KEY: subkeys and values (JSON)\n"
           "  image reg-create-key DISK KEY        reg add KEY /f\n"
           "  image reg-delete-key DISK KEY        reg delete KEY /f (the whole tree)\n"
           "  image reg-delete-value DISK KEY NAME reg delete KEY /v NAME /f (\"\" = default value)\n"
           "                                        KEY: HKLM\\{SOFTWARE,SYSTEM,SAM,SECURITY,COMPONENTS,\n"
           "                                        DRIVERS}, HKU\\.DEFAULT or HKU\\DefaultUser (the\n"
           "                                        default profile); CurrentControlSet resolved\n"
           "  image repair-hives DISK [--check]     rewrite registry values over 16344 bytes that an older\n"
           "                                        wintool stored in a form Windows deletes at boot, and\n"
           "                                        add the payload marks (p!) it left out of component\n"
           "                                        deployments; for an image not booted yet\n"
           "                                        (--check: report only)\n"
           "  image tweak-presets                   named tweak presets (mobile, quiet, rdp) as JSON\n"
           "  image get-tweaks DISK                named switches (Windows Update, Defender, Remote\n"
           "                                        Desktop, ...) as the registry has them (JSON)\n"
           "  image set-tweaks DISK [--delete-hiberfil] ID=on|off [ID=on|off ...]\n"
           "                                        turn switches on, or back to Windows' defaults,\n"
           "                                        all of them together or none\n"
           "  image sipolicy-status DISK           inspect Secure Boot SiPolicy.p7b + ssde + CKS status (JSON)\n"
           "  image deploy-sipolicy DISK --policy FILE --ssde-dir DIR [--keep-testsigning] [--no-product-policy]\n"
           "                                        deploy PKCS#7 v1 SiPolicy.p7b + ssde.sys + CKS offline\n"
           "  image remove-sipolicy DISK [--no-testsigning]\n"
           "                                        safely remove SiPolicy.p7b + ssde and restore testsigning\n"
           "  image diagnose-boot DISK              offline Windows boot & BSOD diagnostics (JSON)\n"
           "  image repair-boot DISK [--dry-run] [--apply] [--discard-hibernation] [--discard-journal] [--allow-testsigning]\n"
           "                                        offline one-click boot repair (default: --dry-run)\n"
           "  image add-certificate DISK CERT STORE [STORE ...]\n"
           "                                        certutil -addstore for LocalMachine ROOT, CA,\n"
           "                                        TrustedPublisher, TrustedPeople or Disallowed (DER or PEM)\n"
           "  image stage-driver DISK [DIR ...]     copy driver package folders to \\Windows\\wintool\\drivers;\n"
           "                                        the first boot imports them with pnputil /add-driver\n"
           "                                        /subdirs /install (Setup CmdLine, or SetupComplete.cmd\n"
           "                                        before OOBE); log \\Windows\\wintool\\firstboot.log\n"
           "  image set-unattend DISK FILE          \\Windows\\Panther\\unattend.xml, read at first boot\n"
           "                                        (specialize, oobeSystem; not /Apply-Unattend's\n"
           "                                        offlineServicing pass)\n"
           "  image apply-unattend DISK FILE        /Apply-Unattend: the offlineServicing pass's component\n"
           "                                        settings, through each component's WCM schema\n"
           "  image set-edition DISK EDITION KEY    /Set-Edition /ProductKey to a virtual edition\n"
           "                                        (Enterprise, Education, ... of Professional): edition\n"
           "                                        ID, OS product, ProductPolicy, offlineServicing\n"
           "                                        settings, \\Windows\\EDITION.xml; the key is not\n"
           "                                        installed (no ProductId or DigitalProductId)\n"
           "  image import-catroot2 DISK DIR [--rollback]\n"
           "                                        write a header-only recovery of the image's CatRoot2\n"
           "                                        that Windows' ESE made: DIR/before, a copy of\n"
           "                                        \\Windows\\System32\\catroot2; DIR/after, that copy\n"
           "                                        after JetInit and JetTerm. Resumes an interrupted\n"
           "                                        import; --rollback restores DIR/before (both only\n"
           "                                        with the copies' digests that the first import\n"
           "                                        recorded in DIR/wintool-catroot2.json)\n"
           "  image component-manifest DISK NAME ARCH [VERSION]\n"
           "                                        the decoded manifest of a nonSxS component's winner\n"
           "                                        (or of its registered VERSION)\n"
           "  image reset-specialize DISK          after a failed specialize (\"Windows could not complete\n"
           "                                        the installation\"): Setup state back to install.wim's,\n"
           "                                        so the next boot runs specialize again\n"
           "  Reads and set-* take a raw or a standalone QCOW2 v2/v3 disk (wintool builds v3),\n"
           "  a VHDX, dynamic or with snapshots as well (those are not written to),\n"
           "  or a block device (opened exclusively: refused while mounted); 512- or 4096-byte sectors;\n"
           "  set-* edits the disk in place.\n"
           "\n"
           "  disk inspect DISK [--resize]          partitions, file systems, the Windows on it and what is\n"
           "                                        wrong, as JSON; writes nothing. --resize: also how small\n"
           "                                        `disk resize` can make it, which takes longer\n"
           "  disk resize DISK --bytes N [--progress]\n"
           "                                        a raw image or a VHDX without snapshots, with its last\n"
           "                                        partition and the file system in it\n"
           "  disk repair-table DISK                a GPT with one copy damaged, or not at the end of the\n"
           "                                        disk, from the one that is whole\n"
           "\n"
           "Snapshots of a VHDX (files in one folder; nothing else may use them meanwhile):\n"
           "  disk layers DISK                      the files DISK consists of, as JSON\n"
           "  disk snapshot DISK NEW_SNAPSHOT       keep the content; DISK goes on in a new file\n"
           "  disk revert DISK [SNAPSHOT]           back to the latest snapshot, or to another one that\n"
           "                                        DISK or a disk of its family has; all of them stay\n"
           "  disk merge DISK SNAPSHOT              put DISK into its parent SNAPSHOT, which takes its\n"
           "                                        name: the snapshot is gone, the content is not.\n"
           "                                        DISK may be a snapshot. After an interruption, again\n"
           "  disk derive PARENT NEW_DISK [--new-ids]\n"
           "                                        a disk that differs from PARENT; never write PARENT then.\n"
           "                                        --new-ids: as below; if that fails there is no NEW_DISK\n"
           "\n"
           "  disk new-ids DISK                     for a copy that is used beside the original: new GUIDs for\n"
           "                                        the disk and its partitions, in the GPT and wherever the\n"
           "                                        Windows on it names them (boot store, mounted devices,\n"
           "                                        recovery). Changes the disk in place\n"
           "\n"
           "A disk as a block device of this computer, to hand it on by USB (needs ublk and root):\n"
           "  disk serve DISK [--read-only]         any image, a VHDX with its snapshots too\n"
           "  disk serve --partitions DEV[,DEV...] [--read-only]\n"
           "                                        partitions, with a partition table made up for them;\n"
           "                                        changes of that table are forgotten at the end\n"
           "                                        Runs until SIGTERM or the end of stdin (JSON lines)\n"
           "\n"
           "A Windows on two partitions of a disk in use (a phone's storage): in image, fs and bcd\n"
           "commands, --esp DEV --windows DEV [--windows-type GUID] in place of DISK. Only these two\n"
           "are written.\n"
           "\n"
           "Programs for ext4, exFAT, F2FS and Btrfs partitions come from WINTOOL_TOOLS_DIR alone when\n"
           "it is set (mke2fs, or libmke2fs.so as in an APK, ...). Android's own are never used.\n"
           "\n"
           "One partition's file system, by its device node; the partition table is not touched:\n"
           "  volume info DEV                       fs, label, sizes and state (JSON)\n"
           "  volume resize DEV --bytes N           NTFS only. Enlarge the partition before, shrink it after\n"
           "  volume format DEV --fs ntfs|fat32 [--label TEXT]\n"
           "  volume label DEV TEXT                 NTFS only; \"\" removes the label\n"
           "\n"
           "UUP (Windows Update packages to a bootable disk):\n"
           "  uup options                             versions and channels the catalog offers\n"
           "  uup updates [--architecture ARCH] [--q TEXT] [--limit N] [--cursor TOKEN]\n"
           "  uup variants UUID REV [--cache-dir DIR [--offline] [--allow-http]]\n"
           "  uup packages UUID REV [--language LANG] [--edition SKU] [--limit N] [--cursor TOKEN]\n"
           "  uup release UUID REV [--allow-http]     what its Windows calls itself, e.g. 26H1\n"
           "  uup plan UUID REV NEW_CATALOG [--language LANG] [--edition SKU]\n"
           "  uup build [CATALOG LOCK] --cache-dir DIR --language LANG --edition SKU\n"
           "      --output NEW.qcow2 [--architecture arm64|amd64] [--catalog-build BUILD.REVISION]\n"
           "      [--size-mib N] [--sector-size 512|4096] [--offline] [--base-only] [--allow-http]\n"
           "      [--format FORMAT [--dynamic]] [--apps none|preinstalled|ID,ID,...]\n"
           "      Without a catalog, the most recently listed matching update in DIR is pinned\n"
           "      (default arm64). --base-only deploys the CompDB OSVersion without a newer update.\n"
           "      --apps adds apps the update carries (uup apps lists them); default none.\n"
           "  uup servicing-plan [CATALOG LOCK] [--disk DISK] --cache-dir DIR --language LANG\n"
           "      --edition SKU [--architecture arm64|amd64] [--catalog-build BUILD.REVISION]\n"
           "      [--offline] [--allow-http]\n"
           "  uup apps [CATALOG LOCK] --cache-dir DIR --language LANG --edition SKU\n"
           "      [--architecture arm64|amd64] [--catalog-build BUILD.REVISION] [--offline] [--allow-http]\n"
           "      The preinstalled apps the update carries, and their download size.\n"
           "  uup fetch CATALOG LOCK CACHE_DIR [PACKAGE_SHA256] [--allow-http]\n"
           "      --allow-http accepts publisher HTTP for public packages (HTTPS v1 lock, SHA-256).\n"
           "  uup check-image CATALOG LOCK CACHE_DIR METADATA_SHA256 INDEX\n"
           "  uup list CATALOG\n"
           "  uup files CATALOG LOCK\n"
           "  Catalog service: WINTOOL_UUP_API (default https://api.classfun.cn/uup/v1)\n"
           "\n"
           "UUP without the catalog service:\n"
           "  uup scan ARCH CLIENT_BUILD NEW_CATALOG             query Windows Update\n"
           "  uup import-sync ARCH CLIENT_BUILD SOAP_XML NEW_CATALOG\n"
           "  uup compdb XML\n"
           "  uup select CATALOG LOCK NEW_CATALOG COMPDB_XML...\n"
           "  uup fetch-resolved CATALOG LOCK CACHE_DIR LOCATIONS_XML [PACKAGE_SHA256]\n"
           "\n"
           "UUP servicing diagnostics (nothing is installed):\n"
           "  uup verify-stack MSU SHA256 VERSION [MSU SHA256 VERSION ...] --from-disk DISK\n"
           "  uup verify-package [--stage-only] MSU CBS_PACKAGE [MSU CBS_PACKAGE ...] --from-disk DISK\n"
           "  uup apply-file MSU MEMBER [--from-disk DISK] BASIS NEW_FILE\n"
           "  uup apply-file MSU MEMBER --from-disk DISK NEW_FILE           (WinSxS basis)\n"
           "  uup apply-file MSU COMPONENT/FILE --from-disk DISK NEW_FILE   (CBS manifest basis)\n"
           "  uup apply-file MSU BASELESS_OR_COMPLETE_MEMBER NEW_FILE\n"
           "      Reconstructs one PSFX component file.\n"
           "\n"
           "Microsoft Update Catalog (www.catalog.update.microsoft.com):\n"
           "  catalog search QUERY [--page N]       updates and drivers matching QUERY (a KB number,\n"
           "                                        a title, or a hardware ID such as\n"
           "                                        PCI\\VEN_8086&DEV_15F3); 25 per page, at most 1000\n"
           "  catalog files UPDATE_ID               an update's download files and digests\n"
           "  catalog download UPDATE_ID DIR [--extract]\n"
           "                                        download them into DIR (digest checked); --extract\n"
           "                                        unpacks each .cab to DIR/NAME/, e.g. for\n"
           "                                        image add-driver DISK DIR/NAME --recurse (or use\n"
           "                                        image add-catalog-driver DISK UPDATE_ID)\n"
           "  HTTPS through the usual proxy variables (https_proxy).\n"
           "\n"
           "Disk filesystem (windows NTFS or efi FAT32 partition):\n"
           "  fs ls DISK PART [PATH]                list directory entries\n"
           "  fs get DISK PART SRC DEST             extract file to host path (or - for stdout)\n"
           "  fs preview DISK PART PATH [--bytes N] the start of a file as text (64 KiB), and its encoding\n"
           "  fs put DISK PART SRC DEST [--overwrite]\n"
           "                                        write host file into partition\n"
           "  fs mkdir DISK PART PATH [--parents]   create directory\n"
           "  fs rm DISK PART PATH [--recursive]    remove file or directory\n"
           "  fs mv DISK PART SRC DST               rename or move entry within partition\n"
           "  fs clear-dirty DISK PART [--discard-journal] [--no-discard-hibernation]\n"
           "                                        clear hibernation (unless --no-discard-hibernation) or (only with\n"
           "                                        --discard-journal) reset an un-replayed NTFS $LogFile\n"
           "                                        discard an un-replayed NTFS $LogFile journal\n"
           "  PART: windows (or ntfs) | efi (or esp)\n"
           "\n"
           "Boot configuration:\n"
           "  bcd enum TARGET [OBJECT]              bcdedit /enum all /v\n"
           "  bcd set TARGET OBJECT ELEMENT VALUE   /set (ELEMENT: bcdedit name or hex ID)\n"
           "      device VALUE: boot | partition=PART | file=[PARENT]PATH | ramdisk=[PARENT]PATH,{OPTIONS}\n"
           "      | vhd=[PARENT]PATH[,locate=custom:ELEMENT] | locate[=custom:ELEMENT] | hex:...;\n"
           "      PART: esp | windows | gpt:{DISK}:{PARTITION} | mbr:0xSIGNATURE:0xOFFSET;\n"
           "      PARENT: boot or a PART (Windows Setup: ramdisk=[boot]\\sources\\boot.wim,{ramdiskoptions})\n"
           "  bcd deletevalue TARGET OBJECT ELEMENT /deletevalue\n"
           "  bcd copy TARGET OBJECT DESCRIPTION    /copy /d (prints the new GUID)\n"
           "  bcd delete TARGET OBJECT              /delete /cleanup\n"
           "  bcd default TARGET OBJECT | bcd timeout TARGET SECONDS\n"
           "  bcd displayorder TARGET OBJECT[,...] [--addfirst|--addlast|--remove]\n"
           "  bcd export TARGET NEW_FILE | bcd import TARGET FILE\n"
           "  TARGET: a BCD hive file, or a disk image (raw or QCOW2; its ESP store).\n"
           "  OBJECT: a GUID or {bootmgr} {default} {globalsettings} {dbgsettings}\n"
           "          {bootloadersettings} {hypervisorsettings} {memdiag} ...\n"
           "\n"
           "WMI repository (maintenance):\n"
           "  wmi keys DIR [PREFIX]\n"
           "  wmi roundtrip DIR\n"
           "  wmi compile DIR OUT MOF...\n"
           "  wmi rewrite DIR OUT NAMESPACE CLASS raw|class|methods\n"
           "\n"
           "Job service:\n"
           "  serve SOCKET\n"
           "  rpc SOCKET JSON\n"
           "\n"
           "  help, --help, -h                      show this text\n";
    return requested ? 0 : 2;
}
enum class FsBackend { ntfs, fat, ext2 };

// Windows file systems have no ':' and so on in names, and "a:b" would be a stream of "a".
// Linux allows everything but '/'.
static std::string normalize_fs_path(std::string_view raw, FsBackend backend) {
    const bool windows = backend != FsBackend::ext2;
    auto separator = [&](char c) { return c == '/' || (windows && c == '\\'); };
    std::string out;
    out.reserve(raw.size() + 1);
    size_t i = 0;
    while (i < raw.size() && separator(raw[i]))
        ++i;
    while (i < raw.size()) {
        size_t j = i;
        while (j < raw.size() && !separator(raw[j]))
            ++j;
        std::string_view seg = raw.substr(i, j - i);
        if (seg == "." || seg == "..")
            throw std::runtime_error("invalid path segment: " + std::string(seg));
        for (unsigned char c : seg) {
            if (!c || (windows && (c < 32 || std::strchr(":*?\"<>|", c))))
                throw std::runtime_error("invalid character in path");
        }
        out.push_back('/');
        out.append(seg);
        i = j;
        while (i < raw.size() && separator(raw[i]))
            ++i;
    }
    return out.empty() ? "/" : out;
}

// Files that Windows itself could neither open nor delete.
static void check_new_fs_name(const std::string &path, FsBackend backend) {
    if (backend == FsBackend::ext2)
        return;
    const std::string name = path.substr(path.rfind('/') + 1);
    std::string base = name.substr(0, name.find('.'));
    while (!base.empty() && base.back() == ' ')
        base.pop_back();
    for (char &c : base)
        c = char(std::toupper(static_cast<unsigned char>(c)));
    const bool numbered = base.size() == 4 && (base.compare(0, 3, "COM") == 0 || base.compare(0, 3, "LPT") == 0) &&
                          base[3] >= '1' && base[3] <= '9';
    if (numbered || base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" ||
        (!name.empty() && (name.back() == '.' || name.back() == ' ')))
        throw std::runtime_error("Windows cannot use the file name \"" + name + "\"");
}

struct FsTargetSpec {
    bool by_index = false;
    int part_index = -1; // >=0 when by_index (0 = raw unpartitioned disk)
    int legacy_part = WT_NTFS;
    std::string canonical_name;
};

static FsTargetSpec parse_fs_partition(const std::string &part) {
    std::string p = member_key(part);
    if (p == "windows" || p == "ntfs" || p == "os")
        return {false, -1, WT_NTFS, "windows"};
    if (p == "efi" || p == "esp" || p == "fat" || p == "fat32")
        return {false, -1, WT_ESP, "efi"};
    if (p.size() > 5 && p.compare(0, 5, "part:") == 0) {
        const std::string num = p.substr(5);
        const int idx = int(argument_number("PART", num, 0, 256));
        if (wt_parts::pair_named()) // the other partitions of that disk are not ours
            argument_invalid("PART", part, "windows, efi");
        return {true, idx, WT_NTFS, "part:" + std::to_string(idx)};
    }
    argument_invalid("PART", part, "windows, efi, part:N");
}

static bool fs_path_is_prefix_ci(const std::string &prefix, const std::string &path) {
    if (prefix == "/")
        return true;
    std::string a = member_key(prefix), b = member_key(path);
    return b.size() > a.size() && b.compare(0, a.size(), a) == 0 && b[a.size()] == '/';
}

// What the start of a file is: "utf-8", "utf-16le" or "utf-16be" with its text; "other" for text in a code page, which
// nothing in the file names; "binary". A character that was cut at the end is left out.
static std::string preview_text(const std::vector<uint8_t> &bytes, bool truncated, std::string &text) {
    const auto add = [&](uint32_t c) {
        if (c < 0x80)
            text += char(c);
        else if (c < 0x800)
            text += {char(0xc0 | c >> 6), char(0x80 | (c & 63))};
        else if (c < 0x10000)
            text += {char(0xe0 | c >> 12), char(0x80 | (c >> 6 & 63)), char(0x80 | (c & 63))};
        else
            text += {char(0xf0 | c >> 18), char(0x80 | (c >> 12 & 63)), char(0x80 | (c >> 6 & 63)), char(0x80 | (c & 63))};
    };
    // Control characters that no text has.
    const auto odd = [](uint32_t c) { return c < 32 && c != '\t' && c != '\n' && c != '\r' && c != '\f' && c != 0x1a && c != 0x1b; };
    const auto wide = [&](size_t from, bool big) {
        const auto unit = [&](size_t i) { return uint32_t(big ? bytes[i] << 8 | bytes[i + 1] : bytes[i] | bytes[i + 1] << 8); };
        for (size_t i = from; i + 1 < bytes.size(); i += 2) {
            uint32_t c = unit(i);
            if (c >= 0xd800 && c < 0xdc00) {
                if (i + 3 >= bytes.size())
                    return truncated;
                const uint32_t low = unit(i + 2);
                if (low < 0xdc00 || low >= 0xe000)
                    return false;
                c = 0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00), i += 2;
            } else if ((c >= 0xdc00 && c < 0xe000) || odd(c))
                return false;
            add(c);
        }
        return truncated || (bytes.size() - from) % 2 == 0;
    };
    if (bytes.size() >= 2 && ((bytes[0] == 0xff && bytes[1] == 0xfe) || (bytes[0] == 0xfe && bytes[1] == 0xff))) {
        const bool big = bytes[0] == 0xfe;
        return wide(2, big) ? big ? "utf-16be" : "utf-16le" : (text.clear(), "binary");
    }
    size_t zeros = 0, control = 0;
    for (const uint8_t b : bytes)
        zeros += !b, control += b && odd(b);
    if (zeros) { // UTF-16 without a mark, if most of it is Latin
        if (zeros * 4 >= bytes.size() && wide(0, false))
            return "utf-16le";
        text.clear();
        return "binary";
    }
    if (control * 50 > bytes.size())
        return "binary";
    size_t i = bytes.size() >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf ? 3 : 0;
    while (i < bytes.size()) {
        const uint8_t b = bytes[i];
        const unsigned more = b < 0x80 ? 0 : b >= 0xc2 && b < 0xe0 ? 1 : (b & 0xf0) == 0xe0 ? 2 : b >= 0xf0 && b < 0xf5 ? 3 : 9;
        uint32_t c = more ? b & (0x3f >> more) : b;
        bool good = more < 4;
        for (unsigned k = 1; good && k <= more; ++k) {
            if (i + k >= bytes.size()) {
                if (truncated)
                    return "utf-8";
                good = false;
            } else if ((bytes[i + k] & 0xc0) != 0x80)
                good = false;
            else
                c = c << 6 | (bytes[i + k] & 63);
        }
        if (!good || (more == 2 && (c < 0x800 || (c >= 0xd800 && c < 0xe000))) || (more == 3 && (c < 0x10000 || c > 0x10ffff))) {
            text.clear();
            return "other";
        }
        add(c);
        i += more + 1;
    }
    return "utf-8";
}

static int run_fs_command(const std::vector<std::string> &raw_args) {
    if (raw_args.empty() || raw_args[0] == "--help" || raw_args[0] == "-h")
        return usage(raw_args.size() == 1 && (raw_args[0] == "--help" || raw_args[0] == "-h"));
    bool no_symlinks = false;
    std::vector<std::string> args;
    args.reserve(raw_args.size());
    args.push_back(raw_args[0]);
    for (size_t i = 1; i < raw_args.size(); ++i) {
        if (raw_args[i] == "--no-symlinks") {
            no_symlinks = true;
        } else {
            args.push_back(raw_args[i]);
        }
    }
    const std::string &op = args[0];
    if (args.size() < 3)
        argument_missing(args.size() < 2 ? "DISK" : "PART");
    const std::string &disk_path = args[1];
    const FsTargetSpec spec = parse_fs_partition(args[2]);
    const std::string part_name = spec.canonical_name;
    const bool write_op = (op == "put" || op == "pwrite" || op == "truncate" || op == "mkdir" || op == "rm" || op == "mv" || op == "clear-dirty" || op == "setxattr" || op == "setxattr-batch");

    struct FdGuard {
        int fd = -1;
        ~FdGuard() {
            if (fd >= 0)
                close(fd);
        }
    };
    if (!setlocale(LC_CTYPE, "C.UTF-8"))
        setlocale(LC_CTYPE, "");
    FdGuard disk_fd{open(disk_path.c_str(), (write_op ? O_RDWR : O_RDONLY) | O_CLOEXEC)};
    check_open(disk_fd.fd, disk_path, write_op);
    auto disk = write_op ? open_writable_disk(disk_fd.fd) : open_disk(disk_fd.fd);

    FsBackend backend = FsBackend::ntfs;
    std::unique_ptr<Layout> layout;
    std::unique_ptr<TargetScope> scope;
    std::unique_ptr<wt_ext2_fs::Ext2Volume> ext2_vol;

    if (!spec.by_index) {
        layout = std::make_unique<Layout>(read_layout(*disk));
        if (spec.legacy_part == WT_ESP && !layout->esp.size)
            throw std::runtime_error("disk has no EFI system partition");
        backend = (spec.legacy_part == WT_NTFS) ? FsBackend::ntfs : FsBackend::fat;
        scope = std::make_unique<TargetScope>(*layout, !write_op);
    } else {
        wt_disk_ops::PartitionSlice slice{};
        std::string slice_err;
        if (!wt_disk_ops::resolve_partition_slice(*disk, spec.part_index, slice, slice_err))
            throw std::runtime_error(slice_err);
        if (slice.fs == "ntfs") {
            backend = FsBackend::ntfs;
            layout = std::make_unique<Layout>(Layout{Slice{*disk, 0, 0}, Slice{*disk, slice.offset, slice.size}, {}, {}, {}, slice.sector_size});
            scope = std::make_unique<TargetScope>(*layout, !write_op);
        } else if (slice.fs == "fat32" || slice.fs == "exfat" || slice.fs == "fat" || slice.fs == "fat16" || slice.fs == "fat12") {
            backend = FsBackend::fat;
            layout = std::make_unique<Layout>(Layout{Slice{*disk, slice.offset, slice.size}, Slice{*disk, 0, 0}, {}, {}, {}, slice.sector_size});
            scope = std::make_unique<TargetScope>(*layout, !write_op);
        } else if (slice.fs == "ext4" || slice.fs == "ext3" || slice.fs == "ext2") {
            backend = FsBackend::ext2;
            ext2_vol = std::make_unique<wt_ext2_fs::Ext2Volume>(*disk, slice.offset, slice.size, write_op, no_symlinks);
        } else {
            throw std::runtime_error("unsupported filesystem '" + (slice.fs.empty() ? std::string("unknown") : slice.fs) + "' on " + part_name);
        }
    }

    if (op == "ls") {
        if (args.size() > 4)
            throw std::runtime_error("usage: wintool fs ls DISK PART [PATH]");
        std::string path = normalize_fs_path(args.size() == 4 ? args[3] : "/", backend);
        struct Entry {
            std::string name;
            bool is_dir;
            uint64_t size;
            uint64_t mtime;
            uint32_t attributes;
        };
        std::vector<Entry> list;
        auto cb = +[](const char *name, int is_dir, uint64_t size, uint64_t mtime, uint32_t attributes, void *ctx) -> int {
            static_cast<std::vector<Entry> *>(ctx)->push_back({name, is_dir != 0, size, mtime, attributes});
            return 0;
        };
        int rc = (backend == FsBackend::ntfs) ? wt_ntfs_fs_ls(path.c_str(), cb, &list)
               : (backend == FsBackend::fat)  ? wt_fat_fs_ls(path.c_str(), cb, &list)
                                              : ext2_vol->ls(path.c_str(), cb, &list);
        if (rc)
            throw std::system_error(errno, std::generic_category(), "fs ls " + path);
        std::sort(list.begin(), list.end(), [](const Entry &a, const Entry &b) {
            if (a.is_dir != b.is_dir)
                return a.is_dir > b.is_dir;
            return member_key(a.name) < member_key(b.name);
        });
        Json::Value out(Json::objectValue);
        out["partition"] = part_name;
        out["path"] = path;
        Json::Value entries(Json::arrayValue);
        for (const auto &e : list) {
            Json::Value item(Json::objectValue);
            item["name"] = e.name;
            item["path"] = (path == "/" ? "/" : path + "/") + e.name;
            item["is_dir"] = e.is_dir;
            item["size"] = Json::UInt64(e.size);
            item["mtime"] = Json::UInt64(e.mtime);
            auto &attributes = item["attributes"] = Json::Value(Json::arrayValue);
            for (const auto &[bit, word] : {std::pair{0x1u, "readonly"}, std::pair{0x2u, "hidden"}, std::pair{0x4u, "system"},
                                            std::pair{0x400u, "reparse_point"}, std::pair{0x800u, "compressed"},
                                            std::pair{0x4000u, "encrypted"}})
                if (e.attributes & bit)
                    attributes.append(word);
            entries.append(std::move(item));
        }
        out["entries"] = std::move(entries);
        std::cout << json(out) << '\n';
        return 0;
    }
    if (op == "get") {
        if (args.size() != 5)
            throw std::runtime_error("usage: wintool fs get DISK PART SRC DEST");
        std::string src = normalize_fs_path(args[3], backend);
        const std::string &dest = args[4];
        bool to_stdout = (dest == "-");
        if (!to_stdout) {
            uint64_t probe_bytes = 0;
            int probe_rc = (backend == FsBackend::ntfs) ? wt_ntfs_fs_pread(src.c_str(), 0, 0, -1, &probe_bytes)
                         : (backend == FsBackend::fat)  ? wt_fat_fs_pread(src.c_str(), 0, 0, -1, &probe_bytes)
                                                        : ext2_vol->pread(src.c_str(), 0, 0, -1, &probe_bytes);
            if (probe_rc)
                throw std::system_error(errno, std::generic_category(), "fs get " + src);
        }
        bool existed = !to_stdout && (::access(dest.c_str(), F_OK) == 0);
        FdGuard out_guard;
        int out_fd = STDOUT_FILENO;
        if (!to_stdout) {
            out_guard.fd = open(dest.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (out_guard.fd < 0)
                throw std::system_error(errno, std::generic_category(), "open " + dest);
            out_fd = out_guard.fd;
        }
        uint64_t bytes = 0;
        int rc = (backend == FsBackend::ntfs) ? wt_ntfs_fs_get(src.c_str(), out_fd, &bytes)
               : (backend == FsBackend::fat)  ? wt_fat_fs_get(src.c_str(), out_fd, &bytes)
                                              : ext2_vol->get(src.c_str(), out_fd, &bytes);
        if (rc) {
            int saved = errno;
            if (out_guard.fd >= 0) { ::close(out_guard.fd); out_guard.fd = -1; }
            if (!to_stdout && !existed)
                ::unlink(dest.c_str());
            throw std::system_error(saved, std::generic_category(), "fs get " + src);
        }
        if (!to_stdout) {
            Json::Value out(Json::objectValue);
            out["partition"] = part_name;
            out["path"] = src;
            out["dest"] = dest;
            out["bytes"] = Json::UInt64(bytes);
            std::cout << json(out) << '\n';
        }
        return 0;
    }
    if (op == "preview") {
        // The start of a file as text, for a page that shows it.
        if (args.size() != 4 && !(args.size() == 6 && args[4] == "--bytes"))
            throw std::runtime_error("usage: wintool fs preview DISK PART PATH [--bytes N]");
        const std::string src = normalize_fs_path(args[3], backend);
        const uint64_t most = args.size() == 6 ? argument_number("--bytes", args[5], 1, 16 << 20) : 64 << 10;
        FdGuard memory{memfd_create("wintool-preview", MFD_CLOEXEC)};
        if (memory.fd < 0)
            throw std::system_error(errno, std::generic_category(), "memfd_create");
        uint64_t got = 0; // one more tells whether there is more
        const int rc = (backend == FsBackend::ntfs) ? wt_ntfs_fs_pread(src.c_str(), 0, most + 1, memory.fd, &got)
                     : (backend == FsBackend::fat)  ? wt_fat_fs_pread(src.c_str(), 0, most + 1, memory.fd, &got)
                                                    : ext2_vol->pread(src.c_str(), 0, most + 1, memory.fd, &got);
        if (rc)
            throw std::system_error(errno, std::generic_category(), "fs preview " + src);
        std::vector<uint8_t> bytes(size_t(std::min(got, most)));
        for (size_t at = 0; at < bytes.size();) {
            const ssize_t n = pread(memory.fd, bytes.data() + at, bytes.size() - at, off_t(at));
            if (n <= 0)
                throw std::system_error(n ? errno : EIO, std::generic_category(), "read the preview");
            at += size_t(n);
        }
        const bool truncated = got > most;
        std::string text;
        const std::string encoding = preview_text(bytes, truncated, text);
        Json::Value out(Json::objectValue);
        out["partition"] = part_name;
        out["path"] = src;
        out["bytes"] = Json::UInt64(bytes.size());
        out["truncated"] = truncated;
        out["encoding"] = encoding;
        if (encoding.starts_with("utf-"))
            out["text"] = text;
        std::cout << json(out) << '\n';
        return 0;
    }
    if (op == "pread") {
        if (args.size() != 7)
            throw std::runtime_error("usage: wintool fs pread DISK PART SRC OFFSET LENGTH DEST");
        std::string src = normalize_fs_path(args[3], backend);
        uint64_t offset = argument_number("OFFSET", args[4]);
        uint64_t length = argument_number("LENGTH", args[5]);
        const std::string &dest = args[6];
        {
            uint64_t probe_bytes = 0;
            int probe_rc = (backend == FsBackend::ntfs) ? wt_ntfs_fs_pread(src.c_str(), 0, 0, -1, &probe_bytes)
                         : (backend == FsBackend::fat)  ? wt_fat_fs_pread(src.c_str(), 0, 0, -1, &probe_bytes)
                                                        : ext2_vol->pread(src.c_str(), 0, 0, -1, &probe_bytes);
            if (probe_rc)
                throw std::system_error(errno, std::generic_category(), "fs pread " + src);
        }
        bool existed = (::access(dest.c_str(), F_OK) == 0);
        FdGuard out_guard;
        out_guard.fd = open(dest.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (out_guard.fd < 0)
            throw std::system_error(errno, std::generic_category(), "open " + dest);
        uint64_t bytes = 0;
        int rc = (backend == FsBackend::ntfs) ? wt_ntfs_fs_pread(src.c_str(), offset, length, out_guard.fd, &bytes)
               : (backend == FsBackend::fat)  ? wt_fat_fs_pread(src.c_str(), offset, length, out_guard.fd, &bytes)
                                              : ext2_vol->pread(src.c_str(), offset, length, out_guard.fd, &bytes);
        if (rc) {
            int saved = errno;
            if (out_guard.fd >= 0) { ::close(out_guard.fd); out_guard.fd = -1; }
            if (!existed)
                ::unlink(dest.c_str());
            throw std::system_error(saved, std::generic_category(), "fs pread " + src);
        }
        Json::Value out(Json::objectValue);
        out["partition"] = part_name;
        out["path"] = src;
        out["offset"] = Json::UInt64(offset);
        out["bytes"] = Json::UInt64(bytes);
        out["dest"] = dest;
        std::cout << json(out) << '\n';
        return 0;
    }
    if (op == "put") {
        if (args.size() < 5 || args.size() > 6)
            throw std::runtime_error("usage: wintool fs put DISK PART SRC DEST [--overwrite]");
        bool overwrite = false;
        if (args.size() == 6) {
            if (args[5] != "--overwrite")
                argument_unknown(args[5]);
            overwrite = true;
        }
        const std::string &src_host = args[3];
        std::string dst = normalize_fs_path(args[4], backend);
        check_new_fs_name(dst, backend);
        if (dst == "/")
            throw std::runtime_error("destination must be a file path");
        FdGuard in_guard;
        int in_fd = STDIN_FILENO;
        if (src_host != "-") {
            in_guard.fd = open(src_host.c_str(), O_RDONLY | O_CLOEXEC);
            if (in_guard.fd < 0)
                throw std::system_error(errno, std::generic_category(), "open " + src_host);
            in_fd = in_guard.fd;
        }
        int overwritten = 0;
        uint64_t bytes = 0;
        int rc = (backend == FsBackend::ntfs) ? wt_ntfs_fs_put(dst.c_str(), in_fd, overwrite ? 1 : 0, &overwritten, &bytes)
               : (backend == FsBackend::fat)  ? wt_fat_fs_put(dst.c_str(), in_fd, overwrite ? 1 : 0, &overwritten, &bytes)
                                              : ext2_vol->put(dst.c_str(), in_fd, overwrite ? 1 : 0, &overwritten, &bytes);
        if (rc)
            throw std::system_error(errno, std::generic_category(), "fs put " + dst);
        Json::Value out(Json::objectValue);
        out["partition"] = part_name;
        out["path"] = dst;
        out["bytes"] = Json::UInt64(bytes);
        out["overwritten"] = overwritten != 0;
        std::cout << json(out) << '\n';
        return 0;
    }
    if (op == "mkdir") {
        if (args.size() < 4 || args.size() > 5)
            throw std::runtime_error("usage: wintool fs mkdir DISK PART PATH [--parents]");
        bool parents = false;
        if (args.size() == 5) {
            if (args[4] != "--parents")
                argument_unknown(args[4]);
            parents = true;
        }
        std::string path = normalize_fs_path(args[3], backend);
        check_new_fs_name(path, backend);
        int created = 0;
        int rc = (backend == FsBackend::ntfs) ? wt_ntfs_fs_mkdir(path.c_str(), parents ? 1 : 0, &created)
               : (backend == FsBackend::fat)  ? wt_fat_fs_mkdir(path.c_str(), parents ? 1 : 0, &created)
                                              : ext2_vol->mkdir(path.c_str(), parents ? 1 : 0, &created);
        if (rc)
            throw std::system_error(errno, std::generic_category(), "fs mkdir " + path);
        Json::Value out(Json::objectValue);
        out["partition"] = part_name;
        out["path"] = path;
        out["created"] = created != 0;
        std::cout << json(out) << '\n';
        return 0;
    }
    if (op == "rm") {
        if (args.size() < 4 || args.size() > 5)
            throw std::runtime_error("usage: wintool fs rm DISK PART PATH [--recursive]");
        bool recursive = false;
        if (args.size() == 5) {
            if (args[4] != "--recursive")
                argument_unknown(args[4]);
            recursive = true;
        }
        std::string path = normalize_fs_path(args[3], backend);
        if (path == "/")
            throw std::runtime_error("refusing to remove partition root");
        uint64_t removed = 0;
        int rc = (backend == FsBackend::ntfs) ? wt_ntfs_fs_rm(path.c_str(), recursive ? 1 : 0, &removed)
               : (backend == FsBackend::fat)  ? wt_fat_fs_rm(path.c_str(), recursive ? 1 : 0, &removed)
                                              : ext2_vol->rm(path.c_str(), recursive ? 1 : 0, &removed);
        if (rc)
            throw std::system_error(errno, std::generic_category(), "fs rm " + path);
        Json::Value out(Json::objectValue);
        out["partition"] = part_name;
        out["path"] = path;
        out["removed"] = Json::UInt64(removed);
        std::cout << json(out) << '\n';
        return 0;
    }
    if (op == "mv") {
        if (args.size() != 5)
            throw std::runtime_error("usage: wintool fs mv DISK PART SRC DST");
        std::string src = normalize_fs_path(args[3], backend);
        std::string dst = normalize_fs_path(args[4], backend);
        if (src == "/" || dst == "/")
            throw std::runtime_error("cannot move partition root");
        check_new_fs_name(dst, backend);
        if (fs_path_is_prefix_ci(src, dst))
            throw std::runtime_error("cannot move directory into itself");
        int rc = (backend == FsBackend::ntfs) ? wt_ntfs_fs_mv(src.c_str(), dst.c_str())
               : (backend == FsBackend::fat)  ? wt_fat_fs_mv(src.c_str(), dst.c_str())
                                              : ext2_vol->mv(src.c_str(), dst.c_str());
        if (rc)
            throw std::system_error(errno, std::generic_category(), "fs mv " + src + " -> " + dst);
        Json::Value out(Json::objectValue);
        out["partition"] = part_name;
        out["from"] = src;
        out["to"] = dst;
        std::cout << json(out) << '\n';
        return 0;
    }
    if (op == "df") {
        if (args.size() != 3)
            throw std::runtime_error("usage: wintool fs df DISK PART");
        uint64_t total_bytes = 0, free_bytes = 0;
        int rc = (backend == FsBackend::ntfs) ? wt_ntfs_fs_df(&total_bytes, &free_bytes)
               : (backend == FsBackend::fat)  ? wt_fat_fs_df(&total_bytes, &free_bytes)
                                              : ext2_vol->df(&total_bytes, &free_bytes);
        if (rc)
            throw std::system_error(errno, std::generic_category(), "fs df " + part_name);
        Json::Value out(Json::objectValue);
        out["partition"] = part_name;
        out["total_bytes"] = Json::UInt64(total_bytes);
        out["free_bytes"] = Json::UInt64(free_bytes);
        std::cout << json(out) << '\n';
        return 0;
    }
    if (op == "pwrite") {
        if (args.size() != 6)
            throw std::runtime_error("usage: wintool fs pwrite DISK PART SRC DEST OFFSET");
        const std::string &src_host = args[3];
        std::string dst = normalize_fs_path(args[4], backend);
        if (dst == "/")
            throw std::runtime_error("destination must be a file path");
        uint64_t offset = argument_number("OFFSET", args[5]);
        FdGuard in_guard;
        int in_fd = STDIN_FILENO;
        if (src_host != "-") {
            in_guard.fd = open(src_host.c_str(), O_RDONLY | O_CLOEXEC);
            if (in_guard.fd < 0)
                throw std::system_error(errno, std::generic_category(), "open " + src_host);
            in_fd = in_guard.fd;
        }
        uint64_t bytes = 0, final_size = 0;
        int rc = (backend == FsBackend::ntfs) ? wt_ntfs_fs_pwrite(dst.c_str(), offset, in_fd, &bytes, &final_size)
               : (backend == FsBackend::fat)  ? wt_fat_fs_pwrite(dst.c_str(), offset, in_fd, &bytes, &final_size)
                                              : ext2_vol->pwrite(dst.c_str(), offset, in_fd, &bytes, &final_size);
        if (rc)
            throw std::system_error(errno, std::generic_category(), "fs pwrite " + dst);
        Json::Value out(Json::objectValue);
        out["partition"] = part_name;
        out["path"] = dst;
        out["offset"] = Json::UInt64(offset);
        out["bytes"] = Json::UInt64(bytes);
        out["size"] = Json::UInt64(final_size);
        std::cout << json(out) << '\n';
        return 0;
    }
    if (op == "truncate") {
        if (args.size() != 5)
            throw std::runtime_error("usage: wintool fs truncate DISK PART PATH SIZE");
        std::string path = normalize_fs_path(args[3], backend);
        if (path == "/")
            throw std::runtime_error("destination must be a file path");
        uint64_t new_size = argument_number("SIZE", args[4]);
        uint64_t final_size = 0;
        int rc = (backend == FsBackend::ntfs) ? wt_ntfs_fs_truncate(path.c_str(), new_size, &final_size)
               : (backend == FsBackend::fat)  ? wt_fat_fs_truncate(path.c_str(), new_size, &final_size)
                                              : ext2_vol->truncate(path.c_str(), new_size, &final_size);
        if (rc)
            throw std::system_error(errno, std::generic_category(), "fs truncate " + path);
        Json::Value out(Json::objectValue);
        out["partition"] = part_name;
        out["path"] = path;
        out["size"] = Json::UInt64(final_size);
        std::cout << json(out) << '\n';
        return 0;
    }
    if (op == "clear-dirty") {
        bool discard_journal = false;
        bool no_discard_hibernation = false;
        for (size_t i = 3; i < args.size(); ++i) {
            if (args[i] == "--discard-journal") {
                if (discard_journal)
                    argument_repeated(args[i]);
                discard_journal = true;
            } else if (args[i] == "--no-discard-hibernation") {
                if (no_discard_hibernation)
                    argument_repeated(args[i]);
                no_discard_hibernation = true;
            } else {
                argument_unknown(args[i]);
            }
        }
        const bool discard_hibernation = !no_discard_hibernation;
        int prev_state = WT_NTFS_CLOSED;
        int hiber_removed = 0;
        int journal_reset = 0;
        if (backend == FsBackend::ntfs) {
            if (wt_ntfs_clear_dirty_opts(&prev_state, &hiber_removed, &journal_reset,
                                         discard_hibernation ? 1 : 0, discard_journal ? 1 : 0)) {
                if (prev_state & WT_NTFS_UNKNOWN) {
                    throw UserError(
                        "ntfs_probe_failed",
                        "cannot verify NTFS $LogFile / hibernation state on " + disk_path + " (" + part_name +
                            "); refusing to modify the volume",
                        {{"path", disk_path},
                         {"partition", part_name},
                         {"previous_state", "unknown"}});
                }
                const bool hib = (prev_state & WT_NTFS_HIBERNATED) != 0;
                const bool has_jrn = (prev_state & WT_NTFS_JOURNAL_OPEN) != 0;
                const bool needs_jrn = has_jrn || ((prev_state & WT_NTFS_CACHED_LFS2) != 0 && !hib);
                if (hib && !discard_hibernation) {
                    if (has_jrn) {
                        throw UserError(
                            "ntfs_journal_open",
                            "Windows on " + disk_path + " (" + part_name +
                                ") is hibernated (hiberfil.sys is active) and its NTFS journal ($LogFile) has not been "
                                "replayed; refusing to modify the volume because --no-discard-hibernation was set",
                            {{"path", disk_path},
                             {"partition", part_name},
                             {"previous_state", ntfs_state_label(prev_state)},
                             {"hibernated", true},
                             {"journal_open", true},
                             {"reason", discard_journal ? "hibernation_not_discarded" : "journal_not_replayed"}});
                    }
                    throw UserError(
                        "ntfs_hibernated",
                        "Windows on " + disk_path + " (" + part_name +
                            ") is hibernated (hiberfil.sys is active); refusing to modify the volume because "
                            "--no-discard-hibernation was set",
                        {{"path", disk_path},
                         {"partition", part_name},
                         {"previous_state", ntfs_state_label(prev_state)},
                         {"hibernated", true},
                         {"journal_open", false},
                         {"reason", "hibernation_not_discarded"}});
                }
                if (needs_jrn && !discard_journal) {
                    throw UserError(
                        "ntfs_journal_open",
                        "NTFS journal ($LogFile) on " + disk_path + " (" + part_name +
                            ") has not been replayed; refusing to discard it because unflushed metadata in the "
                            "journal may be lost and corrupt the filesystem. Boot Windows cleanly to replay the "
                            "journal, or re-run with --discard-journal to discard it without replay",
                        {{"path", disk_path},
                         {"partition", part_name},
                         {"previous_state", ntfs_state_label(prev_state)},
                         {"hibernated", hib},
                         {"journal_open", true},
                         {"reason", "journal_not_replayed"}});
                }
                throw std::system_error(errno, std::generic_category(), "fs clear-dirty " + part_name);
            }
        }
        Json::Value out(Json::objectValue);
        out["partition"] = part_name;
        out["previous_state"] = ntfs_state_label(prev_state);
        out["hiberfil_removed"] = hiber_removed != 0;
        out["journal_reset"] = journal_reset != 0;
        if (journal_reset != 0) {
            out["journal_replayed"] = false;
            out["warning"] =
                "NTFS $LogFile journal was discarded without replay; unflushed filesystem metadata may be lost "
                "or corrupted. Boot Windows and run chkdsk /f.";
        }
        std::cout << json(out) << '\n';
        return 0;
    }
    if (op == "setxattr" || op == "setxattr-batch" || op == "getxattr") {
        if (backend != FsBackend::ext2)
            throw std::runtime_error("fs " + op + " is only supported on ext2/ext3/ext4 partitions");
        auto decode_hex = [](const std::string &hex) -> std::string {
            if (hex.size() % 2 != 0)
                throw std::runtime_error("invalid hex xattr value length");
            std::string out;
            out.reserve(hex.size() / 2);
            auto nibble = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            for (size_t i = 0; i < hex.size(); i += 2) {
                int hi = nibble(hex[i]), lo = nibble(hex[i + 1]);
                if (hi < 0 || lo < 0)
                    throw std::runtime_error("invalid hex character in xattr value");
                out.push_back(static_cast<char>((hi << 4) | lo));
            }
            return out;
        };
        auto encode_hex = [](const std::string &bytes) -> std::string {
            static constexpr char kHex[] = "0123456789abcdef";
            std::string out;
            out.reserve(bytes.size() * 2);
            for (unsigned char c : bytes) {
                out.push_back(kHex[c >> 4]);
                out.push_back(kHex[c & 0x0f]);
            }
            return out;
        };
        if (op == "setxattr") {
            if (args.size() != 6)
                throw std::runtime_error("usage: wintool fs setxattr DISK PART PATH NAME HEX_VALUE");
            std::string path = normalize_fs_path(args[3], backend);
            std::string bytes = decode_hex(args[5]);
            if (ext2_vol->setxattr(path.c_str(), args[4].c_str(), bytes.data(), bytes.size(), true))
                throw std::system_error(errno, std::generic_category(), "fs setxattr " + path);
            Json::Value out(Json::objectValue);
            out["partition"] = part_name;
            out["path"] = path;
            out["name"] = args[4];
            out["size"] = Json::UInt64(bytes.size());
            std::cout << json(out) << '\n';
            return 0;
        }
        if (op == "getxattr") {
            if (args.size() != 5)
                throw std::runtime_error("usage: wintool fs getxattr DISK PART PATH NAME");
            std::string path = normalize_fs_path(args[3], backend);
            std::string bytes;
            if (ext2_vol->getxattr(path.c_str(), args[4].c_str(), bytes))
                throw std::system_error(errno, std::generic_category(), "fs getxattr " + path);
            Json::Value out(Json::objectValue);
            out["partition"] = part_name;
            out["path"] = path;
            out["name"] = args[4];
            out["hex"] = encode_hex(bytes);
            out["size"] = Json::UInt64(bytes.size());
            std::cout << json(out) << '\n';
            return 0;
        }
        // setxattr-batch DISK PART MANIFEST_JSON
        if (args.size() != 4)
            throw std::runtime_error("usage: wintool fs setxattr-batch DISK PART MANIFEST_JSON");
        std::ifstream mf(args[3], std::ios::binary);
        if (!mf)
            throw std::system_error(errno, std::generic_category(), "open " + args[3]);
        Json::Value manifest;
        Json::CharReaderBuilder rb;
        std::string errs;
        if (!Json::parseFromStream(rb, mf, &manifest, &errs) || !manifest.isArray())
            throw std::runtime_error("invalid xattr manifest JSON: " + errs);
        uint64_t applied = 0;
        for (const auto &entry : manifest) {
            if (!entry.isObject() || !entry["path"].isString() || !entry["name"].isString() || !entry["hex"].isString())
                throw std::runtime_error("xattr manifest entry requires path, name, hex strings");
            std::string path = normalize_fs_path(entry["path"].asString(), backend);
            std::string name = entry["name"].asString();
            std::string bytes = decode_hex(entry["hex"].asString());
            if (ext2_vol->setxattr(path.c_str(), name.c_str(), bytes.data(), bytes.size(), false))
                throw std::system_error(errno, std::generic_category(), "fs setxattr " + path);
            ++applied;
        }
        if (ext2_vol->flush())
            throw std::system_error(errno, std::generic_category(), "fs setxattr-batch flush");
        Json::Value out(Json::objectValue);
        out["partition"] = part_name;
        out["applied"] = Json::UInt64(applied);
        std::cout << json(out) << '\n';
        return 0;
    }
    throw std::runtime_error("unknown fs subcommand: " + op);
}

// disk new-ids: the GUIDs of a disk that is a copy of another one. Two disks with the same GUIDs in one
// computer are one disk to whoever looks for a partition by them, as the Windows boot manager does.
namespace {
using DiskGuid = std::array<uint8_t, 16>;
struct NewIds {
    struct Copy { // one of the two partition tables
        uint64_t header_at, entries_at;
        uint32_t header_size;
        Bytes header, entries;
    };
    Copy primary, backup;
    DiskGuid old_disk{}, disk{};
    std::vector<std::tuple<unsigned, DiskGuid, DiskGuid>> partitions; // number, old, new
    bool esp = false, basic_data = false;

    static DiskGuid random() {
        DiskGuid g;
        if (getrandom(g.data(), g.size(), 0) != ssize_t(g.size()))
            throw std::system_error(errno, std::generic_category(), "random GUID");
        g[7] = uint8_t((g[7] & 0x0f) | 0x40); // version 4, in the third, little-endian field
        g[8] = uint8_t((g[8] & 0x3f) | 0x80);
        return g;
    }
    static std::string text(const DiskGuid &g) {
        char out[37];
        snprintf(out, sizeof out, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", g[3], g[2], g[1], g[0],
                 g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
        return out;
    }
    static uint32_t u32(const Bytes &b, size_t at) {
        return b[at] | b[at + 1] << 8 | b[at + 2] << 16 | uint32_t(b[at + 3]) << 24;
    }
    static uint64_t u64(const Bytes &b, size_t at) { return u32(b, at) | uint64_t(u32(b, at + 4)) << 32; }
    static void put32(Bytes &b, size_t at, uint32_t v) {
        for (int i = 0; i < 4; ++i)
            b[at + i] = uint8_t(v >> (8 * i));
    }
    static Copy read(Disk &d, uint32_t sector, uint64_t lba) {
        auto damaged = [&](const char *why) {
            throw std::runtime_error(std::string("the ") + (lba == 1 ? "primary" : "backup") + " GPT " + why + "; nothing was changed");
        };
        Copy c{lba * sector, 0, 0, Bytes(sector), {}};
        d.read(c.header_at, c.header.data(), sector);
        c.header_size = u32(c.header, 12);
        if (memcmp(c.header.data(), "EFI PART", 8) || c.header_size < 92 || c.header_size > sector || u64(c.header, 24) != lba)
            damaged("is missing or unknown");
        Bytes h(c.header.begin(), c.header.begin() + c.header_size);
        put32(h, 16, 0);
        if (ieee_crc32(h.data(), h.size()) != u32(c.header, 16))
            damaged("has a wrong checksum");
        const uint32_t count = u32(c.header, 80);
        c.entries_at = u64(c.header, 72) * sector;
        if (u32(c.header, 84) != 128 || !count || count > 4096 || c.entries_at / sector != u64(c.header, 72) ||
            c.entries_at > d.size || d.size - c.entries_at < count * 128ull)
            damaged("has entries of an unknown form");
        c.entries.resize(count * 128);
        d.read(c.entries_at, c.entries.data(), c.entries.size());
        if (ieee_crc32(c.entries.data(), c.entries.size()) != u32(c.header, 88))
            damaged("has partition entries with a wrong checksum");
        return c;
    }
    explicit NewIds(Disk &d) {
        uint32_t sector = d.logical_sector;
        for (uint32_t s : {512u, 4096u}) {
            char sig[8];
            if (!sector && d.size >= 68ull * s && (d.read(s, sig, 8), !memcmp(sig, "EFI PART", 8)))
                sector = s;
        }
        if (!sector)
            throw std::runtime_error("the disk has no GPT, only such disks have GUIDs");
        primary = read(d, sector, 1);
        backup = read(d, sector, d.size / sector - 1);
        if (primary.entries != backup.entries || memcmp(&primary.header[56], &backup.header[56], 16))
            throw std::runtime_error("the primary and the backup GPT differ; nothing was changed");
        memcpy(old_disk.data(), &primary.header[56], 16);
        disk = random();
        constexpr DiskGuid none{}, efi{0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b},
            data{0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7};
        for (size_t at = 0; at < primary.entries.size(); at += 128) {
            DiskGuid type, old;
            memcpy(type.data(), &primary.entries[at], 16);
            memcpy(old.data(), &primary.entries[at + 16], 16);
            if (type == none)
                continue;
            esp |= type == efi;
            basic_data |= type == data;
            // Only one GUID can stand for another, and 16 zero bytes are in every file.
            if (old == none || old == old_disk ||
                std::any_of(partitions.begin(), partitions.end(), [&](const auto &p) { return std::get<1>(p) == old; }))
                throw std::runtime_error("partition " + std::to_string(at / 128 + 1) +
                                         " has no GUID of its own, so what refers to it cannot be told; nothing was changed");
            partitions.emplace_back(at / 128 + 1, old, random());
        }
        if (old_disk == none)
            throw std::runtime_error("the disk has no GUID, so what refers to it cannot be told; nothing was changed");
    }
    // Every old GUID in the bytes, as the disk has it, becomes the new one.
    size_t replace(std::span<uint8_t> bytes) const {
        size_t n = 0;
        auto one = [&](const DiskGuid &from, const DiskGuid &to) {
            for (auto at = bytes.begin(); (at = std::search(at, bytes.end(), from.begin(), from.end())) != bytes.end(); at += 16, ++n)
                std::copy(to.begin(), to.end(), at);
        };
        one(old_disk, disk);
        for (const auto &[number, from, to] : partitions)
            one(from, to);
        return n;
    }
    // The same for GUIDs written out, whichever case they are in, in UTF-8 or UTF-16LE.
    size_t replace_text(std::string &s) const {
        size_t n = 0;
        auto one = [&](const DiskGuid &from, const DiskGuid &to) {
            auto same = [](char x, char y) { return std::tolower((unsigned char)x) == y; };
            for (const bool wide : {false, true}) {
                auto form = [&](const DiskGuid &g) {
                    std::string out;
                    for (char c : text(g)) {
                        out += c;
                        if (wide)
                            out += '\0';
                    }
                    return out;
                };
                const auto a = form(from), b = form(to);
                for (auto at = s.begin(); (at = std::search(at, s.end(), a.begin(), a.end(), same)) != s.end(); at += a.size(), ++n)
                    std::copy(b.begin(), b.end(), at);
            }
        };
        one(old_disk, disk);
        for (const auto &[number, from, to] : partitions)
            one(from, to);
        return n;
    }
    size_t replace(HiveEdit &hive, const std::string &path) const {
        size_t n = 0;
        for (const auto &name : hive.values(path)) {
            auto v = hive.read(path, name);
            if (!v)
                continue;
            size_t in_data = replace(v->bytes);
            std::string renamed = name;
            if (replace_text(renamed)) { // \??\Volume{GUID of the partition}
                hive.retire_value(path, name, true);
                hive.set(path, renamed, *v);
                ++n;
            } else if (in_data) {
                hive.replace(path, name, *v);
                ++n;
            }
        }
        return n;
    }
    size_t replace_tree(HiveEdit &hive, const std::string &path) const {
        size_t n = replace(hive, path);
        for (const auto &child : hive.children(path))
            n += replace_tree(hive, path == HiveEdit::root ? child : path + "\\" + child);
        return n;
    }
    // The backup first: while it differs, the primary, which all use, is still whole.
    void write(Disk &d) {
        for (Copy *c : {&backup, &primary}) {
            for (const auto &[number, from, to] : partitions)
                memcpy(&c->entries[(number - 1) * 128ull + 16], to.data(), 16);
            memcpy(&c->header[56], disk.data(), 16);
            put32(c->header, 88, ieee_crc32(c->entries.data(), c->entries.size()));
            put32(c->header, 16, 0);
            put32(c->header, 16, ieee_crc32(c->header.data(), c->header_size));
            d.write(c->entries_at, c->entries.data(), c->entries.size());
            d.write(c->header_at, c->header.data(), c->header.size());
            d.sync();
        }
    }
};
} // namespace

static constexpr const char *reagent_xml = "/Windows/System32/Recovery/ReAgent.xml";
static std::string read_reagent() {
    void *raw = nullptr;
    size_t size = 0;
    const int rc = wt_get_ntfs_file(reagent_xml, &raw, &size, 1u << 20);
    std::unique_ptr<void, decltype(&free)> hold(raw, free);
    if (rc || (size && !raw))
        throw std::runtime_error("cannot read ReAgent.xml, which says where Windows RE is, or it has more than 1 MiB" +
                                 (failure.empty() ? "" : ": " + failure));
    return size ? std::string(static_cast<const char *>(raw), size) : std::string();
}
static Json::Value disk_new_ids(const std::string &path) {
    int f = open(path.c_str(), O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open " + path);
    struct Close {
        int fd;
        ~Close() { close(fd); }
    } closefd{f};
    auto disk = open_writable_disk(f);
    NewIds ids(*disk);
    Json::Value out;
    std::vector<std::pair<std::string, Bytes>> stores;
    if (ids.esp && ids.basic_data) {
        auto layout = read_layout(*disk);
        // The boot stores, made ready before anything is written.
        Json::Value elements(Json::objectValue);
        {
            TargetScope scope(layout, true);
            fatok(wt_fat_open());
            std::vector<std::pair<std::string, Bytes>> found;
            for (const char *name : {"EFI/Microsoft/Boot/BCD", "EFI/Microsoft/Recovery/BCD"}) {
                void *raw = nullptr;
                size_t size = 0;
                const int rc = wt_fat_get(name, &raw, &size, 64U << 20);
                std::unique_ptr<void, decltype(&free)> hold(raw, free);
                if (rc == 4 || rc == 5) // FatFs FR_NO_FILE / FR_NO_PATH; anything else is no reason to go on without it
                    continue;
                if (rc) {
                    wt_fat_close();
                    throw std::runtime_error(std::string("cannot read ") + name + " (FatFs error " + std::to_string(rc) +
                                             "); nothing was changed");
                }
                found.emplace_back(name, Bytes(static_cast<uint8_t *>(raw), static_cast<uint8_t *>(raw) + size));
            }
            wt_fat_close();
            if (found.empty() || found[0].first != "EFI/Microsoft/Boot/BCD")
                throw std::runtime_error("the EFI system partition has no Windows boot store (EFI/Microsoft/Boot/BCD); nothing was changed");
            for (auto &[name, bytes] : found) {
                HiveEdit store{std::span<const uint8_t>(bytes)};
                const auto n = ids.replace_tree(store, HiveEdit::root);
                elements[name] = Json::UInt64(n);
                if (n)
                    stores.emplace_back(name, store.finish());
            }
        }
        out["boot_store_elements"] = elements;
        // Where Windows RE is. The file may be missing; one that cannot be read is no missing one.
        std::string xml;
        size_t in_xml = 0;
        {
            TargetScope scope(layout, true);
            const int there = wt_regular_file_state("/Windows/System32/Recovery", "ReAgent.xml");
            if (there)
                xml = read_reagent();
            in_xml = ids.replace_text(xml);
        }
        // Windows' own volume before the others: one that must not be written refuses here.
        {
            ServicingDisk image(layout);
            const auto before = image.hive("SYSTEM");
            HiveEdit system{std::span<const uint8_t>(before)};
            const size_t n = system.has_key("MountedDevices") ? ids.replace(system, "MountedDevices") : 0;
            if (n)
                image.replace_hive("SYSTEM", before, system.finish());
            out["mounted_devices"] = Json::UInt64(n);
        }
        {
            TargetScope scope(layout, false);
            if (in_xml) {
                const int tmp = memfd_create("reagent", MFD_CLOEXEC);
                if (tmp < 0 || ::write(tmp, xml.data(), xml.size()) != ssize_t(xml.size()) || lseek(tmp, 0, SEEK_SET)) {
                    if (tmp >= 0)
                        close(tmp);
                    throw std::system_error(errno, std::generic_category(), "prepare ReAgent.xml");
                }
                int overwritten = 0;
                uint64_t written = 0;
                const int put = wt_ntfs_fs_put(reagent_xml, tmp, 1, &overwritten, &written);
                close(tmp);
                if (put)
                    throw std::runtime_error("cannot write ReAgent.xml" + (failure.empty() ? "" : ": " + failure));
            }
            out["recovery_config"] = in_xml != 0;
        }
        for (const auto &[name, bytes] : stores) {
            TargetScope scope(layout, false);
            fatok(wt_fat_open());
            const int rc = wt_fat_sync(name.c_str(), bytes.data(), bytes.size());
            const int closed = wt_fat_close();
            fatok(rc);
            fatok(closed);
        }
        disk->sync();
    }
    ids.write(*disk);
    // What counts is what is on the disk now.
    disk.reset();
    disk = open_disk(f);
    const NewIds now(*disk);
    bool good = now.old_disk == ids.disk && now.partitions.size() == ids.partitions.size();
    for (size_t i = 0; good && i < ids.partitions.size(); ++i)
        good = std::get<1>(now.partitions[i]) == std::get<2>(ids.partitions[i]);
    if (!good)
        throw std::runtime_error("the partition table read back is not the one written");
    if (ids.esp && ids.basic_data) {
        auto layout = read_layout(*disk);
        auto left = [&](HiveEdit &hive, const std::string &path, const std::string &what) {
            if (ids.replace_tree(hive, path))
                throw std::runtime_error(what + " still names the old disk after the change");
        };
        for (const auto &[name, bytes] : stores) {
            TargetScope scope(layout, true);
            fatok(wt_fat_open());
            void *raw = nullptr;
            size_t size = 0;
            const int rc = wt_fat_get(name.c_str(), &raw, &size, 64U << 20);
            std::unique_ptr<void, decltype(&free)> hold(raw, free);
            wt_fat_close();
            fatok(rc);
            if (size != bytes.size() || memcmp(raw, bytes.data(), size))
                throw std::runtime_error(name + " read back is not the one written");
            HiveEdit store{std::span<const uint8_t>(bytes)};
            left(store, HiveEdit::root, name);
        }
        if (out["recovery_config"].asBool()) {
            TargetScope scope(layout, true);
            std::string xml = read_reagent();
            if (ids.replace_text(xml))
                throw std::runtime_error("ReAgent.xml still names the old disk after the change");
        }
        ServicingDisk image(layout);
        const auto bytes = image.hive("SYSTEM");
        HiveEdit system{std::span<const uint8_t>(bytes)};
        if (system.has_key("MountedDevices"))
            left(system, "MountedDevices", "SYSTEM\\MountedDevices");
    }
    out["disk_id"] = NewIds::text(ids.disk);
    out["old_disk_id"] = NewIds::text(ids.old_disk);
    auto &parts = out["partitions"] = Json::Value(Json::arrayValue);
    for (const auto &[number, from, to] : ids.partitions) {
        Json::Value e;
        e["number"] = number;
        e["id"] = NewIds::text(to);
        e["old_id"] = NewIds::text(from);
        parts.append(std::move(e));
    }
    return out;
}

// disk layers|snapshot|revert|merge|derive: the files of a VHDX and its snapshots.
static std::optional<int> layers_command(std::vector<std::string> a) {
    const std::string op = a[0];
    if (op == "new-ids") {
        if (a.size() != 2)
            throw std::invalid_argument("disk new-ids DISK");
        std::cout << json(disk_new_ids(a[1])) << '\n';
        return 0;
    }
    const auto flag = std::find(a.begin(), a.end(), "--new-ids");
    const bool new_ids = op == "derive" && flag != a.end();
    if (new_ids)
        a.erase(flag);
    const bool one = op == "layers" || (op == "revert" && a.size() == 2);
    if (!one && op != "snapshot" && op != "revert" && op != "merge" && op != "derive")
        return {};
    if (a.size() != (one ? 2u : 3u))
        throw std::invalid_argument("disk " + op + (one ? " DISK" : op == "derive" ? " PARENT NEW_DISK [--new-ids]" : " DISK SNAPSHOT"));
    std::string disk = a[1];
    Json::Value out;
    if (op == "revert")
        wt_vhdx::revert(disk, one ? std::nullopt : std::optional(a[2]));
    else if (op == "snapshot")
        wt_vhdx::snapshot(disk, a[2]);
    else if (op == "derive") {
        std::function<void(const std::string &)> prepare;
        if (new_ids)
            prepare = [&](const std::string &draft) { out["ids"] = disk_new_ids(draft); };
        wt_vhdx::derive(disk, a[2], prepare), disk = a[2];
    } else if (op == "merge")
        wt_vhdx::merge(disk, a[2], [](uint64_t done, uint64_t total) {
            Json::Value e;
            e["phase"] = "merge";
            e["done"] = Json::UInt64(done);
            e["total"] = Json::UInt64(total);
            std::cout << json(e) << std::endl;
        });
    auto &layers = out["layers"] = Json::Value(Json::arrayValue); // the disk first, then what it stands on
    for (const auto &l : wt_vhdx::chain(disk)) {
        Json::Value e;
        e["name"] = l.name;
        e["size"] = Json::UInt64(l.size);
        e["file_size"] = Json::UInt64(l.file_size);
        e["allocated"] = Json::UInt64(l.allocated);
        layers.append(std::move(e));
    }
    std::cout << json(out) << '\n';
    return 0;
}

int main(int argc, char **argv) {
    setlocale(LC_ALL, "");
    wimlib_set_print_errors(true);
    signal(SIGPIPE, SIG_IGN);
    std::vector<char *> named; // argv is this below; the handler reads it too
    bool progress_stream = false;
    try {
        if (argc < 2)
            return usage();
        std::string cmd = argv[1];
        if (cmd == "help" || cmd == "--help" || cmd == "-h")
            return usage(true);
        // COMMAND ACTION --esp DEV --windows DEV ...: a Windows on two partitions
        // of a disk in use. The second takes the place of DISK from here on.
        // Builds read these options themselves, for an installation into the two.
        const bool builds = cmd == "build" || cmd == "plan" || cmd == "uup" || cmd.ends_with("worker");
        if (argc > 3 && !builds && (!strcmp(argv[3], "--esp") || !strcmp(argv[3], "--windows"))) {
            if (cmd != "image" && cmd != "fs" && cmd != "bcd")
                argument_unknown(argv[3]);
            const bool esp_first = !strcmp(argv[3], "--esp");
            const char *second = esp_first ? "--windows" : "--esp";
            if (argc < 5)
                argument_missing(argv[3]);
            if (argc < 7 || strcmp(argv[5], second))
                argument_missing(second);
            wt_parts::name_pair(argv[esp_first ? 4 : 6], argv[esp_first ? 6 : 4]);
            named = {argv[0], argv[1], argv[2], argv[esp_first ? 6 : 4]};
            int rest = 7;
            if (argc > rest && !strcmp(argv[rest], "--windows-type")) {
                if (argc < rest + 2)
                    argument_missing(argv[rest]);
                wt_parts::expect_type(argv[rest + 1]);
                rest += 2;
            }
            named.insert(named.end(), argv + rest, argv + argc);
            argc = int(named.size());
            named.push_back(nullptr);
            argv = named.data();
        }
        if (cmd == "volume")
            return wt_disk_ops::volume_command(argc - 1, argv + 1);
        if (cmd == "wmi")
            return wmi::wmi_command(argc - 1, argv + 1);
        if (cmd == "driver")
            return wt_driver_sig::driver_command(argc - 1, argv + 1);
        if (cmd == "disk" && argc >= 3 && !strcmp(argv[2], "serve"))
            return serve_command({argv + 3, argv + argc});
        if (cmd == "disk" || cmd == "image" || cmd == "fs" || cmd == "bcd")
            finish_writes(&stop_requested);
        if (cmd == "disk") {
            if (argc >= 3)
                if (const auto done = layers_command({argv + 2, argv + argc}))
                    return *done;
            if (argc >= 4 && std::string_view(argv[2]) == "zero-free") {
                const std::string disk_path = argv[3];
                int fd = open(disk_path.c_str(), O_RDWR | O_CLOEXEC);
                if (fd < 0)
                    throw std::system_error(errno, std::generic_category(), "open " + disk_path);
                auto disk = open_writable_disk(fd);
                uint64_t clusters = 0, bytes = 0;
                int scanned = 0;
                auto rd16le = [](const uint8_t *p) -> uint16_t {
                    return uint16_t(p[0]) | (uint16_t(p[1]) << 8);
                };
                auto rd32le = [](const uint8_t *p) -> uint32_t {
                    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
                };
                auto rd64le = [&](const uint8_t *p) -> uint64_t {
                    return uint64_t(rd32le(p)) | (uint64_t(rd32le(p + 4)) << 32);
                };
                auto zero_ext_slice = [&](uint64_t part_start, uint64_t part_size) {
                    if (part_size < 4096 || part_start + part_size > disk->size) return;
                    uint8_t sb[1024]{};
                    disk->read(part_start + 1024, sb, sizeof(sb));
                    if (rd16le(sb + 56) != 0xEF53u) return;
                    const uint32_t incompat = rd32le(sb + 96);
                    if (incompat & 0x0004u) return; // EXT3_FEATURE_INCOMPAT_RECOVER (dirty journal)
                    const uint32_t log_bs = rd32le(sb + 24);
                    if (log_bs > 6) return;
                    const uint64_t bsize = 1024ULL << log_bs;
                    const bool is64 = (incompat & 0x0080u) != 0;
                    uint64_t total_blocks = rd32le(sb + 4);
                    if (is64) total_blocks |= (uint64_t(rd32le(sb + 336)) << 32);
                    const uint64_t first_data = rd32le(sb + 20);
                    const uint64_t bpg = rd32le(sb + 32);
                    if (bpg == 0 || total_blocks <= first_data || total_blocks * bsize > part_size) return;
                    uint16_t desc_size = is64 ? rd16le(sb + 254) : 32;
                    if (desc_size < 32) desc_size = 32;
                    if (desc_size > 1024) return;
                    const uint64_t num_groups = (total_blocks - first_data + bpg - 1) / bpg;
                    const uint64_t gdt_off = part_start + ((bsize == 1024 ? 2ULL : 1ULL) * bsize);
                    std::vector<uint8_t> gdesc(desc_size), bmap(bsize), bbuf(bsize), zeros(bsize, 0);
                    for (uint64_t g = 0; g < num_groups; ++g) {
                        if (gdt_off + (g + 1) * desc_size > part_start + part_size) break;
                        disk->read(gdt_off + g * desc_size, gdesc.data(), desc_size);
                        const uint16_t bg_flags = rd16le(gdesc.data() + 18);
                        if (bg_flags & 0x0002u) continue; // EXT4_BG_BLOCK_UNINIT
                        uint64_t bitmap_blk = rd32le(gdesc.data());
                        if (is64 && desc_size >= 64) bitmap_blk |= (uint64_t(rd32le(gdesc.data() + 32)) << 32);
                        if (bitmap_blk >= total_blocks) continue;
                        disk->read(part_start + bitmap_blk * bsize, bmap.data(), bsize);
                        const uint64_t grp_start = first_data + g * bpg;
                        const uint64_t grp_blocks = std::min<uint64_t>(bpg, total_blocks - grp_start);
                        for (uint64_t b = 0; b < grp_blocks; ++b) {
                            if (bmap[b >> 3] & (1u << (b & 7))) continue; // allocated
                            const uint64_t blk = grp_start + b;
                            if (blk == 0) continue; // never touch boot/superblock area
                            const uint64_t off = part_start + blk * bsize;
                            if (off + bsize > part_start + part_size) break;
                            disk->read(off, bbuf.data(), bsize);
                            bool nz = false;
                            for (uint8_t v : bbuf) if (v) { nz = true; break; }
                            if (!nz) continue;
                            stop_if_asked();
                            disk->write(off, zeros.data(), bsize);
                            wt_ntfs_bcache_invalidate();
                            clusters++;
                            bytes += bsize;
                        }
                    }
                    scanned++;
                };

                // 1. Windows GPT layout (NTFS + FAT32 ESP) if present.
                try {
                    auto layout = read_layout(*disk);
                    {
                        TargetScope scope(layout, false);
                        if (layout.windows.size > 0) {
                            const int failed = wt_ntfs_zero_free(&clusters, &bytes, [] {
                                try {
                                    stop_if_asked();
                                    return 0;
                                } catch (const std::exception &) {
                                    return 1;
                                }
                            });
                            checked();
                            if (failed)
                                throw std::system_error(errno ? errno : EIO, std::generic_category(), "ntfs zero-free");
                            scanned++;
                        }
                    }
                    // Also zero free clusters on FAT32 ESP if present (skip already-zero clusters).
                    if (layout.esp.size >= 4096) {
                        uint8_t bpb[512]{};
                        disk->read(layout.esp.start, bpb, sizeof(bpb));
                        uint16_t bps = rd16le(bpb + 11);
                        uint8_t spc = bpb[13];
                        uint16_t rsvd = rd16le(bpb + 14);
                        uint8_t nfats = bpb[16];
                        uint32_t fatsz32 = rd32le(bpb + 36);
                        if (bps >= 512 && spc > 0 && nfats > 0 && fatsz32 > 0 &&
                            std::memcmp(bpb + 82, "FAT32", 5) == 0) {
                            uint64_t fat_off = layout.esp.start + uint64_t(rsvd) * bps;
                            uint64_t data_off = fat_off + uint64_t(nfats) * fatsz32 * bps;
                            uint64_t csize = uint64_t(spc) * bps;
                            uint64_t data_bytes = (layout.esp.start + layout.esp.size > data_off)
                                ? (layout.esp.start + layout.esp.size - data_off) : 0;
                            uint64_t max_c = data_bytes / csize;
                            uint64_t fat_entries = (uint64_t(fatsz32) * bps) / 4;
                            if (max_c + 2 < fat_entries) fat_entries = max_c + 2;
                            std::vector<uint8_t> fat_buf(65536), cbuf(csize), zeros(csize, 0);
                            for (uint64_t c = 2; c < fat_entries; ) {
                                uint64_t byte_off = c * 4;
                                size_t chunk = std::min<size_t>(fat_buf.size(), size_t((fat_entries - c) * 4));
                                disk->read(fat_off + byte_off, fat_buf.data(), chunk);
                                size_t n = chunk / 4;
                                for (size_t i = 0; i < n; ++i, ++c) {
                                    uint32_t e = rd32le(fat_buf.data() + i * 4);
                                    if ((e & 0x0FFFFFFFu) != 0) continue;
                                    uint64_t coff = data_off + (c - 2) * csize;
                                    disk->read(coff, cbuf.data(), csize);
                                    bool nz = false;
                                    for (uint8_t v : cbuf) if (v) { nz = true; break; }
                                    if (!nz) continue;
                                    stop_if_asked();
                                    disk->write(coff, zeros.data(), csize);
                                    wt_ntfs_bcache_invalidate();
                                    clusters++;
                                    bytes += csize;
                                }
                            }
                            scanned++;
                        }
                    }
                } catch (const std::exception &) {
                    checked();
                    // Non-Windows or non-GPT image: fall through to Linux ext2/3/4 partition scan.
                }

                // 2. Linux ext2/3/4 free-block zeroing across GPT, MBR, or unpartitioned disks (#24).
                std::vector<std::pair<uint64_t, uint64_t>> ext_candidates;
                if (disk->size >= 4096) {
                    uint8_t mbr[512]{};
                    disk->read(0, mbr, sizeof(mbr));
                    bool parsed_gpt = false;
                    if (disk->size >= 1024) {
                        uint8_t gpt[512]{};
                        disk->read(512, gpt, sizeof(gpt));
                        if (std::memcmp(gpt, "EFI PART", 8) == 0) {
                            const uint64_t ent_lba = rd64le(gpt + 72);
                            const uint32_t num_ent = std::min<uint32_t>(rd32le(gpt + 80), 256u);
                            const uint32_t ent_sz = rd32le(gpt + 84);
                            if (ent_sz >= 128 && ent_sz <= 512 && ent_lba * 512 + uint64_t(num_ent) * ent_sz <= disk->size) {
                                parsed_gpt = true;
                                std::vector<uint8_t> ent(ent_sz);
                                for (uint32_t i = 0; i < num_ent; ++i) {
                                    disk->read(ent_lba * 512 + uint64_t(i) * ent_sz, ent.data(), ent_sz);
                                    bool zero_guid = true;
                                    for (int j = 0; j < 16; ++j) if (ent[j]) { zero_guid = false; break; }
                                    if (zero_guid) continue;
                                    const uint64_t first = rd64le(ent.data() + 32);
                                    const uint64_t last = rd64le(ent.data() + 40);
                                    if (last >= first && (last + 1) * 512 <= disk->size) {
                                        ext_candidates.emplace_back(first * 512, (last - first + 1) * 512);
                                    }
                                }
                            }
                        }
                    }
                    if (!parsed_gpt && mbr[510] == 0x55 && mbr[511] == 0xAA) {
                        for (int i = 0; i < 4; ++i) {
                            const uint8_t *pe = mbr + 446 + i * 16;
                            if (pe[4] == 0 || pe[4] == 0xEE) continue;
                            const uint64_t start = uint64_t(rd32le(pe + 8)) * 512;
                            const uint64_t len = uint64_t(rd32le(pe + 12)) * 512;
                            if (len >= 4096 && start + len <= disk->size) ext_candidates.emplace_back(start, len);
                        }
                    }
                    if (ext_candidates.empty()) ext_candidates.emplace_back(0, disk->size);
                }
                for (const auto &[pstart, psize] : ext_candidates) {
                    zero_ext_slice(pstart, psize);
                }

                disk->sync();
                disk.reset();
                close(fd);
                Json::Value out(Json::objectValue);
                out["ok"] = true;
                out["partitionsScanned"] = scanned;
                out["clustersZeroed"] = Json::UInt64(clusters);
                out["bytesZeroed"] = Json::UInt64(bytes);
                Json::StreamWriterBuilder w;
                w["indentation"] = "";
                std::cout << Json::writeString(w, out) << '\n';
                return 0;
            }
            return wt_disk_ops::disk_command(argc - 1, argv + 1);
        }
        bool uup_build = cmd == "uup" && argc > 2 && std::string_view(argv[2]) == "build";
        bool background = (cmd == "--worker" || cmd == "--inspect-worker" || cmd == "--plan-worker" ||
                           cmd == "--uup-worker");
#ifdef __GLIBC__ // glibc tuning (Android's Bionic has neither knob)
        mallopt(M_MMAP_THRESHOLD, 256 << 10);
        mallopt(M_ARENA_MAX, 2);
#endif
        if (background) {
#ifndef __ANDROID__
            // Bionic's Scudo reserves its regions up front (an arm64 phone's
            // wintool has a 10.8 GB VmSize with 3.5 MB resident): an address
            // space limit there fails the next allocation, and the crash_dump64
            // debuggerd starts inherits it and aborts in turn, over and over.
            struct rlimit lim{};
            if (!getrlimit(RLIMIT_AS, &lim)) {
                // A serviced build (--uup-worker) holds the canonical image's CBS
                // state, two hives' working copies and, for a large parent package
                // (client-desktop-required-package0610 of 26100.9457), every
                // declared component at once: its address space peaked at 4.6 GiB.
                const rlim_t cap = cmd == "--uup-worker" ? 6ULL << 30 : 2ULL << 30;
                lim.rlim_cur = std::min<rlim_t>(lim.rlim_cur, cap);
                if (setrlimit(RLIMIT_AS, &lim))
                    throw std::runtime_error("worker memory limit failed");
            }
#endif
            (void)nice(5);
        }
        auto result = [&](Json::Value v) {
            if (background || progress_stream) {
                Json::Value e;
                e["phase"] = "complete";
                e["result"] = std::move(v);
                v = std::move(e);
            }
            std::cout << json(v) << '\n';
            if (background || progress_stream)
                std::cout << std::flush;
        };
        if (cmd == "uup" && (argc == 2 || (argc == 3 && (std::string_view(argv[2]) == "--help" ||
                                                         std::string_view(argv[2]) == "-h")))) {
            return usage(argc == 3);
        }
        if ((cmd == "uup" && !uup_build) || cmd == "--uup-worker") {
            auto progress = +[](const char *name, uint64_t done, uint64_t total) {
                active_phase = name;
                Json::Value e;
                e["phase"] = name;
                e["done"] = Json::UInt64(done);
                if (total)
                    e["total"] = Json::UInt64(total);
                std::cerr << json(e) << '\n';
            };
            auto progress_json_bg = +[](const Json::Value &e) {
                static std::string last_phase;
                if (e.isObject() && e["phase"].isString()) {
                    last_phase = e["phase"].asString();
                    active_phase = last_phase.c_str();
                }
                std::cout << json(e) << '\n' << std::flush;
            };
            auto progress_json_fg = +[](const Json::Value &e) {
                static std::string last_phase;
                if (e.isObject() && e["phase"].isString()) {
                    last_phase = e["phase"].asString();
                    active_phase = last_phase.c_str();
                }
                std::cerr << json(e) << '\n' << std::flush;
            };
            set_uup_progress_json(background ? progress_json_bg : progress_json_fg);
            const bool compose = argc > 2 && std::string_view(argv[2]) == "build";
            auto begin = std::chrono::steady_clock::now();
            auto before = compose ? host_write_bytes() : 0;
            auto v = run_uup({argv + 2, argv + argc}, background ? phase : progress);
            set_uup_progress_json(nullptr);
            if (compose) {
                v["disk_stage_ms"] = v["elapsed_ms"];
                v["disk_stage_write_bytes"] = v["host_write_bytes"];
                v["elapsed_ms"] = Json::Int64(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                  std::chrono::steady_clock::now() - begin)
                                                  .count());
                v["host_write_bytes"] = Json::UInt64(host_write_bytes() - before);
            }
            result(std::move(v));
        } else if (cmd == "image") {
            if (argc == 2)
                return usage();
            if (std::string_view(argv[2]) == "--help" || std::string_view(argv[2]) == "-h")
                return usage(true);
            std::vector<std::string> image_args(argv + 2, argv + argc);
            const bool pack = !image_args.empty() && image_args[0] == "add-driver-pack";
            if (pack || (!image_args.empty() && image_args[0] == "add-package")) {
                for (auto it = image_args.begin() + 1; it != image_args.end(); ++it) {
                    if (*it == "--progress") {
                        progress_stream = true;
                        image_args.erase(it);
                        break;
                    }
                }
            }
            if (progress_stream) {
                active_phase = pack ? "add_driver_pack" : "add_package";
                auto progress_json_bg = +[](const Json::Value &e) {
                    static std::string last_phase;
                    if (e.isObject() && e["phase"].isString()) {
                        last_phase = e["phase"].asString();
                        active_phase = last_phase.c_str();
                    }
                    std::cout << json(e) << '\n' << std::flush;
                };
                struct ResetProgress {
                    ~ResetProgress() { set_uup_progress_json(nullptr); }
                } reset_progress;
                set_uup_progress_json(progress_json_bg);
                result(run_image(image_args, phase));
            } else {
                result(run_image(image_args));
            }
        } else if ((cmd == "inspect" || cmd == "--inspect-worker") && argc == 3) {
            Source s(argv[2]);
            Wim w(s);
            Json::Value v;
            v["source"] = s.kind;
            v["member"] = s.member;
            v["compression"] = wimlib_get_compression_type_string(
                static_cast<wimlib_compression_type>(w.info.compression_type));
            v["bytes"] = Json::UInt64(s.image->size);
            v["images"] = Json::arrayValue;
            for (unsigned i = 1; i <= w.info.image_count; i++)
                v["images"].append(w.describe(i));
            result(v);
        } else if (cmd == "verify" &&
                   (argc == 3 || (argc == 4 && std::string(argv[3]) == "--data-only")))
            std::cout << json(verify_file(argv[2], argc == 3)) << '\n';
        else if (cmd == "plan" || cmd == "--plan-worker") {
            auto o = options(argc, argv, 2);
            Source s(o.src);
            Wim w(s);
            preflight(w, o.index, o.boot);
            auto v = w.describe(o.index);
            v["format"] = o.format;
            v["disk_mib"] = o.mib;
            v["boot_requested"] = o.boot;
            v["intermediate_images"] = 0;
            if (const auto *r = wt_parts::reinstall()) {
                const int fd = open(r->windows.c_str(), O_RDONLY | O_CLOEXEC);
                check_open(fd, r->windows);
                auto disk = open_disk(fd);
                auto layout = read_layout(*disk);
                check_room(w, o, layout, nullptr);
                v.removeMember("disk_mib");
                v["output"]["esp"] = r->esp;
                v["output"]["windows"] = r->windows;
            } else
                v["partitions"] = partition_estimate(o.mib);
            result(v);
        } else if (cmd == "build" || uup_build) {
            if (!uup_build)
                options(argc, argv, 2);
            struct sigaction sa{};
            sa.sa_handler = stop;
            sigemptyset(&sa.sa_mask);
            sigaction(SIGINT, &sa, nullptr);
            sigaction(SIGTERM, &sa, nullptr);
            auto parent = getpid();
            pid_t pid = fork();
            if (pid < 0)
                throw std::runtime_error("fork failed");
            if (!pid) {
                if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
                    _exit(125);
                argv[1] = const_cast<char *>(uup_build ? "--uup-worker" : "--worker");
                execv("/proc/self/exe", argv);
                _exit(127);
            }
            int status = 0;
            for (;;) {
                if (stop_requested)
                    kill(pid, SIGTERM);
                if (waitpid(pid, &status, 0) == pid)
                    break;
                if (errno != EINTR)
                    throw std::runtime_error("waitpid failed");
            }
            if (WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM && stop_requested) {
                // The worker handles the signal itself once it writes the disk. Before
                // that, while it downloads or waits, the signal just ends it.
                Json::Value v;
                v["phase"] = "error";
                v["error"] = "cancelled";
                v["error_code"] = "cancelled";
                for (int i = 3; i < argc; ++i)
                    if (!strcmp(argv[i], "--windows"))
                        v["details"]["touched"] = "none";
                std::cout << json(v) << '\n' << std::flush;
                return 130;
            }
            return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
        } else if (cmd == "--worker") {
            signal(SIGINT, stop);
            signal(SIGTERM, stop);
            auto o = options(argc, argv, 2);
            build(o);
        } else if (cmd == "fs")
            return run_fs_command({argv + 2, argv + argc});
        else if (cmd == "bcd")
            return bcd_command(argc - 1, argv + 1);
        else if (cmd == "catalog") {
            if (argc == 2)
                return usage();
            result(run_update_catalog({argv + 2, argv + argc}));
        }
        else if (cmd == "serve" && argc == 3)
            return serve(argv[2]);
        else if (cmd == "rpc" && argc == 4)
            return rpc_call(argv[2], argv[3]);
        else
            return usage();
        return 0;
    } catch (const std::exception &e) {
        const auto *user_err = dynamic_cast<const UserError *>(&e);
        const int ntfs_state = user_err ? WT_NTFS_CLOSED : wt_ntfs_refused_write_state();
        const char *ntfs_reason = wt_ntfs_refused_write_reason(ntfs_state);
        const char *ntfs_code =
            (ntfs_state & WT_NTFS_UNKNOWN)      ? "ntfs_probe_failed"
          : (ntfs_state & WT_NTFS_JOURNAL_OPEN) ? "ntfs_journal_open"
          : (ntfs_state & WT_NTFS_HIBERNATED)   ? "ntfs_hibernated"
          : (ntfs_state & WT_NTFS_CACHED_LFS2)  ? "ntfs_journal_open"
                                                : nullptr;
        const std::string final_err =
            (ntfs_code && ntfs_reason)
                ? std::string(ntfs_code) + ": " + ntfs_reason + " (" + e.what() + ")"
                : std::string(e.what());
        const bool worker = argc > 1 && std::string(argv[1]).ends_with("worker");
        const bool stream_error = worker || progress_stream;
        const bool json_errors = json_errors_wanted();
        Json::Value v;
        if (stream_error || json_errors) {
            v = error_json(e, device_error);
            v["error"] = final_err;
            v["failed_phase"] = active_phase;
            auto *uup = dynamic_cast<const UupBuildError *>(&e);
            const char *known = stop_requested                                   ? "cancelled"
                                : dynamic_cast<const UupHttpOptInRequired *>(&e) ? "http_opt_in_required"
                                : uup                                            ? uup->code
                                : ntfs_code                                      ? ntfs_code
                                                                                 : nullptr;
            if (known) {
                v["error_code"] = known;
                v["details"] = Json::Value(Json::objectValue);
                if (ntfs_code && known == ntfs_code) {
                    const bool hib = (ntfs_state & WT_NTFS_HIBERNATED) != 0;
                    const bool jrn = (ntfs_state & WT_NTFS_JOURNAL_OPEN) != 0 ||
                                     ((ntfs_state & WT_NTFS_CACHED_LFS2) != 0 && !hib);
                    v["details"]["previous_state"] = ntfs_state_label(ntfs_state);
                    if (!(ntfs_state & WT_NTFS_UNKNOWN)) {
                        v["details"]["hibernated"] = hib;
                        v["details"]["journal_open"] = jrn;
                    }
                }
            }
            if (wt_parts::reinstall()) // is the old Windows still there?
                v["details"]["touched"] = wt_parts::touched();
        }
        if (stream_error)
            std::cout << json(v) << '\n' << std::flush;
        std::cerr << "wintool: " << final_err << '\n';
        if (json_errors) // always the last line on stderr
            std::cerr << json(v) << '\n';
        return stop_requested ? 130 : 1;
    }
}

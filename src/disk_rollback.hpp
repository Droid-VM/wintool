#pragma once
#include "disk.hpp"
#include "spill_store.hpp"
#include "user_error.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

// Page-level pre-image undo wrapper over a writable Disk.
//
// Before any 4 KiB page of `base` is first mutated (via write/zero), its
// original contents are read from `base` and stored in an LZ4-compressed
// in-memory wt_spill::SpillFile (zero temporary files).
//
// To avoid storing hundreds of MiB of newly written driver payloads on large
// packs (and risking OOM on tablets), callers may provide the Windows NTFS
// volume's initial $Bitmap via set_free_cluster_map(). Any 4 KiB page that
// lies strictly inside the covered NTFS cluster range and whose overlapping
// clusters were ALL free (bit 0) at transaction start does not need its old
// contents saved: once $Bitmap, $MFT, directory indexes, and hives are rolled
// back, those clusters are unallocated again. Pages touching $Bitmap, $MFT,
// allocated clusters, partition tables, ESP, or the NTFS backup boot sector
// are always saved.
//
// Note (sparse/QCOW2 size after rollback): rolling back pages that were
// previously sparse holes — and leaving skipped free clusters unallocated —
// can leave zero-filled or unreferenced blocks allocated in sparse RAW or
// QCOW2 files (increasing host file size without affecting filesystem integrity).
class RollbackDisk final : public Disk {
  public:
    static constexpr size_t kPage = 4096;
    // Bounded by ACTUAL compressed RAM + map overhead (not logical touched bytes).
    static constexpr uint64_t kDefaultMaxUndoRamBytes = 128ULL << 20;
    // Conservative estimate of std::map<uint64_t, uint64_t> per-node heap overhead.
    static constexpr size_t kMapNodeOverheadBytes = 64;

    struct FreeClusterMap {
        uint64_t part_start = 0;
        uint64_t part_size = 0;
        uint32_t cluster_size = 0;
        uint64_t nr_clusters = 0;
        std::vector<uint8_t> bitmap; // bit lcn == 0 => free, 1 => allocated

        bool valid() const noexcept {
            return cluster_size > 0 && nr_clusters > 0 && part_size >= cluster_size &&
                   bitmap.size() >= size_t((nr_clusters + 7) / 8);
        }
    };

    struct RollbackReport {
        bool ok = true;
        uint64_t touched_bytes = 0;
        uint64_t restored_bytes = 0;
        uint64_t skipped_free_bytes = 0;
        std::string error;
    };

  private:
    Disk &base_;
    uint64_t max_undo_ram_bytes_;
    FreeClusterMap free_map_;
    std::optional<wt_spill::SpillFile> undo_store_;
    std::map<uint64_t, uint64_t> preimage_offsets_;
    uint64_t touched_bytes_ = 0;
    uint64_t skipped_free_bytes_ = 0;
    bool any_write_attempted_ = false;
    int last_io_errno_ = 0;
    bool io_failed_ = false;
    std::string io_failure_reason_;
    bool committed_ = false;

    void note_io_failure(int err_no, const char *what) noexcept {
        io_failed_ = true;
        if (err_no != 0 && (last_io_errno_ == 0 || err_no == ENOSPC))
            last_io_errno_ = err_no;
        if (io_failure_reason_.empty() && what && *what) {
            try {
                io_failure_reason_ = what;
            } catch (...) {
            }
        }
    }

    bool page_is_entirely_free(uint64_t page_off, uint64_t page_len) const noexcept {
        if (!free_map_.valid() || page_len == 0)
            return false;
        if (page_off < free_map_.part_start)
            return false;
        // Covered cluster bytes strictly exclude the NTFS backup boot sector at the end.
        uint64_t covered = 0;
        if (__builtin_mul_overflow(free_map_.nr_clusters, uint64_t(free_map_.cluster_size), &covered))
            return false;
        if (covered > free_map_.part_size)
            covered = free_map_.part_size;
        const uint64_t rel_lo = page_off - free_map_.part_start;
        if (rel_lo >= covered || page_len > covered - rel_lo)
            return false;
        const uint64_t rel_hi = rel_lo + page_len - 1;
        const uint64_t first_lcn = rel_lo / free_map_.cluster_size;
        const uint64_t last_lcn = rel_hi / free_map_.cluster_size;
        if (last_lcn >= free_map_.nr_clusters)
            return false;
        for (uint64_t lcn = first_lcn; lcn <= last_lcn; ++lcn) {
            if (free_map_.bitmap[size_t(lcn >> 3)] & uint8_t(1u << (lcn & 7u)))
                return false;
        }
        return true;
    }

    uint64_t current_undo_ram_bytes() const {
        const uint64_t store_bytes = undo_store_ ? uint64_t(undo_store_->compressed_bytes()) : 0;
        const uint64_t map_bytes = uint64_t(preimage_offsets_.size()) * kMapNodeOverheadBytes;
        return store_bytes + map_bytes;
    }

    void record_preimage(uint64_t pos, uint64_t len) {
        if (len == 0)
            return;
        any_write_attempted_ = true;
        const uint64_t first = pos / kPage;
        const uint64_t last = (pos + len - 1) / kPage;
        for (uint64_t page = first; page <= last; ++page) {
            if (preimage_offsets_.contains(page))
                continue;
            const uint64_t page_off = page * kPage;
            const uint64_t page_len = std::min<uint64_t>(kPage, size - page_off);
            if (page_is_entirely_free(page_off, page_len)) {
                skipped_free_bytes_ += page_len;
                continue;
            }
            if (!undo_store_)
                undo_store_.emplace();
            const uint64_t ram_used = current_undo_ram_bytes();
            if (ram_used + kMapNodeOverheadBytes > max_undo_ram_bytes_)
                throw UserError("insufficient_space",
                                "transactional disk rollback memory exceeded " +
                                    std::to_string(max_undo_ram_bytes_) + " bytes",
                                {{"limit_bytes", max_undo_ram_bytes_},
                                 {"undo_ram_bytes", ram_used},
                                 {"touched_bytes", touched_bytes_}});
            std::array<uint8_t, kPage> buf{};
            try {
                base_.read(page_off, buf.data(), size_t(page_len));
            } catch (const std::system_error &e) {
                note_io_failure(e.code().value(), e.what());
                throw;
            } catch (const std::exception &e) {
                note_io_failure(0, e.what());
                throw;
            }
            const uint64_t store_off = undo_store_->append(std::span<const uint8_t>(buf.data(), size_t(page_len)));
            preimage_offsets_.emplace(page, store_off);
            touched_bytes_ += page_len;
        }
    }

  public:
    explicit RollbackDisk(Disk &base, uint64_t max_undo_ram_bytes = kDefaultMaxUndoRamBytes)
        : Disk(base.size), base_(base), max_undo_ram_bytes_(max_undo_ram_bytes) {
        logical_sector = base.logical_sector;
        esp_start = base.esp_start;
        windows_start = base.windows_start;
        deferred_durability = base.deferred_durability;
        careful = base.careful;
    }

    void set_free_cluster_map(FreeClusterMap map) {
        if (map.valid())
            free_map_ = std::move(map);
        else
            free_map_ = {};
    }

    uint64_t touched_bytes() const noexcept { return touched_bytes_; }
    uint64_t skipped_free_bytes() const noexcept { return skipped_free_bytes_; }
    size_t touched_pages() const noexcept { return preimage_offsets_.size(); }
    uint64_t undo_ram_bytes() const { return current_undo_ram_bytes(); }
    bool any_write_attempted() const noexcept { return any_write_attempted_; }
    int last_io_errno() const noexcept { return last_io_errno_; }
    bool had_io_failure() const noexcept { return io_failed_; }
    const std::string &io_failure_reason() const noexcept { return io_failure_reason_; }
    bool committed() const noexcept { return committed_; }

    void read(uint64_t off, void *p, size_t n) override {
        range(off, n, size);
        try {
            base_.read(off, p, n);
        } catch (const std::system_error &e) {
            note_io_failure(e.code().value(), e.what());
            throw;
        } catch (const std::exception &e) {
            note_io_failure(0, e.what());
            throw;
        }
    }

    void write(uint64_t off, const void *p, size_t n) override {
        range(off, n, size);
        record_preimage(off, n);
        try {
            base_.write(off, p, n);
        } catch (const std::system_error &e) {
            note_io_failure(e.code().value(), e.what());
            throw;
        } catch (const std::exception &e) {
            note_io_failure(0, e.what());
            throw;
        }
    }

    void zero(uint64_t off, uint64_t n) override {
        range(off, n, size);
        // Zero through write() rather than forwarding base_.zero() (which may
        // punch holes via fallocate), so rollback never needs fresh allocation.
        Disk::zero(off, n);
    }

    // Disabling hole-punch discards during a rollback-guarded transaction ensures
    // restoring a pre-image never needs fresh block allocation on a full filesystem.
    bool discards() const override { return false; }

    void sync() override {
        try {
            base_.sync();
        } catch (const std::system_error &e) {
            note_io_failure(e.code().value(), e.what());
            throw;
        } catch (const std::exception &e) {
            note_io_failure(0, e.what());
            throw;
        }
    }

    void commit() noexcept {
        committed_ = true;
        preimage_offsets_.clear();
        undo_store_.reset();
        free_map_ = {};
    }

    RollbackReport rollback() noexcept {
        RollbackReport rep;
        rep.touched_bytes = touched_bytes_;
        rep.skipped_free_bytes = skipped_free_bytes_;
        if (committed_ || !any_write_attempted_)
            return rep;

        auto note_error = [&](const std::string &msg) {
            rep.ok = false;
            if (rep.error.empty())
                rep.error = msg;
        };

        if (!preimage_offsets_.empty() && undo_store_) {
            std::array<uint8_t, kPage> orig{};
            std::array<uint8_t, kPage> cur{};
            for (const auto &[page, store_off] : preimage_offsets_) {
                const uint64_t page_off = page * kPage;
                const size_t page_len = size_t(std::min<uint64_t>(kPage, size - page_off));
                try {
                    undo_store_->pread_exact(store_off, orig.data(), page_len);
                } catch (const std::exception &e) {
                    note_error(std::string("read rollback pre-image: ") + e.what());
                    continue;
                }
                bool already_matches = false;
                try {
                    base_.read(page_off, cur.data(), page_len);
                    already_matches = std::memcmp(cur.data(), orig.data(), page_len) == 0;
                } catch (...) {
                    already_matches = false;
                }
                if (already_matches)
                    continue;
                try {
                    base_.write(page_off, orig.data(), page_len);
                    rep.restored_bytes += page_len;
                } catch (const std::exception &e) {
                    note_error(std::string("restore offset ") + std::to_string(page_off) + ": " + e.what());
                }
            }
        }
        try {
            base_.sync();
        } catch (const std::exception &e) {
            note_error(std::string("sync after rollback: ") + e.what());
        }
        preimage_offsets_.clear();
        undo_store_.reset();
        free_map_ = {};
        return rep;
    }
};

namespace wt_rollback {

inline void set_detail(UserError::Details &details, const std::string &key, UserError::Value val) {
    for (auto &[k, v] : details) {
        if (k == key) {
            v = std::move(val);
            return;
        }
    }
    details.emplace_back(key, std::move(val));
}

inline void append_report_details(UserError::Details &details, const char *write_phase,
                                  const RollbackDisk::RollbackReport &rb) {
    if (write_phase && *write_phase)
        set_detail(details, "write_phase", write_phase);
    set_detail(details, "rolled_back", rb.ok);
    set_detail(details, "partial_write", !rb.ok);
    set_detail(details, "touched_bytes", rb.touched_bytes);
    set_detail(details, "restored_bytes", rb.restored_bytes);
    if (rb.skipped_free_bytes > 0)
        set_detail(details, "skipped_free_bytes", rb.skipped_free_bytes);
    if (rb.ok && (rb.restored_bytes > 0 || rb.skipped_free_bytes > 0))
        set_detail(details, "sparse_allocation_note",
                   "restored zero pages or skipped free clusters may remain allocated in sparse/QCOW2 images");
    if (!rb.ok && !rb.error.empty())
        set_detail(details, "rollback_error", rb.error);
}

inline std::string format_message(const std::string &orig, const RollbackDisk::RollbackReport &rb) {
    if (rb.ok)
        return orig + "; rolled back " + std::to_string(rb.restored_bytes) +
               " bytes to restore the disk image";
    return orig + "; rollback failed (" + rb.error + "), disk image may contain partial writes";
}

// Run `fn(RollbackDisk &)` as an all-or-nothing transaction over `raw`.
// `fn` MUST construct and destroy any ServicingDisk inside `fn` so that NTFS
// caches flush before sync() on success and unwind before rollback() on error.
// Any I/O failure observed by `RollbackDisk` (including one swallowed by a
// destructor such as ~ServicingDisk's flush) aborts commit and triggers rollback.
template <class Fn>
auto run_with_disk_rollback(Disk &raw, const char *write_phase,
                            const std::function<void()> &on_abort_cleanup, Fn &&fn,
                            uint64_t max_undo_ram_bytes = RollbackDisk::kDefaultMaxUndoRamBytes) {
    RollbackDisk guarded(raw, max_undo_ram_bytes);
    try {
        auto out = fn(guarded);
        if (guarded.had_io_failure())
            throw std::runtime_error("disk I/O failed during write or cache flush: " +
                                     (guarded.io_failure_reason().empty() ? std::string("I/O error")
                                                                          : guarded.io_failure_reason()));
        guarded.sync();
        if (guarded.had_io_failure())
            throw std::runtime_error("disk I/O failed during final sync: " +
                                     (guarded.io_failure_reason().empty() ? std::string("I/O error")
                                                                          : guarded.io_failure_reason()));
        guarded.commit();
        return out;
    } catch (const UserError &e) {
        if (!guarded.any_write_attempted())
            throw;
        if (on_abort_cleanup)
            on_abort_cleanup();
        const auto rb = guarded.rollback();
        UserError::Details details = e.details;
        append_report_details(details, write_phase, rb);
        throw UserError(e.code, format_message(e.what(), rb), std::move(details));
    } catch (const std::system_error &e) {
        if (!guarded.any_write_attempted())
            throw;
        if (on_abort_cleanup)
            on_abort_cleanup();
        const auto rb = guarded.rollback();
        const bool is_enospc = (e.code().value() == ENOSPC) || (guarded.last_io_errno() == ENOSPC);
        const std::string code = is_enospc ? "disk_full" : "operation_failed";
        UserError::Details details;
        if (const auto &p = opened_disk_path(); !p.empty())
            set_detail(details, "path", p);
        set_detail(details, "reason", e.what());
        append_report_details(details, write_phase, rb);
        throw UserError(code, format_message(e.what(), rb), std::move(details));
    } catch (const std::exception &e) {
        if (!guarded.any_write_attempted())
            throw;
        if (on_abort_cleanup)
            on_abort_cleanup();
        const auto rb = guarded.rollback();
        const std::string code = (guarded.last_io_errno() == ENOSPC) ? "disk_full" : "operation_failed";
        UserError::Details details;
        if (const auto &p = opened_disk_path(); !p.empty())
            set_detail(details, "path", p);
        set_detail(details, "reason", e.what());
        append_report_details(details, write_phase, rb);
        throw UserError(code, format_message(e.what(), rb), std::move(details));
    }
}

} // namespace wt_rollback

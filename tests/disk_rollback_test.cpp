// SPDX-License-Identifier: GPL-3.0-or-later
#include "disk_rollback.hpp"
#include <cassert>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

namespace {

class FaultDisk final : public Disk {
  public:
    std::vector<uint8_t> data;
    int write_calls = 0;
    int sync_calls = 0;
    int fail_write_on = 0;      // 1-based write call to fail (0 = disabled)
    bool fail_write_permanent = false;
    int fail_write_errno = EIO;
    int fail_sync_errno = 0;
    bool partial_write_before_fail = false;

    explicit FaultDisk(size_t bytes) : Disk(bytes), data(bytes) {
        for (size_t i = 0; i < bytes; ++i)
            data[i] = uint8_t((i * 37 + 13) & 0xFF);
    }

    void read(uint64_t off, void *p, size_t n) override {
        range(off, n, size);
        std::memcpy(p, data.data() + off, n);
    }

    void write(uint64_t off, const void *p, size_t n) override {
        range(off, n, size);
        ++write_calls;
        if (fail_write_on > 0 &&
            (fail_write_permanent ? (write_calls >= fail_write_on) : (write_calls == fail_write_on))) {
            if (partial_write_before_fail && n > 1)
                std::memcpy(data.data() + off, p, n / 2);
            throw std::system_error(fail_write_errno, std::generic_category(), "injected write fault");
        }
        std::memcpy(data.data() + off, p, n);
    }

    void sync() override {
        ++sync_calls;
        if (fail_sync_errno)
            throw std::system_error(fail_sync_errno, std::generic_category(), "injected sync fault");
    }
};

const UserError::Value *find_detail(const UserError &e, const std::string &key) {
    for (const auto &[k, v] : e.details)
        if (k == key)
            return &v;
    return nullptr;
}

void test_happy_path_commit() {
    FaultDisk raw(64 * 1024);
    const std::vector<uint8_t> orig = raw.data;
    int cleanup_calls = 0;
    int res = wt_rollback::run_with_disk_rollback(
        raw, "test_commit", [&] { ++cleanup_calls; },
        [&](RollbackDisk &d) {
            uint8_t pat[4096];
            std::memset(pat, 0xAB, sizeof(pat));
            d.write(4096, pat, sizeof(pat));
            return 42;
        });
    assert(res == 42);
    assert(cleanup_calls == 0);
    assert(raw.sync_calls == 1);
    assert(raw.data != orig);
    assert(raw.data[4096] == 0xAB && raw.data[8191] == 0xAB);
    assert(raw.data[0] == orig[0] && raw.data[8192] == orig[8192]);
}

void test_zero_write_error_rethrows_untouched() {
    FaultDisk raw(64 * 1024);
    const std::vector<uint8_t> orig = raw.data;
    int cleanup_calls = 0;
    bool caught = false;
    try {
        (void)wt_rollback::run_with_disk_rollback(
            raw, "test_early", [&] { ++cleanup_calls; },
            [&](RollbackDisk &) -> int {
                throw UserError("driver_invalid", "bad driver", {{"name", "x"}});
            });
    } catch (const UserError &e) {
        caught = true;
        assert(e.code == "driver_invalid");
        assert(find_detail(e, "rolled_back") == nullptr);
    }
    assert(caught);
    assert(cleanup_calls == 0);
    assert(raw.data == orig);
}

void test_mid_write_eio_and_partial_page_rollback() {
    FaultDisk raw(64 * 1024);
    const std::vector<uint8_t> orig = raw.data;
    raw.fail_write_on = 3;
    raw.fail_write_errno = EIO;
    raw.partial_write_before_fail = true;
    int cleanup_calls = 0;
    bool caught = false;
    try {
        (void)wt_rollback::run_with_disk_rollback(
            raw, "add_drivers", [&] { ++cleanup_calls; },
            [&](RollbackDisk &d) -> int {
                uint8_t pat[4096];
                std::memset(pat, 0x55, sizeof(pat));
                d.write(4096, pat, sizeof(pat));   // write 1
                d.write(12288, pat, sizeof(pat));  // write 2
                d.write(20480, pat, sizeof(pat));  // write 3 -> partial write + EIO!
                return 0;
            });
    } catch (const UserError &e) {
        caught = true;
        assert(e.code == "operation_failed");
        auto *rb = find_detail(e, "rolled_back");
        auto *pw = find_detail(e, "partial_write");
        auto *restored = find_detail(e, "restored_bytes");
        assert(rb && rb->is_bool && rb->boolean == true);
        assert(pw && pw->is_bool && pw->boolean == false);
        assert(restored && restored->numeric && restored->number == 3 * 4096);
    }
    assert(caught);
    assert(cleanup_calls == 1);
    assert(raw.data == orig);
    assert(raw.sync_calls == 1);
}

void test_enospc_skips_unmodified_zero_page() {
    FaultDisk raw(64 * 1024);
    // Page 5 is all zeros (simulating sparse hole where ENOSPC happened before allocation)
    std::memset(raw.data.data() + 5 * 4096, 0, 4096);
    const std::vector<uint8_t> orig = raw.data;
    raw.fail_write_on = 2;
    raw.fail_write_errno = ENOSPC;
    raw.partial_write_before_fail = false;
    bool caught = false;
    try {
        (void)wt_rollback::run_with_disk_rollback(
            raw, "add_driver_pack", {},
            [&](RollbackDisk &d) -> int {
                uint8_t pat[4096];
                std::memset(pat, 0xCC, sizeof(pat));
                d.write(4096, pat, sizeof(pat));     // write 1 succeeds
                d.write(5 * 4096, pat, sizeof(pat)); // write 2 fails with ENOSPC, page 5 untouched
                return 0;
            });
    } catch (const UserError &e) {
        caught = true;
        assert(e.code == "disk_full");
        auto *rb = find_detail(e, "rolled_back");
        auto *restored = find_detail(e, "restored_bytes");
        assert(rb && rb->is_bool && rb->boolean == true);
        // Only page 1 was actually rewritten; page 5 matched pre-image and was skipped!
        assert(restored && restored->numeric && restored->number == 4096);
    }
    assert(caught);
    assert(raw.data == orig);
}

void test_zero_and_readback_error_rollback() {
    FaultDisk raw(64 * 1024);
    const std::vector<uint8_t> orig = raw.data;
    bool caught = false;
    try {
        (void)wt_rollback::run_with_disk_rollback(
            raw, "remove_drivers", {},
            [&](RollbackDisk &d) -> int {
                d.zero(8192, 8192);
                throw std::runtime_error("readback mismatch");
            });
    } catch (const UserError &e) {
        caught = true;
        auto *rb = find_detail(e, "rolled_back");
        assert(rb && rb->is_bool && rb->boolean == true);
    }
    assert(caught);
    assert(raw.data == orig);
}

void test_undo_budget_exceeded_rolls_back_prior_pages() {
    FaultDisk raw(64 * 1024);
    // Make pages incompressible so compressed RAM exceeds 8 KiB on page 3.
    uint32_t state = 0x12345678u;
    for (auto &b : raw.data) {
        state = state * 1664525u + 1013904223u;
        b = uint8_t(state >> 24);
    }
    const std::vector<uint8_t> orig = raw.data;
    bool caught = false;
    try {
        (void)wt_rollback::run_with_disk_rollback(
            raw, "add_drivers", {},
            [&](RollbackDisk &d) -> int {
                uint8_t pat[4096];
                std::memset(pat, 0xEE, sizeof(pat));
                d.write(0, pat, sizeof(pat));
                d.write(4096, pat, sizeof(pat));
                d.write(8192, pat, sizeof(pat)); // exceeds 8 KiB actual RAM budget before touching page 2
                return 0;
            },
            /*max_undo_ram_bytes=*/8192);
    } catch (const UserError &e) {
        caught = true;
        assert(e.code == "insufficient_space");
        auto *rb = find_detail(e, "rolled_back");
        assert(rb && rb->is_bool && rb->boolean == true);
    }
    assert(caught);
    assert(raw.data == orig);
}

void test_swallowed_write_failure_aborts_commit_and_rolls_back() {
    // Simulates ~ServicingDisk() swallowing a flush write error with (void)flush_ntfs_cache_safe().
    // Even though fn() returns normally and sync() would succeed, commit MUST abort and roll back!
    FaultDisk raw(64 * 1024);
    const std::vector<uint8_t> orig = raw.data;
    raw.fail_write_on = 3;
    raw.fail_write_errno = EIO;
    raw.partial_write_before_fail = true;
    int cleanup_calls = 0;
    bool caught = false;
    try {
        (void)wt_rollback::run_with_disk_rollback(
            raw, "add_driver_pack", [&] { ++cleanup_calls; },
            [&](RollbackDisk &d) -> int {
                uint8_t pat[4096];
                std::memset(pat, 0x66, sizeof(pat));
                d.write(4096, pat, sizeof(pat));  // write 1 succeeds
                d.write(8192, pat, sizeof(pat));  // write 2 succeeds
                try {
                    d.write(12288, pat, sizeof(pat)); // write 3 fails with EIO -> swallowed!
                } catch (...) {
                    // Intentionally swallowed (like ~ServicingDisk destructor)
                }
                return 7;
            });
    } catch (const UserError &e) {
        caught = true;
        assert(e.code == "operation_failed");
        auto *rb = find_detail(e, "rolled_back");
        auto *pw = find_detail(e, "partial_write");
        assert(rb && rb->is_bool && rb->boolean == true);
        assert(pw && pw->is_bool && pw->boolean == false);
    }
    assert(caught);
    assert(cleanup_calls == 1);
    assert(raw.data == orig);
}

void test_free_cluster_map_skips_free_pages_and_protects_boundaries() {
    // Layout: 16 KiB pre-partition (GPT/ESP) + 40 KiB NTFS partition (8 clusters of 4 KiB + 8 KiB tail/backup boot).
    // Allocated clusters in $Bitmap: cluster 0 (boot/MFT) and cluster 2; clusters 1,3,4,5,6,7 are FREE.
    FaultDisk raw(64 * 1024);
    const std::vector<uint8_t> orig = raw.data;
    RollbackDisk::FreeClusterMap fm;
    fm.part_start = 16 * 1024;
    fm.part_size = 40 * 1024;
    fm.cluster_size = 4096;
    fm.nr_clusters = 8; // covers [16 KiB, 48 KiB); [48 KiB, 56 KiB) is tail/backup boot
    fm.bitmap = {uint8_t((1u << 0) | (1u << 2))};

    bool caught = false;
    try {
        (void)wt_rollback::run_with_disk_rollback(
            raw, "add_driver_pack", {},
            [&](RollbackDisk &d) -> int {
                d.set_free_cluster_map(fm);
                uint8_t pat[4096];
                std::memset(pat, 0xA5, sizeof(pat));
                d.write(4096, pat, sizeof(pat));          // outside partition (GPT) -> MUST save & restore
                d.write(16 * 1024, pat, sizeof(pat));     // cluster 0 (allocated) -> MUST save & restore
                d.write(20 * 1024, pat, sizeof(pat));     // cluster 1 (FREE) -> skipped!
                d.write(24 * 1024, pat, sizeof(pat));     // cluster 2 (allocated) -> MUST save & restore
                d.write(28 * 1024, pat, sizeof(pat));     // cluster 3 (FREE) -> skipped!
                d.write(48 * 1024, pat, sizeof(pat));     // tail beyond nr_clusters*csize (backup boot) -> MUST save & restore
                assert(d.touched_bytes() == 4 * 4096);
                assert(d.skipped_free_bytes() == 2 * 4096);
                throw std::runtime_error("forced failure after writes");
            });
    } catch (const UserError &e) {
        caught = true;
        auto *rb = find_detail(e, "rolled_back");
        auto *sf = find_detail(e, "skipped_free_bytes");
        auto *sn = find_detail(e, "sparse_allocation_note");
        assert(rb && rb->is_bool && rb->boolean == true);
        assert(sf && sf->numeric && sf->number == 2 * 4096);
        assert(sn && !sn->text.empty());
    }
    assert(caught);
    // GPT, allocated clusters 0 & 2, and backup boot sector are 100% restored:
    assert(std::memcmp(raw.data.data() + 4096, orig.data() + 4096, 4096) == 0);
    assert(std::memcmp(raw.data.data() + 16 * 1024, orig.data() + 16 * 1024, 4096) == 0);
    assert(std::memcmp(raw.data.data() + 24 * 1024, orig.data() + 24 * 1024, 4096) == 0);
    assert(std::memcmp(raw.data.data() + 48 * 1024, orig.data() + 48 * 1024, 4096) == 0);
    // Free clusters 1 & 3 were intentionally skipped (unallocated once $Bitmap is restored):
    assert(raw.data[20 * 1024] == 0xA5);
    assert(raw.data[28 * 1024] == 0xA5);
}

void test_permanent_sync_failure_reports_partial_write() {
    FaultDisk raw(64 * 1024);
    raw.fail_sync_errno = EIO;
    bool caught = false;
    try {
        (void)wt_rollback::run_with_disk_rollback(
            raw, "add_driver_pack", {},
            [&](RollbackDisk &d) -> int {
                uint8_t pat[4096];
                std::memset(pat, 0x99, sizeof(pat));
                d.write(4096, pat, sizeof(pat));
                return 0;
            });
    } catch (const UserError &e) {
        caught = true;
        auto *rb = find_detail(e, "rolled_back");
        auto *pw = find_detail(e, "partial_write");
        auto *re = find_detail(e, "rollback_error");
        assert(rb && rb->is_bool && rb->boolean == false);
        assert(pw && pw->is_bool && pw->boolean == true);
        assert(re && !re->text.empty());
    }
    assert(caught);
}

void test_permanent_write_failure_reports_partial_write() {
    FaultDisk raw(64 * 1024);
    raw.fail_write_on = 2;
    raw.fail_write_permanent = true;
    raw.fail_write_errno = EIO;
    bool caught = false;
    try {
        (void)wt_rollback::run_with_disk_rollback(
            raw, "add_driver_pack", {},
            [&](RollbackDisk &d) -> int {
                uint8_t pat[4096];
                std::memset(pat, 0x77, sizeof(pat));
                d.write(4096, pat, sizeof(pat));
                d.write(8192, pat, sizeof(pat));
                return 0;
            });
    } catch (const UserError &e) {
        caught = true;
        auto *rb = find_detail(e, "rolled_back");
        auto *pw = find_detail(e, "partial_write");
        auto *re = find_detail(e, "rollback_error");
        assert(rb && rb->is_bool && rb->boolean == false);
        assert(pw && pw->is_bool && pw->boolean == true);
        assert(re && !re->text.empty());
    }
    assert(caught);
}

} // namespace

int main() {
    test_happy_path_commit();
    test_zero_write_error_rethrows_untouched();
    test_mid_write_eio_and_partial_page_rollback();
    test_enospc_skips_unmodified_zero_page();
    test_zero_and_readback_error_rollback();
    test_undo_budget_exceeded_rolls_back_prior_pages();
    test_swallowed_write_failure_aborts_commit_and_rolls_back();
    test_free_cluster_map_skips_free_pages_and_protects_boundaries();
    test_permanent_sync_failure_reports_partial_write();
    test_permanent_write_failure_reports_partial_write();
    std::cout << "disk_rollback_test: ALL 10 CASES PASSED\n";
    return 0;
}

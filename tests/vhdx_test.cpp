// SPDX-License-Identifier: GPL-3.0-or-later
// A new VHDX opens as the disk it was made for, and one that cannot be written in place is refused.
#include "../src/disk.hpp"
#include "../src/vhdx.hpp"
#include "../src/vhdx_chain.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

static void check(bool ok, const char *what) {
    if (!ok) {
        std::fprintf(stderr, "vhdx_test: %s\n", what);
        std::exit(1);
    }
}
static int temporary() {
    char name[] = "/tmp/wt-vhdx-XXXXXX";
    const int fd = mkstemp(name);
    check(fd >= 0, "temporary file");
    unlink(name);
    return fd;
}
static bool refused(int fd) {
    try {
        (void)wt_vhdx::open(fd);
        return false;
    } catch (const std::runtime_error &) {
        return true;
    }
}
static void poke(int fd, uint64_t at, uint8_t value) {
    check(pwrite(fd, &value, 1, off_t(at)) == 1, "change the file");
}

int main() {
    constexpr uint64_t MiB = 1 << 20;
    for (const uint32_t sector : {512u, 4096u}) {
        const int fd = temporary();
        uint64_t last = 0;
        const auto made = wt_vhdx::create(fd, 65 * MiB, sector, [&](uint64_t done, uint64_t total) {
            check(done >= last && done <= total, "progress goes forward");
            last = done;
        });
        const auto seen = wt_vhdx::open(fd);
        check(seen.base == made.base && seen.size == 65 * MiB && seen.sector == sector, "opens as it was made");
        struct stat st{};
        check(!fstat(fd, &st) && uint64_t(st.st_size) == made.base + 96 * MiB, "holds whole blocks");
        check(uint64_t(st.st_blocks) * 512 >= 96 * MiB, "every block is allocated");

        {
            auto disk = open_writable_disk(fd);
            check(disk->size == 65 * MiB && disk->logical_sector == sector, "is a disk of that size");
            const std::vector<uint8_t> data(8192, 0xa5);
            disk->write(32 * MiB - 4096, data.data(), data.size()); // across two blocks
            disk->sync();
            std::vector<uint8_t> back(8192);
            open_disk(fd)->read(32 * MiB - 4096, back.data(), back.size());
            check(back == data, "reads what was written");
            uint8_t raw = 0;
            check(pread(fd, &raw, 1, off_t(made.base + 32 * MiB)) == 1 && raw == 0xa5, "at its place in the file");
            bool outside = false;
            try {
                disk->write(65 * MiB - 1, data.data(), 2);
            } catch (const std::out_of_range &) {
                outside = true;
            }
            check(outside, "nothing is written after its end");
        }
        check(wt_vhdx::open(fd).base == made.base, "writing leaves the container alone");

        constexpr uint64_t bat = 3 * MiB;
        poke(fd, bat, 2); // the first block reads as zeros and has no place
        check(refused(fd), "a missing block is refused");
        poke(fd, bat, 6);
        check(!refused(fd), "and is fine again");
        uint8_t place = 0;
        check(pread(fd, &place, 1, bat + 8 + 2) == 1, "read the table");
        poke(fd, bat + 8 + 2, uint8_t(place + 0x10)); // the second block one MiB further
        check(refused(fd), "a gap is refused");
        poke(fd, bat + 8 + 2, place);
        const auto larger = wt_vhdx::grow(fd, 200 * MiB, {});
        check(larger.base == made.base && larger.size == 200 * MiB && wt_vhdx::open(fd).size == larger.size, "grows");
        {
            auto disk = open_disk(fd);
            uint8_t old = 0, fresh = 1;
            disk->read(32 * MiB, &old, 1);
            disk->read(200 * MiB - 1, &fresh, 1);
            check(old == 0xa5 && fresh == 0, "keeps what it held and adds zeros");
        }
        for (const uint64_t bytes : {199 * MiB, 97 * MiB, 96 * MiB, 40 * MiB}) {
            const auto smaller = wt_vhdx::shrink(fd, bytes);
            check(smaller.base == made.base && smaller.size == bytes && wt_vhdx::open(fd).size == bytes, "gets smaller");
            check(!fstat(fd, &st) && uint64_t(st.st_size) == made.base + (bytes + 32 * MiB - 1) / (32 * MiB) * 32 * MiB, "and its file too");
            uint8_t old = 0;
            open_disk(fd)->read(32 * MiB, &old, 1);
            check(old == 0xa5, "and keeps the rest");
        }
        for (const uint64_t bytes : {uint64_t(0), 40 * MiB, 41 * MiB, 32 * MiB + 1}) {
            bool no = false;
            try {
                wt_vhdx::shrink(fd, bytes);
            } catch (const std::invalid_argument &) {
                no = true;
            }
            check(no && wt_vhdx::open(fd).size == 40 * MiB, "only to a smaller whole size");
        }
        const auto reads_zero = [&](uint64_t at) {
            uint8_t byte = 1;
            open_disk(fd)->read(at, &byte, 1);
            return !byte;
        };
        // The file still has them: they are in the last block, behind the disk.
        for (const uint64_t at : {41 * MiB, 63 * MiB})
            poke(fd, made.base + at, 0x5a);
        wt_vhdx::grow(fd, 50 * MiB, {});
        check(wt_vhdx::open(fd).size == 50 * MiB && reads_zero(41 * MiB), "grows within a block, with zeros");
        wt_vhdx::shrink(fd, 40 * MiB);
        for (const uint64_t at : {41 * MiB, 63 * MiB})
            poke(fd, made.base + at, 0x5a);
        wt_vhdx::grow(fd, 100 * MiB, {});
        check(wt_vhdx::open(fd).size == 100 * MiB && reads_zero(41 * MiB) && reads_zero(63 * MiB) && reads_zero(64 * MiB),
              "and can grow again, with zeros");
        // A disk of another program may have had such a size, and gets it back when a change of its size fails.
        check(wt_vhdx::shrink(fd, 70 * MiB + sector).size == 70 * MiB + sector && wt_vhdx::open(fd).size == 70 * MiB + sector,
              "gets smaller to whole sectors");
        poke(fd, 64 * 1024 + 48, 1); // a log, in both headers: the checksum no longer fits either
        poke(fd, 128 * 1024 + 48, 1);
        check(refused(fd), "damaged headers are refused");
        close(fd);
    }
    // A dynamic disk stays one when it is full and its blocks happen to lie in order.
    {
        const int fd = temporary();
        wt_vhdx::create_dynamic(fd, 64 * MiB, 512);
        const std::vector<uint8_t> data(4096, 0xa5);
        for (const uint64_t at : {0 * MiB, 32 * MiB}) {
            auto disk = open_writable_disk(fd);
            disk->write(at, data.data(), data.size());
            disk->sync();
        }
        struct stat before{}, after{};
        check(!fstat(fd, &before) && wt_vhdx::grow(fd, 640 * MiB, {}).size == 640 * MiB && !fstat(fd, &after), "a full dynamic disk grows");
        check(after.st_size < before.st_size + int64_t(32 * MiB), "and does not become a fixed one");
        close(fd);
    }
    // A dynamic disk: its blocks are where the first writes to them put them, here from the end to the start.
    for (const uint32_t sector : {512u, 4096u}) {
        const int fd = temporary();
        wt_vhdx::create_dynamic(fd, 200 * MiB, sector);
        const std::vector<uint8_t> data(4096, 0xa5);
        const auto put = [&](uint64_t at) {
            auto disk = open_writable_disk(fd);
            disk->write(at, data.data(), data.size());
            disk->sync();
        };
        const auto first_byte = [&](uint64_t at) {
            uint8_t byte = 1;
            open_disk(fd)->read(at, &byte, 1);
            return byte;
        };
        for (const uint64_t at : {190 * MiB, 70 * MiB, 39 * MiB, 0 * MiB})
            put(at);
        check(refused(fd) && wt_vhdx::virtual_size(fd) == 200 * MiB, "a dynamic disk has a size but no base");
        struct stat before{}, after{};
        check(!fstat(fd, &before), "size of the file");
        check(wt_vhdx::grow(fd, 300 * MiB, {}).size == 300 * MiB && open_disk(fd)->size == 300 * MiB, "a dynamic disk grows");
        check(!fstat(fd, &after) && after.st_size == before.st_size, "without room for what is not written");
        check(first_byte(0) == 0xa5 && first_byte(39 * MiB) == 0xa5 && first_byte(190 * MiB) == 0xa5 && !first_byte(299 * MiB), "and reads as before, then zeros");
        put(299 * MiB);
        check(first_byte(299 * MiB) == 0xa5, "its new end takes data");
        check(wt_vhdx::shrink(fd, 40 * MiB).size == 40 * MiB && open_disk(fd)->size == 40 * MiB, "it gets smaller");
        check(first_byte(0) == 0xa5 && first_byte(39 * MiB) == 0xa5, "and keeps the rest");
        check(!fstat(fd, &after) && after.st_blocks < before.st_blocks, "and gives room back");
        // What the larger disk had behind this size must not come back
        check(wt_vhdx::grow(fd, 200 * MiB, {}).size == 200 * MiB, "it grows again");
        check(!first_byte(41 * MiB) && !first_byte(70 * MiB) && !first_byte(190 * MiB) && first_byte(39 * MiB) == 0xa5, "with zeros");
        put(70 * MiB);
        check(first_byte(70 * MiB) == 0xa5 && first_byte(0) == 0xa5 && first_byte(39 * MiB) == 0xa5, "and new blocks take no other's place");
        close(fd);
    }
    std::puts("vhdx_test: ok");
}

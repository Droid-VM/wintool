// SPDX-License-Identifier: GPL-3.0-or-later
// A new VHDX opens as the disk it was made for, and one that cannot be written in place is refused.
#include "../src/disk.hpp"
#include "../src/vhdx.hpp"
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
        poke(fd, 64 * 1024 + 48, 1); // a log, in both headers: the checksum no longer fits either
        poke(fd, 128 * 1024 + 48, 1);
        check(refused(fd), "damaged headers are refused");
        close(fd);
    }
    std::puts("vhdx_test: ok");
}

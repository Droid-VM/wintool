// SPDX-License-Identifier: GPL-3.0-or-later
// Snapshots of a VHDX: after every step, and after every way of being cut off, the disk reads as it should.
#include "../src/disk.hpp"
#include "../src/vhdx.hpp"
#include "../src/vhdx_chain.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <random>
#include <signal.h>
#include <stdexcept>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;
using Bytes = std::vector<uint8_t>;
static constexpr uint64_t MiB = 1 << 20, disk_bytes = 65 * MiB;
static std::mt19937 rng(20261227);

static void check(bool ok, const std::string &what) {
    if (!ok) {
        std::fprintf(stderr, "vhdx_chain_test: %s\n", what.c_str());
        std::exit(1);
    }
}
template <class F> static std::string refused(F &&f) {
    try {
        f();
    } catch (const std::exception &e) {
        return e.what();
    }
    return {};
}
struct File {
    int fd;
    File(const fs::path &p, int flags) : fd(open(p.c_str(), flags | O_CLOEXEC, 0600)) { check(fd >= 0, "open " + p.string()); }
    ~File() { close(fd); }
};
static Bytes content(const fs::path &p) {
    File f(p, O_RDONLY);
    auto disk = open_disk(f.fd);
    Bytes all(disk->size);
    for (uint64_t at = 0; at < all.size();) { // in odd pieces
        const size_t n = std::min<size_t>(1 + rng() % (3 * MiB), all.size() - at);
        disk->read(at, &all[at], n);
        at += n;
    }
    return all;
}
// Random writes, small ones that share sectors and large ones that cover blocks, here and in the model.
static void scribble(const fs::path &p, Bytes &model, int count) {
    File f(p, O_RDWR);
    auto disk = open_writable_disk(f.fd);
    for (int i = 0; i < count; i++) {
        const size_t most = i % 5 ? 20000 : 5 * MiB, n = 1 + rng() % most, at = rng() % (model.size() - n);
        const auto value = uint8_t(rng());
        for (size_t k = 0; k < n; k++)
            model[at + k] = i % 7 ? uint8_t(value + k * 31) : 0;
        disk->write(at, &model[at], n);
        if (i % 9 == 0)
            disk->sync();
    }
    disk->sync();
}
static void copy_folder(const fs::path &from, const fs::path &to) {
    fs::remove_all(to);
    fs::create_directory(to);
    for (const auto &e : fs::directory_iterator(from))
        fs::copy_file(e.path(), to / e.path().filename());
}
static void make(const fs::path &p, uint32_t sector) {
    File f(p, O_RDWR | O_CREAT | O_EXCL);
    wt_vhdx::create(f.fd, disk_bytes, sector, {});
}
static Bytes raw(const fs::path &p) {
    std::ifstream in(p, std::ios::binary);
    return Bytes(std::istreambuf_iterator<char>(in), {});
}
static void poke(const fs::path &p, uint64_t at, uint8_t flip) {
    File f(p, O_RDWR);
    uint8_t b;
    check(pread(f.fd, &b, 1, off_t(at)) == 1, "read a byte");
    b ^= flip;
    check(pwrite(f.fd, &b, 1, off_t(at)) == 1, "change a byte");
}

static void run(const fs::path &top, uint32_t sector) {
    const auto dir = top / std::to_string(sector), cut = top / "cut";
    fs::create_directory(dir);
    const auto disk = dir / "win \xe7\xa3\x81\xe7\x9b\x98.vhdx"; // not only ASCII
    const auto snap = [&](int i) { return dir / ("s" + std::to_string(i) + ".avhdx"); };
    make(disk, sector);
    Bytes now(disk_bytes);
    scribble(disk, now, 40);
    std::vector<Bytes> was;
    for (int i = 1; i <= 4; i++) {
        was.push_back(now);
        wt_vhdx::snapshot(disk, snap(i));
        check(content(disk) == now, "a snapshot changes nothing");
        const auto before = raw(snap(i));
        scribble(disk, now, 60);
        check(content(disk) == now, "the disk has what was written to it");
        check(raw(snap(i)) == before, "a snapshot is not written to");
        check(content(snap(i)) == was.back(), "a snapshot has what the disk had");
        if (i == 1) {
            const auto layers = wt_vhdx::chain(disk);
            check(layers.size() == 2 && layers[0].file_size < layers[1].file_size, "a new layer is small");
        }
    }
    check(wt_vhdx::chain(disk).size() == 5, "all layers are there");
    check(fs::exists(snap(4)) && !refused([&] { wt_vhdx::snapshot(disk, snap(4)); }).empty() && content(disk) == now,
          "no snapshot replaces another");

    // Cut off anywhere in a merge: the disk still reads the same, and only the same merge goes on.
    const auto merge_and_die = [&](const fs::path &d, const fs::path &s, uint64_t limit) {
        const pid_t pid = fork();
        if (!pid) {
            signal(SIGXFSZ, SIG_DFL);
            struct rlimit most{};
            getrlimit(RLIMIT_FSIZE, &most);
            most.rlim_cur = limit; // killed by the first write behind this
            setrlimit(RLIMIT_FSIZE, &most);
            wt_vhdx::merge(d, s);
            _exit(0);
        }
        int status = 0;
        check(waitpid(pid, &status, 0) == pid, "wait");
        return WIFSIGNALED(status);
    };
    int cuts = 0, changed = 0;
    for (uint64_t limit = 5 * MiB; limit < 80 * MiB; limit += 9 * MiB + rng() % (4 * MiB)) {
        copy_folder(dir, cut);
        const auto d = cut / disk.filename(), s = cut / snap(4).filename();
        if (!merge_and_die(d, s, limit))
            break;
        cuts++;
        check(content(d) == now, "a merge that was cut changes nothing on the disk");
        changed += raw(s) != raw(snap(4));
        for (const auto &no : {refused([&] { wt_vhdx::revert(d); }), refused([&] { wt_vhdx::snapshot(d, cut / "n.avhdx"); }),
                               refused([&] { wt_vhdx::derive(d, cut / "n.vhdx"); }), refused([&] { wt_vhdx::derive(s, cut / "n.vhdx"); }),
                               refused([&] { content(s); }), refused([&] { wt_vhdx::merge(s, cut / snap(3).filename()); })})
            check(no.find("cut off") != std::string::npos, "half a merge is no snapshot: " + no);
        check(content(d) == now && wt_vhdx::chain(d).size() == 5, "nothing came of that");
        wt_vhdx::merge(d, s);
        check(content(d) == now && !fs::exists(s) && wt_vhdx::chain(d).size() == 4, "the merge goes on");
        wt_vhdx::snapshot(d, s);
        wt_vhdx::revert(d);
        check(content(d) == now, "and all is as before");
        for (const auto &e : fs::directory_iterator(cut))
            check(e.path().filename().string()[0] != '.', "nothing is left over");
    }
    check(cuts > 2 && changed > 1, "merges were cut, " + std::to_string(cuts) + ", and had changed something, " + std::to_string(changed));

    // Out of the middle: snapshot 3 goes into 2, which has the name of 3 then, and 4 asks for it.
    {
        copy_folder(dir, cut);
        const auto c = [&](const fs::path &p) { return cut / p.filename(); };
        wt_vhdx::merge(c(snap(3)), c(snap(2)));
        // As if the power had gone before the new name was there.
        fs::rename(c(snap(3)), c(snap(2)));
        fs::copy_file(snap(3), c(snap(3)));
        std::ofstream(cut / ".s2.avhdx.merging") << "s3.avhdx";
        check(!refused([&] { content(c(disk)); }).empty(), "it is not read as if nothing was wrong");
        check(wt_vhdx::chain(c(disk)).size() == 4 && !fs::exists(c(snap(2))) && !fs::exists(cut / ".s2.avhdx.merging"), "the name is given");
        check(content(c(disk)) == now && content(c(snap(4))) == was[3] && content(c(snap(3))) == was[2], "all is there");
    }
    wt_vhdx::merge(snap(3), snap(2));
    check(content(disk) == now && content(snap(4)) == was[3] && content(snap(3)) == was[2] && content(snap(1)) == was[0] &&
              !fs::exists(snap(2)) && wt_vhdx::chain(disk).size() == 4,
          "a snapshot goes out of the middle");
    check(!refused([&] { wt_vhdx::merge(disk, snap(1)); }).empty() && content(disk) == now, "only into the parent");

    // A snapshot that was cut off between its two names.
    fs::create_hard_link(disk, snap(9));
    std::ofstream(dir / ".win.0123456789abcdef.draft") << "x";
    const std::vector<fs::path> not_ours{dir / ".letter.draft", dir / ".win.0123456789ABCDEF.draft", dir / "win.0123456789abcdef.draft"};
    for (const auto &path : not_ours)
        std::ofstream(path) << "x";
    wt_vhdx::snapshot(disk, snap(9));
    for (const auto &path : not_ours)
        check(fs::remove(path), "what others call a draft stays");
    check(content(disk) == now && fs::hard_link_count(disk) == 1 && !fs::exists(dir / ".win.0123456789abcdef.draft"), "its rest is gone");
    wt_vhdx::merge(disk, snap(9));
    check(content(disk) == now, "and it can be merged");

    scribble(disk, now, 10);
    wt_vhdx::revert(disk);
    check(content(disk) == was[3], "back to the latest snapshot");
    now = was[3];

    // A disk of its own from a snapshot.
    const auto other = dir / "other.vhdx";
    wt_vhdx::derive(snap(1), other);
    Bytes theirs = was[0];
    scribble(other, theirs, 20);
    check(content(other) == theirs && content(disk) == now, "two disks from one parent");
    check(!refused([&] { wt_vhdx::derive(snap(1), other); }).empty() && content(other) == theirs, "none replaces another");
    // Back to any snapshot of the family, and all of them stay.
    {
        copy_folder(dir, cut);
        const auto c = [&](const fs::path &p) { return cut / p.filename(); };
        wt_vhdx::revert(c(disk), c(snap(1)));
        check(content(c(disk)) == was[0] && wt_vhdx::chain(c(disk)).size() == 2, "back to an older snapshot");
        check(content(c(snap(4))) == was[3] && content(c(snap(3))) == was[2] && content(c(other)) == theirs, "the later ones stay");
        wt_vhdx::revert(c(disk), c(snap(4)));
        check(content(c(disk)) == was[3], "and forth to a later one");
        wt_vhdx::revert(c(other), c(snap(3)));
        check(content(c(other)) == was[2] && content(c(disk)) == was[3], "to one of another branch");
        const auto strange = refused([&] { wt_vhdx::revert(c(disk), cut / "none.avhdx"); });
        check(!strange.empty() && content(c(disk)) == was[3], "what is not there changes nothing");
        fs::create_directory(cut / "apart");
        check(!refused([&] { wt_vhdx::revert(c(disk), cut / "apart" / "s1.avhdx"); }).empty() && content(c(disk)) == was[3], "nor what is somewhere else");
        auto written = was[3];
        scribble(c(disk), written, 21);
        check(!refused([&] { wt_vhdx::revert(c(disk), std::string()); }).empty() && content(c(disk)) == written, "an empty name is not the latest snapshot");
        check(!refused([&] { wt_vhdx::revert(c(disk), c(disk)); }).empty() && content(c(disk)) == written, "nor is the disk itself");
    }
    const auto needed = refused([&] { wt_vhdx::merge(snap(3), snap(1)); });
    check(needed.find("other.vhdx needs") != std::string::npos && content(other) == theirs && content(disk) == now, "a parent that is needed stays: " + needed);
    {
        copy_folder(dir, cut);
        std::ofstream(cut / "odd.vhdx") << "vhdxfile, but no more than that";
        const auto odd = refused([&] { wt_vhdx::merge(cut / disk.filename(), cut / snap(4).filename()); });
        check(odd.find("odd.vhdx") != std::string::npos, "a file that cannot be read may need it: " + odd);
    }

    // A file that was being written when the power went, with its log.
    scribble(disk, now, 5);
    {
        File f(disk, O_RDWR);
        auto d = open_writable_disk(f.fd);
        for (int i = 0; i < 30; i++) {
            const size_t n = 4096 * (1 + rng() % 600), at = rng() % ((disk_bytes - n) / 4096) * 4096;
            for (size_t k = 0; k < n; k++)
                now[at + k] = uint8_t(k + size_t(i));
            d->write(at, &now[at], n);
            d->sync();
        }
        copy_folder(dir, cut);
    }
    const auto torn = cut / disk.filename();
    check(content(torn) == now, "the log is read");
    {
        File f(torn, O_RDWR);
        auto d = open_writable_disk(f.fd);
        d->sync();
    }
    check(content(torn) == now, "the log is replayed");
    wt_vhdx::snapshot(torn, cut / "s5.avhdx");
    check(content(torn) == now, "and a snapshot is made then");

    // Parents that are not the ones.
    const auto bad = [&](const char *what, auto &&change) {
        copy_folder(dir, cut);
        change();
        const auto why = refused([&] { content(cut / disk.filename()); });
        check(!why.empty(), what);
        std::printf("  %s: %s\n", what, why.c_str());
    };
    const auto parent = cut / snap(4).filename();
    bad("no parent", [&] { fs::remove(parent); });
    bad("a link instead of the parent", [&] {
        fs::rename(parent, cut / "x");
        fs::create_symlink("x", parent);
    });
    bad("another disk instead of the parent", [&] { fs::copy_file(cut / snap(1).filename(), parent, fs::copy_options::overwrite_existing); });
    bad("a parent that was written to", [&] {
        Bytes any = was[3];
        scribble(parent, any, 3);
    });
    bad("a damaged header", [&] { poke(cut / disk.filename(), 65536 + 40, 1), poke(cut / disk.filename(), 131072 + 40, 1); });
    fs::remove_all(cut);
}

// A dynamic VHDX is made and filled before it has a name, as every output is, and then gets one.
static void dynamic(const fs::path &top, uint32_t sector) {
    const uint64_t size = 2ULL << 40;
    const auto disk = top / "dynamic.vhdx";
    struct Piece {
        uint64_t at;
        Bytes data;
    };
    std::vector<Piece> pieces;
    // The ends, over the edge between two blocks, and past what 32 bits of sectors reach.
    for (const uint64_t at : std::initializer_list<uint64_t>{0, 32 * MiB - 5000, (1ULL << 40) + 12345, size - 20000}) {
        pieces.push_back({at, Bytes(20000)});
        for (auto &b : pieces.back().data)
            b = uint8_t(rng());
    }
    const auto same = [&](Disk &d, const std::string &what) {
        check(d.size == size && d.logical_sector == sector, what + ": the size");
        for (const auto &p : pieces) {
            Bytes got(p.data.size());
            d.read(p.at, got.data(), got.size());
            check(got == p.data, what + ": what was written at " + std::to_string(p.at));
        }
        Bytes none(100000, 1);
        d.read(5 * MiB, none.data(), none.size()); // in a block that is there
        check(none == Bytes(none.size()), what + ": zeros in a block");
        none.assign(none.size(), 1);
        d.read(300 * MiB, none.data(), none.size()); // in none
        check(none == Bytes(none.size()), what + ": zeros without a block");
    };
    {
        File f(top, O_RDWR | O_TMPFILE);
        check(!refused([&] { create_disk(f.fd, size, "vhdx", sector); }).empty(), "a fixed one has a smaller limit");
        check(!refused([&] { create_disk(f.fd, 1ULL << 30, "qcow2", sector, {}, true); }).empty(), "only a VHDX is dynamic");
        check(!refused([&] { create_disk(f.fd, size + MiB, "vhdx", sector, {}, true); }).empty(), "a dynamic one has a limit");
        check(lseek(f.fd, 0, SEEK_END) == 0, "what is refused writes nothing");
        {
            auto d = create_disk(f.fd, size, "vhdx", sector, {}, true);
            d->deferred_durability = true;
            for (const auto &p : pieces)
                d->write(p.at, p.data.data(), p.data.size());
            d->sync();
            same(*d, "while it is made");
            d->deferred_durability = false;
            d->sync();
        }
        check(fcntl(f.fd, F_GETFD) >= 0, "the file is still open");
        check(lseek(f.fd, 0, SEEK_END) < off_t(256 * MiB), "it takes only the blocks that were written");
        const auto self = "/proc/self/fd/" + std::to_string(f.fd);
        {
            File again(self, O_RDONLY);
            same(*open_disk(again.fd), "without a name");
        }
        check(!linkat(AT_FDCWD, self.c_str(), AT_FDCWD, disk.c_str(), AT_SYMLINK_FOLLOW), "name the disk");
    }
    {
        File f(disk, O_RDWR);
        same(*open_disk(f.fd), "with a name");
        auto d = open_writable_disk(f.fd);
        pieces.push_back({700 * MiB + 1, Bytes(9000, 7)}); // it goes on growing
        d->write(pieces.back().at, pieces.back().data.data(), pieces.back().data.size());
        d->sync();
        same(*d, "written to again");
    }
    // And has snapshots like any other.
    wt_vhdx::snapshot(disk, top / "dynamic-1.avhdx");
    {
        File f(disk, O_RDONLY);
        same(*open_disk(f.fd), "over its snapshot");
    }
    fs::remove(disk);
    fs::remove(top / "dynamic-1.avhdx");
}

// The kernel reports a loss once; whoever flushes after that must still hear of it.
static void lost(const fs::path &top) {
    File file(top / "stored", O_RDWR | O_CREAT);
    int ends[2];
    check(!pipe(ends), "make a pipe");
    Stored stored;
    stored.sync(file.fd, "sync");
    const auto why = refused([&] { stored.sync(ends[0], "sync"); }); // a pipe cannot be flushed
    check(!why.empty(), "a flush that fails is reported");
    check(refused([&] { stored.sync(file.fd, "sync"); }) == why, "and is not forgotten with one that succeeds");
    close(ends[0]), close(ends[1]);
    fs::remove(top / "stored");
}

// After a write that failed, nothing goes into the file until it is opened again, and its log is still there then.
static void broken(const fs::path &top, uint32_t sector) {
    const auto disk = top / "broken.vhdx";
    {
        File f(disk, O_RDWR | O_CREAT | O_EXCL);
        create_disk(f.fd, 1ULL << 30, "vhdx", sector, {}, true)->sync();
    }
    const Bytes first(8192, 1), second(8192, 2);
    Bytes before, after;
    const auto raw = [&] {
        std::ifstream in(disk, std::ios::binary);
        return Bytes(std::istreambuf_iterator<char>(in), {});
    };
    {
        File f(disk, O_RDWR);
        auto d = open_writable_disk(f.fd);
        d->write(0, first.data(), first.size());
        d->sync();
        before = raw();
        rlimit was{};
        check(!getrlimit(RLIMIT_FSIZE, &was), "read the limit");
        rlimit low = was;
        low.rlim_cur = 4 * MiB; // the headers, the log and the tables are below it, and no data
        const auto old = signal(SIGXFSZ, SIG_IGN);
        check(!setrlimit(RLIMIT_FSIZE, &low), "set the limit");
        const auto why = refused([&] { d->write(0, second.data(), second.size()); });
        check(!setrlimit(RLIMIT_FSIZE, &was), "take the limit away");
        signal(SIGXFSZ, old);
        check(!why.empty(), "a write fails");
        check(refused([&] { d->write(0, second.data(), second.size()); }) == why, "and so does the next");
        check(refused([&] { d->write(40 * MiB, second.data(), second.size()); }) == why, "also one that needs a block");
        check(!refused([&] { d->sync(); }).empty(), "and the flush");
        Bytes got(first.size());
        d->read(0, got.data(), got.size());
        check(got == first, "it can still be read");
    }
    after = raw();
    check(before == after, "closing it changes nothing");
    {
        File f(disk, O_RDWR);
        auto d = open_writable_disk(f.fd);
        Bytes got(first.size());
        d->read(0, got.data(), got.size());
        check(got == first, "what was flushed is there");
        d->write(0, second.data(), second.size());
        d->sync();
    }
    {
        File f(disk, O_RDONLY);
        Bytes got(second.size());
        open_disk(f.fd)->read(0, got.data(), got.size());
        check(got == second, "and it can be written again");
    }
    fs::remove(disk);
}

int main() {
    char name[] = "/tmp/wt-chain-XXXXXX";
    check(mkdtemp(name), "temporary folder");
    const fs::path top = fs::canonical(name);
    lost(top);
    for (const uint32_t sector : {4096u, 512u})
        run(top, sector), dynamic(top, sector), broken(top, sector);
    // Too deep a chain is refused before anything is made.
    const auto disk = top / "deep.vhdx";
    make(disk, 4096);
    std::string why;
    int depth = 0;
    while (why.empty() && depth < 40)
        why = refused([&] { wt_vhdx::snapshot(disk, top / ("d" + std::to_string(depth) + ".avhdx")); }), depth += why.empty();
    check(depth == 15 && content(disk) == Bytes(disk_bytes), "the depth has a limit: " + std::to_string(depth) + " " + why);
    for (const auto &e : fs::directory_iterator(top))
        check(e.path().filename().string()[0] != '.', "no draft is left");
    fs::remove_all(top);
    std::puts("vhdx_chain_test: ok");
}

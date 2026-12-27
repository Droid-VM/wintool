// SPDX-License-Identifier: GPL-3.0-or-later
#include "serve.hpp"
#include "disk.hpp"
#include "error_json.hpp"
#include "image_lock.hpp"
#include "partition_nodes.hpp"
#include "ublk.hpp"
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <memory>
#include <optional>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>

#ifndef PR_SET_IO_FLUSHER
#define PR_SET_IO_FLUSHER 57
#endif

namespace {
using S = std::string;

struct Fd {
    int n;
    explicit Fd(int v = -1) : n(v) {}
    Fd(const Fd &) = delete;
    ~Fd() {
        if (n >= 0)
            close(n);
    }
};
void say(const Json::Value &v, std::ostream &to = std::cout) {
    Json::StreamWriterBuilder w;
    w["indentation"] = "";
    w["emitUTF8"] = true;
    to << Json::writeString(w, v) + "\n" << std::flush;
}

// Takes the device away when this process is killed and cannot do it: a small
// process of its own that waits for the end of a pipe only the server holds.
class Guard {
    Fd line;

  public:
    Guard() {
        int ends[2];
        if (pipe2(ends, O_CLOEXEC))
            throw std::system_error(errno, std::generic_category(), "make a pipe");
        const pid_t pid = fork();
        if (pid < 0)
            throw std::system_error(errno, std::generic_category(), "start the guard process");
        if (!pid) {
            watch(ends[0], ends[1]);
            _exit(0);
        }
        close(ends[0]);
        line.n = ends[1];
    }
    void device(int id) {
        if (::write(line.n, &id, sizeof id) != sizeof id)
            throw std::system_error(errno, std::generic_category(), "tell the guard process");
    }

  private:
    static void watch(int from, int other) {
        close(other);
        setsid(); // a signal for the terminal's or the parent's group is not for the guard
        for (const int s : {SIGTERM, SIGINT, SIGHUP, SIGPIPE})
            signal(s, SIG_IGN);
        prctl(PR_SET_NAME, "wintool-guard");
        // Whoever reads the server's output must see its end, whatever the guard does.
        const int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        for (int fd = 0; fd < 3; ++fd)
            dup2(null, fd);
        int id = -1, last = -1;
        for (;;) {
            const auto n = ::read(from, &id, sizeof id);
            if (n < 0 && errno == EINTR)
                continue;
            if (n != sizeof id)
                break;
            last = id;
        }
        if (last >= 0) // -1: the server has done it
            try {
                wt_ublk::remove(last);
            } catch (const std::exception &) {
            }
    }
};

// Errors of single requests: the host computer gets an I/O error, whoever runs
// this gets the reason, at most once a second, and the device goes on.
class Complaints {
    std::chrono::steady_clock::time_point last{};
    uint64_t kept_back = 0;

  public:
    int tell(const std::exception &e, const char *what, uint64_t offset) {
        const auto *sys = dynamic_cast<const std::system_error *>(&e);
        const int code = sys ? sys->code().value() : 0;
        const auto now = std::chrono::steady_clock::now();
        if (now - last >= std::chrono::seconds(1)) {
            auto v = error_json(e);
            v["phase"] = "request_error";
            v["details"]["request"] = what;
            v["details"]["offset"] = Json::UInt64(offset);
            if (kept_back)
                v["details"]["more"] = Json::UInt64(kept_back);
            say(v, std::cerr);
            last = now, kept_back = 0;
        } else
            ++kept_back;
        return code == ENOSPC || code == EDQUOT ? -ENOSPC : -EIO;
    }
};

// Where the GPT is, for an image that does not record its sector size.
uint32_t sector_of(Disk &disk) {
    if (disk.logical_sector)
        return disk.logical_sector;
    char sign[2][8] = {};
    if (disk.size >= 4096 + 8)
        disk.read(512, sign[0], 8), disk.read(4096, sign[1], 8);
    return memcmp(sign[0], "EFI PART", 8) && !memcmp(sign[1], "EFI PART", 8) ? 4096 : 512;
}
} // namespace

int serve_command(const std::vector<S> &args) {
    S image;
    std::optional<S> partitions;
    bool read_only = false;
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--read-only")
            read_only = true;
        else if (args[i] == "--partitions") {
            if (++i == args.size())
                argument_missing("--partitions");
            if (partitions)
                argument_repeated("--partitions");
            partitions = args[i];
        } else if (args[i].starts_with("--") || !image.empty())
            argument_unknown(args[i]);
        else
            image = args[i];
    }
    if (image.empty() && !partitions)
        argument_missing("DISK");
    if (!image.empty() && partitions)
        argument_unknown(image);

    // The signals that end this are read from a descriptor, in this thread alone.
    sigset_t ends;
    sigemptyset(&ends);
    for (const int s : {SIGTERM, SIGINT, SIGHUP})
        sigaddset(&ends, s);
    sigprocmask(SIG_BLOCK, &ends, nullptr);
    const Fd signals(signalfd(-1, &ends, SFD_CLOEXEC));
    if (signals.n < 0)
        throw std::system_error(errno, std::generic_category(), "wait for signals");
    Guard guard; // before anything it should not inherit is open
    prctl(PR_SET_PDEATHSIG, SIGTERM);
    // Memory the kernel wants back must not wait for a write to our own device.
    prctl(PR_SET_IO_FLUSHER, 1, 0, 0, 0);
    wt_ublk::remove_orphans();

    wt_lock::serve();
    Fd file;
    std::unique_ptr<Disk> disk;
    if (partitions) {
        std::vector<S> nodes;
        for (size_t at = 0; at <= partitions->size();) {
            const auto end = std::min(partitions->find(',', at), partitions->size());
            nodes.push_back(partitions->substr(at, end - at));
            at = end + 1;
        }
        disk = wt_parts::open_set(nodes, !read_only);
    } else {
        file.n = open(image.c_str(), (read_only ? O_RDONLY : O_RDWR) | O_CLOEXEC | O_NONBLOCK);
        check_open(file.n, image, !read_only);
        disk = read_only ? open_disk(file.n) : open_writable_disk(file.n);
    }
    wt_ublk::Limits limits;
    limits.sector = sector_of(*disk);
    limits.size = disk->size / limits.sector * limits.sector;
    limits.read_only = read_only;
    disk->careful = true;
    if (!read_only) {
        limits.discard_granularity = disk->discards() ? 65536 : 0;
        limits.write_zeroes = true;
    }

    Complaints complaints;
    auto answer = [&](const wt_ublk::Request &r) {
        static const char *const names[] = {"read", "write", "flush", "discard", "", "write zeroes"};
        if (r.op > wt_ublk::Request::write_zeroes)
            return -EOPNOTSUPP;
        try {
            switch (r.op) {
            case wt_ublk::Request::read:
                disk->read(r.offset, r.data, r.size);
                return 0;
            case wt_ublk::Request::write:
                disk->write(r.offset, r.data, r.size);
                return 0;
            case wt_ublk::Request::flush: // answered when all of it is on the disk
                if (!read_only)
                    disk->sync();
                return 0;
            case wt_ublk::Request::discard:
                disk->discard(r.offset, r.size);
                return 0;
            case wt_ublk::Request::write_zeroes:
                disk->zero(r.offset, r.size);
                return 0;
            }
            return -EOPNOTSUPP;
        } catch (const std::exception &e) {
            return complaints.tell(e, names[r.op], r.offset);
        }
    };
    wt_ublk::Device device(limits, answer, [&](int id) { guard.device(id); });
    Json::Value ready;
    ready["phase"] = "ready";
    ready["device"] = device.node;
    ready["major"] = device.major;
    ready["minor"] = device.minor;
    ready["size"] = Json::UInt64(limits.size);
    ready["sector"] = limits.sector;
    ready["read_only"] = read_only;
    say(ready);

    for (bool more = true; more;) {
        pollfd p[] = {{signals.n, POLLIN, 0}, {STDIN_FILENO, POLLIN, 0}, {device.ended_fd(), POLLIN, 0}};
        if (poll(p, 3, -1) < 0) {
            if (errno == EINTR)
                continue;
            throw std::system_error(errno, std::generic_category(), "wait for the end");
        }
        char skipped[256];
        if (p[1].revents)
            more = ::read(STDIN_FILENO, skipped, sizeof skipped) > 0;
        if (p[0].revents || p[2].revents)
            more = false;
    }
    // The kernel hands over what it still holds, and then it is all stored.
    // When that fails it is an error of the whole command.
    std::exception_ptr failed;
    try {
        device.stop();
    } catch (...) {
        failed = std::current_exception();
    }
    if (!read_only)
        disk->sync();
    if (failed)
        std::rethrow_exception(failed);
    guard.device(-1);
    disk.reset();
    Json::Value done;
    done["phase"] = "complete";
    say(done);
    return 0;
}

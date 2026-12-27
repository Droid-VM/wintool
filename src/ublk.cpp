// SPDX-License-Identifier: GPL-3.0-or-later
#include "ublk.hpp"
#include "user_error.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <system_error>
#include <unistd.h>

namespace wt_ublk {
namespace {
using S = std::string;
namespace fs = std::filesystem;

// The kernel's interface, <linux/ublk_cmd.h> and <linux/io_uring.h>: headers for
// Android do not have all of it.
struct ControlCommand {
    uint32_t device;
    uint16_t queue, len;
    uint64_t address, value;
    uint16_t path_len, pad;
    uint32_t reserved;
};
struct DeviceInfo {
    uint16_t queues, depth, state, io_desc_size;
    uint32_t max_io_bytes, device;
    int32_t pid;
    uint32_t pad;
    uint64_t flags, server_flags; // the kernel only keeps the second one
    uint32_t uid, gid;
    uint64_t reserved[2];
};
struct Parameters {
    uint32_t len, types;
    uint32_t attributes;
    uint8_t logical_shift, physical_shift, optimal_shift, minimum_shift;
    uint32_t max_sectors, chunk_sectors;
    uint64_t sectors, boundary_mask;
    uint32_t discard_alignment, discard_granularity, max_discard_sectors, max_zero_sectors;
    uint16_t max_discard_segments, reserved;
};
struct Descriptor {
    uint32_t op_flags, sectors;
    uint64_t start, address;
};
struct QueueCommand {
    uint16_t queue, tag;
    int32_t result;
    uint64_t address;
};
struct Submission { // struct io_uring_sqe for IORING_OP_URING_CMD
    uint8_t opcode, flags;
    uint16_t ioprio;
    int32_t fd;
    uint32_t command, pad;
    uint64_t address;
    uint32_t len, command_flags;
    uint64_t user_data;
    uint16_t buffer, personality;
    int32_t splice;
    uint8_t payload[16];
};
struct Completion {
    uint64_t user_data;
    int32_t result;
    uint32_t flags;
};
struct RingOffsets {
    uint32_t head, tail, mask, entries, a, b, c, d;
    uint64_t address;
};
struct RingParameters {
    uint32_t submissions, completions, flags, cpu, idle, features, wq, reserved[3];
    RingOffsets sq, cq; // sq: a flags, b dropped, c array; cq: a overflow, b cqes, c flags
};
static_assert(sizeof(ControlCommand) == 32 && sizeof(DeviceInfo) == 64 && sizeof(Descriptor) == 24 && sizeof(QueueCommand) == 16 &&
              sizeof(Submission) == 64 && sizeof(Completion) == 16 && sizeof(RingParameters) == 120);
static_assert(offsetof(Parameters, sectors) == 24 && offsetof(Parameters, discard_alignment) == 40 && offsetof(Submission, payload) == 48);

constexpr uint32_t control_op(uint32_t direction, uint32_t nr) { return direction << 30 | 32U << 16 | 'u' << 8 | nr; }
constexpr uint32_t get_info = control_op(2, 0x02), add_device = control_op(3, 0x04), delete_device = control_op(3, 0x05),
                   start_device = control_op(3, 0x06), stop_device = control_op(3, 0x07), set_parameters = control_op(3, 0x08),
                   fetch = 3U << 30 | 16U << 16 | 'u' << 8 | 0x20, commit_and_fetch = 3U << 30 | 16U << 16 | 'u' << 8 | 0x21;
constexpr uint64_t f_comp_in_task = 1 << 1, f_ioctl_encode = 1 << 6;
constexpr uint32_t attribute_read_only = 1 << 0, attribute_volatile_cache = 1 << 2, type_basic = 1 << 0, type_discard = 1 << 1;
constexpr uint8_t op_uring_cmd = 46;
constexpr uint32_t setup_sqe128 = 1 << 10, feature_single_mmap = 1 << 0, enter_getevents = 1 << 0;
constexpr long sys_uring_setup = 425, sys_uring_enter = 426; // on every architecture

constexpr uint64_t our_mark = 0x776e746f6f6c5356; // in server_flags
constexpr uint16_t depth = 64;
constexpr uint32_t max_io = 1 << 20;

[[noreturn]] void sysfail(const S &what) { throw std::system_error(errno, std::generic_category(), what); }
} // namespace

class Ring {
    int fd = -1;
    bool wide;
    uint8_t *sq = nullptr, *cq = nullptr, *entries = nullptr;
    size_t sq_bytes = 0, cq_bytes = 0, entry_bytes = 0;
    RingParameters p{};
    uint32_t tail = 0, submitted = 0;

    template <class T> T *at(uint8_t *base, uint32_t offset) { return reinterpret_cast<T *>(base + offset); }

  public:
    Ring(uint32_t size, bool wide_entries) : wide(wide_entries) {
        p.flags = wide ? setup_sqe128 : 0;
        fd = int(syscall(sys_uring_setup, size, &p));
        if (fd < 0)
            sysfail("set up io_uring");
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        sq_bytes = p.sq.c + p.submissions * 4;
        cq_bytes = p.cq.b + p.completions * sizeof(Completion);
        entry_bytes = size_t(p.submissions) * (wide ? 128 : 64);
        if (p.features & feature_single_mmap)
            sq_bytes = cq_bytes = std::max(sq_bytes, cq_bytes);
        auto map = [&](size_t bytes, off_t offset) {
            void *m = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, offset);
            if (m == MAP_FAILED) {
                const int e = errno;
                close(fd);
                errno = e;
                sysfail("map io_uring");
            }
            return static_cast<uint8_t *>(m);
        };
        sq = map(sq_bytes, 0);
        cq = p.features & feature_single_mmap ? sq : map(cq_bytes, 0x8000000);
        entries = map(entry_bytes, 0x10000000);
        tail = submitted = *at<uint32_t>(sq, p.sq.tail);
    }
    ~Ring() {
        munmap(entries, entry_bytes);
        if (cq != sq)
            munmap(cq, cq_bytes);
        munmap(sq, sq_bytes);
        close(fd);
    }
    Ring(const Ring &) = delete;
    void push(int target, uint32_t command, const void *payload, size_t len, uint64_t user_data) {
        const uint32_t mask = *at<uint32_t>(sq, p.sq.mask), slot = tail & mask;
        if (tail - __atomic_load_n(at<uint32_t>(sq, p.sq.head), __ATOMIC_ACQUIRE) > mask)
            throw std::runtime_error("io_uring is full");
        uint8_t *raw = entries + size_t(slot) * (wide ? 128 : 64);
        memset(raw, 0, wide ? 128 : 64);
        auto *e = reinterpret_cast<Submission *>(raw);
        e->opcode = op_uring_cmd;
        e->fd = target;
        e->command = command;
        e->user_data = user_data;
        memcpy(e->payload, payload, len);
        at<uint32_t>(sq, p.sq.c)[slot] = slot;
        ++tail;
    }
    void submit() { enter(0); }
    // Submits what was pushed, and waits until something is complete.
    void wait() { enter(1); }
    void enter(unsigned completions) {
        __atomic_store_n(at<uint32_t>(sq, p.sq.tail), tail, __ATOMIC_RELEASE);
        for (;;) {
            const long n = syscall(sys_uring_enter, fd, tail - submitted, completions, enter_getevents, nullptr, 0);
            if (n >= 0) {
                submitted += uint32_t(n);
                if (submitted == tail)
                    return;
            } else if (errno != EINTR && errno != EAGAIN && errno != EBUSY)
                sysfail("wait for io_uring");
        }
    }
    bool pop(Completion &out) {
        auto *head = at<uint32_t>(cq, p.cq.head);
        const uint32_t h = *head;
        if (h == __atomic_load_n(at<uint32_t>(cq, p.cq.tail), __ATOMIC_ACQUIRE))
            return false;
        out = at<Completion>(cq, p.cq.b)[h & *at<uint32_t>(cq, p.cq.mask)];
        __atomic_store_n(head, h + 1, __ATOMIC_RELEASE);
        return true;
    }
};

namespace {
int control_command(Ring &ring, int control, uint32_t op, int device, void *data, size_t len, uint64_t value) {
    ControlCommand c{};
    c.device = uint32_t(device);
    c.queue = 0xffff;
    c.address = reinterpret_cast<uintptr_t>(data);
    c.len = uint16_t(len);
    c.value = value;
    ring.push(control, op, &c, sizeof c, 0);
    ring.wait();
    Completion done{};
    if (!ring.pop(done))
        throw std::runtime_error("no answer from ublk");
    return done.result;
}
int open_control() {
    const int fd = open("/dev/ublk-control", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        throw UserError("block_device_unsupported",
                        S("this kernel or user cannot make block devices (/dev/ublk-control: ") + strerror(errno) + ")",
                        {{"reason", strerror(errno)}});
    return fd;
}
void pause_ms(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }
S first_line(const fs::path &p) {
    std::ifstream f(p);
    S line;
    std::getline(f, line);
    return line;
}
// udev or ueventd makes the node a little later, in a folder of its choice.
int open_node(const S &name, const char *sys, int flags, S &path, unsigned &major_nr, unsigned &minor_nr) {
    for (int i = 0; i < 1000; ++i) {
        const S number = first_line(fs::path(sys) / name / "dev");
        if (std::sscanf(number.c_str(), "%u:%u", &major_nr, &minor_nr) == 2)
            for (const S &dir : {S("/dev/block/"), S("/dev/")}) {
                path = dir + name;
                const int fd = open(path.c_str(), flags | O_CLOEXEC);
                struct stat st{};
                if (fd >= 0 && !fstat(fd, &st) && st.st_rdev == makedev(major_nr, minor_nr))
                    return fd;
                if (fd >= 0)
                    close(fd);
            }
        pause_ms(10);
    }
    throw std::runtime_error("the device node of " + name + " did not appear in /dev/block or /dev");
}
} // namespace

int Device::command(uint32_t op, void *data, size_t len, uint64_t value, S &error) {
    const int r = control_command(*commands, control, op, id, data, len, value);
    if (r < 0)
        error = strerror(-r);
    return r;
}

Device::Device(const Limits &limits, std::function<int(const Request &)> handler, const std::function<void(int)> &made)
    : answer(std::move(handler)) {
    S error;
    try {
        control = open_control();
        commands = std::make_unique<Ring>(4, true);
        if (pipe2(ended, O_CLOEXEC))
            sysfail("make a pipe");
        DeviceInfo info{};
        info.queues = 1;
        info.depth = depth;
        info.max_io_bytes = max_io;
        info.device = ~0U;
        info.pid = getpid();
        info.flags = f_ioctl_encode | f_comp_in_task;
        info.server_flags = our_mark;
        if (command(add_device, &info, sizeof info, 0, error) < 0)
            throw std::runtime_error("cannot add a ublk device: " + error);
        id = int(info.device);
        made(id);

        auto shift = [](uint32_t v) { return uint8_t(__builtin_ctz(v)); };
        Parameters p{};
        p.len = offsetof(Parameters, reserved) + sizeof p.reserved;
        p.types = type_basic;
        p.attributes = limits.read_only ? attribute_read_only : attribute_volatile_cache;
        p.logical_shift = p.minimum_shift = shift(limits.sector);
        p.physical_shift = p.optimal_shift = 12;
        p.max_sectors = info.max_io_bytes / 512;
        p.sectors = limits.size / limits.sector * (limits.sector / 512);
        if (!limits.read_only && (limits.discard_granularity || limits.write_zeroes)) {
            constexpr uint32_t most = (64U << 20) / 512;
            p.types |= type_discard;
            p.discard_granularity = std::max(limits.discard_granularity, limits.sector);
            p.max_discard_sectors = limits.discard_granularity ? most : 0;
            p.max_discard_segments = 1;
            p.max_zero_sectors = limits.write_zeroes ? most : 0;
        }
        if (command(set_parameters, &p, p.len, 0, error) < 0)
            throw std::runtime_error("cannot describe the ublk device: " + error);

        // The kernel starts a device once every slot of its queue waits for a request.
        int ready[2];
        if (pipe2(ready, O_CLOEXEC))
            sysfail("make a pipe");
        worker = std::thread([this, w = ready[1]] { serve(w); });
        char c = 0;
        ssize_t n;
        while ((n = ::read(ready[0], &c, 1)) < 0 && errno == EINTR) {}
        close(ready[0]);
        if (n != 1) {
            worker.join(); // it has written `trouble`
            throw std::runtime_error("the ublk queue did not start: " + trouble);
        }
        if (command(start_device, nullptr, 0, uint64_t(getpid()), error) < 0)
            throw std::runtime_error("cannot start the ublk device: " + error);
        close(open_node("ublkb" + std::to_string(id), "/sys/block", O_RDONLY, node, major, minor));
    } catch (...) {
        release();
        throw;
    }
}

void Device::serve(int queue_ready) {
    // The process handles signals in its first thread.
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, nullptr);
    uint8_t *data = nullptr;
    void *map = MAP_FAILED;
    int queue = -1;
    const size_t map_bytes = (depth * sizeof(Descriptor) + size_t(getpagesize()) - 1) & ~(size_t(getpagesize()) - 1);
    try {
        S path;
        unsigned a, b;
        queue = open_node("ublkc" + std::to_string(id), "/sys/class/ublk-char", O_RDWR, path, a, b);
        map = mmap(nullptr, map_bytes, PROT_READ, MAP_SHARED | MAP_POPULATE, queue, 0);
        void *mem = mmap(nullptr, size_t(depth) * max_io, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED || mem == MAP_FAILED)
            sysfail("map the ublk queue");
        data = static_cast<uint8_t *>(mem);
        const auto *requests = static_cast<const Descriptor *>(map);
        Ring ring(depth * 2, false);
        auto give = [&](uint32_t op, uint16_t tag, int32_t result) {
            const QueueCommand c{0, tag, result, reinterpret_cast<uintptr_t>(data + size_t(tag) * max_io)};
            ring.push(queue, op, &c, sizeof c, tag);
        };
        for (uint16_t tag = 0; tag < depth; ++tag)
            give(fetch, tag, 0);
        ring.submit();
        unsigned active = depth;
        const char yes = 1;
        if (::write(queue_ready, &yes, 1) != 1)
            sysfail("report the ublk queue");
        close(std::exchange(queue_ready, -1));
        while (active) {
            ring.wait();
            for (Completion done; ring.pop(done);) {
                if (done.result != 0) { // the device goes away
                    --active;
                    continue;
                }
                const auto tag = uint16_t(done.user_data);
                const auto &r = requests[tag];
                const uint64_t bytes = uint64_t(r.sectors) * 512;
                const Request q{Request::Op(r.op_flags & 0xff), r.start * 512, size_t(bytes), data + size_t(tag) * max_io};
                const bool moves_data = q.op == Request::read || q.op == Request::write;
                int result = moves_data && bytes > max_io ? -EIO : answer(q);
                if (!result && q.op != Request::flush)
                    result = moves_data ? int(bytes) : 0;
                give(commit_and_fetch, tag, result);
            }
        }
    } catch (const std::exception &e) {
        trouble = e.what();
    }
    if (queue_ready >= 0)
        close(queue_ready);
    if (data)
        munmap(data, size_t(depth) * max_io);
    if (map != MAP_FAILED)
        munmap(map, map_bytes);
    if (queue >= 0)
        close(queue);
    close(ended[1]);
    ended[1] = -1;
}

void Device::stop() {
    if (id < 0)
        return;
    S error, first;
    if (command(stop_device, nullptr, 0, 0, error) < 0)
        first = "cannot stop the ublk device: " + error;
    if (worker.joinable())
        worker.join();
    if (command(delete_device, nullptr, 0, 0, error) < 0 && first.empty())
        first = "cannot delete the ublk device: " + error;
    id = -1;
    if (!trouble.empty())
        first = "the ublk queue ended: " + trouble;
    if (!first.empty())
        throw std::runtime_error(first);
}
Device::~Device() { release(); }
void Device::release() {
    try {
        stop();
    } catch (const std::exception &) {
    }
    commands.reset();
    for (int *fd : {&control, &ended[0], &ended[1]})
        if (*fd >= 0)
            close(std::exchange(*fd, -1));
}

void remove(int device) {
    const int control = open_control();
    try {
        Ring ring(4, true);
        control_command(ring, control, stop_device, device, nullptr, 0, 0);
        control_command(ring, control, delete_device, device, nullptr, 0, 0);
    } catch (...) {
        close(control);
        throw;
    }
    close(control);
}
void remove_orphans() {
    std::error_code ec;
    std::vector<int> found;
    for (fs::directory_iterator it("/sys/class/ublk-char", ec), end; !ec && it != end; it.increment(ec)) {
        const S name = it->path().filename().string();
        if (name.starts_with("ublkc"))
            found.push_back(std::atoi(name.c_str() + 5));
    }
    if (found.empty())
        return;
    const int control = open_control();
    try {
        Ring ring(4, true);
        for (const int device : found) {
            DeviceInfo info{};
            if (control_command(ring, control, get_info, device, &info, sizeof info, 0) < 0 || info.server_flags != our_mark)
                continue;
            if (info.pid > 0 && (!kill(info.pid, 0) || errno != ESRCH))
                continue;
            control_command(ring, control, stop_device, device, nullptr, 0, 0);
            control_command(ring, control, delete_device, device, nullptr, 0, 0);
        }
    } catch (...) {
        close(control);
        throw;
    }
    close(control);
}
} // namespace wt_ublk

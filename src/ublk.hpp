// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <thread>

// A block device of the kernel whose requests this process answers (ublk).
namespace wt_ublk {
struct Request {
    enum Op : uint8_t { read = 0, write = 1, flush = 2, discard = 3, write_zeroes = 5 } op;
    uint64_t offset; // bytes
    size_t size;
    uint8_t *data; // of a read or a write
};
struct Limits {
    uint64_t size = 0;
    uint32_t sector = 512;
    bool read_only = false;
    uint32_t discard_granularity = 0; // bytes; 0: no discard
    bool write_zeroes = false;
};
class Ring;

class Device {
    int control = -1, id = -1;
    std::unique_ptr<Ring> commands;
    std::thread worker;
    int ended[2] = {-1, -1};
    std::string trouble;
    // Answers a request: 0, or a negative errno.
    std::function<int(const Request &)> answer;

    int command(uint32_t op, void *data, size_t len, uint64_t value, std::string &error);
    void serve(int queue_ready);
    void release();

  public:
    std::string node; // of the block device, once started
    unsigned major = 0, minor = 0;

    // Makes the device and publishes it. `answer` is called from one other thread.
    // `made` gets the device's number before anybody can see it.
    Device(const Limits &limits, std::function<int(const Request &)> answer, const std::function<void(int)> &made);
    // Lets the kernel write what it still holds for the device, then takes it away.
    // Afterwards `answer` is not called any more. Throws when that did not work.
    void stop();
    ~Device();
    // Becomes readable when the queue ended by itself.
    int ended_fd() const { return ended[0]; }
};
// Takes away a device whose server is gone.
void remove(int id);
// Those that an earlier wintool left behind when it was killed with its guard.
void remove_orphans();
} // namespace wt_ublk

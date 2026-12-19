#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <vector>
struct Reader {
    uint64_t size{};
    virtual ~Reader() = default;
    virtual void read(uint64_t offset, void *buf, size_t n) = 0;
};
struct Source {
    int fd = -1;
    std::string kind, member;
    std::unique_ptr<Reader> image;
    explicit Source(const std::string &path);
    Source(int parent_fd, uint64_t offset, uint64_t length);
    explicit Source(std::unique_ptr<Reader> custom);
    ~Source();
    Source(const Source &) = delete;
};

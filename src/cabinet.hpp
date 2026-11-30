#pragma once
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

// A view over a caller-owned fd or buffer. Member names are labels, never filesystem paths.
class Cabinet {
    struct Impl;
    std::unique_ptr<Impl> impl;

  public:
    using Sink = std::function<void(std::span<const uint8_t>)>;
    explicit Cabinet(int fd);
    Cabinet(int fd, uint64_t offset, uint64_t length);
    explicit Cabinet(std::span<const uint8_t> data);
    ~Cabinet();
    size_t count() const;
    const char *name(size_t i) const;
    uint32_t length(size_t i) const;
    void stream(size_t i, const Sink &sink);
    std::vector<uint8_t> member(const std::string &name, size_t limit);
};

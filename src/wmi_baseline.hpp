#pragma once
#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

// A witness from the independent, locked canonical UUP image. Never
// initialize it from the mutable target of the same servicing operation.
class WmiBaseline {
  public:
    using Read = std::function<std::vector<uint8_t>(const std::string &, size_t)>;
    explicit WmiBaseline(Read canonical) : source(std::move(canonical)) {}
    void preload(const std::string &path, std::span<const uint8_t> bytes) {
        originals.try_emplace(path, digest(bytes));
    }
    void prove(const std::string &leaf, std::span<const uint8_t> signed_source, const Read &target);
    // The servicing transaction rewrote a repository file (a MOF compilation):
    // the reopened image must hold these bytes instead of the canonical ones.
    void committed(const std::string &leaf, std::span<const uint8_t> after);
    void verify_reopened(const Read &target);
    size_t retained() const {
        return retained_sources.size();
    }

  private:
    struct Digest {
        size_t size;
        std::array<uint8_t, 32> hash;
        bool operator==(const Digest &) const = default;
    };
    Read source;
    std::map<std::string, Digest> originals, written;
    std::set<std::string> retained_sources;
    static Digest digest(std::span<const uint8_t>);
    const Digest &original(const std::string &path, size_t limit);
    void verify_store(const Read &target, bool reopened = false);
};

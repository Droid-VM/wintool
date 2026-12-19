#pragma once
#include "spill_store.hpp"
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

// The CBS metadata container of a MumX v2 cumulative update (26100/26200
// 9974 and later). <update>.mumx.esd holds collection.mumx, a "MUMX" v2 file
// of LZ77 (MS-XCA) compressed sections: a shared string pool, element trees
// that rebuild each .mum, and DER fragment trees that rebuild each .cat. Every
// member is checked against the SHA-256 and size the container stores for it.
// Most packages of such an update have no catalog of their own; update.cat
// (the rollup's catalog) lists their .mum.
class MumxCollection {
    struct Impl;
    std::unique_ptr<Impl> impl;

  public:
    explicit MumxCollection(std::vector<uint8_t> collection);
    explicit MumxCollection(wt_spill::SpillFile collection);
    explicit MumxCollection(std::shared_ptr<const wt_spill::SpillBlob> collection);
    ~MumxCollection();
    // .mum and .cat members, case-insensitive.
    bool contains(const std::string &name) const;
    // The container's spelling of a member name, or "" when it is absent.
    std::string spelled(const std::string &name) const;
    std::vector<uint8_t> read(const std::string &name, size_t limit) const;
    // Lowercase member names with this (lowercase) suffix.
    std::vector<std::string> names(const std::string &suffix) const;
};

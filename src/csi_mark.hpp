#pragma once
#include "hive_edit.hpp"
#include <optional>

struct CbsSourceMark {
    std::string package, update, separator;
    // A second string of the data only: "8" or "9" for a component update of a
    // .NET Framework rollup, empty otherwise.
    std::string detail;
    std::string key() const;
    HiveValue data() const;
    // Only accept a plain CBS staged-source mark whose name AND binary
    // contents regenerate from a versioned package and declared update.
    static std::optional<CbsSourceMark> parse(const std::string &key, const HiveValue &value);
};

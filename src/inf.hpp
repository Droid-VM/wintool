#pragma once
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <vector>

// A Windows setup INF, as SetupAPI reads it: UTF-16LE or UTF-8/ASCII text,
// [Section]s of lines, ';' comments outside quotes, '\' line continuation,
// "key = field, field" or "field, field" lines with quoted fields ("" is a
// quote). Section and string names compare case-insensitively. %KEY%
// references are kept as written; expand() substitutes them.
struct InfLine {
    std::string key;                 // empty for a line without '='
    std::vector<std::string> fields; // trimmed, quotes removed
    bool has_key = false;
    std::vector<bool> quoted;        // per field: written in quotes
};

class Inf {
  public:
    explicit Inf(std::span<const uint8_t> bytes);
    // The lines of a section (all of its occurrences, in order), or nullptr.
    const std::vector<InfLine> *section(const std::string &name) const;
    bool has_section(const std::string &name) const { return section(name) != nullptr; }
    // The first value of `key` in `section`, as written (not expanded), or "".
    std::string value(const std::string &section, const std::string &key) const;
    // [Strings] lookup (case-insensitive); throws for an undefined key.
    std::string string(const std::string &key) const;
    bool has_string(const std::string &key) const;
    // Substitute every %KEY% from [Strings]; "%%" is a literal '%'.
    std::string expand(const std::string &text) const;
    // Section names in file order (as first written).
    const std::vector<std::string> &section_names() const { return order; }

  private:
    std::map<std::string, std::vector<InfLine>> sections; // folded name
    std::vector<std::string> order;
    std::map<std::string, std::string> strings; // folded key -> value
};

std::string inf_fold(std::string s);

#pragma once
#include <cstdint>
#include <memory>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

struct HiveValue {
    uint32_t type{};
    std::vector<uint8_t> bytes;
    bool operator==(const HiveValue &) const = default;
};
class HiveEdit {
    struct Impl;
    std::unique_ptr<Impl> impl;

  public:
    explicit HiveEdit(std::span<const uint8_t> clean_image);
    ~HiveEdit();
    bool has_key(const std::string &path) const;
    void require_disable_recurse(const std::string &path);
    void carry_driver_config(const std::string &old_repository, const std::string &new_repository,
                             const std::string &configuration);
    std::vector<std::string> children(const std::string &path, const std::string &with_value = {}) const;
    std::vector<std::string> values(const std::string &path) const;
    std::optional<HiveValue> read(const std::string &path, const std::string &name) const;
    std::vector<uint8_t> security(const std::string &path) const;
    void set_security(const std::string &path, std::span<const uint8_t> security);
    void ensure(const std::string &path);
    void set(const std::string &path, const std::string &name, const HiveValue &value);
    void retire_publisher_leaf(const std::string &guid,
                               const std::map<std::string, HiveValue> &expected);
    // Transfer the existing component-family index without rewriting all of
    // its immutable descendants. Only a one-child, value-free sibling is valid.
    void move_version_index(const std::string &old_name, const std::string &new_name);
    void move_wcm_schema(const std::string &old_key, const std::string &new_key);
    size_t changed() const;
    // Reopen the serialized hive and check every requested key and typed value.
    std::vector<uint8_t> finish() const;
};
std::vector<uint8_t> reg_utf16(const std::string &s);
HiveValue reg_dword(uint32_t n);
std::string reg_text(const HiveValue &value);
HiveValue reg_string(const std::string &s);

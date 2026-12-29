#pragma once
#include "spill_store.hpp"
#include <cstdint>
#include <memory>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

struct HiveValue {
    uint32_t type{};
    std::vector<uint8_t> bytes;
    bool operator==(const HiveValue &) const = default;
};
// TimeZoneInformation's StandardStart and DaylightStart are kernel TIME_FIELDS
// (Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday), while a
// zone's TZI holds SYSTEMTIMEs (Year, Month, DayOfWeek, Day, ...): Pacific's
// 2007 rule 0000 0b00 0000 0100 0200 is active as 0000 0b00 0100 0200 ... 0000.
inline HiveValue time_fields(std::span<const uint8_t> tzi, size_t at) {
    std::vector<uint8_t> out(tzi.begin() + at, tzi.begin() + at + 4);
    out.insert(out.end(), tzi.begin() + at + 6, tzi.begin() + at + 16);
    out.insert(out.end(), tzi.begin() + at + 4, tzi.begin() + at + 6);
    return {3, std::move(out)};
}
class HiveEdit {
    struct Impl;
    std::unique_ptr<Impl> impl;
    explicit HiveEdit(std::unique_ptr<Impl> copy);

  public:
    // The path of the hive's root key, which can hold values as any other
    // (reg add HKLM\SOFTWARE /v NAME). An empty path stays an error: it is a
    // key somebody failed to name.
    static constexpr const char *root = "\\";
    explicit HiveEdit(std::span<const uint8_t> clean_image);
    explicit HiveEdit(const wt_spill::SpillBlob &clean_blob);
    explicit HiveEdit(void *owned_malloc_buf, size_t len);
    // A deep copy of this open hive, outside a registry transaction: a savepoint
    // the caller keeps while it changes this one.
    std::unique_ptr<HiveEdit> clone() const;
    ~HiveEdit();
    bool has_key(const std::string &path) const;
    // A key declared with perUserVirtualization="DisableRecurse" gets the
    // policy (DONT_VIRTUALIZE | RECURSE), keeping DONT_SILENT_FAIL.
    void apply_disable_recurse(const std::string &path);
    // The existing key must not be virtualized (REG_KEY_DONT_VIRTUALIZE).
    void require_disable_virtualization(const std::string &path);
    void carry_driver_config(const std::string &old_repository, const std::string &new_repository,
                             const std::string &configuration,
                             const std::set<std::string> &rewritten = {},
                             const std::set<std::string> &skipped = {});
    std::vector<std::string> children(const std::string &path, const std::string &with_value = {}) const;
    std::vector<std::string> children_with_dword_mask(const std::string &path, const std::string &value_prefix,
                                                      uint32_t mask) const;
    std::vector<std::string> values(const std::string &path) const;
    // Every child key with the names of its values that start with `prefix`, in
    // one pass (a component store has 40,000 children to look at).
    std::vector<std::pair<std::string, std::vector<std::string>>>
    child_values(const std::string &path, const std::string &prefix) const;
    std::optional<HiveValue> read(const std::string &path, const std::string &name) const;
    std::vector<uint8_t> security(const std::string &path) const;
    void set_security(const std::string &path, std::span<const uint8_t> security);
    void ensure(const std::string &path);
    void set(const std::string &path, const std::string &name, const HiveValue &value);
    // A value this transaction may already have written, grown again (a shared
    // service list another component appended to earlier).
    void replace(const std::string &path, const std::string &name, const HiveValue &value);
    void retire_publisher_leaf(const std::string &guid,
                               const std::map<std::string, HiveValue> &expected);
    // Delete a superseded leaf key whose (lowercase) value names are exactly `names`.
    void retire_versioned_key(const std::string &path, const std::set<std::string> &names);
    // WINEVT updates: a publisher's generated channel reference table, and a channel
    // key the given publisher owns.
    void retire_channel_references(const std::string &guid);
    void retire_event_channel(const std::string &name, const std::string &owner);
    // A service's TriggerInfo table, rewritten when its trigger list changes.
    void retire_service_triggers(const std::string &path);
    // A compiled WCM schema key the recompiled declaration no longer has (a
    // removed complex type member); it must have no subkeys.
    void retire_schema_key(const std::string &path);
    // Transfer the existing component-family index without rewriting all of
    // its immutable descendants. Only a one-child, value-free sibling is valid.
    void move_version_index(const std::string &old_name, const std::string &new_name);
    void move_wcm_schema(const std::string &old_key, const std::string &new_key);
    // Delete DriverDatabase\DriverPackages\<repository> of a package that a
    // newer package of the same INF and architecture replaced.
    void retire_driver_package(const std::string &repository);
    // Delete a value a driver package declared as a PnP resource that no
    // installed device owns; an emptied leaf key goes with it. Returns whether
    // anything was removed.
    // keep_empty_key: a key that loses its last value stays (its declaration remains).
    bool retire_value(const std::string &path, const std::string &name, bool keep_empty_key = false);
    // Delete a shared list that lost its last item, one this transaction may
    // already have shortened with replace(); its key stays.
    void retire_list(const std::string &path, const std::string &name);
    // Delete a key and everything under it (image remove-driver).
    void delete_tree(const std::string &path);
    // The same for keys that this transaction may itself have written.
    void retire_tree(const std::string &path);
    // The same for any key but the root, a top-level one too (image reg-delete-key).
    void delete_key_tree(const std::string &path);
    // Delete a key that has neither values nor subkeys; returns whether it did.
    bool delete_empty_key(const std::string &path);
    size_t changed() const;
    size_t total_changed() const;
    size_t raw_size() const;
    // Direct read-only view into hivex's committed raw image (zero copy, valid until next mutation or destroy).
    std::span<const uint8_t> commit_raw_span() const;
    // Commit, compress into an LZ4 SpillBlob while releasing consumed interior pages, and close hivex.
    std::shared_ptr<const wt_spill::SpillBlob> commit_and_detach_to_blob();
    // Reopen the serialized hive and check every requested key and typed value.
    std::vector<uint8_t> finish() const;
    std::shared_ptr<const wt_spill::SpillBlob> finish_to_blob(bool verify = true) const;
    // Live use across transactions (install_checkpoint keeps one HiveEdit per
    // hive open): begin_transaction() starts a new set of requested keys and
    // values, verify_open() checks them on the open hive at commit, and
    // end_transaction() closes the transaction.
    void begin_transaction();
    void end_transaction();
    void verify_open() const;
};
// Values of more than 16344 bytes in one cell, which Windows deletes when it
// loads the hive (wintool before 2026-12-25 wrote them so). compact_hive()
// splits them; nothing is lost while Windows has not loaded the hive.
struct UnsplitValue {
    std::string key, name;
    uint32_t size;
};
std::vector<UnsplitValue> unsplit_big_values(std::span<const uint8_t> image);
// Every staged mark (s!CBS_...) of a deployment in a COMPONENTS hive has an
// identical payload mark (p!CBS_...) in Microsoft's stores. Adds the ones
// earlier wintool versions left out; returns how many.
size_t add_payload_marks(HiveEdit &components);
// The same hive with only the cells reachable from its root (hivex never reuses
// freed cells).
std::vector<uint8_t> compact_hive(std::span<const uint8_t> image);
std::shared_ptr<const wt_spill::SpillBlob> compact_hive_to_blob(std::span<const uint8_t> image);
std::shared_ptr<const wt_spill::SpillBlob> compact_hive_blob(const wt_spill::SpillBlob &blob);
std::shared_ptr<const wt_spill::SpillBlob> compact_hive_blob_streaming(const wt_spill::SpillBlob &blob);
std::vector<uint8_t> reg_utf16(const std::string &s);
HiveValue reg_dword(uint32_t n);
std::string reg_text(const HiveValue &value);
HiveValue reg_string(const std::string &s);
// Read SYSTEM\Select\Current as a full 4-byte little-endian REG_DWORD in 1..999.
// Returns std::nullopt when missing, malformed, or outside 1..999.
std::optional<std::string> try_current_control_set(const HiveEdit &system);
// Same as try_current_control_set(), throwing std::runtime_error if missing or invalid.
std::string current_control_set(const HiveEdit &system);

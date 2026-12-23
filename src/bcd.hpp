#pragma once
#include "disk.hpp"
#include <json/json.h>
#include <optional>
#include <string>
#include <vector>
using Bytes = std::vector<uint8_t>;
Bytes make_bcd(const Bytes &source, const Layout &layout, const std::string &description);
Json::Value verify_bcd(const Bytes &, const Layout &);
// Enumerated BCD element lookup helpers (used by both bcd_command and unit tests).
std::optional<uint64_t> bcd_enum_value(uint32_t id, const std::string &name);
std::optional<std::string> bcd_enum_name(uint32_t id, uint64_t value);
// The identifiers a BCD partition device names (disk GPT GUID, partition GUIDs).
struct BcdDiskIds {
    std::array<uint8_t, 16> disk_id{}, esp_id{}, os_id{};
};
// main.cpp: one ESP file of a disk image (reading: raw or QCOW2; writing: raw).
Bytes read_esp_file(const std::string &disk, const std::string &path, BcdDiskIds *ids = nullptr);
void write_esp_file(const std::string &disk, const std::string &path, const Bytes &data);
Json::Value rebuild_esp_bcd(const std::string &disk, const std::string &description);
// `wintool bcd ...`: bcdedit-style editing of a BCD hive file or a disk's ESP store.
int bcd_command(int argc, char **argv);

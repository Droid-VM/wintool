#pragma once
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// AppX/MSIX helpers for offline provisioning (DISM /Add-ProvisionedAppxPackage).

// The 13-character publisher id of a package identity's Publisher: the first
// 8 bytes of SHA-256 over its UTF-16LE text, as 13 groups of 5 bits (the last
// padded with a zero bit) in Crockford base32, lowercase.
std::string appx_publisher_id(std::string_view publisher);
// A package family's capability SID that DISM grants on its WindowsApps
// folders: S-1-15-3- and the first 28 bytes of SHA-256 over the lowercase
// family name in UTF-16LE as 7 little-endian RIDs (checked against Terminal and
// Notepad on 26200.8037).
std::string appx_capability_sid(std::string_view family);
// The conditional ACE application data (WIN://SYSAPPID Contains "<family>"),
// padded to a multiple of 4 bytes, as DISM writes it.
std::vector<uint8_t> appx_sysappid_condition(std::string_view family);
// A WindowsApps folder or file descriptor for `family`, made from one of an
// existing package of `template_family`: its callback ACE condition and its
// capability SID are replaced and the family's three ACEs (callback, Users
// read, capability) put first in DISM's order (folder: callback, Users,
// capability; below it: callback, capability, Users); flags, owner, group and
// the other ACEs are kept and SACL control bits dropped. Throws when the
// template lacks them.
std::vector<uint8_t> appx_family_security(std::span<const uint8_t> tmpl, std::string_view template_family,
                                          std::string_view family);
// An AppxBlockMap.xml: file path ('\' kept as in the map) to its size and the
// SHA-256 of each 64 KiB block.
struct AppxBlockMapFile {
    uint64_t size = 0;
    std::vector<std::vector<uint8_t>> blocks;
};
std::map<std::string, AppxBlockMapFile> appx_block_map(std::span<const uint8_t> xml);
// Whether `data` has exactly the block hashes of `file`.
bool appx_blocks_match(const AppxBlockMapFile &file, std::span<const uint8_t> data);

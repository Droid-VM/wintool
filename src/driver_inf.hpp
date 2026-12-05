#pragma once
#include <cstdint>
#include <span>
#include <string>
#include <vector>

// The [Version] facts of a driver INF that the driver store records for a
// package (DriverDatabase\DriverPackages\<repository>).
struct DriverInfVersion {
    std::string class_guid; // as written, "{XXXXXXXX-...}"
    uint16_t date_month = 0, date_day = 0, date_year = 0;
    uint16_t version[4] = {}; // major, minor, build, revision
};

// Parse [Version] of an ASCII or UTF-16LE (BOM) INF. Throws on a missing,
// duplicated or malformed ClassGUID or DriverVer.
DriverInfVersion driver_inf_version(std::span<const uint8_t> inf);

// The 48-byte DriverPackages "Version" value:
// FFFF, PROCESSOR_ARCHITECTURE (u16), 4 zero bytes, the class GUID,
// the DriverVer date as a FILETIME (UTC midnight), the DriverVer version as a
// little-endian u64 (major<<48 | minor<<32 | build<<16 | revision), 8 zero bytes.
std::vector<uint8_t> driver_package_version(const DriverInfVersion &inf, uint16_t processor_architecture);

// PROCESSOR_ARCHITECTURE for a CSI processorArchitecture name ("arm64" 12,
// "amd64" 9, "x86" 0). Throws for any other name.
uint16_t driver_processor_architecture(const std::string &csi_arch);

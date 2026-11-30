#pragma once
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <vector>
#include <array>
#include <functional>

// Query class definitions by their namespace and name in an existing Win7+
// offline WMI repository. All buffers are read-only; no WMI service is used.
using WmiBytes = std::vector<uint8_t>;
enum class WmiFile { index, objects };
using WmiPage = std::array<uint8_t, 8192>;
using WmiPageReader = std::function<WmiPage(WmiFile, uint32_t physical, uint32_t minimum_pages)>;
std::map<std::string, WmiBytes> read_wmi_classes(const std::vector<WmiBytes> &mappings,
                                                 const WmiPageReader &read,
                                                 const std::string &name_space,
                                                 const std::vector<std::string> &names);
WmiPageReader wmi_buffer_reader(std::span<const uint8_t> index, std::span<const uint8_t> objects);
std::map<std::string, WmiBytes> read_wmi_classes(const std::vector<WmiBytes> &mappings,
                                                 std::span<const uint8_t> index,
                                                 std::span<const uint8_t> objects,
                                                 const std::string &name_space,
                                                 const std::vector<std::string> &names);
// Enumerate active instances of one class, keyed by their repository identity digest.
std::map<std::string, WmiBytes> read_wmi_instances(const std::vector<WmiBytes> &mappings,
                                                   const WmiPageReader &read,
                                                   const std::string &name_space,
                                                   const std::string &class_name);

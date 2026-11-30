#pragma once
#include "hive_edit.hpp"
#include <map>
#include <span>
#include <string>
#include <utility>
#include <vector>

// Values exposed by the Include/Needs-only media installation section of
// ks.inf. No SetupAPI command or registry operation is executed.
using MediaInfValues = std::map<std::pair<std::string, std::string>, HiveValue>;
struct MediaInfContract {
    MediaInfValues values;
    std::map<std::string, std::string> device_notifications;
};
MediaInfContract media_inf_declarations(std::span<const uint8_t> inf);
// Resolve consumer names from a real PnP resource through their active
// driver repositories and registered Include/Needs configurations.
std::vector<std::string> media_inf_consumers(const HiveEdit &drivers, const HiveValue &owners,
                                             const std::string &library,
                                             const MediaInfContract &contract);

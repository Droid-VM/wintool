#pragma once
#include "uup.hpp"
#include <ctime>
#include <functional>
#include <map>
#include <span>

namespace uup_api {
// The service endpoint is configured locally, never taken from a downloaded catalog.
std::string endpoint();
// Resolve the most recently catalogued revision for this build selector.
Json::Value select_build(const std::string &architecture, const std::string &catalog_build);
Json::Value browse(const std::vector<std::string> &args);
// Return one immutable revision, ready to fingerprint and publish.
Json::Value plan(const std::vector<std::string> &args, UupProgress progress);
struct DeliveryLink {
    std::string url;
    std::time_t expires = 0;
};
using Locations = std::map<std::string, DeliveryLink>;
// Told about once a second how long the answer has been awaited and which attempt this is; false gives up.
using Waiting = std::function<bool(unsigned seconds, unsigned attempt)>;
Locations resolve(const Json::Value &revision, std::span<const std::string> ids, const Waiting &waiting = {});
} // namespace uup_api

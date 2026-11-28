#pragma once
#include <json/json.h>
#include <span>

// Descriptors point to the already SHA-256-verified cache objects; the first is the metadata WIM.
Json::Value inspect_uup_image(std::span<const int> fds, unsigned index);

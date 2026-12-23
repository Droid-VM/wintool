// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "json/json.h"
#include <string>
#include <vector>

// `wintool image tweak-presets`, `image get-tweaks DISK`, and `image set-tweaks DISK ID=on|off ...`.
Json::Value image_tweak_presets(const std::vector<std::string> &args);
Json::Value image_get_tweaks(const std::vector<std::string> &args);
Json::Value image_set_tweaks(const std::vector<std::string> &args);

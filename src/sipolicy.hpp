// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "json/json.h"
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// Disk ESP/NTFS file helpers implemented in main.cpp (using TargetScope).
std::optional<std::vector<uint8_t>> read_esp_file_opt(const std::string &disk, const std::string &path);
bool remove_esp_file(const std::string &disk, const std::string &path);
std::optional<std::vector<uint8_t>> read_ntfs_file_opt(const std::string &disk, const std::string &path);
void write_ntfs_file(const std::string &disk, const std::string &path, const std::vector<uint8_t> &data);
bool remove_ntfs_file(const std::string &disk, const std::string &path);

// `wintool image sipolicy-status DISK`
Json::Value image_sipolicy_status(const std::vector<std::string> &args);
// `wintool image deploy-sipolicy DISK --policy FILE --ssde-dir DIR [--keep-testsigning] [--no-product-policy]`
Json::Value image_deploy_sipolicy(const std::vector<std::string> &args);
// `wintool image remove-sipolicy DISK [--no-testsigning]`
Json::Value image_remove_sipolicy(const std::vector<std::string> &args);

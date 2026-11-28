#pragma once
#include <json/json.h>
#include <cstdint>
#include <string>
#include <vector>

using UupProgress = void (*)(const char *, uint64_t, uint64_t);
Json::Value run_uup(const std::vector<std::string> &args, UupProgress progress);

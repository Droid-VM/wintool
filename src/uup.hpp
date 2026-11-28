#pragma once
#include <json/json.h>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

struct UupHttpOptInRequired : std::runtime_error {
    using std::runtime_error::runtime_error;
};

using UupProgress = void (*)(const char *, uint64_t, uint64_t);
Json::Value run_uup(const std::vector<std::string> &args, UupProgress progress);

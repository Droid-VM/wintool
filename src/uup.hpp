#pragma once
#include <json/json.h>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

struct UupHttpOptInRequired : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct UupBuildError : std::runtime_error {
    const char *code;
    UupBuildError(const char *c, const std::string &message) : std::runtime_error(message), code(c) {}
};

using UupProgress = void (*)(const char *, uint64_t, uint64_t);
using UupProgressJson = void (*)(const Json::Value &);
void set_uup_progress_json(UupProgressJson fn);
Json::Value run_uup(const std::vector<std::string> &args, UupProgress progress);
// `wintool image ACTION DISK ...` (see run_image in uup.cpp).
Json::Value run_image(const std::vector<std::string> &args, UupProgress progress = nullptr);

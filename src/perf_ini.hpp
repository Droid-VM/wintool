#pragma once
#include "hive_edit.hpp"
#include <map>
#include <span>
#include <utility>
#include <functional>

struct ClassicCounters {
    std::string service, header;
    std::map<std::string, std::map<uint32_t, std::pair<std::string, std::string>>> localized;
};
ClassicCounters parse_classic_counters(std::span<const uint8_t> ini, std::span<const uint8_t> header);
void verify_classic_counter_text(std::span<const uint8_t> table,
                                 const std::map<uint32_t, std::string> &expected);
void verify_classic_registration(
    const ClassicCounters &, const std::string &ini_name, const HiveEdit &system,
    const HiveEdit &software, const std::string &control,
    const std::function<std::vector<uint8_t>(const std::string &)> &read_table);

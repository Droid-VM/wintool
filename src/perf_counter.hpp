#pragma once
#include "hive_edit.hpp"
#include <libxml/tree.h>
#include <string>
#include <vector>
#include <map>

struct PerfSet {
    std::string guid, name, declaration;
    uint32_t name_id{}, description_id{}, instance_type{};
    std::vector<uint8_t> block;
};
struct PerfProvider {
    std::string guid, module, declaration, header, name;
    std::vector<PerfSet> sets;
    bool user_mode = false, unnamed_callback = false, exact_texts = true;
    std::map<uint32_t, std::string> resource_texts;
};
struct PerfExpansion {
    PerfProvider before, after; // before.guid is empty for a provider new to the image
};
bool read_perf_providers(xmlNode *counters, std::vector<PerfProvider> &out);
void verify_perf_provider(const HiveEdit &software, const PerfProvider &provider, bool live);
void check_perf_expansion(const PerfProvider &before, const PerfProvider &after);
void register_perf_expansions(HiveEdit &software, const HiveEdit &system, const std::string &control,
                              const std::vector<PerfExpansion> &changes);

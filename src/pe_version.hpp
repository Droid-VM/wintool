#pragma once
#include <cstdint>
#include <span>
#include <map>
#include <set>
#include <string>
#include <vector>

// Extract the WCP version key from its verified PE resource, not from a
// filename or the host clock. All translations must describe the same stack.
std::string stack_engine_version(std::span<const uint8_t> file, const std::string &expected);

struct CompiledChannel {
    uint32_t id;
    bool imported;
    bool operator==(const CompiledChannel &) const = default;
};
using EventTemplateIndex = std::map<std::pair<uint32_t,uint32_t>,std::set<std::string>>;
EventTemplateIndex event_template_index(std::span<const uint8_t> file);
// Whether the module carries a compiled WEVT_TEMPLATE resource at all.
bool has_event_template(std::span<const uint8_t> file);
// Whether the module has RT_STRING resources (a MUI-only module, bthserv.dll, has none).
bool has_string_table(std::span<const uint8_t> file);
struct EventMessageBindings {
    std::map<uint32_t, std::map<std::string, uint32_t>> sites;
    std::map<std::pair<uint32_t, uint32_t>, std::vector<uint8_t>> embedded;
    bool operator==(const EventMessageBindings &) const = default;
};
EventMessageBindings pe_event_message_bindings(std::span<const uint8_t> file, const std::string &guid,
                                               const std::set<std::string> &sites);
std::map<std::string, CompiledChannel> pe_event_channels(std::span<const uint8_t> file,
                                                         const std::string &guid,
                                                         bool require_message = false,
                                                         bool allow_empty_channels = false);
void verify_event_ids(std::span<const uint8_t> file, uint32_t lcid, const std::set<uint32_t> &ids);
void verify_event_texts(std::span<const uint8_t> file, uint32_t lcid,
                        const std::map<uint32_t, std::string> &texts);
void verify_native_arm64_dll(std::span<const uint8_t> file);
void verify_native_arm64_executable(std::span<const uint8_t> file);
void verify_setup_exports(std::span<const uint8_t> file, const std::set<std::string> &names,
                          bool wow_x86 = false);
// The English name of the product that \Windows\Branding\Basebrd\basebrd.dll gives to a
// PRODUCT_* number ("Windows 11 Pro" to 48), in whatever language that Windows is. Empty
// when the file does not name it.
std::string pe_brand_name(std::span<const uint8_t> file, uint32_t product);
// The RT_STRING entries of one language, by string id (empty when the file has none).
std::map<uint32_t, std::string> pe_string_table(std::span<const uint8_t> file, uint32_t lcid);
void verify_perf_strings(std::span<const uint8_t> file, uint32_t lcid,
                         const std::map<uint32_t, std::string> &texts, bool compare_text);

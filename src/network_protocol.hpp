#pragma once
#include "hive_edit.hpp"
#include <libxml/tree.h>
#include <optional>
#include <string>
#include <vector>

struct NetworkProtocol {
    enum class Kind { protocol, client, service } kind = Kind::protocol;
    bool has_characteristics = false;
    std::string identifier, bind_name, display, description, module, service, inf, section, notify_guid;
    std::vector<std::string> lower, upper;
    uint32_t characteristics{};
    std::optional<uint32_t> notify_mask;
    bool hidden = false, no_boot = false, boot_network = false, skip_linkage = false;
};
// Existing protocol instances keep their target-specific GUID, interface
// bindings and order. These routines do not synthesize a new network adapter.
std::optional<std::vector<NetworkProtocol>> read_network_protocols(xmlNode *group);
void verify_network_protocols(const HiveEdit &system, const HiveEdit &drivers,
                              const std::string &control, const std::vector<NetworkProtocol> &protocols);

struct NetworkFilter {
    std::string guid, identifier, filter_class, display, description, module, service, inf, section;
    std::vector<std::string> bottom, lower;
    uint32_t characteristics{};
    bool mux = false, critical = false;
    // The mandatory, hidden, non-removable, unbind-on-attach form (wfplwfs);
    // false for an optional visible filter (ms_pacer: Kernel\Optional = 1).
    bool mandatory = true;
    // The component ships the INF itself (else a DriverStore package owns it:
    // netpacer.inf for ms_pacer).
    bool inf_owned = true;
};
std::optional<std::vector<NetworkFilter>> read_network_filters(xmlNode *group);
void verify_network_provider_order(const HiveEdit &system, const std::string &control,
                                   const std::string &provider);
void verify_network_filters(const HiveEdit &system, const HiveEdit &drivers, const std::string &control,
                            const std::vector<NetworkFilter> &filters);

#pragma once
#include "hive_edit.hpp"
#include <libxml/tree.h>
#include <array>
#include <map>

struct TransportProtocol {
    std::string name;
    uint32_t family{}, socket{}, protocol{}, offset{}, bytes{}, low{}, high{}, version{},
        service_flags{}, provider_flags{};
};
struct WinsockTransport {
    std::string service, helper;
    std::array<uint8_t, 16> guid{};
    uint32_t low{}, high{};
    std::vector<std::array<uint32_t, 3>> mapping;
    std::vector<TransportProtocol> protocols;
};
struct WinsockNamespace {
    std::string library, display;
    std::array<uint8_t, 16> id{};
    uint32_t space{}, version{};
};
struct WinsockApp {
    std::string executable;
    uint32_t mask{};
};
std::optional<WinsockNamespace> winsock_namespace(xmlNode *installer);
std::optional<WinsockApp> winsock_app(xmlNode *installer);
void verify_namespace(const HiveEdit &system, const std::string &control, const WinsockNamespace &,
                      bool live);
void verify_app_categories(const HiveEdit &system, const std::string &control,
                           const std::string &system32, const WinsockApp &, bool live);
// Catalog IDs and enumeration order belong to the target's existing providers.
std::optional<WinsockTransport> winsock_transport(xmlNode *installer);
void verify_winsock(const HiveEdit &system, const std::string &control, const WinsockTransport &,
                    bool live);

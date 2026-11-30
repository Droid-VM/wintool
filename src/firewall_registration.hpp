#pragma once
#include "hive_edit.hpp"
#include <libxml/tree.h>
#include <map>

// Servicing an already installed component retains its firewall rules and
// HTTP reservations. It must never open a port to make a check succeed.
struct FirewallRegistration {
    std::map<std::string, std::string> rules;
    std::string authenticated_execute_url;
    bool operator==(const FirewallRegistration &) const = default;
};
bool read_firewall_rule(xmlNode *rule, FirewallRegistration &out);
bool read_http_reservation(xmlNode *group, FirewallRegistration &out);
void verify_firewall_registration(const HiveEdit &system, const std::string &control,
                                  const FirewallRegistration &registration);

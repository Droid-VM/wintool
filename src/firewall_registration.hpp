#pragma once
#include "hive_edit.hpp"
#include <libxml/tree.h>
#include <map>

// Servicing an already installed component retains its firewall rules and
// HTTP reservations. It must never open a port to make a check succeed.
struct FirewallRegistration {
    std::map<std::string, std::string> rules;
    std::string authenticated_execute_url;
    std::map<std::string, std::string> names; // lowercase internalName -> as declared
    // The declared spelling of a name is not part of the registration.
    bool operator==(const FirewallRegistration &o) const {
        return rules == o.rules && authenticated_execute_url == o.authenticated_execute_url;
    }
};
bool read_firewall_rule(xmlNode *rule, FirewallRegistration &out);
bool read_http_reservation(xmlNode *group, FirewallRegistration &out);
void verify_firewall_registration(const HiveEdit &system, const std::string &control,
                                  const FirewallRegistration &registration);
// A Feature on Demand added by DISM /Add-Package (OpenSSH-Server: OpenSSH-Server-In-TCP,
// port 22 on the Private profile) registers its new component's rules as declared,
// enabled or not, in the policy and in the defaults "restore defaults" copies back.
// A rule already registered must be identical.
void register_declared_firewall_rules(HiveEdit &system, const std::string &control,
                                      const FirewallRegistration &registration);
// Rules a component update adds or drops disabled; every other predecessor rule must be kept as is.
void update_disabled_firewall_rules(HiveEdit &system, const std::string &control, const FirewallRegistration &prior,
                                    const FirewallRegistration &updated);

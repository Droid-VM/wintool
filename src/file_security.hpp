#pragma once
#include <cstdint>
#include <string_view>
#include <span>
#include <vector>

// Build a self-relative Windows file descriptor. Unsupported or ambiguous
// rights, conditional ACEs and domain-relative SIDs are never approximated.
std::vector<uint8_t> borrowed_directory_security_descriptor(std::string_view sddl);
std::vector<uint8_t> existing_directory_security_descriptor(std::string_view sddl,
                                                            std::span<const uint8_t> previous);
std::vector<uint8_t> file_security_descriptor(std::string_view sddl);
std::vector<uint8_t> service_security_descriptor(std::string_view sddl,
                                                 std::span<const uint8_t> previous = {});
std::vector<uint8_t> registry_security_descriptor(std::string_view sddl,
                                                  std::span<const uint8_t> inherited);
bool same_file_security(std::span<const uint8_t> a, std::span<const uint8_t> b);
bool matches_protected_registry_dacl(std::string_view sddl, std::span<const uint8_t> actual);
bool matches_existing_local_admin_dacl(std::string_view declaration, std::span<const uint8_t> actual);
bool matches_task_dacl(std::string_view sddl, std::span<const uint8_t> descriptor,
                       std::span<const uint8_t> parent = {});

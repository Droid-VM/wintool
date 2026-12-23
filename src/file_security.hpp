#pragma once
#include <cstdint>
#include <string>
#include <string_view>
#include <span>
#include <vector>

// Build a self-relative Windows file descriptor. Unsupported or ambiguous
// rights, conditional ACEs and domain-relative SIDs are never approximated.
std::vector<uint8_t> borrowed_directory_security_descriptor(std::string_view sddl);
std::vector<uint8_t> new_directory_security_descriptor(std::string_view sddl, std::span<const uint8_t> parent);
// A new file or directory under `parent` with only inherited ACEs, owned by BA
// unless another owner is named (Setup creates \Windows\Panther as SY)
// (group SY): what offline DISM gives a driver store package and its files.
std::vector<uint8_t> inherited_security_descriptor(std::span<const uint8_t> parent, bool directory,
                                                  std::string_view owner_sid = "BA");
// DEVPKEY_Device_Security from an INF "HKR,,Security" SDDL: a DACL with the
// generic rights kept, no owner or group.
std::vector<uint8_t> device_security_descriptor(std::string_view sddl);
std::vector<uint8_t> existing_directory_security_descriptor(std::string_view sddl,
                                                            std::span<const uint8_t> previous);
std::vector<uint8_t> file_security_descriptor(std::string_view sddl);
// A component file projected into `parent`: an unprotected DACL also gets
// what that directory propagates to files (a protected one is unchanged).
std::vector<uint8_t> inherited_file_security_descriptor(std::string_view sddl,
                                                        std::span<const uint8_t> parent);
std::vector<uint8_t> service_security_descriptor(std::string_view sddl,
                                                 std::span<const uint8_t> previous = {});
// `inherited`: the key's current descriptor. For a key this transaction
// creates, `new_key_parent` is its parent's descriptor: an unprotected DACL
// then gets what the parent propagates instead of the key's borrowed cell.
// `split_generic`: store a generic container ACE as concrete rights plus an
// inherit-only generic half (through 26200); 28000 keeps it whole.
std::vector<uint8_t> registry_security_descriptor(std::string_view sddl,
                                                  std::span<const uint8_t> inherited,
                                                  std::span<const uint8_t> new_key_parent = {},
                                                  bool split_generic = true);
bool same_file_security(std::span<const uint8_t> a, std::span<const uint8_t> b);
// Windows stages a component's files without the audit SACL their manifest declares
// and adds it when the component is installed: `stored` is `declared` but for that.
bool staged_file_security(std::span<const uint8_t> stored, std::span<const uint8_t> declared);
// A directory descriptor read back after writing: *_AUTO_INHERIT_REQ bits are not
// stored, and NTFS appends inherited ACEs to an unprotected DACL.
bool stored_directory_security(std::span<const uint8_t> written, std::span<const uint8_t> stored);
bool matches_protected_registry_dacl(std::string_view sddl, std::span<const uint8_t> actual);
bool matches_unprotected_registry_dacl(std::string_view sddl, std::span<const uint8_t> actual);
bool matches_existing_local_admin_dacl(std::string_view declaration, std::span<const uint8_t> actual);
bool matches_task_dacl(std::string_view sddl, std::span<const uint8_t> descriptor,
                       std::span<const uint8_t> parent = {});
// The image's account domain (S-1-5-21-a-b-c) for the machine-relative SDDL
// aliases LG and LA. Base images carry their build machine's domain in
// existing descriptors (ProgramData\Microsoft\DeviceSync); the offline SAM and
// SECURITY hives are empty. Resolved only while a scope is active.
std::string account_domain_in(std::span<const uint8_t> descriptor);
class AccountDomainScope {
public:
    explicit AccountDomainScope(std::string domain);
    ~AccountDomainScope();
    AccountDomainScope(const AccountDomainScope &) = delete;
    AccountDomainScope &operator=(const AccountDomainScope &) = delete;

private:
    std::string previous_;
};

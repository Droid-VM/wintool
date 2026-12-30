#pragma once
#include "inf_media.hpp"
#include "update_metadata.hpp"
#include "csi_identity.hpp"
#include "registry_action.hpp"
#include "winsock.hpp"
#include "network_protocol.hpp"
#include "firewall_registration.hpp"
#include "perf_counter.hpp"
#include "task_registration.hpp"
#include "sysprep.hpp"
#include <array>
#include <map>
#include <optional>
#include <set>
#include <unordered_map>

enum class PeCatalogTrust { none, image, image_and_pages };
struct ComponentFile {
    std::string name, destination, descriptor;
    std::vector<std::string> links;
    bool inf_file = false;
    bool nested_print_file = false;
    uint32_t dos_attributes = 0;
    bool mutable_system_data = false;
    // The name at the destination when the file declares another one than its
    // store name (com-dtc-runtime: MSDTC.BIN is System32\MsDtc\MSDTC.LOG;
    // caspol: ARM64_CasPol.exe is FrameworkArm64\v4.0.30319\CasPol.exe).
    std::string live_name;
    // A Perflib base counter template (<lodctrDat/>, perfc.dat/perfh.dat): an
    // unchanged one needs no reload; a changed one would need lodctr.
    bool lodctr_dat = false;
    std::array<uint8_t, 32> mutable_declaration{};
    // The declaration without its asmv2:hash (a changed template keeps the
    // rest of its declaration).
    std::array<uint8_t, 32> mutable_shape{};
    PeCatalogTrust pe_trust = PeCatalogTrust::none;
    std::optional<uint32_t> drm_level;
    std::array<uint8_t, 32> digest{};
};
struct CbsDependency {
    std::string identity;
    bool install;
    bool resource_satellite = false;
    std::optional<CsiIdentity> localized_family;
    // An offline prerequisite on a language-neutral component (declared with
    // language "*"): satisfied when that component, at this version or a later
    // one, is in the payload.
    bool payload_prerequisite = false;
    std::optional<CsiIdentity> prerequisite; // the minimum identity (language neutral)
    // Not in this payload: must bind to the installed family (checked by the
    // transaction).
    bool installed_prerequisite = false;
};
struct EventReference {
    std::string name;
    uint32_t id, type;
    bool imported;
    std::optional<bool> enabled;
    unsigned isolation = 0;
    std::string access;
    std::map<std::string, uint32_t> settings;
    std::map<std::string, std::string> text_settings; // REG_SZ channel settings (ControlGuid)
};
struct EventProvider {
    std::string guid, provider, module, parameters;
    // messageFileName when spelled differently from resourceFileName (same file).
    std::string message_module;
    std::vector<EventReference> channels;
    bool check_template = false;
    bool compiled_message = false;
    bool check_shared_import = false;
    bool has_code_namespace = false;
    bool inherited_channel_access = false;
    // Empty string denotes the provider's message; other keys are channel names.
    std::set<std::string> inherited_message_refs;
    std::string control_guid;
};
struct ServiceTrigger {
    uint32_t type{}, action{}, data_type{};
    std::vector<uint8_t> subtype, data;
    // Further data items (DataType1/Data1 ...) of the same data_type.
    std::vector<std::vector<uint8_t>> more;
};
struct ServiceEntry {
    std::string name, display, description, command, account, descriptor, group;
    std::vector<std::string> dependencies, group_dependencies;
    std::string failure_command, reboot_message; // FailureCommand, RebootMessage
    // A driver without imagePath: the kernel loads System32\drivers\NAME.sys.
    bool no_image_path = false;
    bool inherited_driver = false;
    bool verify_existing_service = false;
    bool verify_legacy_acl = false;
    bool inherited_recovery_defaults = false;
    bool default_driver_path = false;
    bool retained_unnamed_driver = false;
    std::string protected_executable;
    // start="delayedAuto": Start 2 with DelayedAutoStart 1.
    bool delayed_start = false;
    std::optional<uint32_t> launch_protected; // LaunchProtected
    bool paired_display_driver = false;
    std::string group_sibling, alias;
    std::optional<bool> recovery_on_non_crash;
    std::vector<std::string> privileges;
    std::vector<ServiceTrigger> triggers;
    uint32_t type{}, start{}, error{};
    std::optional<uint32_t> sid, reset, tag;
    std::vector<std::pair<uint32_t, uint32_t>> recovery;
};
struct ShortcutChange {
    std::map<std::string, std::string> before, after; // shortCut attributes
};
struct ServiceGroupMove {
    std::string from, to, service;
};
struct ServiceGroup {
    std::string group, service;
    bool first = false; // position="first": ahead of the group's other services
};
struct WcmBinding {
    std::string name, handler, legacy_name, legacy_type, passes, sub_scope, xsd_type, scope;
    std::optional<uint32_t> data_default;
    std::optional<std::string> string_default;
    bool legacy_name_present = false, visible_machine_setting = false, setting_visible = true;
    bool hidden_user_tree = false;
};
struct WcmContract {
    std::string name_space, digest, structural_digest;
    std::map<std::string, std::string> descriptions, display_names, deprecations;
    std::map<std::string, std::pair<std::string, std::vector<uint8_t>>> binary_defaults;
    std::vector<WcmBinding> bindings;
    std::map<std::string, std::string> plain_strings;
    // Fully compiled value sets for unchanged schemas of simple registry
    // settings. These can be retained without invoking the WCM compiler.
    std::map<std::string,std::map<std::string,HiveValue>> flat_settings;
    std::map<std::string, HiveValue> integer_enumerations;
};
struct RegistryPolicy {
    std::string key, name, type;
};
struct DataMigration {
    std::string module, from, to;
};
struct LanguagePackPolicy {
    std::string language, fallback;
    std::array<uint8_t, 32> digest{};
    bool operator==(const LanguagePackPolicy &) const = default;
};
struct MuiCachePolicy {
    bool marker{};
    // Lowercase member -> (declared destination, boot sequence or zero).
    std::map<std::string, std::pair<std::string, unsigned>> files;
    bool operator==(const MuiCachePolicy &) const = default;
};
struct CbsComponent {
    std::string identity, manifest_sha256;
    CsiIdentity assembly;
    std::string driver_inf, driver_repository;
    // A dualModeDriver whose manifest declares no DriverDatabase keys and no
    // file destinations (tsprint.inf): the driver store entry comes from its
    // INF, and the repository is the live Active one (resolved at install).
    bool inf_staged_driver{};
    // Its predecessor package (the live Active one); the update gets a new
    // repository and this one is removed, as offline DISM does.
    std::string replaced_repository;
    std::vector<uint8_t> stored_manifest;
    // (name, uninstallmof) of each <mof>, lower case (a WOW subset check).
    std::set<std::pair<std::string, std::string>> mof_entries;
    std::vector<RegisteredTask> tasks;
    std::vector<CbsDependency> dependencies;
    std::vector<EventProvider> event_providers;
    std::vector<PerfProvider> performance;
    std::vector<WinsockTransport> transports;
    std::vector<WinsockNamespace> namespace_services;
    std::optional<WinsockApp> winsock_application;
    std::vector<ServiceEntry> services;
    std::vector<ServiceGroup> service_groups;
    // Services (lowercase) declared in a form this parser does not know. They
    // can only stay as an unchanged predecessor registered them.
    std::set<std::string> unmodelled_services;
    std::string retained_network_provider;
    std::string retained_security_provider;
    std::set<std::string> registered_mofs;
    // MOF/MFL sources (normalized lowercase destination, file) that this
    // component projects and declares for compilation. They are retained
    // only when the signed predecessor projected byte-identical sources.
    std::vector<std::pair<std::string, std::string>> retained_mofs;
    // (lowercase destination, leaf) of localized lodctr INIs; lodctr has
    // nothing to do when the source equals the registered predecessor's.
    std::vector<std::pair<std::string, std::string>> retained_counter_inis;
    // Classic (lodctr) counter INIs, each with its signed declaration hash.
    // Windows Search ships three (gsrvctr, gthrctr, idxcntrs).
    std::map<std::string, std::array<uint8_t, 32>> classic_counter_inis;
    std::optional<WcmContract> wcm;
    // A WCM configuration the native compiler does not model. It is retained
    // only when equal to the registered predecessor's: the compiled schema
    // is then re-keyed to this version (registry_txn apply()).
    bool opaque_wcm = false;
    // <appxRegistration/> of an inbox app: its versioned InboxApplications key
    // replaces the predecessor's; AppX registers it from that list at logon.
    bool appx_inbox = false;
    // Empty <feature/> marker on a deployment manifest (e.g. Camera-CCX-Deployment
    // 9549 in KB5127648): carries no installer input itself; CBS records the
    // optional feature from the package MUM.
    bool empty_feature = false;
    std::map<std::string, uint32_t> transform_versions;
    std::set<std::string> other_actions;
    uint32_t version_index_flags = 0;
    bool component_update = false; // of a package of component updates (CbsDeployment::by_component)
    bool stack_member = false, specialize_policy = false, device_install = false, boot_recovery = false;
    // Declared a BootRecovery member, with or without files to keep (CF 0x100).
    bool boot_recovery_member = false;
    std::optional<std::array<uint8_t, 32>> inherited_migration;
    std::optional<std::array<uint8_t, 32>> inherited_directories;
    std::map<std::string, std::array<uint8_t, 32>> inherited_xml;
    // timezoneresourceAI: the tzres.dll.mui whose names refresh the cached Time Zones strings.
    std::string timezone_resources;
    std::set<std::string> native_contracts;
    std::vector<NetworkProtocol> network_protocols;
    std::vector<NetworkFilter> network_filters;
    // A NetSetup declaration this reader cannot model (the bridge MUX filter),
    // retained only when it equals the registered predecessor's.
    bool retained_network_components = false;
    FirewallRegistration firewall;
    std::optional<DataMigration> data_migration;
    // Any <migration>: DISM lists the installed manifest in WinSxS\migration.xml.
    bool migration_manifest = false;
    std::optional<LanguagePackPolicy> language_pack;
    // Non-live NetSetup and publisher declarations are retained by CSI in the
    // versioned manifest. Never use them to synthesize live registrations.
    std::map<std::string, std::array<uint8_t, 32>> staged_declarations;
    // Deferred MSIL directories: (destinationPath, securityDescriptor name).
    std::vector<std::pair<std::string, std::string>> deferred_directories;
    std::set<std::string> staged_services, staged_publishers, staged_channels;
    std::string staged_container_config;
    std::set<std::string> staged_mofs;
    std::map<std::string, std::set<std::string>> staged_sysprep;
    std::map<std::string, SysprepHook> sysprep_hooks;
    std::optional<SysprepRegistryActions> sysprep_registry;
    std::map<std::string, std::set<std::string>> setup_exports;
    std::map<std::string,std::set<std::string>> external_setup_exports;
    // Names and destinations in a deferred shell shortcut must correspond
    // to owned streams, even when the feature is only staged.
    std::map<std::string, std::string> staged_shortcut_files;
    std::map<std::string, std::array<uint8_t, 32>> staged_clr_files;
    std::map<std::string, std::array<uint8_t, 32>> resource_aliases;
    std::optional<MuiCachePolicy> mui_cache;
    // Assemblies the component puts in a GAC, by Fusion's change-notification
    // name "<name>,<version>,<culture>,<token>,<arch>"; true for a CLR 4 GAC,
    // whose assemblies also get the .NET Framework Redist Setup reference.
    std::map<std::string, bool> gac_assemblies;
    // Those of them that declare <ngen>: its parameter ("/NoDependencies
    // /queue:3"), and whether only a 64-bit native image is wanted.
    std::map<std::string, std::pair<std::string, bool>> native_images;
    // Declares a <gac clrversion="2.0"> file (VersionedIndex SxS flag 0x400).
    bool clr2_gac = false;
    bool os_loader_group = false;
    // <SecureBoot UpdateType="..."/>: offline, the Secure Boot installer
    // (securebootai.dll BasicInstaller::Install) ignores the declaration and sets
    // Control\SecureBoot AvailableUpdates to 0x402 (the DISM reference value).
    bool secure_boot = false;
    std::map<std::string, std::string> category_groups; // Category name -> declared architecture.
    std::set<std::string> efi_transports;
    std::vector<RegistryKeyAction> registry;
    std::vector<RegistryPolicy> registry_policies, inherited_policies;
    std::map<std::string, ComponentFile> files;
    std::map<std::string, std::string> directories;
    std::set<std::string> borrowed_directories, uncompressed_directories;
    std::map<std::string, uint32_t> directory_attributes;
    std::map<std::string, std::string> file_sddl;
    std::map<std::string, std::string> external_modules; // file -> native destination macro
    std::set<std::string> wow_setup_launchers; // resolve these in the callback's 32-bit view
    bool time_zone_update = false, self_category = false, event_message_table = false;
    bool no_event_localization = false;
    bool requires_software_hive = false;
    bool requires_control_set = false;
    std::set<std::string> retained_profile_keys;
    std::map<std::string,std::array<uint8_t,32>> profile_declarations;
    std::vector<RegistryKeyAction> profile_actions;
};
bool same_active_time_zone(std::span<const uint8_t> previous, std::span<const uint8_t> updated,
                           const CsiIdentity &old, const CsiIdentity &next, const std::string &name);
// Whether the manifest declares a <file> named `leaf` (case-insensitive).
bool manifest_owns_file(std::span<const uint8_t> manifest, const std::string &leaf);
bool manifest_projects_file(std::span<const uint8_t> manifest, const std::string &store,
                            const std::string &file, const std::string &destination,
                            std::span<const uint8_t> image,const std::string &arch="");
// The signed SHA-256 (base64) of the single <file> named `file` that the
// manifest projects to `destination` (both lowercase, WBEM macros normalized).
std::optional<std::string> manifest_wbem_digest(std::span<const uint8_t> manifest,
                                                const std::string &file, const std::string &destination);
// An attribute, in lowercase, of the manifest's serviceData for `service` (case-insensitive), if unique.
std::optional<std::string> declared_service_attribute(std::span<const uint8_t> manifest, const std::string &service,
                                                      const char *name);
// InboxApplications subkey name -> lowercase value names declared by the manifest.
std::map<std::string, std::set<std::string>> inbox_app_keys(std::span<const uint8_t> manifest);
// An AppX package full name (Name_Version_Arch_ResourceId_PublisherId) whose
// version belongs to a component version: equal, or the same build and
// revision (1000.26100.1742.0 for 10.0.26100.1742). Returns the name with the
// version replaced by "*", or nullopt.
std::optional<std::string> inbox_package_family(const std::string &full_name, const std::string &component_version,
                                                bool any_version = false);
std::optional<std::pair<std::string, std::array<uint32_t, 4>>> inbox_own_family(const std::string &full_name);
bool same_mutable_file(std::span<const uint8_t> manifest, const CsiIdentity &owner,
                       const ComponentFile &updated, bool changed = false);
bool same_registered_file(std::span<const uint8_t> manifest,const CsiIdentity &owner,
                          const std::string &leaf,const std::array<uint8_t,32>&signature,
                          bool shape = false);
bool same_profile_keys(std::span<const uint8_t> manifest, const CsiIdentity &owner,
                       const std::set<std::string> &keys);
bool same_profile_declarations(std::span<const uint8_t> manifest,const CsiIdentity &owner,
                               const CbsComponent &updated);
// The predecessor's values of each profile key (in profile_actions order) whose
// declaration changed only in the data of its plain values; empty for an
// unchanged key. Nothing when anything else changed or nothing changed.
std::optional<std::vector<std::vector<RegistryEntry>>>
changed_profile_values(std::span<const uint8_t> manifest, const CsiIdentity &owner, const CbsComponent &updated);
// A changed machine registry declaration of an updated component: keys added
// under HKLM\SOFTWARE or HKLM\SYSTEM, and values added, changed or dropped in
// kept keys, whose security may change. The registry projection writes the new
// declaration; dropped values (lowercase key -> value names) are removed.
struct RegistryDeclarationUpdate {
    std::set<std::string> added_keys;
    std::map<std::string, std::set<std::string>> removed_values;
    // A changed value's previous declaration ("key\\name", lowercase).
    std::map<std::string, RegistryEntry> previous_values;
};
RegistryDeclarationUpdate registry_declaration_update(std::span<const uint8_t> previous,
                                                      std::span<const uint8_t> incoming, const CsiIdentity &old,
                                                      const CbsComponent &updated,
                                                      std::set<std::string> *new_defaults);
bool same_firewall_registration(std::span<const uint8_t> manifest, const CsiIdentity &expected,
                                const FirewallRegistration &updated);
// The firewall rules and HTTP reservation a registered manifest declares.
std::optional<FirewallRegistration> registered_firewall(std::span<const uint8_t> manifest, const CsiIdentity &expected);
// The AddUrl rows (url, sddl) of a manifest's one HTTPAI element.
std::optional<std::vector<std::pair<std::string, std::string>>> http_reservations(std::span<const uint8_t> manifest);
// The store names of the assemblies a (decoded) manifest installs with itself: a
// deployment's components and nested deployments.
std::vector<std::string> install_dependencies(std::span<const uint8_t> manifest);
std::vector<PerfProvider> registered_perf_declarations(std::span<const uint8_t> manifest);
bool manifest_declares_override(std::span<const uint8_t> manifest, const RegistryPolicy &policy);
// A manifest's declaration of one registry value (key and name as declared, any case).
// Whether a manifest declares a file of this name (any case).
bool manifest_declares_file(std::span<const uint8_t> manifest, const std::string &name);
// A manifest's Sysprep registry-action provider, as read_sysprep_registry reads it.
std::optional<SysprepRegistryActions> declared_sysprep_registry(std::span<const uint8_t> manifest);
std::map<std::string, SysprepHook> declared_sysprep_hooks(std::span<const uint8_t> manifest);
std::optional<RegistryEntry> declared_registry_value(std::span<const uint8_t> manifest, const std::string &key,
                                                    const std::string &name);
std::unordered_map<std::string, std::optional<RegistryEntry>>
all_declared_registry_values(std::span<const uint8_t> manifest);
// Declared registry keys (lowercase keyName) and their value names (lowercase).
using ManifestRegistry = std::map<std::string, std::set<std::string>>;
ManifestRegistry manifest_registry(std::span<const uint8_t> manifest);
// The event publishers a manifest declares, with only their GUID, name and
// channel names (imported or owned) filled in: enough to find what their
// registration wrote, whatever the component's architecture.
std::vector<EventProvider> manifest_event_publishers(std::span<const uint8_t> manifest);
std::optional<std::array<uint8_t, 32>> installed_upgrade_migration(std::span<const uint8_t> manifest,
                                                                   const CsiIdentity &expected);
bool manifest_declares_os_loader(std::span<const uint8_t> manifest, const CsiIdentity &expected);
bool additive_feature_migration(std::span<const uint8_t> previous, std::span<const uint8_t> incoming,
                                const CsiIdentity &old, const CsiIdentity &next);
bool migration_accepts_previous(std::span<const uint8_t> manifest, const CsiIdentity &expected,
                                const DataMigration &migration);
bool same_staged_declarations(std::span<const uint8_t> manifest, const CsiIdentity &expected,
                              const CbsComponent &updated);
std::vector<RegisteredTask> predecessor_tasks(std::span<const uint8_t> manifest,
                                              const CsiIdentity &expected);
bool same_language_pack(std::span<const uint8_t> manifest, const CsiIdentity &expected,
                        const LanguagePackPolicy &updated);
MediaInfValues localized_media_values(std::span<const uint8_t> manifest, const CsiIdentity &identity,
                                    const std::set<std::pair<std::string, std::string>> &requested);
bool same_selected_driver_configurations(std::span<const uint8_t> previous,
                                         std::span<const uint8_t> updated,
                                         const CsiIdentity &old, const CsiIdentity &next,
                                         const std::string &old_repository,
                                         const std::string &new_repository,
                                         const std::set<std::string> &selected,
                                         std::set<std::string> *refreshed = nullptr,
                                         std::set<std::string> *dropped = nullptr);
bool same_driver_resource_keys(std::span<const uint8_t> previous, std::span<const uint8_t> updated,
                               const CsiIdentity &old, const CsiIdentity &next,
                               const std::set<std::string> &keys);
bool same_inherited_xml(std::span<const uint8_t> manifest, const CsiIdentity &expected,
                        const CbsComponent &updated);
// The inherited sections (names) whose predecessor declaration differs.
// The new memberships only add category instances that define services or
// service groups; every previous instance is unchanged.
bool memberships_only_change_service_settings(std::span<const uint8_t> previous, const CsiIdentity &old,
                                              std::span<const uint8_t> manifest, const CsiIdentity &next);
// The memberships differ only in the names of Start Menu shortcuts in the
// user profile whose links are files of each declaration (PowerShell common
// 9974: "Windows PowerShell (x64).lnk" becomes "Windows PowerShell 5.1
// (x64).lnk"). The files and the registry carry the rename.
bool memberships_only_rename_shortcuts(std::span<const uint8_t> previous, const CsiIdentity &old,
                                               std::span<const uint8_t> manifest, const CsiIdentity &next);
// The shortcut files (destination directory without its trailing backslash,
// name) the previous declaration projects under the user profile or the Start
// menu and the new one no longer declares.
std::vector<std::pair<std::string, std::string>> renamed_shortcut_links(std::span<const uint8_t> previous,
                                                                        std::span<const uint8_t> manifest);
// The new memberships only leave the BootCritical category (bootmanager-pcat
// 9974), which sets a version index flag and projects nothing.
bool memberships_only_drop_boot_critical(std::span<const uint8_t> previous, const CsiIdentity &old,
                                         std::span<const uint8_t> manifest, const CsiIdentity &next);
// trustInfo differs only in the named (lowercase) descriptor definitions,
// which both declarations have.
bool trust_only_changes_definitions(std::span<const uint8_t> previous, const CsiIdentity &old,
                                    std::span<const uint8_t> manifest, const CsiIdentity &next,
                                    const std::set<std::string> &names);
std::vector<ShortcutChange> memberships_shortcut_changes(std::span<const uint8_t> previous, const CsiIdentity &old,
                                                         std::span<const uint8_t> manifest,
                                                         const CsiIdentity &next);
// Services (lowercase names) whose declaration is new or changed although the
// parser did not understand it (it is not in updated.services). The service
// projection would leave them as the predecessor registered them.
std::vector<std::string> unmodelled_service_changes(std::span<const uint8_t> previous, const CsiIdentity &old,
                                                    std::span<const uint8_t> manifest, const CbsComponent &updated);
// The svchost groups a manifest's services join, whatever else it declares.
std::vector<ServiceGroup> declared_service_groups(std::span<const uint8_t> manifest);
std::vector<ServiceGroupMove> memberships_move_service_groups(std::span<const uint8_t> previous, const CsiIdentity &old,
                                                              std::span<const uint8_t> manifest,
                                                              const CsiIdentity &next);
bool memberships_only_add_services(std::span<const uint8_t> previous, const CsiIdentity &old,
                                   std::span<const uint8_t> manifest, const CsiIdentity &next,
                                   bool with_service_settings = false); // also changed settings (SENS)
std::vector<std::string> inherited_xml_differences(std::span<const uint8_t> manifest, const CsiIdentity &expected,
                                                   const CbsComponent &updated);
// Only a categoryInstance that restates a still-declared service was removed
// (TerminalServices-USBRedirectorClient 2894's legacy TSUSBFLT membership).
bool memberships_only_drop_duplicate_services(std::span<const uint8_t> previous, const CsiIdentity &old,
                                              std::span<const uint8_t> manifest, const CsiIdentity &next);
bool same_native_contracts(std::span<const uint8_t> manifest, const CsiIdentity &expected,
                           const CbsComponent &wow);
std::map<std::string, HiveValue> registered_time_zone_values(std::span<const uint8_t> manifest,
                                                             const CsiIdentity &expected,
                                                             const std::string &zone,
                                                             const std::string &dynamic_entry = {});
std::map<std::string, std::pair<std::string, std::string>>
changed_controlled_publishers(std::span<const uint8_t> previous, std::span<const uint8_t> updated,
                              const CsiIdentity &old, const CbsComponent &next);
bool only_unreferenced_strings_added(std::span<const uint8_t> previous, std::span<const uint8_t> manifest,
                                     const CsiIdentity &old, const CbsComponent &updated);
bool same_event_message_table(std::span<const uint8_t> previous, std::span<const uint8_t> manifest,
                              const CsiIdentity &old, const CbsComponent &updated);
std::map<uint32_t, std::string> added_event_messages(std::span<const uint8_t> previous,
                                                     std::span<const uint8_t> manifest,
                                                     const CsiIdentity &old,
                                                     const CbsComponent &updated, bool registry_checked = false);
bool same_resource_aliases(std::span<const uint8_t> manifest, const CsiIdentity &expected,
                           const CbsComponent &updated);
bool same_cached_mui_resources(std::span<const uint8_t> manifest, const CsiIdentity &expected,
                               const MuiCachePolicy &policy);
std::map<std::string, uint32_t> installed_transform_markers(std::span<const uint8_t> manifest);
std::string wcm_multistring_description(std::span<const uint8_t> stack_manifest,
                                        std::span<const uint8_t> schema);
std::optional<WcmContract> installed_wcm_contract(std::span<const uint8_t> manifest);
// The compiled metadata of a WCM schema in the SCHEMA hive (wcm://...\metadata),
// as all 494 modelled schemas of the reference image show it: relative key
// ("" is metadata itself) -> values. The identity values are re-keyed by the
// caller and securityDefinitions are kept from the first compilation; both
// are left out. Unsupported constructs give nothing.
struct WcmMetadata {
    std::map<std::string, std::map<std::string, HiveValue>> keys;
    std::map<std::string, std::string> security; // trustInfo definitions by name
    std::set<std::string> access;                 // definitions the settings name
};
std::optional<WcmMetadata> wcm_compiled_metadata(std::span<const uint8_t> manifest);
bool manifest_has_configuration(std::span<const uint8_t> manifest);
bool same_efi_transport_action(std::span<const uint8_t> manifest, const CsiIdentity &expected,
                               const std::set<std::string> &files);
std::set<std::string> efi_transport_files(std::span<const uint8_t> manifest, const CsiIdentity &expected);
std::array<uint8_t, 32> declarations_hash(std::span<const uint8_t> manifest, const CsiIdentity &owner,
                                          bool without_localization = false, bool without_registry = false);
// Channel name -> WINEVT value -> DWORD for publishing settings a newer
// manifest adds or changes when nothing else declared differs.
std::optional<std::map<std::string, std::map<std::string, uint32_t>>>
changed_channel_settings(std::span<const uint8_t> old_manifest, const CsiIdentity &old_owner,
                         std::span<const uint8_t> new_manifest, const CsiIdentity &new_owner);
std::set<std::string> added_wcm_strings(std::span<const uint8_t> raw, const CsiIdentity &expected,
                                        const WcmContract &prior);
CbsComponent read_component(const PackageMetadata &meta, std::span<const uint8_t> dictionary,
                            const std::string &store_name);
struct CbsDeployment {
    std::string identity, update;
    bool live;
    CsiIdentity assembly;
    // The update applies to an installed component (<updateComponent>, the .NET
    // Framework rollups), not to a package.
    bool by_component = false;
};
struct CbsPayload {
    std::string package_identity;
    bool self_update = false;
    std::vector<uint8_t> mum, catalog;
    std::vector<CbsComponent> components;
    std::vector<CbsDeployment> deployment_roots;
    std::set<std::string> live_components;
    std::set<std::string> external_dependencies;
};
CbsPayload resolve_payload(const PackageMetadata &meta, std::span<const uint8_t> dictionary,
                           const std::string &owner, bool servicing_stack = false,
                           const std::map<std::string, uint32_t> *selection = nullptr);
// Preload only the .mum, .cat, and transitive .manifest blobs referenced by
// `packages` into the metadata spill store in sequential WIM order.
// When `on_file` is provided, calls it for each `<file name=...>` in components
// reachable from `selected_updates` (or all updates when null) so callers can
// precompute lower-bound payload byte totals with zero extra XML parsing.
void preload_execution_metadata(
    const PackageMetadata &meta, std::span<const uint8_t> dictionary,
    const std::vector<std::string> &packages,
    const std::vector<std::string> &extra_packages = {},
    const std::map<std::string, std::set<std::string>> *selected_updates = nullptr,
    const std::function<void(const std::string &component, const std::string &file_name)> &on_file = {});
bool mum_names_deployment(std::span<const uint8_t> mum, const std::string &package,
                          const std::string &update, const std::string &deployment);
std::string component_destination(const std::string &path, const std::string &arch);

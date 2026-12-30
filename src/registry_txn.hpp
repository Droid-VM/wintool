#pragma once
#include "component.hpp"
#include "cbs_plan.hpp"
#include "hive_edit.hpp"
#include "servicing_disk.hpp"
#include <functional>
#include <json/json.h>
#include <memory>

// What superseded packages (0x50) still keep installed: their installed marks,
// and the component versions no installed package holds once those are gone.
struct SupersededContent {
    struct Component {
        std::string store_name;
        CsiIdentity assembly;
    };
    // The c! marks missing from what the deployments install, through nested
    // deployments too (an older wintool left those out).
    struct Owner {
        std::string component, binding;
        HiveValue mark;
    };
    std::vector<Owner> owners;
    std::map<std::string, std::vector<std::string>> marks; // deployment -> its i! values to delete
    std::vector<Component> retired;     // every version that is no longer a winner
    std::vector<Component> uninstalled; // the version in use of a family with nothing left
    std::vector<std::pair<std::string, std::string>> kept; // store name, why it stays installed
    std::map<std::string, std::string> live; // what stays installed: lowercase store name -> its spelling
};
class RegistryTransaction {
    uint32_t record_package_state(const std::string &identity, bool self_update, uint32_t desired,
                                  bool visible = false);
    std::vector<SupersededContent::Owner> missing_deployment_owners(std::span<const uint8_t> dictionary);
    // Retire several versions of one family at once; how many were winners.
    size_t retire_winners(const std::string &family_name, const std::vector<std::string> &versions);
    size_t retire_winner_branch(const std::string &family_name, const std::string &branch,
                                const std::vector<std::string> &versions);
    struct Impl;
    std::unique_ptr<Impl> impl;
    bool prepare_media_consumer(const CbsComponent &driver, std::span<const uint8_t> dictionary);
    void prepare_included_media(const CbsComponent &driver, std::span<const uint8_t> dictionary);
    std::set<std::string> foreign_driver_keys(const CbsComponent &driver,
                                              std::span<const uint8_t> dictionary);

  public:
    // Mark older installed versions of each package family Superseded (0x50),
    // and the packages all of whose owners are superseded.
    unsigned supersede_installed_packages();
    // Writes nothing. `blocker` names what prevents uninstalling a component (empty:
    // nothing); the deployments that hold such a component keep their installed marks.
    SupersededContent
    superseded_content(std::span<const uint8_t> dictionary,
                       const std::function<std::string(const SupersededContent::Component &)> &blocker);
    // Adds the owners, deletes the marks and the winner versions; returns the winners retired.
    size_t retire_superseded_content(const SupersededContent &content);
    // The live components with a file of these references (f! names).
    std::map<std::string, std::vector<std::string>>
    live_file_owners(const SupersededContent &content, const std::set<std::string> &references);
    // Finds what components that stay installed declare as well (registry
    // values, tasks, services, publishers): uninstalling `leaving` spares it.
    void spare_live_declarations(const std::vector<CbsComponent> &leaving, std::span<const uint8_t> dictionary,
                                 const SupersededContent &content);
    explicit RegistryTransaction(ServicingDisk &disk);
    ~RegistryTransaction();
    // winning: the component becomes its family's installed version.
    void stage_content(const CbsComponent &component, const std::map<std::string, uint32_t> &file_flags,
                       bool winning = false);
    // `external`: referenced components the image already has. The dictionary decodes
    // their manifests: a deployment owns the members of the deployments it installs.
    void stage_deployments(const CbsPayload &payload, const std::map<std::string, std::string> &external,
                           bool install = false, std::span<const uint8_t> dictionary = {});
    // Register a fully staged payload, without promoting OS/package install state.
    // relation: the owner mark's high word (3 hidden; 4 a rollup wrapper's
    // liberated payload, 0x40040 when the wrapper is staged).
    // self_owned: each child records itself, not the container, as that owner
    // (a liberated Product payload: an edition package, 0x40040 or 0x40070).
    void register_staged_container(const std::string &identity, bool self_update,
                                   const std::vector<std::string> &contained, bool top_level,
                                   unsigned relation = 3, bool self_owned = false);
    // While on, transactions leave new MOF sources (a language pack's MFLs) to
    // compile_deferred_mofs(), which compiles every one of them together.
    static void defer_new_mofs(bool on);
    void compile_deferred_mofs();
    // While on, an installed CLR 4 GAC assembly flags the ngen tickler of its
    // side (Installers\Ngen), as DISM /Add-Package leaves it for a language
    // pack, a cumulative update and a .NET rollup until component cleanup. No
    // Feature on Demand reference has the key, nor does a cleaned image.
    static void flag_ngen_tickler(bool on);
    // While on, transactions defer the duplicate-family check for newly added
    // InboxApplications until verify_deferred_inbox_apps(), so another package
    // in the same rollup can retire the superseded family first (e.g.
    // WinAppSDK-CBS introducing CBS.1.6 while WinAppSDK-vNext-CBS upgrades
    // from CBS.1.6 to CBS.1.8).
    static void defer_new_inbox_checks(bool on);
    void verify_deferred_inbox_apps();
    // While on, a driver may name a language resource that the image does not
    // have yet; verify_deferred_driver_resources() requires it after all
    // packages of the rollup, its language pack included, are installed.
    static void defer_new_driver_resources(bool on);
    void verify_deferred_driver_resources(std::span<const uint8_t> dictionary);
    void register_installed_container(const std::string &identity, bool self_update,
                                      const std::vector<std::string> &children, unsigned relation = 3,
                                      bool visible = false, bool staged_children = false,
                                      bool self_owned = false);
    // CBS\MumXContainers\<package>: a MumX v2 update's stored metadata container.
    void register_mumx_container(const std::string &package);
    void register_selected_package(const std::string &name, bool self_update,
                                   const CbsPackageAction &action, const CbsPayload *payload);
    // DISM /Add-Package of a Feature on Demand: a new component registers the
    // firewall rules it declares (otherwise only rules already registered), and a
    // new deployment gets the p! mark and CF flags of the Microsoft-serviced store.
    void register_feature_install();
    // A requested component an installed newer version supersedes (a language pack).
    void accept_superseded_components();
    // Content the image already stages (DISM /Enable-Feature): CBS expands each
    // compressed store file as it installs it, so its f! reference loses the
    // compressed bit (0x20) and the component its CF 0x200 mark.
    void expand_staged_store();
    // A staged component's file the store already keeps under the same
    // manifest stays as it is: not rewritten, its descriptor and f! flags
    // (0x20 when CSI-compressed) kept (a language pack's en-US resources).
    bool keep_stored_file(const CbsComponent &c, const std::string &relative, bool live = false);
    // The store already registers this component under the same manifest.
    bool stored_component(const CbsComponent &c);
    // A cached MUI resource installs as a loose file only while the composite
    // MUI cache (CMF) is empty: there are no merged resources to regenerate.
    void require_clean_mui_cache(const std::string &arch);
    // PackageDetect, UpdateDetect and CapabilityIndex entries for an installed package.
    void register_package_indexes(const std::string &name, const CbsPackageAction &action);
    // A Feature on Demand container installed by /Add-Package: installed children,
    // superseded children (owner edge only) and its own indexes. A top-level
    // Feature on Demand is Visible and recorded as a Baseline package.
    void register_feature_container(const std::string &identity, bool self_update,
                                    const std::vector<std::string> &children,
                                    const std::vector<std::string> &superseded,
                                    const CbsPackageAction &indexes, bool top_level, bool baseline);
    // DISM /Enable-Feature: the declaring package's Updates\<feature> and the
    // OptionalFeatures notification select it; each (owner, content) package
    // the feature brought from staged to installed takes its owner's 0x30070.
    void select_feature(const std::string &package, const std::string &feature,
                        const std::vector<std::pair<std::string, std::string>> &content);
    // DISM /Disable-Feature: Updates\<feature> 0 and notification Selection 0;
    // each (owner, content) package goes back to staged (0x40, mark 0x30040).
    // The owners' FOD wrappers (owned by the cumulative update, edge 0x4xxxx)
    // are deleted with their PackageIndex entries; each FOD package of the
    // owner's family then owns itself (0x20040) and is staged.
    void deselect_feature(const std::string &package, const std::string &feature,
                          const std::vector<std::pair<std::string, std::string>> &content);
    // Uninstall bookkeeping of a component: its Winners version (the keys stay).
    bool retire_winner(const CsiIdentity &id); // false: that version is not a winner
    // The installed marks (i!CBS_) a package holds on its live deployments.
    size_t retire_installed_marks(const CbsPayload &payload, const std::string &package);
    // Whether a deployment that owns the stored component (its c! marks) is
    // still installed (has an i! mark).
    bool installed_owner(const std::string &store_name);
    // The registrations a live component's installers wrote: its scheduled
    // tasks (TaskCache), event publishers with their own channels and
    // EventLog autologger entries, and services with their svchost group
    // membership. Returns how many were removed.
    size_t uninstall_declarations(const CbsComponent &c, std::span<const uint8_t> dictionary);
    // CSI's uninstall of a component's declared HKLM registry (an upgrade to
    // nothing): deepest keys first, a key with no subkeys whose values all
    // come from the declaration loses them and goes. A key another component
    // family declares stays; `leaving` names the components uninstalled with it.
    size_t uninstall_registry(const CbsComponent &c, std::span<const uint8_t> dictionary,
                              const std::set<std::string> &leaving);
    void register_installed_leaf(const CbsPayload &payload);
    void register_staged_package(const CbsPayload &payload);
    void require_driver_upgrade(const CbsComponent &driver);
    std::map<std::string, bool> prepare_nested_driver(const CbsComponent &driver,
                                                      std::span<const uint8_t> dictionary);
    void verify_driver(const CbsComponent &driver) const;
    // INF-staged drivers (CbsComponent::inf_staged_driver): the live Active
    // repository, and its Version/FileSize recomputed from the new INF and files.
    std::string inf_staged_repository(const CbsComponent &driver);
    void stage_inf_driver(const CbsComponent &driver, std::span<const uint8_t> inf, uint64_t file_bytes);
    bool select_winner(const CsiIdentity &component, const std::string &native_arch);
    // A nonSxS prerequisite binds to its installed family: some member of the
    // same build at or below the required version is staged or installed.
    bool installed_family(const CsiIdentity &component);
    // The native System32 modules this package's own components write (lowercase
    // name -> component): an event module another component of the package names
    // (MPTF-Events-Container 7309: microsoft-windows-mptf-events.dll) is verified
    // when that component's file is restored.
    void package_modules(const std::vector<CbsComponent> &components);
    // A mutable template its registered predecessor does not declare (Defender
    // PowerShell 7309: MSFT_MpBehavioralNetworkBlockingRules.cdxml): CSI creates
    // both the store copy and a separate working copy.
    bool new_mutable_template(const CbsComponent &, const ComponentFile &, std::span<const uint8_t> dictionary);
    // The installed predecessor declares exactly this, apart from file hashes.
    // Whether a newer version of the component's family stays the winner
    // (`or_same`: or this very version is installed already).
    bool newer_winner_installed(const CsiIdentity &id, bool or_same = false);
    // A NonSxS family whose active version branch is newer than the
    // component's (the product versioninfo: 10.26200 over 10.0).
    bool newer_branch_active(const CsiIdentity &id);
    // Its actions need not run: an equal or newer version stays installed.
    void keep_installed_actions(const std::string &identity);
    bool unchanged_declarations(const CbsComponent &, std::span<const uint8_t> dictionary, std::string *why = nullptr);
    std::vector<uint8_t> mutable_template_security(const CbsComponent &, const ComponentFile &,
                                                  std::span<const uint8_t> bytes,
                                                  std::span<const uint8_t> dictionary, bool changed = false);
    // The svchost groups the store's earlier versions of the component declare.
    std::vector<ServiceGroup> earlier_service_groups(const CbsComponent &, std::span<const uint8_t> dictionary) const;
    // The contents of this template in the store's earlier versions of the
    // component: what a live copy holds that the machine did not change.
    std::vector<std::vector<uint8_t>> earlier_templates(const CbsComponent &, const std::string &file) const;
    void verify_carried_recovery_file(const CbsComponent &component, const ComponentFile &file,
                                      std::span<const uint8_t> bytes,
                                      std::span<const uint8_t> dictionary);
    // timezoneresourceAI: refresh the cached Time Zones names from a tzres.dll.mui when
    // its language is the image's default UI language.
    void refresh_timezone_names(std::span<const uint8_t> mui);
    bool needs_event_module(const std::string &component, const std::string &filename) const;
    void verify_event_module(const std::string &component, const std::string &filename,
                             std::span<const uint8_t> image, bool external_check = false);
    void project_efi_transport(const std::string &component, const std::string &name,
                               std::span<const uint8_t> image);
    void verify_bindings(const CbsComponent &component, bool install,
                         std::span<const uint8_t> dictionary = {},
                         std::vector<RegisteredTask> *feature_predecessor = nullptr);
    void apply(const CbsComponent &component, std::span<const uint8_t> dictionary = {});
    // An installed language pack: the root is a baseline, and each of its
    // packages whose neutral package is visible becomes visible too.
    void register_language_pack(const std::string &root, const std::vector<std::string> &packages);
    // Fusion's record of an installed component: its GAC assemblies, and a
    // StoreContent member's isolated-assembly entry.
    // Those that want native images are queued for the .NET optimization service.
    void register_fusion(const CbsComponent &component);
    // Once per update, after its last package: Fusion's store counters and the
    // framework's own list of images behind the queued ones. False: nothing to do.
    bool finish_fusion();
    // Once per update: the component store is not the one its last cleanup saw.
    void store_changed();
    // Flush any live hive changes into the disk's spilled HiveCache and release
    // all open libhivex handles to reclaim RAM before giant file operations.
    void suspend_live_hives();
    Json::Value commit();
};

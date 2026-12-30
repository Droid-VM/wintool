#pragma once
#include "spill_store.hpp"
#include "wmi_repository.hpp"
namespace wmi {
struct MofSource;
}
#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <map>
#include <optional>
#include <span>
#include <set>
#include <string>
#include <vector>

struct Layout;
struct CatalogBinding {
    std::string digest;
    bool component_store = false;
};
using CatalogBindings = std::map<std::string, CatalogBinding>;
class WmiBaseline;
class TaskBaseline;
class HiveEdit;
struct RegisteredTask;
// Machine hives kept in memory for a whole install. replace_hive() only
// updates `current`; flush_hives() writes the changed ones to NTFS once and
// reads them back. Every ServicingDisk over the same volume may share it, and
// a caller with rollback (the QA batch) snapshots it with the disk.
class HiveEdit;
class MumxCollection;
struct DeclaredKeysIndex;
struct HiveDigest {
    uint64_t size = 0;
    std::array<uint8_t, 32> sha256{};
};
struct HiveCache {
    std::map<std::string, std::shared_ptr<const wt_spill::SpillBlob>> current;
    std::map<std::string, HiveDigest> on_disk_digest;
    std::map<std::string, size_t> compacted; // size after the last compaction
    // install_checkpoint: one HiveEdit per hive stays open across registry
    // transactions. A commit only marks the hive dirty; its bytes are
    // serialized when the hive is read or flushed. A failed transaction that
    // changed a live hive poisons the cache (the whole checkpoint fails).
    bool live_edits = false, poisoned = false;
    std::map<std::string, std::shared_ptr<HiveEdit>> live;
    std::map<std::string, uint64_t> live_tick;
    uint64_t live_clock = 0;
    std::set<std::string> dirty;
    // Compact index of HKLM/HKCR registry keys declared by the store manifests
    // (128-bit key digest -> interned component family IDs) plus spilled
    // per-manifest key lists, replacing hundreds of MiB of std::map<string,...>.
    std::shared_ptr<DeclaredKeysIndex> declared_index;
    // Component records in COMPONENTS\DerivedData\Components carrying a
    // WinSxS\Backup file flag (0x40), keyed by family stem; cached across all
    // transactions in a checkpoint instead of rescanning 35,000+ keys per package.
    std::optional<std::map<std::string, std::vector<std::string>>> backup_flagged;
    // Cached CSI deployment reference representation (forward/reverse marker
    // values and CBS source-mark separator), keyed by (catalogless << 1) | install.
    struct DeploymentSchema {
        uint32_t forward_type = 0;
        std::vector<uint8_t> forward_bytes;
        bool has_reverse = false;
        uint32_t reverse_type = 0;
        std::vector<uint8_t> reverse_bytes;
        std::string separator;
    };
    std::map<int, DeploymentSchema> deployment_schema;
    // What a stored component's manifest installs with itself (install_dependencies());
    // the manifests of the store never change.
    std::map<std::string, std::vector<std::string>> install_members;
};
class ServicingDisk {
    struct Impl;
    std::unique_ptr<Impl> impl;

  public:
    // NTFS changes exist only in private changed sectors over a read-only disk.
    explicit ServicingDisk(int disk_fd);
    // Borrow the layout of a new unpublished disk. Its writer owns the only
    // block cache and the enclosing job controls publication or rollback.
    explicit ServicingDisk(const Layout &unpublished, bool provision_new_esp = false);
    ~ServicingDisk();
    class NtfsCacheScope {
      public:
        NtfsCacheScope();
        ~NtfsCacheScope();
        NtfsCacheScope(const NtfsCacheScope &) = delete;
        NtfsCacheScope &operator=(const NtfsCacheScope &) = delete;
        void flush();
    };
    std::string destination(const std::string &path, const std::string &arch) const;
    void put(const std::string &component, const std::string &name, const std::string &destination,
             std::span<const uint8_t> bytes, std::span<const uint8_t> security = {},
             const std::string &target_name = {}, std::span<const uint8_t> known_sha256 = {});
    void put_blob(const std::string &component, const std::string &name, const std::string &destination,
                  const wt_spill::SpillBlob &blob, std::span<const uint8_t> security = {},
                  const std::string &target_name = {}, std::span<const uint8_t> known_sha256 = {});
    // Unlink a live name of a component's store file (a link its update no
    // longer declares); nothing when the name is already gone. The live copy of a
    // writable template can also hold one of the `earlier` ones; any other
    // content is the machine's and stays.
    void remove_projection(const std::string &component, const std::string &member, const std::string &dir,
                           const std::string &name, const std::vector<std::vector<uint8_t>> &earlier = {});
    // Give the live copy of a writable template the new content, unless the
    // machine changed or removed it (it holds none of the `earlier` templates).
    void refresh_working_copy(const std::string &dir, const std::string &file,
                              const std::vector<std::vector<uint8_t>> &earlier, std::span<const uint8_t> data);
    bool driver_projection(const std::string &component, const std::string &member,
                           const std::string &repository, const std::string &live) const;
    std::vector<uint8_t> basis(const std::string &label, std::span<const uint8_t> hash) const;
    std::optional<std::vector<uint8_t>> first_store_basis(const std::string &label) const;
    bool visit_store_bases(const std::string &label,
                           const std::function<bool(std::vector<uint8_t> &&)> &try_basis) const;
    void delta_resource(const std::string &component, const std::string &file, char kind,
                        std::span<const uint8_t> data);
    void delta_resource_blob(const std::string &component, const std::string &file, char kind,
                             const wt_spill::SpillBlob &blob);
    void versioned_file(const std::string &component, const std::string &file,
                        std::span<const uint8_t> data, std::span<const uint8_t> security = {});
    void versioned_file_blob(const std::string &component, const std::string &file,
                             const wt_spill::SpillBlob &blob, std::span<const uint8_t> security = {});
    void check_recovery_stream(const std::string &component, const std::string &file, size_t size) const;
    void directory(const std::string &dir, std::span<const uint8_t> security, bool owned = true,
                   bool uncompressed = false, uint32_t attributes = 0);
    std::vector<uint8_t> directory_security(const std::string &dir) const;
    // Remove a superseded DriverStore/FileRepository/<repository> folder (hardlinks only).
    void remove_driver_repository(const std::string &repository);
    void remove_oem_inf(const std::string &name);
    // System32\CatRoot\{F750E6C3-...}\oemN.cat, if there.
    void remove_oem_catalog(const std::string &name);
    // Windows\System32\drivers\<name>, a driver image a package's add copied.
    void remove_driver_binary(const std::string &name);
    // Windows\System32\OEMDefaultAssociations.xml (default app associations).
    void remove_default_associations();
    // The NTUSER.DAT of every profile under \Users, each a name hive() and
    // replace_hive() take; "NTUSER", the default profile's, comes first.
    std::vector<std::string> user_profile_hives() const;
    // Bytes \hiberfil.sys takes up, 0 without one.
    uint64_t hibernation_file_size() const;
    void remove_hibernation_file();
    // Free bytes of the Windows volume, and how many of them Windows needs to
    // stay usable (its reserved storage).
    uint64_t free_space() const;
    uint64_t windows_reserve() const;
    // Read-only snapshot of Windows NTFS $Bitmap (0 = free cluster, 1 = allocated).
    bool read_ntfs_bitmap(uint64_t &part_start, uint64_t &part_size, uint32_t &cluster_size,
                          uint64_t &nr_clusters, std::vector<uint8_t> &bitmap) const;
    // Whether DIR/NAME is a regular file: nullopt when that cannot be told.
    std::optional<bool> has_file(const std::string &dir, const std::string &name) const;
    // A purged store entry: 0 servicing\Packages file, 1 WinSxS payload folder,
    // 2 WinSxS\Manifests\<name>.manifest, 3 WinSxS\Catalogs\<name>.cat.
    void remove_store_entry(int kind, const std::string &name);
    // Program Files\WindowsApps\<name> of a deprovisioned AppX package.
    void remove_appx_directory(const std::string &name);
    // Program Files\WindowsApps\<package>\microsoft.system.package.metadata\Custom.data.
    void remove_appx_custom_data(const std::string &package);
    // Security descriptor of a file or folder below Program Files\WindowsApps or
    // ProgramData\Microsoft\Windows\ClipSVC\Install\Apps (read-only).
    std::vector<uint8_t> appx_security(const std::string &path) const;
    // Bytes of such a file or of ProgramData\Microsoft\Windows\AppxProvisioning.xml (read-only).
    // With `exists`, a missing file returns empty and clears it.
    std::vector<uint8_t> appx_file(const std::string &path, size_t limit, bool *exists = nullptr) const;
    // A new folder below Program Files\WindowsApps with an explicit descriptor.
    void appx_directory(const std::string &dir, std::span<const uint8_t> security);
    // Rewrite AppxProvisioning.xml or a ClipSVC license (checked against `before`).
    void replace_appx_state(const std::string &path, std::span<const uint8_t> before,
                            std::span<const uint8_t> after);
    // Hardlink every later file of `paths` (in that order) whose bytes equal an
    // earlier one's to that earlier file; returns {names relinked, bytes freed}.
    std::pair<uint64_t, uint64_t> link_identical_files(const std::vector<std::string> &paths);
    // Read \Windows files in one pass (read-only): visit(index, bytes, errno)
    // for each path in order; errno is ENOENT for a missing file.
    void read_files(const std::vector<std::string> &paths, size_t limit,
                    const std::function<void(size_t, std::span<const uint8_t>, int)> &visit) const;
    // Read all regular files in a \Windows directory matching `suffix` (case-insensitive)
    // in MFT-sorted order with a single directory scan (read-only).
    void read_dir_files(const std::string &dir, const std::string &suffix, size_t limit,
                        const std::function<void(std::string_view, std::span<const uint8_t>)> &visit) const;
    bool has_directory(const std::string &dir) const;
    bool file_equals(const std::string &path, std::span<const uint8_t> expected, size_t limit = 1ULL << 30) const;
    bool files_equal(const std::string &path_a, const std::string &path_b, size_t limit = 1ULL << 30) const;
    // Regular file names (or with `directories`, subdirectory names) in a
    // \Windows directory (read-only). When `include_wof` is true (and
    // `directories` is false), CompactOS/WOF-compressed regular files are
    // included alongside plain regular files.
    std::vector<std::string> list_files(const std::string &dir, bool directories = false,
                                        bool include_wof = false) const;
    // Every regular file under a \Windows directory tree (read-only): path below
    // it, NTFS file id, link count without DOS aliases and unnamed data size.
    struct TreeFile {
        std::string path;
        uint64_t id = 0;
        unsigned links = 0;
        uint64_t size = 0;
    };
    std::vector<TreeFile> walk_files(const std::string &dir) const;
    bool empty_system_mui_cache() const;
    bool has_pending_servicing_xml() const;
    // Returns false only for an absent member during preflight. Existing
    // versioned files must already have the declared DOS attributes.
    bool file_attributes(const std::string &component, const std::string &member,
                         uint32_t flags, bool newly_created);
    void project_efi_transport(const std::string &component, const std::string &file,
                               std::span<const uint8_t> previous, std::span<const uint8_t> image);
    const std::set<std::string> &efi_transports() const;
    void verify_efi_transports(const std::set<std::string> &files) const;
    void metadata(const std::string &dir, const std::string &name, std::span<const uint8_t> data);
    void catalog_link(const std::string &package, const std::string &store_digest = {});
    void package_catalog(const std::string &package, std::span<const uint8_t> bytes);
    void verify_package_catalog(const std::string &package, std::span<const uint8_t> bytes) const;
    // Request the boot file servicing (bfsvc) action; it runs in the last flush_catalogs().
    void service_boot_files();
    // last: false when it only frees memory and the transaction goes on. The boot files
    // of an existing ESP wait then: they must not be newer than a Windows that failed.
    void flush_catalogs(bool last = true);
    // \Windows\System32\catroot2 and its two catalog database directories:
    // relative path (directory as spelled in catroot2_dirs, file name
    // lowercase) to contents.
    std::map<std::string, std::vector<uint8_t>> catroot2_files() const;
    // Replace a CatRoot2 file checked against `before`, create an archived log
    // (empty `before`) or remove one (empty `after`); read back.
    void write_catroot2_file(const std::string &rel, std::span<const uint8_t> before,
                             std::span<const uint8_t> after);
    const CatalogBindings &catalog_bindings() const;
    void verify_catalog_bindings(const CatalogBindings &bindings) const;
    std::vector<uint8_t> package_mum(const std::string &identity) const;
    // A Servicing\Packages member (<package>.mum or .cat) as a MumX container in
    // \Windows\servicing\MumX holds it, or empty. `shared`: the catalog is the
    // container's update.cat (the package has none of its own, or is the rollup).
    std::vector<uint8_t> container_metadata(const std::string &name, bool *shared = nullptr) const;
    // Store a MumX v2 update's metadata container (<update>.mumx.esd) under the
    // rollup package's name as the container spells it; returns that name.
    std::string store_mumx_container(const std::string &package, std::span<const uint8_t> esd);
    std::string store_mumx_container_fd(const std::string &package, int fd, uint64_t offset, uint64_t length,
                                        std::shared_ptr<const MumxCollection> existing = nullptr);
    std::vector<uint8_t> catalog(const std::string &thumbprint) const;
    std::vector<uint8_t> read(const std::string &guest_path, size_t limit) const;
    bool member_projects_to(const std::string &component, const std::string &file,
                            const std::string &destination) const;
    // The store template has `expected_security`, one link, and a separate
    // (or absent) working copy in `working_dir` (a resolved guest directory).
    // The separate working copy of a mutable template new to this image.
    // A new standalone file (a driver store package file, an oemN.inf) with an
    // explicit descriptor, read back. Up to 1 GiB.
    void store_file(const std::string &dir, const std::string &file, std::span<const uint8_t> data,
                    std::span<const uint8_t> security);
    // The same, but a file of that name gets the new content and keeps its descriptor (a newer driver in
    // System32\drivers).
    void replace_file(const std::string &dir, const std::string &file, std::span<const uint8_t> data,
                      std::span<const uint8_t> security);
    void store_file_blob(const std::string &dir, const std::string &file, const wt_spill::SpillBlob &blob,
                         std::span<const uint8_t> security);
    void working_copy(const std::string &dir, const std::string &file, std::span<const uint8_t> data,
                      std::span<const uint8_t> security);
    void check_mutable_template(const std::string &component, const std::string &file,
                                std::span<const uint8_t> expected_security,
                                const std::string &working_dir, const std::string &working_name = {}) const;
    std::vector<uint8_t> store_file_security(const std::string &component, const std::string &file) const;
    std::vector<uint8_t> hive(const std::string &name) const;
    std::shared_ptr<const wt_spill::SpillBlob> hive_blob(const std::string &name) const;
    std::vector<uint8_t> default_user_hive() const;
    std::vector<std::vector<uint8_t>> wmi_mappings() const;
    void use_task_baseline(TaskBaseline &baseline);
    void update_feature_tasks(HiveEdit &software, const std::vector<RegisteredTask> &previous,
                              const std::vector<RegisteredTask> &incoming);
    std::string prove_task_retention(const HiveEdit &software, const RegisteredTask &task) const;
    void task_rewritten(const std::string &uri) const;
    void task_removed(const std::string &uri) const;
    // Whether another component of this chain registered the task anew, or proved
    // it retained under a different declaration.
    bool task_owned_elsewhere(const RegisteredTask &task) const;
    void use_wmi_baseline(WmiBaseline &baseline);
    void use_hive_cache(HiveCache *cache); // nullptr detaches
    HiveCache *hive_cache() const;
    // Write hives changed in the attached cache to NTFS and read them back.
    void flush_hives(bool force_compact = true);
    // Flush dirty hives to NTFS AND clear cached hive blobs/live handles to free RAM.
    void flush_hives_and_clear(bool force_compact = false);
    // Conservative extra RSS (MiB) needed if flush_hives_and_clear(false) runs now.
    size_t estimated_flush_extra_mib() const;
    // Whether this ServicingDisk writes to an unpublished private build image
    // that will be verified end-to-end after reopening (skips per-file readbacks).
    bool fast_build() const noexcept;
    // Serialize any dirty live HiveEdit handles to SpillBlobs and drop all open live handles.
    void release_live_hives();
    // Evict cold idle live hives beyond max_bytes (keeps hot hives open for speed).
    // If non-empty, on_work is invoked once before compacting bloated live hives.
    void trim_live_hives(size_t max_bytes = 210U << 20, const std::function<void()> &on_work = {});
    // Drop per-checkpoint staging/digest caches between chained updates.
    void clear_checkpoint_caches();
    // The live HiveEdit of a machine hive, or nullptr without live_edits.
    std::shared_ptr<HiveEdit> live_hive(const std::string &name);
    void live_hive_committed(const std::string &name);
    void poison_live_hives();
    void prove_wmi_retention(const std::string &mof, std::span<const uint8_t> signed_source) const;
    WmiPage wmi_page(WmiFile file,uint32_t physical,uint32_t minimum_pages) const;
    void replace_hive(const std::string &name, std::span<const uint8_t> before,
                      std::span<const uint8_t> after);
    void replace_hive_blob(const std::string &name, const wt_spill::SpillBlob &before,
                           const wt_spill::SpillBlob &after);
    // Rewrite one native WMI repository file (checked against `before`, read back).
    void replace_wmi_file(const std::string &leaf, std::span<const uint8_t> before,
                          std::span<const uint8_t> after);
    // Streaming-verified WMI replacement (avoids keeping a 60 MiB `before` copy alongside commit).
    void replace_wmi_file_checked(const std::string &leaf, size_t old_size,
                                  const std::array<uint8_t, 32> &old_sha256,
                                  std::span<const uint8_t> after);
    void defer_retained_mof_batch(std::vector<wmi::MofSource> &&batch);
    bool has_deferred_retained_mofs() const;
    void flush_retained_mofs(const std::map<std::string, std::vector<uint8_t>> *preloaded = nullptr);
    // Rewrite a machine Start Menu shortcut or desktop.ini below Start Menu\Programs.
    void replace_start_menu(const std::string &relative, std::span<const uint8_t> before,
                            std::span<const uint8_t> after);
    void replace_sysprep(const std::string &stage, std::span<const uint8_t> before,
                         std::span<const uint8_t> after);
    // Setup's first-boot answer file, \Windows\Panther\unattend.xml (checked replacement, read back).
    void replace_unattend(std::span<const uint8_t> before, std::span<const uint8_t> after);
    // Appends store manifest names to WinSxS\migration.xml; returns how many were new.
    size_t add_migration_manifests(const std::vector<std::string> &names);
    // Removes them again (an uninstalled component); returns how many were listed.
    size_t remove_migration_manifests(const std::vector<std::string> &names);
    size_t edit_migration_manifests(const std::vector<std::string> &names, bool add);
    size_t changed_bytes() const;
};

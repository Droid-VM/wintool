#pragma once
#include "hive_edit.hpp"
#include "servicing_disk.hpp"
#include "user_error.hpp"
#include <cstring>
#include <functional>
#include <json/json.h>
#include <map>
#include <span>
#include <string>
#include <vector>

// Minimal filesystem abstraction used by add_driver_package() so unit tests can
// exercise full INF/DriverDatabase/hive expansion without formatting an NTFS disk.
struct DriverStoreVolume {
    virtual ~DriverStoreVolume() = default;
    virtual bool has_directory(const std::string &dir) const = 0;
    virtual std::vector<std::string> list_files(const std::string &dir) const = 0;
    virtual std::vector<std::string> list_files_including_wof(const std::string &dir) const {
        return list_files(dir);
    }
    virtual std::vector<uint8_t> directory_security(const std::string &dir) const = 0;
    virtual void directory(const std::string &dir, std::span<const uint8_t> security) = 0;
    virtual void store_file(const std::string &dir, const std::string &file, std::span<const uint8_t> data,
                            std::span<const uint8_t> security) = 0;
    virtual std::vector<uint8_t> read_file(const std::string &dir, const std::string &file) const = 0;
    virtual bool file_equals(const std::string &dir, const std::string &file, std::span<const uint8_t> expected) const {
        const auto existing = read_file(dir, file);
        return existing.size() == expected.size() &&
               (expected.empty() || std::memcmp(existing.data(), expected.data(), expected.size()) == 0);
    }
    virtual std::vector<std::string> list_subdirs(const std::string &dir) const {
        (void)dir;
        return {};
    }
    // The same as store_file, but a file of that name gets the new content.
    virtual void replace_file(const std::string &dir, const std::string &file, std::span<const uint8_t> data,
                              std::span<const uint8_t> security) = 0;
};

Json::Value add_driver_package_into(DriverStoreVolume &image, HiveEdit &system, HiveEdit &software, HiveEdit *drivers,
                                    const std::string &inf_path, bool force = false);

// Offline DISM /Add-Driver of one INF package into an ARM64, x64 or x86 image
// (the image's PROCESSOR_ARCHITECTURE picks the NTARM64/NTAMD64/NTX86 models),
// as the image's own driver store imports it (DISM 10.0.28000 runs the
// image's servicing stack; x64 oracle: e2fn on 26200, setupapi.offline.log):
// - the package files in DriverStore\FileRepository\<inf>_<arch>_<hash>
//   (drvstore's hash of the INF bytes), Windows\INF\oemN.inf, and the
//   catalog published as CatRoot\{F750E6C3-...}\oemN.cat;
// - DriverPackages\<package>, DriverInfFiles\oemN.inf and
//   DeviceIds\<enumerator>\<id> in a DriverDatabase, SYSTEM's OemInfMap, and
//   the database's UpdateDate. With a DRIVERS hive that holds a
//   DriverDatabase (26200), a package whose class is not boot- or
//   system-critical is only staged there: no services, no Configurations.
//   Critical packages, and every package of an image without one, go to the
//   SYSTEM DriverDatabase with their configurations and services;
// - SignerName/SignerScore from the catalog signature, verified against the
//   image's ROOT store (unverified: as /ForceUnsigned), CatalogAttributes
//   from its Declarative/Universal/SigningType/KernelMode attributes.
// Devices that this Windows has already and that the package suits better than their driver are marked
// to be installed anew at the next start ("reinstall_marked"). Those that Windows starts from get the new
// driver here ("bound"), as nothing could install it before they are needed; when one cannot, that is the
// error driver_boot_device and nothing is to be written. "update_in_windows" stays empty.
// With `force` every device that the package names gets it here, an older version as well, and a package that is in
// the store already can be chosen again: left to PnP they would get the best one.
// `drivers` is the DRIVERS hive, or null when the image has none.
Json::Value add_driver_package(ServicingDisk &image, HiveEdit &system, HiveEdit &software, HiveEdit *drivers,
                               const std::string &inf_path, bool force = false);

// Offline `devcon install`'s device node: the root-enumerated instance
// ROOT\<NAME>\0000 of HARDWARE_ID (ROOT\<NAME>), with only its HardwareID and
// ConfigFlags CONFIGFLAG_REINSTALL, the state generalize leaves every other
// root device of an install image in (ROOT\VID, ROOT\UMBUS ...). PnP installs
// it from the driver store at first boot, so a staged package (in SYSTEM or
// DRIVERS) must offer the ID; INF staging (DISM /Add-Driver) never creates
// such a node.
Json::Value add_root_device(HiveEdit &system, const HiveEdit *drivers, const std::string &hardware_id);
// The device that has it ("ROOT\PVMPOWER\0000"), or that is named so; empty when there is none.
std::string find_root_device(const HiveEdit &system, const std::string &hardware_id);
// The newest version in the store of every INF, by the name that its maker gave it ("wvdufs.inf" -> "1.0.16.0").
std::map<std::string, std::string> stored_driver_versions(const HiveEdit &system, const HiveEdit *drivers);
// The packages (oemN.inf) made from an INF of that name by the provider of the package `by`, which takes their place.
std::vector<std::string> replaced_drivers(const HiveEdit &system, const HiveEdit *drivers, const std::string &inf,
                                          const std::string &by);
// add_driver_package() without `force` when the image has that very package.
struct DriverPresent : UserError {
    std::string package;
    DriverPresent(const std::string &inf, const std::string &name)
        : UserError("driver_invalid", "cannot use the driver " + inf + ": package already in the driver store: " + name,
                    {{"name", inf}, {"reason", "package already in the driver store: " + name}}),
          package(name) {}
};

// Windows starts from a disk image on a partition of the machine, which winvdisks makes a disk of. Its package must be in
// the store. The device ROOT\winvdisks is added if there is none and gets the best driver of the store, as PnP would do so
// only after that disk is needed; one that has a driver keeps it. The service's Parameters\Boot says where the image is.
// The same call again changes nothing ("changed").
struct BootDisk {
    std::string partition, path, format; // the GUID of the partition, and the file from the root of its file system
    bool writable = true;
    bool update_only = false; // narrow mode: only update existing winvdisks binding's Parameters\Boot
    bool update_format = true; // in update_only mode, false preserves existing Format
    bool update_writable = true; // in update_only mode, false preserves existing Writable
};
// Narrow update of an existing ROOT\winvdisks binding's Parameters\Boot values only.
// Fails with UserError("boot_disk_not_bound", ...) without modifying anything if
// ROOT\winvdisks is missing, unbound, bound to a service other than winvdisks, or
// lacks Services\winvdisks\Parameters\Boot. Never modifies Enum, Control\Class,
// storufs, SOFTWARE, or DRIVERS, and preserves the existing security descriptor of Parameters\Boot.
Json::Value update_boot_disk(HiveEdit &system, const BootDisk &disk);
Json::Value set_boot_disk(const DriverStoreVolume &image, HiveEdit &system, HiveEdit &software, HiveEdit *drivers,
                          const BootDisk &disk);
Json::Value set_boot_disk(ServicingDisk &image, HiveEdit &system, HiveEdit &software, HiveEdit *drivers,
                          const BootDisk &disk);

// The registry's part of remove_driver_package(). `has_file` says whether a package in the store has a file.
struct RemovedDriver {
    std::string published, package;
    std::vector<std::string> service_images; // names in System32\drivers of the removed services
};
// Checks whether FileRepository/<package>/<rel_file> exists (including nested
// subdirectories, case-insensitively), propagating any directory/list I/O errors.
bool driver_store_package_has_file(const DriverStoreVolume &image, const std::string &package,
                                   const std::string &rel_file);

RemovedDriver remove_driver_registration(HiveEdit &system, HiveEdit &software, HiveEdit *drivers, const std::string &name,
                                         const std::function<bool(const std::string &package, const std::string &file)> &has_file,
                                         Json::Value &out);
// Takes the driver from the devices that it drives, before its package goes: they have no service and no driver then,
// and are marked to be installed anew. Returns their names. Windows may not start until one that it needs has a
// driver again; add_driver_package() gives it one.
// The settings of a boot service that are not from its INF are kept with the device's class key, for restore_settings().
void restore_settings(HiveEdit &system, const std::string &control_set, const std::string &class_key);
std::vector<std::string> release_devices(HiveEdit &system, const std::string &control_set, const std::string &published_name);
// After that: those of its "reinstall_marked" devices that Windows starts from get the best driver that is still in the
// store at once, as PnP would come too late, and are listed as "bound" instead. A disk whose driver only added a filter
// is one of Windows' own disk.inf again.
void give_stored_drivers(const DriverStoreVolume &image, HiveEdit &system, HiveEdit &software, HiveEdit *drivers,
                         Json::Value &removed);
// Takes a service that goes out of the filters of all devices and classes: one that is named and not there keeps the
// device from starting.
void drop_filter(HiveEdit &system, const std::string &control_set, const std::string &service);

// Offline DISM /Remove-Driver of one published package (oemN.inf), as the
// reference removal does it: the DriverStore folder, Windows\INF\oemN.inf and
// the published oemN.cat go; so do DriverPackages\<package>,
// DriverInfFiles\oemN.inf, the package's DeviceIds entries (and keys left
// empty) in the database that holds it, the services it alone owns with
// their event log sources, and the global AddReg values it alone owns under
// Setup\PnpResources (with emptied keys). OemInfMap loses the bit and
// UpdateDate is refreshed; GroupOrderList keeps the tags.
Json::Value remove_driver_package(ServicingDisk &image, HiveEdit &system, HiveEdit &software, HiveEdit *drivers,
                                  const std::string &published_name);

// Display names (FriendlyName, falling back to DeviceDesc, with any leading "@inf,%key%;"
// prefix stripped) of the devices in the current control set, keyed by Enum path.
// Devices with neither name are omitted.
std::map<std::string, std::string> read_device_display_names(const HiveEdit &system);
// Top-level "device_names" map for the devices that appear in "bound" or
// "reinstall_marked" of any row in `rows`.
Json::Value driver_device_names(const std::map<std::string, std::string> &all_names, const Json::Value &rows);

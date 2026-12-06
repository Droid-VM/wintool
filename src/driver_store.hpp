#pragma once
#include "hive_edit.hpp"
#include "servicing_disk.hpp"
#include <json/json.h>
#include <string>

// Offline DISM /Add-Driver of one INF package into an ARM64 image, as the
// reference import (dism-add-driver-oracle) lays it out:
// - the package files in DriverStore\FileRepository\<inf>_arm64_<hash>, and
//   Windows\INF\oemN.inf;
// - SYSTEM DriverDatabase: DriverPackages\<package>, DriverInfFiles\oemN.inf,
//   DeviceIds\<enumerator>\<id>, and the root OemInfMap and UpdateDate.
// The package hash is wintool's own (DISM's cannot be reproduced): the first
// 16 hex digits of a SHA-256 over the package's file names and contents.
Json::Value add_driver_package(ServicingDisk &image, HiveEdit &system, HiveEdit &software,
                               const std::string &inf_path);

// Offline `devcon install`'s device node: the root-enumerated instance
// ROOT\<NAME>\0000 of HARDWARE_ID (ROOT\<NAME>), with only its HardwareID and
// ConfigFlags CONFIGFLAG_REINSTALL, the state generalize leaves every other
// root device of an install image in (ROOT\VID, ROOT\UMBUS ...). PnP installs
// it from the driver store at first boot, so a staged package must offer the
// ID; INF staging (DISM /Add-Driver) never creates such a node.
Json::Value add_root_device(HiveEdit &system, const std::string &hardware_id);

// Offline DISM /Remove-Driver of one published package (oemN.inf), as the
// reference removal does it: the DriverStore folder and Windows\INF\oemN.inf
// go; so do DriverPackages\<package>, DriverInfFiles\oemN.inf, the package's
// DeviceIds entries (and keys left empty), the services it alone owns with
// their event log sources, and the global AddReg values it alone owns under
// Setup\PnpResources (with emptied keys). OemInfMap loses the bit and
// UpdateDate is refreshed; GroupOrderList keeps the tags.
Json::Value remove_driver_package(ServicingDisk &image, HiveEdit &system, HiveEdit &software,
                                  const std::string &published_name);

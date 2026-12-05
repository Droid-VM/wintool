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

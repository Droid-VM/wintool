#pragma once
#include <json/json.h>
#include <string>
#include <vector>

// Microsoft Update Catalog (www.catalog.update.microsoft.com): search for
// updates and drivers, list an update's files and download them.
// args: search QUERY [--page N] | files UPDATE_ID | download UPDATE_ID DIR [--extract]
Json::Value run_update_catalog(const std::vector<std::string> &args);

// Download an update's files into the existing directory DIR, each checked
// against the catalog's digest; with unpack, each .cab is also unpacked to
// DIR/<name without .cab>/ (`catalog download UPDATE_ID DIR --extract`).
Json::Value download_update(const std::string &update_id, const std::string &dir, bool unpack);

// Unpack a driver .cab or .zip (chosen by extension) into the existing
// directory DEST; member paths may not leave DEST. Returns the member count.
size_t unpack_driver_archive(const std::string &archive, const std::string &dest);

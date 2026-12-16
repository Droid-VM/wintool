#pragma once
#include <json/json.h>
#include <string>
#include <vector>

// Microsoft Update Catalog (www.catalog.update.microsoft.com): search for
// updates and drivers, list an update's files and download them.
// args: search QUERY [--page N] | files UPDATE_ID | download UPDATE_ID DIR [--extract]
Json::Value run_update_catalog(const std::vector<std::string> &args);

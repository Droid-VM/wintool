#pragma once
#include "servicing_disk.hpp"
#include "uup.hpp"
#include "cbs_plan.hpp"
#include <map>

enum class CbsIntent { stage, install };

// Apply a catalog-backed leaf, or stage a verified package closure. The
// caller owns the verified MSU descriptor and decides whether to publish.
Json::Value apply_cbs_package(int msu, const std::string &package, ServicingDisk &disk,
                              std::map<std::string, std::string> &previous, UupProgress progress,
                              CbsIntent intent = CbsIntent::install);

// Execute a catalog-pinned action produced by select_cbs_roots. The caller
// owns the private disk transaction and publishes only a completed rollup.
Json::Value apply_selected_cbs_package(int msu, const std::string &package,
                                       const CbsPackageAction &action, ServicingDisk &disk,
                                       std::map<std::string, std::string> &prior, UupProgress progress);

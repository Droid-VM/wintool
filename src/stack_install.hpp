#pragma once
#include "cbs.hpp"
#include "servicing_disk.hpp"
#include "update_metadata.hpp"
#include "uup.hpp"

// All inputs were verified against the catalog lock or the SSU's package CAT.
// Staging writes to the caller's transaction, never to a host system directory.
Json::Value stage_stack(ServicingDisk &target, StackContents &archive, const StackPlan &plan,
                        UupProgress progress, bool install = false);

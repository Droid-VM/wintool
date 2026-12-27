// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <string>
#include <vector>

// disk serve DISK | --partitions DEV[,DEV...] [--read-only]: a block device of the
// kernel with the content of a disk image, or of partitions, until SIGTERM or the
// end of stdin. `args` follow "serve".
int serve_command(const std::vector<std::string> &args);

#pragma once
#include <csignal>
#include <cstdint>
#include <json/json.h>
#include <string>
#include <vector>
#include <wimlib.h>

struct Source;

using ExportProgressFn = void (*)(const char *phase, uint64_t done, uint64_t total);

struct IsoFileEntry {
    std::string iso_path; // e.g. "sources/install.wim" (forward slashes, no leading slash)
    std::string host_path; // if non-empty, streamed from this host file
    std::vector<uint8_t> data; // used when host_path is empty
    uint64_t size = 0; // populated automatically from host_path or data
};

Json::Value export_wim_or_esd(WIMStruct *src_wim, unsigned index, const std::string &output,
                              const std::string &format, Json::Value origin,
                              ExportProgressFn progress, volatile sig_atomic_t *stop_flag,
                              bool force_bootable = false);

Json::Value export_iso_from_wim(Source *source, WIMStruct *src_wim, unsigned index,
                                const std::string &output, Json::Value origin,
                                ExportProgressFn progress, volatile sig_atomic_t *stop_flag);

Json::Value export_wim_or_esd_from_ntfs(const std::string &image_name, const std::string &output,
                                        const std::string &format, Json::Value origin,
                                        ExportProgressFn progress, volatile sig_atomic_t *stop_flag);

Json::Value export_iso_from_ntfs(const std::string &image_name, bool is_arm64, const std::string &output,
                                 Json::Value origin, ExportProgressFn progress,
                                 volatile sig_atomic_t *stop_flag);

void write_bootable_iso(const std::vector<IsoFileEntry> &entries, const std::string &efisys_iso_path,
                        const std::string &volume_id, const std::string &output,
                        ExportProgressFn progress, volatile sig_atomic_t *stop_flag);

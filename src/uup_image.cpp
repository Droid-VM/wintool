#include "uup_image.hpp"
#include <wimlib.h>
#include <array>
#include <algorithm>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using Handle = std::unique_ptr<WIMStruct, decltype(&wimlib_free)>;
void checked(int status, const char *what) {
    if (status)
        throw std::runtime_error(std::string(what) + ": " +
                                 wimlib_get_error_string(static_cast<wimlib_error_code>(status)));
}
Handle open_image(int fd) {
    WIMStruct *p = nullptr;
    auto name = "/proc/self/fd/" + std::to_string(fd);
    checked(wimlib_open_wim(name.c_str(), WIMLIB_OPEN_FLAG_ERROR_IF_SPLIT, &p),
            "open cached WIM resource");
    return Handle(p, wimlib_free);
}
struct Streams {
    uint64_t entries = 0, missing = 0;
    std::array<uint8_t, 20> first_missing{};
};
int count_streams(const wimlib_dir_entry *entry, void *context) {
    auto &s = *static_cast<Streams *>(context);
    ++s.entries;
    for (uint64_t i = 0; i <= entry->num_named_streams; i++) {
        const auto &res = entry->streams[i].resource;
        if (res.is_missing && s.missing++ == 0)
            std::copy_n(res.sha1_hash, s.first_missing.size(), s.first_missing.begin());
    }
    return 0;
}
} // namespace
Json::Value inspect_uup_image(std::span<const int> fds, unsigned index) {
    if (fds.empty())
        throw std::runtime_error("missing metadata WIM");
    auto image = open_image(fds[0]);
    wimlib_wim_info info{};
    checked(wimlib_get_wim_info(image.get(), &info), "inspect cached WIM");
    if (index == 0 || index > info.image_count)
        throw std::runtime_error("invalid metadata WIM index (image count " +
                                 std::to_string(info.image_count) + ")");
    std::vector<Handle> sources;
    std::vector<WIMStruct *> refs;
    for (int fd : fds.subspan(1)) {
        sources.push_back(open_image(fd));
        refs.push_back(sources.back().get());
    }
    if (!refs.empty())
        checked(wimlib_reference_resources(image.get(), refs.data(), refs.size(), 0),
                "attach UUP resource WIMs");
    Streams streams;
    checked(wimlib_iterate_dir_tree(image.get(), index, "/", WIMLIB_ITERATE_DIR_TREE_FLAG_RECURSIVE,
                                    count_streams, &streams),
            "inspect UUP stream references");
    Json::Value result;
    result["index"] = index;
    result["image_count"] = info.image_count;
    auto prop = [&](const char *k) {
        auto p = wimlib_get_image_property(image.get(), index, k);
        return p ? std::string(p) : std::string();
    };
    result["name"] = prop("NAME");
    result["edition"] = prop("WINDOWS/EDITIONID");
    result["language"] = prop("WINDOWS/LANGUAGES/DEFAULT");
    result["base_build"] = prop("WINDOWS/VERSION/BUILD");
    auto arch = prop("WINDOWS/ARCH");
    result["architecture"] = arch == "12" ? "arm64" : arch == "9" ? "amd64" : arch == "0" ? "x86" : arch;
    result["attached_resource_files"] = Json::UInt64(refs.size());
    result["tree_entries"] = Json::UInt64(streams.entries);
    result["missing_stream_references"] = Json::UInt64(streams.missing);
    result["wim_resources_complete"] = streams.missing == 0;
    if (streams.missing) {
        std::string h;
        for (auto n : streams.first_missing) {
            constexpr char d[] = "0123456789abcdef";
            h += d[n >> 4];
            h += d[n & 15];
        }
        result["first_missing_wim_blob_sha1"] = std::move(h);
    }
    result["missing_boot_paths"] = Json::arrayValue;
    for (auto p : {"/Windows/Boot/EFI/bootmgfw.efi", "/Windows/System32/config/BCD-Template",
                   "/Windows/System32/winload.efi"}) {
        auto noop = +[](const wimlib_dir_entry *, void *) { return 0; };
        int status = wimlib_iterate_dir_tree(
            image.get(), index, p, WIMLIB_ITERATE_DIR_TREE_FLAG_RESOURCES_NEEDED, noop, nullptr);
        if (status == WIMLIB_ERR_PATH_DOES_NOT_EXIST || status == WIMLIB_ERR_RESOURCE_NOT_FOUND)
            result["missing_boot_paths"].append(p);
        else
            checked(status, "inspect UEFI boot inputs");
    }
    // Resource lookup cannot establish servicing, the applied build/UBR or first boot.
    result["deployment_status"] = streams.missing ? "missing_wim_resources" : "deployment_not_validated";
    result["deployable"] = false;
    return result;
}

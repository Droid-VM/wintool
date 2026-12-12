#include "psf.hpp"
#include "update_metadata.hpp"
#include <wimlib.h>
#include <algorithm>
#include <cctype>
#include <memory>
#include <stdexcept>
#include <sys/stat.h>

MsuParts locate_msu(int fd) {
    struct Pair {
        std::string wim, psf;
        wimlib_resource_entry metadata{}, payload{}, deployment{}, stack{}, mumx{};
        std::exception_ptr error;
    } data;
    auto visit = +[](const wimlib_dir_entry *e, void *ctx) {
        auto &p = *static_cast<Pair *>(ctx);
        try {
            std::string name = e->filename ? e->filename : "";
            std::transform(name.begin(), name.end(), name.begin(),
                           [](unsigned char c) { return char(std::tolower(c)); });
            if (name.starts_with("ssu-") && name.ends_with(".cab")) {
                if (p.stack.uncompressed_size)
                    throw std::runtime_error("ambiguous servicing stack cabinet");
                p.stack = e->streams[0].resource;
                return 0;
            }
            if (name == "desktopdeployment.cab") {
                if (p.deployment.uncompressed_size)
                    throw std::runtime_error("ambiguous deployment cabinet");
                p.deployment = e->streams[0].resource;
                return 0;
            }
            if (name.starts_with("windows") && name.ends_with(".mumx.esd")) {
                if (p.mumx.uncompressed_size)
                    throw std::runtime_error("ambiguous MumX container");
                p.mumx = e->streams[0].resource;
                return 0;
            }
            if (!name.starts_with("windows") || !(name.ends_with(".wim") || name.ends_with(".psf")))
                return 0;
            auto &res = e->streams[0].resource;
            auto &stem = name.ends_with(".wim") ? p.wim : p.psf;
            if (!stem.empty() || res.part_number != 1 || res.packed || res.is_missing ||
                res.is_compressed || !res.uncompressed_size ||
                res.uncompressed_size != res.compressed_size)
                throw std::runtime_error("unsupported or ambiguous MSU payload layout");
            (name.ends_with(".wim") ? p.metadata : p.payload) = res;
            stem = name.substr(0, name.size() - 4);
            return 0;
        } catch (...) {
            p.error = std::current_exception();
            return 1;
        }
    };
    WIMStruct *w = nullptr;
    auto path = "/proc/self/fd/" + std::to_string(fd);
    if (wimlib_open_wim(path.c_str(), WIMLIB_OPEN_FLAG_ERROR_IF_SPLIT, &w))
        throw std::runtime_error("MSU is not a readable standalone WIM");
    std::unique_ptr<WIMStruct, decltype(&wimlib_free)> outer(w, wimlib_free);
    wimlib_wim_info info{};
    if (wimlib_get_wim_info(w, &info) || info.image_count != 1)
        throw std::runtime_error("invalid MSU image count");
    auto rc = wimlib_iterate_dir_tree(w, 1, "/", WIMLIB_ITERATE_DIR_TREE_FLAG_CHILDREN, visit, &data);
    if (data.error)
        std::rethrow_exception(data.error);
    if (rc || data.wim.empty() || data.wim != data.psf)
        throw std::runtime_error("missing paired LCU WIM/PSF");
    struct stat st{};
    if (fstat(fd, &st) || st.st_size <= 0)
        throw std::runtime_error("invalid MSU size");
    for (auto r : {data.metadata, data.payload, data.deployment, data.stack, data.mumx})
        if (r.is_missing || r.packed || r.is_compressed || r.uncompressed_size != r.compressed_size ||
            r.offset > uint64_t(st.st_size) || r.uncompressed_size > uint64_t(st.st_size) - r.offset)
            throw std::runtime_error("MSU payload outside container");
    MsuParts parts{{data.metadata.offset, data.metadata.uncompressed_size},
                   {data.payload.offset, data.payload.uncompressed_size},
                   {data.deployment.offset, data.deployment.uncompressed_size},
                   {data.stack.offset, data.stack.uncompressed_size},
                   {data.mumx.offset, data.mumx.uncompressed_size}};
    // A MumX v1 container (26100.9457) beside a WIM that still holds every
    // .mum and .cat is not a metadata container: the update is serviced from
    // its loose members, as the packages before 9974 keep theirs.
    if (parts.mumx.length && !mumx_container_v2(fd, parts.mumx))
        parts.mumx = {};
    return parts;
}
ExpressPayload open_express_payload(int fd) {
    auto parts = locate_msu(fd);
    return {read_express_index(fd, parts.metadata.offset, parts.metadata.length), parts.psf.offset,
            parts.psf.length};
}

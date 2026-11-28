#include "uup_image.hpp"
#include "cabinet.hpp"
#include <openssl/evp.h>
#include <deque>
#include <set>
#include <strings.h>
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
using Hash = std::array<uint8_t, 20>;
using Consumer = int (*)(const void *, size_t, void *);
struct CabBlob {
    Cabinet *cab;
    size_t index;
};
extern "C" int wt_wim_reference_blob(WIMStruct *, const uint8_t *, uint64_t, uint64_t, void *,
                                     int (*)(void *, uint64_t, Consumer, void *));
int read_cab_blob(void *source, uint64_t size, Consumer consume, void *ctx) noexcept {
    auto &b = *static_cast<CabBlob *>(source);
    try {
        b.cab->stream(b.index, [&](auto data) {
            auto n = std::min<uint64_t>(size, data.size());
            if (n) {
                if (auto err = consume(data.data(), n, ctx))
                    throw err;
                size -= n;
            }
        });
        return size ? WIMLIB_ERR_READ : 0;
    } catch (int code) {
        return code;
    } catch (...) {
        return WIMLIB_ERR_READ;
    }
}
struct Streams {
    uint64_t entries = 0, missing = 0;
    Hash first_missing{};
    std::set<Hash> *wanted = nullptr;
};
int count_streams(const wimlib_dir_entry *entry, void *context) {
    auto &s = *static_cast<Streams *>(context);
    ++s.entries;
    for (uint64_t i = 0; i <= entry->num_named_streams; i++) {
        const auto &res = entry->streams[i].resource;
        if (res.is_missing) {
            Hash h;
            std::copy_n(res.sha1_hash, h.size(), h.begin());
            if (s.missing++ == 0)
                s.first_missing = h;
            if (s.wanted) {
                try {
                    s.wanted->insert(h);
                } catch (...) {
                    return WIMLIB_ERR_NOMEM;
                }
                if (s.wanted->size() > 1000000)
                    return WIMLIB_ERR_NOMEM;
            }
        }
    }
    return 0;
}
} // namespace
struct UupImage::Impl {
    std::vector<Handle> sources;
    std::vector<std::unique_ptr<Cabinet>> cabinets;
    std::deque<CabBlob> external;
    Handle image{nullptr, wimlib_free};
    wimlib_wim_info info{};
    std::string prop(unsigned i, const char *k) const {
        auto *v = wimlib_get_image_property(image.get(), i, k);
        return v ? v : "";
    }
};
UupImage::UupImage(std::span<const int> fds) : impl(std::make_unique<Impl>()) {
    if (fds.empty())
        throw std::runtime_error("missing metadata WIM");
    auto &s = *impl;
    s.image = open_image(fds.front());
    checked(wimlib_get_wim_info(handle(), &s.info), "inspect cached WIM");
    std::vector<WIMStruct *> refs;
    for (auto fd : fds.subspan(1)) {
        s.sources.push_back(open_image(fd));
        refs.push_back(s.sources.back().get());
    }
    if (!refs.empty())
        checked(wimlib_reference_resources(handle(), refs.data(), refs.size(), 0),
                "attach UUP resource WIMs");
}
UupImage::~UupImage() = default;
WIMStruct *UupImage::handle() const {
    return impl->image.get();
}
unsigned UupImage::select(const std::string &arch, const std::string &edition,
                          const std::string &language, const std::string &version) const {
    unsigned found = 0;
    for (unsigned i = 1; i <= impl->info.image_count; i++) {
        auto p = [&](const char *k) { return impl->prop(i, k); };
        auto a = p("WINDOWS/ARCH");
        if (!((a == "12" && arch == "arm64") || (a == "9" && arch == "amd64")) ||
            strcasecmp(p("WINDOWS/EDITIONID").c_str(), edition.c_str()) ||
            strcasecmp(p("WINDOWS/LANGUAGES/DEFAULT").c_str(), language.c_str()))
            continue;
        auto v = p("WINDOWS/VERSION/MAJOR") + "." + p("WINDOWS/VERSION/MINOR") + "." +
                 p("WINDOWS/VERSION/BUILD") + "." + p("WINDOWS/VERSION/SPBUILD");
        if (v != version)
            continue;
        if (found)
            throw std::runtime_error("ambiguous installed OS image");
        found = i;
    }
    if (!found)
        throw std::runtime_error(
            "no installed OS index matches CompDB architecture, edition, language and base version " +
            version);
    return found;
}
void UupImage::attach_cabinets(unsigned index, std::span<const int> cabs, UupProgress progress) {
    std::set<Hash> wanted;
    Streams scan;
    scan.wanted = &wanted;
    checked(wimlib_iterate_dir_tree(handle(), index, "/", WIMLIB_ITERATE_DIR_TREE_FLAG_RECURSIVE,
                                    count_streams, &scan),
            "enumerate missing WIM resources");
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> sha(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!sha)
        throw std::bad_alloc();
    uint64_t expanded = 0;
    for (size_t n = 0; n < cabs.size() && !wanted.empty(); ++n) {
        auto cab = std::make_unique<Cabinet>(cabs[n]);
        auto before = impl->external.size();
        for (size_t i = 0; i < cab->count() && !wanted.empty(); i++) {
            auto size = cab->length(i);
            if (!size)
                continue;
            if ((expanded += size) > (32ULL << 30))
                throw std::runtime_error("CAB resources exceed expanded size limit");
            if (EVP_DigestInit_ex(sha.get(), EVP_sha1(), nullptr) != 1)
                throw std::runtime_error("cannot initialize WIM resource digest");
            cab->stream(i, [&](auto chunk) {
                if (EVP_DigestUpdate(sha.get(), chunk.data(), chunk.size()) != 1)
                    throw std::runtime_error("cannot hash CAB member");
            });
            Hash h;
            unsigned length;
            if (EVP_DigestFinal_ex(sha.get(), h.data(), &length) != 1 || length != h.size())
                throw std::runtime_error("cannot finalize CAB member hash");
            if (!wanted.erase(h))
                continue;
            auto &b = impl->external.emplace_back(CabBlob{cab.get(), i});
            checked(wt_wim_reference_blob(handle(), h.data(), size, impl->external.size(), &b,
                                          read_cab_blob),
                    "attach CAB member to WIM");
        }
        if (impl->external.size() != before)
            impl->cabinets.push_back(std::move(cab));
        progress("index_cabinets", n + 1, cabs.size());
    }
}
Json::Value UupImage::inspect(unsigned index) const {
    auto &image = impl->image;
    auto &info = impl->info;
    if (index == 0 || index > info.image_count)
        throw std::runtime_error("invalid metadata WIM index (image count " +
                                 std::to_string(info.image_count) + ")");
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
    result["attached_resource_files"] = Json::UInt64(impl->sources.size());
    result["cab_resource_blobs"] = Json::UInt64(impl->external.size());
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

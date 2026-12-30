#pragma once
#include <algorithm>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include "spill_store.hpp"

struct UpdateRange {
    uint64_t offset{}, length{};
};
struct MsuParts {
    UpdateRange metadata, psf, deployment, stack;
    UpdateRange mumx; // <update>.mumx.esd of a MumX v2 update, or empty
};
MsuParts locate_msu(int fd);
// A top-level member of an MSU WIM by name (case-insensitive), stored uncompressed.
UpdateRange msu_member(int fd, const std::string &name);
// Whether the MSU's .mumx.esd is a MumX v2 container (v1 duplicates the WIM).
bool mumx_container_v2(int fd, UpdateRange esd);

class MumxCollection;
class PackageMetadata {
    mutable std::once_flag manifest_stems_once_;
    mutable std::string manifest_stem_buf_;
    mutable std::vector<std::pair<uint32_t, uint32_t>> manifest_stem_spans_;

  public:
    virtual ~PackageMetadata() = default;
    // Cached lowercase stem index (<name> before the trailing _<hash>.manifest),
    // built lazily once on first payload-prerequisite query instead of rebuilding
    // a 100k-entry std::set on every package.
    bool has_manifest_stem(std::string_view lower_stem) const {
        std::call_once(manifest_stems_once_, [&] {
            auto all = names(".manifest");
            manifest_stem_spans_.reserve(all.size());
            size_t total = 0;
            for (const auto &n : all)
                total += n.size();
            manifest_stem_buf_.reserve(total);
            for (const auto &n : all) {
                if (n.size() <= 9)
                    continue;
                size_t cut = n.rfind('_', n.size() - 10);
                if (cut == std::string::npos)
                    continue;
                uint32_t off = static_cast<uint32_t>(manifest_stem_buf_.size());
                uint32_t len = static_cast<uint32_t>(cut);
                manifest_stem_buf_.resize(off + len);
                for (uint32_t i = 0; i < len; ++i) {
                    unsigned char ch = static_cast<unsigned char>(n[i]);
                    manifest_stem_buf_[off + i] = static_cast<char>(ch >= 'A' && ch <= 'Z' ? ch + 32 : ch);
                }
                manifest_stem_spans_.emplace_back(off, len);
            }
            auto sv = [&](std::pair<uint32_t, uint32_t> p) {
                return std::string_view(manifest_stem_buf_.data() + p.first, p.second);
            };
            std::sort(manifest_stem_spans_.begin(), manifest_stem_spans_.end(),
                      [&](auto a, auto b) { return sv(a) < sv(b); });
            manifest_stem_spans_.erase(
                std::unique(manifest_stem_spans_.begin(), manifest_stem_spans_.end(),
                            [&](auto a, auto b) { return sv(a) == sv(b); }),
                manifest_stem_spans_.end());
        });
        auto sv = [&](std::pair<uint32_t, uint32_t> p) {
            return std::string_view(manifest_stem_buf_.data() + p.first, p.second);
        };
        auto it = std::lower_bound(manifest_stem_spans_.begin(), manifest_stem_spans_.end(), lower_stem,
                                   [&](auto p, std::string_view key) { return sv(p) < key; });
        return it != manifest_stem_spans_.end() && sv(*it) == lower_stem;
    }
    virtual std::shared_ptr<const MumxCollection> mumx_shared() const { return nullptr; }
    virtual std::string exact_manifest(const std::string &prefix) const = 0;
    // Batch independent reads when the source is a solid WIM; memory-backed
    // sources already provide cheap random access.
    virtual void prefetch_members(const std::vector<std::string> &) const {}
    virtual void preload_members(const std::vector<std::string> &) const {}
    virtual void finish_preload() const {}
    virtual void clear_cache() const {}
    // Release all metadata indexes, caches, and spill buffers once the payload
    // loop and wrapper registration have finished and this object will not be
    // queried again.
    virtual void release_all() const {
        clear_cache();
        manifest_stem_buf_.clear();
        manifest_stem_buf_.shrink_to_fit();
        manifest_stem_spans_.clear();
        manifest_stem_spans_.shrink_to_fit();
    }
    virtual void set_chunk_cache_budget(size_t) const {}
    struct ScopedChunkCacheBudget {
        const PackageMetadata &meta;
        size_t restore_bytes;
        bool active = false;
        ScopedChunkCacheBudget(const PackageMetadata &m, size_t budget_bytes, size_t restore = 64U << 20)
            : meta(m), restore_bytes(restore) {
            if (budget_bytes != restore_bytes) {
                meta.set_chunk_cache_budget(budget_bytes);
                active = true;
            }
        }
        ScopedChunkCacheBudget(const ScopedChunkCacheBudget &) = delete;
        ScopedChunkCacheBudget &operator=(const ScopedChunkCacheBudget &) = delete;
        ~ScopedChunkCacheBudget() {
            if (active)
                meta.set_chunk_cache_budget(restore_bytes);
        }
    };
    void prefetch_mums(const std::vector<std::string> &packages) const {
        std::vector<std::string> members;
        members.reserve(packages.size());
        for (const auto &p : packages)
            members.push_back(p + ".mum");
        prefetch_members(members);
    }
    // The catalog that signs <package>.mum. Most packages of a MumX v2 update
    // have no catalog of their own; its update.cat lists their .mum.
    std::vector<uint8_t> catalog(const std::string &package, size_t limit = 64U << 20) const {
        auto own = package + ".cat";
        return read(!contains(own) && contains("update.cat") ? std::string("update.cat") : own, limit);
    }
    virtual std::vector<std::string> names(const std::string &suffix) const = 0;
    virtual bool contains(const std::string &name) const = 0;
    virtual std::optional<uint64_t> member_size(const std::string &) const { return std::nullopt; }
    virtual std::vector<uint8_t> read(const std::string &name, size_t limit) const = 0;
};
// Bounded view of the LCU's metadata WIM.
class UpdateMetadata final : public PackageMetadata {
    struct Impl;
    std::unique_ptr<Impl> impl;

  public:
    // `container`: the update's .mumx.esd, which holds the .mum and .cat
    // members the WIM lacks (MumX v2).
    UpdateMetadata(int fd, UpdateRange range, UpdateRange container = {});
    ~UpdateMetadata() override;
    std::shared_ptr<const MumxCollection> mumx_shared() const override;
    void prefetch_members(const std::vector<std::string> &members) const override;
    void preload_members(const std::vector<std::string> &members) const override;
    void finish_preload() const override;
    void clear_cache() const override;
    void release_all() const override;
    void set_chunk_cache_budget(size_t bytes) const override;
    std::string exact_manifest(const std::string &prefix) const override;
    bool contains(const std::string &name) const override;
    std::vector<uint8_t> read(const std::string &name, size_t limit) const override;
    std::vector<std::string> names(const std::string &suffix) const override;
};
// Bounded view of an LCU's metadata CAB (Windows 11 21H2 / Windows 10 express
// LCU whose .mum, .cat, .manifest, and express.psf.cix.xml are packed in a
// cabinet instead of a WIM). Reads the cabinet once in folder order into a
// compressed SpillFile so random member reads stay fast with bounded RAM.
class CabinetMetadata final : public PackageMetadata {
    struct Impl;
    std::unique_ptr<Impl> impl;

  public:
    CabinetMetadata(int fd, std::shared_ptr<wt_spill::SpillFile> *express_cix_out = nullptr);
    ~CabinetMetadata() override;
    void release_all() const override;
    std::string exact_manifest(const std::string &prefix) const override;
    bool contains(const std::string &name) const override;
    std::optional<uint64_t> member_size(const std::string &name) const override;
    std::vector<uint8_t> read(const std::string &name, size_t limit) const override;
    std::vector<std::string> names(const std::string &suffix) const override;
};
// SSU CIX members may reference another member as their basis. Expose only
// verified results, with no temporary CAB expansion on the host filesystem.
class StackContents final : public PackageMetadata {
    std::map<std::string, std::vector<uint8_t>> files;

  public:
    StackContents(int fd, UpdateRange range, const std::string &expected_sha256);
    std::string exact_manifest(const std::string &prefix) const override;
    bool contains(const std::string &name) const override;
    std::vector<uint8_t> read(const std::string &name, size_t limit) const override;
    std::vector<std::string> names(const std::string &suffix) const override;
    size_t count() const {
        return files.size();
    }
};
// A complete CBS package cabinet (a UUP Feature on Demand such as
// OpenSSH-Server-Package~31bf3856ad364e35~arm64~~.cab): update.mum, each
// package's .mum and .cat, the component manifests, and every file whole under
// its store name. Held in memory (at most 1 GiB). The catalogs and the owning
// manifests' digests verify its members, not the cabinet.
class PackageCabinet final : public PackageMetadata {
    std::map<std::string, std::vector<uint8_t>> files; // by lowercase name
    std::map<std::string, std::string> spelled;         // lowercase name to the cabinet's
    wt_spill::HeldMemory held;

  public:
    explicit PackageCabinet(int fd);
    // Members already read, by their path in the package (a package ESD's image).
    explicit PackageCabinet(std::map<std::string, std::vector<uint8_t>> members);
    std::string exact_manifest(const std::string &prefix) const override;
    bool contains(const std::string &name) const override;
    std::optional<uint64_t> member_size(const std::string &name) const override;
    std::vector<uint8_t> read(const std::string &name, size_t limit) const override;
    std::vector<std::string> names(const std::string &suffix) const override;
    // The package update.mum declares, by its <identity>.mum twin in the cabinet.
    std::string root_package() const;
};
// Every file of a cabinet with a _manifest_.cix.xml (members whole or as deltas
// against each other), checked against its digests, by name with forward slashes.
class Cabinet;
std::map<std::string, std::vector<uint8_t>> expand_cix_cabinet(Cabinet &cab);
// A complete CBS package file: a cabinet, the .msu that wraps one next to a
// WSUSSCAN.cab (a .NET Framework update), or a WIM/ESD of one image with the
// same members (a UUP language pack such as
// Microsoft-Windows-Client-LanguagePack-Package~31bf3856ad364e35~amd64~zh-CN~.esd).
std::unique_ptr<PackageCabinet> open_package_file(int fd);
std::vector<uint8_t> manifest_dictionary(int fd, UpdateRange deployment);
// The DCM manifest dictionary of a servicing stack's wcp.dll.
std::vector<uint8_t> wcp_manifest_dictionary(std::span<const uint8_t> wcp_dll);
std::vector<uint8_t> decode_manifest(std::span<const uint8_t> dictionary,
                                     std::span<const uint8_t> member);
size_t verify_stack(int fd, UpdateRange range, const std::string &expected_sha256);

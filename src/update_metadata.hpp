#pragma once
#include <cstdint>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <vector>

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
  public:
    virtual ~PackageMetadata() = default;
    virtual std::shared_ptr<const MumxCollection> mumx_shared() const { return nullptr; }
    virtual std::string exact_manifest(const std::string &prefix) const = 0;
    // Batch independent reads when the source is a solid WIM; memory-backed
    // sources already provide cheap random access.
    virtual void prefetch_members(const std::vector<std::string> &) const {}
    virtual void clear_cache() const {}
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
    void clear_cache() const override;
    std::string exact_manifest(const std::string &prefix) const override;
    bool contains(const std::string &name) const override;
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

  public:
    explicit PackageCabinet(int fd);
    // Members already read, by their path in the package (a package ESD's image).
    explicit PackageCabinet(std::map<std::string, std::vector<uint8_t>> members);
    std::string exact_manifest(const std::string &prefix) const override;
    bool contains(const std::string &name) const override;
    std::vector<uint8_t> read(const std::string &name, size_t limit) const override;
    std::vector<std::string> names(const std::string &suffix) const override;
    // The package update.mum declares, by its <identity>.mum twin in the cabinet.
    std::string root_package() const;
};
// A complete CBS package file: a cabinet, or a WIM/ESD of one image with the
// same members (a UUP language pack such as
// Microsoft-Windows-Client-LanguagePack-Package~31bf3856ad364e35~amd64~zh-CN~.esd).
std::unique_ptr<PackageCabinet> open_package_file(int fd);
std::vector<uint8_t> manifest_dictionary(int fd, UpdateRange deployment);
// The DCM manifest dictionary of a servicing stack's wcp.dll.
std::vector<uint8_t> wcp_manifest_dictionary(std::span<const uint8_t> wcp_dll);
std::vector<uint8_t> decode_manifest(std::span<const uint8_t> dictionary,
                                     std::span<const uint8_t> member);
size_t verify_stack(int fd, UpdateRange range, const std::string &expected_sha256);

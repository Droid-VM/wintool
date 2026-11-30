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
};
MsuParts locate_msu(int fd);

class PackageMetadata {
  public:
    virtual ~PackageMetadata() = default;
    virtual std::string exact_manifest(const std::string &prefix) const = 0;
    // Batch independent reads when the source is a solid WIM; memory-backed
    // sources already provide cheap random access.
    virtual void prefetch_members(const std::vector<std::string> &) const {}
    void prefetch_mums(const std::vector<std::string> &packages) const {
        std::vector<std::string> members;
        members.reserve(packages.size());
        for (const auto &p : packages)
            members.push_back(p + ".mum");
        prefetch_members(members);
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
    UpdateMetadata(int fd, UpdateRange range);
    ~UpdateMetadata() override;
    void prefetch_members(const std::vector<std::string> &members) const override;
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
std::vector<uint8_t> manifest_dictionary(int fd, UpdateRange deployment);
std::vector<uint8_t> decode_manifest(std::span<const uint8_t> dictionary,
                                     std::span<const uint8_t> member);
size_t verify_stack(int fd, UpdateRange range, const std::string &expected_sha256);

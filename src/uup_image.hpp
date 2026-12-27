#pragma once
#include "uup.hpp"
#include <wimlib.h>
#include <memory>
#include <functional>
#include <span>

class UupImage {
    struct Impl;
    std::unique_ptr<Impl> impl;

  public:
    // All fds are verified original cache objects; the first WIM contains the image metadata.
    explicit UupImage(std::span<const int> wims);
    ~UupImage();
    unsigned select(const std::string &arch, const std::string &edition, const std::string &language,
                    const std::string &os_version) const;
    void attach_cabinets(unsigned index, std::span<const int> cabs, UupProgress progress);
    Json::Value inspect(unsigned index) const;
    std::vector<uint8_t> read(unsigned index, const std::string &path, size_t limit) const;
    std::vector<uint8_t> read_wbem_source(unsigned index, const std::string &path, size_t limit) const;
    void read_wbem_all(unsigned index,
                       const std::function<void(const std::string &, std::span<const uint8_t>)> &visit) const;
    WIMStruct *handle() const;
};
class ServicingDisk;
struct UupServicing {
    // Work on the WIM-applied NTFS of a private disk, then attest the reopened
    // disk independently before linking the destination inode.
    std::function<void()> release_source;
    std::function<Json::Value(ServicingDisk &)> apply;
    std::function<void(const ServicingDisk &)> verify;
    // Provision apps after that, or on an image without updates, where apply
    // and verify are empty.
    std::function<Json::Value(ServicingDisk &)> provision;
    std::function<void(const ServicingDisk &)> verify_apps;
    // Bytes the updates and apps need on the volume besides the image.
    uint64_t space = 0;
};
// The disk writer borrows a complete resource set; it never exports install.wim.
Json::Value write_uup_disk(WIMStruct *image, unsigned index, const std::string &output,
                           unsigned size_mib, unsigned sector, Json::Value origin,
                           const UupServicing *servicing = nullptr,
                           const std::string &format = "qcow2", bool dynamic = false);

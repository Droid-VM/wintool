#pragma once
#include "uup.hpp"
#include <wimlib.h>
#include <memory>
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
    WIMStruct *handle() const;
};
// The disk writer borrows a complete resource set; it never exports install.wim.
Json::Value write_uup_disk(WIMStruct *image, unsigned index, const std::string &output,
                           unsigned size_mib, Json::Value origin);

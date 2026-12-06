#include "wmi_baseline.hpp"
#include <openssl/evp.h>
#include <stdexcept>
#include <string_view>
namespace {
const std::string wbem = "/Windows/System32/wbem/";
void require(bool ok, const std::string &why) {
    if (!ok)
        throw std::runtime_error("canonical WMI witness: " + why);
}
} // namespace
WmiBaseline::Digest WmiBaseline::digest(std::span<const uint8_t> b) {
    Digest d{b.size(), {}};
    unsigned n = 0;
    require(!b.empty() && EVP_Digest(b.data(), b.size(), d.hash.data(), &n, EVP_sha256(), nullptr) &&
                n == d.hash.size(),
            "invalid source or digest");
    return d;
}
const WmiBaseline::Digest &WmiBaseline::original(const std::string &path, size_t limit) {
    if (auto i = originals.find(path); i != originals.end())
        return i->second;
    require(bool(source), "no canonical image reader");
    auto bytes = source(path, limit);
    require(bytes.size() <= limit, "canonical resource exceeds limit");
    return originals.emplace(path, digest(bytes)).first->second;
}
void WmiBaseline::verify_store(const Read &target, bool reopened) {
    const auto root = wbem + "Repository/";
    for (auto name : {"MAPPING1.MAP", "MAPPING2.MAP", "MAPPING3.MAP", "INDEX.BTR", "OBJECTS.DATA"}) {
        auto path = root + name;
        const size_t limit = std::string_view(name).starts_with("MAPPING") ? 64U << 20 : 256U << 20;
        // A proof needs the canonical repository. Once a later MOF compilation of
        // the same servicing rewrote a file, the reopened image must hold exactly
        // those committed bytes.
        if (auto w = written.find(path); reopened && w != written.end()) {
            require(digest(target(path, limit)) == w->second, "repository differs from committed file: " + path);
            continue;
        }
        const auto &expected = original(path, limit);
        require(digest(target(path, limit)) == expected,
                "repository differs from canonical image: " + path);
    }
}
void WmiBaseline::committed(const std::string &leaf, std::span<const uint8_t> after) {
    require(leaf == "MAPPING1.MAP" || leaf == "MAPPING2.MAP" || leaf == "MAPPING3.MAP" || leaf == "INDEX.BTR" ||
                leaf == "OBJECTS.DATA",
            "invalid repository file: " + leaf);
    written.insert_or_assign(wbem + "Repository/" + leaf, digest(after));
}
void WmiBaseline::prove(const std::string &leaf, std::span<const uint8_t> signed_source,
                        const Read &target) {
    require(!leaf.empty() && leaf.size() <= 255 && leaf.ends_with(".mof") && leaf != ".mof" &&
                leaf.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789._-") == leaf.npos,
            "invalid MOF name");
    require(digest(signed_source) == original(wbem + leaf, 1U << 20),
            "MOF differs from canonical image: " + leaf);
    verify_store(target);
    retained_sources.insert(leaf);
}
void WmiBaseline::verify_reopened(const Read &target) {
    if (retained_sources.empty())
        return;
    verify_store(target, true);
    for (const auto &leaf : retained_sources)
        require(digest(target(wbem + leaf, 1U << 20)) == original(wbem + leaf, 1U << 20),
                "reopened MOF differs: " + leaf);
}

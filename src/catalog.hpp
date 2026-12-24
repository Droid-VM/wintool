#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <set>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

using CatalogSubjects = std::set<std::array<uint8_t, 32>>;
// The caller supplies a catalog from the hash-locked MSU. This reads actual CTL
// member identifiers, not hashes that merely appear in certificates or attributes.
CatalogSubjects catalog_subjects(std::span<const uint8_t> catalog);
bool catalog_contains_subject(std::span<const uint8_t> catalog, const std::array<uint8_t, 32> &subject);
class CatalogLookup {
    std::shared_ptr<const void> impl;

  public:
    explicit CatalogLookup(std::span<const uint8_t> catalog);
    bool contains(const std::array<uint8_t, 32> &subject) const;
};
void clear_catalog_cache();
std::set<std::vector<uint8_t>> catalog_index_members(std::span<const uint8_t> catalog);
// Verify the Authenticode digest in the owning CTL, and any included page hashes.
// require_pages is kept for callers; an image-only member is accepted when the
// catalog has no page table for the image (KB5129195 drvsetup.dll). The caller
// independently verifies the complete file hash in the signed assembly manifest.
std::size_t verify_pe_catalog_pages(std::span<const uint8_t> catalog, std::span<const uint8_t> image,
                                    bool require_pages = true, std::optional<uint32_t> drm_level = {});

// A third-party driver package's catalog, as the driver store reads it.
struct DriverCatalog {
    // Catalog-level CAT_NAMEVALUE attributes (OS, HWIDn, Declarative ...).
    std::vector<std::pair<std::string, std::string>> attributes;
    // CTL member identifiers (a digest, or its UTF-16 hex spelling).
    std::set<std::vector<uint8_t>> members;
    // Set only when the PKCS#7 signature verifies and the signer's chain ends
    // at one of the trusted roots: the signer's common name and EKUs, and
    // whether the root is a Microsoft root.
    std::string signer;
    std::set<std::string> signer_ekus;
    bool microsoft_root = false;
    std::string failure; // why there is no verified signer
    // Who signed it, once the signature itself verifies, trusted or not.
    std::string signed_by;
};
// The roots Windows accepts driver signatures from.
const std::vector<std::vector<uint8_t>> &microsoft_driver_roots();
// Parse (throws on a malformed catalog) and verify against `roots` (DER
// certificates; validity periods are not checked, as for catalog signatures).
DriverCatalog read_driver_catalog(std::span<const uint8_t> catalog,
                                  const std::vector<std::vector<uint8_t>> &roots);
// Whether the catalog lists the file: its Authenticode digest for a PE image,
// else its flat digest, with SHA-1 or SHA-256.
bool driver_catalog_lists(const DriverCatalog &catalog, std::span<const uint8_t> file);
// Compute the PE Authenticode digest (SHA-256 when sha256=true, else SHA-1). Empty if not a valid PE.
std::vector<uint8_t> pe_authenticode_digest(std::span<const uint8_t> file, bool sha256);

#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <set>
#include <optional>
#include <span>
#include <vector>

using CatalogSubjects = std::set<std::array<uint8_t, 32>>;
// The caller supplies a catalog from the hash-locked MSU. This reads actual CTL
// member identifiers, not hashes that merely appear in certificates or attributes.
CatalogSubjects catalog_subjects(std::span<const uint8_t> catalog);
std::set<std::vector<uint8_t>> catalog_index_members(std::span<const uint8_t> catalog);
// Verify the Authenticode digest in the owning CTL, and any included page hashes.
// require_pages is kept for callers; an image-only member is accepted when the
// catalog has no page table for the image (KB5129195 drvsetup.dll). The caller
// independently verifies the complete file hash in the signed assembly manifest.
std::size_t verify_pe_catalog_pages(std::span<const uint8_t> catalog, std::span<const uint8_t> image,
                                    bool require_pages = true, std::optional<uint32_t> drm_level = {});

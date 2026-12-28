// SPDX-License-Identifier: GPL-3.0-or-later
// Unit tests for PKCS#7 SignedData version detection and Windows ProductPolicy
// binary parsing/patching in src/sipolicy.cpp.
#include "sipolicy.hpp"
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void check(bool ok, const char *expr) {
    if (!ok) {
        std::cerr << "sipolicy_test FAILED: " << expr << '\n';
        std::exit(1);
    }
}
#define CHECK(expr) check((expr), #expr)

template <typename Fn>
void check_throws(Fn &&fn, const char *label) {
    try {
        fn();
    } catch (const std::runtime_error &) {
        return;
    }
    std::cerr << "sipolicy_test FAILED (expected exception): " << label << '\n';
    std::exit(1);
}

std::vector<uint8_t> der_tlv(uint8_t tag, const std::vector<uint8_t> &content, bool force_long_len = false) {
    std::vector<uint8_t> out;
    out.push_back(tag);
    const size_t n = content.size();
    if (!force_long_len && n < 128) {
        out.push_back(uint8_t(n));
    } else if (n <= 0xff) {
        out.push_back(0x81);
        out.push_back(uint8_t(n));
    } else {
        out.push_back(0x82);
        out.push_back(uint8_t(n >> 8));
        out.push_back(uint8_t(n & 0xff));
    }
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

std::vector<uint8_t> make_signed_data(uint8_t version, bool force_long_len = false) {
    // OID 1.2.840.113549.1.7.2 (signedData)
    const std::vector<uint8_t> oid = der_tlv(0x06, {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02});
    const std::vector<uint8_t> ver = der_tlv(0x02, {version});
    const std::vector<uint8_t> sd = der_tlv(0x30, ver, force_long_len);
    const std::vector<uint8_t> ctx0 = der_tlv(0xa0, sd, force_long_len);
    std::vector<uint8_t> ci_body;
    ci_body.insert(ci_body.end(), oid.begin(), oid.end());
    ci_body.insert(ci_body.end(), ctx0.begin(), ctx0.end());
    return der_tlv(0x30, ci_body, force_long_len);
}

void put_u16_le(std::vector<uint8_t> &b, size_t at, uint16_t v) {
    b[at] = uint8_t(v);
    b[at + 1] = uint8_t(v >> 8);
}

void put_u32_le(std::vector<uint8_t> &b, size_t at, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i)
        b[at + i] = uint8_t(v >> (8 * i));
}

uint32_t get_u32_le(const std::vector<uint8_t> &b, size_t at) {
    return uint32_t(b[at]) | (uint32_t(b[at + 1]) << 8) | (uint32_t(b[at + 2]) << 16) |
           (uint32_t(b[at + 3]) << 24);
}

struct SeedEntry {
    std::string name;
    uint32_t val;
    uint32_t flags;
    uint32_t reserved;
};

std::vector<uint8_t> make_product_policy(const std::vector<SeedEntry> &entries,
                                         const std::vector<uint8_t> &trailer) {
    std::vector<uint8_t> values;
    for (const auto &e : entries) {
        const size_t nsize = e.name.size() * 2;
        const size_t dsize = 4;
        const size_t entry_size = (16 + nsize + dsize + 4) & ~size_t(3);
        std::vector<uint8_t> row(entry_size, 0);
        put_u16_le(row, 0, uint16_t(entry_size));
        put_u16_le(row, 2, uint16_t(nsize));
        put_u16_le(row, 4, 4); // REG_DWORD
        put_u16_le(row, 6, uint16_t(dsize));
        put_u32_le(row, 8, e.flags);
        put_u32_le(row, 12, e.reserved);
        for (size_t i = 0; i < e.name.size(); ++i)
            row[16 + i * 2] = uint8_t(e.name[i]);
        put_u32_le(row, 16 + nsize, e.val);
        values.insert(values.end(), row.begin(), row.end());
    }
    std::vector<uint8_t> out(20, 0);
    out.insert(out.end(), values.begin(), values.end());
    out.insert(out.end(), trailer.begin(), trailer.end());
    put_u32_le(out, 0, uint32_t(out.size()));
    put_u32_le(out, 4, uint32_t(values.size()));
    put_u32_le(out, 8, uint32_t(trailer.size()));
    put_u32_le(out, 12, 0);
    put_u32_le(out, 16, 1);
    return out;
}

void test_pkcs7_version() {
    CHECK(sipolicy_pkcs7_version(make_signed_data(1)) == 1);
    CHECK(sipolicy_pkcs7_version(make_signed_data(3)) == 3);
    CHECK(sipolicy_pkcs7_version(make_signed_data(1, true)) == 1);

    // Wrong OID (1.2.840.113549.1.7.1 data instead of .2 signedData)
    auto bad_oid = make_signed_data(1);
    for (size_t i = 0; i + 2 < bad_oid.size(); ++i) {
        if (bad_oid[i] == 0x01 && bad_oid[i + 1] == 0x07 && bad_oid[i + 2] == 0x02) {
            bad_oid[i + 2] = 0x01;
            break;
        }
    }
    CHECK(sipolicy_pkcs7_version(bad_oid) == -1);

    // Truncated / empty / garbage
    CHECK(sipolicy_pkcs7_version({}) == -1);
    const std::vector<uint8_t> garbage = {0x30, 0x82, 0xff, 0xff, 0x00};
    CHECK(sipolicy_pkcs7_version(garbage) == -1);
    auto truncated = make_signed_data(1);
    truncated.pop_back();
    CHECK(sipolicy_pkcs7_version(truncated) == -1);
}

void test_product_policy_roundtrip() {
    constexpr const char *kCks = "CodeIntegrity-AllowConfigurablePolicy-CustomKernelSigners";
    const std::vector<uint8_t> trailer = {0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44};
    const auto seed = make_product_policy(
        {
            {"Alpha-Policy", 0u, 0x10u, 0x20u},
            {"Zeta-Policy", 42u, 0x30u, 0x40u},
        },
        trailer);

    CHECK(sipolicy_read_product_policy_u32(seed, "Alpha-Policy") == 0u);
    CHECK(sipolicy_read_product_policy_u32(seed, "Zeta-Policy") == 42u);
    CHECK(!sipolicy_read_product_policy_u32(seed, kCks).has_value());

    // Insert CustomKernelSigners=1 in sorted middle position
    const auto inserted = sipolicy_set_product_policy_u32(seed, kCks, 1u);
    CHECK(get_u32_le(inserted, 0) == inserted.size());
    CHECK(get_u32_le(inserted, 8) == trailer.size());
    CHECK(20u + get_u32_le(inserted, 4) + get_u32_le(inserted, 8) == inserted.size());
    CHECK(std::vector<uint8_t>(inserted.end() - trailer.size(), inserted.end()) == trailer);
    CHECK(sipolicy_read_product_policy_u32(inserted, "Alpha-Policy") == 0u);
    CHECK(sipolicy_read_product_policy_u32(inserted, kCks) == 1u);
    CHECK(sipolicy_read_product_policy_u32(inserted, "Zeta-Policy") == 42u);

    // Update existing CustomKernelSigners=0 (remove-sipolicy path)
    const auto cleared = sipolicy_set_product_policy_u32(inserted, kCks, 0u);
    CHECK(cleared.size() == inserted.size());
    CHECK(sipolicy_read_product_policy_u32(cleared, kCks) == 0u);
    CHECK(sipolicy_read_product_policy_u32(cleared, "Alpha-Policy") == 0u);
    CHECK(sipolicy_read_product_policy_u32(cleared, "Zeta-Policy") == 42u);

    // Insert at front and back, keeping sorted order
    const auto with_ends =
        sipolicy_set_product_policy_u32(sipolicy_set_product_policy_u32(cleared, "AAA-First", 7u), "ZZZ-Last", 9u);
    CHECK(sipolicy_read_product_policy_u32(with_ends, "AAA-First") == 7u);
    CHECK(sipolicy_read_product_policy_u32(with_ends, kCks) == 0u);
    CHECK(sipolicy_read_product_policy_u32(with_ends, "ZZZ-Last") == 9u);

    // Malformed blobs must throw
    check_throws([] { (void)sipolicy_read_product_policy_u32({}, "Alpha-Policy"); }, "empty blob");
    auto bad_ver = seed;
    put_u32_le(bad_ver, 16, 2);
    check_throws([&] { (void)sipolicy_read_product_policy_u32(bad_ver, "Alpha-Policy"); }, "unsupported version");
    auto bad_size = seed;
    put_u32_le(bad_size, 0, uint32_t(bad_size.size() + 4));
    check_throws([&] { (void)sipolicy_read_product_policy_u32(bad_size, "Alpha-Policy"); }, "mismatched total size");
    const auto unsorted = make_product_policy(
        {
            {"Zeta-Policy", 1u, 0u, 0u},
            {"Alpha-Policy", 2u, 0u, 0u},
        },
        {});
    // A real Windows has names that are not in order: read, change and add to them.
    CHECK(sipolicy_read_product_policy_u32(unsorted, "Alpha-Policy") == 2u);
    const auto changed = sipolicy_set_product_policy_u32(unsorted, "Alpha-Policy", 5u);
    CHECK(changed.size() == unsorted.size());
    CHECK(sipolicy_read_product_policy_u32(changed, "Alpha-Policy") == 5u);
    const auto added = sipolicy_set_product_policy_u32(changed, kCks, 1u);
    CHECK(sipolicy_read_product_policy_u32(added, "Zeta-Policy") == 1u);
    CHECK(sipolicy_read_product_policy_u32(added, "Alpha-Policy") == 5u);
    CHECK(sipolicy_read_product_policy_u32(added, kCks) == 1u);
    CHECK(std::vector<uint8_t>(added.begin() + 20, added.begin() + changed.size()) ==
          std::vector<uint8_t>(changed.begin() + 20, changed.end()));
}

} // namespace

int main() {
    test_pkcs7_version();
    test_product_policy_roundtrip();
    std::cout << "sipolicy_test: OK\n";
    return 0;
}

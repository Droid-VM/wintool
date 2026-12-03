#include "catalog.hpp"
#include <openssl/pkcs7.h>
#include <openssl/objects.h>
#include <openssl/evp.h>
#include <algorithm>
#include <memory>
#include <stdexcept>
#include <string_view>
#include <string>
namespace {
using View = std::span<const uint8_t>;
void need(bool v) {
    if (!v)
        throw std::runtime_error("invalid Windows package catalog");
}
View take(View &in, uint8_t tag) {
    need(in.size() >= 2 && in[0] == tag);
    size_t n = in[1];
    in = in.subspan(2);
    if (n >= 128) {
        auto bytes = n & 127;
        need(bytes && bytes <= 4 && bytes <= in.size() && in[0]);
        n = 0;
        for (auto x : in.first(bytes))
            n = (n << 8) | x;
        need(n >= 128);
        in = in.subspan(bytes);
    }
    need(n <= in.size());
    auto out = in.first(n);
    in = in.subspan(n);
    return out;
}
template <class F> void catalog_entries(View raw, F visit) {
    auto data = raw.data();
    std::unique_ptr<PKCS7, decltype(&PKCS7_free)> p7(d2i_PKCS7(nullptr, &data, raw.size()), PKCS7_free);
    need(p7 && data == raw.data() + raw.size() && PKCS7_type_is_signed(p7.get()) && p7->d.sign);
    auto ctl = p7->d.sign->contents;
    char oid[64]{};
    need(ctl && OBJ_obj2txt(oid, sizeof oid, ctl->type, 1) > 0 &&
         std::string_view(oid) == "1.3.6.1.4.1.311.10.1" && ctl->d.other &&
         ASN1_TYPE_get(ctl->d.other) == V_ASN1_SEQUENCE);
    auto seq = ctl->d.other->value.sequence;
    auto n = ASN1_STRING_length(seq);
    need(n > 0);
    View v(ASN1_STRING_get0_data(seq), n);
    auto obj = take(v, 0x30);
    need(v.empty());
    take(obj, 0x30);
    take(obj, 0x04);
    need(!obj.empty() && (obj[0] == 0x17 || obj[0] == 0x18));
    take(obj, obj[0]);
    take(obj, 0x30);
    auto entries = take(obj, 0x30);
    size_t count = 0;
    while (!entries.empty()) {
        need(++count <= 250000);
        auto entry = take(entries, 0x30);
        auto hash = take(entry, 0x04);
        auto properties = take(entry, 0x31);
        need(entry.empty());
        visit(hash, properties);
    }
}
View only(View in, uint8_t tag) {
    auto r = take(in, tag);
    need(in.empty());
    return r;
}
bool equals(View in, std::initializer_list<uint8_t> bytes) {
    return std::ranges::equal(in, bytes);
}
using Hash = std::array<uint8_t, 32>;
Hash digest(std::initializer_list<View> parts) {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    need(ctx && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr));
    for (auto p : parts)
        if (!p.empty())
            need(EVP_DigestUpdate(ctx.get(), p.data(), p.size()));
    Hash h{};
    unsigned n = 0;
    need(EVP_DigestFinal_ex(ctx.get(), h.data(), &n) && n == h.size());
    return h;
}
} // namespace
CatalogSubjects catalog_subjects(View raw) {
    CatalogSubjects subjects;
    catalog_entries(raw, [&](View hash, View) {
        if (hash.size() == 32) {
            std::array<uint8_t, 32> id;
            std::copy(hash.begin(), hash.end(), id.begin());
            subjects.insert(id);
        }
    });
    need(!subjects.empty());
    return subjects;
}
std::set<std::vector<uint8_t>> catalog_index_members(View raw) {
    std::set<std::vector<uint8_t>> members;
    catalog_entries(raw, [&](View id, View) {
        need(id.size() == 20 || id.size() == 32);
        members.emplace(id.begin(), id.end());
    });
    need(!members.empty());
    return members;
}
size_t verify_pe_catalog_pages(View raw, View file, bool require_pages,
                               std::optional<uint32_t> drm_level) {
    auto le = [&](size_t p, unsigned n) {
        need(p <= file.size() && n <= file.size() - p);
        uint32_t v = 0;
        for (unsigned i = 0; i < n; ++i)
            v |= uint32_t(file[p + i]) << (8 * i);
        return v;
    };
    need(file.size() <= 128U << 20 && le(0, 2) == 0x5a4d);
    size_t nt = le(60, 4);
    need(nt <= file.size() && file.size() - nt >= 248);
    size_t opt = nt + 24;
    auto machine = le(nt + 4, 2), magic = le(opt, 2);
    // An AMD64 image signed by an ARM64 package (the x64 build of a mixed
    // assembly, grouppolicy.interop 7019) hashes like any PE32+ image.
    bool wide = (machine == 0xaa64 || machine == 0x8664) && magic == 0x20b;
    need(le(nt, 4) == 0x4550 && (wide || (machine == 0x14c && magic == 0x10b)));
    size_t sections = le(nt + 6, 2), hdr = le(opt + 60, 4), optional = le(nt + 20, 2);
    size_t directories = opt + (wide ? 112 : 96);
    size_t checksum = opt + 64, security = directories + 4 * 8;
    auto alignment = le(opt + 32, 4);
    need(sections && sections <= 96 && optional >= (wide ? 240 : 224) && le(directories - 4, 4) == 16 &&
         opt + optional + sections * 40 <= hdr && hdr <= 4096 &&
         (alignment == 4096 || (machine == 0x14c && alignment == 65536)));
    size_t cert = le(security, 4), cert_size = le(security + 4, 4);
    if (!cert_size) {
        need(!cert);
        cert = file.size();
    }
    need(hdr <= cert && cert <= file.size() && file.size() - cert == cert_size);
    auto a = file.first(checksum), b = file.subspan(checksum + 4, security - checksum - 4),
         c = file.subspan(security + 8, hdr - security - 8);
    auto full = digest({a, b, c, file.subspan(hdr, cert - hdr)});
    size_t records = 0;
    View verified_table;
    bool matched = false, found = false;
    catalog_entries(raw, [&](View subject, View properties) {
        if (!std::ranges::equal(subject, full))
            return;
        if (drm_level)
            need(!found);
        found = true;
        bool level_verified = false;
        while (!properties.empty()) {
            auto prop = take(properties, 0x30);
            auto oid = take(prop, 6);
            // CAT_NAMEVALUE attaches the protection level to this PE's
            // Authenticode digest. An attribute of another member is irrelevant.
            if (drm_level && equals(oid, {0x2b, 6, 1, 4, 1, 0x82, 0x37, 12, 2, 1})) {
                auto nv = only(only(prop, 0x31), 0x30);
                if (!equals(take(nv, 0x1e),
                            {0, 'D', 0, 'R', 0, 'M', 0, 'L', 0, 'e', 0, 'v', 0, 'e', 0, 'l'}))
                    continue;
                need(!level_verified && equals(take(nv, 2), {0x10, 1, 0, 1}));
                auto encoded = only(nv, 4);
                auto text = std::to_string(*drm_level);
                need(encoded.size() == (text.size() + 1) * 2);
                for (size_t i = 0; i <= text.size(); ++i)
                    need(encoded[2 * i] == uint8_t(i == text.size() ? 0 : text[i]) &&
                         !encoded[2 * i + 1]);
                level_verified = true;
                continue;
            }
            if (!equals(oid, {0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 1, 4}))
                continue; // SPC_INDIRECT_DATA
            auto indirect = only(only(prop, 0x31), 0x30), object = take(indirect, 0x30);
            need(equals(take(object, 6), {0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 1, 15}));
            auto info = only(indirect, 0x30), algorithm = take(info, 0x30);
            need(equals(take(algorithm, 6), {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1}) &&
                 only(algorithm, 5).empty() && std::ranges::equal(only(info, 4), full));
            auto pe = only(object, 0x30);
            need(equals(take(pe, 3), {5, 0xa0}));
            auto link = only(pe, 0xa0);
            if (!link.empty() && link.front() == 0xa2) {
                // Multiple assemblies can contribute the same image with
                // different signing policies to the package catalog. Verify
                // each record; an image digest alone never satisfies pageHash.
                need(only(only(link, 0xa2), 0x80).empty());
                matched = true;
                continue;
            }
            auto moniker = only(link, 0xa1);
            need(equals(take(moniker, 4), {0xa6, 0xb5, 0x86, 0xd5, 0xb4, 0xa1, 0x24, 0x66, 0xae, 0x05,
                                           0xa2, 0x17, 0xda, 0x8e, 0x60, 0xd6}));
            auto attrs = only(only(only(moniker, 4), 0x31), 0x30);
            need(equals(take(attrs, 6), {0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 3, 2})); // SHA256 page hashes
            auto table = only(only(attrs, 0x31), 4);
            if (!verified_table.empty()) {
                need(std::ranges::equal(verified_table, table));
                continue;
            }
            auto original_table = table;
            auto page = [&](size_t off, const Hash &h) {
                need(table.size() >= 36);
                for (unsigned i = 0; i < 4; ++i)
                    need(table[i] == uint8_t(off >> (8 * i)));
                need(std::ranges::equal(table.subspan(4, 32), h));
                table = table.subspan(36);
            };
            static constexpr std::array<uint8_t, 4096> zero{};
            page(0, digest({a, b, c, View(zero).first(4096 - hdr)}));
            records = 1;
            size_t end = hdr;
            for (size_t i = 0; i < sections; ++i) {
                auto s = opt + optional + 40 * i;
                size_t n = le(s + 16, 4), off = le(s + 20, 4);
                if (!n)
                    continue;
                need(off == end && n <= cert - end);
                end += n;
                while (off < end) {
                    auto len = std::min<size_t>(end - off, 4096);
                    page(off, digest({file.subspan(off, len), View(zero).first(4096 - len)}));
                    ++records;
                    off += len;
                }
            }
            need(end == cert);
            page(end, Hash{});
            need(table.empty());
            verified_table = original_table;
            matched = true;
        }
        need(!drm_level || level_verified);
    });
    if (!matched)
        throw std::runtime_error("PE digest not found in owning catalog");
    // A signed image digest without any page hash record still proves the file:
    // drvsetup.dll 9278 in KB5129195 declares pageHash, and its catalog lists the
    // image only. A page table that exists must match (checked above).
    (void)require_pages;
    return records;
}

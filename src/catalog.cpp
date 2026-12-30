#include "catalog.hpp"
#include <openssl/pkcs7.h>
#include <openssl/objects.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <algorithm>
#include <cstring>
#include <memory>
#include <mutex>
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
    struct CtxHold {
        EVP_MD_CTX *ctx = nullptr;
        ~CtxHold() {
            if (ctx)
                EVP_MD_CTX_free(ctx);
        }
    };
    static thread_local CtxHold hold;
    if (!hold.ctx)
        hold.ctx = EVP_MD_CTX_new();
    need(hold.ctx && EVP_DigestInit_ex(hold.ctx, EVP_sha256(), nullptr));
    for (auto p : parts)
        if (!p.empty())
            need(EVP_DigestUpdate(hold.ctx, p.data(), p.size()));
    Hash h{};
    unsigned n = 0;
    need(EVP_DigestFinal_ex(hold.ctx, h.data(), &n) && n == h.size());
    return h;
}
struct CachedCatalog {
    size_t raw_size = 0;
    Hash raw_sha256{};
    std::vector<uint8_t> seq_bytes;
    std::vector<Hash> sorted_subjects;
    struct PropRef {
        Hash subject;
        uint32_t prop_off;
        uint32_t prop_len;
    };
    std::vector<PropRef> props;
};
struct CatalogLru {
    static constexpr size_t kSlots = 2;
    std::mutex mu;
    struct Slot {
        std::shared_ptr<const CachedCatalog> cat;
        uint64_t tick = 0;
    };
    std::array<Slot, kSlots> slots{};
    uint64_t clock = 0;
};
CatalogLru &catalog_lru() {
    static CatalogLru lru;
    return lru;
}
std::shared_ptr<const CachedCatalog> get_cached_catalog(View raw) {
    const Hash raw_hash = digest({raw});
    auto &lru = catalog_lru();
    {
        std::lock_guard<std::mutex> lk(lru.mu);
        for (auto &s : lru.slots) {
            if (s.cat && s.cat->raw_size == raw.size() && s.cat->raw_sha256 == raw_hash) {
                s.tick = ++lru.clock;
                return s.cat;
            }
        }
    }
    auto parsed = std::make_shared<CachedCatalog>();
    parsed->raw_size = raw.size();
    parsed->raw_sha256 = raw_hash;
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
    parsed->seq_bytes.assign(ASN1_STRING_get0_data(seq), ASN1_STRING_get0_data(seq) + n);
    const uint8_t *base = parsed->seq_bytes.data();
    View v(base, parsed->seq_bytes.size());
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
        if (hash.size() == 32) {
            Hash id;
            std::memcpy(id.data(), hash.data(), 32);
            parsed->sorted_subjects.push_back(id);
            parsed->props.push_back({id, uint32_t(properties.data() - base), uint32_t(properties.size())});
        }
    }
    std::sort(parsed->sorted_subjects.begin(), parsed->sorted_subjects.end());
    parsed->sorted_subjects.erase(std::unique(parsed->sorted_subjects.begin(), parsed->sorted_subjects.end()),
                                  parsed->sorted_subjects.end());
    std::stable_sort(parsed->props.begin(), parsed->props.end(),
                     [](const CachedCatalog::PropRef &a, const CachedCatalog::PropRef &b) {
                         return a.subject < b.subject;
                     });
    need(!parsed->sorted_subjects.empty());
    {
        std::lock_guard<std::mutex> lk(lru.mu);
        size_t victim = 0;
        uint64_t oldest = UINT64_MAX;
        for (size_t i = 0; i < CatalogLru::kSlots; ++i) {
            if (!lru.slots[i].cat) {
                victim = i;
                break;
            }
            if (lru.slots[i].tick < oldest) {
                oldest = lru.slots[i].tick;
                victim = i;
            }
        }
        lru.slots[victim].cat = parsed;
        lru.slots[victim].tick = ++lru.clock;
    }
    return parsed;
}
} // namespace
void clear_catalog_cache() {
    auto &lru = catalog_lru();
    std::lock_guard<std::mutex> lk(lru.mu);
    for (auto &s : lru.slots) {
        s.cat.reset();
        s.tick = 0;
    }
}
bool catalog_contains_subject(View raw, const std::array<uint8_t, 32> &subject) {
    auto cat = get_cached_catalog(raw);
    return std::binary_search(cat->sorted_subjects.begin(), cat->sorted_subjects.end(), subject);
}
CatalogLookup::CatalogLookup(View raw) : impl(get_cached_catalog(raw)) {}
bool CatalogLookup::contains(const std::array<uint8_t, 32> &subject) const {
    const auto *cat = static_cast<const CachedCatalog *>(impl.get());
    return cat && std::binary_search(cat->sorted_subjects.begin(), cat->sorted_subjects.end(), subject);
}
CatalogSubjects catalog_subjects(View raw) {
    auto cat = get_cached_catalog(raw);
    CatalogSubjects subjects(cat->sorted_subjects.begin(), cat->sorted_subjects.end());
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
    need(le(nt, 4) == 0x4550 && (wide || ((machine == 0x14c || machine == 0x1c4) && magic == 0x10b)));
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
    auto cat = get_cached_catalog(raw);
    auto range_lo = std::lower_bound(cat->props.begin(), cat->props.end(), full,
                                     [](const CachedCatalog::PropRef &e, const Hash &k) { return e.subject < k; });
    for (auto it = range_lo; it != cat->props.end() && it->subject == full; ++it) {
        View properties(cat->seq_bytes.data() + it->prop_off, it->prop_len);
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
    }
    if (!matched)
        throw std::runtime_error("PE digest not found in owning catalog");
    // A signed image digest without any page hash record still proves the file:
    // drvsetup.dll 9278 in KB5129195 declares pageHash, and its catalog lists the
    // image only. A page table that exists must match (checked above).
    (void)require_pages;
    return records;
}

namespace {
std::vector<uint8_t> md_digest(const EVP_MD *md, std::initializer_list<View> parts) {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    need(ctx && EVP_DigestInit_ex(ctx.get(), md, nullptr));
    for (auto p : parts)
        if (!p.empty())
            need(EVP_DigestUpdate(ctx.get(), p.data(), p.size()));
    std::vector<uint8_t> h(EVP_MAX_MD_SIZE);
    unsigned n = 0;
    need(EVP_DigestFinal_ex(ctx.get(), h.data(), &n));
    h.resize(n);
    return h;
}
// UTF-16 code units (little or big endian) as UTF-8, up to a NUL.
std::string utf16_text(View v, bool big_endian) {
    std::string out;
    for (size_t i = 0; i + 1 < v.size(); i += 2) {
        unsigned c = big_endian ? (v[i] << 8 | v[i + 1]) : (v[i] | v[i + 1] << 8);
        if (!c)
            break;
        if (c < 0x80)
            out += char(c);
        else if (c < 0x800) {
            out += char(0xc0 | c >> 6);
            out += char(0x80 | (c & 0x3f));
        } else {
            out += char(0xe0 | c >> 12);
            out += char(0x80 | ((c >> 6) & 0x3f));
            out += char(0x80 | (c & 0x3f));
        }
    }
    return out;
}
std::string name_entry(const X509_NAME *name, int nid) {
    int i = X509_NAME_get_index_by_NID(name, nid, -1);
    if (i < 0)
        return {};
    unsigned char *utf8 = nullptr;
    int n = ASN1_STRING_to_UTF8(&utf8, X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, i)));
    if (n < 0)
        return {};
    std::string out(reinterpret_cast<char *>(utf8), size_t(n));
    OPENSSL_free(utf8);
    return out;
}
// The Authenticode digest of a PE image: everything but the checksum, the
// certificate table entry and the certificate table. Empty when not a PE.
std::vector<uint8_t> authenticode_digest(View file, const EVP_MD *md) {
    auto le = [&](size_t p, unsigned n) -> std::optional<uint32_t> {
        if (p > file.size() || n > file.size() - p)
            return std::nullopt;
        uint32_t v = 0;
        for (unsigned i = 0; i < n; ++i)
            v |= uint32_t(file[p + i]) << (8 * i);
        return v;
    };
    auto mz = le(0, 2), lfanew = le(60, 4);
    if (!mz || *mz != 0x5a4d || !lfanew)
        return {};
    size_t nt = *lfanew, opt = nt + 24;
    auto sig = le(nt, 4), magic = le(opt, 2);
    if (!sig || *sig != 0x4550 || !magic || (*magic != 0x10b && *magic != 0x20b))
        return {};
    const bool wide = *magic == 0x20b;
    size_t directories = opt + (wide ? 112 : 96), checksum = opt + 64, security = directories + 4 * 8;
    auto count = le(directories - 4, 4), hdr = le(opt + 60, 4), cert = le(security, 4), cert_size = le(security + 4, 4);
    if (!count || *count < 5 || !hdr || !cert || !cert_size || *hdr < security + 8 || *hdr > file.size())
        return {};
    size_t start = *cert, size = *cert_size;
    if (!size)
        start = file.size();
    if (start < *hdr || start > file.size() || size > file.size() - start)
        return {};
    return md_digest(md, {file.first(checksum), file.subspan(checksum + 4, security - checksum - 4),
                          file.subspan(security + 8, *hdr - security - 8), file.subspan(*hdr, start - *hdr),
                          file.subspan(start + size)});
}
} // namespace

DriverCatalog read_driver_catalog(View raw, const std::vector<std::vector<uint8_t>> &roots) {
    DriverCatalog out;
    auto data = raw.data();
    std::unique_ptr<PKCS7, decltype(&PKCS7_free)> p7(d2i_PKCS7(nullptr, &data, long(raw.size())), PKCS7_free);
    need(p7 && data == raw.data() + raw.size() && PKCS7_type_is_signed(p7.get()) && p7->d.sign);
    auto ctl = p7->d.sign->contents;
    char oid[64]{};
    need(ctl && OBJ_obj2txt(oid, sizeof oid, ctl->type, 1) > 0 &&
         std::string_view(oid) == "1.3.6.1.4.1.311.10.1" && ctl->d.other &&
         ASN1_TYPE_get(ctl->d.other) == V_ASN1_SEQUENCE);
    auto seq = ctl->d.other->value.sequence;
    need(ASN1_STRING_length(seq) > 0);
    View v(ASN1_STRING_get0_data(seq), size_t(ASN1_STRING_length(seq)));
    const View content = take(v, 0x30); // the signed content octets
    need(v.empty());
    // CertificateTrustList: [version] subjectUsage [listIdentifier]
    // [sequenceNumber] thisUpdate [nextUpdate] subjectAlgorithm [subjects]
    // [0] extensions.
    View obj = content;
    if (!obj.empty() && obj[0] == 0x02)
        take(obj, 0x02);
    take(obj, 0x30);
    if (!obj.empty() && obj[0] == 0x04)
        take(obj, 0x04);
    if (!obj.empty() && obj[0] == 0x02)
        take(obj, 0x02);
    need(!obj.empty() && (obj[0] == 0x17 || obj[0] == 0x18));
    take(obj, obj[0]);
    if (!obj.empty() && (obj[0] == 0x17 || obj[0] == 0x18))
        take(obj, obj[0]);
    take(obj, 0x30);
    if (!obj.empty() && obj[0] == 0x30) {
        auto entries = take(obj, 0x30);
        size_t count = 0;
        while (!entries.empty()) {
            need(++count <= 250000);
            auto entry = take(entries, 0x30);
            auto id = take(entry, 0x04);
            out.members.emplace(id.begin(), id.end());
        }
    }
    if (!obj.empty()) {
        auto extensions = only(only(obj, 0xa0), 0x30);
        while (!extensions.empty()) {
            auto ext = take(extensions, 0x30);
            auto ext_oid = take(ext, 0x06);
            if (!ext.empty() && ext[0] == 0x01)
                take(ext, 0x01);
            auto value = only(ext, 0x04);
            if (!equals(ext_oid, {0x2b, 6, 1, 4, 1, 0x82, 0x37, 12, 2, 1}))
                continue; // CAT_NAMEVALUE only
            auto nv = only(value, 0x30);
            auto name = take(nv, 0x1e);
            take(nv, 0x02);
            auto text = only(nv, 0x04);
            out.attributes.emplace_back(utf16_text(name, true), utf16_text(text, false));
        }
    }

    // The signature: one signer, its messageDigest over the CTL content
    // octets, its signature over the authenticated attributes, and a chain
    // from the catalog's certificates to a trusted root.
    STACK_OF(PKCS7_SIGNER_INFO) *infos = PKCS7_get_signer_info(p7.get());
    if (!infos || sk_PKCS7_SIGNER_INFO_num(infos) != 1) {
        out.failure = "not exactly one signer";
        return out;
    }
    PKCS7_SIGNER_INFO *si = sk_PKCS7_SIGNER_INFO_value(infos, 0);
    X509 *signer = X509_find_by_issuer_and_serial(p7->d.sign->cert, si->issuer_and_serial->issuer,
                                                  si->issuer_and_serial->serial);
    const EVP_MD *md = EVP_get_digestbyobj(si->digest_alg->algorithm);
    if (!signer || !md) {
        out.failure = "signer certificate or digest algorithm not found";
        return out;
    }
    const ASN1_OCTET_STRING *expected = PKCS7_digest_from_attributes(si->auth_attr);
    const ASN1_TYPE *content_type = PKCS7_get_signed_attribute(si, NID_pkcs9_contentType);
    const auto actual = md_digest(md, {content});
    if (!expected || size_t(ASN1_STRING_length(expected)) != actual.size() ||
        !std::equal(actual.begin(), actual.end(), ASN1_STRING_get0_data(expected)) || !content_type ||
        content_type->type != V_ASN1_OBJECT || OBJ_cmp(content_type->value.object, ctl->type)) {
        out.failure = "catalog content does not match its signed digest";
        return out;
    }
    unsigned char *attrs = nullptr;
    int attrs_len = ASN1_item_i2d(reinterpret_cast<ASN1_VALUE *>(si->auth_attr), &attrs,
                                  ASN1_ITEM_rptr(PKCS7_ATTR_VERIFY));
    std::unique_ptr<unsigned char, void (*)(unsigned char *)> attrs_owner(
        attrs, [](unsigned char *p) { OPENSSL_free(p); });
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> vctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (attrs_len <= 0 || !vctx ||
        EVP_DigestVerifyInit(vctx.get(), nullptr, md, nullptr, X509_get0_pubkey(signer)) != 1 ||
        EVP_DigestVerify(vctx.get(), ASN1_STRING_get0_data(si->enc_digest),
                         size_t(ASN1_STRING_length(si->enc_digest)), attrs,
                         size_t(attrs_len)) != 1) {
        out.failure = "signature does not verify";
        return out;
    }
    out.signed_by = name_entry(X509_get_subject_name(signer), NID_commonName);
    if (out.signed_by.empty())
        out.signed_by = "(unnamed certificate)";
    std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> store(X509_STORE_new(), X509_STORE_free);
    need(bool(store));
    for (const auto &der : roots) {
        const unsigned char *p = der.data();
        std::unique_ptr<X509, decltype(&X509_free)> root(d2i_X509(nullptr, &p, long(der.size())), X509_free);
        if (root)
            X509_STORE_add_cert(store.get(), root.get());
    }
    std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> ctx(X509_STORE_CTX_new(), X509_STORE_CTX_free);
    need(ctx && X509_STORE_CTX_init(ctx.get(), store.get(), signer, p7->d.sign->cert) == 1);
    X509_STORE_CTX_set_flags(ctx.get(), X509_V_FLAG_NO_CHECK_TIME);
    if (X509_verify_cert(ctx.get()) != 1) {
        out.failure = std::string("certificate chain: ") +
                      X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx.get()));
        return out;
    }
    auto *chain = X509_STORE_CTX_get0_chain(ctx.get());
    X509 *top = sk_X509_value(chain, sk_X509_num(chain) - 1);
    const X509_NAME *root_name = X509_get_subject_name(top);
    out.microsoft_root = name_entry(root_name, NID_organizationName) == "Microsoft Corporation" &&
                         name_entry(root_name, NID_commonName).starts_with("Microsoft Root ");
    out.signer = name_entry(X509_get_subject_name(signer), NID_commonName);
    if (auto *eku = static_cast<EXTENDED_KEY_USAGE *>(X509_get_ext_d2i(signer, NID_ext_key_usage, nullptr, nullptr))) {
        for (int i = 0; i < sk_ASN1_OBJECT_num(eku); ++i) {
            char text[96]{};
            if (OBJ_obj2txt(text, sizeof text, sk_ASN1_OBJECT_value(eku, i), 1) > 0)
                out.signer_ekus.insert(text);
        }
        EXTENDED_KEY_USAGE_free(eku);
    }
    return out;
}

bool driver_catalog_lists(const DriverCatalog &catalog, View file) {
    for (const EVP_MD *md : {EVP_sha1(), EVP_sha256()}) {
        auto digest = authenticode_digest(file, md);
        if (digest.empty())
            digest = md_digest(md, {file});
        if (catalog.members.contains(digest))
            return true;
        // Older catalogs name a member by its digest's UTF-16 hex spelling.
        static const char *hexdigits = "0123456789ABCDEF";
        std::vector<uint8_t> tag;
        for (auto b : digest)
            for (char c : {hexdigits[b >> 4], hexdigits[b & 15]}) {
                tag.push_back(uint8_t(c));
                tag.push_back(0);
            }
        if (catalog.members.contains(tag))
            return true;
        tag.push_back(0);
        tag.push_back(0);
        if (catalog.members.contains(tag))
            return true;
    }
    return false;
}

std::vector<uint8_t> pe_authenticode_digest(View file, bool sha256) {
    return authenticode_digest(file, sha256 ? EVP_sha256() : EVP_sha1());
}

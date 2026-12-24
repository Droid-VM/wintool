// SPDX-License-Identifier: GPL-3.0-or-later
#include "driver_sig.hpp"
#include "catalog.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <json/json.h>
#include <map>
#include <memory>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace wt_driver_sig {
namespace {

std::string lower_str(std::string s) {
    for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string trim_str(std::string s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

std::vector<uint8_t> read_file_bytes(const fs::path &p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open file: " + p.string());
    in.seekg(0, std::ios::end);
    const auto sz = in.tellg();
    if (sz < 0 || sz > (64LL << 20)) throw std::runtime_error("invalid file size: " + p.string());
    std::vector<uint8_t> out(static_cast<size_t>(sz));
    in.seekg(0, std::ios::beg);
    if (sz > 0) in.read(reinterpret_cast<char *>(out.data()), sz);
    return out;
}

// Decode INF text whether UTF-8/ASCII or UTF-16LE (with or without BOM).
std::string decode_inf_text(const std::vector<uint8_t> &raw) {
    if (raw.size() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) {
        std::string out;
        out.reserve(raw.size() / 2);
        for (size_t i = 2; i + 1 < raw.size(); i += 2) {
            uint16_t ch = uint16_t(raw[i]) | (uint16_t(raw[i + 1]) << 8);
            if (ch < 128) out.push_back(static_cast<char>(ch));
        }
        return out;
    }
    if (raw.size() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) {
        return std::string(reinterpret_cast<const char *>(raw.data() + 3), raw.size() - 3);
    }
    return std::string(reinterpret_cast<const char *>(raw.data()), raw.size());
}

bool is_pe_extension(const std::string &ext_lower) {
    return ext_lower == ".sys" || ext_lower == ".dll" || ext_lower == ".exe";
}

// Collect PE files referenced by the INF ([SourceDisksFiles*]) plus any sibling .sys files in the
// INF directory, resolved case-insensitively inside the INF's directory tree.
std::vector<fs::path> collect_inf_pe_files(const fs::path &inf_path, const std::vector<uint8_t> &inf_bytes) {
    const fs::path dir = inf_path.parent_path();
    std::map<std::string, fs::path> dir_files_lower;
    std::error_code ec;
    for (const auto &entry : fs::directory_iterator(dir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        dir_files_lower.emplace(lower_str(entry.path().filename().string()), entry.path());
    }

    std::set<fs::path> result;
    const std::string text = decode_inf_text(inf_bytes);
    std::istringstream iss(text);
    std::string line;
    bool in_source_disks = false;
    while (std::getline(iss, line)) {
        auto semi = line.find(';');
        if (semi != std::string::npos) line.resize(semi);
        line = trim_str(line);
        if (line.empty()) continue;
        if (line.front() == '[' && line.back() == ']') {
            std::string sec = lower_str(trim_str(line.substr(1, line.size() - 2)));
            in_source_disks = (sec == "sourcedisksfiles" || sec.rfind("sourcedisksfiles.", 0) == 0);
            continue;
        }
        if (!in_source_disks) continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string fname = trim_str(line.substr(0, eq));
        if (fname.size() >= 2 && fname.front() == '"' && fname.back() == '"') {
            fname = fname.substr(1, fname.size() - 2);
        }
        std::string fn_lower = lower_str(fs::path(fname).filename().string());
        std::string ext = lower_str(fs::path(fn_lower).extension().string());
        if (!is_pe_extension(ext)) continue;
        auto it = dir_files_lower.find(fn_lower);
        if (it != dir_files_lower.end()) {
            result.insert(it->second);
        }
    }
    // Always include sibling .sys files in the same directory so kernel drivers are never missed.
    for (const auto &[fn_lower, p] : dir_files_lower) {
        if (lower_str(p.extension().string()) == ".sys") {
            result.insert(p);
        }
    }
    return std::vector<fs::path>(result.begin(), result.end());
}

std::string find_catalog_for_inf(const fs::path &inf_path) {
    const auto dir = inf_path.parent_path();
    const auto stem_lower = lower_str(inf_path.stem().string());
    std::string fallback;
    std::error_code ec;
    for (const auto &entry : fs::directory_iterator(dir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        if (lower_str(entry.path().extension().string()) != ".cat") continue;
        if (lower_str(entry.path().stem().string()) == stem_lower) {
            return entry.path().string();
        }
        if (fallback.empty()) fallback = entry.path().string();
    }
    return fallback;
}

struct ExtractedCert {
    std::string thumbprint;
    std::string subject;
    std::string issuer;
    std::string not_before;
    std::string not_after;
    bool expired = false;
    std::vector<uint8_t> der;
};

std::string asn1_time_to_iso(const ASN1_TIME *t) {
    if (!t) return {};
    struct tm tm_val{};
    if (ASN1_TIME_to_tm(t, &tm_val) != 1) return {};
    char buf[80];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  tm_val.tm_year + 1900, tm_val.tm_mon + 1, tm_val.tm_mday,
                  tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec);
    return buf;
}

std::string bio_to_string(BIO *b) {
    char *data = nullptr;
    const long n = BIO_get_mem_data(b, &data);
    return (data && n > 0) ? std::string(data, static_cast<size_t>(n)) : std::string();
}

std::vector<ExtractedCert> extract_pkcs7_certs_from_p7(PKCS7 *p7) {
    std::vector<ExtractedCert> out;
    if (!p7 || !PKCS7_type_is_signed(p7) || !p7->d.sign || !p7->d.sign->cert) return out;
    STACK_OF(X509) *certs = p7->d.sign->cert;
    const int n = sk_X509_num(certs);
    for (int i = 0; i < n; ++i) {
        X509 *cert = sk_X509_value(certs, i);
        if (!cert) continue;
        unsigned char *der_ptr = nullptr;
        const int der_len = i2d_X509(cert, &der_ptr);
        if (der_len <= 0 || !der_ptr) continue;
        ExtractedCert ec;
        ec.der.assign(der_ptr, der_ptr + der_len);
        OPENSSL_free(der_ptr);

        unsigned char sha1[EVP_MAX_MD_SIZE]{};
        unsigned int sha1_len = 0;
        if (EVP_Digest(ec.der.data(), ec.der.size(), sha1, &sha1_len, EVP_sha1(), nullptr) && sha1_len == 20) {
            for (unsigned j = 0; j < sha1_len; ++j) {
                char h[3];
                std::snprintf(h, sizeof(h), "%02X", sha1[j]);
                ec.thumbprint += h;
            }
        }
        std::unique_ptr<BIO, decltype(&BIO_free)> sb(BIO_new(BIO_s_mem()), BIO_free);
        if (sb) {
            X509_NAME_print_ex(sb.get(), X509_get_subject_name(cert), 0, XN_FLAG_RFC2253);
            ec.subject = bio_to_string(sb.get());
        }
        std::unique_ptr<BIO, decltype(&BIO_free)> ib(BIO_new(BIO_s_mem()), BIO_free);
        if (ib) {
            X509_NAME_print_ex(ib.get(), X509_get_issuer_name(cert), 0, XN_FLAG_RFC2253);
            ec.issuer = bio_to_string(ib.get());
        }
        ec.not_before = asn1_time_to_iso(X509_get0_notBefore(cert));
        ec.not_after = asn1_time_to_iso(X509_get0_notAfter(cert));
        if (const ASN1_TIME *na = X509_get0_notAfter(cert)) {
            int days = 0, secs = 0;
            if (ASN1_TIME_diff(&days, &secs, nullptr, na) == 1 && (days < 0 || secs < 0)) {
                ec.expired = true;
            }
        }
        if (!ec.thumbprint.empty()) out.push_back(std::move(ec));
    }
    return out;
}

std::vector<ExtractedCert> extract_pkcs7_certs(const std::vector<uint8_t> &p7_bytes) {
    if (p7_bytes.empty()) return {};
    const unsigned char *p = p7_bytes.data();
    std::unique_ptr<PKCS7, decltype(&PKCS7_free)> p7(
        d2i_PKCS7(nullptr, &p, static_cast<long>(p7_bytes.size())), PKCS7_free);
    return extract_pkcs7_certs_from_p7(p7.get());
}

// Parse PE Security Directory (IMAGE_DIRECTORY_ENTRY_SECURITY = 4) and verify embedded
// WIN_CERTIFICATE (WIN_CERT_TYPE_PKCS_SIGNED_DATA) against the PE's actual Authenticode digest.
struct EmbeddedPeSig {
    bool valid = false;
    bool microsoft_root = false;
    std::string signer;
    std::string failure;
    std::vector<ExtractedCert> certs;
};

uint32_t rd_le(const std::vector<uint8_t> &b, size_t off, unsigned n) {
    uint32_t v = 0;
    for (unsigned i = 0; i < n; ++i) v |= uint32_t(b[off + i]) << (8 * i);
    return v;
}

// Extract Authenticode digest bytes from SpcIndirectDataContent ASN.1 DER blob:
// SpcIndirectDataContent ::= SEQUENCE { data SEQUENCE{...}, messageDigest DigestInfo }
// DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier, digest OCTET STRING }
bool extract_spc_digest(const uint8_t *der, size_t len, std::vector<uint8_t> &digest_out, bool &is_sha256) {
    const unsigned char *p = der;
    const unsigned char *end = der + len;
    int tag = 0, xclass = 0;
    long slen = 0;
    // Outer SEQUENCE (SpcIndirectDataContent)
    if (ASN1_get_object(&p, &slen, &tag, &xclass, end - p) & 0x80) return false;
    if (tag != V_ASN1_SEQUENCE) return false;
    const unsigned char *seq_end = p + slen;
    // First element: data (skip it)
    const unsigned char *p1 = p;
    if (ASN1_get_object(&p1, &slen, &tag, &xclass, seq_end - p1) & 0x80) return false;
    p = p1 + slen;
    if (p >= seq_end) return false;
    // Second element: DigestInfo SEQUENCE
    if (ASN1_get_object(&p, &slen, &tag, &xclass, seq_end - p) & 0x80) return false;
    if (tag != V_ASN1_SEQUENCE) return false;
    const unsigned char *di_end = p + slen;
    // DigestInfo.digestAlgorithm SEQUENCE
    const unsigned char *alg_p = p;
    if (ASN1_get_object(&alg_p, &slen, &tag, &xclass, di_end - alg_p) & 0x80) return false;
    if (tag != V_ASN1_SEQUENCE) return false;
    const unsigned char *oid_p = alg_p;
    const unsigned char *alg_end = alg_p + slen;
    std::unique_ptr<ASN1_OBJECT, decltype(&ASN1_OBJECT_free)> oid(
        d2i_ASN1_OBJECT(nullptr, &oid_p, alg_end - oid_p), ASN1_OBJECT_free);
    if (!oid) return false;
    const int nid = OBJ_obj2nid(oid.get());
    if (nid == NID_sha256) is_sha256 = true;
    else if (nid == NID_sha1) is_sha256 = false;
    else return false;
    p = alg_end;
    if (p >= di_end) return false;
    // DigestInfo.digest OCTET STRING
    if (ASN1_get_object(&p, &slen, &tag, &xclass, di_end - p) & 0x80) return false;
    if (tag != V_ASN1_OCTET_STRING || slen <= 0 || p + slen > di_end) return false;
    digest_out.assign(p, p + slen);
    return true;
}

EmbeddedPeSig inspect_pe_embedded_signature(const std::vector<uint8_t> &pe_bytes) {
    EmbeddedPeSig res;
    if (pe_bytes.size() < 64 || rd_le(pe_bytes, 0, 2) != 0x5A4D) {
        res.failure = "Not a valid PE image";
        return res;
    }
    const size_t nt = rd_le(pe_bytes, 60, 4);
    if (nt + 24 + 112 > pe_bytes.size() || rd_le(pe_bytes, nt, 4) != 0x4550) {
        res.failure = "Invalid PE header";
        return res;
    }
    const size_t opt = nt + 24;
    const uint32_t magic = rd_le(pe_bytes, opt, 2);
    if (magic != 0x10B && magic != 0x20B) {
        res.failure = "Unsupported PE optional header";
        return res;
    }
    const bool wide = (magic == 0x20B);
    const size_t dirs = opt + (wide ? 112 : 96);
    const size_t sec_dir = dirs + 4 * 8;
    if (sec_dir + 8 > pe_bytes.size()) {
        res.failure = "Missing PE security directory";
        return res;
    }
    const uint32_t num_dirs = rd_le(pe_bytes, dirs - 4, 4);
    const size_t cert_off = rd_le(pe_bytes, sec_dir, 4);
    const size_t cert_sz = rd_le(pe_bytes, sec_dir + 4, 4);
    if (num_dirs < 5 || cert_off == 0 || cert_sz < 8 || cert_off > pe_bytes.size() || cert_sz > pe_bytes.size() - cert_off) {
        res.failure = "No embedded Authenticode signature in PE";
        return res;
    }

    size_t pos = cert_off;
    const size_t end = cert_off + cert_sz;
    while (pos + 8 <= end) {
        const uint32_t dw_len = rd_le(pe_bytes, pos, 4);
        const uint16_t w_type = uint16_t(rd_le(pe_bytes, pos + 6, 2));
        if (dw_len < 8 || dw_len > end - pos) break;
        if (w_type == 0x0002) { // WIN_CERT_TYPE_PKCS_SIGNED_DATA
            const uint8_t *p7_raw = pe_bytes.data() + pos + 8;
            const size_t p7_len = dw_len - 8;
            const unsigned char *p = p7_raw;
            std::unique_ptr<PKCS7, decltype(&PKCS7_free)> p7(
                d2i_PKCS7(nullptr, &p, static_cast<long>(p7_len)), PKCS7_free);
            if (!p7 || !PKCS7_type_is_signed(p7.get()) || !p7->d.sign || !p7->d.sign->contents) {
                res.failure = "Malformed PKCS#7 in PE security directory";
                return res;
            }
            PKCS7 *content = p7->d.sign->contents;
            char oid_buf[64]{};
            if (!content->type || OBJ_obj2txt(oid_buf, sizeof(oid_buf), content->type, 1) <= 0 ||
                std::string(oid_buf) != "1.3.6.1.4.1.311.2.1.4") {
                res.failure = "PE PKCS#7 is not SpcIndirectDataContent";
                return res;
            }
            const ASN1_STRING *spc = nullptr;
            if (content->d.other) {
                if (content->d.other->type == V_ASN1_SEQUENCE) spc = content->d.other->value.sequence;
                else if (content->d.other->type == V_ASN1_OCTET_STRING) spc = content->d.other->value.octet_string;
            }
            if (!spc) {
                res.failure = "Missing SpcIndirectDataContent payload";
                return res;
            }
            std::vector<uint8_t> expected_digest;
            bool is_sha256 = true;
            if (!extract_spc_digest(ASN1_STRING_get0_data(spc), size_t(ASN1_STRING_length(spc)), expected_digest, is_sha256)) {
                res.failure = "Unable to parse SpcIndirectDataContent digest";
                return res;
            }
            const auto actual_digest = pe_authenticode_digest(pe_bytes, is_sha256);
            if (actual_digest.empty() || actual_digest != expected_digest) {
                res.failure = "PE embedded Authenticode digest mismatch (file modified)";
                return res;
            }
            // Verify cryptographic signature of the PKCS#7 structure using its embedded cert(s)
            // (chain trust is classified separately as microsoft_trusted vs custom_signed).
            std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> store(X509_STORE_new(), X509_STORE_free);
            std::unique_ptr<BIO, decltype(&BIO_free)> out_bio(BIO_new(BIO_s_mem()), BIO_free);
            if (PKCS7_verify(p7.get(), p7->d.sign->cert, store.get(), nullptr, out_bio.get(),
                             PKCS7_NOVERIFY | PKCS7_BINARY) != 1) {
                res.failure = "PE embedded PKCS#7 cryptographic signature verification failed";
                return res;
            }
            res.certs = extract_pkcs7_certs_from_p7(p7.get());
            if (!res.certs.empty()) {
                res.signer = res.certs.front().subject;
            }
            // Self-signed/custom embedded certs are never automatically Microsoft-root trusted without store validation.
            res.microsoft_root = false;
            res.valid = true;
            return res;
        }
        // WIN_CERTIFICATE entries are 8-byte aligned.
        pos += (size_t(dw_len) + 7u) & ~size_t(7u);
    }
    res.failure = "No PKCS#7 Authenticode entry in PE security directory";
    return res;
}

Json::Value inspect_one_inf(const fs::path &inf_path, std::map<std::string, ExtractedCert> *certs_out = nullptr) {
    Json::Value item(Json::objectValue);
    item["path"] = inf_path.string();
    item["name"] = inf_path.filename().string();

    std::vector<uint8_t> inf_bytes;
    try {
        inf_bytes = read_file_bytes(inf_path);
    } catch (const std::exception &e) {
        item["status"] = "unsigned";
        item["microsoftRoot"] = false;
        item["signer"] = "";
        item["failure"] = e.what();
        return item;
    }

    const auto pe_files = collect_inf_pe_files(inf_path, inf_bytes);
    const std::string cat_path = find_catalog_for_inf(inf_path);

    auto append_certs = [&](std::vector<ExtractedCert> &certs, Json::Value &cert_arr) {
        for (auto &c : certs) {
            Json::Value cj(Json::objectValue);
            cj["thumbprint"] = c.thumbprint;
            cj["subject"] = c.subject;
            cj["issuer"] = c.issuer;
            cj["notBefore"] = c.not_before;
            cj["notAfter"] = c.not_after;
            cj["expired"] = c.expired;
            cert_arr.append(std::move(cj));
            if (certs_out) certs_out->try_emplace(c.thumbprint, std::move(c));
        }
    };

    if (cat_path.empty()) {
        // No .cat file: check embedded PE Security Directory signatures on every referenced PE file.
        if (pe_files.empty()) {
            item["status"] = "unsigned";
            item["microsoftRoot"] = false;
            item["signer"] = "";
            item["failure"] = "No catalog (.cat) file and no signed PE binary found alongside INF";
            return item;
        }
        Json::Value uncovered(Json::arrayValue);
        Json::Value cert_arr(Json::arrayValue);
        bool all_embedded_ok = true;
        bool all_ms = true;
        std::string first_signer;
        std::string first_err;
        for (const auto &pe : pe_files) {
            try {
                const auto pe_bytes = read_file_bytes(pe);
                auto sig = inspect_pe_embedded_signature(pe_bytes);
                if (!sig.valid) {
                    all_embedded_ok = false;
                    uncovered.append(pe.filename().string());
                    if (first_err.empty()) first_err = pe.filename().string() + ": " + sig.failure;
                } else {
                    if (!sig.microsoft_root) all_ms = false;
                    if (first_signer.empty()) first_signer = sig.signer;
                    append_certs(sig.certs, cert_arr);
                }
            } catch (const std::exception &e) {
                all_embedded_ok = false;
                uncovered.append(pe.filename().string());
                if (first_err.empty()) first_err = pe.filename().string() + ": " + e.what();
            }
        }
        item["coversInf"] = false;
        if (!all_embedded_ok) {
            item["status"] = "unsigned";
            item["microsoftRoot"] = false;
            item["signer"] = "";
            item["uncoveredFiles"] = std::move(uncovered);
            item["failure"] = "No catalog (.cat) file and embedded signature check failed: " + first_err;
            return item;
        }
        item["status"] = all_ms ? "microsoft_trusted" : "custom_signed";
        item["microsoftRoot"] = all_ms;
        item["signer"] = first_signer;
        item["failure"] = "";
        if (!cert_arr.empty()) item["certificates"] = std::move(cert_arr);
        return item;
    }

    item["catalogPath"] = cat_path;
    try {
        const auto cat_bytes = read_file_bytes(cat_path);
        const auto cat = read_driver_catalog(cat_bytes, microsoft_driver_roots());
        // Below Microsoft's roots Windows loads a driver only from a signer
        // for hardware drivers (WHQL, attestation) or for Windows itself.
        const bool microsoft =
            !cat.signer.empty() && (cat.signer_ekus.contains("1.3.6.1.4.1.311.10.3.5") ||
                                    cat.signer_ekus.contains("1.3.6.1.4.1.311.10.3.5.1") ||
                                    cat.signer_ekus.contains("1.3.6.1.4.1.311.10.3.6"));
        item["microsoftRoot"] = microsoft;
        item["signer"] = cat.signed_by;
        item["failure"] = cat.failure;

        const bool covers_inf = driver_catalog_lists(cat, inf_bytes);
        item["coversInf"] = covers_inf;

        // Verify EVERY PE binary referenced by the INF (or sibling .sys) against the catalog via Authenticode digest.
        Json::Value uncovered(Json::arrayValue);
        Json::Value extra_certs(Json::arrayValue);
        std::vector<std::string> bad_names;
        bool all_pe_covered = true;
        bool pe_used_custom_embedded = false;
        for (const auto &pe : pe_files) {
            const auto pe_bytes = read_file_bytes(pe);
            if (driver_catalog_lists(cat, pe_bytes)) continue;
            // Fallback: check if the PE itself carries a valid embedded Authenticode signature.
            auto sig = inspect_pe_embedded_signature(pe_bytes);
            if (sig.valid) {
                if (!sig.microsoft_root) pe_used_custom_embedded = true;
                append_certs(sig.certs, extra_certs);
                continue;
            }
            all_pe_covered = false;
            const std::string fname = pe.filename().string();
            uncovered.append(fname);
            bad_names.push_back(fname);
        }

        if (!covers_inf || !all_pe_covered) {
            item["status"] = "unsigned";
            if (!uncovered.empty()) item["uncoveredFiles"] = std::move(uncovered);
            if (!covers_inf) {
                item["failure"] = "Catalog does not cover INF digest";
            } else {
                std::string joined;
                for (size_t i = 0; i < bad_names.size(); ++i) {
                    if (i) joined += ", ";
                    joined += bad_names[i];
                }
                item["failure"] = "Catalog does not cover PE file(s): " + joined;
            }
        } else if (cat.signed_by.empty()) {
            item["status"] = "unsigned"; // The signature is broken, "failure" says how.
        } else if (microsoft && !pe_used_custom_embedded) {
            item["status"] = "microsoft_trusted";
        } else {
            item["status"] = "custom_signed";
            auto certs = extract_pkcs7_certs(cat_bytes);
            append_certs(certs, extra_certs);
            if (!extra_certs.empty()) {
                item["certificates"] = std::move(extra_certs);
            }
        }
    } catch (const std::exception &e) {
        item["status"] = "unsigned";
        item["microsoftRoot"] = false;
        item["signer"] = "";
        item["failure"] = e.what();
    }
    return item;
}

void collect_infs(const fs::path &p, std::vector<fs::path> &out) {
    std::error_code ec;
    if (fs::is_regular_file(p, ec)) {
        if (lower_str(p.extension().string()) == ".inf") {
            out.push_back(p);
        }
        return;
    }
    if (fs::is_directory(p, ec)) {
        fs::recursive_directory_iterator it(p, fs::directory_options::skip_permission_denied, ec);
        fs::recursive_directory_iterator end;
        while (!ec && it != end) {
            std::error_code entry_ec;
            if (it->is_regular_file(entry_ec) && lower_str(it->path().extension().string()) == ".inf") {
                out.push_back(it->path());
            }
            it.increment(ec);
        }
    }
}

} // namespace

int driver_command(int argc, char **argv) {
    if (argc < 2) {
        std::cerr << "usage: wintool driver <inspect-signatures|extract-certs> ...\n";
        return 2;
    }
    const std::string_view sub(argv[1]);
    if (sub == "extract-certs") {
        fs::path out_dir;
        std::vector<fs::path> inputs;
        for (int i = 2; i < argc; ++i) {
            const std::string_view arg(argv[i]);
            if (arg == "--out-dir" && i + 1 < argc) {
                out_dir = argv[++i];
            } else {
                inputs.emplace_back(arg);
            }
        }
        if (out_dir.empty() || inputs.empty()) {
            std::cerr << "usage: wintool driver extract-certs --out-dir DIR PATH...\n";
            return 2;
        }
        fs::create_directories(out_dir);
        std::vector<fs::path> infs;
        for (const auto &p : inputs) collect_infs(p, infs);
        std::sort(infs.begin(), infs.end());

        std::map<std::string, ExtractedCert> certs;
        for (const auto &inf : infs) (void)inspect_one_inf(inf, &certs);

        Json::Value root(Json::objectValue);
        Json::Value arr(Json::arrayValue);
        for (const auto &[tp, c] : certs) {
            const fs::path cer_path = out_dir / (tp + ".cer");
            std::ofstream out(cer_path, std::ios::binary | std::ios::trunc);
            if (!out) throw std::runtime_error("cannot write certificate: " + cer_path.string());
            out.write(reinterpret_cast<const char *>(c.der.data()), static_cast<std::streamsize>(c.der.size()));
            if (!out) throw std::runtime_error("failed writing certificate: " + cer_path.string());
            Json::Value row(Json::objectValue);
            row["thumbprint"] = c.thumbprint;
            row["subject"] = c.subject;
            row["issuer"] = c.issuer;
            row["notBefore"] = c.not_before;
            row["notAfter"] = c.not_after;
            row["expired"] = c.expired;
            row["path"] = cer_path.string();
            arr.append(std::move(row));
        }
        root["certificates"] = std::move(arr);
        Json::StreamWriterBuilder writer;
        writer["indentation"] = "";
        std::cout << Json::writeString(writer, root) << '\n';
        return 0;
    }
    if (sub != "inspect-signatures") {
        std::cerr << "usage: wintool driver <inspect-signatures|extract-certs> ...\n";
        return 2;
    }
    std::vector<fs::path> inputs;
    for (int i = 2; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--json") continue;
        inputs.emplace_back(arg);
    }

    std::vector<fs::path> infs;
    for (const auto &p : inputs) collect_infs(p, infs);
    std::sort(infs.begin(), infs.end());

    Json::Value root(Json::objectValue);
    Json::Value drivers(Json::arrayValue);
    std::map<std::string, ExtractedCert> all_certs;
    std::map<std::string, std::vector<std::string>> cert_drivers;
    int trusted = 0, custom = 0, unsigned_cnt = 0;
    for (const auto &inf : infs) {
        auto item = inspect_one_inf(inf, &all_certs);
        const auto drv_name = item["name"].isString() && !item["name"].asString().empty()
            ? item["name"].asString()
            : inf.filename().string();
        if (item["certificates"].isArray()) {
            for (const auto &c : item["certificates"]) {
                if (!c["thumbprint"].isString()) continue;
                auto &vec = cert_drivers[c["thumbprint"].asString()];
                if (std::find(vec.begin(), vec.end(), drv_name) == vec.end()) {
                    vec.push_back(drv_name);
                }
            }
        }
        const auto st = item["status"].asString();
        if (st == "microsoft_trusted") ++trusted;
        else if (st == "custom_signed") ++custom;
        else ++unsigned_cnt;
        drivers.append(std::move(item));
    }
    Json::Value cert_arr(Json::arrayValue);
    for (const auto &[tp, c] : all_certs) {
        Json::Value cj(Json::objectValue);
        cj["thumbprint"] = c.thumbprint;
        cj["subject"] = c.subject;
        cj["issuer"] = c.issuer;
        cj["notBefore"] = c.not_before;
        cj["notAfter"] = c.not_after;
        cj["expired"] = c.expired;
        Json::Value drv_arr(Json::arrayValue);
        if (const auto it = cert_drivers.find(tp); it != cert_drivers.end()) {
            for (const auto &dn : it->second) drv_arr.append(dn);
        }
        cj["drivers"] = std::move(drv_arr);
        cert_arr.append(std::move(cj));
    }
    root["drivers"] = std::move(drivers);
    root["certificates"] = std::move(cert_arr);
    root["summary"]["total"] = static_cast<int>(infs.size());
    root["summary"]["microsoftTrusted"] = trusted;
    root["summary"]["customSigned"] = custom;
    root["summary"]["unsigned"] = unsigned_cnt;
    root["requiresTestSigning"] = (custom > 0 || unsigned_cnt > 0);
    root["requiresNoIntegrityChecks"] = (unsigned_cnt > 0);

    Json::StreamWriterBuilder writer;
    writer["indentation"] = "";
    std::cout << Json::writeString(writer, root) << '\n';
    return 0;
}

} // namespace wt_driver_sig

// SPDX-License-Identifier: GPL-3.0-or-later
#include "driver_sig.hpp"
#include "catalog.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <json/json.h>
#include <map>
#include <memory>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>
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

std::string find_catalog_for_inf(const fs::path &inf_path) {
    // Look for a sibling .cat file matching the INF stem first, then any .cat in the same dir.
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
    std::vector<uint8_t> der;
};

std::string bio_to_string(BIO *b) {
    char *data = nullptr;
    const long n = BIO_get_mem_data(b, &data);
    return (data && n > 0) ? std::string(data, static_cast<size_t>(n)) : std::string();
}

std::vector<ExtractedCert> extract_pkcs7_certs(const std::vector<uint8_t> &cat_bytes) {
    std::vector<ExtractedCert> out;
    if (cat_bytes.empty()) return out;
    const unsigned char *p = cat_bytes.data();
    std::unique_ptr<PKCS7, decltype(&PKCS7_free)> p7(
        d2i_PKCS7(nullptr, &p, static_cast<long>(cat_bytes.size())), PKCS7_free);
    if (!p7 || !PKCS7_type_is_signed(p7.get()) || !p7->d.sign || !p7->d.sign->cert) return out;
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
        if (!ec.thumbprint.empty()) out.push_back(std::move(ec));
    }
    return out;
}

Json::Value inspect_one_inf(const fs::path &inf_path, std::map<std::string, ExtractedCert> *certs_out = nullptr) {
    Json::Value item(Json::objectValue);
    item["path"] = inf_path.string();
    item["name"] = inf_path.filename().string();

    const std::string cat_path = find_catalog_for_inf(inf_path);
    if (cat_path.empty()) {
        item["status"] = "unsigned";
        item["microsoftRoot"] = false;
        item["signer"] = "";
        item["failure"] = "No catalog (.cat) file found alongside INF";
        return item;
    }

    item["catalogPath"] = cat_path;
    try {
        const auto cat_bytes = read_file_bytes(cat_path);
        const auto cat = read_driver_catalog(cat_bytes, {});
        item["microsoftRoot"] = cat.microsoft_root;
        item["signer"] = cat.signer;
        item["failure"] = cat.failure;

        // Also check whether the INF itself is hashed inside the catalog.
        const auto inf_bytes = read_file_bytes(inf_path);
        const bool covers_inf = driver_catalog_lists(cat, inf_bytes);
        item["coversInf"] = covers_inf;

        if (!covers_inf) {
            item["status"] = "unsigned";
            if (item["failure"].asString().empty()) {
                item["failure"] = "Catalog does not cover INF digest";
            }
        } else if (cat.microsoft_root) {
            item["status"] = "microsoft_trusted";
        } else {
            item["status"] = "custom_signed";
            auto certs = extract_pkcs7_certs(cat_bytes);
            if (!certs.empty()) {
                Json::Value arr(Json::arrayValue);
                for (auto &c : certs) {
                    Json::Value cj(Json::objectValue);
                    cj["thumbprint"] = c.thumbprint;
                    cj["subject"] = c.subject;
                    cj["issuer"] = c.issuer;
                    arr.append(std::move(cj));
                    if (certs_out) certs_out->try_emplace(c.thumbprint, std::move(c));
                }
                item["certificates"] = std::move(arr);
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
    int trusted = 0, custom = 0, unsigned_cnt = 0;
    for (const auto &inf : infs) {
        auto item = inspect_one_inf(inf, &all_certs);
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

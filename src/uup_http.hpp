#pragma once
#include <curl/curl.h>
#include <dirent.h>
#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace uup_http {
// The PEM certificates of Android's system store, read once. Its files are named
// by OpenSSL's old (MD5) subject hash, which OpenSSL 3 does not look up in a CA
// directory, so they are handed to libcurl as one in-memory bundle. Empty where
// no such store exists.
inline const std::string &android_roots() {
    static const std::string pem = [] {
        constexpr std::string_view begin = "-----BEGIN CERTIFICATE-----", end = "-----END CERTIFICATE-----";
        std::string out;
        for (const char *store : {"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"}) {
            DIR *d = opendir(store);
            if (!d)
                continue;
            std::vector<std::string> names;
            while (auto *e = readdir(d))
                if (e->d_name[0] != '.')
                    names.emplace_back(e->d_name);
            closedir(d);
            std::sort(names.begin(), names.end());
            for (const auto &name : names) {
                std::ifstream f(std::string(store) + "/" + name, std::ios::binary);
                std::string text((std::istreambuf_iterator<char>(f)), {});
                if (text.size() > (256U << 10))
                    continue;
                // Each file holds the certificate as PEM, after its text dump.
                for (size_t at = text.find(begin); at != std::string::npos; at = text.find(begin, at)) {
                    auto stop = text.find(end, at);
                    if (stop == std::string::npos)
                        break;
                    stop += end.size();
                    out.append(text, at, stop - at).push_back('\n');
                    at = stop;
                }
            }
            if (!out.empty())
                break;
        }
        return out;
    }();
    return pem;
}
struct Easy {
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> h{curl_easy_init(), curl_easy_cleanup};
    Easy() {
        if (!h)
            throw std::runtime_error("cannot initialize system libcurl");
        set(CURLOPT_PROTOCOLS_STR, "https");
        set(CURLOPT_NOSIGNAL, 1L);
        set(CURLOPT_CONNECTTIMEOUT, 15L);
        set(CURLOPT_LOW_SPEED_LIMIT, 1L);
        set(CURLOPT_LOW_SPEED_TIME, 30L);
        set(CURLOPT_USERAGENT, "Windows-Update-Agent/10.0.10011.16384 Client-Protocol/2.0");
        // Trusted roots: SSL_CERT_FILE / SSL_CERT_DIR when set. Android has no CA
        // bundle at libcurl's built-in path; its system store is used instead.
        // Elsewhere libcurl's default.
        const char *file = std::getenv("SSL_CERT_FILE"), *dir = std::getenv("SSL_CERT_DIR");
        if (file && *file)
            set(CURLOPT_CAINFO, file);
        if (dir && *dir) {
            if (!file || !*file)
                set(CURLOPT_CAINFO, static_cast<const char *>(nullptr));
            set(CURLOPT_CAPATH, dir);
        }
        if ((!file || !*file) && (!dir || !*dir))
            if (const auto &pem = android_roots(); !pem.empty()) {
                curl_blob roots{const_cast<char *>(pem.data()), pem.size(), CURL_BLOB_NOCOPY};
                set(CURLOPT_CAINFO, static_cast<const char *>(nullptr));
                set(CURLOPT_CAPATH, static_cast<const char *>(nullptr));
                set(CURLOPT_CAINFO_BLOB, &roots);
            }
    }
    // Trust only the given PEM roots (a pinned service), none of the above.
    void pin_roots(curl_blob *roots) {
        set(CURLOPT_CAINFO, static_cast<const char *>(nullptr));
        set(CURLOPT_CAPATH, static_cast<const char *>(nullptr));
        set(CURLOPT_CAINFO_BLOB, roots);
    }
    template <class T> void set(CURLoption k, T v) {
        if (curl_easy_setopt(h.get(), k, v) != CURLE_OK)
            throw std::runtime_error("cannot set transport option");
    }
    long status() {
        long n = 0;
        curl_easy_getinfo(h.get(), CURLINFO_RESPONSE_CODE, &n);
        return n;
    }
};
} // namespace uup_http

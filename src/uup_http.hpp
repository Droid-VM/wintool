#pragma once
#include <curl/curl.h>
#include <unistd.h>
#include <cstdlib>
#include <memory>
#include <stdexcept>

namespace uup_http {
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
        // bundle at libcurl's built-in path; its system store (OpenSSL hashed
        // names) serves as the CA directory instead. Elsewhere libcurl's default.
        const char *file = std::getenv("SSL_CERT_FILE"), *dir = std::getenv("SSL_CERT_DIR");
        if (file && *file)
            set(CURLOPT_CAINFO, file);
        if (dir && *dir)
            set(CURLOPT_CAPATH, dir);
        else if (!file || !*file)
            for (const char *store : {"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"})
                if (!access(store, R_OK | X_OK)) {
                    set(CURLOPT_CAINFO, static_cast<const char *>(nullptr));
                    set(CURLOPT_CAPATH, store);
                    break;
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

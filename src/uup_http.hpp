#pragma once
#include <curl/curl.h>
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

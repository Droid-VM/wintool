#include "uup_api.hpp"
#include "uup_http.hpp"
#include <algorithm>
#include <charconv>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <set>
#include <thread>

namespace uup_api {
namespace {
using J = Json::Value;
using S = std::string;
using namespace std::chrono_literals;
constexpr size_t max_reply = 1 << 20, max_files = 65536, max_manifest = 24 << 20;
void check(bool ok, const char *msg) {
    if (!ok)
        throw std::runtime_error(msg);
}
bool hexid(const S &s, size_t n) {
    return s.size() == n && s.find_first_not_of("0123456789abcdef") == s.npos;
}
bool uuid(const S &s) {
    if (s.size() != 36)
        return false;
    S digits;
    for (size_t i = 0; i < s.size(); i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-')
                return false;
        } else
            digits += s[i];
    }
    return hexid(digits, 32);
}
uint32_t positive(const S &s) {
    uint32_t n = 0;
    auto [p, e] = std::from_chars(s.data(), s.data() + s.size(), n);
    check(e == std::errc{} && p == s.data() + s.size() && n > 0 && std::to_string(n) == s,
          "expected positive decimal integer");
    return n;
}
S field(const J &j, const char *key, size_t max) {
    const auto &v = j[key];
    check(v.isString() && !v.empty(), "invalid field in UUP API response");
    auto s = v.asString();
    check(!s.empty() && s.size() <= max &&
              std::none_of(s.begin(), s.end(), [](unsigned char c) { return c < 32 || c == 127; }),
          "invalid text in UUP API response");
    return s;
}
S revision_path(const S &id, const S &rev) {
    check(uuid(id), "invalid update UUID");
    (void)positive(rev);
    return "/updates/" + id + "/revisions/" + rev;
}
bool arch(const S &a) {
    return a == "arm64" || a == "amd64" || a == "x86" || a == "arm";
}
S escaped(const S &s) {
    static constexpr char d[] = "0123456789ABCDEF";
    S out;
    for (unsigned char c : s) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
            c == '.' || c == '_' || c == '~')
            out += char(c);
        else {
            out += '%';
            out += d[c >> 4];
            out += d[c & 15];
        }
    }
    return out;
}
struct Options {
    std::map<S, S> query;
    Options(const std::vector<S> &args, size_t start, std::initializer_list<const char *> allowed) {
        for (size_t i = start; i < args.size(); i += 2) {
            check(i + 1 < args.size() && args[i].starts_with("--"),
                  "expected a named UUP option and value");
            auto k = args[i].substr(2), v = args[i + 1];
            check(std::find(allowed.begin(), allowed.end(), k) != allowed.end() && !query.count(k),
                  "unknown or repeated UUP option");
            size_t max = k == "q" ? 128 : k == "cursor" || k == "edition" ? 96 : 48;
            check(!v.empty() && v.size() <= max &&
                      std::none_of(v.begin(), v.end(), [](unsigned char c) { return c < 32; }),
                  "invalid UUP option value");
            if (k == "architecture")
                check(arch(v), "unsupported architecture");
            if (k == "limit")
                check(positive(v) <= 200, "page limit exceeds 200");
            if (k == "language" || k == "edition") {
                check(v.find_first_not_of(
                          "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") == v.npos,
                      "invalid language or edition");
                for (char &c : v)
                    c = k == "language" ? std::tolower((unsigned char)c)
                                        : std::toupper((unsigned char)c);
            }
            query.emplace(k, v);
        }
        check(!query.count("edition") || query.count("language"), "edition requires language");
    }
    S suffix() const {
        S out;
        for (auto &[k, v] : query) {
            out += out.empty() ? '?' : '&';
            out += k + "=" + escaped(v);
        }
        return out;
    }
};
size_t collect(char *p, size_t a, size_t b, void *ctx) noexcept {
    auto &s = *static_cast<S *>(ctx);
    if (a && b > (max_reply - s.size()) / a)
        return 0;
    try {
        s.append(p, a * b);
        return a * b;
    } catch (...) {
        return 0;
    }
}
class Api {
    S base;
    uup_http::Easy c;
    Waiting waiting;
    std::chrono::steady_clock::time_point asked{};
    unsigned attempt = 1, told = 0;
    std::exception_ptr error;

    // Whether to go on waiting; says so to whoever wants to know once a second.
    bool tell() noexcept {
        if (!waiting)
            return true;
        const auto seconds = unsigned((std::chrono::steady_clock::now() - asked) / 1s);
        if (seconds == told)
            return true;
        told = seconds;
        try {
            return waiting(seconds, attempt);
        } catch (...) {
            error = std::current_exception();
            return false;
        }
    }
    static int tick(void *ctx, curl_off_t, curl_off_t, curl_off_t, curl_off_t) noexcept {
        return static_cast<Api *>(ctx)->tell() ? 0 : 1;
    }
    [[noreturn]] void given_up() {
        if (error)
            std::rethrow_exception(error);
        throw std::runtime_error("the request was given up");
    }
    // The connection never came up or broke before an answer. Every request here may be
    // sent again, and a new connection is sooner there than TCP's own ever slower repeats.
    bool lost(CURLcode err) {
        curl_off_t ready = 0;
        curl_easy_getinfo(c.h.get(), CURLINFO_PRETRANSFER_TIME_T, &ready);
        return (err == CURLE_OPERATION_TIMEDOUT && ready == 0) || err == CURLE_SSL_CONNECT_ERROR ||
               err == CURLE_SEND_ERROR || err == CURLE_RECV_ERROR || err == CURLE_GOT_NOTHING;
    }

  public:
    explicit Api(const S &url, Waiting w = {}) : base(url), waiting(std::move(w)) {
        if (waiting) {
            c.set(CURLOPT_NOPROGRESS, 0L);
            c.set(CURLOPT_XFERINFOFUNCTION, tick);
            c.set(CURLOPT_XFERINFODATA, this);
        }
        if (base.starts_with("http://"))
            c.set(CURLOPT_PROTOCOLS_STR, "http");
        c.set(CURLOPT_USERAGENT, "wintool/uup-v1");
        c.set(CURLOPT_TIMEOUT, 300L);
        c.set(CURLOPT_LOW_SPEED_TIME, 0L);
        c.set(CURLOPT_ACCEPT_ENCODING, "");
        c.set(CURLOPT_WRITEFUNCTION, collect);
    }
    Api(const Api &) = delete;
    Api &operator=(const Api &) = delete;
    J request(const S &path, const J *post = nullptr) {
        auto url = base + path;
        S body;
        std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(nullptr,
                                                                            curl_slist_free_all);
        c.set(CURLOPT_URL, url.c_str());
        if (post) {
            Json::StreamWriterBuilder w;
            w["indentation"] = "";
            body = Json::writeString(w, *post);
            headers.reset(curl_slist_append(nullptr, "Content-Type: application/json"));
            check(bool(headers), "cannot allocate request headers");
            c.set(CURLOPT_POSTFIELDS, body.c_str());
        } else
            c.set(CURLOPT_HTTPGET, 1L);
        c.set(CURLOPT_HTTPHEADER, headers.get());
        // A busy service serves one revision's links at a time, and fetching them
        // from Microsoft can take it minutes. Outlast one such fetch.
        curl_off_t patience = 300;
        static constexpr long connect_seconds[] = {5, 5, 10, 10, 20, 20};
        asked = std::chrono::steady_clock::now();
        attempt = 1;
        told = 0;
        for (;;) {
            S data;
            c.set(CURLOPT_WRITEDATA, &data);
            c.set(CURLOPT_CONNECTTIMEOUT, connect_seconds[attempt - 1]);
            auto err = curl_easy_perform(c.h.get());
            if (err == CURLE_ABORTED_BY_CALLBACK)
                given_up();
            if (err != CURLE_OK) {
                if (attempt < std::size(connect_seconds) && lost(err)) {
                    ++attempt;
                    continue;
                }
                uup_http::network_unreachable(base, err);
            }
            auto status = c.status();
            curl_off_t wait = 0;
            if (status == 429 || status == 503) {
                curl_easy_getinfo(c.h.get(), CURLINFO_RETRY_AFTER, &wait);
                wait = std::max<curl_off_t>(1, wait);
                if (wait <= patience) {
                    patience -= wait;
                    for (; wait > 0; --wait) {
                        std::this_thread::sleep_for(1s);
                        if (!tell())
                            given_up();
                    }
                    continue;
                }
            }
            J obj;
            S error;
            Json::CharReaderBuilder b;
            b["rejectDupKeys"] = true;
            b["failIfExtra"] = true;
            b["allowComments"] = false;
            std::unique_ptr<Json::CharReader> reader(b.newCharReader());
            bool valid =
                reader->parse(data.data(), data.data() + data.size(), &obj, &error) && obj.isObject();
            if (status != 200) {
                S code;
                if (valid && obj["error"].isObject() && obj["error"]["code"].isString())
                    code = obj["error"]["code"].asString();
                if (code.size() > 80 ||
                    code.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_") != code.npos)
                    code.clear();
                if (wait)
                    uup_http::service_busy(base, status, uint64_t(wait), code);
                uup_http::service_failed(base, status, code,
                                         status == 409 ? "; catalog changed, restart the selection" : "");
            }
            check(valid, "invalid UUP API JSON response");
            return obj;
        }
    }
};
void page(const J &p, unsigned limit) {
    check(p["items"].isArray() && p["items"].size() <= limit && p["total"].isUInt64() &&
              p["total"].asUInt64() >= p["items"].size() && p.isMember("nextCursor"),
          "invalid UUP API page");
    if (!p["nextCursor"].isNull()) {
        (void)field(p, "nextCursor", 96);
        check(!p["items"].empty(), "empty non-final UUP page");
    }
}
J revision(const J &j) {
    J out;
    for (auto k : {"id", "build", "architecture"})
        out[k] = field(j, k, 64);
    out["title"] = field(j, "title", 512);
    check(uuid(out["id"].asString()) && arch(out["architecture"].asString()) && j["revision"].isUInt() &&
              j["revision"].asUInt() > 0,
          "invalid UUP revision");
    out["revision"] = j["revision"];
    // What the release calls itself, e.g. "Windows 11 26H1", when the catalog knows.
    if (j.isMember("displayVersion"))
        out["displayVersion"] = field(j, "displayVersion", 64);
    return out;
}
J package(const J &j) {
    J f;
    auto id = field(j, "id", 40);
    check(hexid(id, 40), "invalid UUP file identity");
    f["id"] = id;
    auto name = field(j, "name", 1024);
    check(name.find_first_of("\\:") == S::npos, "invalid UUP filename");
    for (size_t start = 0; start <= name.size();) {
        auto end = name.find('/', start);
        auto component = std::string_view(name).substr(start, end == S::npos ? S::npos : end - start);
        check(!component.empty() && component != "." && component != "..", "invalid UUP filename");
        if (end == S::npos)
            break;
        start = end + 1;
    }
    f["name"] = std::move(name);
    check(j["sizeBytes"].isUInt64() && j["sizeBytes"].asUInt64() <= (1ULL << 40),
          "invalid UUP file length");
    f["sizeBytes"] = j["sizeBytes"];
    check(j.isMember("sha256") &&
              (j["sha256"].isNull() || (j["sha256"].isString() && hexid(j["sha256"].asString(), 64))),
          "invalid UUP SHA-256");
    f["sha256"] = j["sha256"];
    return f;
}
J readPage(Api &api, const S &path, const Options &o, bool updates) {
    auto p = api.request(path + o.suffix());
    page(p, o.query.count("limit") ? positive(o.query.at("limit")) : 100);
    J result;
    result["items"] = J(Json::arrayValue);
    for (const auto &row : p["items"])
        result["items"].append(updates ? revision(row) : package(row));
    result["total"] = p["total"];
    result["nextCursor"] = p["nextCursor"];
    return result;
}
} // namespace
S endpoint() {
    const char *v = getenv("WINTOOL_UUP_API");
    S url = v ? v : "https://api.classfun.cn/uup/v1";
    while (!url.empty() && url.back() == '/')
        url.pop_back();
    check(url.size() <= 1024 && url.find_first_of("?#@\\\r\n\t ") == url.npos,
          "invalid WINTOOL_UUP_API");
    auto start = url.find("://");
    check(start != url.npos, "expected an absolute UUP API URL");
    auto end = url.find('/', start + 3);
    auto authority = url.substr(start + 3, end == url.npos ? S::npos : end - start - 3);
    auto host = authority.substr(0, authority.find(':'));
    bool loop = host == "127.0.0.1" || host == "localhost" || authority == "[::1]" ||
                authority.starts_with("[::1]:");
    check(!authority.empty() && (url.starts_with("https://") || (loop && url.starts_with("http://"))),
          "UUP API must use HTTPS (HTTP permitted only on loopback)");
    return url;
}
J select_build(const S &architecture, const S &catalog_build) {
    Api api(endpoint());
    Options options({}, 0, {});
    options.query = {{"architecture", architecture}, {"limit", catalog_build.empty() ? "1" : "200"}};
    if (!catalog_build.empty())
        options.query["q"] = catalog_build;
    std::set<S> cursors;
    for (;;) {
        auto page = readPage(api, "/updates", options, true);
        for (const auto &row : page["items"]) {
            check(row["architecture"] == architecture, "catalog returned an unexpected architecture");
            if (catalog_build.empty() || row["build"] == catalog_build)
                return row;
        }
        if (page["nextCursor"].isNull())
            break;
        auto cursor = page["nextCursor"].asString();
        check(cursors.size() < 512 && cursors.insert(cursor).second, "invalid update cursor sequence");
        options.query["cursor"] = cursor;
    }
    throw UserError("update_not_found",
                    "the catalog has no update for " + architecture +
                        (catalog_build.empty() ? "" : " with build " + catalog_build),
                    {{"architecture", architecture}, {"build", catalog_build}});
}
J browse(const std::vector<S> &a) {
    Api api(endpoint());
    if (a[0] == "updates") {
        Options o(a, 1, {"architecture", "q", "cursor", "limit"});
        return readPage(api, "/updates", o, true);
    }
    if (a[0] == "options") {
        // The families, versions, channels and their names and order are the catalog's own.
        check(a.size() == 1, "uup options takes no arguments");
        auto data = api.request("/options");
        for (auto k : {"families", "channels", "architectures"})
            check(data[k].isArray() && data[k].size() <= 512, "invalid UUP options");
        return data;
    }
    check(a.size() >= 3, "expected update UUID and revision");
    auto path = revision_path(a[1], a[2]);
    if (a[0] == "packages") {
        Options o(a, 3, {"language", "edition", "cursor", "limit"});
        return readPage(api, path + "/files", o, false);
    }
    check(a[0] == "variants" && a.size() == 3, "invalid variants arguments");
    auto data = api.request(path + "/variants");
    check(data["items"].isArray() && data["items"].size() <= 512, "invalid UUP variants");
    J out;
    out["items"] = J(Json::arrayValue);
    auto label = [](const J &v) {
        J r;
        r["id"] = field(v, "id", 96);
        r["name"] = field(v, "name", 256);
        return r;
    };
    for (const auto &v : data["items"]) {
        J row;
        row["language"] = label(v["language"]);
        check(v["editions"].isArray() && v["editions"].size() <= 512, "invalid UUP editions");
        row["editions"] = J(Json::arrayValue);
        for (const auto &ed : v["editions"])
            row["editions"].append(label(ed));
        out["items"].append(row);
    }
    return out;
}
J plan(const std::vector<S> &a, UupProgress progress) {
    check(a.size() >= 4, "expected update UUID, revision and a new catalog filename");
    Options opt(a, 4, {"language", "edition"});
    const auto path = revision_path(a[1], a[2]);
    const auto base = endpoint();
    Api api(base);
    auto header = revision(api.request(path));
    check(header["id"] == a[1] && header["revision"].asUInt() == positive(a[2]),
          "unexpected UUP revision");
    J u;
    u["schema"] = 2;
    u["provider"] = "uup-v1";
    u["api"] = base;
    u["id"] = a[1];
    u["revision"] = a[2];
    u["title"] = header["title"];
    u["arch_requested"] = header["architecture"];
    u["build"] = header["build"];
    for (const auto &[k, v] : opt.query)
        u[k] = v;
    opt.query["limit"] = "200";
    std::set<S> cursors;
    uint64_t count = 0, total = 0, estimate = 0;
    do {
        auto p = readPage(api, path + "/files", opt, false);
        auto size = p["total"].asUInt64();
        check(size > 0 && size <= max_files && (!count || size == total),
              "empty, oversized or changing revision");
        total = size;
        for (const auto &f : p["items"]) {
            auto id = f["id"].asString(), name = f["name"].asString();
            check(!f["sha256"].isNull(), "file lacks SHA-256; cannot lock this selection");
            // Microsoft can publish different objects with names differing only by case.
            // Preserve both labels; identity, resolution and cache paths never use filenames.
            check(!u["files"].isMember(id), "duplicate file ID in UUP manifest");
            estimate += name.size() + 256;
            ++count;
            check(estimate <= max_manifest && count <= total, "manifest exceeds limits");
            auto &row = u["files"][id];
            row["name"] = name;
            row["digest"] = id;
            row["sha256"] = f["sha256"];
            row["size"] = f["sizeBytes"];
        }
        progress("read_manifest", count, total);
        if (p["nextCursor"].isNull())
            break;
        auto cursor = p["nextCursor"].asString();
        check(count < total && cursors.insert(cursor).second, "invalid cursor sequence");
        opt.query["cursor"] = cursor;
    } while (true);
    check(count == total, "incomplete UUP revision");
    return u;
}
Locations resolve(const J &u, std::span<const S> ids, const Waiting &waiting) {
    auto base = endpoint();
    check(u["api"] == base, "manifest belongs to a different UUP API");
    const auto path = revision_path(field(u, "id", 36), field(u, "revision", 10));
    check(!ids.empty() && ids.size() <= 128, "invalid download-link batch");
    std::set<S> wanted;
    J body;
    for (auto &id : ids) {
        check(hexid(id, 40) && u["files"].isMember(id) && wanted.insert(id).second,
              "file outside locked revision");
        body["fileIds"].append(id);
    }
    Api api(base, waiting);
    auto data = api.request(path + "/download-links", &body);
    check(data["items"].isArray() && data["items"].size() == ids.size(),
          "incomplete UUP download links");
    Locations out;
    for (auto &link : data["items"]) {
        auto id = field(link, "fileId", 40);
        check(wanted.erase(id) == 1, "unexpected UUP delivery identity");
        DeliveryLink ticket{field(link, "url", 16384)};
        check(link.isMember("expiresAt"), "missing expiration in UUP delivery response");
        if (!link["expiresAt"].isNull()) {
            const auto timestamp = field(link, "expiresAt", 20);
            std::tm tm{};
            const char *end = strptime(timestamp.c_str(), "%Y-%m-%dT%H:%M:%SZ", &tm);
            check(end && !*end && timestamp.size() == 20, "invalid UUP link expiry");
            ticket.expires = timegm(&tm);
            check(ticket.expires > time(nullptr), "UUP API returned an expired delivery link");
        }
        out.emplace(id, std::move(ticket));
    }
    return out;
}
} // namespace uup_api

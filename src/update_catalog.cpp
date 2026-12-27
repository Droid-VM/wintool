#include "update_catalog.hpp"
#include "cabinet.hpp"
#include "uup_http.hpp"
#include "zip.hpp"
#include <libxml/HTMLparser.h>
#include <libxml/tree.h>
#include <openssl/evp.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <system_error>

namespace {
using S = std::string;
const char *const base = "https://www.catalog.update.microsoft.com";
constexpr size_t max_page = 8U << 20;

void check(bool ok, const S &what) {
    if (!ok)
        throw std::runtime_error(what);
}
struct Fd {
    int n = -1;
    explicit Fd(int v) : n(v) {}
    Fd(Fd &&o) noexcept : n(o.n) { o.n = -1; }
    Fd(const Fd &) = delete;
    Fd &operator=(const Fd &) = delete;
    ~Fd() {
        if (n >= 0)
            close(n);
    }
};

size_t collect(char *p, size_t a, size_t b, void *ctx) noexcept {
    auto &s = *static_cast<S *>(ctx);
    if (a && b > (max_page - s.size()) / a)
        return 0;
    try {
        s.append(p, a * b);
        return a * b;
    } catch (...) {
        return 0;
    }
}
// One catalog page (GET, or POST of a form body). The catalog answers a missing
// update with a redirect to its error page, which is not followed.
S fetch(const S &url, const S *form = nullptr) {
    uup_http::Easy c;
    c.set(CURLOPT_USERAGENT, "wintool/update-catalog");
    c.set(CURLOPT_TIMEOUT, 120L);
    c.set(CURLOPT_ACCEPT_ENCODING, "");
    c.set(CURLOPT_WRITEFUNCTION, collect);
    c.set(CURLOPT_URL, url.c_str());
    if (form)
        c.set(CURLOPT_COPYPOSTFIELDS, form->c_str());
    S data;
    c.set(CURLOPT_WRITEDATA, &data);
    auto err = curl_easy_perform(c.h.get());
    if (err != CURLE_OK)
        uup_http::network_unreachable(url, err);
    if (auto status = c.status(); status != 200)
        uup_http::service_failed(url, status, status == 302 ? "no_such_update" : "");
    return data;
}
S escape(const S &s) {
    uup_http::Easy c;
    std::unique_ptr<char, decltype(&curl_free)> e(curl_easy_escape(c.h.get(), s.data(), int(s.size())),
                                                  curl_free);
    check(bool(e), "cannot escape the query");
    return e.get();
}
bool guid(const S &s) {
    if (s.size() != 36)
        return false;
    for (size_t i = 0; i < s.size(); ++i)
        if (i == 8 || i == 13 || i == 18 || i == 23 ? s[i] != '-' : !isxdigit(static_cast<unsigned char>(s[i])))
            return false;
    return true;
}
S lower(S s) {
    for (char &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}

// --- search results (HTML) ---
using Html = std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)>;
S prop(xmlNode *n, const char *k) {
    xmlChar *v = xmlGetProp(n, BAD_CAST k);
    if (!v)
        return {};
    S s(reinterpret_cast<const char *>(v));
    xmlFree(v);
    return s;
}
// Text content with runs of white space collapsed to one space, trimmed.
S text(xmlNode *n) {
    xmlChar *v = xmlNodeGetContent(n);
    S out;
    if (v) {
        bool space = false;
        for (auto p = reinterpret_cast<const unsigned char *>(v); *p; ++p) {
            if (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
                space = !out.empty();
            else {
                if (space)
                    out += ' ';
                space = false;
                out += char(*p);
            }
        }
        xmlFree(v);
    }
    return out;
}
xmlNode *by_id(xmlNode *n, const S &id) {
    for (; n; n = n->next) {
        if (n->type != XML_ELEMENT_NODE)
            continue;
        if (prop(n, "id") == id)
            return n;
        if (auto c = by_id(n->children, id))
            return c;
    }
    return nullptr;
}
void rows(xmlNode *n, std::vector<std::pair<S, xmlNode *>> &out) {
    for (; n; n = n->next) {
        if (n->type != XML_ELEMENT_NODE)
            continue;
        if (xmlStrEqual(n->name, BAD_CAST "tr")) {
            auto id = prop(n, "id");
            auto r = id.find("_R");
            if (r == 36 && guid(id.substr(0, 36)) && r + 2 < id.size() &&
                id.find_first_not_of("0123456789", r + 2) == S::npos) {
                out.emplace_back(lower(id.substr(0, 36)), n);
                continue;
            }
        }
        rows(n->children, out);
    }
}
// "7/21/2026" -> "2026-07-21"; anything else is kept as the catalog wrote it.
S iso_date(const S &s) {
    unsigned m = 0, d = 0, y = 0;
    char tail = 0;
    if (sscanf(s.c_str(), "%u/%u/%u%c", &m, &d, &y, &tail) != 3 || !m || m > 12 || !d || d > 31 || y < 1990)
        return s;
    char out[16];
    snprintf(out, sizeof out, "%04u-%02u-%02u", y, m, d);
    return out;
}
Json::Value search(const S &query, unsigned page) {
    check(!query.empty() && query.size() <= 512, "the search query must hold 1 to 512 bytes");
    auto url = S(base) + "/Search.aspx?q=" + escape(query);
    if (page > 1)
        url += "&p=" + std::to_string(page - 1);
    auto page_html = fetch(url);
    Html doc(htmlReadMemory(page_html.data(), int(page_html.size()), url.c_str(), "utf-8",
                            HTML_PARSE_RECOVER | HTML_PARSE_NOERROR | HTML_PARSE_NOWARNING | HTML_PARSE_NONET),
             xmlFreeDoc);
    check(bool(doc), "unreadable Update Catalog page");
    auto root = xmlDocGetRootElement(doc.get());
    Json::Value v;
    v["query"] = query;
    v["updates"] = Json::arrayValue;
    if (auto summary = by_id(root, "ctl00_catalogBody_searchDuration")) {
        // "1 - 25 of 852 (page 1 of 35)"; the catalog stops at 1000 results.
        unsigned first = 0, last = 0, total = 0, at = 0, pages = 0;
        check(sscanf(text(summary).c_str(), "%u - %u of %u (page %u of %u)", &first, &last, &total, &at,
                     &pages) == 5,
              "unrecognized Update Catalog result summary");
        v["total"] = total;
        v["page"] = at;
        v["pages"] = pages;
        v["truncated"] = total >= 1000;
    } else {
        check(by_id(root, "ctl00_catalogBody_noResultText") != nullptr, "unrecognized Update Catalog page");
        v["total"] = 0;
        v["page"] = 0;
        v["pages"] = 0;
        v["truncated"] = false;
        return v;
    }
    std::vector<std::pair<S, xmlNode *>> found;
    rows(root, found);
    for (auto &[id, tr] : found) {
        auto suffix = "_R" + prop(tr, "id").substr(38);
        auto cell = [&](int c) {
            auto n = by_id(tr->children, prop(tr, "id").substr(0, 36) + "_C" + std::to_string(c) + suffix);
            return n ? text(n) : S();
        };
        Json::Value u;
        u["update_id"] = id;
        u["title"] = cell(1);
        u["products"] = cell(2);
        u["classification"] = cell(3);
        u["last_updated"] = iso_date(cell(4));
        u["version"] = cell(5);
        auto exact = by_id(tr->children, prop(tr, "id").substr(0, 36) + "_originalSize");
        auto shown = by_id(tr->children, prop(tr, "id").substr(0, 36) + "_size");
        if (exact) {
            auto t = text(exact);
            if (!t.empty() && t.size() <= 19 && t.find_first_not_of("0123456789") == S::npos)
                u["size"] = Json::UInt64(std::stoull(t));
        }
        if (shown)
            u["size_text"] = text(shown);
        v["updates"].append(u);
    }
    return v;
}

// --- download dialog (JavaScript assignments) ---
void utf8(S &out, unsigned c) {
    if (c < 0x80)
        out += char(c);
    else if (c < 0x800) {
        out += char(0xc0 | (c >> 6));
        out += char(0x80 | (c & 0x3f));
    } else {
        out += char(0xe0 | (c >> 12));
        out += char(0x80 | ((c >> 6) & 0x3f));
        out += char(0x80 | (c & 0x3f));
    }
}
// downloadInformation[0].KEY = 'VALUE'; (or a bare true/false/number) -> KEY -> VALUE
std::map<S, S> dialog_fields(const S &page) {
    std::map<S, S> out;
    const S lead = "downloadInformation[0].";
    for (size_t at = page.find(lead); at != S::npos; at = page.find(lead, at)) {
        at += lead.size();
        auto eq = page.find('=', at);
        auto nl = page.find('\n', at);
        if (eq == S::npos || (nl != S::npos && nl < eq))
            continue;
        auto key = page.substr(at, eq - at);
        while (!key.empty() && key.back() == ' ')
            key.pop_back();
        if (key.empty() || key.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789[]._") != S::npos)
            continue;
        size_t p = eq + 1;
        while (p < page.size() && page[p] == ' ')
            ++p;
        S value;
        if (p < page.size() && page[p] == '\'') {
            bool closed = false;
            for (++p; p < page.size(); ++p) {
                char c = page[p];
                if (c == '\'') {
                    closed = true;
                    break;
                }
                if (c == '\n')
                    break;
                if (c != '\\') {
                    value += c;
                    continue;
                }
                check(++p < page.size(), "truncated Update Catalog download dialog");
                c = page[p];
                if (c == 'u' && p + 4 < page.size()) {
                    unsigned code = 0;
                    check(sscanf(page.substr(p + 1, 4).c_str(), "%4x", &code) == 1,
                          "invalid escape in the Update Catalog download dialog");
                    utf8(value, code);
                    p += 4;
                } else
                    value += c == 'n' ? '\n' : c == 't' ? '\t' : c;
            }
            check(closed, "unterminated string in the Update Catalog download dialog");
        } else {
            auto end = page.find_first_of(";\n", p);
            value = page.substr(p, end == S::npos ? S::npos : end - p);
            if (value.starts_with("new "))
                continue;
        }
        at = p;
        out.emplace(key, value);
    }
    return out;
}
std::optional<std::vector<uint8_t>> base64(const S &s, size_t want) {
    if (s.empty() || s.size() % 4 || s.size() > 128)
        return std::nullopt;
    std::vector<uint8_t> out(s.size() / 4 * 3);
    int n = EVP_DecodeBlock(out.data(), reinterpret_cast<const unsigned char *>(s.data()), int(s.size()));
    if (n < 0)
        return std::nullopt;
    size_t pad = s.ends_with("==") ? 2 : s.ends_with("=") ? 1 : 0;
    out.resize(size_t(n) - pad);
    if (out.size() != want)
        return std::nullopt;
    return out;
}
S hex(const std::vector<uint8_t> &b) {
    S out;
    char t[3];
    for (auto x : b) {
        snprintf(t, sizeof t, "%02x", x);
        out += t;
    }
    return out;
}
struct File {
    S name, url;
    std::vector<uint8_t> digest; // SHA-256, or SHA-1 when the catalog lists none
    bool sha256 = false;
};
struct Update {
    S id, title;
    std::vector<File> files;
};
Update files(const S &raw_id) {
    check(guid(raw_id), "an update ID is a GUID (the update_id of a search result)");
    auto id = lower(raw_id);
    S form = "updateIDs=" + escape("[{\"size\":0,\"languages\":\"\",\"uidInfo\":\"" + id + "\",\"updateID\":\"" +
                                   id + "\"}]") +
             "&updateIDsBlockedForImport=&wsusApiPresent=&contentImport=&sku=&serverName=&ssl=&portNumber=&version=";
    auto fields = dialog_fields(fetch(S(base) + "/DownloadDialog.aspx", &form));
    check(fields.contains("updateID") && lower(fields["updateID"]) == id, "no such update in the Update Catalog");
    Update u{id, fields["enTitle"], {}};
    for (unsigned i = 0; i < 4096; ++i) {
        auto key = "files[" + std::to_string(i) + "].";
        if (!fields.contains(key + "url"))
            break;
        File f;
        f.url = fields[key + "url"];
        f.name = fields[key + "fileName"];
        if (auto d = base64(fields[key + "sha256"], 32)) {
            f.digest = *d;
            f.sha256 = true;
        } else if (auto d = base64(fields[key + "digest"], 20))
            f.digest = *d;
        u.files.push_back(std::move(f));
    }
    check(!u.files.empty(), "the Update Catalog lists no files for this update");
    return u;
}
Json::Value describe(const Update &u) {
    Json::Value v;
    v["update_id"] = u.id;
    v["title"] = u.title;
    v["files"] = Json::arrayValue;
    for (auto &f : u.files) {
        Json::Value j;
        j["name"] = f.name;
        j["url"] = f.url;
        j[f.sha256 ? "sha256" : "sha1"] = f.digest.empty() ? Json::Value() : Json::Value(hex(f.digest));
        v["files"].append(j);
    }
    return v;
}

// --- download ---
bool plain_name(const S &n) {
    if (n.empty() || n.size() > 255 || n == "." || n == "..")
        return false;
    for (unsigned char c : n)
        if (c < 0x20 || c == '/' || c == '\\' || c == 0x7f)
            return false;
    return true;
}
// The catalog's own download hosts. Older updates list http:// URLs; the same
// hosts serve them over HTTPS, and the digest is checked either way.
S download_url(S url) {
    if (url.starts_with("http://"))
        url = "https://" + url.substr(7);
    check(url.starts_with("https://"), "unsupported download URL: " + url);
    auto end = url.find_first_of("/?#", 8);
    auto host = lower(url.substr(8, end == S::npos ? S::npos : end - 8));
    check(host == "download.windowsupdate.com" || host.ends_with(".windowsupdate.com") ||
              host.ends_with(".delivery.mp.microsoft.com") || host.ends_with(".download.microsoft.com") ||
              host == "download.microsoft.com",
          "download host outside Windows Update: " + host);
    return url;
}
struct Digest {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};
    explicit Digest(bool sha256) {
        check(ctx && EVP_DigestInit_ex(ctx.get(), sha256 ? EVP_sha256() : EVP_sha1(), nullptr) == 1,
              "cannot initialize the file digest");
    }
    void update(const void *p, size_t n) {
        check(EVP_DigestUpdate(ctx.get(), p, n) == 1, "cannot update the file digest");
    }
    std::vector<uint8_t> finish() {
        unsigned char b[EVP_MAX_MD_SIZE];
        unsigned n = 0;
        check(EVP_DigestFinal_ex(ctx.get(), b, &n) == 1, "cannot finish the file digest");
        return {b, b + n};
    }
};
std::vector<uint8_t> digest_of(int dir, const S &name, bool sha256) {
    Fd fd(openat(dir, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (fd.n < 0)
        throw std::system_error(errno, std::generic_category(), name);
    Digest d(sha256);
    std::vector<char> buf(1 << 20);
    for (;;) {
        auto n = read(fd.n, buf.data(), buf.size());
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            throw std::system_error(errno, std::generic_category(), name);
        if (!n)
            break;
        d.update(buf.data(), size_t(n));
    }
    return d.finish();
}
struct Sink {
    int fd;
    Digest *digest;
    uint64_t bytes = 0;
    bool failed = false;
};
size_t write_body(char *p, size_t a, size_t b, void *ctx) noexcept {
    auto &s = *static_cast<Sink *>(ctx);
    size_t n = a * b;
    try {
        s.digest->update(p, n);
        for (size_t off = 0; off < n;) {
            auto w = write(s.fd, p + off, n - off);
            if (w < 0 && errno == EINTR)
                continue;
            if (w <= 0) {
                s.failed = true;
                return 0;
            }
            off += size_t(w);
        }
    } catch (...) {
        s.failed = true;
        return 0;
    }
    s.bytes += n;
    return n;
}
// Returns "downloaded" or "present" (already there with the listed digest).
S download(int dir, const File &f, uint64_t &size) {
    check(plain_name(f.name), "unsafe file name in the Update Catalog: " + f.name);
    check(!f.digest.empty(), "the Update Catalog lists no digest for " + f.name);
    auto url = download_url(f.url);
    struct stat st{};
    if (!fstatat(dir, f.name.c_str(), &st, AT_SYMLINK_NOFOLLOW)) {
        check(S_ISREG(st.st_mode) && digest_of(dir, f.name, f.sha256) == f.digest,
              f.name + " exists with other content");
        size = uint64_t(st.st_size);
        return "present";
    }
    auto part = f.name + ".part";
    Fd fd(openat(dir, part.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644));
    if (fd.n < 0)
        throw std::system_error(errno, std::generic_category(), part);
    try {
        Digest d(f.sha256);
        Sink sink{fd.n, &d};
        uup_http::Easy c;
        c.set(CURLOPT_USERAGENT, "wintool/update-catalog");
        c.set(CURLOPT_URL, url.c_str());
        c.set(CURLOPT_FOLLOWLOCATION, 1L);
        c.set(CURLOPT_MAXREDIRS, 5L);
        c.set(CURLOPT_REDIR_PROTOCOLS_STR, "https");
        c.set(CURLOPT_FAILONERROR, 1L);
        c.set(CURLOPT_WRITEFUNCTION, write_body);
        c.set(CURLOPT_WRITEDATA, &sink);
        auto err = curl_easy_perform(c.h.get());
        check(!sink.failed, "cannot write " + part);
        if (err == CURLE_HTTP_RETURNED_ERROR)
            throw UserError("download_failed", "cannot download " + f.name + ": HTTP " + std::to_string(c.status()),
                            {{"file", f.name}, {"status", c.status()}});
        if (err != CURLE_OK)
            uup_http::network_unreachable(url, err, " (downloading " + f.name + ")");
        check(fsync(fd.n) == 0, "cannot flush " + part);
        if (d.finish() != f.digest)
            throw UserError("download_failed",
                            "the downloaded " + f.name + " is damaged: wrong " + S(f.sha256 ? "SHA-256" : "SHA-1"),
                            {{"file", f.name}, {"status", c.status()}});
        check(renameat2(dir, part.c_str(), dir, f.name.c_str(), RENAME_NOREPLACE) == 0,
              "cannot rename " + part + ": " + strerror(errno));
        size = sink.bytes;
    } catch (...) {
        unlinkat(dir, part.c_str(), 0);
        throw;
    }
    return "downloaded";
}
// The file for archive member RAW (a relative path, '\' or '/' separated) under
// the directory ROOT, its parent directories created. No component may climb
// out of ROOT. A directory member ("dir/") is only created: the result is -1.
Fd create_member(int root, const S &raw, const S &archive) {
    S member = raw;
    for (char &c : member)
        if (c == '\\')
            c = '/';
    const bool directory = !member.empty() && member.back() == '/';
    if (directory)
        member.pop_back();
    std::vector<S> parts;
    for (size_t at = 0; at <= member.size();) {
        auto slash = member.find('/', at);
        auto part = member.substr(at, slash == S::npos ? S::npos : slash - at);
        check(plain_name(part), "unsafe member name in " + archive + ": " + raw);
        parts.push_back(part);
        if (slash == S::npos)
            break;
        at = slash + 1;
    }
    int parent = root;
    std::vector<Fd> held;
    held.reserve(parts.size());
    for (size_t k = 0; k + 1 < parts.size() + (directory ? 1 : 0); ++k) {
        if (mkdirat(parent, parts[k].c_str(), 0755) && errno != EEXIST)
            throw std::system_error(errno, std::generic_category(), member);
        held.emplace_back(openat(parent, parts[k].c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
        if (held.back().n < 0)
            throw std::system_error(errno, std::generic_category(), member);
        parent = held.back().n;
    }
    if (directory)
        return Fd(-1);
    Fd file(openat(parent, parts.back().c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644));
    if (file.n < 0)
        throw std::system_error(errno, std::generic_category(), member);
    return file;
}
void write_all(int fd, std::span<const uint8_t> b, const S &what) {
    for (size_t off = 0; off < b.size();) {
        auto w = write(fd, b.data() + off, b.size() - off);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            throw std::system_error(errno, std::generic_category(), what);
        off += size_t(w);
    }
}
// Every member of the cabinet IN unpacked under the directory OUT.
size_t unpack_cabinet(int in, int out, const S &label) {
    Cabinet cab(in);
    for (size_t i = 0; i < cab.count(); ++i) {
        Fd file = create_member(out, cab.name(i), label);
        if (file.n >= 0)
            cab.stream(i, [&](std::span<const uint8_t> b) { write_all(file.n, b, cab.name(i)); });
    }
    return cab.count();
}
// Every member of the ZIP archive at PATH unpacked under the directory OUT.
size_t unpack_zip(const S &path, int out) {
    std::ifstream f(path, std::ios::binary);
    check(bool(f), "cannot read " + path);
    f.seekg(0, std::ios::end);
    const auto size = f.tellg();
    check(size > 0 && uint64_t(size) <= (4ULL << 30), "unsupported ZIP size: " + path);
    f.seekg(0);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(f)), {});
    check(bytes.size() == uint64_t(size), "cannot read " + path);
    ZipArchive zip(bytes);
    for (const auto &e : zip.entries()) {
        Fd file = create_member(out, e.name, path);
        if (file.n >= 0)
            write_all(file.n, zip.read(e), e.name);
    }
    return zip.entries().size();
}
// A driver or update cabinet, unpacked under DIR/<name without .cab>/.
Json::Value extract(int dir, const S &name) {
    auto stem = name.substr(0, name.size() - 4);
    if (mkdirat(dir, stem.c_str(), 0755) && errno != EEXIST)
        throw std::system_error(errno, std::generic_category(), stem);
    Fd out(openat(dir, stem.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (out.n < 0)
        throw std::system_error(errno, std::generic_category(), stem);
    Fd in(openat(dir, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (in.n < 0)
        throw std::system_error(errno, std::generic_category(), name);
    Json::Value v;
    v["dir"] = stem;
    v["members"] = Json::UInt64(unpack_cabinet(in.n, out.n, name));
    return v;
}
unsigned page_number(const S &s) {
    check(!s.empty() && s.size() <= 3 && s.find_first_not_of("0123456789") == S::npos && std::stoul(s) >= 1 &&
              std::stoul(s) <= 40,
          "--page is 1 to 40 (the catalog shows at most 1000 results)");
    return unsigned(std::stoul(s));
}
} // namespace

size_t unpack_driver_archive(const std::string &archive, const std::string &dest) {
    Fd out(open(dest.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (out.n < 0)
        throw std::system_error(errno, std::generic_category(), dest);
    const auto name = lower(archive);
    if (name.ends_with(".zip"))
        return unpack_zip(archive, out.n);
    check(name.ends_with(".cab"), "not a .cab or .zip driver archive: " + archive);
    Fd in(open(archive.c_str(), O_RDONLY | O_CLOEXEC));
    if (in.n < 0)
        throw std::system_error(errno, std::generic_category(), archive);
    return unpack_cabinet(in.n, out.n, archive);
}

Json::Value download_update(const std::string &update_id, const std::string &dir_path, bool unpack) {
    Fd dir(open(dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (dir.n < 0)
        throw std::system_error(errno, std::generic_category(), dir_path);
    auto u = files(update_id);
    auto v = describe(u);
    for (size_t i = 0; i < u.files.size(); ++i) {
        uint64_t size = 0;
        auto &j = v["files"][Json::ArrayIndex(i)];
        j["status"] = download(dir.n, u.files[i], size);
        j["size"] = Json::UInt64(size);
        j["path"] = dir_path + "/" + u.files[i].name;
        if (unpack && lower(u.files[i].name).ends_with(".cab")) {
            auto x = extract(dir.n, u.files[i].name);
            x["dir"] = dir_path + "/" + x["dir"].asString();
            j["extracted"] = x;
        }
    }
    return v;
}

Json::Value run_update_catalog(const std::vector<std::string> &a) {
    const char *help = "usage: wintool catalog search QUERY [--page N] | catalog files UPDATE_ID | "
                       "catalog download UPDATE_ID DIR [--extract]";
    check(!a.empty(), help);
    if (a[0] == "search" && (a.size() == 2 || (a.size() == 4 && a[2] == "--page")))
        return search(a[1], a.size() == 4 ? page_number(a[3]) : 1);
    if (a[0] == "files" && a.size() == 2)
        return describe(files(a[1]));
    if (a[0] == "download" && (a.size() == 3 || (a.size() == 4 && a[3] == "--extract")))
        return download_update(a[1], a[2], a.size() == 4);
    throw std::runtime_error(help);
}

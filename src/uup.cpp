#include "uup.hpp"
#include "cabinet.hpp"
#include "uup_api.hpp"
#include "uup_http.hpp"
#include "uup_image.hpp"
#include "wu_ca.hpp"
#include <curl/curl.h>
#include <libxml/parser.h>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <exception>
#include <fcntl.h>
#include <filesystem>
#include <functional>
#include <map>
#include <set>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <strings.h>
#include <system_error>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <thread>
#include <utility>
#include <unistd.h>

namespace {
using J = Json::Value;
using S = std::string;
using namespace std::string_literals;
using namespace std::chrono_literals;
namespace fs = std::filesystem;
constexpr size_t max_xml = 32 << 20;
constexpr auto endpoint = "https://fe3.delivery.mp.microsoft.com/ClientWebService/client.asmx";
constexpr auto service = "http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService";
[[noreturn]] void fail(const S &s) {
    throw std::runtime_error(s);
}
void require(bool ok, const S &why) {
    if (!ok)
        fail(why);
}
struct Fd {
    int n;
    explicit Fd(int f) : n(f) {
        if (f < 0)
            throw std::system_error(errno, std::generic_category(), "open UUP file");
    }
    ~Fd() {
        close(n);
    }
    Fd(const Fd &) = delete;
};
S compact(const J &j) {
    Json::StreamWriterBuilder w;
    w["indentation"] = "";
    w["emitUTF8"] = true;
    return Json::writeString(w, j);
}
S hex(const unsigned char *s, size_t n) {
    constexpr char digits[] = "0123456789abcdef";
    S out;
    for (size_t i = 0; i < n; i++) {
        out += digits[s[i] >> 4];
        out += digits[s[i] & 15];
    }
    return out;
}
bool digest_id(const S &v) {
    return v.size() == 64 && v.find_first_not_of("0123456789abcdef") == v.npos;
}
bool uuid(const S &v) {
    if (v.size() != 36)
        return false;
    for (size_t i = 0; i < v.size(); ++i)
        if ((i == 8 || i == 13 || i == 18 || i == 23) ? v[i] != '-'
                                                      : !std::isxdigit((unsigned char)v[i]))
            return false;
    return true;
}
uint64_t number(const S &v) {
    uint64_t n = 0;
    auto [end, err] = std::from_chars(v.data(), v.data() + v.size(), n);
    require(!v.empty() && err == std::errc{} && end == v.data() + v.size(), "invalid UUP number");
    return n;
}
struct Sha {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};
    Sha() {
        require(ctx && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1, "initialize SHA-256");
    }
    void add(const void *p, size_t n) {
        require(EVP_DigestUpdate(ctx.get(), p, n) == 1, "update SHA-256");
    }
    S finish() {
        unsigned char b[32];
        unsigned n = 0;
        require(EVP_DigestFinal_ex(ctx.get(), b, &n) == 1 && n == 32, "finish SHA-256");
        return hex(b, n);
    }
};
S fingerprint(const J &j) {
    auto bytes = compact(j);
    Sha h;
    h.add(bytes.data(), bytes.size());
    return h.finish();
}
S sha256_b64(const S &v) {
    if (v.size() != 44 || v.back() != '=')
        return {};
    unsigned char out[36];
    if (EVP_DecodeBlock(out, (const unsigned char *)v.data(), 44) != 33)
        return {};
    unsigned char canonical[45];
    EVP_EncodeBlock(canonical, out, 32);
    return v == (const char *)canonical ? hex(out, 32) : S{};
}
void write_all(int fd, const void *p, size_t n) {
    auto b = (const char *)p;
    while (n) {
        auto k = write(fd, b, n);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            throw std::system_error(errno, std::generic_category(), "write UUP file");
        b += k;
        n -= k;
    }
}
void publish(int dir, const S &name, const S &bytes) {
    Fd fd(openat(dir, ".", O_TMPFILE | O_WRONLY | O_CLOEXEC, 0600));
    write_all(fd.n, bytes.data(), bytes.size());
    require(fsync(fd.n) == 0, "cannot sync UUP file");
    auto src = "/proc/self/fd/" + std::to_string(fd.n);
    if (linkat(AT_FDCWD, src.c_str(), dir, name.c_str(), AT_SYMLINK_FOLLOW) < 0)
        throw std::system_error(errno, std::generic_category(), "publish UUP file");
    require(fsync(dir) == 0, "cannot sync UUP directory");
}
S read_small(const S &path, bool private_ticket = false) {
    Fd f(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | (private_ticket ? O_NOFOLLOW : 0)));
    struct stat st{};
    require(!fstat(f.n, &st) && S_ISREG(st.st_mode) && st.st_size > 0 && uint64_t(st.st_size) <= max_xml,
            "invalid UUP metadata size");
    if (private_ticket)
        require(st.st_uid == geteuid() && !(st.st_mode & 0077) && st.st_size <= 65536,
                "WU device ticket must be an owner-only regular file up to 64 KiB");
    S b(st.st_size, '\0');
    size_t done = 0;
    while (done < b.size()) {
        auto n = read(f.n, b.data() + done, b.size() - done);
        if (n < 0 && errno == EINTR)
            continue;
        require(n > 0, "short metadata read");
        done += n;
    }
    return b;
}
using Doc = std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)>;
Doc parse(const S &s) {
    require(s.size() <= max_xml && s.find("<!DOCTYPE") == s.npos, "invalid UUP XML");
    Doc d(xmlReadMemory(s.data(), int(s.size()), nullptr, "UTF-8",
                        XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING),
          xmlFreeDoc);
    require(d && !d->intSubset && !d->extSubset, "invalid UUP XML");
    return d;
}
bool named(xmlNode *p, const char *name) {
    return p && p->type == XML_ELEMENT_NODE && xmlStrEqual(p->name, BAD_CAST name);
}
void visit(xmlNode *p, const char *name, const std::function<void(xmlNode *)> &f) {
    for (; p; p = p->next)
        if (p->type == XML_ELEMENT_NODE) {
            if (named(p, name))
                f(p);
            else
                visit(p->children, name, f);
        }
}
xmlNode *child(xmlNode *p, const char *name) {
    for (auto n = p ? p->children : nullptr; n; n = n->next)
        if (named(n, name))
            return n;
    return nullptr;
}
S take(xmlChar *p) {
    if (!p)
        return {};
    S out((const char *)p);
    xmlFree(p);
    return out;
}
S value(xmlNode *p) {
    return p ? take(xmlNodeGetContent(p)) : S{};
}
S attr(xmlNode *p, const char *key) {
    return take(xmlGetProp(p, BAD_CAST key));
}
S escape(const S &s) {
    S out;
    for (char c : s) {
        if (c == '&')
            out += "&amp;";
        else if (c == '<')
            out += "&lt;";
        else if (c == '>')
            out += "&gt;";
        else
            out += c;
    }
    return out;
}
S tag(const S &k, const S &v) {
    return "<" + k + ">" + escape(v) + "</" + k + ">";
}
S iso(time_t t) {
    struct tm tm{};
    gmtime_r(&t, &tm);
    char b[32];
    strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return b;
}
S message_id() {
    unsigned char b[16];
    require(getrandom(b, 16, 0) == 16, "cannot create message ID");
    b[6] = (b[6] & 15) | 64;
    b[8] = (b[8] & 63) | 128;
    auto s = hex(b, 16);
    return s.substr(0, 8) + "-" + s.substr(8, 4) + "-" + s.substr(12, 4) + "-" + s.substr(16, 4) + "-" +
           s.substr(20);
}
using uup_http::Easy;
size_t collect(char *p, size_t a, size_t b, void *ctx) noexcept {
    auto &s = *static_cast<S *>(ctx);
    size_t n = a * b;
    if (n > max_xml - s.size())
        return 0;
    try {
        s.append(p, n);
        return n;
    } catch (...) {
        return 0;
    }
}
Doc soap(const S &op, const S &body, bool secured = false) {
    S url = endpoint + (secured ? "/secured"s : ""s);
    auto now = time(nullptr);
    S credentials;
    if (const char *path = getenv("WINTOOL_WU_DEVICE_TICKET_FILE")) {
        S token = read_small(path, true);
        while (!token.empty() && (token.back() == '\n' || token.back() == '\r'))
            token.pop_back();
        require(!token.empty() && std::all_of(token.begin(), token.end(),
                                              [](unsigned char c) { return c >= 0x20 && c <= 0x7e; }),
                "invalid WU device ticket");
        credentials = tag("Device", token);
    }
    S xml =
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" "
        "xmlns:a=\"http://www.w3.org/2005/08/addressing\"><s:Header><a:Action s:mustUnderstand=\"1\">" +
        S(service) + "/" + op + "</a:Action>" + tag("a:MessageID", "urn:uuid:" + message_id()) +
        "<a:To s:mustUnderstand=\"1\">" + url +
        "</a:To><o:Security s:mustUnderstand=\"1\" "
        "xmlns:o=\"http://docs.oasis-open.org/wss/2004/01/"
        "oasis-200401-wss-wssecurity-secext-1.0.xsd\"><u:Timestamp "
        "xmlns:u=\"http://docs.oasis-open.org/wss/2004/01/"
        "oasis-200401-wss-wssecurity-utility-1.0.xsd\">" +
        tag("u:Created", iso(now)) + tag("u:Expires", iso(now + 120)) +
        "</u:Timestamp><w:WindowsUpdateTicketsToken "
        "xmlns:w=\"http://schemas.microsoft.com/msus/2014/10/WindowsUpdateAuthorization\" "
        "xmlns:u=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\" "
        "u:id=\"ClientMSA\"><TicketType Name=\"MSA\" Version=\"1.0\" "
        "Policy=\"MBI_SSL\">" +
        credentials + "</TicketType></w:WindowsUpdateTicketsToken></o:Security></s:Header><s:Body><" +
        op + " xmlns=\"" + service + "\">" + body + "</" + op + "></s:Body></s:Envelope>";
    Easy c;
    curl_blob root{const_cast<char *>(wu_root_ca), sizeof(wu_root_ca) - 1, CURL_BLOB_NOCOPY};
    c.set(CURLOPT_CAINFO_BLOB, &root);

    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(
        curl_slist_append(nullptr, "Content-Type: application/soap+xml; charset=utf-8"),
        curl_slist_free_all);
    S reply;
    c.set(CURLOPT_URL, url.c_str());
    c.set(CURLOPT_HTTPHEADER, headers.get());
    c.set(CURLOPT_POSTFIELDS, xml.c_str());
    c.set(CURLOPT_TIMEOUT, 90L);
    c.set(CURLOPT_WRITEFUNCTION, collect);
    c.set(CURLOPT_WRITEDATA, &reply);
    auto e = curl_easy_perform(c.h.get());
    require(e == CURLE_OK, op + ": " + curl_easy_strerror(e));
    if (c.status() != 200) {
        S fault;
        if (!reply.empty() && reply.front() == '<') {
            try {
                auto xml = parse(reply);
                auto node = child(child(xmlDocGetRootElement(xml.get()), "Body"), "Fault");
                auto subcode = value(child(child(child(node, "Code"), "Subcode"), "Value"));
                if (subcode == "InvalidSecurity" || subcode.ends_with(":InvalidSecurity"))
                    fault =
                        " (InvalidSecurity: check the system clock and WINTOOL_WU_DEVICE_TICKET_FILE)";
                visit(node, "ErrorCode", [&](xmlNode *n) {
                    auto code = value(n);
                    if (!code.empty() && code.size() <= 64 &&
                        code.find_first_not_of(
                            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.") ==
                            code.npos)
                        fault = " (" + code + ")";
                });
            } catch (const std::runtime_error &) {
            }
        }
        fail(op + ": Microsoft returned HTTP " + std::to_string(c.status()) + fault);
    }
    auto d = parse(reply);
    auto b = child(xmlDocGetRootElement(d.get()), "Body");
    require(child(child(b, (op + "Response").c_str()), (op + "Result").c_str()),
            op + ": missing Microsoft SOAP result");
    return d;
}
xmlNode *result(const Doc &d, const S &op) {
    return child(child(child(xmlDocGetRootElement(d.get()), "Body"), (op + "Response").c_str()),
                 (op + "Result").c_str());
}
void profile(const S &arch, const S &build) {
    require(arch == "arm64" || arch == "amd64", "supported architectures: arm64, amd64");
    auto dot = build.find('.', 5);
    require(build.size() <= 22 && build.starts_with("10.0.") && dot != build.npos &&
                number(build.substr(5, dot - 5)) >= 17763 &&
                number(build.substr(dot + 1)) <= 0xffffffffU,
            "expected a Windows build such as 10.0.26100.1");
}
S device(const S &arch, const S &build) {
    profile(arch, build);
    return "E:App=WU_OS&AppVer=" + build + "&OSVersion=" + build + "&OSArchitecture=" + arch +
           "&DeviceFamily=Windows.Desktop&InstallationType=Client&ProductType=WinNT&OSSkuId=48&"
           "FlightRing=Retail&IsRetailOS=1&IsFlightingEnabled=0&InstallLanguage=en-US&OSUILocale=en-US&"
           "AllowInPlaceUpgrade=1";
}
void fragment(xmlNode *entry, const std::function<void(xmlNode *)> &f) {
    auto x = child(entry, "Xml");
    if (!x)
        return;
    if (xmlFirstElementChild(x)) {
        f(x->children);
        return;
    }
    auto s = value(x);
    if (s.empty())
        return;
    auto d = parse("<Fragment>" + s + "</Fragment>");
    f(xmlDocGetRootElement(d.get())->children);
}
J catalog(xmlNode *root, const S &arch, const S &build) {
    std::map<S, J> updates;
    for (const char *kind : {"UpdateInfo", "Update"}) {
        visit(root, kind, [&](xmlNode *entry) {
            auto key = value(child(entry, "ID"));
            if (key.empty())
                return;
            (void)number(key);
            require(updates.size() < 65536, "too many update records");
            auto &u = updates[key];
            fragment(entry, [&](xmlNode *nodes) {
                // Prerequisites and bundled updates also contain UpdateIdentity.
                // Only the identity of this revision's core fragment belongs to this row.
                for (auto n = nodes; n; n = n->next) {
                    auto identity = named(n, "UpdateIdentity")
                                        ? n
                                        : (named(n, "Update") ? child(n, "UpdateIdentity") : nullptr);
                    if (!identity)
                        continue;
                    auto id = attr(identity, "UpdateID"), rev = attr(identity, "RevisionNumber");
                    require(uuid(id) && number(rev) > 0, "invalid revision identity");
                    require(!u.isMember("id") || (u["id"] == id && u["revision"] == rev),
                            "conflicting revision identity");
                    u["id"] = id;
                    u["revision"] = rev;
                }
                visit(nodes, "Title", [&](xmlNode *n) {
                    if (!u.isMember("title"))
                        u["title"] = value(n).substr(0, 512);
                });
                visit(nodes, "Files", [&](xmlNode *n) {
                    for (auto f = n->children; f; f = f->next)
                        if (named(f, "File")) {
                            auto name = attr(f, "FileName"), key = attr(f, "Digest");
                            require(!name.empty() && name.size() <= 1024 && !key.empty() &&
                                        key.size() <= 100,
                                    "invalid file identity");
                            J file;
                            file["name"] = name;
                            file["digest"] = key;
                            file["size"] = Json::UInt64(number(attr(f, "Size")));
                            if (attr(f, "DigestAlgorithm") == "SHA256")
                                file["sha256"] = sha256_b64(key);
                            for (auto a = f->children; a; a = a->next)
                                if (named(a, "AdditionalDigest") && attr(a, "Algorithm") == "SHA256")
                                    file["sha256"] = sha256_b64(value(a));
                            require(!u["files"].isMember(key) || u["files"][key] == file,
                                    "conflicting records for one file digest");
                            u["files"][key] = std::move(file);
                        }
                });
            });
        });
    }
    J out(Json::objectValue);
    out["schema"] = 1;
    out["updates"] = J(Json::objectValue);
    for (auto &[_, u] : updates)
        if (u.isMember("id") && !u["files"].empty()) {
            u["arch_requested"] = arch;
            u["client_build"] = build;
            u["schema"] = 1;
            auto lock = fingerprint(u);
            out["updates"][lock] = std::move(u);
        }
    return out;
}
S cookie_xml(xmlNode *n) {
    auto expires = value(child(n, "Expiration")), data = value(child(n, "EncryptedData"));
    require(!expires.empty() && !data.empty() && data.size() < 65536, "invalid Windows Update cookie");
    return "<cookie>" + tag("Expiration", expires) + tag("EncryptedData", data) + "</cookie>";
}
J scan(const S &arch, const S &build) {
    auto attrs = device(arch, build);
    auto now = iso(time(nullptr));
    auto cookie = soap("GetCookie", "<oldCookie>" + tag("Expiration", now) + "</oldCookie>" +
                                        tag("lastChange", now) + tag("currentTime", now) +
                                        tag("protocolVersion", "2.0"));
    auto products =
        "PN=Client.OS.rs2." + arch + "&PrimaryOSProduct=1&Repairable=1&V=" + build + "&ReofferUpdate=1";
    auto body = cookie_xml(result(cookie, "GetCookie")) +
                "<parameters><ExpressQuery>false</ExpressQuery><InstalledNonLeafUpdateIDs><int>1</"
                "int><int>10</int><int>11</int></InstalledNonLeafUpdateIDs><OtherCachedUpdateIDs/"
                "><SkipSoftwareSync>false</SkipSoftwareSync><NeedTwoGroupOutOfScopeUpdates>true</"
                "NeedTwoGroupOutOfScopeUpdates><AlsoPerformRegularSync>true</"
                "AlsoPerformRegularSync><ComputerSpec/"
                "><ExtendedUpdateInfoParameters><XmlUpdateFragmentTypes><XmlUpdateFragmentType>Extended<"
                "/XmlUpdateFragmentType><XmlUpdateFragmentType>LocalizedProperties</"
                "XmlUpdateFragmentType></XmlUpdateFragmentTypes><Locales><string>en-US</string></"
                "Locales></ExtendedUpdateInfoParameters><ClientPreferredLanguages/"
                "><ProductsParameters><SyncCurrentVersionOnly>false</SyncCurrentVersionOnly>" +
                tag("DeviceAttributes", attrs) +
                tag("CallerAttributes",
                    "E:Profile=AUv2&Acquisition=1&Interactive=1&IsSeeker=1&Id=MoUpdateOrchestrator") +
                tag("Products", products) + "</ProductsParameters></parameters>";
    auto reply = soap("SyncUpdates", body);
    auto r = result(reply, "SyncUpdates");
    require(value(child(r, "Truncated")) != "true",
            "Microsoft truncated this sync response; full catalog unavailable");
    return catalog(r, arch, build);
}
J summary(const J &cat) {
    J rows(Json::arrayValue);
    for (const auto &lock : cat["updates"].getMemberNames()) {
        const auto &u = cat["updates"][lock];
        J row;
        row["lock"] = lock;
        row["id"] = u["id"];
        row["revision"] = u["revision"];
        row["title"] = u["title"];
        row["files"] = u["files"].size();
        if (u["provider"] == "uup-v1") {
            row["provider"] = u["provider"];
            row["build"] = u["build"];
            row["architecture"] = u["arch_requested"];
            for (auto k : {"language", "edition"})
                if (u.isMember(k))
                    row[k] = u[k];
            std::map<S, uint64_t> objects;
            uint64_t bytes = 0;
            for (const auto &f : u["files"]) {
                const auto size = f["size"].asUInt64();
                auto [it, fresh] = objects.emplace(f["sha256"].asString(), size);
                require(it->second == size, "conflicting lengths for one SHA-256");
                if (fresh) {
                    require(size <= UINT64_MAX - bytes, "package size overflow");
                    bytes += size;
                }
            }
            row["unique_files"] = Json::UInt64(objects.size());
            row["download_bytes"] = Json::UInt64(bytes);
            row["deployment_status"] = "not_validated";
        }
        row["deployable"] = false;
        rows.append(row);
    }
    return rows;
}
J read_catalog(const S &path) {
    auto text = read_small(path);
    Json::CharReaderBuilder b;
    b["rejectDupKeys"] = true;
    b["failIfExtra"] = true;
    std::unique_ptr<Json::CharReader> r(b.newCharReader());
    J j;
    S error;
    require(r->parse(text.data(), text.data() + text.size(), &j, &error) && j["schema"] == 1 &&
                j["updates"].isObject(),
            "invalid UUP catalog");
    return j;
}
S cdn_host(const S &url) {
    auto start = url.find("://") + 3;
    return url.substr(start, url.find_first_of("/?#", start) - start);
}
S cdn_url(S url, bool allow_http) {
    require(url.size() <= 16384 && url.find_first_of(" \t\r\n\\#") == url.npos &&
                url.find('\0') == url.npos,
            "invalid delivery URL");
    bool http = url.starts_with("http://");
    require(http || url.starts_with("https://"), "invalid delivery URL scheme");
    const size_t start = http ? 7 : 8;
    const auto end = url.find_first_of("/?#", start);
    require(end != url.npos && url[end] == '/', "invalid delivery authority");
    auto host = url.substr(start, end - start);
    require(!host.empty() && host.size() <= 253 &&
                host.find_first_not_of(
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-") == host.npos,
            "invalid delivery hostname");
    std::transform(host.begin(), host.end(), host.begin(),
                   [](unsigned char c) { return char(std::tolower(c)); });
    require(host.ends_with(".delivery.mp.microsoft.com") ||
                host.ends_with(".download.windowsupdate.com") || host == "download.windowsupdate.com" ||
                host == "download.microsoft.com",
            "unexpected delivery host");
    if (http && !allow_http)
        throw UupHttpOptInRequired(
            "Microsoft supplied an HTTP delivery URL; HTTPS is required by default "
            "(for a public package in a verified HTTPS v1 catalog, use fetch --allow-http)");
    return url;
}
using Locations = uup_api::Locations;
Locations read_locations(const Doc &doc, const J &u) {
    auto r = result(doc, "GetExtendedUpdateInfo2");
    require(child(r, "FileLocations"), "not a Microsoft file-location response");
    Locations loc;
    visit(child(r, "FileLocations"), "FileLocation", [&](xmlNode *f) {
        auto digest = value(child(f, "FileDigest"));
        auto url = value(child(f, "Url"));
        if (u["files"].isMember(digest) && !url.empty())
            loc.emplace(digest, uup_api::DeliveryLink{std::move(url)});
    });
    return loc;
}
Locations resolve(const J &u) {
    auto id = u["id"].asString(), rev = u["revision"].asString();
    require(uuid(id), "invalid update ID");
    (void)number(rev);
    S body =
        "<updateIDs><UpdateIdentity>" + tag("UpdateID", id) + tag("RevisionNumber", rev) +
        "</UpdateIdentity></updateIDs><infoTypes><XmlUpdateFragmentType>FileUrl</"
        "XmlUpdateFragmentType></infoTypes>" +
        tag("deviceAttributes", device(u["arch_requested"].asString(), u["client_build"].asString()));
    auto doc = soap("GetExtendedUpdateInfo2", body, true);
    return read_locations(doc, u);
}
S hash_fd(int f, uint64_t size) {
    require(lseek(f, 0, SEEK_SET) == 0, "cannot rewind cache object");
    Sha h;
    std::array<char, 65536> b;
    while (size) {
        auto n = read(f, b.data(), std::min<uint64_t>(b.size(), size));
        if (n < 0 && errno == EINTR)
            continue;
        require(n > 0, "short cache object");
        h.add(b.data(), n);
        size -= n;
    }
    return h.finish();
}
uint64_t file_size(int f, bool writable) {
    struct stat st{};
    require(!fstat(f, &st) && S_ISREG(st.st_mode) && st.st_size >= 0 &&
                (!writable || (st.st_uid == geteuid() && st.st_nlink == 1)),
            "invalid cache object");
    return st.st_size;
}
// Never hand wimlib an unchecked cache pathname; hold the verified descriptors for the whole inspection.
J check_image(const J &u, const S &cache, const S &metadata, const S &which, UupProgress progress) {
    require(digest_id(metadata), "expected metadata WIM SHA-256");
    auto index = number(which);
    require(index > 0 && index <= INT32_MAX, "invalid WIM index");
    Fd dir(open(cache.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    require(flock(dir.n, LOCK_SH | LOCK_NB) == 0, "UUP cache busy");
    std::map<S, uint64_t> resources;
    std::set<S> cabinets;
    uint64_t other = 0;
    for (const auto &f : u["files"]) {
        auto n = f["name"].asString();
        std::transform(n.begin(), n.end(), n.begin(),
                       [](unsigned char c) { return char(std::tolower(c)); });
        bool cab = n.ends_with(".cab") && !n.ends_with("aggregatedmetadata.cab");
        if (!cab && !n.ends_with(".esd") && !n.ends_with(".wim")) {
            ++other;
            continue;
        }
        auto sha = f["sha256"].asString();
        require(digest_id(sha) && f["size"].isUInt64(), "invalid locked resource");
        auto [it, added] = resources.emplace(sha, f["size"].asUInt64());
        require(it->second == f["size"].asUInt64(), "conflicting resource sizes");
        if (cab)
            cabinets.insert(sha);
    }
    require(resources.count(metadata) && !cabinets.count(metadata),
            "selected metadata is not a WIM/ESD in this lock");
    std::vector<std::unique_ptr<Fd>> held;
    std::vector<int> wims, cabs;
    unsigned missing_wims = 0, missing_cabs = 0;
    auto acquire = [&](const S &sha) {
        int n = openat(dir.n, sha.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (n < 0 && errno == ENOENT) {
            require(sha != metadata, "selected metadata WIM is not cached");
            ++(cabinets.count(sha) ? missing_cabs : missing_wims);
            return;
        }
        auto fd = std::make_unique<Fd>(n);
        require(held.size() < 512, "too many cached resources; select a single edition");
        require(file_size(n, false) == resources.at(sha) && hash_fd(n, resources.at(sha)) == sha,
                "cached resource failed SHA-256 verification");
        (cabinets.count(sha) ? cabs : wims).push_back(n);
        held.push_back(std::move(fd));
        progress("verify_resources", held.size(), resources.size());
    };
    acquire(metadata);
    for (auto &[h, _] : resources)
        if (h != metadata)
            acquire(h);
    UupImage image(wims);
    image.attach_cabinets(index, cabs, progress);
    auto result = image.inspect(index);
    result["uncached_wim_files"] = missing_wims;
    result["uncached_cab_files"] = missing_cabs;
    result["other_package_files"] = Json::UInt64(other);
    result["metadata_sha256"] = metadata;
    return result;
}
// Fail before downloading when the remaining payload alone cannot fit. This is
// a lower bound: allocation granularity, filesystem metadata and other writers
// can still exhaust space during a transfer.
void check_capacity(int dir, const std::map<S, uint64_t> &objects) {
    uint64_t remaining = 0;
    auto object_size = [&](const S &name) -> std::optional<uint64_t> {
        struct stat st{};
        if (fstatat(dir, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) < 0) {
            if (errno == ENOENT)
                return std::nullopt;
            throw std::system_error(errno, std::generic_category(), "stat UUP cache object");
        }
        require(S_ISREG(st.st_mode) && st.st_size >= 0, "invalid UUP cache object");
        return uint64_t(st.st_size);
    };
    for (const auto &[sha, size] : objects) {
        if (auto saved = object_size(sha)) {
            require(*saved == size, "published cache object has wrong length");
            continue;
        }
        auto part = object_size(sha + ".part").value_or(0);
        require(part <= size, "oversized partial object");
        remaining += size - part; // Caller has already checked the sum of all sizes.
    }
    if (!remaining)
        return;
    struct statvfs fs{};
    if (fstatvfs(dir, &fs) != 0)
        throw std::system_error(errno, std::generic_category(), "query UUP cache capacity");
    uint64_t available = 0;
    if (__builtin_mul_overflow(uint64_t(fs.f_bavail), uint64_t(fs.f_frsize), &available))
        available = UINT64_MAX;
    if (remaining > available)
        throw std::system_error(ENOSPC, std::generic_category(),
                                "UUP cache requires at least " + std::to_string(remaining) +
                                    " additional bytes; available " + std::to_string(available));
}
struct Transfer {
    Easy &curl;
    int fd;
    uint64_t offset, size, pos;
    UupProgress progress;
    S range;
    bool begun = false, range_seen = false;
    std::exception_ptr error;
    std::chrono::steady_clock::time_point last{};
    static size_t header(char *p, size_t a, size_t b, void *opaque) noexcept {
        auto &t = *static_cast<Transfer *>(opaque);
        size_t n = a * b;
        try {
            std::string_view s(p, n);
            if (s.starts_with("HTTP/")) {
                t.range.clear();
                t.range_seen = false;
            }
            auto k = s.find(':');
            if (k != s.npos && k == 13 && !strncasecmp(p, "Content-Range", 13)) {
                require(!t.range_seen, "duplicate Content-Range");
                t.range_seen = true;
                s.remove_prefix(k + 1);
                while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
                    s.remove_prefix(1);
                while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' '))
                    s.remove_suffix(1);
                t.range = s;
            }
            return n;
        } catch (...) {
            t.error = std::current_exception();
            return 0;
        }
    }
    static size_t body(char *p, size_t a, size_t b, void *opaque) noexcept {
        auto &t = *static_cast<Transfer *>(opaque);
        size_t n = a * b;
        try {
            auto code = t.curl.status();
            if (code != 200 && code != 206)
                return n;
            if (!t.begun) {
                if (code == 206) {
                    require(t.offset < t.size && t.range == "bytes " + std::to_string(t.offset) + "-" +
                                                                std::to_string(t.size - 1) + "/" +
                                                                std::to_string(t.size),
                            "inconsistent Content-Range");
                    if (t.offset)
                        t.progress("resume_transfer", t.offset, t.size);
                } else {
                    require(!t.range_seen && ftruncate(t.fd, 0) == 0, "cannot restart cache object");
                    t.pos = 0;
                }
                require(lseek(t.fd, t.pos, SEEK_SET) == static_cast<off_t>(t.pos),
                        "cannot seek cache object");
                t.begun = true;
            }
            require(n <= t.size - t.pos, "payload exceeds declared size");
            write_all(t.fd, p, n);
            t.pos += n;
            auto now = std::chrono::steady_clock::now();
            if (now - t.last >= 1s) {
                t.progress("transfer", t.pos, t.size);
                t.last = now;
            }
            return n;
        } catch (...) {
            t.error = std::current_exception();
            return 0;
        }
    }
};
bool download(const J &u, std::span<const S> pending, int dir, Locations &loc, UupProgress progress,
              bool supplied, bool allow_http, bool offline = false, int *verified = nullptr) {
    const auto &key = pending.front();
    auto &file = u["files"][key];
    S digest = file["sha256"].asString();
    require(digest_id(digest), "missing SHA-256");
    require(file["size"].isUInt64() && file["size"].asUInt64() <= (1ULL << 40), "invalid package size");
    auto size = file["size"].asUInt64();
    int cached = openat(dir, digest.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (cached >= 0) {
        Fd f(cached);
        require(file_size(f.n, false) == size && hash_fd(f.n, size) == digest,
                "corrupt published cache object");
        if (verified)
            *verified = std::exchange(f.n, -1);
        return false;
    }
    require(errno == ENOENT, "cannot open cache object");
    if (offline)
        throw UupBuildError("cache_miss",
                            "offline cache missing: " + file["name"].asString() + " (" + digest + ")");
    S part = digest + ".part";
    Fd f(openat(dir, part.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600));
    for (int retry = 0; retry < 4; ++retry) {
        auto offset = file_size(f.n, true);
        require(offset <= size, "oversized partial object");
        if (offset == size) {
            progress("verify_package", 0, size);
            if (hash_fd(f.n, size) != digest) {
                require(ftruncate(f.n, 0) == 0, "cannot discard corrupt partial");
                fail("SHA-256 mismatch; partial discarded");
            }
            require(fsync(f.n) == 0, "cannot sync downloaded object");
            require(renameat2(dir, part.c_str(), dir, digest.c_str(), RENAME_NOREPLACE) == 0 &&
                        fsync(dir) == 0,
                    "cannot publish verified object");
            if (verified)
                *verified = std::exchange(f.n, -1);
            return true;
        }
        if (auto it = loc.find(key);
            it != loc.end() && it->second.expires && it->second.expires <= time(nullptr) + 10)
            loc.erase(it);
        if (!loc.count(key)) {
            require(!supplied, "missing or expired Microsoft link; supply a fresh locations response");
            progress("resolve", 0, 0);
            if (u["provider"] == "uup-v1") {
                std::vector<S> ids{key};
                for (const auto &next : pending.subspan(1)) {
                    if (ids.size() == 32)
                        break;
                    struct stat st{};
                    const auto hash = u["files"][next]["sha256"].asString();
                    if (fstatat(dir, hash.c_str(), &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT)
                        ids.push_back(next);
                }
                loc = uup_api::resolve(u, ids);
            } else
                loc = resolve(u);
        }
        require(loc.count(key), "file digest missing from Microsoft response");
        S next = cdn_url(loc.at(key).url, allow_http);
        bool complete = false;
        for (int redirects = 0; redirects <= 4; ++redirects) {
            Easy c;
            Transfer t{c, f.n, offset, size, offset, progress};
            S range = std::to_string(offset) + "-";
            const bool http = next.starts_with("http://");
            if (http)
                c.set(CURLOPT_PROTOCOLS_STR, "http");
            c.set(CURLOPT_URL, next.c_str());
            c.set(CURLOPT_ACCEPT_ENCODING, "identity");
            c.set(CURLOPT_HTTP_CONTENT_DECODING, 0L);
            if (offset)
                c.set(CURLOPT_RANGE, range.c_str());
            c.set(CURLOPT_HEADERFUNCTION, Transfer::header);
            c.set(CURLOPT_HEADERDATA, &t);
            c.set(CURLOPT_WRITEFUNCTION, Transfer::body);
            c.set(CURLOPT_WRITEDATA, &t);
            auto err = curl_easy_perform(c.h.get());
            if (t.error)
                std::rethrow_exception(t.error);
            if (err == CURLE_PEER_FAILED_VERIFICATION) {
                auto host = cdn_host(next);
                fail("TLS certificate verification failed for " + host + "; package not published");
            }
            auto status = c.status();
            if (err == CURLE_OK && (status == 200 || status == 206) && t.begun && t.pos == size) {
                complete = true;
                break;
            }
            if (err == CURLE_OK && status >= 300 && status < 400) {
                char *redirect = nullptr;
                curl_easy_getinfo(c.h.get(), CURLINFO_REDIRECT_URL, &redirect);
                require(redirect && redirects < 4, "invalid delivery redirect");
                // A redirect cannot opt in on the publisher's behalf or downgrade HTTPS.
                require(http || !std::string_view(redirect).starts_with("http://"),
                        "HTTPS-to-HTTP delivery redirect rejected");
                auto target = cdn_url(redirect, http && allow_http);
                require(!target.starts_with("http://") ||
                            !strcasecmp(cdn_host(target).c_str(), cdn_host(next).c_str()),
                        "cross-host HTTP delivery redirect rejected");
                next = std::move(target);
                continue;
            }
            if (status == 401 || status == 403) {
                loc.clear();
                break;
            }
            if (status == 416 && offset) {
                require(ftruncate(f.n, 0) == 0, "cannot reset partial");
                break;
            }
            if (status == 429 || status == 503) {
                curl_off_t sec = 0;
                curl_easy_getinfo(c.h.get(), CURLINFO_RETRY_AFTER, &sec);
                require(sec <= 30, "delivery rate limited; retry later");
                std::this_thread::sleep_for(std::chrono::seconds(std::max<curl_off_t>(1, sec)));
                break;
            }
            require(err != CURLE_OK || status >= 500 || status == 200 || status == 206,
                    "delivery HTTP " + std::to_string(status));
            if (retry == 3)
                fail("download interrupted: HTTP " + std::to_string(status) + ", " +
                     curl_easy_strerror(err));
            std::this_thread::sleep_for(1s);
            break;
        }
        if (complete) {
            --retry;
            continue;
        }
    }
    fail("delivery retry limit reached; partial retained");
}
J publish_catalog(const J &cat, const fs::path &path) {
    Fd dir(open((path.has_parent_path() ? path.parent_path() : fs::path(".")).c_str(),
                O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    auto bytes = compact(cat);
    require(bytes.size() <= max_xml, "catalog too large");
    auto result = summary(cat);
    publish(dir.n, path.filename(), bytes);
    return result;
}
struct Components {
    J info{Json::objectValue};
    std::map<S, uint64_t> payload;
    bool canonical_payloads = true;
    Components() = default;
    explicit Components(const S &xml) {
        auto d = parse(xml);
        auto root = xmlDocGetRootElement(d.get());
        require(named(root, "CompDB"), "expected a Microsoft CompDB XML");
        Sha hash;
        hash.add(xml.data(), xml.size());
        info["sha256"] = hash.finish();
        for (auto k : {"Name", "BuildArch", "BuildID", "BuildInfo", "OSVersion", "Product", "Type"})
            info[k] = attr(root, k);
        if (auto tags = child(root, "Tags"))
            for (auto t = tags->children; t; t = t->next)
                if (named(t, "Tag")) {
                    auto name = attr(t, "Name");
                    if (!name.empty())
                        info["tags"][name] = attr(t, "Value");
                }
        visit(child(root, "Packages"), "PayloadItem", [&](xmlNode *item) {
            if (attr(item, "PayloadType") != "Canonical")
                canonical_payloads = false;
            auto qty = attr(item, "PayloadSize");
            auto raw = attr(item, "PayloadHash");
            auto sha = digest_id(raw) ? raw : sha256_b64(raw);
            require(!sha.empty() && !qty.empty(), "CompDB payload lacks SHA-256 or size");
            auto n = number(qty);
            auto path = attr(item, "Path");
            std::replace(path.begin(), path.end(), '\\', '/');
            if (path.size() > 12 && !strncasecmp(path.c_str(), "MetadataESD/", 12)) {
                require(!info.isMember("metadata_sha256") || info["metadata_sha256"] == sha,
                        "ambiguous metadata ESD");
                info["metadata_sha256"] = sha;
            }
            auto [it, added] = payload.emplace(sha, n);
            require(it->second == n, "conflicting CompDB payload size");
        });
        require(!payload.empty(), "CompDB has no package payloads");
        info["unique_files"] = Json::UInt64(payload.size());
        info["canonical_payloads"] = canonical_payloads;
    }
};
J cached_variants(Cabinet &aggregate) {
    constexpr std::string_view prefix = "desktoptargetcompdb_", suffix = ".xml.cab";
    std::map<S, std::map<S, S>> available;
    uint64_t expanded = 0;
    for (size_t i = 0; i < aggregate.count(); ++i) {
        S filename = aggregate.name(i), key = filename;
        for (char &c : key)
            if (c >= 'A' && c <= 'Z')
                c += 32;
        if (!key.starts_with(prefix) || !key.ends_with(suffix))
            continue;
        auto fields = key.substr(prefix.size(), key.size() - prefix.size() - suffix.size());
        auto sep = fields.find('_');
        if (sep == S::npos || sep == 0 || fields.find('_', sep + 1) != S::npos ||
            fields.substr(0, sep) == "fod")
            continue;
        auto packed = aggregate.member(filename, 8U << 20);
        Cabinet nested(packed);
        auto raw = nested.member(filename.substr(0, filename.size() - 4), max_xml);
        expanded += raw.size();
        require(expanded <= (128ULL << 20), "CompDB enumeration exceeds memory budget");
        auto d = parse(S(reinterpret_cast<const char *>(raw.data()), raw.size()));
        auto root = xmlDocGetRootElement(d.get());
        auto tags = child(root, "Tags");
        if (!named(root, "CompDB") || attr(root, "Product") != "Desktop" ||
            attr(root, "Type") != "Build" || !tags || attr(tags, "Type") != "Edition")
            continue;
        S lang, edition, kind;
        for (auto tag = tags->children; tag; tag = tag->next)
            if (named(tag, "Tag")) {
                auto name = attr(tag, "Name"), v = attr(tag, "Value");
                if (name == "Language")
                    lang = v;
                else if (name == "Edition")
                    edition = v;
                else if (name == "UpdateType")
                    kind = v;
            }
        if (kind != "Canonical" || strcasecmp((edition + "_" + lang).c_str(), fields.c_str()))
            continue;
        available[lang][edition] = attr(root, "OSVersion");
    }
    J out;
    out["source"] = "aggregated_metadata";
    out["items"] = J(Json::arrayValue);
    for (auto &[lang, editions] : available) {
        J row;
        row["language"]["id"] = lang;
        row["language"]["name"] = lang;
        row["editions"] = J(Json::arrayValue);
        for (auto &[ed, version] : editions) {
            J item;
            item["id"] = ed;
            item["name"] = ed;
            item["base_version"] = version;
            row["editions"].append(item);
        }
        out["items"].append(row);
    }
    return out;
}
S lowercase(S s) {
    for (char &ch : s)
        if (ch >= 'A' && ch <= 'Z')
            ch += 32;
    return s;
}
struct ComposeOptions {
    S cache, output, language, edition, architecture = "arm64", catalog_build;
    bool automatic = false;
    unsigned size_mib = 40960;
    bool offline = false, allow_http = false, base_only = false;
    explicit ComposeOptions(const std::vector<S> &a) {
        const bool listing = a[0] == "variants";
        automatic = !listing && (a.size() == 1 || a[1].starts_with("--"));
        if (!automatic) {
            require(a.size() >= 3, listing ? "expected update revision or catalog lock"
                                           : "expected CATALOG LOCK or build options");
            if (!listing)
                require(digest_id(a[2]), "build takes options directly, or an explicit CATALOG LOCK");
        }
        std::set<S> seen;
        for (size_t i = automatic ? 1 : 3; i < a.size(); ++i) {
            auto k = a[i];
            require(!listing || k == "--offline" || k == "--allow-http" || k == "--cache-dir",
                    "invalid cached variants option");
            require(seen.insert(k).second, "repeated UUP build option: " + k);
            if (k == "--offline")
                offline = true;
            else if (k == "--base-only")
                base_only = true;
            else if (k == "--allow-http")
                allow_http = true;
            else {
                require(i + 1 < a.size(), "missing value for " + k);
                auto v = a[++i];
                if (k == "--architecture" && automatic) {
                    architecture = lowercase(v);
                    require(architecture == "arm64" || architecture == "amd64",
                            "expected --architecture arm64 or amd64");
                } else if (k == "--catalog-build" && automatic) {
                    auto dot = v.find('.');
                    require(v.size() <= 21 && dot != S::npos &&
                                v.find_first_not_of("0123456789.") == S::npos &&
                                number(v.substr(0, dot)) <= UINT32_MAX &&
                                number(v.substr(dot + 1)) <= UINT32_MAX,
                            "expected --catalog-build BUILD.REVISION");
                    catalog_build = v;
                } else if (k == "--cache-dir")
                    cache = v;
                else if (k == "--output")
                    output = v;
                else if (k == "--language")
                    language = lowercase(v);
                else if (k == "--edition")
                    edition = lowercase(v);
                else if (k == "--size-mib") {
                    auto n = number(v);
                    require(n >= 512 && n <= 262144, "invalid virtual capacity");
                    size_mib = n;
                } else
                    fail("unknown UUP build option: " + k);
            }
        }
        require(!cache.empty(), "--cache-dir required");
        if (listing)
            return;
        require(!output.empty(), "--output required");
        for (auto v : {language, edition})
            require(!v.empty() && v.size() <= 96 &&
                        v.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-_") == S::npos,
                    "expected --language and --edition identifiers");
        auto filename = fs::path(output).filename().string();
        require(!filename.empty() && filename != "." && filename != "..", "invalid output filename");
        struct stat st{};
        require(lstat(output.c_str(), &st) < 0 && errno == ENOENT,
                "output already exists or is inaccessible");
    }
};
// Read the existing on-disk revision format; automatic selection merely names the same locked inode.
J cached_revision(int dir, const S &name, S &lock) {
    auto cat = read_catalog("/proc/self/fd/" + std::to_string(dir) + "/" + name);
    auto ids = cat["updates"].getMemberNames();
    require(ids.size() == 1 && digest_id(ids.front()), "invalid cached revision lock");
    lock = ids.front();
    auto u = std::move(cat["updates"][lock]);
    require(u["provider"] == "uup-v1" && u["api"] == uup_api::endpoint() && u["files"].isObject() &&
                fingerprint(u) == lock,
            "cached revision identity mismatch");
    return u;
}
bool cached_file(int dir, const S &name) {
    struct stat st{};
    if (fstatat(dir, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
        require(S_ISREG(st.st_mode), "invalid cached revision");
        return true;
    }
    if (errno != ENOENT)
        throw std::system_error(errno, std::generic_category(), "stat cached revision");
    return false;
}
bool matches_build(const J &u, const ComposeOptions &o) {
    return u["arch_requested"] == o.architecture &&
           (o.catalog_build.empty() || u["build"] == o.catalog_build);
}
J offline_build(int dir, const S &prefix, const ComposeOptions &o, S &lock) {
    J found;
    for (const auto &e : fs::directory_iterator("/proc/self/fd/" + std::to_string(dir))) {
        auto name = e.path().filename().string();
        if (!name.starts_with(prefix) || !name.ends_with(".json") || !cached_file(dir, name))
            continue;
        S candidate_lock;
        auto u = cached_revision(dir, name, candidate_lock);
        require(uuid(u["id"].asString()) &&
                    name == prefix + u["id"].asString() + "-" + u["revision"].asString() + ".json",
                "cached revision filename mismatch");
        if (!matches_build(u, o))
            continue;
        require(found.isNull(),
                "multiple matching cached revisions; specify --catalog-build or use CATALOG LOCK");
        found = std::move(u);
        lock = std::move(candidate_lock);
    }
    if (found.isNull())
        throw UupBuildError("cache_miss", "no matching revision in offline cache");
    return found;
}
J build_uup(const std::vector<S> &args, UupProgress progress) {
    ComposeOptions o(args);
    if (args[0] == "build") {
        auto parent = fs::path(o.output).parent_path();
        Fd target_dir(open(parent.empty() ? "." : parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        Fd probe(openat(target_dir.n, ".", O_RDWR | O_TMPFILE | O_CLOEXEC, 0600));
    }
    if (!fs::is_directory(o.cache)) {
        require(!o.offline, "offline cache directory does not exist");
        fs::create_directories(o.cache);
    }
    Fd dir(open(o.cache.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    require(flock(dir.n, LOCK_EX | LOCK_NB) == 0, "UUP cache busy");
    S lock, pin, key;
    J u;
    if (o.automatic || (args[0] == "variants" && uuid(args[1]))) {
        const S service = fingerprint(uup_api::endpoint());
        const S prefix = "revision-" + service + "-";
        S id, revision, expected_build;
        if (o.automatic) {
            pin = "build-" + service + "-" + o.architecture +
                  (o.catalog_build.empty() ? "" : "-" + o.catalog_build) + ".json";
            if (cached_file(dir.n, pin)) {
                u = cached_revision(dir.n, pin, lock);
                pin.clear();
            } else if (o.offline) {
                u = offline_build(dir.n, prefix, o, lock);
                pin.clear();
            } else {
                progress("select_revision", 0, 0);
                auto row = uup_api::select_build(o.architecture, o.catalog_build);
                id = row["id"].asString();
                revision = row["revision"].asString();
                expected_build = row["build"].asString();
            }
        } else {
            id = args[1];
            revision = args[2];
        }
        if (u.isNull()) {
            auto rev = number(revision);
            require(rev > 0 && rev <= UINT32_MAX && std::to_string(rev) == revision,
                    "invalid update revision");
            key = prefix + id + "-" + revision + ".json";
            if (cached_file(dir.n, key))
                u = cached_revision(dir.n, key, lock);
            else {
                require(!o.offline, "locked revision unavailable in offline cache");
                u = uup_api::plan({"plan", id, revision, key}, progress);
                lock = fingerprint(u);
                J cat;
                cat["schema"] = 1;
                cat["updates"][lock] = u;
                auto serialized = compact(cat);
                require(serialized.size() <= max_xml, "revision too large");
                publish(dir.n, key, serialized);
            }
            require(u["id"] == id && u["revision"] == revision &&
                        (expected_build.empty() || u["build"] == expected_build),
                    "catalog revision identity mismatch");
        }
        require(!o.automatic || matches_build(u, o), "cached revision does not match build selection");
    } else {
        lock = args[2];
        require(digest_id(lock), "expected catalog lock");
        auto cat = read_catalog(args[1]);
        require(cat["updates"].isMember(lock), "unknown update lock");
        u = std::move(cat["updates"][lock]);
    }
    require(u["files"].isObject() && fingerprint(u) == lock, "catalog lock mismatch");
    if (o.allow_http && !o.offline)
        require(u["provider"] == "uup-v1" && u["api"] == uup_api::endpoint() &&
                    u["api"].asString().starts_with("https://"),
                "--allow-http requires a locked HTTPS v1 catalog");
    const J &files = u["files"];
    S aggregate;
    std::map<S, S> keys;
    for (auto &id : files.getMemberNames()) {
        auto &f = files[id];
        auto n = lowercase(f["name"].asString()), h = f["sha256"].asString();
        require(digest_id(h) && f["size"].isUInt64() && f["size"].asUInt64() <= (1ULL << 40),
                "invalid locked package");
        auto [it, added] = keys.emplace(h, id);
        require(added || files[it->second]["size"] == f["size"], "conflicting package sizes");
        if (n == "aggregatedmetadata.cab" || n.ends_with(".aggregatedmetadata.cab")) {
            require(aggregate.empty() || aggregate == id, "ambiguous aggregated metadata");
            aggregate = id;
        }
    }
    Locations locations;
    unsigned fetched = 0, reused = 0;
    auto acquire = [&](std::span<const S> pending) {
        int fd = -1;
        if (download(u, pending, dir.n, locations, progress, false, o.allow_http, o.offline, &fd))
            ++fetched;
        else
            ++reused;
        return std::make_unique<Fd>(fd);
    };
    progress("select_edition", 0, 0);
    Components db;
    if (!aggregate.empty()) {
        auto ag = acquire(std::span<const S>(&aggregate, 1));
        Cabinet container(ag->n);
        if (args[0] == "variants")
            return cached_variants(container);
        S stem = "DesktopTargetCompDB_" + o.edition + "_" + o.language + ".xml";
        auto nested = container.member(stem + ".cab", 8U << 20);
        Cabinet embedded(nested);
        auto xml = embedded.member(stem, max_xml);
        db = Components(S(reinterpret_cast<const char *>(xml.data()), xml.size()));
    } else {
        // A lock produced by 'uup select' can contain a single, complete
        // edition CompDB. Its content digest and file table are covered by the lock.
        require(args[0] == "build" && digest_id(u["parent"].asString()) && u["components"].isObject() &&
                    u["components"].size() == 1,
                "use the full revision (with AggregatedMetadata.cab), or a single canonical-edition "
                "selection");
        auto hash = u["components"].getMemberNames().front();
        db.info = u["components"][hash];
        require(digest_id(hash) && db.info["sha256"] == hash && db.info["unique_files"].isUInt64() &&
                    db.info["unique_files"].asUInt64() == keys.size(),
                "invalid selected CompDB receipt");
        db.canonical_payloads =
            db.info["canonical_payloads"].isBool() && db.info["canonical_payloads"].asBool();
        for (auto &[h, key] : keys)
            db.payload[h] = files[key]["size"].asUInt64();
    }
    auto &info = db.info;
    require(db.canonical_payloads && info["Type"] == "Build" && info["Product"] == "Desktop" &&
                info["tags"]["UpdateType"] == "Canonical" &&
                lowercase(info["tags"]["Edition"].asString()) == o.edition &&
                lowercase(info["tags"]["Language"].asString()) == o.language,
            "not a canonical CompDB for the requested desktop edition");
    auto arch = u["arch_requested"].asString();
    require(arch == "arm64" || arch == "amd64", "only ARM64 and AMD64 UEFI systems are supported");
    auto dbarch = lowercase(info["BuildArch"].asString());
    require(dbarch == arch || (dbarch == "x64" && arch == "amd64"), "CompDB architecture mismatch");
    auto version = info["OSVersion"].asString(), build = u["build"].asString();
    require(version.starts_with("10.0.") && !build.empty(), "missing catalog or base OS version");
    if (version != "10.0." + build && !o.base_only)
        throw UupBuildError("needs_servicing", "catalog build " + build +
                                                   " requires servicing; canonical base is " + version +
                                                   ". Use --base-only to build that exact OS version.");
    const auto metadata = info["metadata_sha256"].asString();
    require(digest_id(metadata) && db.payload.count(metadata),
            "canonical edition does not specify a metadata ESD");
    require(db.payload.size() <= 512, "canonical edition exceeds the open resource limit");
    std::vector<S> objects;
    uint64_t bytes = 0;
    for (auto &[h, size] : db.payload) {
        require(keys.count(h), "canonical payload missing from locked revision: " + h);
        const auto &f = files[keys.at(h)];
        require(f["size"].asUInt64() == size && size <= UINT64_MAX - bytes,
                "invalid canonical payload length");
        auto name = lowercase(f["name"].asString());
        require(name.ends_with(".esd") || name.ends_with(".wim") || name.ends_with(".cab"),
                "unsupported canonical package: " + name);
        require(h != metadata || name.ends_with(".esd") || name.ends_with(".wim"),
                "invalid metadata WIM/ESD");
        bytes += size;
        objects.push_back(keys.at(h));
    }
    std::sort(objects.begin(), objects.end());
    progress("plan_download", 0, bytes);
    check_capacity(dir.n, db.payload);
    if (!pin.empty()) {
        if (linkat(dir.n, key.c_str(), dir.n, pin.c_str(), 0) < 0 || fsync(dir.n) < 0)
            throw std::system_error(errno, std::generic_category(), "pin automatic UUP selection");
    }
    std::vector<std::unique_ptr<Fd>> hold;
    std::vector<int> wims, cabs;
    int primary = -1;
    for (size_t i = 0; i < objects.size(); ++i) {
        auto &f = files[objects[i]];
        auto name = lowercase(f["name"].asString());
        auto fd = acquire(std::span<const S>(objects).subspan(i));
        auto n = fd->n;
        if (f["sha256"] == metadata)
            primary = n;
        else if (name.ends_with(".esd") || name.ends_with(".wim"))
            wims.push_back(n);
        else if (name.ends_with(".cab"))
            cabs.push_back(n);
        else
            fail("unsupported canonical package: " + f["name"].asString());
        hold.push_back(std::move(fd));
        progress("verified_files", i + 1, objects.size());
    }
    require(primary >= 0, "metadata ESD unavailable");
    // Published objects are immutable to our cache writers. Held fds keep this
    // build on the verified inodes while other workers start new downloads.
    require(flock(dir.n, LOCK_UN) == 0, "cannot release UUP cache lock");
    wims.insert(wims.begin(), primary);
    progress("preflight_image", 0, 0);
    UupImage image(wims);
    auto index = image.select(arch, o.edition, o.language, version);
    image.attach_cabinets(index, cabs, progress);
    auto report = image.inspect(index);
    if (!report["wim_resources_complete"].asBool())
        throw UupBuildError("missing_wim_resource",
                            "missing Windows WIM resource: " +
                                report["first_missing_wim_blob_sha1"].asString());
    require(report["missing_boot_paths"].empty(), "incomplete Windows UEFI boot resources");
    report.removeMember("deployable");
    report.removeMember("deployment_status");
    report["catalog_lock"] = lock;
    report["compdb_sha256"] = info["sha256"];
    report["catalog_build"] = build;
    report["image_version"] = version;
    report["servicing_applied"] = false;
    report["scope"] = "canonical_base";
    report["selected_files"] = Json::UInt64(objects.size());
    report["selected_bytes"] = Json::UInt64(bytes);
    report["metadata_sha256"] = metadata;
    report["catalog_id"] = u["id"];
    report["catalog_revision"] = u["revision"];
    report["downloaded_objects"] = fetched;
    report["reused_objects"] = reused;
    report["intermediate_images"] = 0;
    return write_uup_disk(image.handle(), index, o.output, o.size_mib, std::move(report));
}
} // namespace
Json::Value run_uup(const std::vector<std::string> &args, UupProgress progress) {
    auto a = args;
    require(!a.empty(), "missing UUP command");
    if (a[0] == "build" || (a[0] == "variants" && a.size() > 3))
        return build_uup(a, progress);
    if (a[0] == "updates" || a[0] == "variants" || a[0] == "packages")
        return uup_api::browse(a);
    if (a[0] == "plan") {
        auto u = uup_api::plan(a, progress);
        J cat;
        cat["schema"] = 1;
        auto lock = fingerprint(u);
        cat["updates"][lock] = std::move(u);
        return publish_catalog(cat, a[3]);
    }
    if ((a[0] == "scan" && a.size() == 4) || (a[0] == "import-sync" && a.size() == 5)) {
        profile(a[1], a[2]);
        J cat;
        if (a[0] == "scan") {
            progress("sync_updates", 0, 0);
            cat = scan(a[1], a[2]);
        } else {
            auto d = parse(read_small(a[3]));
            auto r = result(d, "SyncUpdates");
            require(r, "not a Microsoft SyncUpdates response");
            require(value(child(r, "Truncated")) != "true", "truncated sync response");
            cat = catalog(r, a[1], a[2]);
        }
        return publish_catalog(cat, a.back());
    }
    if (a[0] == "compdb" && a.size() == 2)
        return Components(read_small(a[1])).info;
    bool supplied = a[0] == "fetch-resolved";
    bool allow_http = false;
    if (a[0] == "fetch") {
        auto flag = std::find(a.begin() + 1, a.end(), "--allow-http");
        if (flag != a.end()) {
            require(std::find(flag + 1, a.end(), "--allow-http") == a.end(), "duplicate --allow-http");
            a.erase(flag);
            allow_http = true;
        }
    }
    require((supplied && (a.size() == 5 || a.size() == 6)) ||
                (a[0] == "select" && a.size() >= 5 && a.size() <= 68) ||
                (a[0] == "list" && a.size() == 2) || (a[0] == "files" && a.size() == 3) ||
                (a[0] == "check-image" && a.size() == 6) ||
                (a[0] == "fetch" && (a.size() == 4 || a.size() == 5)),
            "invalid UUP arguments");
    auto cat = read_catalog(a[1]);
    if (a[0] == "list")
        return summary(cat);
    require(digest_id(a[2]) && cat["updates"].isMember(a[2]), "unknown update lock");
    const auto &u = cat["updates"][a[2]];
    require(fingerprint(u) == a[2] && u["files"].isObject(), "catalog lock mismatch");
    if (a[0] == "check-image")
        return check_image(u, a[3], a[4], a[5], progress);
    if (a[0] == "select") {
        J subset = u;
        subset.removeMember("files");
        subset["parent"] = a[2];
        std::map<S, std::vector<S>> by_hash;
        for (auto &key : u["files"].getMemberNames())
            by_hash[u["files"][key]["sha256"].asString()].push_back(key);
        for (size_t i = 4; i < a.size(); ++i) {
            Components db(read_small(a[i]));
            auto arch = db.info["BuildArch"].asString();
            require(arch.empty() || arch == u["arch_requested"].asString() ||
                        (arch == "x64" && u["arch_requested"] == "amd64"),
                    "CompDB architecture mismatch");
            subset["components"][db.info["sha256"].asString()] = db.info;
            for (auto &[sha, bytes] : db.payload) {
                auto it = by_hash.find(sha);
                require(it != by_hash.end(), "CompDB payload absent from update: " + sha);
                for (auto &key : it->second) {
                    const auto &f = u["files"][key];
                    require(f["size"].isUInt64() && f["size"].asUInt64() == bytes,
                            "CompDB and FE3 disagree on payload size");
                    subset["files"][key] = f;
                }
            }
        }
        J narrowed;
        narrowed["schema"] = 1;
        auto lock = fingerprint(subset);
        narrowed["updates"][lock] = std::move(subset);
        return publish_catalog(narrowed, a[3]);
    }
    if (a[0] == "files")
        return u;
    if (allow_http)
        require(u["provider"] == "uup-v1" && u["api"] == uup_api::endpoint() &&
                    u["api"].asString().starts_with("https://"),
                "--allow-http requires a locked catalog from the configured HTTPS v1 API");
    bool single = a.size() == (supplied ? 6u : 5u);
    const S &last = a.back();
    require(!single || digest_id(last), "expected package SHA-256");
    Fd dir(open(a[3].c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    require(flock(dir.n, LOCK_EX | LOCK_NB) == 0, "UUP cache busy");
    std::map<S, uint64_t> selected;
    std::vector<S> keys;
    uint64_t total = 0;
    for (auto &key : u["files"].getMemberNames()) {
        const auto &f = u["files"][key];
        auto sha = f["sha256"].asString();
        if (single && sha != last)
            continue;
        require(digest_id(sha) && f["size"].isUInt64(),
                "update includes a file without a strong digest or size");
        auto n = f["size"].asUInt64();
        require(n <= (1ULL << 40), "invalid package size");
        auto [it, inserted] = selected.emplace(sha, n);
        require(it->second == n, "conflicting lengths for one SHA-256");
        if (!inserted)
            continue;
        require(n <= UINT64_MAX - total, "size overflow");
        total += n;
        keys.push_back(key);
    }
    require(!keys.empty(), "no matching package");
    check_capacity(dir.n, selected);
    Locations locations;
    if (supplied) {
        require(u["provider"] != "uup-v1", "v1 manifests use the configured catalog service for links");
        locations = read_locations(parse(read_small(a[4])), u);
    }
    unsigned fetched = 0, verified = 0;
    for (size_t i = 0; i < keys.size(); ++i) {
        fetched += download(u, std::span<const S>(keys).subspan(i), dir.n, locations, progress, supplied,
                            allow_http);
        progress("verified_files", ++verified, keys.size());
    }
    if (!single) {
        auto name = a[2] + ".json";
        auto data = compact(u);
        try {
            publish(dir.n, name, data);
        } catch (const std::system_error &e) {
            if (e.code().value() != EEXIST)
                throw;
            require(read_small("/proc/self/fd/" + std::to_string(dir.n) + "/" + name) == data,
                    "conflicting offline manifest");
        }
    }
    J r;
    r["lock"] = a[2];
    r["complete"] = !single;
    r["verified_files"] = verified;
    r["downloaded_files"] = fetched;
    r["bytes"] = Json::UInt64(total);
    r["deployable"] = false;
    return r;
}

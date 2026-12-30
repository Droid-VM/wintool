#include "uup.hpp"
#include "user_error.hpp"
#include "partition_nodes.hpp"
#include "cabinet.hpp"
#include "psf.hpp"
#include "cbs.hpp"
#include "cbs_install.hpp"
#include "component.hpp"
#include "pe_version.hpp"
#include "catalog.hpp"
#include "file_security.hpp"
#include "disk.hpp"
#include "disk_rollback.hpp"
#include "volumes.h"
#include "driver_store.hpp"
#include "driver_inf.hpp"
#include "servicing_disk.hpp"
#include "tweaks.hpp"
#include "sipolicy.hpp"
#include "boot_diag.hpp"
#include "wmi_baseline.hpp"
#include "task_registration.hpp"
#include "registry_txn.hpp"
#include "stack_install.hpp"
#include "update_metadata.hpp"
#include "delta.hpp"
#include "uup_api.hpp"
#include "uup_http.hpp"
#include "uup_image.hpp"
#include "wu_ca.hpp"
#include "inf.hpp"
#include "registry_action.hpp"
#include "catdb.hpp"
#include "csi_mark.hpp"
#include "zip.hpp"
#include "appx_package.hpp"
#include "uup_apps.hpp"
#include "uup_progress.hpp"
#include "mem_budget.hpp"
#include "appx_provision.hpp"
#include "update_catalog.hpp"
#include "windows_guid.hpp"
#include <malloc.h>
#include <sys/mman.h>
#include <dirent.h>
#include <curl/curl.h>
#include <libxml/parser.h>
#include <libxml/xmlreader.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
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
#include <future>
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
#include <mutex>
#include <atomic>
#include <unordered_map>
#include <utility>
#include <unistd.h>
#include <fstream>

static UupProgressJson g_uup_progress_json = nullptr;
void set_uup_progress_json(UupProgressJson fn) { g_uup_progress_json = fn; }
static Json::Value retire_superseded_content(ServicingDisk &disk, RegistryTransaction &registry,
                                             std::span<const uint8_t> dictionary,
                                             std::vector<std::string> &migration);
std::vector<uint8_t> installed_manifest_dictionary(ServicingDisk &disk);

namespace {
using J = Json::Value;
using S = std::string;
// Hand freed heap back to the system between large packages. malloc_trim is
// glibc's; Android's Bionic returns freed memory on its own.
void trim_heap() {
#ifdef __GLIBC__
    malloc_trim(0);
#endif
}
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
    // A file the user named: a failure says which one and why.
    Fd(const S &path, int flags) : n(open(path.c_str(), flags)) {
        check_open(n, path, (flags & O_ACCMODE) != O_RDONLY);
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
S bytes_sha256(std::span<const uint8_t> bytes) {
    Sha hash;
    hash.add(bytes.data(), bytes.size());
    return hash.finish();
}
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
void publish(int dir, const S &name, std::string_view bytes) {
    S tmp_name;
    int raw_fd = -1;
#ifndef __ANDROID__
    raw_fd = openat(dir, ".", O_TMPFILE | O_WRONLY | O_CLOEXEC, 0600);
#endif
    if (raw_fd < 0) {
        static std::atomic<uint64_t> seq{0};
        for (unsigned attempt = 0; attempt < 64 && raw_fd < 0; ++attempt) {
            S cand = ".wintool-uup-" + std::to_string(getpid()) + "-" + std::to_string(++seq) + ".tmp";
            int cfd = openat(dir, cand.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
            if (cfd >= 0) {
                raw_fd = cfd;
                tmp_name = std::move(cand);
                break;
            }
            if (errno != EEXIST)
                break;
        }
        if (raw_fd < 0)
            throw std::system_error(errno, std::generic_category(), "create temporary UUP file");
    }
    struct TmpGuard {
        int dir;
        S *tmp;
        ~TmpGuard() {
            if (tmp && !tmp->empty())
                unlinkat(dir, tmp->c_str(), 0);
        }
    } guard{dir, &tmp_name};
    Fd fd(raw_fd);
    write_all(fd.n, bytes.data(), bytes.size());
    require(fsync(fd.n) == 0, "cannot sync UUP file");
    if (!tmp_name.empty()) {
        struct stat st{};
        if (fstatat(dir, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0)
            throw std::system_error(EEXIST, std::generic_category(), "publish UUP file");
        if (renameat(dir, tmp_name.c_str(), dir, name.c_str()) < 0)
            throw std::system_error(errno, std::generic_category(), "publish UUP file");
        tmp_name.clear();
    } else {
        auto src = "/proc/self/fd/" + std::to_string(fd.n);
        if (linkat(AT_FDCWD, src.c_str(), dir, name.c_str(), AT_SYMLINK_FOLLOW) < 0)
            throw std::system_error(errno, std::generic_category(), "publish UUP file");
    }
    if (fsync(dir) < 0 && errno != EINVAL && errno != EROFS)
        throw std::system_error(errno, std::generic_category(), "cannot sync UUP directory");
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
    c.pin_roots(&root);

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
    if (e != CURLE_OK)
        uup_http::network_unreachable(url, e, " (" + op + ")");
    if (c.status() != 200) {
        S fault, hint;
        if (!reply.empty() && reply.front() == '<') {
            try {
                auto xml = parse(reply);
                auto node = child(child(xmlDocGetRootElement(xml.get()), "Body"), "Fault");
                auto subcode = value(child(child(child(node, "Code"), "Subcode"), "Value"));
                if (subcode == "InvalidSecurity" || subcode.ends_with(":InvalidSecurity"))
                    fault = "InvalidSecurity", hint = "; check the system clock and WINTOOL_WU_DEVICE_TICKET_FILE";
                visit(node, "ErrorCode", [&](xmlNode *n) {
                    auto code = value(n);
                    if (!code.empty() && code.size() <= 64 &&
                        code.find_first_not_of(
                            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.") ==
                            code.npos)
                        fault = code, hint.clear();
                });
            } catch (const std::runtime_error &) {
            }
        }
        uup_http::service_failed(url, c.status(), fault, " to " + op + hint);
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
// One build or download at a time fills a cache directory.
void lock_cache(int dir, const S &path, int how) {
    if (!flock(dir, how | LOCK_NB))
        return;
    if (errno != EWOULDBLOCK)
        throw std::system_error(errno, std::generic_category(), "lock the UUP cache " + path);
    throw UserError("cache_busy", "another build or download is using the UUP cache " + path, {{"path", path}});
}
// Never hand wimlib an unchecked cache pathname; hold the verified descriptors for the whole inspection.
J check_image(const J &u, const S &cache, const S &metadata, const S &which, UupProgress progress) {
    require(digest_id(metadata), "expected metadata WIM SHA-256");
    auto index = number(which);
    require(index > 0 && index <= INT32_MAX, "invalid WIM index");
    Fd dir(open(cache.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    lock_cache(dir.n, cache, LOCK_SH);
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
        throw UserError("disk_full",
                        "UUP cache requires at least " + std::to_string(remaining) + " additional bytes; available " +
                            std::to_string(available) + ": " + strerror(ENOSPC),
                        {{"required", remaining}, {"available", available}});
}
static void emit_progress_json(const J &v, UupProgress fallback) {
    stop_if_asked(); // no file is half written here
    if (g_uup_progress_json) {
        g_uup_progress_json(v);
    } else if (fallback) {
        fallback(v["phase"].asCString(),
                 v.isMember("done") ? v["done"].asUInt64() : 0,
                 v.isMember("total") ? v["total"].asUInt64() : 0);
    }
}
static S file_basename(const S &raw) {
    auto pos = raw.find_last_of("/\\");
    return pos == S::npos ? raw : raw.substr(pos + 1);
}
// The addresses of the files after the next few, asked for while those still download.
struct LinksAhead {
    static constexpr unsigned enough = 8; // files whose address is known and valid: no need to ask yet
    std::atomic<bool> stop{false};
    std::atomic<unsigned> attempt{1};
    std::future<uup_api::Locations> links;
    LinksAhead(const J &u, std::vector<S> ids) {
        J part; // of the revision, only what the request takes
        for (auto k : {"api", "id", "revision"})
            part[k] = u[k];
        for (const auto &id : ids)
            part["files"][id] = J(Json::objectValue);
        links = std::async(std::launch::async, [this, part = std::move(part), ids = std::move(ids)] {
            return uup_api::resolve(part, ids, [this](unsigned, unsigned n) {
                attempt = n;
                return !stop;
            });
        });
    }
    ~LinksAhead() {
        stop = true;
        if (links.valid())
            links.wait();
    }
};
struct DownloadBatch {
    std::unique_ptr<LinksAhead> ahead;
    bool ask_ahead = true; // not after it failed, until asking has worked again
    uint64_t cached_files = 0;
    uint64_t cached_bytes = 0;
    uint64_t download_files = 0;
    uint64_t download_bytes = 0;
    uint64_t total_files = 0;
    uint64_t total_bytes = 0;
    uint64_t completed_download_bytes = 0;
    uint64_t max_reported_done = 0;
    uint64_t current_index = 0;
};
static DownloadBatch prepare_download_batch(const J &files, int dir,
                                            std::span<const S> ordered_keys,
                                            UupProgress progress) {
    DownloadBatch batch;
    std::set<S> seen_sha;
    for (const auto &k : ordered_keys) {
        const auto &f = files[k];
        const S sha = f["sha256"].asString();
        if (!seen_sha.insert(sha).second)
            continue;
        const uint64_t sz = f["size"].asUInt64();
        batch.total_files += 1;
        batch.total_bytes += sz;
        struct stat st{};
        if (fstatat(dir, sha.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISREG(st.st_mode) && static_cast<uint64_t>(st.st_size) == sz) {
            batch.cached_files += 1;
            batch.cached_bytes += sz;
        } else {
            batch.download_files += 1;
            batch.download_bytes += sz;
        }
    }
    J ev(Json::objectValue);
    ev["phase"] = "plan_download";
    ev["done"] = Json::UInt64(0);
    ev["total"] = Json::UInt64(batch.download_bytes);
    ev["cached_files"] = Json::UInt64(batch.cached_files);
    ev["cached_bytes"] = Json::UInt64(batch.cached_bytes);
    ev["download_files"] = Json::UInt64(batch.download_files);
    ev["download_bytes"] = Json::UInt64(batch.download_bytes);
    ev["total_files"] = Json::UInt64(batch.total_files);
    ev["total_bytes"] = Json::UInt64(batch.total_bytes);
    emit_progress_json(ev, progress);
    return batch;
}
struct Transfer {
    Easy &curl;
    int fd;
    uint64_t offset, size, pos;
    std::function<void(const char *, uint64_t, uint64_t)> emit;
    S range;
    bool begun = false, range_seen = false;
    std::exception_ptr error;
    std::chrono::steady_clock::time_point last{};
    std::chrono::steady_clock::time_point win_start{};
    uint64_t win_bytes = 0;
    double ewma_bps = 0.0;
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
            auto now = std::chrono::steady_clock::now();
            if (!t.begun) {
                if (code == 206) {
                    require(t.offset < t.size && t.range == "bytes " + std::to_string(t.offset) + "-" +
                                                                std::to_string(t.size - 1) + "/" +
                                                                std::to_string(t.size),
                            "inconsistent Content-Range");
                    if (t.offset)
                        t.emit("resume_transfer", t.offset, 0);
                } else {
                    require(!t.range_seen && ftruncate(t.fd, 0) == 0, "cannot restart cache object");
                    t.pos = 0;
                }
                require(lseek(t.fd, t.pos, SEEK_SET) == static_cast<off_t>(t.pos),
                        "cannot seek cache object");
                t.begun = true;
                t.win_start = now;
                t.last = now;
                t.win_bytes = 0;
            }
            require(n <= t.size - t.pos, "payload exceeds declared size");
            write_all(t.fd, p, n);
            t.pos += n;
            t.win_bytes += n;
            if (now - t.last >= 250ms || t.pos == t.size) {
                double dt = std::chrono::duration<double>(now - t.win_start).count();
                if (dt >= 0.05 && t.win_bytes > 0) {
                    double inst = static_cast<double>(t.win_bytes) / dt;
                    t.ewma_bps = (t.ewma_bps <= 0.0) ? inst : (0.65 * t.ewma_bps + 0.35 * inst);
                    t.win_start = now;
                    t.win_bytes = 0;
                }
                t.emit("transfer", t.pos, static_cast<uint64_t>(t.ewma_bps));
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
              bool supplied, bool allow_http, bool offline = false, int *verified = nullptr,
              DownloadBatch *batch = nullptr) {
    const auto &key = pending.front();
    auto &file = u["files"][key];
    S digest = file["sha256"].asString();
    require(digest_id(digest), "missing SHA-256");
    require(file["size"].isUInt64() && file["size"].asUInt64() <= (1ULL << 40), "invalid package size");
    auto size = file["size"].asUInt64();
    const S display_name = file_basename(file["name"].asString());
    auto download_failed = [&](long status, const S &why) {
        throw UserError("download_failed", "cannot download " + display_name + ": " + why,
                        {{"file", display_name}, {"status", status}});
    };
    int cached = openat(dir, digest.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (cached >= 0) {
        Fd f(cached);
        if (file_size(f.n, false) != size || hash_fd(f.n, size) != digest)
            download_failed(0, "its copy in the cache is damaged; delete " + digest + " there and try again");
        if (verified)
            *verified = std::exchange(f.n, -1);
        return false;
    }
    require(errno == ENOENT, "cannot open cache object");
    if (offline)
        throw UupBuildError("cache_miss",
                            "offline cache missing: " + file["name"].asString() + " (" + digest + ")");
    if (batch)
        batch->current_index += 1;
    const uint64_t file_idx = batch ? batch->current_index : 1;
    const uint64_t file_cnt = batch ? std::max(batch->download_files, file_idx) : 1;
    const uint64_t batch_base = batch ? batch->completed_download_bytes : 0;
    const uint64_t batch_total = batch ? std::max(batch->download_bytes, batch_base + size) : size;
    unsigned waited = 0, attempt = 0; // of the request for addresses
    auto emit_file_progress = [&](const char *ph, uint64_t file_pos, uint64_t speed_bps) {
        uint64_t overall_done = std::min(batch_total, batch_base + file_pos);
        if (batch) {
            if (overall_done < batch->max_reported_done)
                overall_done = batch->max_reported_done;
            else
                batch->max_reported_done = overall_done;
        }
        J ev(Json::objectValue);
        ev["phase"] = ph;
        ev["done"] = Json::UInt64(overall_done);
        ev["total"] = Json::UInt64(batch_total);
        ev["file"] = display_name;
        ev["file_done"] = Json::UInt64(file_pos);
        ev["file_total"] = Json::UInt64(size);
        ev["file_index"] = Json::UInt64(file_idx);
        ev["file_count"] = Json::UInt64(file_cnt);
        ev["speed_bps"] = Json::UInt64(speed_bps);
        if (attempt) {
            ev["waited_seconds"] = waited;
            ev["attempt"] = attempt;
        }
        if (batch) {
            ev["cached_files"] = Json::UInt64(batch->cached_files);
            ev["cached_bytes"] = Json::UInt64(batch->cached_bytes);
            ev["download_files"] = Json::UInt64(batch->download_files);
            ev["download_bytes"] = Json::UInt64(batch->download_bytes);
        }
        emit_progress_json(ev, progress);
    };
    const bool v1 = u["provider"] == "uup-v1";
    auto known = [&](const S &id) {
        auto it = loc.find(id);
        return it != loc.end() && (!it->second.expires || it->second.expires > time(nullptr) + 10);
    };
    auto missing = [&](const S &id) {
        struct stat st{};
        return fstatat(dir, u["files"][id]["sha256"].asCString(), &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
    };
    // Takes over what was asked for ahead. A failure there counts for nothing: the
    // address is then asked for when it is needed, and that says what is wrong.
    auto take_ahead = [&] {
        auto next = std::exchange(batch->ahead, nullptr);
        try {
            for (auto &[id, link] : next->links.get())
                loc.insert_or_assign(id, std::move(link));
        } catch (const std::exception &) {
            batch->ask_ahead = false;
        }
    };
    auto look_ahead = [&] {
        if (!v1 || supplied || !batch)
            return;
        if (batch->ahead && batch->ahead->links.wait_for(0s) == std::future_status::ready)
            take_ahead();
        if (batch->ahead || !batch->ask_ahead)
            return;
        unsigned have = 0;
        std::vector<S> ids;
        for (const auto &next : pending.subspan(1)) {
            if (known(next)) {
                if (++have >= LinksAhead::enough)
                    return;
            } else if (missing(next)) {
                ids.push_back(next);
                if (ids.size() == 128)
                    break;
            }
        }
        if (!ids.empty())
            batch->ahead = std::make_unique<LinksAhead>(u, std::move(ids));
    };
    S part = digest + ".part";
    Fd f(openat(dir, part.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600));
    long last_status = 0;
    for (int retry = 0; retry < 4; ++retry) {
        auto offset = file_size(f.n, true);
        require(offset <= size, "oversized partial object");
        if (offset == size) {
            emit_file_progress("verify_package", size, 0);
            if (hash_fd(f.n, size) != digest) {
                require(ftruncate(f.n, 0) == 0, "cannot discard corrupt partial");
                download_failed(last_status, "what arrived is damaged (SHA-256 mismatch) and was discarded; try again");
            }
            require(fsync(f.n) == 0, "cannot sync downloaded object");
            require(renameat2(dir, part.c_str(), dir, digest.c_str(), RENAME_NOREPLACE) == 0 &&
                        fsync(dir) == 0,
                    "cannot publish verified object");
            if (batch)
                batch->completed_download_bytes += size;
            if (verified)
                *verified = std::exchange(f.n, -1);
            return true;
        }
        if (auto it = loc.find(key);
            it != loc.end() && it->second.expires && it->second.expires <= time(nullptr) + 10)
            loc.erase(it);
        if (!loc.count(key)) {
            require(!supplied, "missing or expired Microsoft link; supply a fresh locations response");
            waited = 0;
            attempt = 1;
            emit_file_progress("resolve", offset, 0);
            if (v1) {
                if (batch && batch->ahead) {
                    while (batch->ahead->links.wait_for(1s) != std::future_status::ready) {
                        ++waited;
                        attempt = batch->ahead->attempt;
                        emit_file_progress("resolve", offset, 0);
                    }
                    take_ahead();
                }
                if (!known(key)) {
                    std::vector<S> ids{key};
                    for (const auto &next : pending.subspan(1)) {
                        if (ids.size() == 128)
                            break;
                        if (missing(next))
                            ids.push_back(next);
                    }
                    loc = uup_api::resolve(u, ids, [&](unsigned seconds, unsigned n) {
                        waited = seconds;
                        attempt = n;
                        emit_file_progress("resolve", offset, 0);
                        return true;
                    });
                    if (batch)
                        batch->ask_ahead = true;
                }
            } else
                loc = resolve(u);
            attempt = 0;
        }
        look_ahead();
        require(loc.count(key), "file digest missing from Microsoft response");
        S next = cdn_url(loc.at(key).url, allow_http);
        emit_file_progress("transfer", offset, 0);
        bool complete = false;
        for (int redirects = 0; redirects <= 4; ++redirects) {
            Easy c;
            Transfer t{c, f.n, offset, size, offset, emit_file_progress};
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
            if (err == CURLE_PEER_FAILED_VERIFICATION)
                uup_http::network_unreachable(next, err, " (downloading " + display_name + ")");
            auto status = last_status = c.status();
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
                if (sec > 30)
                    uup_http::service_busy(next, status, uint64_t(sec));
                std::this_thread::sleep_for(std::chrono::seconds(std::max<curl_off_t>(1, sec)));
                break;
            }
            if (err == CURLE_OK && status < 500 && status != 200 && status != 206)
                download_failed(status, cdn_host(next) + " answered HTTP " + std::to_string(status));
            if (retry == 3) {
                if (err != CURLE_OK)
                    uup_http::network_unreachable(next, err, " (downloading " + display_name + "; what arrived is kept)");
                download_failed(status, cdn_host(next) + " answered HTTP " + std::to_string(status) + " or sent only a part");
            }
            std::this_thread::sleep_for(1s);
            break;
        }
        if (complete) {
            --retry;
            continue;
        }
    }
    download_failed(last_status, "four attempts failed, the last with HTTP " + std::to_string(last_status) +
                                     "; what arrived is kept");
    return false; // not reached
}
// A delivered file of which only some ranges are wanted: they go to their places in a
// sparse temporary file. The SHA-256 of the whole cannot be checked.
class RemoteRanges {
    S name = (fs::temp_directory_path() / "wintool-image-XXXXXX").string();
    S url;
    uint64_t begin, size; // of what is wanted, within the delivered file
    bool allow_http;
    struct Body {
        int fd;
        uint64_t at, left;
    };
    static size_t body(char *data, size_t one, size_t n, void *to) noexcept {
        auto &b = *static_cast<Body *>(to);
        const size_t bytes = one * n;
        if (bytes > b.left || pwrite(b.fd, data, bytes, off_t(b.at)) != ssize_t(bytes))
            return 0;
        b.at += bytes, b.left -= bytes;
        return bytes;
    }

  public:
    Fd file;
    RemoteRanges(S from, uint64_t start, uint64_t bytes, bool http)
        : url(cdn_url(std::move(from), http)), begin(start), size(bytes), allow_http(http),
          file(mkostemp(name.data(), O_CLOEXEC)) {
        if (ftruncate(file.n, off_t(size)) != 0) {
            forget_name();
            throw std::runtime_error("cannot prepare a temporary file");
        }
    }
    ~RemoteRanges() {
        forget_name();
    }
    // wimlib opens the file by its name; nothing needs it after that.
    void forget_name() {
        if (!name.empty())
            unlink(name.c_str());
        name.clear();
    }
    std::vector<uint8_t> read(uint64_t offset, size_t n) const {
        std::vector<uint8_t> out(n);
        require(pread(file.n, out.data(), n, off_t(offset)) == ssize_t(n), "cannot read a temporary file");
        return out;
    }
    void fetch(uint64_t offset, uint64_t length) {
        require(length && offset <= size && length <= size - offset, "a part of the image lies outside its file");
        const S range = std::to_string(begin + offset) + "-" + std::to_string(begin + offset + length - 1);
        for (int tries = 0, redirects = 0;;) {
            Easy c;
            Body b{file.n, offset, length};
            const bool http = url.starts_with("http://");
            if (http)
                c.set(CURLOPT_PROTOCOLS_STR, "http");
            c.set(CURLOPT_URL, url.c_str());
            c.set(CURLOPT_RANGE, range.c_str());
            c.set(CURLOPT_ACCEPT_ENCODING, "identity");
            c.set(CURLOPT_HTTP_CONTENT_DECODING, 0L);
            c.set(CURLOPT_WRITEFUNCTION, body);
            c.set(CURLOPT_WRITEDATA, &b);
            const auto err = curl_easy_perform(c.h.get());
            const auto status = c.status();
            if (err == CURLE_OK && status == 206 && !b.left)
                return;
            if (err == CURLE_OK && status >= 300 && status < 400) {
                char *to = nullptr;
                curl_easy_getinfo(c.h.get(), CURLINFO_REDIRECT_URL, &to);
                require(to && ++redirects <= 4, "invalid delivery redirect");
                require(http || !std::string_view(to).starts_with("http://"),
                        "HTTPS-to-HTTP delivery redirect rejected");
                url = cdn_url(to, http && allow_http);
                continue;
            }
            // Another status, or a server that sent the whole file instead of the range.
            if (++tries == 3) {
                if (err != CURLE_OK && status != 200)
                    uup_http::network_unreachable(url, err);
                uup_http::service_failed(url, status);
            }
            std::this_thread::sleep_for(std::chrono::seconds(tries));
        }
    }
};
S lowercase(S s);
// A WIM of which only the tables and the wanted members are fetched. wimlib checks
// each member against the SHA-1 in the tables.
class RemoteImage {
    RemoteRanges remote;
    S name;
    std::function<void(uint64_t)> report;
    std::unique_ptr<UupImage> image;
    struct Where {
        unsigned wanted = 0, seen = 0;
        uint64_t offset = 0, length = 0;
        void take(const wimlib_resource_entry &r) {
            offset = r.packed ? r.raw_resource_offset_in_wim : r.offset;
            length = r.packed ? r.raw_resource_compressed_size : r.compressed_size;
        }
    };
    static uint64_t le(const std::vector<uint8_t> &b, size_t at, size_t bytes) {
        uint64_t v = 0;
        while (bytes--)
            v = v << 8 | b[at + bytes];
        return v;
    }
    Where locate(unsigned index, const S &path) const {
        Where w;
        require(!wimlib_iterate_dir_tree(
                    image->handle(), int(index), path.c_str(), WIMLIB_ITERATE_DIR_TREE_FLAG_RESOURCES_NEEDED,
                    +[](const wimlib_dir_entry *e, void *to) {
                        if (!e->streams[0].resource.is_missing)
                            static_cast<Where *>(to)->take(e->streams[0].resource);
                        return 0;
                    },
                    &w) &&
                    w.length,
                "cannot find " + path + " in " + name);
        return w;
    }

  public:
    RemoteImage(const S &url, uint64_t start, uint64_t size, bool http, S label, std::function<void(uint64_t)> progress)
        : remote(url, start, size, http), name(std::move(label)), report(std::move(progress)) {
        // The header, and the two tables it names.
        constexpr size_t header = 208;
        require(size > header, "not a Windows image: " + name);
        fetch(0, header);
        const auto h = remote.read(0, header);
        require(!memcmp(h.data(), "MSWIM\0\0\0", 8) && le(h, 8, 4) == header, "not a Windows image: " + name);
        for (size_t table : {48, 72}) {
            const auto length = le(h, table, 7), offset = le(h, table + 8, 8);
            require(length <= (64U << 20), "oversized table in " + name);
            fetch(offset, length);
        }
        // Each solid resource begins with its own chunk size, which belongs to the tables.
        const auto blobs = remote.read(le(h, 56, 8), le(h, 48, 7));
        constexpr size_t entry = 50;
        unsigned solid = 0;
        require(!(h[55] & 4), "compressed file table in " + name);
        for (size_t at = 0; at + entry <= blobs.size(); at += entry)
            if (blobs[at + 7] & 0x10 && le(blobs, at + 16, 8) == 1ULL << 32) {
                require(++solid <= 64, "too many parts in " + name);
                fetch(le(blobs, at + 8, 8), 16);
            }
        image = std::make_unique<UupImage>(std::span<const int>(&remote.file.n, 1));
        remote.forget_name();
    }
    void fetch(uint64_t offset, uint64_t length) {
        remote.fetch(offset, length);
        report(length);
    }
    int file() const {
        return remote.file.n;
    }
    unsigned images() const {
        wimlib_wim_info info{};
        require(!wimlib_get_wim_info(image->handle(), &info), "cannot inspect " + name);
        return info.image_count;
    }
    S property(unsigned index, const char *k) const {
        auto *v = wimlib_get_image_property(image->handle(), int(index), k);
        return v ? v : "";
    }
    // The list of an image's files, before anything is asked about them.
    void open(unsigned index) {
        Where w{index};
        require(!wimlib_iterate_lookup_table(
                    image->handle(), 0,
                    +[](const wimlib_resource_entry *r, void *to) {
                        auto &x = *static_cast<Where *>(to);
                        if (r->is_metadata && ++x.seen == x.wanted)
                            x.take(*r);
                        return 0;
                    },
                    &w) &&
                    w.length && w.length <= (256U << 20),
                "cannot find the file table of " + name);
        fetch(w.offset, w.length);
    }
    std::vector<S> names(unsigned index) const {
        std::vector<S> out;
        require(!wimlib_iterate_dir_tree(
                    image->handle(), int(index), "/", WIMLIB_ITERATE_DIR_TREE_FLAG_RECURSIVE,
                    +[](const wimlib_dir_entry *e, void *to) {
                        if (!(e->attributes & WIMLIB_FILE_ATTRIBUTE_DIRECTORY))
                            static_cast<std::vector<S> *>(to)->emplace_back(e->full_path);
                        return 0;
                    },
                    &out),
                "cannot list the files of " + name);
        return out;
    }
    // Where a member that is stored whole lies.
    UpdateRange range(unsigned index, const S &path) const {
        const auto w = locate(index, path);
        return {w.offset, w.length};
    }
    std::vector<uint8_t> read(unsigned index, const S &path) {
        const auto w = locate(index, path);
        require(w.length <= (1U << 30), "oversized part of " + name);
        fetch(w.offset, w.length);
        return image->read(index, path, 256U << 20);
    }
};
// The name a cumulative update gives to one build number: it holds a component
// Microsoft-Product-Data-DisplayVersion of version 10.BUILD.* for each build that an
// enablement package can turn the image into. Empty when it leaves the image's name.
S updated_name(const S &url, uint64_t size, bool allow_http, const S &file, const S &arch, const S &build,
               const std::function<void(uint64_t)> &report) {
    RemoteImage msu(url, 0, size, allow_http, file, report);
    msu.open(1);
    S package, deployment;
    for (const auto &path : msu.names(1)) {
        const S n = lowercase(path.substr(path.rfind('/') + 1));
        if (n.starts_with("windows") && n.ends_with(".wim"))
            package = path;
        else if (n == "desktopdeployment.cab")
            deployment = path;
    }
    require(!package.empty() && !deployment.empty(), "unexpected layout of " + file);
    const auto inner = msu.range(1, package);
    RemoteImage components(url, inner.offset, inner.length, allow_http, file, report);
    components.open(1);
    const S prefix = arch + "_microsoft-product-data-displayversion_", version = "_10." + build + ".";
    for (const auto &path : components.names(1)) {
        const S n = lowercase(path.substr(path.rfind('/') + 1));
        if (!n.starts_with(prefix) || !n.ends_with(".manifest") || n.find(version) == S::npos)
            continue;
        auto manifest = components.read(1, path);
        if (manifest.size() > 4 && !memcmp(manifest.data(), "DCM\1", 4)) {
            const auto cab = msu.range(1, deployment);
            msu.fetch(cab.offset, cab.length);
            manifest = decode_manifest(manifest_dictionary(msu.file(), cab), manifest);
        }
        const auto doc = parse(S(manifest.begin(), manifest.end()));
        S found;
        visit(xmlDocGetRootElement(doc.get()), "registryValue", [&](xmlNode *v) {
            if (attr(v, "name") == "DisplayVersion")
                found = attr(v, "value");
        });
        require(!found.empty(), "no name in " + n);
        return found;
    }
    return {};
}
// What a release calls itself ("Windows 11 26H1"), from the registry of one of its images.
// About a tenth of the image is fetched: its tables and the part that holds the registry.
J release_name(const std::vector<S> &a, UupProgress progress) {
    bool allow_http = false;
    for (size_t i = 3; i < a.size(); ++i)
        if (a[i] == "--allow-http" && !allow_http)
            allow_http = true;
        else
            argument_unknown(a[i]);
    if (a.size() < 3)
        argument_missing("UPDATE REVISION");
    const auto u = uup_api::plan({"plan", a[1], a[2], ""}, progress);
    S key, name;
    uint64_t size = 0;
    for (const auto &id : u["files"].getMemberNames()) {
        // EDITION_LANGUAGE.esd
        const auto &f = u["files"][id];
        const S n = lowercase(f["name"].asString()), stem = n.substr(0, n.rfind('.'));
        const auto mark = stem.find('_');
        if (!n.ends_with(".esd") || mark == S::npos || stem.find('-', mark) == S::npos ||
            stem.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-_") != S::npos ||
            stem.find('-') < mark || stem.find('_', mark + 1) != S::npos)
            continue;
        const auto bytes = f["size"].asUInt64();
        if (key.empty() || std::tie(bytes, n) < std::tie(size, name))
            key = id, name = n, size = bytes;
    }
    if (key.empty())
        throw UserError("image_not_found", "update " + a[1] + " holds no Windows image", {{"name", a[1]}});
    auto link = [&](const S &id) {
        progress("resolve", 0, 0);
        return uup_api::resolve(u, std::span<const S>(&id, 1), [&](unsigned, unsigned) {
                   progress("resolve", 0, 0);
                   return true;
               }).at(id).url;
    };
    uint64_t fetched = 0;
    const std::function<void(uint64_t)> report = [&](uint64_t more) { progress("transfer", fetched += more, 0); };
    RemoteImage image(link(key), 0, size, allow_http, name, report);
    unsigned index = 0;
    for (unsigned i = 1; i <= image.images() && !index; ++i)
        if (const S type = image.property(i, "WINDOWS/INSTALLATIONTYPE"); type == "Client" || type.starts_with("Server"))
            index = i;
    require(index, "no installed Windows in " + name);
    image.open(index);
    HiveEdit software(image.read(index, "/Windows/System32/config/SOFTWARE"));
    auto text = [&](const char *value) {
        auto v = software.read("Microsoft\\Windows NT\\CurrentVersion", value);
        return v && v->type == 1 ? reg_text(*v) : S();
    };
    J out;
    out["image"] = name;
    out["build"] = u["build"];
    out["imageBuild"] = text("CurrentBuildNumber");
    out["displayVersion"] = text("DisplayVersion");
    out["product"] = image.property(index, "NAME");
    // An enablement package gives the image another build number. Whether that has a name
    // of its own is in the cumulative update, the largest .msu.
    if (const S whole = u["build"].asString(), build = whole.substr(0, whole.find('.')); build != out["imageBuild"].asString()) {
        S update, file;
        uint64_t bytes = 0;
        for (const auto &id : u["files"].getMemberNames()) {
            const auto &f = u["files"][id];
            const S n = lowercase(f["name"].asString());
            if (n.starts_with("windows") && n.find("-kb") != S::npos && n.ends_with(".msu") && f["size"].asUInt64() > bytes)
                update = id, file = n, bytes = f["size"].asUInt64();
        }
        // Without it nobody can tell, and the name of the image may be wrong.
        const S named = update.empty() ? S()
                                       : updated_name(link(update), bytes, allow_http, file,
                                                      u["arch_requested"].asString(), build, report);
        if (update.empty())
            out.removeMember("displayVersion");
        else if (!named.empty())
            out["displayVersion"] = named;
        if (!file.empty())
            out["update"] = file;
    }
    out["fetchedBytes"] = Json::UInt64(fetched);
    return out;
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
std::vector<uint8_t> read_range(int fd, uint64_t offset, size_t n) {
    require(n <= psfx::max_file, "component exceeds size limit");
    std::vector<uint8_t> bytes(n);
    for (size_t pos = 0; pos < n;) {
        auto got = pread(fd, bytes.data() + pos, n - pos, offset + pos);
        if (got < 0 && errno == EINTR)
            continue;
        require(got > 0, "short component read");
        pos += got;
    }
    return bytes;
}
// Keep only the chosen File subtree. Later monthly CIX indexes can be much
// larger than CompDB XML, and the remaining entries need no DOM nodes.
struct PatchRange {
    uint64_t offset{}, stored{}, expanded{};
    S type, source_hash, file_hash;
};
// Compact disk-backed index for express.psf.cix.xml (~7 MiB RAM vs ~250 MiB std::map).
// Keys are 128-bit SHA-256 digests sorted in memory; fixed-size records live in an
// unlinked SpillFile and are read thread-safely via pread.
struct PatchIndex {
    struct KeyEntry {
        uint64_t a = 0, b = 0;
        uint32_t rec_idx = 0;
    };
    struct DiskRec {
        uint64_t offset = 0;
        uint64_t stored = 0;
        uint64_t expanded = 0;
        uint8_t is_pa30 = 0;
        uint8_t pad[7]{};
        uint8_t source_sha[32]{};
        uint8_t file_sha[32]{};
    };
    static_assert(sizeof(DiskRec) == 96);

    wt_spill::SpillFile spill{"wt-pidx"};
    std::vector<KeyEntry> keys;

    static std::pair<uint64_t, uint64_t> digest_name(std::string_view name) {
        uint8_t h[32];
        unsigned n = 0;
        require(EVP_Digest(name.data(), name.size(), h, &n, EVP_sha256(), nullptr) && n == 32,
                "cannot hash express member name");
        uint64_t a = 0, b = 0;
        memcpy(&a, h, 8);
        memcpy(&b, h + 8, 8);
        return {a, b};
    }

    static bool decode_hex32(const S &h, uint8_t out[32]) {
        if (h.size() != 64)
            return false;
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
            if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
            return -1;
        };
        for (size_t i = 0; i < 32; ++i) {
            int hi = nib(h[2 * i]), lo = nib(h[2 * i + 1]);
            if (hi < 0 || lo < 0)
                return false;
            out[i] = uint8_t((hi << 4) | lo);
        }
        return true;
    }

    void add(const S &name, const PatchRange &r) {
        DiskRec rec{};
        rec.offset = r.offset;
        rec.stored = r.stored;
        rec.expanded = r.expanded;
        rec.is_pa30 = (r.type == "PA30") ? 1 : 0;
        require(decode_hex32(r.source_hash, rec.source_sha) && decode_hex32(r.file_hash, rec.file_sha),
                "invalid express SHA-256");
        uint32_t idx = uint32_t(keys.size());
        (void)spill.append(std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(&rec), sizeof rec));
        auto [a, b] = digest_name(name);
        keys.push_back({a, b, idx});
    }

    void finalize() {
        std::sort(keys.begin(), keys.end(), [](const KeyEntry &x, const KeyEntry &y) {
            return x.a != y.a ? x.a < y.a : x.b < y.b;
        });
        for (size_t i = 1; i < keys.size(); ++i)
            require(keys[i - 1].a != keys[i].a || keys[i - 1].b != keys[i].b,
                    "ambiguous forward component");
        keys.shrink_to_fit();
    }

    bool contains(const S &name) const {
        if (keys.empty())
            return false;
        auto [a, b] = digest_name(name);
        auto it = std::lower_bound(keys.begin(), keys.end(), std::make_pair(a, b),
                                   [](const KeyEntry &e, const std::pair<uint64_t, uint64_t> &k) {
                                       return e.a != k.first ? e.a < k.first : e.b < k.second;
                                   });
        return it != keys.end() && it->a == a && it->b == b;
    }

    std::optional<PatchRange> lookup(const S &name) const {
        if (keys.empty())
            return std::nullopt;
        auto [a, b] = digest_name(name);
        auto it = std::lower_bound(keys.begin(), keys.end(), std::make_pair(a, b),
                                   [](const KeyEntry &e, const std::pair<uint64_t, uint64_t> &k) {
                                       return e.a != k.first ? e.a < k.first : e.b < k.second;
                                   });
        if (it == keys.end() || it->a != a || it->b != b)
            return std::nullopt;
        DiskRec rec{};
        spill.pread_exact(uint64_t(it->rec_idx) * sizeof(DiskRec), &rec, sizeof rec);
        PatchRange r;
        r.offset = rec.offset;
        r.stored = rec.stored;
        r.expanded = rec.expanded;
        r.type = rec.is_pa30 ? "PA30" : "RAW";
        r.source_hash = hex(rec.source_sha, 32);
        r.file_hash = hex(rec.file_sha, 32);
        return r;
    }

    PatchRange at(const S &name) const {
        auto v = lookup(name);
        require(v.has_value(), "component not present in express index");
        return std::move(*v);
    }
};

PatchIndex build_patch_index(const ExpressPayload &pkg, const std::set<S> &labels, bool full = false) {
    constexpr auto ns = "urn:ContainerIndex";
    require(pkg.index_spill && pkg.index_spill->open(), "missing express index spill");
    // Stream XML directly from SpillFile via pread (0 RAM copy of the ~100 MiB XML)
    // while checking for forbidden <!DOCTYPE on the fly.
    struct SpillXmlCtx {
        const wt_spill::SpillFile *spill;
        uint64_t pos = 0;
        std::string tail;
        bool saw_doctype = false;
    } io_ctx{pkg.index_spill.get(), 0, {}, false};
    auto read_cb = +[](void *raw, char *buf, int len) -> int {
        auto *c = static_cast<SpillXmlCtx *>(raw);
        if (c->pos >= c->spill->size())
            return 0;
        size_t want = size_t(std::min<uint64_t>(uint64_t(len), c->spill->size() - c->pos));
        try {
            c->spill->pread_exact(c->pos, buf, want);
        } catch (...) {
            return -1;
        }
        c->pos += want;
        std::string check = c->tail;
        check.append(buf, want);
        if (check.find("<!DOCTYPE") != std::string::npos)
            c->saw_doctype = true;
        c->tail = check.size() > 16 ? check.substr(check.size() - 16) : check;
        return int(want);
    };
    using Reader = std::unique_ptr<xmlTextReader, decltype(&xmlFreeTextReader)>;
    Reader r(xmlReaderForIO(read_cb, nullptr, &io_ctx, nullptr, "UTF-8",
                            XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING),
             xmlFreeTextReader);
    require(bool(r), "cannot open express index");
    auto tag = [&](const char *n) {
        return xmlStrEqual(xmlTextReaderConstLocalName(r.get()), BAD_CAST n) &&
               xmlStrEqual(xmlTextReaderConstNamespaceUri(r.get()), BAD_CAST ns);
    };
    auto property = [&](const char *n) { return take(xmlTextReaderGetAttribute(r.get(), BAD_CAST n)); };
    bool root = false, files = false, in_files = false;
    uint64_t limit = 0;
    PatchIndex selected;
    size_t name_bytes = 0;
    int rc = 0;
    while ((rc = xmlTextReaderRead(r.get())) == 1) {
        require(!io_ctx.saw_doctype, "DTD in express index");
        auto depth = xmlTextReaderDepth(r.get()), type = xmlTextReaderNodeType(r.get());
        if (depth == 1 && type == XML_READER_TYPE_END_ELEMENT && tag("Files"))
            in_files = false;
        if (type != XML_READER_TYPE_ELEMENT)
            continue;
        if (depth == 0) {
            require(!root && tag("Container") && property("type") == "PSF" && property("version") == "1",
                    "unsupported express index");
            root = true;
            limit = number(property("length"));
            require(limit <= pkg.length, "express index exceeds PSF extent");
        } else if (depth == 1 && tag("Files")) {
            require(!files, "ambiguous express file table");
            files = true;
            in_files = !xmlTextReaderIsEmptyElement(r.get());
        } else if (depth == 2 && in_files && tag("File")) {
            auto name = lowercase(property("name"));
            std::replace(name.begin(), name.end(), '\\', '/');
            if (!full && !labels.contains(name))
                continue;
            name_bytes += name.size();
            require(!name.empty() && name.size() <= 2048 && selected.keys.size() < 350000 &&
                        name_bytes <= 64U << 20,
                    "excessive express payload index");
            auto file = xmlTextReaderExpand(r.get());
            require(file, "invalid express file");
            auto only = [&](xmlNode *parent, const char *n) {
                xmlNode *match = nullptr;
                for (auto node = parent ? parent->children : nullptr; node; node = node->next)
                    if (named(node, n) && node->ns && xmlStrEqual(node->ns->href, BAD_CAST ns)) {
                        require(!match, "ambiguous express file metadata");
                        match = node;
                    }
                require(match, "incomplete express file metadata");
                return match;
            };
            auto hash = [&](xmlNode *n) {
                auto h = only(n, "Hash");
                auto d = lowercase(attr(h, "value"));
                require(attr(h, "alg") == "SHA256" && digest_id(d), "invalid express SHA-256");
                return d;
            };
            PatchRange out;
            auto src = only(only(file, "Delta"), "Source");
            out.type = attr(src, "type");
            require(out.type == "RAW" || out.type == "PA30", "unknown express container transform");
            out.source_hash = hash(src);
            out.file_hash = hash(file);
            out.offset = number(attr(src, "offset"));
            out.stored = number(attr(src, "length"));
            out.expanded = number(attr(file, "length"));
            require(out.offset <= limit && out.stored <= limit - out.offset &&
                        out.expanded <= psfx::max_file && out.stored <= psfx::max_file,
                    "invalid component byte range");
            selected.add(name, out);
        }
    }
    require(!io_ctx.saw_doctype, "DTD in express index");
    require(rc == 0 && root && files, "invalid express index XML");
    selected.finalize();
    return selected;
}
std::vector<uint8_t> express_bytes(int msu, const ExpressPayload &package, const PatchRange &entry) {
    auto delta = read_range(msu, package.offset + entry.offset, entry.stored);
    Sha h;
    h.add(delta.data(), delta.size());
    auto expected = h.finish();
    require(expected == entry.source_hash, "express source SHA-256 mismatch");
    if (entry.type == "PA30") {
        delta = psfx::unpack_cix(delta);
        Sha member;
        member.add(delta.data(), delta.size());
        expected = member.finish();
    }
    require(expected == entry.file_hash && delta.size() == entry.expanded,
            "express component SHA-256 or length mismatch");
    return delta;
}
std::string sha256_blob(const wt_spill::SpillBlob &blob) {
    Sha sha;
    std::vector<uint8_t> buf(std::min<size_t>(blob.size(), 262144));
    for (size_t off = 0; off < blob.size();) {
        size_t take = std::min(buf.size(), blob.size() - off);
        blob.pread_exact(off, buf.data(), take);
        sha.add(buf.data(), take);
        off += take;
    }
    return sha.finish();
}
std::shared_ptr<const wt_spill::SpillBlob> express_to_blob(int msu, const ExpressPayload &package,
                                                           const PatchRange &entry) {
    if (entry.type == "PA30") {
        auto bytes = express_bytes(msu, package, entry);
        return std::make_shared<wt_spill::SpillBlob>(bytes, "wt-exp");
    }
    Sha h;
    std::vector<uint8_t> buf(std::min<size_t>(size_t(entry.stored), 262144));
    for (uint64_t off = 0; off < entry.stored;) {
        size_t step = size_t(std::min<uint64_t>(buf.size(), entry.stored - off));
        size_t got = 0;
        while (got < step) {
            ssize_t r = pread(msu, buf.data() + got, step - got,
                              off_t(package.offset + entry.offset + off + got));
            if (r < 0 && errno == EINTR)
                continue;
            require(r > 0, "truncated express payload");
            got += size_t(r);
        }
        h.add(buf.data(), step);
        off += step;
    }
    auto expected = h.finish();
    require(expected == entry.source_hash, "express source SHA-256 mismatch");
    require(expected == entry.file_hash && entry.stored == entry.expanded,
            "express component SHA-256 or length mismatch");
    return wt_spill::SpillBlob::from_input_slice(msu, package.offset + entry.offset, entry.stored);
}
J apply_component(const std::vector<S> &a, UupProgress progress) {
    const bool store_basis = a.size() == 6 && a[3] == "--from-disk";
    const bool disk_basis = a.size() == 7 && a[3] == "--from-disk";
    bool baseless = a.size() == 4;
    require(baseless || a.size() == 5 || disk_basis || store_basis,
            "expected MSU FORWARD_MEMBER [--from-disk DISK] BASIS NEW_FILE");
    auto normalize = [](S name) {
        name = lowercase(std::move(name));
        std::replace(name.begin(), name.end(), '\\', '/');
        return name;
    };
    auto label = normalize(a[2]);
    auto sep = label.find('/');
    require(sep != 0 && sep != S::npos && sep + 1 < label.size(), "expected COMPONENT/path member");
    auto part = label.substr(sep, 3);
    const bool automatic = store_basis && part != "/f/" && part != "/n/" && part != "/r/";
    require((automatic || (part == "/f/") == !baseless) && part != "/r/",
            "only forward files take a basis; reverse files are not installable");
    bool direct = baseless && part != "/n/";
    Fd msu(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    fs::path output(a.back());
    Fd dir(open(output.has_parent_path() ? output.parent_path().c_str() : ".",
                O_DIRECTORY | O_RDONLY | O_CLOEXEC));
    progress("read_express_index", 0, 0);
    auto package = open_express_payload(msu.n);
    std::optional<ComponentFile> declared;
    S manifest_hash;
    std::vector<S> alternatives{label};
    if (automatic) {
        auto parts = locate_msu(msu.n);
        UpdateMetadata meta(msu.n, parts.metadata, parts.mumx);
        auto dict = manifest_dictionary(msu.n, parts.deployment);
        auto family = label.substr(0, sep), name = label.substr(sep + 1);
        auto component = read_component(meta, dict, family);
        require(component.files.contains(name), "file not declared in component manifest");
        declared = component.files.at(name);
        manifest_hash = component.manifest_sha256;
        alternatives.push_back(family + "/n/" + name);
        alternatives.push_back(family + "/f/" + name);
    }
    auto ranges = build_patch_index(package, {alternatives.begin(), alternatives.end()});
    auto hit = std::find_if(alternatives.begin(), alternatives.end(),
                            [&](auto &n) { return ranges.contains(n); });
    require(hit != alternatives.end(), "component not present in express index");
    if (automatic) {
        direct = hit == alternatives.begin();
        baseless = direct || *hit == alternatives[1];
        label = *hit;
    }
    auto entry = ranges.at(label);
    auto delta = express_bytes(msu.n, package, entry);
    progress("reconstruct_component", 0, 0);
    std::vector<uint8_t> basis;
    if (!baseless && !store_basis) {
        Fd base(a[disk_basis ? 4 : 3], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (disk_basis)
            basis = read_disk_basis(base.n, a[5]);
        else {
            struct stat st{};
            require(!fstat(base.n, &st) && S_ISREG(st.st_mode) && st.st_size >= 0 &&
                        uint64_t(st.st_size) <= psfx::max_file,
                    "invalid basis file");
            basis = read_range(base.n, 0, st.st_size);
        }
    }
    std::vector<uint8_t> bytes;
    if (store_basis && !baseless) {
        Fd disk(a[4], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        bytes = psfx::apply_from_store(delta,
                                       [&](auto hash) { return find_store_basis(disk.n, label, hash); });
    } else
        bytes = direct ? std::move(delta) : psfx::apply_delta(basis, delta, baseless);
    Sha t;
    t.add(bytes.data(), bytes.size());
    J result;
    result["target_sha256"] = t.finish();
    if (declared) {
        require(hex(declared->digest.data(), declared->digest.size()) ==
                    result["target_sha256"].asString(),
                "reconstructed content differs from CBS manifest");
        result["manifest_sha256"] = manifest_hash;
        result["destination_path"] = declared->destination;
        result["express_member"] = label;
    }
    result["target_bytes"] = Json::UInt64(bytes.size());
    result["member"] = a[2];
    publish(dir.n, output.filename().string(),
            std::string_view(reinterpret_cast<const char *>(bytes.data()), bytes.size()));
    return result;
}
// The packages an install reads: an MSU (metadata WIM, PSF express payload,
// the dictionary of its servicing stack), or a complete package cabinet whose
// files are whole and whose manifests use the image's own dictionary.
struct LcuSource {
    int fd = -1;
    MsuParts parts{};
    std::vector<uint8_t> dictionary;
    ExpressPayload express{};
    std::optional<PatchIndex> index;
    std::unique_ptr<PackageMetadata> owned;
    PackageMetadata &metadata;
    // A source holding every file whole under its store name (a package
    // cabinet, or the image's own component store).
    const PackageMetadata *cabinet = nullptr;
    bool staged_store = false; // the cabinet is the image's own component store
    // A language pack carries components the image already holds newer (its
    // en-US pnputil.resources at .1 under 7920): DISM installs the package and
    // records the version, and the newer winner stays.
    bool superseded_components = false;
    std::vector<S> migration_manifests; // installed manifests that declare <migration>
    void index_payloads() {
        if (!index) {
            index.emplace(cabinet ? PatchIndex{} : build_patch_index(express, {}, true));
            express.index_spill.reset();
            wt_spill::trim_heap();
        }
    }
    // Release payload/metadata indexes and spill stores once the package loop
    // and wrapper registration finish; keeps dictionary and migration_manifests.
    void release_after_payloads() {
        index.reset();
        express.index_spill.reset();
        metadata.release_all();
        wt_spill::trim_heap_deep();
    }
    explicit LcuSource(int f)
        : fd(f), parts(locate_msu(f)), dictionary(manifest_dictionary(f, parts.deployment)),
          express(open_express_payload(f)),
          index([&] {
              // Build PatchIndex and immediately release express.index_spill (~87 MiB)
              // BEFORE opening UpdateMetadata so the two never coexist in RAM.
              auto idx = build_patch_index(express, {}, true);
              idx.spill.finalize_chunks();
              express.index_spill.reset();
              wt_spill::trim_heap();
              wt_spill::log_rss("after_PatchIndex");
              return idx;
          }()),
          owned(std::make_unique<UpdateMetadata>(f, parts.metadata, parts.mumx)),
          metadata(*owned) {}
    LcuSource(int meta_fd, uint64_t meta_size, bool meta_is_cab,
              int psf_fd, uint64_t psf_size, std::vector<uint8_t> dict)
        : fd(psf_fd), dictionary(std::move(dict)),
          express{meta_is_cab ? nullptr : read_express_index_spill(meta_fd, 0, meta_size), 0, psf_size},
          index([&]() -> std::optional<PatchIndex> {
              if (meta_is_cab)
                  return std::nullopt;
              auto idx = build_patch_index(express, {}, true);
              idx.spill.finalize_chunks();
              express.index_spill.reset();
              wt_spill::trim_heap();
              wt_spill::log_rss("after_PatchIndex");
              return idx;
          }()),
          owned(meta_is_cab
                    ? std::unique_ptr<PackageMetadata>(std::make_unique<CabinetMetadata>(meta_fd, &express.index_spill))
                    : std::unique_ptr<PackageMetadata>(std::make_unique<UpdateMetadata>(meta_fd, UpdateRange{0, meta_size}, UpdateRange{}))),
          metadata(*owned) {
        if (meta_is_cab) {
            require(express.index_spill && express.index_spill->size() > 0,
                    "LCU cabinet lacks express.psf.cix.xml");
            auto idx = build_patch_index(express, {}, true);
            idx.spill.finalize_chunks();
            index.emplace(std::move(idx));
            express.index_spill.reset();
            wt_spill::trim_heap();
            wt_spill::log_rss("after_PatchIndex");
        }
    }
    LcuSource(std::unique_ptr<PackageMetadata> whole, std::vector<uint8_t> dict)
        : dictionary(std::move(dict)), owned(std::move(whole)), metadata(*owned), cabinet(owned.get()) {}
};
struct RestoredLcuFile {
    unsigned kind;
    std::vector<uint8_t> data, sidecar, dcs_backup;
    std::shared_ptr<const wt_spill::SpillBlob> data_blob, sidecar_blob;
    bool pe_verified = false;
    size_t data_size() const noexcept { return data_blob ? data_blob->size() : data.size(); }
    size_t sidecar_size() const noexcept { return sidecar_blob ? sidecar_blob->size() : sidecar.size(); }
    bool has_sidecar() const noexcept { return sidecar_size() > 0; }
};
using BasisReader = std::function<std::vector<uint8_t>(const S &, std::span<const uint8_t>)>;
using BasisVisitor =
    std::function<bool(const S &, const std::function<bool(std::vector<uint8_t> &&)> &)>;
RestoredLcuFile restore_lcu_file(LcuSource &source, const BasisReader &basis,
                                 const PatchIndex &ranges, const S &component,
                                 const S &name, const ComponentFile &file,
                                 const BasisVisitor *visit_bases = nullptr) {
    if (source.cabinet) {
        // A complete package cabinet (or the store) holds each file whole under its store name.
        std::vector<uint8_t> data;
        try {
            data = source.cabinet->read(component + "/" + name, size_t(1) << 30);
        } catch (const std::exception &e) {
            throw std::runtime_error("restore " + component + "/" + name + ": " + e.what());
        }
        Sha sha;
        sha.add(data.data(), data.size());
        require(sha.finish() == hex(file.digest.data(), file.digest.size()),
                "file does not match owning CBS manifest: " + name);
        return {0, std::move(data), {}, {}, {}, {}};
    }
    S label;
    unsigned kind = 0;
    for (auto variant : {"/", "/n/", "/f/"}) {
        label = component + variant + name;
        if (ranges.contains(label))
            break;
        ++kind;
    }
    std::vector<uint8_t> data, sidecar;
    std::shared_ptr<const wt_spill::SpillBlob> data_blob, sidecar_blob;
    std::array<uint8_t, 32> verified_sha{};
    bool has_verified_sha = false;
    try {
        if (kind == 3)
            data = basis(component + "/f/" + name, file.digest);
        else {
            const auto entry = ranges.at(label);
            if (!kind && entry.expanded > (16ULL << 20) && entry.type != "PA30") {
                data_blob = express_to_blob(source.fd, source.express, entry);
            } else if (kind == 1 && (entry.expanded > (8ULL << 20) || entry.stored > (8ULL << 20)) &&
                       entry.type != "PA30") {
                sidecar_blob = express_to_blob(source.fd, source.express, entry);
                data_blob = psfx::apply_baseless_delta_to_blob(*sidecar_blob);
            } else {
                auto delta = express_bytes(source.fd, source.express, entry);
                if (!kind)
                    data = std::move(delta);
                else if (kind == 1) {
                    data = psfx::apply_delta({}, delta, true, &verified_sha);
                    has_verified_sha = true;
                    sidecar = std::move(delta);
                } else if (psfx::is_pa30_psfx(delta) && visit_bases) {
                    S last_err;
                    bool matched = (*visit_bases)(label, [&](std::vector<uint8_t> &&cand) -> bool {
                        try {
                            std::vector<uint8_t> try_sidecar;
                            std::array<uint8_t, 32> try_target_sha{};
                            std::array<uint8_t, 32> try_basis_sha{};
                            bool used = false;
                            auto try_data = psfx::apply_from_store(
                                delta,
                                [&](auto) -> std::vector<uint8_t> {
                                    require(!used, "unexpected duplicate PA30 basis request");
                                    used = true;
                                    return std::move(cand);
                                },
                                &try_sidecar, &try_target_sha, &try_basis_sha);
                            if (file.digest.size() == 32 &&
                                std::memcmp(try_target_sha.data(), file.digest.data(), 32) != 0) {
                                last_err = "PA30 target SHA-256 differs from owning CBS manifest";
                                return false;
                            }
                            data = std::move(try_data);
                            sidecar = std::move(try_sidecar);
                            verified_sha = try_target_sha;
                            has_verified_sha = true;
                            if (file.digest.size() == 32 &&
                                std::memcmp(try_basis_sha.data(), file.digest.data(), 32) == 0) {
                                kind = 4;
                                sidecar.clear();
                            }
                            return true;
                        } catch (const std::exception &e) {
                            last_err = e.what();
                            return false;
                        }
                    });
                    require(matched, "no WinSxS basis matched PA30 forward delta " + label +
                                         (last_err.empty() ? S{} : ": " + last_err));
                } else {
                    std::vector<uint8_t> basis_hash;
                    data = psfx::apply_from_store_move(
                        std::move(delta),
                        [&](auto hash) {
                            basis_hash.assign(hash.begin(), hash.end());
                            return basis(label, hash);
                        },
                        &sidecar, &verified_sha);
                    has_verified_sha = true;
                    // A forward delta onto identical bytes: CBS keeps no reverse delta
                    // and records the file as unchanged (1742's WindowsShell.Manifest
                    // and DefaultQuestions.json, equal to their 26100.1 versions).
                    if (std::ranges::equal(basis_hash, file.digest)) {
                        kind = 4; // identical to its basis: plain, without recovery data
                        sidecar.clear();
                    }
                }
            }
        }
    } catch (const std::exception &e) {
        throw std::runtime_error("restore " + component + "/" + name + ": " + e.what());
    }
    if (has_verified_sha && file.digest.size() == 32) {
        require(std::memcmp(verified_sha.data(), file.digest.data(), 32) == 0,
                "file does not match owning CBS manifest: " + name);
    } else {
        const S got_hash = data_blob ? sha256_blob(*data_blob) : [&] {
            Sha sha;
            sha.add(data.data(), data.size());
            return sha.finish();
        }();
        require(got_hash == hex(file.digest.data(), file.digest.size()),
                "file does not match owning CBS manifest: " + name);
    }
    return {kind, std::move(data), std::move(sidecar), {}, std::move(data_blob), std::move(sidecar_blob)};
}
// Restores a package's payload files ahead of their projection on several
// threads. Decoding PA30/PA31 deltas and building reverse deltas is pure
// computation and was the largest share of an install. Basis lookups touch the
// disk on the main thread before dispatching the pure-CPU decode batch
// asynchronously so batch B+1 decodes while the main thread writes batch B
// to NTFS. A file that could not be restored ahead (e.g. intra-package basis)
// is restored again in order, so results and errors match the sequential path.
class RestorePipeline {
    struct Item {
        const S *component, *name;
        const ComponentFile *file;
        bool fusion = false;
        bool dcs_backup = false;
        // Pre-fetched on main thread for async worker (zero ntfs-3g access in workers).
        unsigned pre_kind = 99;
        bool pre_pa30 = false;
        std::vector<uint8_t> pre_delta;
        std::vector<uint8_t> pre_basis;
        std::array<uint8_t, 32> pre_basis_hash{};
        std::optional<RestoredLcuFile> result;
    };
    LcuSource &source;
    ServicingDisk &trial;
    const PatchIndex &ranges;
    const std::vector<uint8_t> *catalog = nullptr;
    std::vector<Item> items;
    std::unordered_map<const ComponentFile *, size_t> position;
    size_t ready = 0;
    size_t inflight_from = 0;
    size_t inflight_end = 0;
    std::vector<size_t> inflight_order;

    static wt_spill::ParallelPool &async_pool() {
        static wt_spill::ParallelPool pool;
        return pool;
    }

    uint64_t item_size(size_t idx) const {
        if (auto r = ranges.lookup(*items[idx].component + "/" + *items[idx].name); r.has_value())
            return r->expanded;
        for (auto variant : {"/n/", "/f/"})
            if (auto r = ranges.lookup(*items[idx].component + variant + *items[idx].name); r.has_value())
                return std::max<uint64_t>(r->expanded * 6, 512ULL << 10);
        return 512ULL << 10;
    }

    void wait_inflight() {
        if (inflight_end <= inflight_from)
            return;
        async_pool().wait_async();
        ready = inflight_end;
        inflight_from = inflight_end = 0;
        inflight_order.clear();
    }

    void post_process_item(Item &it, RestoredLcuFile &r) const {
        if (catalog && it.file->pe_trust != PeCatalogTrust::none && !r.data_blob &&
            r.data.size() >= 2 && r.data[0] == 'M' && r.data[1] == 'Z') {
            try {
                (void)verify_pe_catalog_pages(
                    *catalog, r.data,
                    it.file->pe_trust == PeCatalogTrust::image_and_pages && !it.fusion,
                    it.file->drm_level);
                r.pe_verified = true;
            } catch (const std::runtime_error &) {
                // Defer to main thread (handles carried boot_recovery fallback & error reporting).
            }
        }
        if (it.dcs_backup && !r.data_blob && r.data.size() >= 4096) {
            try {
                r.dcs_backup = psfx::pack_dcs(r.data);
            } catch (const std::runtime_error &) {
                // Defer error reporting to main thread.
            }
        }
    }

    // Start decoding batch `[from, end)` asynchronously on worker threads.
    // All NTFS `trial.basis()` lookups are pre-fetched on the main thread here
    // so workers perform 100% pure CPU + read-only `pread(source.fd)` work.
    void start_batch(size_t from, bool allow_async, bool is_prefetch = false) {
        size_t rss = wt_spill::current_rss_mib();
        const uint64_t first_sz = item_size(from);
        if (first_sz > (32ULL << 20) ||
            (first_sz > (16ULL << 20) && rss + (first_sz >> 20) * 2 + 64 >= 475)) {
            // Large/giant file (e.g. Defender mpasbase.vdm 127 MiB or 16-45 MiB DLL):
            // reclaim caches & cold hives first; full hive flush only if still tight.
            wt_spill::reclaim_caches();
            psfx::clear_dcs_cache();
            if (!trial.fast_build())
                trial.flush_catalogs();
            trial.trim_live_hives(160U << 20);
            wt_spill::trim_heap_deep();
            rss = wt_spill::current_rss_mib();
            if (first_sz > (32ULL << 20) || rss + (first_sz >> 20) * 2 + 64 >= 475) {
                wt_spill::reclaim_hives();
                trial.flush_hives_and_clear(false);
                wt_spill::trim_heap_deep();
                rss = wt_spill::current_rss_mib();
            }
            allow_async = false;
        } else if (rss >= 385) {
            wt_spill::reclaim_caches();
            psfx::clear_dcs_cache();
            if (!trial.fast_build())
                trial.flush_catalogs();
            wt_spill::trim_heap_deep();
            rss = wt_spill::current_rss_mib();
        }
        unsigned threads = std::clamp(std::thread::hardware_concurrency(), 1U,
                                      rss >= 425 ? 1U : (rss >= 400 ? 3U : (rss >= 375 ? 5U : (rss >= 335 ? 6U : 7U))));
        if (const char *env = std::getenv("WINTOOL_THREADS"); env && *env) {
            unsigned req = unsigned(std::strtoul(env, nullptr, 10));
            if (req >= 1 && req <= 8)
                threads = req;
        }
        const uint64_t batch_cap =
            rss >= 425 ? (4ULL << 20) : (rss >= 400 ? (8ULL << 20) : (rss >= 375 ? (14ULL << 20) : (rss >= 335 ? (18ULL << 20) : (22ULL << 20))));
        const uint64_t item_cap =
            rss >= 425 ? (2ULL << 20) : (rss >= 400 ? (4ULL << 20) : (rss >= 375 ? (8ULL << 20) : (rss >= 335 ? (10ULL << 20) : (12ULL << 20))));
        size_t end = from;
        uint64_t max_item = 0;
        for (uint64_t bytes = 0; end < items.size() && end - from < size_t(threads) * 4; ++end) {
            uint64_t sz = (end == from) ? first_sz : item_size(end);
            if (end > from && (bytes + sz > batch_cap || sz > item_cap || max_item > item_cap))
                break;
            bytes += sz;
            max_item = std::max(max_item, sz);
        }
        if (max_item > (16ULL << 20)) {
            threads = 1;
            allow_async = false;
        }
        const size_t count = end - from;
        if (!allow_async || source.cabinet || count == 1 && first_sz > (16ULL << 20)) {
            // Synchronous fallback (giant files or cabinet packages).
            std::mutex disk;
            const BasisReader locked = [&](const S &label, std::span<const uint8_t> hash) {
                std::lock_guard guard(disk);
                return trial.basis(label, hash);
            };
            const BasisVisitor locked_visit = [&](const S &label,
                                                  const std::function<bool(std::vector<uint8_t> &&)> &cb) {
                std::lock_guard guard(disk);
                return trial.visit_store_bases(label, cb);
            };
            std::vector<size_t> order(count);
            for (size_t k = 0; k < count; ++k)
                order[k] = from + k;
            std::sort(order.begin(), order.end(),
                      [&](size_t a, size_t b) { return item_size(a) > item_size(b); });
            wt_spill::parallel_for(count, threads, [&](size_t off) {
                psfx::ScopedOuterParallel outer_guard(count > 1 && threads > 1);
                const size_t i = order[off];
                try {
                    auto r = restore_lcu_file(source, locked, ranges, *items[i].component, *items[i].name,
                                              *items[i].file, &locked_visit);
                    post_process_item(items[i], r);
                    items[i].result = std::move(r);
                } catch (...) {
                    items[i].result.reset();
                }
            });
            ready = end;
            return;
        }

        // Main-thread NTFS basis pre-fetch: zero ntfs-3g access in background workers.
        // Also enforces a real-basis-size memory cap because compressed delta size * 6
        // can underestimate large DLLs (preventing 6x25 MiB simultaneous RAM spikes).
        uint64_t real_basis_bytes = 0;
        for (size_t i = from; i < end; ++i) {
            auto &it = items[i];
            it.pre_kind = 99;
            S label;
            unsigned kind = 0;
            for (auto variant : {"/", "/n/", "/f/"}) {
                label = *it.component + variant + *it.name;
                if (ranges.contains(label))
                    break;
                ++kind;
            }
            try {
                if (kind == 0 || kind == 1) {
                    it.pre_kind = kind;
                } else if (kind == 2) {
                    const auto entry = ranges.at(label);
                    auto delta = express_bytes(source.fd, source.express, entry);
                    if (auto bh = psfx::pa31_basis_hash(delta); bh.has_value()) {
                        auto b = trial.basis(label, *bh);
                        const uint64_t bsz = b.size();
                        if (i > from && (bsz > item_cap || real_basis_bytes + bsz > batch_cap)) {
                            end = i;
                            break;
                        }
                        if (i == from && bsz > (16ULL << 20)) {
                            if (is_prefetch)
                                return;
                            // Large DLL whose delta was small: isolate to single-item batch
                            // and reclaim CatRoot2 (and hives only if still needed) so flat decode stays under 512 MiB.
                            end = from + 1;
                            if (wt_spill::current_rss_mib() + (bsz >> 20) * 2 + 64 >= 475) {
                                b.clear();
                                b.shrink_to_fit();
                                delta.clear();
                                delta.shrink_to_fit();
                                wt_spill::reclaim_caches();
                                psfx::clear_dcs_cache();
                                if (!trial.fast_build())
                                    trial.flush_catalogs();
                                trial.trim_live_hives(160U << 20);
                                wt_spill::trim_heap_deep();
                                if (wt_spill::current_rss_mib() + (bsz >> 20) * 2 + 64 >= 475) {
                                    wt_spill::reclaim_hives();
                                    trial.flush_hives_and_clear(false);
                                    wt_spill::trim_heap_deep();
                                }
                                delta = express_bytes(source.fd, source.express, entry);
                                b = trial.basis(label, *bh);
                            }
                        }
                        real_basis_bytes += bsz;
                        it.pre_basis = std::move(b);
                        it.pre_basis_hash = *bh;
                        it.pre_pa30 = false;
                        it.pre_delta = std::move(delta);
                        it.pre_kind = 2;
                    } else if (psfx::is_pa30_psfx(delta)) {
                        if (auto mb = trial.first_store_basis(label); mb.has_value()) {
                            auto b = std::move(*mb);
                            const uint64_t bsz = b.size();
                            if (i > from && (bsz > item_cap || real_basis_bytes + bsz > batch_cap)) {
                                end = i;
                                break;
                            }
                            if (i == from && bsz > (16ULL << 20)) {
                                if (is_prefetch)
                                    return;
                                end = from + 1;
                                if (wt_spill::current_rss_mib() + (bsz >> 20) * 2 + 64 >= 475) {
                                    b.clear();
                                    b.shrink_to_fit();
                                    delta.clear();
                                    delta.shrink_to_fit();
                                    wt_spill::reclaim_caches();
                                    psfx::clear_dcs_cache();
                                    if (!trial.fast_build())
                                        trial.flush_catalogs();
                                    trial.trim_live_hives(160U << 20);
                                    wt_spill::trim_heap_deep();
                                    if (wt_spill::current_rss_mib() + (bsz >> 20) * 2 + 64 >= 475) {
                                        wt_spill::reclaim_hives();
                                        trial.flush_hives_and_clear(false);
                                        wt_spill::trim_heap_deep();
                                    }
                                    delta = express_bytes(source.fd, source.express, entry);
                                    mb = trial.first_store_basis(label);
                                    if (!mb.has_value())
                                        continue;
                                    b = std::move(*mb);
                                }
                            }
                            real_basis_bytes += bsz;
                            it.pre_basis = std::move(b);
                            it.pre_pa30 = true;
                            it.pre_delta = std::move(delta);
                            it.pre_kind = 2;
                        }
                    }
                } else if (kind == 3) {
                    auto b = trial.basis(*it.component + "/f/" + *it.name, it.file->digest);
                    const uint64_t bsz = b.size();
                    if (i > from && (bsz > item_cap || real_basis_bytes + bsz > batch_cap)) {
                        end = i;
                        break;
                    }
                    real_basis_bytes += bsz;
                    it.pre_basis = std::move(b);
                    it.pre_kind = 3;
                }
            } catch (...) {
                // Defer to sequential fallback in take() (e.g. intra-package basis).
                it.pre_kind = 99;
                it.pre_delta.clear();
                it.pre_basis.clear();
            }
        }
        const size_t actual_count = end - from;

        // Schedule largest items first (LPT) to avoid straggler tails.
        inflight_order.resize(actual_count);
        for (size_t k = 0; k < actual_count; ++k)
            inflight_order[k] = from + k;
        std::sort(inflight_order.begin(), inflight_order.end(),
                  [&](size_t a, size_t b) {
                      uint64_t sa = std::max<uint64_t>(item_size(a), items[a].pre_basis.size());
                      uint64_t sb = std::max<uint64_t>(item_size(b), items[b].pre_basis.size());
                      return sa > sb;
                  });
        inflight_from = from;
        inflight_end = end;

        async_pool().start_async(actual_count, threads, [this, nested = (actual_count > 1 && threads > 1)](size_t off) {
            psfx::ScopedOuterParallel outer_guard(nested);
            const size_t i = inflight_order[off];
            auto &it = items[i];
            if (it.pre_kind == 99)
                return;
            try {
                if (it.pre_kind == 0 || it.pre_kind == 1) {
                    const BasisReader no_disk = [](const S &, std::span<const uint8_t>) -> std::vector<uint8_t> {
                        throw std::runtime_error("unexpected basis lookup in worker");
                    };
                    auto r = restore_lcu_file(source, no_disk, ranges, *it.component, *it.name, *it.file);
                    post_process_item(it, r);
                    it.result = std::move(r);
                } else if (it.pre_kind == 2) {
                    std::vector<uint8_t> sidecar;
                    std::array<uint8_t, 32> verified_sha{};
                    std::array<uint8_t, 32> basis_sha{};
                    std::vector<uint8_t> pre_b = std::move(it.pre_basis);
                    const auto pre_h = it.pre_basis_hash;
                    const bool is_pa30 = it.pre_pa30;
                    bool used_pre = false;
                    auto data = psfx::apply_from_store_move(
                        std::move(it.pre_delta),
                        [&](auto hash) -> std::vector<uint8_t> {
                            if (is_pa30) {
                                if (!used_pre) {
                                    used_pre = true;
                                    return std::move(pre_b);
                                }
                            } else if (hash.size() == 32 && std::memcmp(hash.data(), pre_h.data(), 32) == 0) {
                                if (!used_pre) {
                                    used_pre = true;
                                    return std::move(pre_b);
                                }
                            }
                            throw std::runtime_error("unexpected re-read basis in async worker");
                        },
                        &sidecar, &verified_sha, is_pa30 ? &basis_sha : nullptr);
                    unsigned kind = 2;
                    const auto &effective_basis_sha = is_pa30 ? basis_sha : pre_h;
                    if (it.file->digest.size() == 32 &&
                        std::memcmp(effective_basis_sha.data(), it.file->digest.data(), 32) == 0) {
                        kind = 4;
                        sidecar.clear();
                    }
                    require(it.file->digest.size() == 32 &&
                                std::memcmp(verified_sha.data(), it.file->digest.data(), 32) == 0,
                            "file does not match owning CBS manifest: " + *it.name);
                    RestoredLcuFile r{kind, std::move(data), std::move(sidecar), {}, {}, {}};
                    post_process_item(it, r);
                    it.result = std::move(r);
                } else if (it.pre_kind == 3) {
                    auto data = std::move(it.pre_basis);
                    Sha sha;
                    sha.add(data.data(), data.size());
                    require(sha.finish() == hex(it.file->digest.data(), it.file->digest.size()),
                            "file does not match owning CBS manifest: " + *it.name);
                    RestoredLcuFile r{3, std::move(data), {}, {}, {}, {}};
                    post_process_item(it, r);
                    it.result = std::move(r);
                }
            } catch (...) {
                it.result.reset();
            }
            it.pre_delta.clear();
            it.pre_delta.shrink_to_fit();
            it.pre_basis.clear();
            it.pre_basis.shrink_to_fit();
        });
    }

  public:
    RestorePipeline(LcuSource &s, ServicingDisk &t, const PatchIndex &r,
                    const std::vector<uint8_t> *cat = nullptr)
        : source(s), trial(t), ranges(r), catalog(cat) {}
    ~RestorePipeline() { wait_inflight(); }
    void add(const S &component, const S &name, const ComponentFile &file, bool fusion = false,
             bool dcs_backup = false) {
        position.emplace(&file, items.size());
        items.push_back({&component, &name, &file, fusion, dcs_backup, 99, false, {}, {}, {}, {}});
    }
    // Kick off batch 0 asynchronously BEFORE reg_apply + meta_cat so all worker
    // cores decode PA31/PE/reverse/DCS concurrently with main-thread hive & NTFS work.
    void prefetch_first() {
        if (items.empty() || inflight_end > inflight_from || ready > 0 || source.cabinet)
            return;
        if (wt_spill::current_rss_mib() < 345 && item_size(0) <= (10ULL << 20))
            start_batch(0, true, true);
    }
    uint64_t estimated_size(const ComponentFile &file) const {
        auto it = position.find(&file);
        if (it == position.end())
            return 0;
        const auto &item = items[it->second];
        if (auto r = ranges.lookup(*item.component + "/" + *item.name); r.has_value())
            return r->expanded;
        for (auto variant : {"/n/", "/f/"})
            if (auto r = ranges.lookup(*item.component + variant + *item.name); r.has_value())
                return std::max<uint64_t>(r->expanded * 6, 512ULL << 10);
        return 0;
    }
    RestoredLcuFile take(const ComponentFile &file) {
        auto it = position.find(&file);
        require(it != position.end(), "payload file was not queued for restoration");
        auto i = it->second;
        if (i >= ready) {
            if (inflight_end > inflight_from)
                wait_inflight();
            if (i >= ready) {
                start_batch(i, true);
                wait_inflight();
            }
        }
        // Kick off next batch asynchronously while the main thread projects
        // the current batch to NTFS (double-buffered CPU/IO overlap).
        if (ready < items.size() && inflight_end == 0 && !source.cabinet &&
            wt_spill::current_rss_mib() < 400 && item_size(ready) <= (12ULL << 20)) {
            start_batch(ready, true, true);
        }
        if (items[i].result) {
            auto out = std::move(*items[i].result);
            items[i].result.reset();
            return out;
        }
        const BasisVisitor visit = [&](const S &label,
                                       const std::function<bool(std::vector<uint8_t> &&)> &cb) {
            return trial.visit_store_bases(label, cb);
        };
        return restore_lcu_file(
            source, [&](const S &label, std::span<const uint8_t> hash) { return trial.basis(label, hash); },
            ranges, *items[i].component, *items[i].name, *items[i].file, &visit);
    }
};
struct LeafProf {
    long long resolve_ms = 0;
    long long reg_apply_ms = 0;
    long long meta_cat_ms = 0;
    long long restore_ms = 0;
    long long ntfs_put_ms = 0;
    long long reg_commit_ms = 0;
    void reset() { resolve_ms = reg_apply_ms = meta_cat_ms = restore_ms = ntfs_put_ms = reg_commit_ms = 0; }
};
static LeafProf g_leaf_prof;
// The catalog to store with a package's MUM. An update can bring a package the
// image already holds, signed again: the same MUM with another catalog
// (Undocked-Hypervisor-WINHVR zh-CN 8737 in KB5143579). DISM keeps the image's:
// all 138 such packages of KB5143899 on x64 8037 kept their first catalog.
std::vector<uint8_t> kept_catalog(const ServicingDisk &disk, const S &id, std::span<const uint8_t> mum,
                                  std::vector<uint8_t> catalog) {
    const S base = "/Windows/servicing/Packages/" + id;
    std::array<std::vector<uint8_t>, 2> stored;
    disk.read_files({base + ".mum", base + ".cat"}, 64U << 20,
                    [&](size_t i, std::span<const uint8_t> bytes, int error) {
                        require(!error || error == ENOENT, "cannot read a stored CBS package: " + id);
                        if (!error)
                            stored[i].assign(bytes.begin(), bytes.end());
                    });
    if (stored[1].empty() || stored[1] == catalog || !std::ranges::equal(stored[0], mum))
        return catalog;
    (void)verify_cbs_package_metadata(id, stored[0], stored[1]);
    return std::move(stored[1]);
}
uint64_t estimate_file_lower_bound(const LcuSource &source, const PatchIndex &ranges, const S &component,
                                   const S &name) {
    if (source.cabinet)
        return source.cabinet->member_size(component + "/" + name).value_or(0);
    if (auto r = ranges.lookup(component + "/" + name); r.has_value())
        return r->expanded;
    if (auto r = ranges.lookup(component + "/n/" + name); r.has_value())
        return r->expanded > 512 ? r->expanded - 512 : 0;
    if (auto r = ranges.lookup(component + "/f/" + name); r.has_value())
        return r->expanded > 1024 ? r->expanded / 4 : 0;
    return 0;
}
J apply_leaf(LcuSource &source, const S &owner, ServicingDisk &trial, std::map<S, S> &prior,
             UupProgress progress, CbsIntent intent, const S &native,
             const CbsPackageAction *action = nullptr, bool feature = false,
             PayloadProgressTracker *byte_progress = nullptr,
             std::unordered_map<S, uint64_t> *pre_comp_est = nullptr) {
    auto now_tp = [] { return std::chrono::steady_clock::now(); };
    auto ms_diff = [](auto a, auto b) {
        return std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count();
    };
    auto t_s0 = now_tp();
    const auto &dict = source.dictionary;
    // A .NET rollup's packages name the servicing stack as their installer.
    auto payload = resolve_payload(source.metadata, dict, owner, action && !action->detect_components.empty(),
                                   action ? &action->component_updates : nullptr);
    payload.catalog = kept_catalog(trial, payload.package_identity, payload.mum, std::move(payload.catalog));
    wt_spill::log_hwm_jump("resolve:" + owner);
    // Recheck every dependency against this NTFS transaction, including those
    // produced by preceding packages. A remembered name is not proof of content.
    // With live hives the open COMPONENTS is checked in place; reading its
    // bytes would serialize it for every package.
    const auto read = [&](const S &p) { return trial.read(p, 256U << 20); };
    auto external = [&] {
        auto live_components = trial.live_hive("COMPONENTS");
        return live_components
                   ? verify_registered_components(*live_components, read, payload.external_dependencies, dict)
                   : verify_registered_components(read, payload.external_dependencies, dict);
    }();
    J previous(Json::arrayValue);
    for (const auto &[prefix, identity] : external) {
        if (auto known = prior.find(prefix); known != prior.end()) {
            require(known->second == identity, "dependency changed across package transactions");
            previous.append(identity);
        }
    }
    auto t_s1 = now_tp();
    g_leaf_prof.resolve_ms += ms_diff(t_s0, t_s1);
    const auto &package = source.express;
    PatchIndex local;
    std::optional<RestorePipeline> pipeline_opt;
    RegistryTransaction registry(trial);
    wt_spill::ScopedHiveReclaim hive_reclaim([&] {
        registry.suspend_live_hives();
        if (wt_spill::current_rss_mib() >= 380)
            trial.flush_hives_and_clear();
    });
    const S backup_dir = "/Windows/WinSxS/Backup";
    const bool backup = trial.has_directory(backup_dir);
    std::set<S> already_stored;
    if (backup) {
        for (const auto &c : payload.components)
            if (c.boot_recovery && registry.stored_component(c))
                already_stored.insert(c.identity);
    }
    if (source.index && !source.cabinet) {
        pipeline_opt.emplace(source, trial, *source.index, &payload.catalog);
        for (auto &c : payload.components) {
            const bool fusion = c.assembly.token == "6595b64144ccf1df";
            const bool needs_dcs = backup && c.boot_recovery && !already_stored.contains(c.identity);
            for (auto &[name, file] : c.files)
                pipeline_opt->add(c.identity, name, file, fusion, needs_dcs);
        }
        pipeline_opt->prefetch_first();
        wt_spill::log_hwm_jump("after_prefetch:" + owner);
    }
    if (feature)
        registry.register_feature_install();
    if (source.staged_store)
        registry.expand_staged_store();
    if (source.superseded_components)
        registry.accept_superseded_components();
    std::set<S> active, superseded;
    std::map<S, std::map<S, bool>> nested_driver_files;
    std::set<S> labels;
    size_t total = 0, comp_idx = 0;
    registry.package_modules(payload.components);
    for (auto &c : payload.components) {
        // Advanced installers run only when a component is installed (becomes
        // live). A staged component is only added to the component store, so
        // its declarations need no native installer until it is enabled.
        const bool may_install =
            intent == CbsIntent::install && payload.live_components.contains(c.identity);
        // An update whose installed predecessor declares exactly the same keeps
        // those declarations as they are, as offline DISM does (com-dtc-runtime
        // 7920: sysprep providers, <msdtc/>, HKCR keys unchanged in the reference).
        S retained_why;
        // A component a newer installed version keeps superseded (a language
        // pack's BootManager-EFI.Resources ja-JP 1 under the image's 7920), or
        // one installed already (BootMemoryDiagnostic.Resources ja-JP 1), runs
        // none of its installers.
        const bool kept_superseded =
            may_install && source.superseded_components && registry.newer_winner_installed(c.assembly, true);
        if (kept_superseded && (!c.other_actions.empty() || c.specialize_policy))
            registry.keep_installed_actions(c.identity);
        if (may_install && !kept_superseded && (!c.other_actions.empty() || c.specialize_policy) &&
            !registry.unchanged_declarations(c, dict, &retained_why)) {
            S missing;
            for (const auto &kind : c.other_actions)
                missing += (missing.empty() ? "" : ", ") + kind;
            if (c.specialize_policy)
                missing += missing.empty() ? "specialize" : ", specialize";
            throw std::runtime_error("unsupported CBS actions in " + owner + " / " + c.identity + " (" + retained_why + "): " +
                                     missing);
        }
        const bool requested =
            intent == CbsIntent::install && payload.live_components.contains(c.identity);
        if (may_install)
            for (const auto &dep : c.dependencies)
                if (dep.installed_prerequisite)
                    require(registry.installed_family(*dep.prerequisite),
                            "conditional_dependency (prerequisite not installed: " + dep.identity + ")");
        if (requested && c.inf_staged_driver)
        {
            // Offline DISM stages the update as a new package and removes the
            // old one (tsprint 9278: tsprint.inf_arm64_359d9bb8fec621df replaces
            // b69571423086e312 in the reference). Its name hash is not derivable
            // from the package; this one is fixed by the signed manifest.
            c.replaced_repository = registry.inf_staged_repository(c);
            const auto digest = bytes_sha256(std::span<const uint8_t>(
                reinterpret_cast<const uint8_t *>(c.manifest_sha256.data()), c.manifest_sha256.size()));
            c.driver_repository = c.driver_inf + "_" + c.assembly.arch + "_" + digest.substr(0, 16);
            require(c.driver_repository != c.replaced_repository, "INF-staged driver repository collision");
        }
        if (requested && !c.driver_inf.empty())
            registry.require_driver_upgrade(c);
        auto winning = requested && registry.select_winner(c.assembly, native);
        if (winning)
            active.insert(c.identity);
        // A NonSxS component of an older version branch than its family's
        // active one is installed without winning: KB5143899's Package0012
        // 10253 installs product-d..coreuap-versioninfo 10.0.26100.10253
        // beside 10.26200.26100.10253, and DISM 10.0.28000 adds it to the 10.0
        // branch (default left at 10.0.26100.1) under the active 10.26200.
        else if (requested && (source.superseded_components || registry.newer_branch_active(c.assembly)))
            superseded.insert(c.identity);
        if (winning)
            for (auto &[dir, descriptor] : c.directories) {
                // Setup media's \sources (SKU-Foundation-Extra-Security.Resources:
                // sources\en-US, sources\etwproviders\en-US): the installed image
                // registers the component but has no \sources (the x64 base, and
                // the ja-JP DISM reference built on it).
                if (lowercase(dir).starts_with("$(runtime.bootdrive)\\sources\\"))
                    continue;
                S dest;
                try {
                    dest = trial.destination(dir, c.assembly.arch);
                } catch (const std::runtime_error &e) {
                    throw std::runtime_error(S(e.what()) + " [" + c.identity + " directory]");
                }
                // A partial descriptor (a DACL only, no owner) only amends an
                // existing directory; offline CSI does not create it. The
                // Microsoft-serviced 1742 image has no \PerfLogs\Admin although
                // PLA declares it (D:P only); prefetch\ReadyBoot is the same form.
                if (!descriptor.empty()) {
                    auto partial = c.file_sddl.find(descriptor);
                    if (partial != c.file_sddl.end() && partial->second.starts_with("D:") &&
                        partial->second.find(':', 2) == S::npos && !trial.has_directory(dest))
                        continue;
                }
                std::vector<uint8_t> sd;
                bool created = false;
                if (!descriptor.empty()) {
                    auto def = c.file_sddl.find(descriptor);
                    require(def != c.file_sddl.end(), "missing CSI directory security");
                    if (def->second != "(inherit)") {
                        try {
                            // LG/LA name the image's account domain, which only an
                            // existing descriptor records (syncinfrastructure 9278:
                            // ProgramData\Microsoft\DeviceSync, kept as is by DISM).
                            std::optional<AccountDomainScope> domain;
                            if ((def->second.find(";LG)") != S::npos || def->second.find(";LA)") != S::npos) &&
                                trial.has_directory(dest))
                                domain.emplace(account_domain_in(trial.directory_security(dest)));
                            // A partial SDDL (only D:, or O: and D: without a group, as
                            // mobsync declares for an existing Tasks folder) keeps the
                            // missing parts of the existing directory's descriptor.
                            const bool groupless = def->second.starts_with("O:") &&
                                                   def->second.find("G:") == S::npos;
                            // An unprotected DACL on an existing directory keeps the
                            // inherited ACEs NTFS already holds (Vss\Writers).
                            const auto dacl = def->second.find("D:");
                            const bool unprotected =
                                dacl != S::npos &&
                                def->second.substr(dacl + 2, def->second.find('(', dacl) - dacl - 2)
                                        .find('P') == S::npos &&
                                trial.has_directory(dest);
                            // A missing implicit directory with a complete protected
                            // descriptor is created with it (CodeIntegrity's
                            // CIPolicies\Internal in the reference 1742 image).
                            if (c.borrowed_directories.contains(dir) && !trial.has_directory(dest) &&
                                def->second.starts_with("O:") && def->second.find("G:") != S::npos &&
                                def->second.find("D:P") != S::npos)
                                created = true;
                            if (created)
                                sd = file_security_descriptor(def->second);
                            else if (!trial.has_directory(dest) &&
                                     (c.borrowed_directories.contains(dir) || groupless ||
                                      (def->second.starts_with("D:") && def->second.find("O:") == S::npos &&
                                       def->second.find("G:") == S::npos))) {
                                // A missing directory whose descriptor relies on
                                // inheritance (spool\V4Dirs: "D:AI"; Sense's Task
                                // folder: no owner) takes what its parent propagates.
                                const auto parent = dest.substr(0, dest.rfind('/'));
                                sd = new_directory_security_descriptor(def->second, trial.directory_security(parent));
                                created = true;
                            }
                            else if(c.borrowed_directories.contains(dir) || groupless || unprotected || (def->second.starts_with("D:") && def->second.find("O:")==S::npos && def->second.find("G:")==S::npos))
                                sd=existing_directory_security_descriptor(def->second,trial.directory_security(dest));
                            else sd=file_security_descriptor(def->second);
                        } catch (const std::runtime_error &e) {
                            throw std::runtime_error(S(e.what()) + ": " + c.identity + " " + dir + " " + def->second);
                        }
                    }
                }
                trial.directory(dest, sd, created || !c.borrowed_directories.contains(dir),
                                c.uncompressed_directories.contains(dir),
                                c.directory_attributes.contains(dir) ? c.directory_attributes.at(dir)
                                                                     : 0);
            }
        try {
            if (std::any_of(c.files.begin(), c.files.end(), [](const auto &entry) {
                    return entry.first.find('/') != S::npos;
                })) {
                if (!c.driver_inf.empty()) {
                    require(winning, "nested driver has no live predecessor");
                    nested_driver_files.emplace(c.identity, registry.prepare_nested_driver(c, dict));
                } else {
                    // Other components keep subdirectories in their WinSxS store
                    // ("LKG.AccountsService\Assets\x.png"); destinationPath names
                    // the full target directory, so every such file is projected.
                    auto &projected_nested = nested_driver_files[c.identity];
                    for (const auto &[member, _] : c.files)
                        if (member.find('/') != S::npos)
                            projected_nested[member] = true;
                }
            }
            if (winning) {
                registry.apply(c, dict);
                registry.register_fusion(c);
            } else
                registry.verify_bindings(c, false, dict);
            wt_spill::log_hwm_jump("comp_apply:" + owner + "/" + c.identity);
        } catch (const std::system_error &e) {
            throw std::system_error(e.code(), "CSI registry " + owner + " / " + c.identity + ": " + e.what());
        } catch (const std::runtime_error &e) {
            throw std::runtime_error("CSI registry " + owner + " / " + c.identity + ": " + e.what());
        }
        if (!source.index && !source.cabinet) {
            for (auto &[name, file] : c.files)
                for (auto variant : {"/", "/n/", "/f/"})
                    labels.insert(c.identity + variant + name);
        }
        total += c.files.size();
        if (((++comp_idx & 7) == 0 && wt_spill::current_rss_mib() >= 420) ||
            wt_spill::current_rss_mib() >= 445) {
            source.metadata.clear_cache();
            trial.trim_live_hives(140U << 20);
            if (wt_spill::current_rss_mib() >= 460)
                registry.suspend_live_hives();
        }
    }
    wt_spill::log_hwm_jump("post_reg_apply:" + owner);
    auto t_s2 = now_tp();
    g_leaf_prof.reg_apply_ms += ms_diff(t_s1, t_s2);
    require(!payload.deployment_roots.empty() && total <= 16384,
            "unsupported number of files for a package projection");
    // Catalog membership of both the MUM and decoded manifests has already
    // been checked. Keep the originals for the same NTFS/registry transaction.
    trial.metadata("/Windows/servicing/Packages", payload.package_identity + ".mum", payload.mum);
    trial.package_catalog(payload.package_identity, payload.catalog);
    // An image with WinSxS\Backup (a client install.wim) keeps a copy of each
    // BootRecovery component there: its manifest as <store name>.manifest and
    // each file as <store name>_<file>_<low 32 bits of its CSI name hash>,
    // owned by SYSTEM with the folder's inherited DACL (ja-JP language pack,
    // DISM reference: eventlog.resources ..._wevtsvc.dll.mui_f41bf7b7).
    std::vector<uint8_t> backup_sd;
    std::vector<S> backups;
    if (backup)
        backup_sd = inherited_security_descriptor(trial.directory_security(backup_dir), false, "SY");
    for (auto &c : payload.components) {
        // The .NET Framework rollup has plain manifests. DISM stores them
        // compressed, so one an earlier rollup brought differs in form only.
        bool same_content = false;
        if (source.cabinet && c.stored_manifest.size() >= 4 && memcmp(c.stored_manifest.data(), "DCM\1", 4)) {
            std::vector<uint8_t> present;
            try {
                present = trial.read("/Windows/WinSxS/Manifests/" + c.identity + ".manifest", 32U << 20);
            } catch (const std::runtime_error &) { // a new one
            }
            same_content = present.size() >= 4 && !memcmp(present.data(), "DCM\1", 4) &&
                           decode_manifest(dict, present) == c.stored_manifest;
        }
        if (!same_content)
            trial.metadata("/Windows/WinSxS/Manifests", c.identity + ".manifest", c.stored_manifest);
        if (backup && c.boot_recovery && !already_stored.contains(c.identity)) {
            trial.store_file(backup_dir, c.identity + ".manifest", c.stored_manifest, backup_sd);
            backups.push_back(c.identity + ".manifest");
        }
        c.stored_manifest.clear();
        c.stored_manifest.shrink_to_fit();
        if (c.driver_inf != "ks.inf") {
            c.registry.clear();
            c.registry.shrink_to_fit();
        }
    }
    if (!source.index && !source.cabinet && !labels.empty())
        local = build_patch_index(package, labels);
    const auto &ranges = source.index ? *source.index : local;
    J out;
    size_t files = 0, reverse_files = 0, null_files = 0;
    uint64_t sidecar_bytes = 0;
    uint64_t bytes = 0;
    std::set<S> projected, driver_live;
    if (!source.staged_store)
        for (const auto &c : payload.components)
            if (c.migration_manifest && intent == CbsIntent::install && payload.live_components.contains(c.identity))
                source.migration_manifests.push_back(c.identity + ".manifest");
    if (source.staged_store) {
        std::vector<S> members;
        for (const auto &c : payload.components) {
            for (const auto &[name, file] : c.files)
                members.push_back(c.identity + "/" + name);
            if (c.migration_manifest)
                source.migration_manifests.push_back(c.identity + ".manifest");
        }
        source.metadata.prefetch_members(members);
    }
    auto t_s3 = now_tp();
    g_leaf_prof.meta_cat_ms += ms_diff(t_s2, t_s3);
    long long pkg_restore_ms = 0;
    if (!pipeline_opt) {
        pipeline_opt.emplace(source, trial, ranges, &payload.catalog);
        for (auto &c : payload.components) {
            const bool fusion = c.assembly.token == "6595b64144ccf1df";
            const bool needs_dcs = !source.cabinet && backup && c.boot_recovery && !already_stored.contains(c.identity);
            for (auto &[name, file] : c.files)
                pipeline_opt->add(c.identity, name, file, fusion, needs_dcs);
        }
    }
    RestorePipeline &pipeline = *pipeline_opt;
    wt_spill::log_hwm_jump("pre_restore:" + owner);
    // The lexicons of the Chinese Pinyin IME come in an amd64 and an x86 component
    // for one directory, \Windows\InputMethod\CHS. The live file is a link of the
    // x86 copy and the amd64 one stays in WinSxS, in the x64 26200.8037 media and
    // after DISM added KB5143899 to it.
    const auto twin_key = [](const CsiIdentity &a) {
        return lowercase(a.name + "|" + a.version + "|" + a.language + "|" + a.token);
    };
    std::map<S, const CbsComponent *> x86_twins;
    for (const auto &c : payload.components)
        if (c.assembly.arch == "x86" && c.driver_inf.empty() && active.contains(c.identity))
            x86_twins.emplace(twin_key(c.assembly), &c);
    const auto x86_holds = [&](const CbsComponent &c, const S &name, const ComponentFile &file, const S &dest) {
        if (c.assembly.arch != "amd64" || !c.driver_inf.empty() || file.mutable_system_data || !file.links.empty())
            return false;
        const auto twin = x86_twins.find(twin_key(c.assembly));
        if (twin == x86_twins.end())
            return false;
        const auto same = twin->second->files.find(name);
        return same != twin->second->files.end() && same->second.digest == file.digest &&
               same->second.live_name == file.live_name && !same->second.destination.empty() &&
               lowercase(trial.destination(same->second.destination, "x86")) == lowercase(dest);
    };
    for (auto &c : payload.components) {
        try {
        std::map<S, uint32_t> file_flags;
        std::vector<uint8_t> staged_inf;
        uint64_t staged_bytes = 0;
        if (byte_progress) {
            uint64_t comp_est = 0;
            for (const auto &[name, _] : c.files)
                comp_est += estimate_file_lower_bound(source, ranges, c.identity, name);
            uint64_t pre_counted = 0;
            if (pre_comp_est) {
                if (auto it = pre_comp_est->find(lowercase(c.identity)); it != pre_comp_est->end()) {
                    pre_counted = it->second;
                    pre_comp_est->erase(it);
                }
            }
            byte_progress->begin_component(c.identity, comp_est, pre_counted);
        }
        for (auto &[name, file] : c.files) {
            const uint64_t file_est =
                byte_progress ? estimate_file_lower_bound(source, ranges, c.identity, name) : 0;
            const bool new_attributed =
                file.dos_attributes &&
                !trial.file_attributes(c.identity, file.name, file.dos_attributes, false);
            const uint64_t est = pipeline.estimated_size(file);
            if (est > (48ULL << 20)) {
                source.metadata.clear_cache();
                registry.suspend_live_hives();
            } else if ((est > (24ULL << 20) && wt_spill::current_rss_mib() >= 415) ||
                       wt_spill::current_rss_mib() >= 440) {
                source.metadata.clear_cache();
                if (wt_spill::current_rss_mib() >= 465)
                    registry.suspend_live_hives();
            }
            auto t_r0 = now_tp();
            auto restored = pipeline.take(file);
            pkg_restore_ms += ms_diff(t_r0, now_tp());
            const unsigned kind = restored.kind;
            auto &data = restored.data;
            auto &sidecar = restored.sidecar;
            const auto &data_blob = restored.data_blob;
            const auto &sidecar_blob = restored.sidecar_blob;
            const size_t data_sz = restored.data_size();
            const size_t sidecar_sz = restored.sidecar_size();
            if (byte_progress)
                byte_progress->note_file_size(data_sz, file_est);
            auto materialize_data = [&]() -> const std::vector<uint8_t> & {
                if (data_blob && data.empty())
                    data = data_blob->read_all();
                return data;
            };
            if (c.inherited_xml.contains("mvid") && c.assembly.arch == "arm64" &&
                lowercase(name).ends_with(".dll") && lowercase(file.destination) == "$(runtime.system32)\\")
                verify_native_arm64_dll(materialize_data());
            // A WOW copy's task runs the native program; its own files are x86.
            if (c.assembly.arch == "arm64" && std::ranges::any_of(c.tasks, [&](const auto &t) {
                    return t.canonical_task && t.com_class.empty() && t.module == name;
                }))
                verify_native_arm64_executable(materialize_data());
            try {
                if (!data_blob || registry.needs_event_module(c.identity, file.name))
                    registry.verify_event_module(c.identity, file.name, materialize_data());
                if (!c.timezone_resources.empty() && lowercase(file.name) == c.timezone_resources)
                    registry.refresh_timezone_names(materialize_data());
            } catch (const std::runtime_error &e) {
                throw std::runtime_error("compiled registration " + c.identity + "/" + file.name + ": " +
                                         e.what());
            }
            if (file.pe_trust != PeCatalogTrust::none) {
                if (restored.pe_verified) {
                    trial.verify_package_catalog(payload.package_identity, payload.catalog);
                } else {
                    const auto &mdata = materialize_data();
                    const bool carried = c.boot_recovery && kind == 3 && !restored.has_sidecar();
                    const bool fusion = c.assembly.token == "6595b64144ccf1df";
                    try {
                        if (mdata.size() >= 2 && mdata[0] == 'M' && mdata[1] == 'Z')
                            (void)verify_pe_catalog_pages(payload.catalog, mdata,
                                                          file.pe_trust == PeCatalogTrust::image_and_pages && !fusion,
                                                          file.drm_level);
                        else {
                            std::array<uint8_t, 32> want_raw{};
                            unsigned n = 0;
                            require(EVP_Digest(mdata.data(), mdata.size(), want_raw.data(), &n, EVP_sha256(), nullptr) == 1 &&
                                    n == 32 && catalog_contains_subject(payload.catalog, want_raw),
                                    "package catalog does not list the signed file: " + c.identity + "/" + file.name);
                        }
                        trial.verify_package_catalog(payload.package_identity, payload.catalog);
                    } catch (const std::runtime_error &) {
                        if (!carried)
                            throw;
                    }
                }
            }
            const bool nested = name.find('/') != S::npos;
            const bool nested_live = !nested || nested_driver_files.at(c.identity).at(name);
            // An x86/arm driver staged for WOW clients lives only in the DriverStore
            // (ntprint.inf_x86_...\I386 or ntprint.inf_arm_...\arm) and WinSxS, never in a live directory.
            S dest;
            try {
                if (!file.destination.empty() && active.contains(c.identity) && nested_live &&
                    !((c.assembly.arch == "x86" || c.assembly.arch == "arm") && !c.driver_inf.empty())) {
                    S raw_dest = file.destination;
                    if (lowercase(raw_dest) == "$(runtime.system32)\\spool\\drivers\\%ws\\3\\") {
                        const S spool_arch = c.assembly.arch == "arm64" ? "arm64"
                                             : c.assembly.arch == "amd64" ? "x64"
                                             : c.assembly.arch == "arm" ? "arm" : "w32x86";
                        raw_dest = "$(runtime.system32)\\spool\\drivers\\" + spool_arch + "\\3\\";
                    }
                    dest = trial.destination(raw_dest, c.assembly.arch);
                }
            } catch (const std::runtime_error &e) {
                throw std::runtime_error(S(e.what()) + " [" + c.identity + "/" + file.name + "]");
            }
            // An INF-staged driver keeps its flat files in its repository, as a
            // declared driver's destination would; nested ones are aliased below.
            if (c.inf_staged_driver && active.contains(c.identity)) {
                staged_bytes += data_sz;
                if (file.inf_file)
                    staged_inf = materialize_data();
                if (!nested)
                    dest = "/Windows/System32/DriverStore/FileRepository/" + c.driver_repository;
            }
            // The projected name is the last path segment (a driver's
            // "arm64\x.dll" or an app's "Pkg\Assets\x.png" under its full
            // destination directory).
            const S leaf = !file.live_name.empty() ? file.live_name
                           : nested ? file.name.substr(file.name.rfind('\\') + 1) : file.name;
            if (!nested_live)
                dest.clear(); // The driver is staged in FileRepository, not in a live spooler.
            if (!dest.empty() && !nested && x86_holds(c, name, file, dest))
                dest.clear();
            // Driver packages can name one live file each (mdmcxhv6.inf and
            // mdmcxpv6.inf both declare VSTBS26.SYS in System32\drivers, in
            // client-desktop-required-package001120 10248): only installing
            // the driver puts it there, and an x64 8037 image serviced by DISM
            // keeps neither (put leaves an uninstalled driver's file out).
            if (!dest.empty() && active.contains(c.identity)) {
                const auto key = lowercase(dest + "/" + leaf);
                if (!c.driver_inf.empty() && !key.starts_with("/windows/system32/driverstore/"))
                    require(!projected.contains(key) && (driver_live.insert(key), true),
                            "conflicting package projections");
                else
                    require(!driver_live.contains(key) && projected.insert(key).second,
                            "conflicting package projections");
            }
            std::vector<uint8_t> sd;
            // A staged (not projected) component only keeps the new template and
            // its recovery data in WinSxS; the live copy is not touched.
            const bool staged_template = file.mutable_system_data && !active.contains(c.identity) &&
                                         file.links.empty() && c.driver_inf.empty();
            // A template its predecessor did not declare (Defender PowerShell 7309:
            // MSFT_MpBehavioralNetworkBlockingRules.cdxml) gets its declared security on
            // the store copy and a separate working copy.
            const bool fresh_template = file.mutable_system_data && !staged_template && file.links.empty() &&
                                        c.driver_inf.empty() && registry.new_mutable_template(c, file, dict);
            // A language pack's en-US copy of a template the store already
            // registers (PerformanceCounterInfrastructureExecutable.Resources:
            // INF\PERFLIB\0409\perfc.dat; PackageManagement's resources DLLs)
            // is kept like any stored file.
            // So is the template of a component this image already installed at
            // this very version (KB5143899's Package0112 lists the zh-CN
            // PerformanceCounterInfrastructureExecutable.Resources 7705 that
            // x64 26100.8521 has; DISM leaves its DCS store copy of perfc.dat).
            const bool reinstalled_template = file.mutable_system_data && !source.superseded_components &&
                                              !fresh_template && active.contains(c.identity) &&
                                              registry.keep_stored_file(c, name, true);
            const bool stored_template = file.mutable_system_data &&
                                         ((source.superseded_components && !fresh_template &&
                                           registry.stored_component(c)) ||
                                          reinstalled_template);
            if (file.mutable_system_data && !staged_template && !fresh_template && !stored_template) {
                const auto &mdata = materialize_data();
                // Unchanged (kind 3), or a changed template with its PSFX
                // recovery delta (kind 1/2): only the store copy changes.
                // A lodctr template (INF\PERFLIB\0000\perfc.dat) changes only in the
                // store when the live copy already holds the new content (base and
                // reference both carry the 1591 counters there).
                const bool live_current =
                    file.lodctr_dat && (kind == 1 || kind == 2) &&
                    std::ranges::equal(trial.read(trial.destination(file.destination, c.assembly.arch) + "/" + file.name,
                                                  256U << 20),
                                       mdata);
                // A cabinet (the .NET Framework rollup: caspol.exe.config) has the
                // whole file, changed or not, and no recovery data.
                require((((kind == 3 || kind == 4 || (source.cabinet && !kind && !file.lodctr_dat)) &&
                          !restored.has_sidecar()) ||
                         ((!file.lodctr_dat || live_current) && (kind == 1 || kind == 2) && restored.has_sidecar())) &&
                            file.links.empty() && c.driver_inf.empty(),
                        "changed mutable system template requires an explicit update policy: " + c.identity +
                            "/" + file.name + " (payload kind " + std::to_string(kind) + ", sidecar " +
                            std::to_string(sidecar_sz) + ", links " + std::to_string(file.links.size()) +
                            (c.driver_inf.empty() ? S{} : ", driver " + c.driver_inf) + ")");
                sd = registry.mutable_template_security(c, file, mdata, dict, kind != 3 && kind != 4);
            } else if (!file.descriptor.empty()) {
                auto def = c.file_sddl.find(file.descriptor);
                require(def != c.file_sddl.end() && !def->second.empty(),
                        "unresolved component file security descriptor");
                // An unprotected declaration inherits from the directory the
                // file is projected into (its first link when it has no
                // destination of its own); a WinSxS-only copy keeps it as declared.
                S parent = dest;
                if (parent.empty() && active.contains(c.identity) && !file.links.empty()) {
                    const auto target = trial.destination(file.links.front(), c.assembly.arch);
                    parent = target.substr(0, target.rfind('/'));
                }
                // A new template's working copy in a directory the image lacks
                // (INF\PERFLIB\0411 of a language pack): CSI creates it, its
                // security inherited from its parent.
                if (fresh_template && !parent.empty() && !trial.has_directory(parent))
                    trial.directory(parent, {}, false, false, 0);
                if (def->second != "(inherit)") {
                    sd = file_security_descriptor(def->second);
                    if (!parent.empty() && !(sd[3] & 0x10)) // unprotected DACL (SE_DACL_PROTECTED clear)
                        sd = inherited_file_security_descriptor(def->second, trial.directory_security(parent));
                }
            }
            auto put_any = [&](const S &target_dir, const S &target_alias = {}) {
                if (data_blob)
                    trial.put_blob(c.identity, file.name, target_dir, *data_blob, sd, target_alias, file.digest);
                else
                    trial.put(c.identity, file.name, target_dir, data, sd, target_alias, file.digest);
            };
            auto versioned_any = [&] {
                if (data_blob)
                    trial.versioned_file_blob(c.identity, file.name, *data_blob, sd);
                else
                    trial.versioned_file(c.identity, file.name, data, sd);
            };
            if ((!active.contains(c.identity) || source.superseded_components || reinstalled_template) &&
                // A template may be nested (the .NET Framework's GAC\dfsvc.exe.config),
                // or staged already (its vbc.rsp 10.0.27000.360 on x64 26200.8037).
                (!file.mutable_system_data || stored_template || staged_template) &&
                (!nested || stored_template || staged_template) && c.driver_inf.empty() &&
                registry.keep_stored_file(c, name, active.contains(c.identity))) {
                // Staged again; the store keeps its copy (the payload was
                // verified above against the signed manifest's digest).
            } else if (stored_template) {
                throw std::runtime_error("stored mutable template differs from the store: " + c.identity + "/" +
                                         file.name);
            } else if (staged_template) {
                versioned_any();
            } else if (file.mutable_system_data) {
                versioned_any();
                if (fresh_template)
                    trial.working_copy(trial.destination(file.destination, c.assembly.arch), leaf,
                                       materialize_data(), sd);
                // CSI updates a live copy the machine did not change: all 44 changed
                // templates of the x64 26200.8037 media (msclmd.dll, vulkan-1.dll,
                // Defender's PowerShell modules), and 14 of 15 after DISM added
                // KB5143899 to it (the other, a merged desktop.ini, differed before).
                else if (!file.lodctr_dat)
                    trial.refresh_working_copy(trial.destination(file.destination, c.assembly.arch), leaf,
                                               registry.earlier_templates(c, file.name), materialize_data());
                trial.check_mutable_template(c.identity, lowercase(file.name), sd,
                                             trial.destination(file.destination, c.assembly.arch), file.live_name);
            } else if (nested) {
                if (!dest.empty())
                    put_any(dest);
                else if (c.driver_inf.empty()) // staged: only the WinSxS copy
                    versioned_any();
            } else if (dest.empty() || !active.contains(c.identity)) {
                versioned_any();
            } else
                put_any(dest, file.live_name);
            if (active.contains(c.identity)) {
                for (const auto &path : file.links) {
                    auto target = trial.destination(path, c.assembly.arch);
                    auto slash = target.rfind('/');
                    require(slash != S::npos && slash > 0 && slash + 1 < target.size(),
                            "invalid component link target");
                    if (!dest.empty() && lowercase(target) == lowercase(dest + "/" + leaf))
                        continue;
                    require(projected.insert(lowercase(target)).second,
                            "conflicting component hardlink: " + target + " (" + file.name + ")");
                    put_any(target.substr(0, slash), target.substr(slash + 1));
                }
            }
            if (!c.driver_inf.empty() && active.contains(c.identity)) {
                auto repository = "/Windows/System32/DriverStore/FileRepository/" + c.driver_repository;
                // The x86/arm WOW INF stays in its repository: /Windows/INF holds the native one.
                auto alias = file.inf_file && c.assembly.arch != "x86" && c.assembly.arch != "arm"
                                 ? S("/Windows/INF")
                                 : repository;
                if (nested)
                    // x64 8037's repositories nest Amd64 (11 of 12; one amd64).
                    alias += c.assembly.arch == "x86"     ? "/I386"
                             : c.assembly.arch == "amd64" ? "/Amd64"
                             : c.assembly.arch == "arm"   ? "/arm"
                                                          : "/arm64";
                if (lowercase(alias) != lowercase(dest)) {
                    require(projected.insert(lowercase(alias + "/" + leaf)).second,
                            "conflicting inbox driver projection");
                    put_any(alias);
                }
            }
            if (file.dos_attributes)
                (void)trial.file_attributes(c.identity, file.name, file.dos_attributes, new_attributed);
            if(active.contains(c.identity) && c.efi_transports.contains(name))
                registry.project_efi_transport(c.identity, name, materialize_data());
            uint32_t flags = 1;
            if (kind == 1 || kind == 2) {
                require(restored.has_sidecar(), "missing PSFX recovery data");
                // On an uncompacted BootRecovery installation the null delta
                // is represented by the full, verified unnamed DATA stream.
                // The factory index still records 0x201, without an n/ copy.
                if (!(c.boot_recovery && kind == 1)) {
                    if (sidecar_blob)
                        trial.delta_resource_blob(c.identity, file.name, kind == 1 ? 'n' : 'r', *sidecar_blob);
                    else
                        trial.delta_resource(c.identity, file.name, kind == 1 ? 'n' : 'r', sidecar);
                    sidecar_bytes += sidecar_sz;
                }
                if (kind == 1) {
                    flags |= 0x200;
                    ++null_files;
                } else {
                    flags |= 0x100;
                    ++reverse_files;
                }
            }
            if (c.boot_recovery) {
                if (kind == 3 && !restored.has_sidecar()) {
                    // No PSF record exists for an unchanged versioned file.
                    // A complete verified plain predecessor supplies recovery;
                    // the CSI record stays 1 and no n/ or r/ file is created.
                    registry.verify_carried_recovery_file(c, file, materialize_data(), dict);
                } else if (kind == 0 || kind == 4) {
                    // A complete (non-delta) payload, or one identical to its delta
                    // basis (DeviceGuard.admx 9444), verified against the
                    // manifest digest above, is stored plain: the factory
                    // records it as 1 with no n/ or r/ recovery file.
                    require(!restored.has_sidecar() && flags == 1, "unexpected recovery data for a full payload");
                } else {
                    require((kind == 1 || kind == 2) && restored.has_sidecar(),
                            "unsupported BootRecovery payload without a verified delta: " + name);
                }
                if (backup && already_stored.contains(c.identity)) {
                    // Its copy is already in WinSxS\Backup.
                } else if (backup) {
                    // The copy holds the whole file. From a package cabinet it is
                    // stored as is (ja-JP language pack: wevtsvc.dll.mui, 11264
                    // bytes). From a PSFX payload, whatever its kind, it is stored as
                    // is under 4096 bytes and DCS-compressed from 4096 bytes on
                    // (KB5143899 on 26200.8037 Pro: 48 files of 91-3909 bytes plain,
                    // 1198 of 4096 bytes and more DCS with 1 MiB blocks, reverse-delta
                    // payloads such as dwmcore.dll and full ones alike).
                    const S leaf = lowercase(file.name);
                    require(leaf.find_first_of("/\\") == S::npos, "unsupported nested BootRecovery backup: " + name);
                    char tag[9];
                    std::snprintf(tag, sizeof tag, "%08x", unsigned(csi_string_hash(leaf) & 0xffffffffU));
                    if (data_blob) {
                        if (source.cabinet || data_sz < 4096)
                            trial.store_file_blob(backup_dir, c.identity + "_" + leaf + "_" + tag, *data_blob, backup_sd);
                        else {
                            auto packed = psfx::pack_dcs_blob(*data_blob);
                            trial.store_file_blob(backup_dir, c.identity + "_" + leaf + "_" + tag, *packed, backup_sd);
                        }
                    } else if (!restored.dcs_backup.empty()) {
                        trial.store_file(backup_dir, c.identity + "_" + leaf + "_" + tag,
                                         restored.dcs_backup, backup_sd);
                    } else {
                        trial.store_file(backup_dir, c.identity + "_" + leaf + "_" + tag,
                                         source.cabinet || data.size() < 4096 ? data : psfx::pack_dcs(data),
                                         backup_sd);
                    }
                    backups.push_back(c.identity + "_" + leaf + "_" + tag);
                } else
                    trial.check_recovery_stream(c.identity, file.name, data_sz);
            }
            file_flags.emplace(name, flags);
            bytes += data_sz;
            if (byte_progress)
                byte_progress->advance_file(data_sz, file_est, true);
            if (data_sz > (32U << 20)) {
                data.clear();
                data.shrink_to_fit();
                sidecar.clear();
                sidecar.shrink_to_fit();
                wt_spill::trim_heap();
            }
            if (progress)
                progress("verify_ntfs_projection", ++files, total);
        }
        if (byte_progress)
            byte_progress->finish_component();
        if (c.inf_staged_driver && active.contains(c.identity)) {
            require(!staged_inf.empty(), "INF-staged driver has no INF payload: " + c.identity);
            registry.stage_inf_driver(c, staged_inf, staged_bytes);
        }
        if (!c.driver_inf.empty() && active.contains(c.identity))
            registry.verify_driver(c);
        registry.stage_content(c, file_flags, active.contains(c.identity));
        if (active.contains(c.identity) && c.inherited_xml.contains("bfsvc"))
            trial.service_boot_files();
        } catch (const std::system_error &) {
            throw;
        } catch (const std::runtime_error &e) {
            // Name the component when the message does not already.
            if (S(e.what()).find(c.identity) == S::npos)
                throw std::runtime_error(S(e.what()) + " [" + c.identity + "]");
            throw;
        }
    }
    auto t_s4 = now_tp();
    g_leaf_prof.restore_ms += pkg_restore_ms;
    g_leaf_prof.ntfs_put_ms += std::max<long long>(0, ms_diff(t_s3, t_s4) - pkg_restore_ms);
    for (const auto &c : payload.components) {
        auto [it, fresh] = prior.emplace(c.identity, c.identity);
        require(fresh || it->second == c.identity, "conflicting assembly identity across packages");
    }
    out["reverse_files"] = Json::UInt64(reverse_files);
    out["null_delta_files"] = Json::UInt64(null_files);
    if (!backups.empty()) {
        out["recovery_backups"] = Json::Value(Json::arrayValue);
        for (const auto &b : backups)
            out["recovery_backups"].append(b);
    }
    out["recovery_bytes"] = Json::UInt64(sidecar_bytes);
    out["package"] = owner;
    out["previous_projection_dependencies"] = std::move(previous);
    const bool activate = intent == CbsIntent::install &&
                          active.size() + superseded.size() == payload.live_components.size();
    registry.stage_deployments(payload, external, activate, dict);
    if (intent == CbsIntent::install && !activate)
        for (const auto &c : payload.live_components)
            if (!active.contains(c) && !superseded.contains(c))
                throw std::runtime_error("required component is not the winning version: " + owner + " / " + c);
    if (action) {
        registry.register_selected_package(payload.package_identity, payload.self_update, *action,
                                           &payload);
    } else {
        if (activate)
            registry.register_installed_leaf(payload);
        else
            registry.register_staged_package(payload);
    }
    out["registry"] = registry.commit();
    out["scope"] = activate ? "cbs_leaf_install" : "cbs_content_staging";
    out["package_state_committed"] = true;
    out["files"] = Json::UInt64(files);
    out["bytes"] = Json::UInt64(bytes);
    out["components"] = Json::UInt64(payload.components.size());
    out["external_dependencies"] = J(Json::arrayValue);
    for (const auto &[_, dep] : external)
        out["external_dependencies"].append(dep);
    out["servicing_applied"] = false;
    g_leaf_prof.reg_commit_ms += ms_diff(t_s4, now_tp());
    return out;
}
// feature: DISM /Add-Package of a Feature on Demand (image add-package). Each
// installed package also gets its PackageDetect and CapabilityIndex entries, and
// a child a newer installed version supersedes keeps its state with an owner edge.
J apply_package(LcuSource &source, const S &owner, ServicingDisk &trial, std::map<S, S> &prior,
                UupProgress progress, CbsIntent intent, bool feature = false) {
    CbsPackages inventory;
    CbsOwners owners;
    auto id = read_cbs_identity([&](const S &p) { return trial.read(p, 256U << 20); }, "", &inventory,
                                nullptr, intent == CbsIntent::install ? &owners : nullptr);
    require(!id["reboot_pending"].asBool() && !id["packages_pending"].asBool(),
            "unfinished CBS transaction");
    const S native = id["architecture"].asString();
    auto check_target = [&](const S &name) {
        require(std::count(name.begin(), name.end(), '~') == 4, "invalid CBS package identity");
        auto start = name.find('~', name.find('~') + 1) + 1;
        auto arch = lowercase(name.substr(start, name.find('~', start) - start));
        require(arch == native || arch == native + ".x86" || arch == native + ".arm",
                "CBS package architecture mismatch");
    };
    check_target(owner);
    const bool install = intent == CbsIntent::install;
    auto plan = select_package_content(source.metadata, inventory, owner, install, owners);
    for (const auto &item : plan["existing_identities"]) {
        auto name = item.asString();
        check_target(name);
        auto mum = trial.package_mum(name);
        auto cat = trial.read("/Windows/servicing/Packages/" + name + ".cat", 64U << 20);
        (void)verify_cbs_package_metadata(name, mum, cat);
    }
    const S phase_name = install ? "install_package_content" : "stage_package_content";
    PayloadProgressTracker byte_progress(
        phase_name, plan["packages"].size(), 0,
        [&](const J &ev) { emit_progress_json(ev, progress); });
    byte_progress.emit_start();
    J results(Json::arrayValue);
    for (const auto &step : plan["packages"]) {
        auto name = step["package"].asString();
        check_target(name);
        require(feature || !step.isMember("superseded"),
                "CBS dependency is superseded by a newer installed version: " + name);
        if (step["kind"] == "payload") {
            auto leaf = apply_leaf(source, name, trial, prior,
                                   plan["packages"].size() > 1 ? nullptr : progress,
                                   intent, native, nullptr, feature, &byte_progress);
            auto state = leaf["registry"]["package_state"].asUInt();
            require(!install || state == 112 || state == 128,
                    "CBS required payload did not reach Installed: " + name);
            if (feature && install) {
                RegistryTransaction indexes(trial);
                S identity;
                auto action = package_indexes(source.metadata.read(name + ".mum", 32U << 20), nullptr, &identity);
                if (lowercase(identity) != lowercase(name))
                    throw std::runtime_error("package MUM identity mismatch");
                indexes.register_package_indexes(identity, action);
                leaf["indexes"] = indexes.commit();
            }
            results.append(std::move(leaf));
        } else {
            auto mum = source.metadata.read(name + ".mum", 32U << 20);
            auto cat = source.metadata.catalog(name);
            // A Feature on Demand container is new to the image: it takes the
            // name its MUM spells, as DISM writes it (OpenSSH-Server-Package~...).
            S id = name;
            if (feature) {
                (void)package_indexes(mum, nullptr, &id);
                if (lowercase(id) != lowercase(name))
                    throw std::runtime_error("package MUM identity mismatch");
            }
            cat = kept_catalog(trial, id, mum, std::move(cat));
            auto self = verify_cbs_package_metadata(id, mum, cat);
            trial.metadata("/Windows/servicing/Packages", id + ".mum", mum);
            trial.package_catalog(id, cat);
            std::vector<S> children;
            for (const auto &child : step["children"])
                children.push_back(child.asString());
            RegistryTransaction registry(trial);
            if (feature && install) {
                std::vector<S> superseded;
                for (const auto &child : step["superseded"])
                    superseded.push_back(child.asString());
                bool on_demand = false;
                auto indexes = package_indexes(mum, &on_demand);
                registry.register_feature_container(id, self, children, superseded, indexes, name == lowercase(owner),
                                                    on_demand && name == lowercase(owner));
            } else if (install)
                registry.register_installed_container(name, self, children);
            else
                registry.register_staged_container(name, self, children, false);
            J result;
            result["package"] = id;
            result["registry"] = registry.commit();
            result["scope"] = install ? "cbs_container_install" : "cbs_container_staging";
            result["package_state_committed"] = true;
            result["servicing_applied"] = false;
            results.append(std::move(result));
        }
        byte_progress.finish_item(results.size(), name);
    }
    if (results.size() == 1)
        return results[0];
    J result;
    result["scope"] = install ? "cbs_installed_package_closure" : "cbs_staged_package_closure";
    result["package_state_committed"] = true;
    result["existing_dependencies"] = plan["existing_packages"];
    if (feature)
        result["not_applicable"] = plan["not_applicable"];
    result["packages"] = std::move(results);
    result["servicing_applied"] = false;
    return result;
}
J execute_selected(LcuSource &source, const S &name, const CbsPackageAction &action, ServicingDisk &disk,
                   std::map<S, S> &prior, UupProgress progress, const S &arch,
                   PayloadProgressTracker *byte_progress = nullptr,
                   std::unordered_map<S, uint64_t> *pre_comp_est = nullptr) {
    source.metadata.prefetch_members({name + ".mum", name + ".cat"});
    auto mum = source.metadata.read(name + ".mum", 32U << 20);
    Sha hash;
    hash.add(mum.data(), mum.size());
    require(hash.finish() == action.mum_sha256, "CBS execution manifest differs from plan: " + name);
    if (action.component_updates.empty()) {
        auto cat = source.metadata.catalog(name);
        // A language pack's container takes the name its MUM spells, as its
        // payload packages do (DISM ja-JP: Microsoft-Windows-Telnet-Client-
        // Package~31bf3856ad364e35~amd64~ja-JP~10.0.26100.1).
        S id = name;
        if (source.superseded_components) {
            (void)package_indexes(mum, nullptr, &id);
            require(lowercase(id) == lowercase(name), "package MUM identity mismatch");
        }
        cat = kept_catalog(disk, id, mum, std::move(cat));
        auto self = verify_cbs_package_metadata(id, mum, cat);
        disk.metadata("/Windows/servicing/Packages", id + ".mum", mum);
        disk.package_catalog(id, cat);
        RegistryTransaction reg(disk);
        reg.register_selected_package(id, self, action, nullptr);
        return reg.commit();
    } else {
        return apply_leaf(source, name, disk, prior, progress,
                          action.state == 112 ? CbsIntent::install : CbsIntent::stage, arch, &action, false,
                          byte_progress, pre_comp_est);
    }
}
} // namespace
Json::Value apply_cbs_package(int msu, const std::string &owner, ServicingDisk &disk,
                              std::map<std::string, std::string> &prior, UupProgress progress,
                              CbsIntent intent) {
    LcuSource source(msu);
    auto result = apply_package(source, owner, disk, prior, progress, intent);
    disk.flush_catalogs();
    return result;
}
Json::Value apply_selected_cbs_package(int msu, const std::string &name, const CbsPackageAction &action,
                                       ServicingDisk &disk, std::map<std::string, std::string> &prior,
                                       UupProgress progress) {
    auto id = read_cbs_identity([&](const S &p) { return disk.read(p, 256U << 20); }, "");
    require(!id["reboot_pending"].asBool() && !id["packages_pending"].asBool(),
            "unfinished CBS transaction");
    auto native = id["architecture"].asString();
    require(name.find("~" + native + "~") != S::npos || name.find("~" + native + ".x86~") != S::npos,
            "selected package architecture mismatch");
    LcuSource src(msu);
    auto result = execute_selected(src, name, action, disk, prior, progress, native);
    disk.flush_catalogs();
    return result;
}
static void require_update_space(const ServicingDisk &disk, uint64_t package, bool ignore_reserve);
namespace {
J verify_package_projection(const std::vector<S> &a, UupProgress progress) {
    const bool staging = a.size() > 1 && a[1] == "--stage-only";
    const size_t start = staging ? 2 : 1;
    require(a.size() >= start + 4 && a.size() <= start + 66 && (a.size() - start) % 2 == 0 &&
                a[a.size() - 2] == "--from-disk",
            "expected [--stage-only] MSU CBS_PACKAGE [MSU CBS_PACKAGE ...] --from-disk DISK");
    Fd disk(a.back(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk trial(disk.n);
    ServicingDisk::NtfsCacheScope ntfs_cache;
    std::map<S, S> prior;
    J steps(Json::arrayValue);
    S cached_path;
    std::unique_ptr<Fd> msu;
    std::unique_ptr<LcuSource> source;
    for (size_t i = start; i < a.size() - 2; i += 2) {
        if (cached_path != a[i] || !source) {
            source.reset();
            msu = std::make_unique<Fd>(open(a[i].c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
            source = std::make_unique<LcuSource>(msu->n);
            cached_path = a[i];
            if (i + 2 < a.size() - 2 && a[i + 2] == a[i])
                source->index_payloads();
        }
        auto step = apply_package(*source, a[i + 1], trial, prior, progress,
                                  staging ? CbsIntent::stage : CbsIntent::install);
        trial.flush_catalogs();
        step["private_changed_bytes"] = Json::UInt64(trial.changed_bytes());
        steps.append(std::move(step));
    }
    if (steps.size() == 1)
        return steps[0];
    J out;
    out["scope"] = "cbs_package_transaction";
    out["package_state_committed"] = true;
    out["steps"] = std::move(steps);
    out["servicing_applied"] = false;
    out["private_changed_bytes"] = Json::UInt64(trial.changed_bytes());
    return out;
}
J verify_stack_projection(const std::vector<S> &a, UupProgress progress) {
    require(a.size() >= 6 && a.size() <= 30 && (a.size() - 3) % 3 == 0 &&
                a[a.size() - 2] == "--from-disk",
            "expected MSU STACK_SHA256 STACK_VERSION [MSU SHA256 VERSION ...] --from-disk DISK");
    Fd fd(a.back(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk disk(fd.n);
    ServicingDisk::NtfsCacheScope ntfs_cache;
    J steps(Json::arrayValue);
    for (size_t i = 1; i < a.size() - 2; i += 3) {
        require(digest_id(a[i + 1]), "expected SSU SHA-256");
        Fd msu(a[i], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        StackContents archive(msu.n, locate_msu(msu.n).stack, a[i + 1]);
        CbsPackages packages;
        auto identity =
            read_cbs_identity([&](const S &p) { return disk.read(p, 256U << 20); }, "", &packages);
        require(!identity["reboot_pending"].asBool() && !identity["packages_pending"].asBool(),
                "unfinished CBS transaction");
        auto plan =
            select_stack_packages(archive, packages, identity["architecture"].asString(), a[i + 2]);
        steps.append(stage_stack(disk, archive, plan, progress));
    }
    if (steps.size() == 1)
        return steps[0];
    J result;
    result["steps"] = std::move(steps);
    result["private_changed_bytes"] = Json::UInt64(disk.changed_bytes());
    result["servicing_applied"] = false;
    result["scope"] = "servicing_stack_staging";
    return result;
}
J desktop_servicing_plan(Cabinet &aggregate, const S &arch, const S &base, const S &target,
                         const J &files, const std::map<S, S> &keys) {
    J plan;
    plan["scope"] = "desktop_cumulative_updates";
    plan["base_version"] = base;
    plan["target_version"] = target;
    plan["architecture"] = arch;
    plan["steps"] = J(Json::arrayValue);
    std::map<S, J> by_target;
    std::map<S, J> loose_by_target;
    struct LooseSsu {
        std::array<uint64_t, 4> ver{};
        S version;
        J member;
    };
    std::map<S, LooseSsu> loose_ssu_by_from;
    std::map<std::array<uint64_t, 3>, J> ekbs_by_build;
    std::map<std::array<uint64_t, 3>, J> legacy_ekbs_by_from;
    auto split_ver = [](const S &v) -> std::optional<std::array<uint64_t, 4>> {
        std::array<uint64_t, 4> out{};
        size_t at = 0;
        for (size_t idx = 0; idx < 4; ++idx) {
            auto dot = v.find('.', at);
            if ((idx < 3 && dot == S::npos) || (idx == 3 && dot != S::npos))
                return std::nullopt;
            auto part = v.substr(at, dot == S::npos ? S::npos : dot - at);
            if (part.empty() || part.size() > 10 || part.find_first_not_of("0123456789") != S::npos)
                return std::nullopt;
            out[idx] = number(part);
            if (dot != S::npos)
                at = dot + 1;
        }
        return out;
    };
    uint64_t inspected = 0;
    auto nested_xml = [&](Cabinet &c, const S &name) {
        auto data = c.member(name, 1U << 20);
        inspected += data.size();
        require(inspected <= 32U << 20, "servicing metadata exceeds budget");
        return parse(S(data.begin(), data.end()));
    };
    auto compatible = [&](xmlNode *r) {
        auto a = lowercase(attr(r, "BuildArch"));
        return named(r, "CompDB") && attr(r, "Product") == "Desktop" &&
               (a == arch || (arch == "amd64" && a == "x64"));
    };
    for (size_t i = 0; base != target && i < aggregate.count(); ++i) {
        S filename = aggregate.name(i), key = lowercase(filename);
        constexpr std::string_view ekb_prefix = "ekbupdatecompdb_kb", ekb_suffix = ".xml.cab";
        if (key.starts_with(ekb_prefix) && key.ends_with(ekb_suffix)) {
            auto digits = key.substr(ekb_prefix.size(), key.size() - ekb_prefix.size() - ekb_suffix.size());
            if (digits.empty() || digits.size() > 10 || digits.find_first_not_of("0123456789") != S::npos)
                continue;
            S kb = "KB" + digits;
            auto nested = aggregate.member(filename, 4U << 20);
            inspected += nested.size();
            require(inspected <= 32U << 20, "servicing metadata exceeds budget");
            Cabinet cab(nested);
            S xml_name;
            for (size_t j = 0; j < cab.count(); ++j) {
                auto n = lowercase(cab.name(j));
                if (n == lowercase("EKBUpdateCompDB_" + kb + ".xml")) {
                    xml_name = cab.name(j);
                    break;
                }
            }
            if (xml_name.empty())
                continue;
            auto db = nested_xml(cab, xml_name);
            auto root = xmlDocGetRootElement(db.get());
            if (!compatible(root) || attr(root, "Type") != "BuildUpdate")
                continue;
            auto ekb_from = attr(root, "OSVersion"), ekb_min = attr(root, "TargetOSVersion"),
                 ekb_target = attr(root, "EKBTargetVersion");
            auto from_v = split_ver(ekb_from);
            if (!from_v)
                continue;
            auto target_v = ekb_target.empty() ? std::nullopt : split_ver(ekb_target);
            if (!ekb_target.empty() && (!target_v || (*from_v)[2] == (*target_v)[2]))
                continue;
            S cab_name, cab_sha;
            uint64_t cab_size = 0;
            visit(child(root, "Packages"), "PayloadItem", [&](xmlNode *n) {
                auto ptype = attr(n, "PayloadType");
                auto ppath = attr(n, "Path");
                auto plower = lowercase(ppath);
                if (!plower.ends_with(".cab") || plower.ends_with("-baseless.cab"))
                    return;
                if (ptype != "PSFX" && ptype != "Canonical")
                    return;
                auto sha = sha256_b64(attr(n, "PayloadHash"));
                auto size = number(attr(n, "PayloadSize"));
                if (!digest_id(sha) || !keys.count(sha))
                    return;
                const auto &f = files[keys.at(sha)];
                if (lowercase(f["name"].asString()) != plower || !size || size != f["size"].asUInt64())
                    return;
                if (cab_sha.empty()) {
                    cab_name = ppath;
                    cab_sha = sha;
                    cab_size = size;
                }
            });
            if (cab_sha.empty())
                continue;
            J ekb;
            ekb["kb"] = kb;
            ekb["from"] = ekb_from;
            if (!ekb_min.empty())
                ekb["target_os_version"] = ekb_min;
            if (!ekb_target.empty())
                ekb["ekb_target_version"] = ekb_target;
            ekb["cab"] = cab_name;
            ekb["sha256"] = cab_sha;
            ekb["bytes"] = Json::UInt64(cab_size);
            if (target_v)
                ekbs_by_build[{(*target_v)[0], (*target_v)[1], (*target_v)[2]}] = std::move(ekb);
            else
                legacy_ekbs_by_from[{(*from_v)[0], (*from_v)[1], (*from_v)[2]}] = std::move(ekb);
            continue;
        }
        constexpr std::string_view loose_lcu_prefix = "lcucompdb_kb", xml_cab_suffix = ".xml.cab";
        if (key.starts_with(loose_lcu_prefix) && key.ends_with(xml_cab_suffix)) {
            auto digits = key.substr(loose_lcu_prefix.size(),
                                     key.size() - loose_lcu_prefix.size() - xml_cab_suffix.size());
            if (digits.empty() || digits.size() > 10 || digits.find_first_not_of("0123456789") != S::npos)
                continue;
            S kb = "KB" + digits;
            auto nested = aggregate.member(filename, 8U << 20);
            inspected += nested.size();
            require(inspected <= 32U << 20, "servicing metadata exceeds budget");
            Cabinet cab(nested);
            S xml_name;
            for (size_t j = 0; j < cab.count(); ++j) {
                if (lowercase(cab.name(j)) == lowercase("LCUCompDB_" + kb + ".xml")) {
                    xml_name = cab.name(j);
                    break;
                }
            }
            if (xml_name.empty())
                continue;
            auto db = nested_xml(cab, xml_name);
            auto root = xmlDocGetRootElement(db.get());
            if (!compatible(root) || attr(root, "Type") != "BuildUpdate")
                continue;
            auto feature = child(child(root, "Features"), "Feature");
            if (!feature || attr(feature, "Type") != "CumulativeUpdate" ||
                attr(feature, "FeatureID") != "CumulativeUpdate_" + kb)
                continue;
            auto input = attr(root, "OSVersion"), output = attr(root, "TargetOSVersion");
            if (input.empty() || output.empty() || input == output)
                continue;
            J meta_item, psf_item;
            bool bad = false;
            visit(child(root, "Packages"), "PayloadItem", [&](xmlNode *n) {
                if (!attr(n, "AltSourceName").empty())
                    return;
                auto ptype = attr(n, "PayloadType");
                auto ppath = attr(n, "Path");
                auto plower = lowercase(ppath);
                auto sha = sha256_b64(attr(n, "PayloadHash"));
                auto size = number(attr(n, "PayloadSize"));
                if (!digest_id(sha) || !keys.count(sha)) {
                    bad = true;
                    return;
                }
                const auto &f = files[keys.at(sha)];
                if (lowercase(f["name"].asString()) != plower || !size || size != f["size"].asUInt64()) {
                    bad = true;
                    return;
                }
                if (ptype == "ExpressCab" && (plower.ends_with(".wim") || plower.ends_with(".cab"))) {
                    if (!meta_item.isNull())
                        bad = true;
                    meta_item["name"] = ppath;
                    meta_item["sha256"] = sha;
                    meta_item["bytes"] = Json::UInt64(size);
                    meta_item["format"] = plower.ends_with(".cab") ? "cab" : "wim";
                } else if (ptype == "ExpressPSF" && plower.ends_with(".psf")) {
                    if (!psf_item.isNull())
                        bad = true;
                    psf_item["name"] = ppath;
                    psf_item["sha256"] = sha;
                    psf_item["bytes"] = Json::UInt64(size);
                } else {
                    bad = true;
                }
            });
            if (bad || meta_item.isNull() || psf_item.isNull())
                continue;
            J step;
            step["kb"] = kb;
            step["from"] = input;
            step["to"] = output;
            step["layout"] = "express";
            step["metadata"] = meta_item;
            step["psf"] = psf_item;
            step["bytes"] = Json::UInt64(meta_item["bytes"].asUInt64() + psf_item["bytes"].asUInt64());
            if (loose_by_target.size() < 64)
                loose_by_target.emplace(output, std::move(step));
            continue;
        }
        constexpr std::string_view loose_ssu_prefix = "ssucompdb_kb";
        if (key.starts_with(loose_ssu_prefix) && key.ends_with(xml_cab_suffix)) {
            auto digits = key.substr(loose_ssu_prefix.size(),
                                     key.size() - loose_ssu_prefix.size() - xml_cab_suffix.size());
            if (digits.empty() || digits.size() > 10 || digits.find_first_not_of("0123456789") != S::npos)
                continue;
            S kb = "KB" + digits;
            auto nested = aggregate.member(filename, 4U << 20);
            inspected += nested.size();
            require(inspected <= 32U << 20, "servicing metadata exceeds budget");
            Cabinet cab(nested);
            S xml_name;
            for (size_t j = 0; j < cab.count(); ++j) {
                if (lowercase(cab.name(j)) == lowercase("SSUCompDB_" + kb + ".xml")) {
                    xml_name = cab.name(j);
                    break;
                }
            }
            if (xml_name.empty())
                continue;
            auto db = nested_xml(cab, xml_name);
            auto root = xmlDocGetRootElement(db.get());
            if (!compatible(root) || attr(root, "Type") != "BuildUpdate")
                continue;
            auto feature = child(child(root, "Features"), "Feature");
            if (!feature || attr(feature, "Type") != "ServicingStackUpdate")
                continue;
            auto input = attr(root, "OSVersion"), output = attr(root, "TargetOSVersion");
            auto out_v = split_ver(output);
            if (input.empty() || !out_v)
                continue;
            J member;
            bool bad = false;
            visit(child(root, "Packages"), "PayloadItem", [&](xmlNode *n) {
                if (!attr(n, "AltSourceName").empty())
                    return;
                auto ptype = attr(n, "PayloadType");
                auto ppath = attr(n, "Path");
                auto plower = lowercase(ppath);
                if (ptype != "Canonical" || !plower.ends_with(".cab"))
                    return;
                auto sha = sha256_b64(attr(n, "PayloadHash"));
                auto size = number(attr(n, "PayloadSize"));
                if (!digest_id(sha) || !keys.count(sha)) {
                    bad = true;
                    return;
                }
                const auto &f = files[keys.at(sha)];
                if (lowercase(f["name"].asString()) != plower || !size || size != f["size"].asUInt64()) {
                    bad = true;
                    return;
                }
                if (!member.isNull())
                    bad = true;
                member["name"] = ppath;
                member["type"] = ptype;
                member["sha256"] = sha;
                member["bytes"] = Json::UInt64(size);
            });
            if (bad || member.isNull())
                continue;
            auto it = loose_ssu_by_from.find(input);
            if (it == loose_ssu_by_from.end() || *out_v > it->second.ver)
                loose_ssu_by_from[input] = LooseSsu{*out_v, output, std::move(member)};
            continue;
        }
        constexpr std::string_view prefix = "outer.aggregatedmetadata_kb", suffix = ".cab";
        if (!key.starts_with(prefix) || !key.ends_with(suffix))
            continue;
        auto digits = key.substr(prefix.size(), key.size() - prefix.size() - suffix.size());
        require(!digits.empty() && digits.size() <= 10 &&
                    digits.find_first_not_of("0123456789") == S::npos,
                "invalid servicing bundle identifier");
        S kb = "KB" + digits;
        auto nested = aggregate.member(filename, 8U << 20);
        inspected += nested.size();
        require(inspected <= 32U << 20, "servicing metadata exceeds budget");
        Cabinet cab(nested);
        S lcu = "LCUCompDB_" + kb + ".xml", ssu;
        bool has_lcu = false;
        for (size_t j = 0; j < cab.count(); ++j) {
            auto name = lowercase(cab.name(j));
            has_lcu |= name == lowercase(lcu);
            if (name.starts_with("ssucompdb_kb") && name.ends_with(".xml")) {
                require(ssu.empty(), "ambiguous servicing stack in bundle");
                ssu = cab.name(j);
            }
        }
        if (!has_lcu)
            continue;
        auto db = nested_xml(cab, lcu);
        auto root = xmlDocGetRootElement(db.get());
        if (!compatible(root))
            continue;
        auto feature = child(child(root, "Features"), "Feature");
        require(attr(root, "Type") == "BuildUpdate" && feature &&
                    attr(feature, "Type") == "CumulativeUpdate" &&
                    attr(feature, "FeatureID") == "CumulativeUpdate_" + kb,
                "invalid cumulative update metadata");
        auto input = attr(root, "OSVersion"), output = attr(root, "TargetOSVersion");
        require(!input.empty() && !output.empty() && input != output, "invalid LCU version edge");
        auto bundle = nested_xml(cab, "CompDB_" + kb + "_bundle.xml");
        auto br = xmlDocGetRootElement(bundle.get());
        require(compatible(br) && attr(br, "Type") == "Supplemental" && attr(br, "OSVersion") == input,
                "LCU bundle does not match update");
        S name, sha;
        uint64_t size = 0;
        visit(child(br, "Packages"), "PayloadItem", [&](xmlNode *n) {
            if (attr(n, "PayloadType") != "Bundle")
                return;
            require(sha.empty(), "ambiguous LCU package");
            name = attr(n, "Path");
            sha = sha256_b64(attr(n, "PayloadHash"));
            size = number(attr(n, "PayloadSize"));
            require(digest_id(sha) && keys.count(sha), "MSU missing from locked UUP catalog");
            auto &f = files[keys.at(sha)];
            require(lowercase(name).ends_with(".msu") &&
                        lowercase(f["name"].asString()) == lowercase(name) && size &&
                        size == f["size"].asUInt64(),
                    "CompDB/FE3 bundle mismatch");
        });
        require(!sha.empty(), "missing LCU bundle");
        J step;
        step["kb"] = kb;
        step["from"] = input;
        step["to"] = output;
        step["msu"] = name;
        step["sha256"] = sha;
        step["bytes"] = Json::UInt64(size);
        auto payloads = [&](xmlNode *r, const char *role) {
            visit(child(r, "Packages"), "PayloadItem", [&](xmlNode *n) {
                require(sha256_b64(attr(n, "AltSourceHash")) == sha &&
                            lowercase(attr(n, "AltSourceName")) == lowercase(name),
                        "component belongs to another MSU");
                J member;
                member["name"] = attr(n, "Path");
                member["type"] = attr(n, "PayloadType");
                member["sha256"] = sha256_b64(attr(n, "PayloadHash"));
                member["bytes"] = Json::UInt64(number(attr(n, "PayloadSize")));
                require(digest_id(member["sha256"].asString()) && member["bytes"].asUInt64() <= size,
                        "invalid MSU member");
                step[role].append(std::move(member));
            });
            require(!step[role].empty(), "missing servicing payload");
        };
        payloads(root, "cumulative_update");
        if (!ssu.empty()) {
            auto stack = nested_xml(cab, ssu);
            auto sr = xmlDocGetRootElement(stack.get());
            auto sf = child(child(sr, "Features"), "Feature");
            require(compatible(sr) && attr(sr, "Type") == "BuildUpdate" && sf &&
                        attr(sf, "Type") == "ServicingStackUpdate",
                    "invalid servicing stack metadata");
            step["stack_version"] = attr(sr, "TargetOSVersion");
            payloads(sr, "servicing_stack");
        }
        require(by_target.size() < 64 && by_target.emplace(output, std::move(step)).second,
                "ambiguous LCU target");
    }
    for (auto &[target_ver, step] : loose_by_target) {
        if (by_target.contains(target_ver))
            continue;
        if (auto sit = loose_ssu_by_from.find(step["from"].asString()); sit != loose_ssu_by_from.end()) {
            step["stack_version"] = sit->second.version;
            step["servicing_stack"].append(sit->second.member);
            step["bytes"] = Json::UInt64(step["bytes"].asUInt64() + sit->second.member["bytes"].asUInt64());
        }
        if (by_target.size() < 64)
            by_target.emplace(target_ver, std::move(step));
    }
    S chain_base = base, chain_target = target;
    J matched_ekb;
    bool already_enabled = false;
    if (auto bv = split_ver(base), tv = split_ver(target); bv && tv && !by_target.contains(target)) {
        auto ekb_it = ekbs_by_build.find({(*tv)[0], (*tv)[1], (*tv)[2]});
        if (ekb_it != ekbs_by_build.end()) {
            auto fv = split_ver(ekb_it->second["from"].asString());
            if (fv && (*fv)[0] == (*bv)[0] && (*fv)[1] == (*bv)[1]) {
                auto prefix_str = std::to_string((*fv)[0]) + "." + std::to_string((*fv)[1]) + "." +
                                  std::to_string((*fv)[2]) + ".";
                if ((*bv)[2] == (*fv)[2] && (*bv)[2] != (*tv)[2]) {
                    chain_target = prefix_str + std::to_string((*tv)[3]);
                    matched_ekb = ekb_it->second;
                } else if ((*bv)[2] == (*tv)[2]) {
                    chain_base = prefix_str + std::to_string((*bv)[3]);
                    chain_target = prefix_str + std::to_string((*tv)[3]);
                    already_enabled = true;
                }
            }
        } else if ((*bv)[0] == (*tv)[0] && (*bv)[1] == (*tv)[1] && (*tv)[2] > (*bv)[2]) {
            auto leg_it = legacy_ekbs_by_from.find({(*bv)[0], (*bv)[1], (*bv)[2]});
            if (leg_it != legacy_ekbs_by_from.end()) {
                auto prefix_str = std::to_string((*bv)[0]) + "." + std::to_string((*bv)[1]) + "." +
                                  std::to_string((*bv)[2]) + ".";
                S cand_target = prefix_str + std::to_string((*tv)[3]);
                if (by_target.contains(cand_target)) {
                    chain_target = cand_target;
                    matched_ekb = leg_it->second;
                }
            }
        } else if ((*bv)[0] == (*tv)[0] && (*bv)[1] == (*tv)[1] && (*bv)[2] == (*tv)[2] &&
                   legacy_ekbs_by_from.size() == 1) {
            const auto &[fb, ekb] = *legacy_ekbs_by_from.begin();
            if (fb[0] == (*tv)[0] && fb[1] == (*tv)[1] && fb[2] < (*tv)[2]) {
                auto prefix_str = std::to_string(fb[0]) + "." + std::to_string(fb[1]) + "." +
                                  std::to_string(fb[2]) + ".";
                S cand_target = prefix_str + std::to_string((*tv)[3]);
                if (by_target.contains(cand_target)) {
                    chain_base = prefix_str + std::to_string((*bv)[3]);
                    chain_target = cand_target;
                    already_enabled = true;
                }
            }
        }
    }
    std::vector<J> reverse;
    std::set<S> visited;
    auto cursor = chain_target;
    while (cursor != chain_base) {
        require(visited.insert(cursor).second, "cyclic cumulative update chain");
        auto it = by_target.find(cursor);
        if (it == by_target.end())
            break;
        reverse.push_back(it->second);
        cursor = it->second["from"].asString();
    }
    const bool complete = cursor == chain_base && (!reverse.empty() || !matched_ekb.isNull() || base == target);
    plan["chain_complete"] = complete;
    if (complete) {
        if (!matched_ekb.isNull())
            plan["enablement"] = matched_ekb;
        auto tv = split_ver(target);
        for (size_t idx = 0; idx < reverse.size(); ++idx) {
            J step = reverse[reverse.size() - 1 - idx];
            const bool last = idx + 1 == reverse.size();
            if (already_enabled && tv) {
                if (auto sv = split_ver(step["to"].asString()))
                    step["image_to"] = std::to_string((*tv)[0]) + "." + std::to_string((*tv)[1]) + "." +
                                       std::to_string((*tv)[2]) + "." + std::to_string((*sv)[3]);
                if (idx == 0)
                    step["from"] = base;
            } else if (!matched_ekb.isNull() && last) {
                step["image_to"] = target;
                step["enablement"] = matched_ekb;
            }
            plan["steps"].append(std::move(step));
        }
    } else
        plan["missing_version"] = cursor;
    return plan;
}
struct ComposeOptions {
    S cache, output, language, edition, architecture = "arm64", catalog_build, disk, format = "qcow2", apps = "none";
    bool automatic = false;
    unsigned size_mib = 40960, sector_size = 512;
    bool offline = false, allow_http = false, base_only = false, dynamic = false;
    wt_parts::Reinstall anew{{}, {}, false};
    explicit ComposeOptions(const std::vector<S> &a) {
        const bool listing = a[0] == "variants";
        const bool planning = a[0] == "servicing-plan" || a[0] == "apps";
        automatic = !listing && (a.size() == 1 || a[1].starts_with("--"));
        if (!automatic) {
            if (a.size() < 3)
                argument_missing(listing ? "UPDATE REVISION" : "CATALOG LOCK");
            if (!listing && !digest_id(a[2]))
                argument_invalid("LOCK", a[2], "the id of a catalog lock (64 hexadecimal digits)");
        }
        std::set<S> seen;
        S size;
        for (size_t i = automatic ? 1 : 3; i < a.size(); ++i) {
            auto k = a[i];
            if ((listing && k != "--offline" && k != "--allow-http" && k != "--cache-dir") ||
                (planning && (k == "--output" || k == "--base-only" || k == "--size-mib" || k == "--format")))
                argument_unknown(k);
            if (!seen.insert(k).second)
                argument_repeated(k);
            if (k == "--offline")
                offline = true;
            else if (k == "--base-only")
                base_only = true;
            else if (k == "--allow-http")
                allow_http = true;
            else if (k == "--format-esp" && a[0] == "build")
                anew.format_esp = true;
            else if (k == "--dynamic" && a[0] == "build")
                dynamic = true;
            else {
                static const std::set<S> known{"--cache-dir", "--output",   "--format",      "--language", "--edition",
                                               "--apps",      "--size-mib", "--sector-size", "--disk",     "--architecture",
                                               "--catalog-build", "--esp", "--windows", "--windows-type"};
                if (!known.count(k))
                    argument_unknown(k);
                if (i + 1 >= a.size())
                    argument_missing(k);
                auto v = a[++i];
                if (k == "--architecture" && automatic) {
                    architecture = lowercase(v);
                    if (architecture != "arm64" && architecture != "amd64")
                        argument_invalid(k, v, "arm64, amd64");
                } else if (k == "--catalog-build" && automatic) {
                    uint32_t build = 0, revision = 0;
                    const char *end = v.data() + v.size();
                    auto first = std::from_chars(v.data(), end, build);
                    bool good = first.ec == std::errc{} && first.ptr != end && *first.ptr == '.';
                    if (good) {
                        auto second = std::from_chars(first.ptr + 1, end, revision);
                        good = second.ec == std::errc{} && second.ptr == end;
                    }
                    if (!good)
                        argument_invalid(k, v, "BUILD.REVISION, such as 26100.1");
                    catalog_build = v;
                } else if (k == "--disk" && a[0] == "servicing-plan")
                    disk = v;
                else if (k == "--esp" && a[0] == "build")
                    anew.esp = v;
                else if (k == "--windows" && a[0] == "build")
                    anew.windows = v;
                else if (k == "--windows-type" && a[0] == "build")
                    wt_parts::expect_type(v);
                else if (k == "--cache-dir")
                    cache = v;
                else if (k == "--output")
                    output = v;
                else if (k == "--format") {
                    format = lowercase(v);
                    if (format != "qcow2" && format != "raw" && format != "vhdx" && format != "wim" && format != "esd" &&
                        format != "iso")
                        argument_invalid(k, v, "qcow2, raw, vhdx, wim, esd, iso");
                } else if (k == "--language")
                    language = lowercase(v);
                else if (k == "--edition")
                    edition = lowercase(v);
                else if (k == "--apps" && !planning) {
                    if (v.empty() || v.size() > 16384)
                        argument_invalid(k, v, "none, preinstalled, or app ids separated by commas");
                    apps = lowercase(v);
                } else if (k == "--size-mib")
                    size = v;
                else if (k == "--sector-size") {
                    if (v != "512" && v != "4096")
                        argument_invalid(k, v, "512, 4096");
                    sector_size = v == "512" ? 512 : 4096;
                } else
                    argument_unknown(k); // for another uup command
            }
        }
        if (dynamic && format != "vhdx")
            argument_invalid("--format", format, "vhdx, which --dynamic is for");
        if (seen.count("--size-mib"))
            size_mib = unsigned(argument_number("--size-mib", size, 512, max_disk_mib(dynamic)));
        if (cache.empty())
            argument_missing("--cache-dir");
        if (listing)
            return;

        for (const auto &[k, v] : {std::pair<S, S>{"--language", language}, {"--edition", edition}}) {
            if (v.empty())
                argument_missing(k);
            if (v.size() > 96 || v.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-_") != S::npos)
                argument_invalid(k, v, "an id that `wintool uup variants` lists");
        }
        if (planning)
            return;
        // Installs into two partitions there are, instead of making a disk.
        if (!anew.esp.empty() || !anew.windows.empty() || anew.format_esp || wt_parts::expected_type()) {
            for (const char *k : {"--output", "--format", "--size-mib", "--sector-size"})
                if (seen.count(k))
                    argument_unknown(k);
            if (anew.esp.empty())
                argument_missing("--esp");
            if (anew.windows.empty())
                argument_missing("--windows");
            wt_parts::name_pair(anew.esp, anew.windows, true, anew.format_esp);
            output = anew.windows;
            return;
        }
        if (output.empty())
            argument_missing("--output");
        auto filename = fs::path(output).filename().string();
        if (filename.empty() || filename == "." || filename == "..")
            argument_invalid("--output", output, "the path of a new file");
        struct stat st{};
        if (!lstat(output.c_str(), &st))
            throw UserError("output_exists", "the output file already exists: " + output, {{"path", output}});
        if (errno != ENOENT)
            file_unreadable(output, true);
    }
};
// The revision's app CompDB, or nullopt: a monthly update carries no apps.
std::optional<UupApps> revision_apps(Cabinet &aggregate, const S &arch) {
    static const S stem = "desktoptargetcompdb_app_neutral.xml";
    for (size_t i = 0; i < aggregate.count(); ++i) {
        const S file = aggregate.name(i);
        if (lowercase(file) != stem + ".cab")
            continue;
        const auto packed = aggregate.member(file, 8U << 20);
        Cabinet nested(packed);
        return UupApps(nested.member(file.substr(0, file.size() - 4), max_xml), arch);
    }
    return std::nullopt;
}
// `uup apps`: the apps a build of this edition and language can include, with
// what each adds to the download. Frameworks are listed once; several apps
// share them. An empty list means the revision has no apps.
J list_apps(Cabinet &aggregate, const S &arch, const S &language, const std::set<S> &edition_apps, const J &files,
            const std::map<S, S> &keys) {
    J out;
    out["apps"] = out["frameworks"] = J(Json::arrayValue);
    const auto apps = revision_apps(aggregate, arch);
    if (!apps)
        return out;
    for (const auto &[key, app] : apps->all()) {
        UupAppChoice choice;
        try {
            choice = apps->choose(app, language);
        } catch (const std::runtime_error &) {
            continue; // nothing for this architecture
        }
        for (const auto *p : choice.packages)
            for (const auto &f : p->files) {
                auto it = keys.find(f.sha256);
                require(it != keys.end() && files[it->second]["size"].asUInt64() == f.size,
                        "app package missing from locked revision: " + p->id);
            }
        J row;
        row["id"] = app.family;
        row["name"] = app.family.substr(0, app.family.rfind('_'));
        const S &full = choice.packages.front()->id;
        const auto from = full.find('_') + 1;
        row["version"] = full.substr(from, full.find('_', from) - from);
        row["packages"] = Json::UInt64(choice.packages.size());
        row["download_bytes"] = Json::UInt64(choice.bytes);
        if (!app.framework) {
            row["preinstalled"] = edition_apps.count(key) != 0; // Microsoft's own choice for this edition
            row["stub"] = choice.stub;                          // completed from the Store on first use
            row["licensed"] = !app.license.empty();
            row["dependencies"] = J(Json::arrayValue);
            for (const auto &d : app.dependencies)
                row["dependencies"].append(d);
        }
        out[app.framework ? "frameworks" : "apps"].append(std::move(row));
    }
    return out;
}
[[noreturn]] void app_failed(const S &id, const S &reason) {
    throw UserError("app_failed", "cannot install the app " + id + ": " + reason, {{"id", id}, {"reason", reason}});
}
// The apps of a build, their packages by SHA-256, held open once downloaded.
struct SelectedApps {
    struct Item {
        S family, license;
        bool stub = false;
        std::vector<std::pair<S, S>> packages; // lowercase full name, SHA-256; the bundle or single package first
        std::vector<S> frameworks;             // SHA-256
    };
    std::vector<Item> items;
    std::map<S, uint64_t> payload;
    std::map<S, std::unique_ptr<Fd>> files;
    std::vector<S> provisioned; // Applications keys, to be found again on the reopened disk
};
SelectedApps select_apps(const std::optional<UupApps> &apps, const S &wanted, const S &language,
                         const std::set<S> &edition_apps, const S &build) {
    SelectedApps out;
    if (wanted == "none")
        return out;
    if (!apps)
        throw UserError("update_has_no_apps",
                        "the update " + build + " carries no apps; choose a feature update of this version or no apps",
                        {{"build", build}});
    std::set<S> families;
    if (wanted == "preinstalled") {
        for (const auto &f : edition_apps)
            if (const auto *app = apps->find(f); app && !app->framework)
                // an edition may also list frameworks (22H2/23H2 VCLibs.140.00) or other architectures
                families.insert(f);
        if (families.empty())
            throw UserError("update_has_no_apps", "the update " + build + " names no preinstalled apps for this edition",
                            {{"build", build}});
    } else
        for (size_t at = 0; at <= wanted.size();) {
            const auto end = std::min(wanted.find(',', at), wanted.size());
            const S id = wanted.substr(at, end - at);
            const auto *app = apps->find(id);
            if (!app || app->framework)
                throw UserError("app_unknown", "the update " + build + " has no app \"" + id + "\"; `wintool uup apps` lists them",
                                {{"id", id}});
            families.insert(lowercase(app->family));
            at = end + 1;
        }
    auto add = [&](const UupAppPackage &p) {
        const auto &f = p.files.at(0);
        auto [it, fresh] = out.payload.emplace(f.sha256, f.size);
        require(it->second == f.size, "conflicting app package size: " + p.id);
        return f.sha256;
    };
    for (const auto &family : families) {
        const auto &app = *apps->find(family);
        UupAppChoice choice;
        try {
            choice = apps->choose(app, language);
        } catch (const std::exception &e) {
            if (wanted == "preinstalled" &&
                std::string_view(e.what()).find(" has no package for ") != std::string_view::npos)
                continue; // an edition also names apps of other architectures, as in list_apps()
            app_failed(app.family, e.what());
        }
        SelectedApps::Item item{app.family, app.license, choice.stub, {}, {}};
        for (const auto *p : choice.packages)
            item.packages.emplace_back(lowercase(p->id), add(*p));
        for (const auto &d : app.dependencies)
            for (const auto *p : apps->choose(*apps->find(d), language).packages)
                item.frameworks.push_back(add(*p));
        out.items.push_back(std::move(item));
    }
    if (wanted == "preinstalled" && out.items.empty())
        throw UserError("update_has_no_apps", "the update " + build + " names no preinstalled apps for this edition",
                        {{"build", build}});
    return out;
}
struct MappedFile {
    void *data = MAP_FAILED;
    size_t size = 0;
    explicit MappedFile(int fd) : size(file_size(fd, true)) {
        data = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (data == MAP_FAILED)
            throw std::system_error(errno, std::generic_category(), "map app package");
    }
    MappedFile(const MappedFile &) = delete;
    ~MappedFile() {
        munmap(data, size);
    }
    std::span<const uint8_t> bytes() const {
        return {static_cast<const uint8_t *>(data), size};
    }
};
J provision_apps(ServicingDisk &disk, SelectedApps &apps, UupProgress progress) {
    J out;
    out["installed"] = out["unlicensed"] = J(Json::arrayValue);
    uint64_t bytes = 0;
    AppxProvisioner provisioner(disk);
    for (size_t i = 0; i < apps.items.size(); ++i) {
        const auto &item = apps.items[i];
        progress("provision_apps", i, apps.items.size());
        std::map<S, std::unique_ptr<MappedFile>> maps;
        auto open = [&](const S &sha) {
            auto &m = maps[sha];
            if (!m)
                m = std::make_unique<MappedFile>(apps.files.at(sha)->n);
            return m->bytes();
        };
        AppxSource source;
        source.package = open(item.packages.front().second);
        source.beside = [&](const S &, const S &full) -> std::span<const uint8_t> {
            for (const auto &[name, sha] : item.packages)
                if (name == lowercase(full))
                    return open(sha);
            return {};
        };
        for (const auto &sha : item.frameworks)
            source.frameworks.push_back(open(sha));
        source.license.assign(item.license.begin(), item.license.end());
        source.prefer_stub = item.stub;
        J done;
        try {
            done = provisioner.add(source);
        } catch (const std::exception &e) {
            // A full or failing disk is not the app's fault, and keeps its own code.
            if (dynamic_cast<const std::system_error *>(&e) || dynamic_cast<const UserError *>(&e))
                throw;
            app_failed(item.family, e.what());
        }
        // The bundle names what it needs; the download was chosen from the CompDB.
        if (item.packages.size() != 1 && done["packages"].size() + 1 != item.packages.size())
            app_failed(item.family, "its bundle and the CompDB choose different packages");
        if (item.license.empty())
            out["unlicensed"].append(item.family);
        bytes += done["bytes"].asUInt64();
        apps.provisioned.push_back(done["provisioned"].asString());
        out["installed"].append(item.family);
    }
    provisioner.finish();
    disk.flush_hives_and_clear(true);
    progress("provision_apps", apps.items.size(), apps.items.size());
    out["bytes"] = Json::UInt64(bytes);
    return out;
}
void verify_apps(const ServicingDisk &disk, const SelectedApps &apps) {
    HiveEdit software(disk.hive("SOFTWARE"));
    const auto xml = disk.appx_file("/ProgramData/Microsoft/Windows/AppxProvisioning.xml", 16U << 20);
    const S list(xml.begin(), xml.end());
    for (const auto &full : apps.provisioned)
        require(software.has_key("Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\Applications\\" + full) &&
                    disk.has_directory("/Program Files/WindowsApps/" + full) &&
                    list.find("FullName=\"" + full + "\"") != S::npos,
                "reopened disk lacks provisioned app " + full);
}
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
J checkpoint_state(const ServicingDisk &disk, const S &arch, const S &edition, const S &language,
                   const S &version, CbsPackages *packages = nullptr, CbsFeatures *features = nullptr,
                   CbsOwners *owners = nullptr) {
    CbsPackages local;
    auto &inventory = packages ? *packages : local;
    auto identity = read_cbs_identity([&](const S &p) { return disk.read(p, 256U << 20); }, language,
                                      &inventory, features, owners);
    identity["pending_xml"] = disk.has_pending_servicing_xml();
    require(!identity["pending_xml"].asBool(), "offline Windows has a pending WinSxS transaction");
    for (const auto &[name, state] : inventory)
        require(state != 5 && state != 96, "CBS package has a pending uninstall or install: " + name);
    require(identity["architecture"] == arch && lowercase(identity["edition"].asString()) == edition &&
                identity["requested_ui_language_installed"].asBool() && identity["version"] == version &&
                !identity["packages_pending"].asBool() && !identity["reboot_pending"].asBool(),
            "offline Windows does not match the requested checkpoint " + version);
    return identity;
}
void check_required_states(const CbsPackages &inventory, const CbsPackages &required) {
    CbsPackages folded;
    for (auto &[name, state] : inventory)
        require(folded.emplace(lowercase(name), state).second, "ambiguous offline CBS identity: " + name);
    for (auto &[name, wanted] : required) {
        auto i = folded.find(name);
        require(i != folded.end() && (i->second == wanted || (wanted == 112 && i->second == 128)),
                "offline CBS state does not match the transaction: " + name);
    }
}
void verify_rollup_readback(const J &proof, uint32_t state, bool earlier,
                            const std::vector<uint8_t> &mum, const std::vector<uint8_t> &cat) {
    const auto root = proof["rollup"].asString();
    require(state == 112 || state == 128 || (earlier && state == 80),
            "reopened disk lacks installed checkpoint: " + root);
    require(bytes_sha256(mum) == proof["rollup_mum_sha256"].asString() &&
                bytes_sha256(cat) == proof["rollup_catalog_sha256"].asString(),
            "checkpoint metadata differs from the signed input: " + root);
    (void)verify_cbs_package_metadata(root, mum, cat);
}
struct CheckpointBundle {
    int msu_fd = -1;
    int meta_fd = -1;
    uint64_t meta_bytes = 0;
    bool meta_is_cab = false;
    int psf_fd = -1;
    uint64_t psf_bytes = 0;
    int ssu_fd = -1;
    uint64_t ssu_bytes = 0;
    bool is_loose() const noexcept { return msu_fd < 0; }
};
J install_checkpoint(const CheckpointBundle &bundle, const J &step, ServicingDisk &disk, const S &arch,
                     const S &edition, const S &language, UupProgress progress, CbsPackages &required) {
    auto kb = step["kb"].asString(), target = step["to"].asString();
    CbsPackages installed;
    CbsFeatures features;
    CbsOwners owners;
    const bool prof = [] {
        const char *e = std::getenv("WINTOOL_PROFILE");
        return e && *e && *e != '0';
    }();
    auto prof_now = [] { return std::chrono::steady_clock::now(); };
    auto prof_ms = [](auto a, auto b) {
        return std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count();
    };
    auto t_chk0 = prof_now();
    checkpoint_state(disk, arch, edition, language, step["from"].asString(), &installed, &features,
                     &owners);
    if (prof)
        fprintf(stderr, "[prof] init_checkpoint_state=%lldms\n", (long long)prof_ms(t_chk0, prof_now()));
    J receipt;
    if (!step["servicing_stack"].empty()) {
        auto t_ssu0 = prof_now();
        int ssu_fd = -1;
        UpdateRange range{};
        if (bundle.is_loose()) {
            require(bundle.ssu_fd >= 0 && step["servicing_stack"].size() == 1 &&
                        bundle.ssu_bytes == step["servicing_stack"][0]["bytes"].asUInt64(),
                    "unexpected loose servicing stack extent");
            ssu_fd = bundle.ssu_fd;
            range = {0, bundle.ssu_bytes};
        } else {
            range = locate_msu(bundle.msu_fd).stack;
            require(step["servicing_stack"].size() == 1 &&
                        range.length == step["servicing_stack"][0]["bytes"].asUInt64(),
                    "unexpected servicing stack extent");
            ssu_fd = bundle.msu_fd;
        }
        {
            HiveCache stack_hives;
            stack_hives.live_edits = true;
            disk.use_hive_cache(&stack_hives);
            struct DetachStack {
                ServicingDisk &d;
                ~DetachStack() { d.use_hive_cache(nullptr); }
            } detach_stack{disk};
            {
                StackContents stack(ssu_fd, range, step["servicing_stack"][0]["sha256"].asString());
                auto plan = select_stack_packages(stack, installed, arch, step["stack_version"].asString());
                receipt["stack"] = stage_stack(disk, stack, plan, progress, true);
            }
            auto t_ssu1 = prof_now();
            wt_spill::trim_heap();
            wt_spill::log_rss("after_stage_stack");
            progress("flush_registry", 0, 0);
            disk.flush_hives();
            if (prof)
                fprintf(stderr, "[prof] stage_stack=%lldms flush_stack_hives=%lldms\n",
                        (long long)prof_ms(t_ssu0, t_ssu1), (long long)prof_ms(t_ssu1, prof_now()));
        }
        wt_spill::trim_heap();
        installed.clear();
        features.clear();
        owners.clear();
        auto t_chk1 = prof_now();
        checkpoint_state(disk, arch, edition, language, step["from"].asString(), &installed, &features,
                         &owners);
        if (prof)
            fprintf(stderr, "[prof] post_ssu_checkpoint_state=%lldms\n", (long long)prof_ms(t_chk1, prof_now()));
        wt_spill::trim_heap();
    }
    progress("resolve_cbs_transaction", 0, 0);
    auto tp0 = prof_now();
    wt_spill::log_rss("before_LcuSource");
    std::unique_ptr<LcuSource> source_ptr =
        bundle.is_loose()
            ? std::make_unique<LcuSource>(bundle.meta_fd, bundle.meta_bytes, bundle.meta_is_cab,
                                          bundle.psf_fd, bundle.psf_bytes, installed_manifest_dictionary(disk))
            : std::make_unique<LcuSource>(bundle.msu_fd);
    LcuSource &source = *source_ptr;
    auto tp1 = prof_now();
    if (prof)
        fprintf(stderr, "[prof] LcuSource=%lldms\n", (long long)prof_ms(tp0, tp1));
    wt_spill::log_rss("after_LcuSource");
    CbsExecution execution;
    J selection;
    {
        const size_t cbs_budget = wt_mem::select_cbs_chunk_cache_budget(wt_mem::mem_available_mib(),
                                                                        wt_spill::current_rss_mib());
        PackageMetadata::ScopedChunkCacheBudget cbs_cache_scope(source.metadata, cbs_budget);
        selection = select_cbs_roots(
            source.metadata, installed, kb, target, arch, features, owners,
            [&](const S &p) { return disk.read(p, 256U << 20); }, edition, &required, &execution);
    }
    source.metadata.clear_cache();
    auto tp2 = prof_now();
    if (prof)
        fprintf(stderr, "[prof] select_cbs_roots=%lldms\n", (long long)prof_ms(tp1, tp2));
    wt_spill::log_rss("after_select_cbs_roots");
    auto &graph = selection["payload_graph"];
    // A wrapper whose parent is only staged is staged with its payload subtree
    // (applicable_wrappers state 64); one in any other parent state is not handled.
    if (!graph["unresolved_rules"].empty() || selection["other_parent_states"].asUInt()) {
        // Name what is unresolved: the first rule, or the parent states.
        S detail;
        if (auto rules = graph["unresolved_rules"].getMemberNames(); !rules.empty()) {
            const auto &blocked = graph["unresolved_rules"][rules.front()];
            detail = "CBS rule " + rules.front() + " for " + blocked["example"].asString() + " (" +
                     std::to_string(blocked["count"].asUInt64()) + " packages)";
        } else
            detail = std::to_string(selection["other_parent_states"].asUInt()) + " other parent states";
        throw std::runtime_error("unresolved rollup conditions on the applied disk: " + detail);
    }
    source.index_payloads();
    wt_spill::ScopedCacheReclaim cache_reclaim([&] {
        source.metadata.clear_cache();
        clear_catalog_cache();
        psfx::clear_dcs_cache();
    });
    wt_spill::log_rss("after_index_payloads");
    const auto root = selection["rollup"].asString();
    verify_rollup_container(source.metadata, root, true, arch);
    wt_spill::log_rss("after_verify_rollup");
    // Hives stay cached (backed by SpillBlobs) across the MumX registration and
    // payload packages, and are written to NTFS once before the catalogs.
    HiveCache hive_cache;
    hive_cache.live_edits = true; // bounded live HiveEdit cache across the packages
    disk.use_hive_cache(&hive_cache);
    struct DetachHives {
        ServicingDisk &d;
        ~DetachHives() { d.use_hive_cache(nullptr); }
    } detach_hives{disk};
    if (source.parts.mumx.length) {
        // A MumX v2 update (26100/26200 9974 and later): CBS stores its metadata
        // container whole and registers it. Its packages get no loose .mum, and
        // a .cat only where a package has its own; ServicingDisk reads through.
        require(source.parts.mumx.length <= (1U << 30), "oversized MumX container");
        auto container = disk.store_mumx_container_fd(
            root, bundle.msu_fd, source.parts.mumx.offset, source.parts.mumx.length,
            source.owned ? source.owned->mumx_shared() : nullptr);
        wt_spill::trim_heap();
        RegistryTransaction reg(disk);
        reg.register_mumx_container(container);
        (void)reg.commit();
        receipt["mumx_container"] = container;
        wt_spill::log_rss("after_store_mumx");
    }
    std::vector<S> wrappers;
    std::map<S, S> prior;
    std::set<S> done;
    // staged: a wrapper whose parent the image only stages (Core's
    // ProfessionalEdition-Wrapper): 0x40, its liberated payload 0x40040.
    // staged_children: the rollup over such wrappers (its own mark stays 0x30070).
    // self_owned: a liberated Product payload (an edition package) records
    // itself as its owner, 0x40070 or 0x40040; a Feature on Demand payload
    // records its wrapper (the 26200.8037 Professional and Home images).
    auto store_container = [&](const S &name, const S &physical, const std::vector<S> &children,
                               unsigned relation, bool visible, bool staged = false,
                               bool staged_children = false, bool self_owned = false) {
        auto mum = source.metadata.read(physical + ".mum", 32U << 20),
             cat = source.metadata.catalog(physical);
        bool self = verify_cbs_package_metadata(name, mum, cat);
        if (name == root) {
            receipt["rollup_mum_sha256"] = bytes_sha256(mum);
            receipt["rollup_catalog_sha256"] = bytes_sha256(cat);
        }
        disk.metadata("/Windows/servicing/Packages", name + ".mum", mum);
        disk.package_catalog(name, cat);
        RegistryTransaction reg(disk);
        if (staged)
            reg.register_staged_container(name, self, children, visible, relation, self_owned);
        else
            reg.register_installed_container(name, self, children, relation, visible, staged_children,
                                             self_owned);
        auto r = reg.commit();
        require(staged ? r["package_state"].asUInt() == 64
                       : r["package_state"].asUInt() == 112 || r["package_state"].asUInt() == 128,
                staged ? "rollup wrapper not staged" : "rollup container not installed");
    };
    // Already-present dependencies can satisfy either staged or installed
    // edges. Validate their own catalog before trusting the inventory state.
    CbsPackages unchanged;
    struct UnchangedItem {
        S name;
        std::vector<uint8_t> mum, cat;
    };
    std::vector<UnchangedItem> to_verify;
    for (const auto &[name, wanted] : required) {
        if (execution.packages.contains(name))
            continue;
        unchanged.emplace(name, wanted);
        to_verify.push_back({name, disk.package_mum(name),
                             disk.read("/Windows/servicing/Packages/" + name + ".cat", 64U << 20)});
    }
    if (!to_verify.empty()) {
        std::exception_ptr first_err;
        std::mutex err_mu;
        const unsigned vthreads = std::clamp(std::thread::hardware_concurrency(), 1U, 6U);
        wt_spill::parallel_for(to_verify.size(), vthreads, [&](size_t i) {
            try {
                (void)verify_cbs_package_metadata(to_verify[i].name, to_verify[i].mum, to_verify[i].cat);
            } catch (...) {
                std::lock_guard g(err_mu);
                if (!first_err)
                    first_err = std::current_exception();
            }
        });
        to_verify.clear();
        to_verify.shrink_to_fit();
        if (first_err)
            std::rethrow_exception(first_err);
    }
    check_required_states(installed, unchanged);
    {
        J ev(Json::objectValue);
        ev["phase"] = "install_rollup_payloads";
        ev["done"] = Json::UInt64(0);
        ev["total"] = Json::UInt64(execution.order.size());
        ev["bytes_done"] = Json::UInt64(0);
        ev["bytes_total"] = Json::UInt64(0);
        emit_progress_json(ev, progress);
    }
    std::unordered_map<S, uint64_t> pre_comp_est;
    uint64_t initial_bytes_total = 0;
    {
        std::vector<S> extra_pkgs;
        for (const auto &wrap : selection["applicable_wrappers"]) {
            extra_pkgs.push_back(wrap["package"].asString());
            extra_pkgs.push_back(wrap["payload"].asString());
        }
        std::map<S, std::set<S>> selected_updates;
        for (const auto &p : execution.order) {
            auto &sel = selected_updates[p];
            if (auto it = execution.packages.find(p); it != execution.packages.end()) {
                for (const auto &[u, _] : it->second.component_updates)
                    sel.insert(u);
            }
        }
        const PatchIndex empty_ranges;
        const PatchIndex &ranges = source.index ? *source.index : empty_ranges;
        preload_execution_metadata(
            source.metadata, source.dictionary, execution.order, extra_pkgs, &selected_updates,
            [&](const S &comp, const S &fname) {
                const uint64_t est = estimate_file_lower_bound(source, ranges, comp, fname);
                if (est) {
                    pre_comp_est[lowercase(comp)] += est;
                    initial_bytes_total += est;
                }
            });
    }
    PayloadProgressTracker byte_progress(
        "install_rollup_payloads", execution.order.size(), initial_bytes_total,
        [&](const J &ev) { emit_progress_json(ev, progress); });
    if (initial_bytes_total > 0)
        byte_progress.emit_start();
    g_leaf_prof.reset();
    auto tp_loop0 = prof_now();
    if (prof)
        fprintf(stderr, "[prof] pre_loop_setup=%lldms\n", (long long)prof_ms(tp2, tp_loop0));
    long long prof_prefetch_ms = 0, prof_exec_ms = 0, prof_flush_ms = 0;
    struct DeferChecks {
        DeferChecks() { set(true); }
        ~DeferChecks() { set(false); }
        static void set(bool on) {
            RegistryTransaction::defer_new_inbox_checks(on);
            RegistryTransaction::defer_new_driver_resources(on);
        }
    } defer_checks;
    for (size_t pi = 0; pi < execution.order.size(); ++pi) {
        auto p0 = prof_now();
        if ((pi % 120) == 0) {
            std::vector<S> batch;
            const size_t end = std::min(execution.order.size(), pi + 120);
            batch.reserve((end - pi) * 2);
            for (size_t j = pi; j < end; ++j) {
                batch.push_back(execution.order[j] + ".mum");
                batch.push_back(execution.order[j] + ".cat");
            }
            source.metadata.prefetch_members(batch);
        }
        auto p1 = prof_now();
        prof_prefetch_ms += prof_ms(p0, p1);
        const auto &name = execution.order[pi];
        try {
            (void)execute_selected(source, name, execution.packages.at(name), disk, prior, nullptr, arch,
                                   &byte_progress, &pre_comp_est);
        } catch (const std::exception &e) {
            throw std::runtime_error(name + ": " + e.what());
        }
        auto p2 = prof_now();
        long long pkg_ms = prof_ms(p1, p2);
        prof_exec_ms += pkg_ms;
        if (prof && pkg_ms >= 2000)
            fprintf(stderr, "[prof] slow_pkg #%zu %s: %lldms\n", pi, name.c_str(), pkg_ms);
        done.insert(name);
        execution.packages.erase(name);
        wt_spill::log_hwm_jump("after_pkg:" + name);
        size_t rss = wt_spill::current_rss_mib();
        if (rss >= 370) {
            byte_progress.emit_activity("reclaim_memory");
            source.metadata.clear_cache();
            psfx::clear_dcs_cache();
            disk.trim_live_hives(160U << 20);
            rss = wt_spill::current_rss_mib();
        } else {
            disk.trim_live_hives(280U << 20, [&] { byte_progress.emit_activity("reclaim_memory"); });
        }
        if (rss >= 395 && !disk.fast_build()) {
            byte_progress.emit_activity("flush_catalogs");
            disk.flush_catalogs(false);
            wt_spill::trim_heap_deep();
            rss = wt_spill::current_rss_mib();
        }
        const size_t flush_extra = disk.estimated_flush_extra_mib();
        if (rss >= 420 || (flush_extra > 0 && rss + flush_extra >= 445)) {
            byte_progress.emit_activity("flush_registry");
            disk.flush_hives_and_clear(false);
            wt_spill::trim_heap_deep();
        }
        auto p3 = prof_now();
        prof_flush_ms += prof_ms(p2, p3);
        byte_progress.finish_item(done.size(), name);
    }
    if (prof)
        fprintf(stderr, "[prof] loop_total=%lldms prefetch=%lldms exec=%lldms flush_trim=%lldms | resolve=%lldms reg_apply=%lldms meta_cat=%lldms restore=%lldms ntfs_put=%lldms reg_commit=%lldms\n",
                (long long)prof_ms(tp_loop0, prof_now()), prof_prefetch_ms, prof_exec_ms, prof_flush_ms,
                g_leaf_prof.resolve_ms, g_leaf_prof.reg_apply_ms, g_leaf_prof.meta_cat_ms,
                g_leaf_prof.restore_ms, g_leaf_prof.ntfs_put_ms, g_leaf_prof.reg_commit_ms);
    std::map<S, uint32_t> wrapper_state;
    for (const auto &wrap : selection["applicable_wrappers"]) {
        auto name = wrap["package"].asString(), payload = wrap["payload"].asString();
        const auto state = wrap["state"].asUInt();
        require(state == 112 || state == 64, "invalid rollup wrapper state");
        verify_rollup_container(source.metadata, name, false, arch);
        auto payload_mum = source.metadata.read(payload + ".mum", 32U << 20);
        static const S product = "releaseType=\"Product\"";
        const bool edition =
            std::search(payload_mum.begin(), payload_mum.end(), product.begin(), product.end()) != payload_mum.end();
        store_container(name, name, {payload}, 4, false, state == 64, false, edition);
        wrappers.push_back(name);
        wrapper_state[name] = state;
    }
    require(!wrappers.empty(), "rollup contains no applicable packages");
    store_container(root, "update", wrappers, 3, true, false,
                    std::any_of(wrapper_state.begin(), wrapper_state.end(),
                                [](const auto &w) { return w.second == 64; }));
    // Release payload-loop caches, metadata/patch indexes, and cold live hives
    // before superseded-content cleanup scans store manifests and updates
    // COMPONENTS/SOFTWARE.
    progress("cleanup_superseded", 0, 0);
    source.release_after_payloads();
    psfx::clear_dcs_cache();
    clear_catalog_cache();
    if (!disk.fast_build())
        disk.flush_catalogs(false);
    hive_cache.backup_flagged.reset();
    hive_cache.install_members.clear();
    disk.trim_live_hives(0);
    disk.release_live_hives();
    wt_spill::trim_heap_deep();
    {
        RegistryTransaction superseded(disk);
        superseded.verify_deferred_inbox_apps();
        superseded.verify_deferred_driver_resources(source.dictionary);
        receipt["superseded_packages"] = superseded.supersede_installed_packages();
        std::vector<S> migration;
        receipt["superseded_content"] = retire_superseded_content(disk, superseded, source.dictionary, migration);
        (void)superseded.finish_fusion();
        superseded.store_changed();
        (void)superseded.commit();
        (void)disk.remove_migration_manifests(migration);
    }
    hive_cache.declared_index.reset();
    hive_cache.backup_flagged.reset();
    hive_cache.install_members.clear();
    source.metadata.finish_preload();
    psfx::clear_dcs_cache();
    clear_catalog_cache();
    wt_spill::trim_heap_deep();
    progress("flush_registry", 0, 0);
    disk.flush_hives_and_clear(true);
    disk.flush_retained_mofs();
    if (!disk.fast_build())
        disk.flush_catalogs();
    // Never write UBR as a shortcut. The versioned payload, component
    // actions and package state must agree before the next checkpoint starts.
    progress("verify_serviced_image", 0, 0);
    installed.clear();
    // image_to: the version the image reports afterwards when it differs from
    // the rollup's (a 26200 enablement image serviced by a 26100 rollup).
    receipt["installed"] = checkpoint_state(disk, arch, edition, language,
                                            step.isMember("image_to") ? step["image_to"].asString() : target,
                                            &installed);
    required[root] = 112;
    for (auto &w : wrappers)
        required[w] = wrapper_state.at(w);
    check_required_states(installed, required);
    receipt["verified_package_states"] = Json::UInt64(required.size());
    receipt["kb"] = kb;
    receipt["rollup"] = root;
    receipt["to"] = target;
    receipt["payloads"] = Json::UInt64(done.size());
    receipt["wrappers"] = Json::UInt64(wrappers.size());
    return receipt;
}
J install_checkpoint(int fd, const J &step, ServicingDisk &disk, const S &arch, const S &edition,
                     const S &language, UupProgress progress, CbsPackages &required) {
    CheckpointBundle bundle;
    bundle.msu_fd = fd;
    return install_checkpoint(bundle, step, disk, arch, edition, language, progress, required);
}
J build_uup(const std::vector<S> &args, UupProgress progress) {
    ComposeOptions o(args);
    if (wt_parts::reinstall()) {
        // The wrong partitions are found before anything is downloaded, and the
        // right ones stay claimed: nobody mounts them meanwhile.
        Fd windows(o.output, O_RDWR | O_CLOEXEC | O_NONBLOCK);
        auto disk = open_writable_disk(windows.n);
        (void)read_layout(*disk);
    } else if (args[0] == "build") {
        auto parent = fs::path(o.output).parent_path();
        Fd target_dir(open(parent.empty() ? "." : parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
#ifndef __ANDROID__
        // Probe writability early; Android/FUSE may not support O_TMPFILE, which Output handles via staging files.
        int probe = openat(target_dir.n, ".", O_RDWR | O_TMPFILE | O_CLOEXEC, 0600);
        if (probe >= 0)
            close(probe);
        else if (errno != EOPNOTSUPP && errno != EINVAL && errno != EACCES)
            throw std::system_error(errno, std::generic_category(), "probe output directory");
#endif
    }
    if (!fs::is_directory(o.cache)) {
        if (o.offline)
            throw UserError("file_unreadable", "the cache directory does not exist, and --offline cannot fill one: " + o.cache,
                            {{"path", o.cache}, {"reason", strerror(ENOENT)}});
        fs::create_directories(o.cache);
    }
    Fd dir(o.cache, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    lock_cache(dir.n, o.cache, LOCK_EX);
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
    auto acquire = [&](std::span<const S> pending, DownloadBatch *batch = nullptr) {
        int fd = -1;
        if (download(u, pending, dir.n, locations, progress, false, o.allow_http, o.offline, &fd, batch))
            ++fetched;
        else
            ++reused;
        return std::make_unique<Fd>(fd);
    };
    progress("select_edition", 0, 0);
    Components db;
    std::set<S> edition_apps;
    std::unique_ptr<Fd> metadata_fd;
    if (!aggregate.empty()) {
        metadata_fd = acquire(std::span<const S>(&aggregate, 1));
        Cabinet container(metadata_fd->n);
        if (args[0] == "variants")
            return cached_variants(container);
        S stem = "DesktopTargetCompDB_" + o.edition + "_" + o.language + ".xml";
        auto nested = container.member(stem + ".cab", 8U << 20);
        Cabinet embedded(nested);
        auto xml = embedded.member(stem, max_xml);
        db = Components(S(reinterpret_cast<const char *>(xml.data()), xml.size()));
        edition_apps = uup_edition_apps({reinterpret_cast<const char *>(xml.data()), xml.size()});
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
    auto pin_revision = [&] {
        if (pin.empty())
            return;
        if (linkat(dir.n, key.c_str(), dir.n, pin.c_str(), 0) < 0) {
            if (errno == EACCES || errno == EPERM || errno == EOPNOTSUPP || errno == EXDEV) {
                auto data = read_small(o.cache + "/" + key);
                publish(dir.n, pin, data);
                return;
            }
            throw std::system_error(errno, std::generic_category(), "pin automatic UUP selection");
        }
        if (fsync(dir.n) < 0 && errno != EINVAL && errno != EROFS)
            throw std::system_error(errno, std::generic_category(), "pin automatic UUP selection");
    };
    if (args[0] == "apps") {
        Cabinet container(metadata_fd->n);
        auto list = list_apps(container, arch, o.language, edition_apps, files, keys);
        list["catalog_lock"] = lock;
        list["catalog_build"] = build;
        list["title"] = u["title"];
        pin_revision(); // a build after this one takes the same revision
        return list;
    }
    SelectedApps apps;
    std::vector<S> app_keys;
    if (o.apps != "none") {
        require(metadata_fd != nullptr, "--apps requires the full revision catalog");
        Cabinet container(metadata_fd->n);
        apps = select_apps(revision_apps(container, arch), o.apps, o.language, edition_apps, build);
        for (const auto &[sha, size] : apps.payload) {
            auto it = keys.find(sha);
            require(it != keys.end() && files[it->second]["size"].asUInt64() == size,
                    "app package missing from locked revision: " + sha);
            app_keys.push_back(it->second);
        }
    }
    J required_servicing;
    struct AcquiredStep {
        std::unique_ptr<Fd> msu, meta, psf, ssu;
        uint64_t meta_bytes = 0, psf_bytes = 0, ssu_bytes = 0, total_bytes = 0;
        bool meta_is_cab = false;
        CheckpointBundle bundle() const {
            CheckpointBundle b;
            if (msu) {
                b.msu_fd = msu->n;
            } else {
                b.meta_fd = meta ? meta->n : -1;
                b.meta_bytes = meta_bytes;
                b.meta_is_cab = meta_is_cab;
                b.psf_fd = psf ? psf->n : -1;
                b.psf_bytes = psf_bytes;
                b.ssu_fd = ssu ? ssu->n : -1;
                b.ssu_bytes = ssu_bytes;
            }
            return b;
        }
    };
    std::vector<AcquiredStep> update_bundles;
    std::unique_ptr<Fd> enablement_bundle;
    std::unique_ptr<StackContents> checkpoint_stack;
    std::optional<DownloadBatch> batch_opt;
    if (args[0] == "servicing-plan" || (version != "10.0." + build && !o.base_only)) {
        J plan;
        if (metadata_fd) {
            Cabinet container(metadata_fd->n);
            J installed;
            CbsPackages package_states;
            CbsFeatures features;
            CbsOwners owners;
            auto origin = version;
            std::unique_ptr<Fd> disk;
            if (!o.disk.empty()) {
                disk = std::make_unique<Fd>(open(o.disk.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
                installed = read_cbs_identity(disk->n, o.language, &package_states, &features, &owners);
                require(installed["architecture"] == arch &&
                            lowercase(installed["edition"].asString()) == o.edition &&
                            installed["requested_ui_language_installed"].asBool(),
                        "disk does not match requested Windows variant");
                require(!installed["reboot_pending"].asBool() && !installed["packages_pending"].asBool(),
                        "offline Windows has a pending CBS transaction");
                origin = installed["version"].asString();
            }
            plan = desktop_servicing_plan(container, arch, origin, "10.0." + build, files, keys);
            if (!installed.isNull()) {
                plan["installed"] = std::move(installed);
                // Later edges require the post-checkpoint inventory, not this snapshot.
                if (!plan["steps"].empty()) {
                    auto &first = plan["steps"][0];
                    const bool loose = first["layout"].asString() == "express";
                    auto hash = loose ? first["metadata"]["sha256"].asString() : first["sha256"].asString();
                    if (cached_file(dir.n, hash)) {
                        auto id = keys.at(hash);
                        auto package = acquire(std::span<const S>(&id, 1));
                        progress("resolve_cbs_parents", 0, 0);
                        std::unique_ptr<PackageMetadata> metadata_ptr;
                        if (loose) {
                            const bool is_cab = first["metadata"]["format"].asString() == "cab";
                            if (is_cab)
                                metadata_ptr = std::make_unique<CabinetMetadata>(package->n);
                            else
                                metadata_ptr = std::make_unique<UpdateMetadata>(
                                    package->n, UpdateRange{0, first["metadata"]["bytes"].asUInt64()},
                                    UpdateRange{});
                        } else {
                            auto parts = locate_msu(package->n);
                            metadata_ptr =
                                std::make_unique<UpdateMetadata>(package->n, parts.metadata, parts.mumx);
                        }
                        {
                            const size_t cbs_budget = wt_mem::select_cbs_chunk_cache_budget(
                                wt_mem::mem_available_mib(), wt_spill::current_rss_mib());
                            PackageMetadata::ScopedChunkCacheBudget cbs_cache_scope(*metadata_ptr, cbs_budget);
                            first["parent_selection"] = select_cbs_roots(
                                *metadata_ptr, package_states, first["kb"].asString(), first["to"].asString(),
                                arch, features, owners,
                                [&](const S &p) { return read_disk_basis(disk->n, p); }, o.edition);
                        }
                        metadata_ptr->clear_cache();
                    }
                }
            }
        }
        if (args[0] == "servicing-plan") {
            require(metadata_fd != nullptr, "servicing plan requires the full revision catalog");
            plan["catalog_lock"] = lock;
            pin_revision();
            return plan;
        }
        if (!plan["chain_complete"].asBool() ||
            (plan["steps"].empty() && !plan.isMember("enablement")))
            throw UupBuildError("needs_servicing", "catalog build " + build +
                                                       " requires servicing; canonical base is " +
                                                       version +
                                                       ". No complete native checkpoint chain in this "
                                                       "lock. Use the full catalog or --base-only.");
        auto requirements = db.payload;
        struct PendingStep {
            bool loose = false;
            S msu_key, ssu_key, meta_key, psf_key;
        };
        std::vector<PendingStep> pending_steps;
        std::vector<S> pending_keys;
        auto require_key = [&](const S &hash, const char *what) -> S {
            auto it = keys.find(hash);
            require(it != keys.end(), what);
            requirements.emplace(hash, files[it->second]["size"].asUInt64());
            pending_keys.push_back(it->second);
            return it->second;
        };
        for (const auto &step : plan["steps"]) {
            PendingStep ps;
            ps.loose = step["layout"].asString() == "express";
            if (ps.loose) {
                if (!step["servicing_stack"].empty())
                    ps.ssu_key = require_key(step["servicing_stack"][0]["sha256"].asString(),
                                             "missing locked servicing stack CAB");
                ps.meta_key =
                    require_key(step["metadata"]["sha256"].asString(), "missing locked LCU metadata package");
                ps.psf_key = require_key(step["psf"]["sha256"].asString(), "missing locked LCU PSF payload");
            } else {
                ps.msu_key = require_key(step["sha256"].asString(), "missing locked checkpoint MSU");
            }
            pending_steps.push_back(std::move(ps));
        }
        S ekb_key;
        if (plan.isMember("enablement") && plan["enablement"].isObject()) {
            auto hash = plan["enablement"]["sha256"].asString();
            auto it = keys.find(hash);
            require(it != keys.end(), "missing locked enablement package CAB");
            requirements.emplace(hash, files[it->second]["size"].asUInt64());
            ekb_key = it->second;
        }
        const auto pre_meta = info["metadata_sha256"].asString();
        require(digest_id(pre_meta) && db.payload.count(pre_meta),
                "canonical edition does not specify a metadata ESD");
        require(db.payload.size() <= 512, "canonical edition exceeds the open resource limit");
        std::vector<S> all_keys;
        if (!ekb_key.empty())
            all_keys.push_back(ekb_key);
        all_keys.insert(all_keys.end(), pending_keys.begin(), pending_keys.end());
        {
            std::vector<S> canonical_keys;
            for (auto &[h, size] : db.payload) {
                require(keys.count(h), "canonical payload missing from locked revision: " + h);
                canonical_keys.push_back(keys.at(h));
            }
            std::sort(canonical_keys.begin(), canonical_keys.end());
            all_keys.insert(all_keys.end(), canonical_keys.begin(), canonical_keys.end());
        }
        all_keys.insert(all_keys.end(), app_keys.begin(), app_keys.end());
        requirements.insert(apps.payload.begin(), apps.payload.end());
        check_capacity(dir.n, requirements);
        DownloadBatch shared_batch = prepare_download_batch(files, dir.n, all_keys, progress);
        size_t all_pos = 0;
        if (!ekb_key.empty()) {
            enablement_bundle = acquire(std::span<const S>(all_keys).subspan(all_pos), &shared_batch);
            ++all_pos;
        }
        for (size_t i = 0; i < pending_steps.size(); ++i) {
            auto &step = plan["steps"][Json::ArrayIndex(i)];
            const auto &ps = pending_steps[i];
            AcquiredStep acq;
            if (ps.loose) {
                if (!ps.ssu_key.empty()) {
                    acq.ssu = acquire(std::span<const S>(all_keys).subspan(all_pos), &shared_batch);
                    ++all_pos;
                    acq.ssu_bytes = step["servicing_stack"][0]["bytes"].asUInt64();
                }
                acq.meta = acquire(std::span<const S>(all_keys).subspan(all_pos), &shared_batch);
                ++all_pos;
                acq.meta_bytes = step["metadata"]["bytes"].asUInt64();
                acq.meta_is_cab = step["metadata"]["format"].asString() == "cab";
                acq.psf = acquire(std::span<const S>(all_keys).subspan(all_pos), &shared_batch);
                ++all_pos;
                acq.psf_bytes = step["psf"]["bytes"].asUInt64();
                acq.total_bytes = acq.ssu_bytes + acq.meta_bytes + acq.psf_bytes;
                try {
                    if (acq.ssu) {
                        progress("preflight_servicing_stack", 0, 0);
                        UpdateRange r{0, acq.ssu_bytes};
                        auto hash = step["servicing_stack"][0]["sha256"].asString();
                        size_t n;
                        if (i == 0) {
                            checkpoint_stack = std::make_unique<StackContents>(acq.ssu->n, r, hash);
                            n = checkpoint_stack->count();
                        } else
                            n = verify_stack(acq.ssu->n, r, hash);
                        progress("preflight_servicing_stack", n, n);
                    }
                } catch (const std::exception &e) {
                    throw UupBuildError("needs_servicing",
                                        step["kb"].asString() + " servicing stack preflight: " + e.what());
                }
            } else {
                acq.msu = acquire(std::span<const S>(all_keys).subspan(all_pos), &shared_batch);
                ++all_pos;
                struct stat st{};
                require(!fstat(acq.msu->n, &st) && st.st_size > 0, "cannot read the update package");
                acq.total_bytes = uint64_t(st.st_size);
                try {
                    if (!step["servicing_stack"].empty()) {
                        progress("preflight_servicing_stack", 0, 0);
                        auto r = locate_msu(acq.msu->n).stack;
                        require(step["servicing_stack"].size() == 1 &&
                                    r.length == step["servicing_stack"][0]["bytes"].asUInt64(),
                                "servicing stack layout mismatch");
                        auto hash = step["servicing_stack"][0]["sha256"].asString();
                        size_t n;
                        if (i == 0) {
                            checkpoint_stack = std::make_unique<StackContents>(acq.msu->n, r, hash);
                            n = checkpoint_stack->count();
                        } else
                            n = verify_stack(acq.msu->n, r, hash);
                        progress("preflight_servicing_stack", n, n);
                    }
                } catch (const std::exception &e) {
                    throw UupBuildError("needs_servicing",
                                        step["kb"].asString() + " servicing stack preflight: " + e.what());
                }
            }
            update_bundles.push_back(std::move(acq));
        }
        required_servicing = std::move(plan);
        batch_opt = std::move(shared_batch);
    }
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
    if (!batch_opt) {
        auto requirements = db.payload;
        requirements.insert(apps.payload.begin(), apps.payload.end());
        check_capacity(dir.n, requirements);
        auto all_keys = objects;
        all_keys.insert(all_keys.end(), app_keys.begin(), app_keys.end());
        batch_opt = prepare_download_batch(files, dir.n, all_keys, progress);
    }
    pin_revision();
    std::vector<std::unique_ptr<Fd>> hold;
    std::vector<int> wims, cabs;
    int primary = -1;
    for (size_t i = 0; i < objects.size(); ++i) {
        auto &f = files[objects[i]];
        auto name = lowercase(f["name"].asString());
        auto fd = acquire(std::span<const S>(objects).subspan(i), &*batch_opt);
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
        if (batch_opt->download_files == 0 || i + 1 == objects.size())
            progress("verified_files", i + 1, objects.size());
    }
    require(primary >= 0, "metadata ESD unavailable");
    for (size_t i = 0; i < app_keys.size(); ++i)
        apps.files[files[app_keys[i]]["sha256"].asString()] =
            acquire(std::span<const S>(app_keys).subspan(i), &*batch_opt);
    // Published objects are immutable to our cache writers. Held fds keep this
    // build on the verified inodes while other workers start new downloads.
    require(flock(dir.n, LOCK_UN) == 0, "cannot release UUP cache lock");
    wims.insert(wims.begin(), primary);
    progress("preflight_image", 0, 0);
    std::optional<UupImage> image;
    image.emplace(wims);
    auto index = image->select(arch, o.edition, o.language, version);
    image->attach_cabinets(index, cabs, progress);
    auto report = image->inspect(index);
    if (!report["wim_resources_complete"].asBool())
        throw UupBuildError("missing_wim_resource",
                            "missing Windows WIM resource: " +
                                report["first_missing_wim_blob_sha1"].asString());
    require(report["missing_boot_paths"].empty(), "incomplete Windows UEFI boot resources");
    if (!required_servicing.isNull()) {
        progress("read_canonical_cbs_state", 0, 0);
        CbsPackages packages;
        CbsFeatures features;
        CbsOwners owners;
        auto identity =
            read_cbs_identity([&](const S &member) { return image->read(index, member, 256U << 20); },
                              o.language, &packages, &features, &owners);
        require(
            identity["architecture"] == arch && lowercase(identity["edition"].asString()) == o.edition &&
                identity["requested_ui_language_installed"].asBool() && identity["version"] == version,
            "canonical UUP resources disagree with installed Windows identity");
        require(!identity["packages_pending"].asBool() && !identity["reboot_pending"].asBool(),
                "canonical image has a pending CBS transaction");
        if (checkpoint_stack && !required_servicing["steps"].empty()) {
            auto &first = required_servicing["steps"][0];
            progress("select_servicing_stack", 0, 0);
            auto stack = select_stack_packages(*checkpoint_stack, packages, arch,
                                               first["stack_version"].asString());
            for (const auto &leaf : stack.payloads)
                (void)resolve_payload(*checkpoint_stack, {}, leaf, true);
            progress("select_servicing_stack", stack.payloads.size(), stack.payloads.size());
            checkpoint_stack.reset();
        }
    }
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
    // Free catalog manifest, CompDB, and download tables before extracting & servicing (~50-70 MiB).
    u = J();
    keys.clear();
    db = Components();
    objects.clear();
    locations.clear();
    trim_heap();
    UupServicing servicing;
    if (!apps.items.empty()) {
        servicing.provision = [&](ServicingDisk &disk) { return provision_apps(disk, apps, progress); };
        servicing.verify_apps = [&](const ServicingDisk &disk) { verify_apps(disk, apps); };
        for (const auto &[sha, size] : apps.payload)
            servicing.space += size * 3; // unpacked: 508 MB became 1.3 GB
    }
    if (!required_servicing.isNull()) {
        CbsPackages required;
        J installed_steps(Json::arrayValue);
        const auto &steps = required_servicing["steps"];
        WmiBaseline baseline([&](const S &path, size_t limit) {
            if (image)
                return image->read_wbem_source(index, path, limit);
            UupImage tmp(wims);
            tmp.attach_cabinets(index, cabs, nullptr);
            return tmp.read_wbem_source(index, path, limit);
        });
        TaskBaseline tasks([&] {
            if (image)
                return image->read(index, "/Windows/System32/config/SOFTWARE", 256U << 20);
            UupImage tmp(wims);
            tmp.attach_cabinets(index, cabs, nullptr);
            return tmp.read(index, "/Windows/System32/config/SOFTWARE", 256U << 20);
        });
        servicing.release_source = [&] {
            if (image) {
                auto sw = image->read(index, "/Windows/System32/config/SOFTWARE", 256U << 20);
                tasks.preload(sw);
                sw.clear();
                sw.shrink_to_fit();
                image->read_wbem_all(index, [&](const S &path, std::span<const uint8_t> bytes) {
                    baseline.preload(path, bytes);
                });
                image.reset();
                trim_heap();
            }
        };
        S installed_ekb_root;
        auto apply_enablement = [&](ServicingDisk &disk, const J &ekb) -> J {
            require(enablement_bundle != nullptr, "missing downloaded enablement package");
            {
                J ev(Json::objectValue);
                ev["phase"] = "install_package_content";
                ev["done"] = Json::UInt64(0);
                ev["total"] = Json::UInt64(1);
                ev["bytes_done"] = Json::UInt64(0);
                ev["bytes_total"] = Json::UInt64(0);
                emit_progress_json(ev, progress);
            }
            std::unique_ptr<PackageCabinet> contents = open_package_file(enablement_bundle->n);
            installed_ekb_root = contents->root_package();
            LcuSource source(std::move(contents), installed_manifest_dictionary(disk));
            std::map<S, S> prior;
            auto r = apply_package(source, installed_ekb_root, disk, prior, progress, CbsIntent::install,
                                   true);
            r["migration_manifests"] = Json::UInt64(disk.add_migration_manifests(source.migration_manifests));
            r["kb"] = ekb["kb"];
            r["package"] = installed_ekb_root;
            if (!disk.fast_build())
                disk.flush_catalogs();
            disk.clear_checkpoint_caches();
            return r;
        };
        servicing.apply = [&](ServicingDisk &disk) {
            disk.use_wmi_baseline(baseline);
            disk.use_task_baseline(tasks);
            if (steps.empty() && required_servicing.isMember("enablement")) {
                try {
                    installed_steps.append(apply_enablement(disk, required_servicing["enablement"]));
                } catch (const std::exception &e) {
                    throw UupBuildError("needs_servicing",
                                        required_servicing["enablement"]["kb"].asString() + ": " + e.what());
                }
                return installed_steps;
            }
            for (Json::ArrayIndex i = 0; i < steps.size(); ++i) {
                require_update_space(disk, update_bundles.at(i).total_bytes, false);
                try {
                    J ekb_receipt;
                    if (steps[i].isMember("enablement"))
                        ekb_receipt = apply_enablement(disk, steps[i]["enablement"]);
                    required.clear();
                    auto step_receipt = install_checkpoint(update_bundles.at(i).bundle(), steps[i], disk, arch,
                                                           o.edition, o.language, progress, required);
                    if (!ekb_receipt.isNull())
                        step_receipt["enablement"] = std::move(ekb_receipt);
                    installed_steps.append(std::move(step_receipt));
                    disk.clear_checkpoint_caches();
                } catch (const std::exception &e) {
                    throw UupBuildError("needs_servicing", steps[i]["kb"].asString() + ": " + e.what());
                }
            }
            return installed_steps;
        };
        servicing.verify = [&](const ServicingDisk &disk) {
            if(tasks.used())tasks.verify_reopened(HiveEdit(disk.hive("SOFTWARE")));
            baseline.verify_reopened([&](const S &path,size_t limit){return disk.read(path,limit);});
            CbsPackages inv;
            checkpoint_state(disk, arch, o.edition, o.language, "10.0." + build, &inv);
            check_required_states(inv, required);
            if (!installed_ekb_root.empty()) {
                auto ekb_found = std::find_if(inv.begin(), inv.end(), [&](const auto &entry) {
                    return lowercase(entry.first) == lowercase(installed_ekb_root);
                });
                require(ekb_found != inv.end() && (ekb_found->second == 112 || ekb_found->second == 128),
                        "reopened disk lacks installed enablement package: " + installed_ekb_root);
            }
            if (steps.empty() && !installed_ekb_root.empty())
                return;
            require(installed_steps.size() == steps.size() && !installed_steps.empty(),
                    "incomplete checkpoint chain");
            for (Json::ArrayIndex i = 0; i < installed_steps.size(); ++i) {
                const auto &proof = installed_steps[i];
                auto root = proof["rollup"].asString();
                auto found = std::find_if(inv.begin(), inv.end(),
                                          [&](const auto &entry) { return lowercase(entry.first) == root; });
                require(found != inv.end(), "reopened disk lacks checkpoint: " + root);
                auto mum = disk.package_mum(root);
                auto cat = disk.read("/Windows/servicing/Packages/" + root + ".cat", 64U << 20);
                verify_rollup_readback(proof, found->second, i + 1 < installed_steps.size(), mum, cat);
            }
        };
        // As require_update_space() asks before each step; what one leaves is less.
        for (size_t i = 0; i < update_bundles.size(); ++i)
            servicing.space += update_bundles[i].total_bytes / 2 * (i + 1 == update_bundles.size() ? 5 : 3);
        report["image_version"] = "10.0." + build;
        report["scope"] = "native_offline_servicing";
        return write_uup_disk(image->handle(), index, o.output, o.size_mib, o.sector_size,
                              std::move(report), &servicing, o.format, o.dynamic);
    }
    return write_uup_disk(image->handle(), index, o.output, o.size_mib, o.sector_size, std::move(report),
                          apps.items.empty() ? nullptr : &servicing, o.format, o.dynamic);
}
} // namespace
std::vector<uint8_t> installed_manifest_dictionary(ServicingDisk &disk);
static J scavenge_components(const S &path, bool check, bool reset_base);
namespace {
// DISM /Get-Packages for an offline image: the visible CBS packages of the
// image's SOFTWARE hive with their state and install time (read-only).
J image_packages(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image packages DISK");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    HiveEdit software(image.hive("SOFTWARE"));
    const S root = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";
    auto dword = [&](const S &key, const char *name) -> std::optional<uint32_t> {
        auto v = software.read(key, name);
        if (!v || v->type != 4 || v->bytes.size() != 4)
            return std::nullopt;
        return uint32_t(v->bytes[0]) | uint32_t(v->bytes[1]) << 8 | uint32_t(v->bytes[2]) << 16 |
               uint32_t(v->bytes[3]) << 24;
    };
    static const std::map<uint32_t, const char *> states{
        {0x00, "Absent"},          {0x05, "Uninstall Pending"},   {0x10, "Resolving"},
        {0x20, "Resolved"},        {0x30, "Staging"},             {0x40, "Staged"},
        {0x50, "Superseded"},      {0x60, "Install Pending"},     {0x65, "Partially Installed"},
        {0x70, "Installed"},       {0x80, "Permanent"},           {0xffffffe0, "Cancelled"}};
    J out;
    out["packages"] = J(Json::arrayValue);
    for (const auto &name : software.children(root)) {
        const S key = root + "\\" + name;
        if (dword(key, "Visibility").value_or(0) != 1)
            continue;
        J p;
        p["identity"] = name;
        auto state = dword(key, "CurrentState");
        p["state"] = state && states.contains(*state) ? states.at(*state) : "Unknown";
        if (state)
            p["state_code"] = Json::UInt(*state);
        auto high = dword(key, "InstallTimeHigh"), low = dword(key, "InstallTimeLow");
        if (high && low) {
            // FILETIME (100 ns since 1601) to Unix seconds.
            uint64_t ft = uint64_t(*high) << 32 | *low;
            if (ft >= 116444736000000000ULL)
                p["install_time_unix"] = Json::UInt64((ft - 116444736000000000ULL) / 10000000ULL);
        }
        if (auto client = software.read(key, "InstallClient"); client && (client->type == 1 || client->type == 2))
            p["install_client"] = reg_text(*client);
        out["packages"].append(std::move(p));
    }
    out["count"] = out["packages"].size();
    return out;
}
// DISM /Get-Features and /Get-FeatureInfo for an offline image (read-only).
// An installed package declares its optional features (selectable updates) as
// DWORD values under Packages\<package>\Updates. 255 means the update follows
// its default selection, which the package's .mum gives: <detectNone
// default="true"> is enabled, otherwise disabled (with its payload removed
// when the selectable disposition is "absent"). A feature that detects another
// update (<applicable><detectUpdate>) is enabled only when that one is too.
// Another value, or an Updates\<feature> key's CurrentState, is an explicit
// state. Checked against DISM on an online 26100.9974 install.
struct OfflineFeature {
    S name, package, display, description, state;
    uint32_t value = 255;
    S depends;              // the update this one detects
    bool default_on = false, payload_absent = false, resolved = false, resolving = false;
};
std::map<S, OfflineFeature> offline_features(ServicingDisk &image) {
    HiveEdit software(image.hive("SOFTWARE"));
    const S root = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";
    auto dword = [&](const S &key, const S &name) -> std::optional<uint32_t> {
        auto v = software.read(key, name);
        if (!v || v->type != 4 || v->bytes.size() != 4)
            return std::nullopt;
        return uint32_t(v->bytes[0]) | uint32_t(v->bytes[1]) << 8 | uint32_t(v->bytes[2]) << 16 |
               uint32_t(v->bytes[3]) << 24;
    };
    auto version = [](const S &package) {
        std::array<unsigned, 4> v{};
        auto cut = package.rfind('~');
        if (cut != S::npos)
            sscanf(package.c_str() + cut + 1, "%u.%u.%u.%u", &v[0], &v[1], &v[2], &v[3]);
        return v;
    };
    std::map<S, OfflineFeature> features; // by lowercase name
    for (const auto &package : software.children(root)) {
        const S key = root + "\\" + package, updates = key + "\\Updates";
        auto state = dword(key, "CurrentState");
        if (!state || (*state != 0x70 && *state != 0x80) || !software.has_key(updates))
            continue;
        for (const auto &name : software.values(updates)) {
            auto value = dword(updates, name);
            if (!value || name.empty())
                continue;
            auto &f = features[lowercase(name)];
            if (!f.package.empty() && version(f.package) >= version(package))
                continue;
            f = OfflineFeature{};
            f.name = name;
            f.package = package;
            f.value = *value;
            if (auto explicit_state = dword(updates + "\\" + name, "CurrentState"))
                f.value = *explicit_state;
        }
    }
    // Defaults come from each declaring package's .mum.
    std::map<S, std::vector<std::pair<S, OfflineFeature *>>> by_package;
    for (auto &[key, f] : features)
        by_package[f.package].emplace_back(key, &f);
    auto text = [](xmlNode *n, const char *name) {
        S s;
        if (auto v = xmlGetProp(n, BAD_CAST name)) {
            s = reinterpret_cast<const char *>(v);
            xmlFree(v);
        }
        return s;
    };
    auto child = [](xmlNode *n, const char *name) -> xmlNode * {
        for (auto c = n ? xmlFirstElementChild(n) : nullptr; c; c = xmlNextElementSibling(c))
            if (xmlStrEqual(c->name, BAD_CAST name))
                return c;
        return nullptr;
    };
    for (auto &[package, list] : by_package) {
        std::vector<uint8_t> mum;
        try {
            mum = image.read("/Windows/servicing/Packages/" + package + ".mum", 32U << 20);
        } catch (const std::runtime_error &) {
            continue; // reported as an unknown default
        }
        std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
            xmlReadMemory(reinterpret_cast<const char *>(mum.data()), int(mum.size()), nullptr, nullptr,
                          XML_PARSE_NONET | XML_PARSE_NOBLANKS),
            xmlFreeDoc);
        if (!doc)
            continue;
        std::map<S, xmlNode *> updates;
        if (auto pkg = child(xmlDocGetRootElement(doc.get()), "package"))
            for (auto u = xmlFirstElementChild(pkg); u; u = xmlNextElementSibling(u))
                if (xmlStrEqual(u->name, BAD_CAST "update"))
                    updates.emplace(lowercase(text(u, "name")), u);
        for (auto &[key, f] : list) {
            auto it = updates.find(key);
            if (it == updates.end())
                continue;
            f->display = text(it->second, "displayName");
            f->description = text(it->second, "description");
            if (auto sel = child(it->second, "selectable")) {
                auto none = child(sel, "detectNone");
                f->default_on = none && text(none, "default") == "true";
                f->payload_absent = text(sel, "disposition") == "absent";
            }
            if (auto detect = child(child(it->second, "applicable"), "detectUpdate"))
                if (auto first = xmlFirstElementChild(detect))
                    f->depends = lowercase(text(first, "name"));
            f->resolved = true;
        }
    }
    std::function<S(OfflineFeature &)> resolve = [&](OfflineFeature &f) -> S {
        if (!f.state.empty())
            return f.state;
        if (f.value != 255) {
            switch (f.value) {
            // 1 is an explicit selection (DISM /Enable-Feature), 0 a removal.
            case 0x01: case 0x70: case 0x80: return f.state = "Enabled";
            case 0x00: case 0x40: return f.state = "Disabled";
            case 0x60: return f.state = "Enable Pending";
            case 0x05: return f.state = "Disable Pending";
            default: return f.state = "Unknown";
            }
        }
        if (!f.resolved || f.resolving)
            return f.state = "Unknown";
        f.resolving = true;
        S state = f.default_on ? "Enabled" : f.payload_absent ? "Disabled with Payload Removed" : "Disabled";
        if (f.default_on && !f.depends.empty()) {
            auto dep = features.find(f.depends);
            if (dep == features.end() || resolve(dep->second) != "Enabled")
                state = "Disabled";
        }
        f.resolving = false;
        return f.state = state;
    };
    for (auto &[_, f] : features)
        resolve(f);
    return features;
}
J feature_json(const OfflineFeature &f, bool detail) {
    J out;
    out["name"] = f.name;
    out["state"] = f.state;
    if (detail) {
        out["package"] = f.package;
        if (!f.display.empty())
            out["display_name"] = f.display;
        if (!f.description.empty())
            out["description"] = f.description;
        if (f.value == 255)
            out["default"] = f.default_on ? "enabled" : "disabled";
        else
            out["state_code"] = Json::UInt(f.value);
        if (!f.depends.empty())
            out["depends_on"] = f.depends;
    }
    return out;
}
J image_features(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image features DISK");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    J out;
    out["features"] = J(Json::arrayValue);
    for (const auto &[_, f] : offline_features(image))
        if (f.value <= 255) // flag values (Recall: 0x10000) are not optional features DISM lists
            out["features"].append(feature_json(f, false));
    out["count"] = out["features"].size();
    return out;
}
J image_feature_info(const std::vector<S> &a) {
    require(a.size() == 3 && !a[2].empty() && a[2].size() <= 256,
            "usage: wintool image feature-info DISK FEATURE");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    auto features = offline_features(image);
    auto it = features.find(lowercase(a[2]));
    require(it != features.end(), "feature not found: " + a[2]);
    return feature_json(it->second, true);
}
namespace {
S control_set(const HiveEdit &system);
}
// The PRODUCT_* number of an offline Windows; 0 when nothing says it. ProductPolicy is that
// of the edition an image was composed from until its first start, and names that edition.
uint32_t offline_product(const HiveEdit &system, const S &edition) {
    const S options = control_set(system) + "\\Control\\ProductOptions";
    if (auto v = system.read(options, "ProductPolicy"); v && v->type == 3) {
        const std::span<const uint8_t> policy(v->bytes);
        if (!edition.empty() && !strcasecmp(sipolicy_read_product_policy_text(policy, "Kernel-EditionName").c_str(), edition.c_str()))
            for (auto k : {"Kernel-BrandingInfo", "Kernel-ProductInfo"})
                if (auto n = sipolicy_read_product_policy_u32(policy, k); n && *n)
                    return *n;
    }
    // "Microsoft.Windows.48.X19-98841_8wekyb3d8bbwe"
    const std::string_view prefix = "Microsoft.Windows.";
    uint32_t product = 0;
    if (auto v = system.read(options, "OSProductPfn"); v && v->type == 1)
        if (const S pfn = reg_text(*v); pfn.starts_with(prefix)) {
            const char *end = pfn.data() + pfn.size();
            const auto [stop, error] = std::from_chars(pfn.data() + prefix.size(), end, product);
            if (error != std::errc{} || stop == end || *stop != '.')
                product = 0;
        }
    return product;
}
// DISM /Get-CurrentEdition and the version summary of /Get-ImageInfo for an
// offline image (read-only).
J image_info(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image info DISK");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    HiveEdit software(image.hive("SOFTWARE"));
    const S key = "Microsoft\\Windows NT\\CurrentVersion";
    J out;
    for (auto name : {"EditionID", "ProductName", "CompositionEditionID", "InstallationType", "CurrentBuild",
                      "DisplayVersion", "BuildLabEx", "ReleaseId"})
        if (auto v = software.read(key, name); v && (v->type == 1 || v->type == 2))
            out[name] = reg_text(*v);
    for (auto name : {"UBR", "CurrentMajorVersionNumber", "CurrentMinorVersionNumber"})
        if (auto v = software.read(key, name); v && v->type == 4 && v->bytes.size() == 4)
            out[name] = Json::UInt(uint32_t(v->bytes[0]) | uint32_t(v->bytes[1]) << 8 |
                                   uint32_t(v->bytes[2]) << 16 | uint32_t(v->bytes[3]) << 24);
    if (out.isMember("CurrentBuild") && out.isMember("UBR"))
        out["version"] = "10.0." + out["CurrentBuild"].asString() + "." + std::to_string(out["UBR"].asUInt());
    // "26100.1.arm64fre.ge_release.240331-1435"
    const S lab = out["BuildLabEx"].asString();
    for (const auto &[mark, arch] : {std::pair{".arm64fre.", "arm64"}, std::pair{".amd64fre.", "amd64"}, std::pair{".x86fre.", "x86"}})
        if (lab.find(mark) != S::npos)
            out["arch"] = arch;
    // ProductName says Windows 10 in every Windows 11. The name that Windows shows is in its branding.
    try {
        HiveEdit system(image.hive("SYSTEM"));
        if (const auto product = offline_product(system, out["EditionID"].asString()))
            if (const S name = pe_brand_name(image.read("/Windows/Branding/Basebrd/basebrd.dll", 16U << 20), product); !name.empty())
                out["product_name"] = name;
    } catch (const std::exception &) {
        // Without it the rest is as good.
    }
    return out;
}
// DISM /Get-PackageInfo for an offline image: the package's .mum attributes
// (servicing\Packages) and its recorded CBS state (read-only).
J image_package_info(const std::vector<S> &a) {
    require(a.size() == 3 && !a[2].empty() && a[2].size() <= 256 &&
                a[2].find_first_of("/\\") == S::npos && a[2].find("..") == S::npos,
            "usage: wintool image package-info DISK PACKAGE_IDENTITY");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    auto mum = image.read("/Windows/servicing/Packages/" + a[2] + ".mum", 16U << 20);
    std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
        xmlReadMemory(reinterpret_cast<const char *>(mum.data()), int(mum.size()), nullptr, nullptr,
                      XML_PARSE_NONET | XML_PARSE_NOBLANKS),
        xmlFreeDoc);
    require(doc != nullptr, "unreadable package manifest");
    auto root = xmlDocGetRootElement(doc.get());
    J out;
    out["identity"] = a[2];
    auto text = [](xmlNode *n, const char *name) {
        S s;
        if (auto v = xmlGetProp(n, BAD_CAST name)) {
            s = reinterpret_cast<const char *>(v);
            xmlFree(v);
        }
        return s;
    };
    for (auto name : {"displayName", "description", "company", "copyright", "supportInformation",
                      "creationTimeStamp", "lastUpdateTimeStamp"})
        if (auto v = text(root, name); !v.empty())
            out[name] = v;
    for (auto n = xmlFirstElementChild(root); n; n = xmlNextElementSibling(n))
        if (xmlStrEqual(n->name, BAD_CAST "package")) {
            for (auto name : {"releaseType", "restart", "targetPartition", "binaryPartition"})
                if (auto v = text(n, name); !v.empty())
                    out[name] = v;
            break;
        }
    HiveEdit software(image.hive("SOFTWARE"));
    const S key = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages\\" + a[2];
    if (auto v = software.read(key, "CurrentState"); v && v->type == 4 && v->bytes.size() == 4)
        out["state_code"] = Json::UInt(uint32_t(v->bytes[0]) | uint32_t(v->bytes[1]) << 8 |
                                       uint32_t(v->bytes[2]) << 16 | uint32_t(v->bytes[3]) << 24);
    return out;
}
// DISM /Get-Drivers [/All] for an offline image: the driver store packages of
// the DRIVERS hive. Third-party packages are the ones published as oemN.inf.
J image_drivers(const std::vector<S> &a) {
    require(a.size() == 2 || (a.size() == 3 && a[2] == "--all"), "usage: wintool image drivers DISK [--all]");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    J out;
    out["drivers"] = J(Json::arrayValue);
    // Packages are registered in SYSTEM\DriverDatabase (those of boot-critical
    // classes, and every package of an image without a DRIVERS DriverDatabase)
    // or in the DRIVERS hive (see driver_store.hpp).
    for (const char *hive : {"SYSTEM", "DRIVERS"}) {
        HiveEdit drivers(image.hive(hive));
        const S db = "DriverDatabase";
        if (!drivers.has_key(db + "\\DriverPackages"))
            continue;
        std::map<S, S> published; // driver store package -> oemN.inf
        for (const auto &inf : drivers.children(db + "\\DriverInfFiles"))
            if (lowercase(inf).starts_with("oem"))
                if (auto active = drivers.read(db + "\\DriverInfFiles\\" + inf, "Active");
                    active && (active->type == 1 || active->type == 2))
                    published[lowercase(reg_text(*active))] = inf;
        for (const auto &name : drivers.children(db + "\\DriverPackages")) {
            auto oem = published.find(lowercase(name));
            if (a.size() == 2 && oem == published.end())
                continue;
            const S key = db + "\\DriverPackages\\" + name;
            J d;
            d["driver_store_name"] = name;
            d["inbox"] = oem == published.end();
            d["registry"] = hive;
            if (oem != published.end())
                d["published_name"] = oem->second;
            // InfName holds an imported package's original name; an inbox
            // package's default value is its INF name.
            if (auto v = drivers.read(key, "InfName"); v && (v->type == 1 || v->type == 2))
                d["original_file_name"] = reg_text(*v);
            else if (auto v = drivers.read(key, ""); v && (v->type == 1 || v->type == 2))
                d["original_file_name"] = reg_text(*v);
            if (auto v = drivers.read(key, "Provider"); v && (v->type == 1 || v->type == 2))
                d["provider"] = reg_text(*v);
            // PnP's hash of the package's files; ffffffffffffffff from an offline
            // import (wintool add-driver, DISM), which 28000 rejects (code 28).
            if (auto v = drivers.read(key, "ManifestHash"); v && v->type == 11 && v->bytes.size() == 8) {
                uint64_t h = 0;
                for (unsigned i = 0; i < 8; ++i)
                    h |= uint64_t(v->bytes[i]) << (8 * i);
                char hex[17];
                snprintf(hex, sizeof hex, "%016llx", static_cast<unsigned long long>(h));
                d["manifest_hash"] = hex;
            }
            // Version: 0xffff, u16 length, u32, class GUID, FILETIME date, 4 x u16 version (low word
            // first).
            if (auto v = drivers.read(key, "Version"); v && v->type == 3 && v->bytes.size() >= 40) {
                const auto &b = v->bytes;
                auto u16 = [&](size_t p) { return unsigned(b[p] | b[p + 1] << 8); };
                char guid[40];
                snprintf(guid, sizeof guid, "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
                         unsigned(b[8] | b[9] << 8 | b[10] << 16 | unsigned(b[11]) << 24), u16(12),
                         u16(14), b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]);
                d["class_guid"] = guid;
                uint64_t ft = 0;
                for (unsigned i = 0; i < 8; ++i)
                    ft |= uint64_t(b[24 + i]) << (8 * i);
                if (ft >= 116444736000000000ULL)
                    d["date_unix"] = Json::UInt64((ft - 116444736000000000ULL) / 10000000ULL);
                d["version"] = std::to_string(u16(38)) + "." + std::to_string(u16(36)) + "." +
                               std::to_string(u16(34)) + "." + std::to_string(u16(32));
            }
            out["drivers"].append(std::move(d));
        }
    }
    out["count"] = out["drivers"].size();
    return out;
}
// DISM /Get-ProvisionedAppxPackages for an offline image: the all-user
// provisioned packages (AppxAllUserStore\Applications), plus the inbox system
// apps that AppX registers for every user (InboxApplications).
J image_appx(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image appx DISK");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    HiveEdit software(image.hive("SOFTWARE"));
    const S store = "Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore";
    J out;
    for (const auto &[label, sub] : {std::pair{"provisioned", "Applications"}, {"inbox", "InboxApplications"}}) {
        out[label] = J(Json::arrayValue);
        for (const auto &name : software.children(store + "\\" + sub)) {
            J p;
            p["package_full_name"] = name;
            // PackageFullName: Name_Version_Architecture_ResourceId_PublisherId
            std::vector<S> fields;
            for (size_t i = 0;;) {
                auto j = name.find('_', i);
                fields.push_back(name.substr(i, j == S::npos ? S::npos : j - i));
                if (j == S::npos)
                    break;
                i = j + 1;
            }
            if (fields.size() == 5) {
                p["display_name"] = fields[0];
                p["version"] = fields[1];
                p["architecture"] = fields[2];
                p["publisher_id"] = fields[4];
            }
            if (auto v = software.read(store + "\\" + sub + "\\" + name, "Path"); v && (v->type == 1 || v->type == 2))
                p["path"] = reg_text(*v);
            out[label].append(std::move(p));
        }
    }
    return out;
}
// DISM /Set-ProvisionedAppxDataFile for an offline image. DISM 10.0.28000 on
// 26200.8037 (.38 rb\apx) matches the package by family alone (Name and
// publisher id: a bundle, a resource pack or a wrong version all name it; an
// unknown family is error 87) and copies the file to its staged main package
// (the one without a resource id) as Program Files\WindowsApps\<main>\
// microsoft.system.package.metadata\Custom.data: a hidden system folder and a
// file with only inherited ACEs, owned by BA. The registry is not touched; a
// later call replaces the file, an empty file included.
J image_set_appx_data_file(const std::vector<S> &a) {
    require(a.size() == 4, "usage: wintool image set-appx-data-file DISK PACKAGE FILE");
    std::vector<uint8_t> data;
    {
        std::ifstream in(a[3], std::ios::binary);
        require(bool(in), "cannot read " + a[3]);
        data.assign(std::istreambuf_iterator<char>(in), {});
        require(data.size() <= (64U << 20), "custom data larger than 64 MiB: " + a[3]);
    }
    const S &full = a[2];
    std::vector<S> fields;
    for (size_t at = 0;;) {
        auto j = full.find('_', at);
        fields.push_back(full.substr(at, j == S::npos ? S::npos : j - at));
        if (j == S::npos)
            break;
        at = j + 1;
    }
    require(fields.size() == 5 && !fields[0].empty() && !fields[4].empty() && full.find_first_of("\\/") == S::npos,
            "invalid package full name: " + full);
    const S family = lowercase(fields[0] + "_" + fields[4]);
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    HiveEdit software(image.hive("SOFTWARE"));
    const S staged = "Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\Staged";
    S main;
    if (software.has_key(staged))
        for (const auto &f : software.children(staged))
            if (lowercase(f) == family)
                for (const auto &p : software.children(staged + "\\" + f)) {
                    // Name_Version_Architecture_ResourceId_PublisherId
                    const auto first = p.find('_'), last = p.rfind('_');
                    const auto underscores = std::count(p.begin(), p.end(), '_');
                    if (underscores == 4 && p[last - 1] == '_' && first != last) {
                        require(main.empty(), "package family " + f + " has several main packages");
                        main = p;
                    }
                }
    require(!main.empty(), "no staged package of family " + fields[0] + "_" + fields[4]);
    const S root = "/Program Files/WindowsApps/" + main, dir = root + "/microsoft.system.package.metadata";
    const S file = "Custom.data";
    bool replaced = false;
    std::optional<std::vector<uint8_t>> old;
    if (image.has_directory(dir)) {
        try {
            old = image.read(dir + "/" + file, 64U << 20);
        } catch (const std::exception &) {
        }
    } else
        image.directory(dir, inherited_security_descriptor(image.directory_security(root), true), true, false,
                        0x6 /* hidden, system */);
    if (old && *old != data) {
        image.remove_appx_custom_data(main);
        replaced = true;
    }
    if (!old || replaced)
        image.store_file(dir, file, data, inherited_security_descriptor(image.directory_security(dir), false));
    raw->sync();
    J out;
    out["package"] = main;
    out["path"] = "Program Files\\WindowsApps\\" + main + "\\microsoft.system.package.metadata\\" + file;
    out["bytes"] = Json::UInt64(data.size());
    out["changed"] = !old || replaced;
    return out;
}
// DISM /Optimize-ProvisionedAppxPackages for an offline image, as checked on
// x64 26200.8037 (.38 rb\opt): DISM hashes the payload files that each staged
// package's AppxBlockMap.xml lists (not the footprint files, nor
// microsoft.system.package.metadata) for every package under
// AppxAllUserStore\Staged except bundles, then hardlinks identical files to
// the first one. "First" follows the package names and, inside a package, a
// depth-first walk in name order (NTFS order, case-insensitive): not the block
// map's order, nor the older file. Frameworks (not staged) are not touched,
// and the registry is left unchanged.
J image_optimize_appx(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image optimize-appx DISK");
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    HiveEdit software(image.hive("SOFTWARE"));
    const S staged = "Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\Staged";
    auto upper = [](S s) {
        for (auto &c : s)
            if (c >= 'a' && c <= 'z')
                c = char(c - 'a' + 'A');
        return s;
    };
    // Only provisioned apps: their frameworks (VCLibs, UI.Xaml, NET.Native,
    // WindowsAppRuntime) are staged too but DISM does not hash them.
    std::set<S> provisioned;
    const S applications = "Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\Applications";
    if (software.has_key(applications))
        for (const auto &full : software.children(applications)) {
            const auto first = full.find('_'), last = full.rfind('_');
            if (first != S::npos && last != first)
                provisioned.insert(lowercase(full.substr(0, first) + full.substr(last)));
        }
    std::vector<S> packages;
    if (software.has_key(staged))
        for (const auto &f : software.children(staged))
            for (const auto &p : provisioned.count(lowercase(f)) ? software.children(staged + "\\" + f)
                                                                 : std::vector<S>{}) {
                const auto underscores = std::count(p.begin(), p.end(), '_');
                require(underscores == 4 && p.find_first_of("\\/") == S::npos, "invalid staged package name: " + p);
                if (p.find("_~_") == S::npos) // a bundle's own folder holds no payload
                    packages.push_back(p);
            }
    std::sort(packages.begin(), packages.end(), [&](const S &x, const S &y) { return upper(x) < upper(y); });
    std::vector<S> paths;
    size_t total = 0;
    for (const auto &p : packages) {
        const S root = "/Program Files/WindowsApps/" + p;
        const auto map = image.read(root + "/AppxBlockMap.xml", 256U << 20);
        std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
            xmlReadMemory(reinterpret_cast<const char *>(map.data()), int(map.size()), nullptr, nullptr,
                          XML_PARSE_NONET | XML_PARSE_NOBLANKS | XML_PARSE_HUGE),
            xmlFreeDoc);
        require(doc != nullptr, "unreadable block map of " + p);
        std::vector<std::vector<S>> files;
        for (auto n = xmlFirstElementChild(xmlDocGetRootElement(doc.get())); n; n = xmlNextElementSibling(n)) {
            if (!xmlStrEqual(n->name, BAD_CAST "File"))
                continue;
            auto v = xmlGetProp(n, BAD_CAST "Name");
            require(v != nullptr, "block map file without a name in " + p);
            S name = reinterpret_cast<const char *>(v);
            xmlFree(v);
            std::vector<S> parts;
            for (size_t at = 0;;) {
                auto j = name.find('\\', at);
                parts.push_back(name.substr(at, j == S::npos ? S::npos : j - at));
                if (j == S::npos)
                    break;
                at = j + 1;
            }
            for (const auto &c : parts)
                require(!c.empty() && c != "." && c != ".." && c.find('/') == S::npos,
                        "invalid block map path in " + p + ": " + name);
            files.push_back(std::move(parts));
        }
        std::sort(files.begin(), files.end(), [&](const auto &x, const auto &y) {
            return std::lexicographical_compare(x.begin(), x.end(), y.begin(), y.end(),
                                                [&](const S &l, const S &r) { return upper(l) < upper(r); });
        });
        total += files.size();
        for (const auto &parts : files) {
            S path = root;
            for (const auto &c : parts)
                path += "/" + c;
            paths.push_back(std::move(path));
        }
    }
    const auto [relinked, freed] = image.link_identical_files(paths);
    raw->sync();
    J out;
    out["packages"] = Json::UInt64(packages.size());
    out["files"] = Json::UInt64(total);
    out["relinked"] = Json::UInt64(relinked);
    out["freed_bytes"] = Json::UInt64(freed);
    return out;
}
// DISM /Remove-ProvisionedAppxPackage for an offline image. As DISM does
// (checked on an x64 26200.8037 image): AppxAllUserStore\Applications\<full
// name> and Staged\<family> go, Deprovisioned\<family> is added so that a
// feature update does not provision it again, and the package's own folders in
// Program Files\WindowsApps (the bundle and each staged package of its family)
// are deleted. Shared dependencies (VCLibs) stay. So does a package that a user
// of the image already has: it is no longer provisioned for new users, but its
// folders and Staged entries are what that user's installation runs from.
J image_remove_appx(const std::vector<S> &a) {
    require(a.size() >= 3, "usage: wintool image remove-appx DISK PACKAGE...");
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    const auto before = image.hive("SOFTWARE");
    HiveEdit software(before);
    const S store = "Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore";
    const S apps = "\\program files\\windowsapps\\";
    // The WindowsApps folder a registered manifest path names. Windows replaces
    // %SYSTEMDRIVE% by the drive letter when it first runs.
    auto folder = [&](const S &key) {
        auto v = software.read(key, "Path");
        require(v && (v->type == 1 || v->type == 2), "AppX registration without a path: " + key);
        const S path = reg_text(*v);
        const S text = lowercase(path);
        const size_t drive = text.starts_with("%systemdrive%") ? 13 : 2;
        require(path.size() > drive + apps.size() && text.compare(drive, apps.size(), apps) == 0 &&
                    (drive != 2 || (text[1] == ':' && text[0] >= 'a' && text[0] <= 'z')),
                "AppX package outside WindowsApps: " + path);
        const size_t start = drive + apps.size();
        return path.substr(start, path.find('\\', start) - start);
    };
    // The families installed for a user: AppxAllUserStore\<SID>\<full name>.
    std::set<S> installed;
    for (const auto &sid : software.children(store))
        if (sid.starts_with("S-1-"))
            for (const auto &name : software.children(store + "\\" + sid))
                installed.insert(lowercase(name.substr(0, name.find('_')) + name.substr(name.rfind('_') + 1)));
    struct Removal {
        S full;
        std::set<S> folders;
        bool keep;
    };
    std::vector<Removal> removals;
    std::set<S> requested;
    for (size_t i = 2; i < a.size(); i++) {
        const S &full = a[i];
        std::vector<S> fields;
        for (size_t at = 0;;) {
            auto j = full.find('_', at);
            fields.push_back(full.substr(at, j == S::npos ? S::npos : j - at));
            if (j == S::npos)
                break;
            at = j + 1;
        }
        require(fields.size() == 5 && !fields[0].empty() && !fields[4].empty() &&
                    full.find_first_of("\\/") == S::npos && requested.insert(lowercase(full)).second,
                "invalid package full name: " + full);
        S key;
        for (const auto &name : software.children(store + "\\Applications"))
            if (lowercase(name) == lowercase(full))
                key = store + "\\Applications\\" + name;
        require(!key.empty(), "not a provisioned AppX package: " + full);
        const S family = fields[0] + "_" + fields[4];
        std::set<S> folders{folder(key)};
        const S staged = store + "\\Staged\\" + family;
        if (software.has_key(staged))
            for (const auto &name : software.children(staged))
                folders.insert(folder(staged + "\\" + name));
        for (const auto &f : folders)
            require(lowercase(f).starts_with(lowercase(fields[0]) + "_"),
                    "AppX folder " + f + " is not of package " + fields[0]);
        const bool keep = installed.contains(lowercase(fields[0] + fields[4]));
        software.delete_tree(key);
        if (!keep && software.has_key(staged))
            software.delete_tree(staged);
        software.ensure(store + "\\Deprovisioned\\" + family);
        removals.push_back({full, std::move(folders), keep});
    }
    image.replace_hive("SOFTWARE", before, software.finish());
    J out;
    out["removed"] = J(Json::arrayValue);
    for (const auto &[full, folders, keep] : removals) {
        J r;
        r["package_full_name"] = full;
        r["kept_for_users"] = keep;
        r["folders"] = J(Json::arrayValue);
        for (const auto &f : folders) {
            // A folder may already be gone (an earlier removal of a shared bundle).
            if (!keep && image.has_directory("/Program Files/WindowsApps/" + f)) {
                image.remove_appx_directory(f);
                r["folders"].append(f);
            }
        }
        out["removed"].append(std::move(r));
    }
    raw->sync();
    return out;
}
// Locale data for /Set-UserLocale and /Set-SysLocale: what GetLocaleInfoEx
// returns for each locale (locale_table.inc), as DISM writes it.
namespace {
#include "locale_table.inc"
using LocaleRow = std::map<S, S>;
std::vector<S> split_tabs(const char *text) {
    std::vector<S> out;
    S s(text);
    for (size_t at = 0;;) {
        auto j = s.find('\t', at);
        out.push_back(s.substr(at, j == S::npos ? S::npos : j - at));
        if (j == S::npos)
            return out;
        at = j + 1;
    }
}
const LocaleRow &locale_row(const S &name) {
    static const auto table = [] {
        std::map<S, LocaleRow> rows;
        const auto columns = split_tabs(kLocaleColumns);
        for (const char *line : kLocaleRows) {
            auto fields = split_tabs(line);
            require(fields.size() == columns.size(), "corrupt locale table");
            LocaleRow row;
            for (size_t i = 0; i < columns.size(); ++i)
                row[columns[i]] = fields[i];
            rows.emplace(lowercase(fields[0]), std::move(row));
        }
        return rows;
    }();
    auto it = table.find(lowercase(name));
    require(it != table.end(), "unknown locale (a name such as en-US): " + name);
    return it->second;
}
// The values DISM writes to Control Panel\International (checked on 26200.8037
// for en-US, fr-FR and zh-CN: every value equals the table).
constexpr const char *kInternationalValues[] = {
    "NumShape", "iCalendarType", "iCountry", "iCurrDigits", "iCurrency", "iDate", "iDigits",
    "iFirstDayOfWeek", "iFirstWeekOfYear", "iLZero", "iMeasure", "iNegCurr", "iNegNumber",
    "iPaperSize", "iTLZero", "iTime", "iTimePrefix", "s1159", "s2359", "sCurrency", "sDate",
    "sDecimal", "sGrouping", "sLanguage", "sList", "sLongDate", "sMonDecimalSep", "sMonGrouping",
    "sMonThousandSep", "sNativeDigits", "sNegativeSign", "sPositiveSign", "sShortDate", "sShortTime",
    "sThousand", "sTime", "sTimeFormat", "sYearMonth"};
// Set a REG_SZ unless it already holds the text; returns whether it changed.
bool set_text(HiveEdit &h, const S &key, const S &name, const S &text) {
    HiveValue v{1, reg_utf16(text)};
    if (auto old = h.read(key, name); old && *old == v)
        return false;
    h.set(key, name, v);
    return true;
}
S control_set(const HiveEdit &system) {
    return current_control_set(system);
}
} // namespace
// Services whose ImagePath names no file, as {service: ImagePath}. An update that
// replaces a driver package must move its services along. Some are Microsoft's
// own (a service whose program an optional feature brings), so this only informs.
static std::map<S, S> missing_service_files(const ServicingDisk &disk) {
    const HiveEdit system(disk.hive("SYSTEM"));
    const S services = control_set(system) + "\\Services";
    std::map<S, S> missing;
    std::map<S, bool> known; // many services share svchost.exe
    for (const auto &name : system.children(services)) {
        const auto type = system.read(services + "\\" + name, "Type");
        if (!type || type->type != 4 || type->bytes.size() != 4)
            continue;
        const auto image = system.read(services + "\\" + name, "ImagePath");
        const auto files = service_image_files(image, type->bytes[0], name);
        const bool found = files.empty() || std::any_of(files.begin(), files.end(), [&](const S &file) {
            auto it = known.find(lowercase(file));
            if (it == known.end()) {
                const auto slash = file.rfind('/');
                it = known.emplace(lowercase(file), disk.has_file(file.substr(0, slash), file.substr(slash + 1))
                                                        .value_or(true)).first;
            }
            return it->second;
        });
        if (!found)
            missing[name] = image ? reg_text(*image) : S{};
    }
    return missing;
}
// Those `before` does not have, for the result of an update; also told on stderr.
static J newly_missing_service_files(const ServicingDisk &disk, const std::map<S, S> &before) {
    J out(Json::objectValue);
    for (const auto &[name, path] : missing_service_files(disk))
        if (!before.contains(name)) {
            fprintf(stderr, "wintool: service %s has no file: %s\n", name.c_str(), path.c_str());
            out[name] = path;
        }
    return out;
}
J image_check_services(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image check-services DISK");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    J out;
    out["missing"] = J(Json::objectValue);
    for (const auto &[name, path] : missing_service_files(ServicingDisk(disk.n)))
        out["missing"][name] = path;
    return out;
}
// DISM /Add-ProvisionedAppxPackage /PackagePath /LicensePath
// /DependencyPackagePath for an offline image; see appx_provision.cpp. The
// packages of a flat bundle are looked up beside it.
J image_add_appx(const std::vector<S> &a) {
    const char *usage = "usage: wintool image add-appx DISK PACKAGE (--license FILE | --skip-license) "
                        "[--dependency FILE]... [--stub]";
    require(a.size() >= 4, usage);
    S license_path;
    std::vector<S> dependency_paths;
    bool skip_license = false, stub = false;
    for (size_t i = 3; i < a.size(); ++i)
        if (a[i] == "--skip-license")
            skip_license = true;
        else if (a[i] == "--stub")
            stub = true;
        else if (a[i] == "--license" && i + 1 < a.size() && license_path.empty())
            license_path = a[++i];
        else if (a[i] == "--dependency" && i + 1 < a.size())
            dependency_paths.push_back(a[++i]);
        else
            fail(usage);
    require(skip_license == license_path.empty(), usage);
    auto slurp = [](const S &path, size_t limit) {
        std::ifstream in(path, std::ios::binary);
        require(bool(in), "cannot read " + path);
        std::vector<uint8_t> data((std::istreambuf_iterator<char>(in)), {});
        require(data.size() <= limit, "file too large: " + path);
        return data;
    };
    const auto bundle_bytes = slurp(a[2], 4ULL << 30);
    const auto license = skip_license ? std::vector<uint8_t>{} : slurp(license_path, 1U << 20);
    require(skip_license || !license.empty(), "empty license " + license_path);
    std::vector<std::vector<uint8_t>> frameworks;
    for (const auto &path : dependency_paths)
        frameworks.push_back(slurp(path, 1ULL << 30));
    std::map<S, std::vector<uint8_t>> flat;
    AppxSource app{bundle_bytes, {}, {frameworks.begin(), frameworks.end()}, license, stub};
    const auto folder = fs::path(a[2]).parent_path();
    app.beside = [&](const S &file, const S &) -> std::span<const uint8_t> {
        const auto path = folder / file.substr(file.find_last_of("\\/") + 1); // npos + 1 is 0
        if (!fs::exists(path))
            return {};
        return flat[file] = slurp(path.string(), 1ULL << 30);
    };

    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    AppxProvisioner provisioner(image);
    auto out = provisioner.add(app);
    provisioner.finish();
    raw->sync();
    out["bundle"] = out["provisioned"];
    out["package"] = out["packages"][0];
    out["license"] = license.empty() ? "skipped" : "added";
    return out;
}
// DISM /Set-UserLocale: the locale's formats in Control Panel\International and
// its location in ...\Geo, for HKU\.DEFAULT (the DEFAULT hive) and the default
// user profile that new accounts copy (Users\Default\NTUSER.DAT), as DISM
// writes both.
J image_set_user_locale(const std::vector<S> &a) {
    require(a.size() == 3, "usage: wintool image set-user-locale DISK LOCALE");
    const auto &row = locale_row(a[2]);
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    J out;
    out["locale"] = row.at("name");
    out["changed"] = J(Json::arrayValue);
    for (const char *hive_name : {"DEFAULT", "NTUSER"}) {
        const auto before = image.hive(hive_name);
        HiveEdit hive(before);
        const S key = "Control Panel\\International";
        bool changed = set_text(hive, key, "Locale", row.at("lcid"));
        changed |= set_text(hive, key, "LocaleName", row.at("name"));
        for (const char *name : kInternationalValues)
            changed |= set_text(hive, key, name, row.at(name));
        changed |= set_text(hive, key + "\\Geo", "Name", row.at("GeoName"));
        changed |= set_text(hive, key + "\\Geo", "Nation", row.at("GeoNation"));
        if (changed) {
            image.replace_hive(hive_name, before, hive.finish());
            out["changed"].append(hive_name);
        }
    }
    raw->sync();
    return out;
}
namespace {
// The dummy keyboard layout of each text input processor a locale installs:
// Windows keeps it in input.dll, not in the registry. Values are what DISM
// 10.0.26100.9549 writes to HiddenDummyLayouts on 26200.8037 for each.
const std::map<S, S> kTipLayouts = {
    {"0404:{531FDEBF-9B4C-4A43-A2AA-960E8FCDC732}{6024B45F-5C54-11D4-B921-0080C882687E}", "00000404"},
    {"0404:{B115690A-EA02-48D5-A231-E3578D2FDF80}{B2F9C502-1742-11D4-9790-0080C882687E}", "00000404"},
    {"0411:{03B5835F-F03C-411B-9CE2-AA23E1171E36}{A76C93D9-5523-4E90-AAFA-4DB112F9AC76}", "00000411"},
    {"0412:{A028AE76-01B1-46C2-99C4-ACD9858AE02F}{B5FE1F02-D5F2-4445-9C03-C568F23C99A1}", "00000412"},
    {"042A:{C2CB2CF0-AF47-413E-9780-8BC3A3C16068}{591AE943-56BE-48F6-8966-06B43915CC5A}", "00000409"},
    {"042A:{C2CB2CF0-AF47-413E-9780-8BC3A3C16068}{5FB02EC5-0A77-4684-B4FA-DEF8A2195628}", "00000409"},
    {"045E:{7C472071-36A7-4709-88CC-859513E583A9}{9A4E8FC7-76BF-4A63-980D-FADDADF7E987}", "00000409"},
    {"0473:{E429B25A-E5D3-4D1F-9BE3-0C608477E3A1}{3CAB88B7-CC3E-46A6-9765-B772AD7761FF}", "00000409"},
    {"0478:{E429B25A-E5D3-4D1F-9BE3-0C608477E3A1}{409C8376-007B-4357-AE8E-26316EE3FB0D}", "00000409"},
    {"0804:{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}{FA550B04-5AD7-411F-A5AC-CA038EC515D7}", "00000804"},
};
constexpr const char *kZeroGuid = "{00000000-0000-0000-0000-000000000000}";
constexpr const char *kAssemblyItem = "{34745C63-B2F0-4784-8B67-5E12C8701A31}";
struct InputProfile {
    unsigned lang = 0;
    S layout;       // KLID, lowercase; a TIP's dummy layout
    S tip, profile; // uppercase "{...}"; empty for a keyboard layout
};
S hex8(unsigned long n) {
    char s[16];
    std::snprintf(s, sizeof s, "%08lx", n);
    return s;
}
bool hex_text(const S &s) {
    return !s.empty() && s.find_first_not_of("0123456789abcdefABCDEF") == S::npos;
}
bool guid_text(const S &s) {
    if (s.size() != 38 || s.front() != '{' || s.back() != '}')
        return false;
    for (size_t i = 1; i < 37; ++i)
        if (i == 9 || i == 14 || i == 19 || i == 24 ? s[i] != '-' : !std::isxdigit((unsigned char)s[i]))
            return false;
    return true;
}
S upper(S s) {
    for (auto &c : s)
        c = (char)std::toupper((unsigned char)c);
    return s;
}
// "LANGID:KLID" or "LANGID:{TIP}{profile}" entries separated by ';', or a
// locale name for the keyboards it installs (LOCALE_SKEYBOARDSTOINSTALL).
std::vector<InputProfile> input_profiles(const S &spec) {
    S list = spec;
    if (spec.find(':') == S::npos)
        list = locale_row(spec).at("Keyboards");
    std::vector<InputProfile> out;
    std::set<S> seen;
    for (size_t at = 0; at <= list.size();) {
        auto j = list.find(';', at);
        const S e = list.substr(at, j == S::npos ? S::npos : j - at);
        at = j == S::npos ? list.size() + 1 : j + 1;
        if (e.empty())
            continue;
        const auto colon = e.find(':');
        const S lang = e.substr(0, colon == S::npos ? 0 : colon), rest = colon == S::npos ? S{} : e.substr(colon + 1);
        require(lang.size() == 4 && hex_text(lang), "invalid input profile (LANGID:KLID): " + e);
        InputProfile p;
        p.lang = std::stoul(lang, nullptr, 16);
        require(p.lang != 0, "invalid input language: " + e);
        if (rest.size() == 8 && hex_text(rest)) {
            p.layout = lowercase(rest);
        } else {
            require(rest.size() == 76 && guid_text(rest.substr(0, 38)) && guid_text(rest.substr(38)),
                    "invalid input profile (LANGID:KLID or LANGID:{TIP}{profile}): " + e);
            p.tip = upper(rest.substr(0, 38));
            p.profile = upper(rest.substr(38));
            auto known = kTipLayouts.find(upper(lang) + ":" + p.tip + p.profile);
            require(known != kTipLayouts.end(), "unsupported text input processor: " + e);
            p.layout = known->second;
        }
        require(seen.insert(upper(lang) + ":" + upper(rest)).second, "duplicate input profile: " + e);
        out.push_back(std::move(p));
    }
    require(!out.empty(), "no input profiles in " + spec);
    return out;
}
// The keyboard layout half of a first input's HKL: its own low word, or
// 0xF000 with the layout's "Layout Id" for a variant (00010407: f012).
unsigned hkl_device(const HiveEdit &system, const S &cs, const S &klid) {
    const unsigned long k = std::stoul(klid, nullptr, 16);
    const S key = cs + "\\Control\\Keyboard Layouts\\" + klid;
    require(system.has_key(key), "keyboard layout not installed in the image: " + klid);
    if (!(k >> 16))
        return k & 0xffff;
    auto id = system.read(key, "Layout Id");
    const S text = id && (id->type == 1 || id->type == 2) ? reg_text(*id) : S{};
    require(text.size() == 4 && hex_text(text), "keyboard layout without a layout id: " + klid);
    return 0xf000 | std::stoul(text, nullptr, 16);
}
void remove_values(HiveEdit &h, const S &key, const std::set<S> &keep) {
    if (!h.has_key(key))
        return;
    for (const auto &name : h.values(key))
        if (!keep.contains(lowercase(name)))
            h.retire_value(key, name, true);
}
// Enabled TIP profiles: {clsid}\LanguageProfile\0x<lang>\{profile} with Enable only.
void remove_enabled_tips(HiveEdit &h) {
    const S root = "Software\\Microsoft\\CTF\\TIP";
    if (!h.has_key(root))
        return;
    for (const auto &clsid : h.children(root)) {
        const S k = root + "\\" + clsid;
        bool plain = guid_text(clsid) && h.values(k).empty() && h.children(k) == std::vector<S>{"LanguageProfile"};
        for (const auto &lang : plain ? h.children(k + "\\LanguageProfile") : std::vector<S>{})
            for (const auto &profile : h.children(k + "\\LanguageProfile\\" + lang)) {
                const S p = k + "\\LanguageProfile\\" + lang + "\\" + profile;
                plain &= h.children(p).empty() && h.values(p) == std::vector<S>{"Enable"};
            }
        require(plain, "unrecognized per-user TIP registration: " + clsid);
        h.delete_tree(k);
    }
}
} // namespace
// DISM /Set-InputLocale: Keyboard Layout\Preload and Substitutes, the default
// input's CTF Assemblies entry, and the TIPs' dummy layouts and enabled
// profiles, in the DEFAULT hive, the default profile's NTUSER.DAT and the
// SYSTEM hive's root (the logon desktop's copy, which an image ships with).
// Preload holds each language once (TIPs of a language share it, a further
// layout of it gets a d001<lang> slot after them); a layout other than the
// slot's own is substituted. Layout entries in Assemblies other than the new
// and the previous default language's are dropped; TIP entries stay.
J image_set_input_locale(const std::vector<S> &a) {
    require(a.size() == 3, "usage: wintool image set-input-locale DISK INPUTS");
    const auto inputs = input_profiles(a[2]);
    // Preload slots, then substitutes and dummy layouts.
    std::vector<std::pair<S, S>> primary, secondary; // slot, layout
    std::map<S, S> tip_slots;
    std::map<unsigned, unsigned> variants;
    for (const auto &p : inputs) {
        const S base = hex8(p.lang);
        auto has = [&](const S &slot) {
            return std::ranges::any_of(primary, [&](const auto &e) { return e.first == slot; });
        };
        if (!p.tip.empty()) {
            if (auto it = tip_slots.find(base); it != tip_slots.end()) {
                require(it->second == p.layout, "TIPs of one language with different layouts");
                continue;
            }
            require(!has(base), "a TIP after a keyboard layout of its language is not supported");
            tip_slots[base] = p.layout;
            primary.emplace_back(base, p.layout);
        } else if (!has(base)) {
            primary.emplace_back(base, p.layout);
        } else {
            const unsigned n = ++variants[p.lang];
            require(n <= 0xfff, "too many layouts for one language");
            char slot[16];
            std::snprintf(slot, sizeof slot, "d%03x%04x", n, p.lang);
            secondary.emplace_back(slot, p.layout);
        }
    }
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    const auto system_before = image.hive("SYSTEM");
    HiveEdit system(system_before);
    const S cs = control_set(system);
    const auto &first = inputs.front();
    unsigned device = first.tip.empty() ? hkl_device(system, cs, first.layout)
                                        : std::stoul(first.layout, nullptr, 16) & 0xffff;
    for (const auto &p : inputs)
        if (p.tip.empty())
            (void)hkl_device(system, cs, p.layout);
    const uint32_t hkl = uint32_t(device) << 16 | first.lang;
    auto apply = [&](HiveEdit &h) {
        // The previous default input's language keeps its Assemblies entry.
        std::optional<unsigned> previous;
        if (auto v = h.read("Keyboard Layout\\Preload", "1"); v && (v->type == 1 || v->type == 2)) {
            const S t = reg_text(*v);
            if (t.size() == 8 && hex_text(t))
                previous = std::stoul(t.substr(4), nullptr, 16);
        }
        std::set<S> preload_names, substitute_names, hidden_names;
        for (size_t i = 0; i < primary.size() + secondary.size(); ++i)
            preload_names.insert(std::to_string(i + 1));
        for (const auto &[slot, klid] : primary)
            if (slot != klid)
                substitute_names.insert(slot);
        for (const auto &[slot, klid] : secondary)
            substitute_names.insert(slot);
        for (const auto &[slot, _] : tip_slots)
            hidden_names.insert(slot);
        remove_values(h, "Keyboard Layout\\Preload", preload_names);
        remove_values(h, "Keyboard Layout\\Substitutes", substitute_names);
        remove_values(h, "Software\\Microsoft\\CTF\\HiddenDummyLayouts", hidden_names);
        remove_enabled_tips(h);
        const S assemblies = "Software\\Microsoft\\CTF\\Assemblies";
        if (h.has_key(assemblies))
            for (const auto &name : h.children(assemblies)) {
                const S k = assemblies + "\\" + name + "\\" + kAssemblyItem;
                auto def = h.read(k, "Default");
                if (name.size() != 10 || lowercase(name.substr(0, 2)) != "0x" || !hex_text(name.substr(2)) || !def ||
                    upper(reg_text(*def)) != kZeroGuid)
                    continue;
                const unsigned lang = std::stoul(name.substr(2), nullptr, 16);
                if (lang != first.lang && (!previous || lang != *previous))
                    h.delete_tree(assemblies + "\\" + name);
            }
        h.ensure("Keyboard Layout\\Preload");
        h.ensure("Keyboard Layout\\Substitutes");
        size_t n = 0;
        for (const auto *slots : {&primary, &secondary})
            for (const auto &[slot, klid] : *slots) {
                set_text(h, "Keyboard Layout\\Preload", std::to_string(++n), slot);
                if (slot != klid)
                    set_text(h, "Keyboard Layout\\Substitutes", slot, klid);
            }
        if (!tip_slots.empty())
            h.ensure("Software\\Microsoft\\CTF\\HiddenDummyLayouts");
        for (const auto &[slot, klid] : tip_slots)
            set_text(h, "Software\\Microsoft\\CTF\\HiddenDummyLayouts", slot, klid);
        for (const auto &p : inputs)
            if (!p.tip.empty()) {
                const S k = "Software\\Microsoft\\CTF\\TIP\\" + p.tip + "\\LanguageProfile\\0x" + hex8(p.lang) + "\\" +
                            p.profile;
                h.ensure(k);
                h.set(k, "Enable", reg_dword(1));
            }
        const S k = assemblies + "\\0x" + hex8(first.lang) + "\\" + kAssemblyItem;
        h.ensure(k);
        set_text(h, k, "Default", first.tip.empty() ? S(kZeroGuid) : first.tip);
        set_text(h, k, "Profile", first.tip.empty() ? S(kZeroGuid) : first.profile);
        if (auto v = h.read(k, "KeyboardLayout"); !v || *v != reg_dword(hkl))
            h.set(k, "KeyboardLayout", reg_dword(hkl));
    };
    J out;
    out["inputs"] = J(Json::arrayValue);
    for (const auto &[slot, klid] : primary)
        out["inputs"].append(slot + ":" + klid);
    for (const auto &[slot, klid] : secondary)
        out["inputs"].append(slot + ":" + klid);
    out["changed"] = J(Json::arrayValue);
    for (const char *name : {"DEFAULT", "NTUSER"}) {
        const auto before = image.hive(name);
        HiveEdit h(before);
        apply(h);
        if (h.changed()) {
            image.replace_hive(name, before, h.finish());
            out["changed"].append(name);
        }
    }
    apply(system);
    if (system.changed()) {
        image.replace_hive("SYSTEM", system_before, system.finish());
        out["changed"].append("SYSTEM");
    }
    raw->sync();
    return out;
}
namespace {
// The registry as fontsetup.inf's sections leave it. Its sections rewrite the
// same values several times (a font link chain is deleted, then appended to
// string by string, then reordered by a locale's own section), so the edits
// are collected here and HiveEdit gets each key and value's final state once.
struct RegistryOverlay {
    HiveEdit &hive;
    std::map<S, S> deleted;                                          // folded tree -> spelling
    std::map<S, std::pair<S, std::map<S, std::pair<S, std::optional<HiveValue>>>>> values; // folded
    static bool under(const S &key, const S &root) {
        return key == root || (key.size() > root.size() && key.starts_with(root) && key[root.size()] == '\\');
    }
    bool in_deleted(const S &folded) const {
        for (const auto &[root, _] : deleted)
            if (under(folded, root))
                return true;
        return false;
    }
    std::optional<HiveValue> read(const S &key, const S &name) const {
        const auto fk = lowercase(key);
        if (auto k = values.find(fk); k != values.end())
            if (auto v = k->second.second.find(lowercase(name)); v != k->second.second.end())
                return v->second.second;
        if (in_deleted(fk) || !hive.has_key(key))
            return std::nullopt;
        return hive.read(key, name);
    }
    void put(const S &key, const S &name, std::optional<HiveValue> v) {
        auto &k = values[lowercase(key)];
        if (k.first.empty())
            k.first = key;
        auto &slot = k.second[lowercase(name)];
        if (slot.first.empty() && !name.empty())
            slot.first = name;
        slot.second = std::move(v);
    }
    void erase_tree(const S &key) {
        const auto fk = lowercase(key);
        std::erase_if(values, [&](const auto &e) { return under(e.first, fk); });
        std::erase_if(deleted, [&](const auto &e) { return under(e.first, fk); });
        deleted.emplace(fk, key);
    }
    bool sets_under(const S &folded) const {
        for (const auto &[k, entry] : values)
            if (under(k, folded))
                for (const auto &[_, slot] : entry.second)
                    if (slot.second)
                        return true;
        return false;
    }
    // A deleted tree that values were written to again keeps only those.
    void prune(const S &key) {
        const auto fk = lowercase(key);
        const auto own = values.find(fk);
        for (const auto &name : hive.values(key)) {
            bool kept = false;
            if (own != values.end())
                if (auto v = own->second.second.find(lowercase(name)); v != own->second.second.end())
                    kept = v->second.second.has_value();
            if (!kept)
                hive.retire_value(key, name, true);
        }
        for (const auto &child : hive.children(key)) {
            const S sub = key + "\\" + child;
            if (sets_under(lowercase(sub)))
                prune(sub);
            else
                hive.delete_tree(sub);
        }
    }
    void commit() {
        for (const auto &[root, spelling] : deleted) {
            if (!hive.has_key(spelling))
                continue;
            if (sets_under(root))
                prune(spelling);
            else
                hive.delete_tree(spelling);
        }
        for (const auto &[_, entry] : values)
            for (const auto &[__, slot] : entry.second) {
                const auto &[name, v] = slot;
                const bool exists = hive.has_key(entry.first);
                const auto old = exists ? hive.read(entry.first, name) : std::nullopt;
                if (v && old != v)
                    hive.set(entry.first, name, *v);
                else if (!v && old)
                    hive.retire_value(entry.first, name, true);
            }
    }
};
// fontsetup.inf's AddReg and DelReg sections with HKR at `base`, as SetupAPI
// applies them: a section's DelReg before its AddReg. Only the forms the file
// uses are accepted (string, DWORD and appended MULTI_SZ values; deleting a
// value or a key; NOCLOBBER).
struct FontSetup {
    const Inf &inf;
    RegistryOverlay &reg;
    S base;
    size_t applied = 0;
    S path(const InfLine &l) const {
        require(l.fields.size() >= 2 && inf_fold(l.fields[0]) == "hkr", "fontsetup.inf: unsupported registry root");
        const auto &sub = l.fields[1];
        require(sub.find("\\\\") == S::npos && !sub.ends_with('\\'), "fontsetup.inf: invalid key " + sub);
        return sub.empty() ? base : base + "\\" + sub;
    }
    static uint32_t flags_of(const InfLine &l) {
        if (l.fields.size() < 4 || l.fields[3].empty())
            return 0;
        char *end = nullptr;
        auto v = std::strtoul(l.fields[3].c_str(), &end, 0);
        require(end && !*end && v <= 0xffffffffUL, "fontsetup.inf: invalid flags " + l.fields[3]);
        return uint32_t(v);
    }
    void delreg(const S &section) {
        auto lines = inf.section(section);
        require(lines, "fontsetup.inf: missing section " + section);
        for (const auto &l : *lines) {
            const auto key = path(l);
            const S name = l.fields.size() > 2 ? l.fields[2] : S{};
            if (name.empty())
                reg.erase_tree(key);
            else
                reg.put(key, name, std::nullopt);
            ++applied;
        }
    }
    void addreg(const S &section) {
        auto lines = inf.section(section);
        require(lines, "fontsetup.inf: missing section " + section);
        for (const auto &l : *lines) {
            const auto key = path(l);
            const S name = l.fields.size() > 2 ? l.fields[2] : S{};
            const uint32_t flags = flags_of(l);
            require(!(flags & ~0x0003200fU), "fontsetup.inf: unsupported AddReg flags " + l.fields[3]);
            ++applied;
            if (flags & 0x4) { // FLG_ADDREG_DELVAL
                if (name.empty() && (flags & 0x2000))
                    reg.erase_tree(key);
                else
                    reg.put(key, name, std::nullopt);
                continue;
            }
            const auto old = reg.read(key, name);
            if ((flags & 0x2) && old) // FLG_ADDREG_NOCLOBBER
                continue;
            const uint32_t type = flags & 0x00030001;
            HiveValue v;
            if (type == 0x00010001) { // REG_DWORD
                require(l.fields.size() >= 5, "fontsetup.inf: DWORD without data");
                char *end = nullptr;
                auto n = std::strtoul(l.fields[4].c_str(), &end, 0);
                require(end && !*end && n <= 0xffffffffUL, "fontsetup.inf: invalid DWORD " + l.fields[4]);
                v = reg_dword(uint32_t(n));
            } else if (type == 0x00010000) { // REG_MULTI_SZ
                std::vector<S> items;
                if ((flags & 0x8) && old) { // FLG_ADDREG_APPEND: add the strings not present
                    require(old->type == 7, "fontsetup.inf: appending to a value that is not REG_MULTI_SZ");
                    for (const auto &item : registry_multi_items(*old))
                        items.push_back(reg_text({1, item}));
                }
                for (size_t i = 4; i < l.fields.size(); ++i) {
                    bool present = false;
                    for (const auto &have : items)
                        present |= lowercase(have) == lowercase(l.fields[i]);
                    if (!(flags & 0x8) || !present)
                        items.push_back(l.fields[i]);
                }
                v.type = 7;
                for (const auto &item : items) {
                    auto bytes = reg_utf16(item);
                    v.bytes.insert(v.bytes.end(), bytes.begin(), bytes.end());
                }
                v.bytes.push_back(0);
                v.bytes.push_back(0);
            } else if (type == 0 || type == 0x00020000) { // REG_SZ, REG_EXPAND_SZ
                require(!(flags & 0x8), "fontsetup.inf: APPEND on a string value");
                v = {type ? 2U : 1U, reg_utf16(l.fields.size() > 4 ? l.fields[4] : S{})};
            } else
                throw std::runtime_error("fontsetup.inf: unsupported AddReg type " + l.fields[3]);
            reg.put(key, name, std::move(v));
        }
    }
    // Run a section's DelReg and AddReg directives; false if the file lacks it.
    bool install(const S &section) {
        auto lines = inf.section(section);
        if (!lines)
            return false;
        std::vector<S> del, add;
        for (const auto &l : *lines) {
            const auto key = inf_fold(l.key);
            require(l.has_key && (key == "addreg" || key == "delreg"),
                    "fontsetup.inf: unsupported directive in [" + section + "]");
            for (const auto &f : l.fields)
                (key == "delreg" ? del : add).push_back(f);
        }
        for (const auto &s : del)
            delreg(s);
        for (const auto &s : add)
            addreg(s);
        return true;
    }
};
} // namespace
// DISM /Set-SysLocale: the system locale (Nls\Locale, Nls\Language Default)
// and its code pages (Nls\CodePage), and the fonts that go with them, which
// fontsetup.inf in the image describes (see its "HOW TO USE THIS FILE"):
// [DefaultSettings], [CP.<OEM CP>], [CP.<ANSI CP>] and [CP.<ANSI CP>.<DPI>]
// with HKR at SOFTWARE\Microsoft (not the install language sections);
// [SystemHive.DPI.<DPI>] at the hardware profile;
// [SystemHive.Default] and [SystemHive.CP.<ANSI CP>] at the control set. Hong
// Kong uses the "950.HK" sections. A Unicode-only locale (hi-IN) uses
// "1.<script>" and "0.<script>", which the file may lack (DISM then keeps the
// bitmap fonts), and code page 65001 for all three, as DISM sets them.
J image_set_sys_locale(const std::vector<S> &a) {
    require(a.size() == 3, "usage: wintool image set-sys-locale DISK LOCALE");
    const auto &row = locale_row(a[2]);
    const bool unicode_only = row.at("ACP") == "0";
    const S acp = unicode_only ? "65001" : row.at("ACP"), oemcp = unicode_only ? "65001" : row.at("OEMCP"),
            maccp = unicode_only ? "65001" : row.at("MACCP");
    const unsigned long lcid = std::stoul(row.at("lcid"), nullptr, 16);
    S ansi = lcid == 0x0c04 ? acp + ".HK" : acp, oem = lcid == 0x0c04 ? oemcp + ".HK" : oemcp;
    if (unicode_only) {
        const auto &scripts = row.at("Scripts");
        const S script = scripts.substr(0, scripts.find(';'));
        require(script.size() == 4, "no script for Unicode-only locale " + row.at("name"));
        oem = "1." + script;
        ansi = "0." + script;
    }
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    const Inf inf(image.read("/Windows/INF/fontsetup.inf", 16U << 20));
    const auto soft_before = image.hive("SOFTWARE"), sys_before = image.hive("SYSTEM");
    HiveEdit software(soft_before), system(sys_before);
    const S cs = control_set(system);
    // The image's own system locale again: DISM 10.0.28000 changes nothing
    // (/Set-AllIntl:zh-CN on zh-CN 26200.8037 keeps SOFTWARE, whose
    // FontLink\SystemLink SimSun-ExtG is [FontLink.Default]'s, not
    // [FontLink.CHS]'s that [CP.936] would write).
    {
        char loc[12];
        std::snprintf(loc, sizeof loc, "%08lx", lcid);
        auto v = system.read(cs + "\\Control\\Nls\\Locale", "");
        if (v && (v->type == 1 || v->type == 2) && lowercase(reg_text(*v)) == loc) {
            J out;
            out["locale"] = row.at("name");
            out["unchanged"] = true;
            return out;
        }
    }
    // The hardware profile (offline there is no Current link: 0000).
    S profile;
    for (const char *p : {"Current", "0001", "0000"})
        if (profile.empty() && system.has_key(cs + "\\Hardware Profiles\\" + p))
            profile = cs + "\\Hardware Profiles\\" + p;
    require(!profile.empty(), "image has no hardware profile");
    S dpi = "96";
    if (auto v = system.read(profile + "\\Software\\Fonts", "LogPixels");
        v && v->type == 4 && v->bytes.size() == 4 && v->bytes[0] == 120 && !v->bytes[1])
        dpi = "120";
    RegistryOverlay soft_reg{software}, sys_reg{system};
    FontSetup soft{inf, soft_reg, "Microsoft"};
    J sections(Json::arrayValue);
    auto run = [&](FontSetup &f, const S &section) {
        if (f.install(section))
            sections.append(section);
    };
    run(soft, "DefaultSettings");
    run(soft, "CP." + oem);
    run(soft, "CP." + ansi);
    run(soft, "CP." + ansi + "." + dpi);
    // Steps 5 and 6 (the install language: GUIFont, the Notepad font) are not
    // run: DISM leaves them as they are.
    FontSetup hw{inf, sys_reg, profile};
    run(hw, "SystemHive.DPI." + dpi);
    FontSetup sys{inf, sys_reg, cs};
    run(sys, "SystemHive.Default");
    run(sys, "SystemHive.CP." + ansi);
    const S nls = cs + "\\Control\\Nls";
    // An image already on code page 65001 (Unicode UTF-8 for worldwide language
    // support, or a Unicode-only system locale) keeps it: DISM leaves it set
    // when it changes the system locale from hi-IN to zh-CN.
    auto text_of = [&](const char *name) {
        auto v = system.read(nls + "\\CodePage", name);
        return v && (v->type == 1 || v->type == 2) ? reg_text(*v) : S{};
    };
    const bool utf8 = text_of("ACP") == "65001" && text_of("OEMCP") == "65001";
    soft_reg.commit();
    sys_reg.commit();
    if (!utf8) {
        set_text(system, nls + "\\CodePage", "ACP", acp);
        set_text(system, nls + "\\CodePage", "OEMCP", oemcp);
        set_text(system, nls + "\\CodePage", "MACCP", maccp);
    }
    char lang[8], loc[12];
    std::snprintf(lang, sizeof lang, "%04lx", lcid & 0xffff); // DISM writes "040c"
    std::snprintf(loc, sizeof loc, "%08lx", lcid);
    set_text(system, nls + "\\Language", "Default", lang);
    set_text(system, nls + "\\Locale", "", loc);
    set_text(system, nls + "\\Locale", "(Default)", loc);
    image.replace_hive("SOFTWARE", soft_before, software.finish());
    image.replace_hive("SYSTEM", sys_before, system.finish());
    raw->sync();
    J out;
    out["locale"] = row.at("name");
    out["acp"] = acp;
    out["oemcp"] = oemcp;
    out["maccp"] = maccp;
    out["dpi"] = dpi;
    out["kept_utf8_code_pages"] = utf8;
    out["sections"] = sections;
    out["registry_lines"] = Json::UInt64(soft.applied + hw.applied + sys.applied);
    return out;
}
// DISM /Set-UILang: the default system UI language of an image that has it
// installed (MUI\UILanguages\<lang>). As DISM does on 26200.8037 (ja-JP over
// zh-CN): Nls\Language InstallLanguage, fontsetup.inf's install language
// steps 5 and 6 ([DefaultInstallSettings], [Install.CP.<ANSI CP>] with HKR
// at SOFTWARE\Microsoft: GUIFont, MS Shell Dlg, the Notepad font), and the
// cached Display, Std and Dlt names of every time zone from the language's
// tzres.dll.mui. Nls\Language Default (the system locale's) is left alone.
J image_set_ui_lang(const std::vector<S> &a) {
    require(a.size() == 3, "usage: wintool image set-ui-lang DISK LANGUAGE");
    const auto &row = locale_row(a[2]);
    const S name = row.at("name");
    const unsigned long lcid = std::stoul(row.at("lcid"), nullptr, 16);
    S ansi = row.at("ACP") == "0" ? S{} : lcid == 0x0c04 ? "950.HK" : row.at("ACP");
    if (ansi.empty()) {
        const auto &scripts = row.at("Scripts");
        const S script = scripts.substr(0, scripts.find(';'));
        require(script.size() == 4, "no script for Unicode-only language " + name);
        ansi = "0." + script;
    }
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    const auto soft_before = image.hive("SOFTWARE"), sys_before = image.hive("SYSTEM");
    HiveEdit software(soft_before), system(sys_before);
    const S cs = control_set(system);
    S installed;
    for (const auto &lang : system.children(cs + "\\Control\\MUI\\UILanguages"))
        if (lowercase(lang) == lowercase(name))
            installed = lang;
    require(!installed.empty(), "UI language not installed in the image: " + name);
    const Inf inf(image.read("/Windows/INF/fontsetup.inf", 16U << 20));
    const auto mui = image.read("/Windows/System32/" + installed + "/tzres.dll.mui", 16U << 20);
    const auto names = pe_string_table(mui, uint32_t(lcid & 0xffff));
    require(!names.empty(), "tzres.dll.mui has no " + name + " string table");
    RegistryOverlay soft_reg{software};
    FontSetup soft{inf, soft_reg, "Microsoft"};
    J sections(Json::arrayValue);
    auto run = [&](const S &section) {
        if (soft.install(section))
            sections.append(section);
    };
    run("DefaultInstallSettings");
    // A Unicode-only language without its script's section retries "0".
    if (soft.install("Install.CP." + ansi))
        sections.append("Install.CP." + ansi);
    else if (ansi.starts_with("0.")) {
        ansi = "0";
        run("Install.CP.0");
    }
    soft_reg.commit();
    char lang[8];
    std::snprintf(lang, sizeof lang, "%04lx", lcid & 0xffff);
    const bool language_changed = set_text(system, cs + "\\Control\\Nls\\Language", "InstallLanguage", lang);
    // A /Set-SysUILang choice goes: DISM 10.0.28000 deletes MUI\Settings
    // PreferredUILanguages (zh-CN over zh-CN, 26200.8037).
    const S mui_settings = cs + "\\Control\\MUI\\Settings";
    const bool preferred_removed = system.read(mui_settings, "PreferredUILanguages") &&
                                   system.retire_value(mui_settings, "PreferredUILanguages", true);
    const S zones ="Microsoft\\Windows NT\\CurrentVersion\\Time Zones";
    size_t zone_names = 0, zone_names_missing = 0;
    for (const auto &zone : software.children(zones)) {
        const S key = zones + "\\" + zone;
        for (auto [source, cached] : {std::pair{"MUI_Display", "Display"}, std::pair{"MUI_Std", "Std"},
                                      std::pair{"MUI_Dlt", "Dlt"}}) {
            auto ref = software.read(key, source);
            if (!ref || (ref->type != 1 && ref->type != 2))
                continue;
            const auto text = lowercase(reg_text(*ref));
            constexpr std::string_view prefix = "@tzres.dll,-";
            if (!text.starts_with(prefix))
                continue;
            uint32_t id = 0;
            const auto digits = text.substr(prefix.size());
            auto [last, err] = std::from_chars(digits.data(), digits.data() + digits.size(), id);
            require(!digits.empty() && err == std::errc{} && last == digits.data() + digits.size(),
                    "invalid time zone name reference: " + zone);
            // A name the language's table lacks keeps its cached text (DISM
            // ja-JP: Central Asia's Display, @tzres.dll,-3351, stays zh-CN).
            auto it = names.find(id);
            if (it == names.end()) {
                ++zone_names_missing;
                continue;
            }
            if (set_text(software, key, cached, it->second))
                ++zone_names;
        }
    }
    image.replace_hive("SOFTWARE", soft_before, software.finish());
    image.replace_hive("SYSTEM", sys_before, system.finish());
    raw->sync();
    J out;
    out["ui_language"] = installed;
    out["install_language_id"] = lang;
    out["install_language_changed"] = language_changed;
    out["preferred_ui_languages_removed"] = preferred_removed;
    out["sections"] = sections;
    out["registry_lines"] = Json::UInt64(soft.applied);
    out["time_zone_names"] = Json::UInt64(zone_names);
    out["time_zone_names_missing"] = Json::UInt64(zone_names_missing);
    return out;
}
// DISM /Set-SysUILang: MUI\Settings PreferredUILanguages = the language
// (REG_MULTI_SZ with a single terminator, as DISM 10.0.28000 writes it on
// 26200.8037), which must be installed (MUI\UILanguages; DISM: error 87, "UI
// language is not installed"). /Set-UILang deletes the value again.
J image_set_sys_ui_lang(const std::vector<S> &a) {
    require(a.size() == 3, "usage: wintool image set-sys-ui-lang DISK LANGUAGE");
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    const auto before = image.hive("SYSTEM");
    HiveEdit system(before);
    const S cs = control_set(system);
    S installed;
    for (const auto &lang : system.children(cs + "\\Control\\MUI\\UILanguages"))
        if (lowercase(lang) == lowercase(a[2]))
            installed = lang;
    require(!installed.empty(), "UI language is not installed in the image: " + a[2]);
    const S key = cs + "\\Control\\MUI\\Settings";
    HiveValue v{7, reg_utf16(installed)};
    bool changed = false;
    if (auto old = system.read(key, "PreferredUILanguages"); !old || !(*old == v)) {
        system.set(key, "PreferredUILanguages", v);
        changed = true;
        image.replace_hive("SYSTEM", before, system.finish());
        raw->sync();
    }
    J out;
    out["system_ui_language"] = installed;
    out["changed"] = changed;
    return out;
}
namespace {
// DISM /Set-LayeredDriver's i8042prt\Parameters values for layers 1-6 (DISM
// 10.0.28000 on 26200.8037): the layer's driver for its language, the other
// language's default driver, and the keyboard identifier, type and subtype.
struct LayeredDriver {
    const char *jpn, *kor, *identifier;
    uint32_t type, subtype;
};
constexpr LayeredDriver kLayeredDrivers[] = {
    {"kbd101.dll", "kbd101a.dll", "PCAT_101KEY", 7, 0},  {"kbd101.dll", "kbd101a.dll", "PCAT_101AKEY", 8, 3},
    {"kbd101.dll", "kbd101b.dll", "PCAT_101BKEY", 8, 4}, {"kbd101.dll", "kbd101c.dll", "PCAT_101CKEY", 8, 5},
    {"kbd101.dll", "kbd103.dll", "PCAT_103KEY", 8, 6},   {"kbd106.dll", "kbd101a.dll", "PCAT_106KEY", 7, 2},
};
} // namespace
J image_set_layered_driver(const std::vector<S> &a) {
    require(a.size() == 3 && a[2].size() == 1 && a[2][0] >= '1' && a[2][0] <= '6',
            "usage: wintool image set-layered-driver DISK 1-6");
    const auto &d = kLayeredDrivers[a[2][0] - '1'];
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    const auto before = image.hive("SYSTEM");
    HiveEdit system(before);
    const S key = control_set(system) + "\\Services\\i8042prt\\Parameters";
    require(system.has_key(key), "image has no i8042prt service parameters");
    bool changed = set_text(system, key, "LayerDriver JPN", d.jpn);
    changed |= set_text(system, key, "LayerDriver KOR", d.kor);
    changed |= set_text(system, key, "OverrideKeyboardIdentifier", d.identifier);
    for (auto [name, n] : {std::pair{"OverrideKeyboardType", d.type}, std::pair{"OverrideKeyboardSubtype", d.subtype}})
        if (auto old = system.read(key, name); !old || !(*old == reg_dword(n))) {
            system.set(key, name, reg_dword(n));
            changed = true;
        }
    if (changed) {
        image.replace_hive("SYSTEM", before, system.finish());
        raw->sync();
    }
    J out;
    out["layer"] = a[2][0] - '0';
    out["keyboard_identifier"] = d.identifier;
    out["changed"] = changed;
    return out;
}
// DISM /Get- and /Set-NonRemovableAppPolicy: package family names as dword 0
// values of SOFTWARE\Policies\Microsoft\Windows\Appx\
// EnterpriseUninstallBlockList (DISM 10.0.28000 on 26200.8037; /NonRemovable:0
// deletes the value and keeps the key; a family the image does not have is
// accepted).
namespace {
const S kUninstallBlockList = "Policies\\Microsoft\\Windows\\Appx\\EnterpriseUninstallBlockList";
}
J image_nonremovable_apps(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image nonremovable-apps DISK");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    HiveEdit software(image.hive("SOFTWARE"));
    J out;
    out["package_families"] = J(Json::arrayValue);
    if (software.has_key(kUninstallBlockList))
        for (const auto &name : software.values(kUninstallBlockList))
            out["package_families"].append(name);
    return out;
}
J image_set_nonremovable_app(const std::vector<S> &a) {
    require(a.size() == 4 && (a[3] == "0" || a[3] == "1"),
            "usage: wintool image set-nonremovable-app DISK PACKAGE_FAMILY 0|1");
    const S &family = a[2];
    // Name_PublisherId: letters, digits, '.', '-' and one '_' before the id.
    const auto us = family.rfind('_');
    require(!family.empty() && family.size() <= 255 && us != S::npos && us > 0 && us + 1 < family.size() &&
                family.find('_') == us &&
                family.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-_") ==
                    S::npos,
            "invalid package family name: " + family);
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    const auto before = image.hive("SOFTWARE");
    HiveEdit software(before);
    S present;
    if (software.has_key(kUninstallBlockList))
        for (const auto &name : software.values(kUninstallBlockList))
            if (lowercase(name) == lowercase(family))
                present = name;
    bool changed = false;
    if (a[3] == "1" && (present.empty() || !(*software.read(kUninstallBlockList, present) == reg_dword(0)))) {
        const bool created = !software.has_key(kUninstallBlockList);
        software.set(kUninstallBlockList, present.empty() ? family : present, reg_dword(0));
        // DISM's new key holds only the ACEs Appx's protected DACL passes on,
        // owned by BA (its group is the host's None group; SY here).
        if (created)
            software.set_security(kUninstallBlockList,
                                  inherited_security_descriptor(
                                      software.security(kUninstallBlockList.substr(0, kUninstallBlockList.rfind('\\'))),
                                      true));
        changed = true;
    } else if (a[3] == "0" && !present.empty())
        changed = software.retire_value(kUninstallBlockList, present, true);
    if (changed) {
        image.replace_hive("SOFTWARE", before, software.finish());
        raw->sync();
    }
    J out;
    out["package_family"] = present.empty() ? family : present;
    out["nonremovable"] = a[3] == "1";
    out["changed"] = changed;
    return out;
}
// DISM /Set-AllIntl: /Set-InputLocale (the locale's keyboards),
// /Set-SysLocale, /Set-UserLocale and /Set-UILang with one language, in the
// order DISM reports them.
J image_set_all_intl(const std::vector<S> &a) {
    require(a.size() == 3, "usage: wintool image set-all-intl DISK LANGUAGE");
    // DISM checks the UI language first and changes nothing without it
    // (en-US on a zh-CN image: error 87, hives unchanged).
    {
        Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk image(disk.n);
        HiveEdit system(image.hive("SYSTEM"));
        const auto name = locale_row(a[2]).at("name");
        bool installed = false;
        for (const auto &lang : system.children(control_set(system) + "\\Control\\MUI\\UILanguages"))
            installed |= lowercase(lang) == lowercase(name);
        require(installed, "UI language is not installed in the image: " + name);
    }
    J out;
    out["input_locale"] = image_set_input_locale({"set-input-locale", a[1], a[2]});
    out["system_locale"] = image_set_sys_locale({"set-sys-locale", a[1], a[2]});
    out["user_locale"] = image_set_user_locale({"set-user-locale", a[1], a[2]});
    out["ui_language"] = image_set_ui_lang({"set-ui-lang", a[1], a[2]});
    return out;
}
// DISM /Get-Intl for an offline image: default UI language and its fallback,
// installed UI languages, system locale and time zone (SYSTEM), and the
// default user's locale and keyboard layouts (DEFAULT).
J image_intl(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image intl DISK");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    HiveEdit system(image.hive("SYSTEM"));
    auto text = [](const HiveEdit &h, const S &key, const char *name) -> S {
        auto v = h.read(key, name);
        return v && (v->type == 1 || v->type == 2) ? reg_text(*v) : S{};
    };
    const S cs = current_control_set(system);
    const S control = cs + "\\Control";
    J out;
    out["default_ui_language_id"] = text(system, control + "\\Nls\\Language", "Default");
    out["install_language_id"] = text(system, control + "\\Nls\\Language", "InstallLanguage");
    if (auto v = system.read(control + "\\Nls\\Language", "InstallLanguageFallback"); v && v->type == 7) {
        out["ui_language_fallback"] = J(Json::arrayValue);
        for (const auto &item : registry_multi_items(*v))
            if (auto s = reg_text({1, item}); !s.empty())
                out["ui_language_fallback"].append(s);
    }
    out["system_locale_id"] = text(system, control + "\\Nls\\Locale", "");
    out["installed_ui_languages"] = J(Json::arrayValue);
    for (const auto &lang : system.children(control + "\\MUI\\UILanguages"))
        out["installed_ui_languages"].append(lang);
    out["time_zone"] = text(system, control + "\\TimeZoneInformation", "TimeZoneKeyName");
    if (auto s = text(system, S(cs) + "\\Services\\i8042prt\\Parameters", "OverrideKeyboardIdentifier"); !s.empty())
        out["keyboard_layered_driver"] = s;
    // /Set-SysUILang writes this list with a single terminator.
    if (auto v = system.read(control + "\\MUI\\Settings", "PreferredUILanguages"); v && v->type == 7) {
        out["system_ui_languages"] = J(Json::arrayValue);
        std::vector<uint8_t> item;
        for (size_t i = 0; i + 1 < v->bytes.size(); i += 2) {
            if (v->bytes[i] || v->bytes[i + 1]) {
                item.insert(item.end(), {v->bytes[i], v->bytes[i + 1]});
                continue;
            }
            if (!item.empty()) {
                item.insert(item.end(), {0, 0});
                out["system_ui_languages"].append(reg_text({1, item}));
                item.clear();
            }
        }
    }
    HiveEdit user(image.read("/Windows/System32/config/DEFAULT", 64U << 20));
    out["user_locale"] = text(user, "Control Panel\\International", "LocaleName");
    out["keyboard_layouts"] = J(Json::arrayValue);
    for (const auto &name : user.values("Keyboard Layout\\Preload"))
        if (auto s = text(user, "Keyboard Layout\\Preload", name.c_str()); !s.empty())
            out["keyboard_layouts"].append(s);
    return out;
}
// DISM /Gen-LangIni /Distribution:<dir> for an offline image (DISM 10.0.28000
// on zh-CN 26200.8037, .38 rb\li): writes <dir>\sources\lang.ini and leaves
// the image unchanged. ASCII with CRLF, a leading empty line, then
//   [Available UI Languages]  <lang> = 3 for the default UI language
//   [Fallback Languages]      <lang> = <its DefaultFallback, lowercase>
// The languages are SYSTEM Control\MUI\UILanguages; the default is the one
// whose LCID is Nls\Language InstallLanguage. Checked with one installed
// language only: a further language is written "= 2" and a language without
// DefaultFallback gets no fallback line (as Windows media spell them).
namespace {
struct LangIni {
    std::vector<std::pair<S, int>> available;
    std::vector<std::pair<S, S>> fallback;
    S text() const {
        S out = "\r\n[Available UI Languages]\r\n";
        for (const auto &[l, v] : available)
            out += l + " = " + std::to_string(v) + "\r\n";
        out += "\r\n[Fallback Languages]\r\n";
        for (const auto &[l, f] : fallback)
            out += l + " = " + f + "\r\n";
        return out;
    }
};
LangIni image_lang_ini(ServicingDisk &image) {
    HiveEdit system(image.hive("SYSTEM"));
    const S control = control_set(system) + "\\Control";
    auto install = system.read(control + "\\Nls\\Language", "InstallLanguage");
    require(install && (install->type == 1 || install->type == 2), "image has no InstallLanguage");
    const auto lcid = std::stoul(reg_text(*install), nullptr, 16);
    LangIni ini;
    bool found = false;
    for (const auto &lang : system.children(control + "\\MUI\\UILanguages")) {
        const S key = control + "\\MUI\\UILanguages\\" + lang;
        require(!lang.empty() && std::all_of(lang.begin(), lang.end(),
                                             [](unsigned char c) { return std::isalnum(c) || c == '-' || c == '_'; }),
                "invalid UI language name " + lang);
        auto id = system.read(key, "LCID");
        const bool is_default = id && id->type == 4 && id->bytes.size() == 4 &&
                                (id->bytes[0] | id->bytes[1] << 8 | id->bytes[2] << 16) == lcid;
        found |= is_default;
        ini.available.emplace_back(lang, is_default ? 3 : 2);
        if (auto f = system.read(key, "DefaultFallback"); f && (f->type == 1 || f->type == 2) && !reg_text(*f).empty())
            ini.fallback.emplace_back(lang, lowercase(reg_text(*f)));
    }
    require(found, "no installed UI language has the InstallLanguage LCID");
    return ini;
}
void write_lang_ini(const S &distribution, const S &text) {
    namespace fs = std::filesystem;
    const fs::path dir = fs::path(distribution) / "sources";
    require(fs::is_directory(distribution), "not a directory: " + distribution);
    fs::create_directories(dir);
    const auto tmp = dir / "lang.ini.tmp", path = dir / "lang.ini";
    {
        std::ofstream o(tmp, std::ios::binary | std::ios::trunc);
        o.write(text.data(), std::streamsize(text.size()));
        require(bool(o), "cannot write " + tmp.string());
    }
    fs::rename(tmp, path);
}
} // namespace
J image_gen_langini(const std::vector<S> &a) {
    require(a.size() == 3, "usage: wintool image gen-langini DISK DISTRIBUTION");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    const auto ini = image_lang_ini(image);
    write_lang_ini(a[2], ini.text());
    J out;
    out["path"] = (std::filesystem::path(a[2]) / "sources" / "lang.ini").string();
    for (const auto &[l, v] : ini.available)
        out["available"][l] = v;
    for (const auto &[l, f] : ini.fallback)
        out["fallback"][l] = f;
    return out;
}
// DISM /Set-SetupUILang:<lang> /Distribution:<dir>: the default (= 3) entry of
// <dir>\sources\lang.ini becomes <lang>, which must be one of the image's
// installed UI languages; the file is regenerated from the image (DISM
// rewrote it unchanged for the only installed language, .38 rb\li).
J image_set_setup_ui_lang(const std::vector<S> &a) {
    require(a.size() == 4, "usage: wintool image set-setup-ui-lang DISK LANGUAGE DISTRIBUTION");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    auto ini = image_lang_ini(image);
    bool found = false;
    for (auto &[l, v] : ini.available) {
        const bool chosen = lowercase(l) == lowercase(a[2]);
        found |= chosen;
        v = chosen ? 3 : 2;
    }
    require(found, "UI language " + a[2] + " is not installed in the image");
    write_lang_ini(a[3], ini.text());
    J out;
    out["default"] = a[2];
    out["path"] = (std::filesystem::path(a[3]) / "sources" / "lang.ini").string();
    return out;
}
// The virtual editions of an image (EditionMappings.xml): lowercase name -> name, parent.
std::map<S, std::pair<S, S>> virtual_editions(const ServicingDisk &image);
// The parent edition the packages of EDITION belong to: EDITION itself unless it is virtual.
S parent_edition(const std::map<S, std::pair<S, S>> &virtuals, const S &edition);
// DISM /Get-TargetEditions: the edition packages staged in the image
// (\Windows\servicing\Editions\<ID>Edition.xml) other than the current one.
// Of those, offline_editions are the ones set-edition can change the image to.
J image_target_editions(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image target-editions DISK");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    HiveEdit software(image.hive("SOFTWARE"));
    auto current = software.read("Microsoft\\Windows NT\\CurrentVersion", "EditionID");
    require(current && current->type == 1, "missing current edition");
    const S edition = reg_text(*current);
    J out;
    out["current_edition"] = edition;
    out["target_editions"] = J(Json::arrayValue);
    // The directory listing comes back case-folded and the <ID>Edition.xml
    // files are unattend answers without the ID. Spell IDs from the standard
    // edition names and the image's EditionMatrix.xml.
    std::map<S, S> spelled;
    for (const char *known :
         {"CloudEdition", "CloudEditionN", "Core", "CoreCountrySpecific", "CoreN", "CoreSingleLanguage",
          "Education", "EducationN", "Enterprise", "EnterpriseG", "EnterpriseGN", "EnterpriseN", "EnterpriseS",
          "EnterpriseSN", "IoTEnterprise", "IoTEnterpriseK", "IoTEnterpriseS", "IoTEnterpriseSK",
          "Professional", "ProfessionalCountrySpecific", "ProfessionalEducation", "ProfessionalEducationN",
          "ProfessionalN", "ProfessionalSingleLanguage", "ProfessionalWorkstation",
          "ProfessionalWorkstationN", "ServerRdsh", "Starter", "StarterN", "WNC"})
        spelled.emplace(lowercase(known), known);
    {
        auto matrix = image.read("/Windows/servicing/Editions/EditionMatrix.xml", 4U << 20);
        S text(matrix.begin(), matrix.end());
        constexpr std::string_view tag = "<Edition ID=\"";
        for (size_t pos = text.find(tag); pos != S::npos; pos = text.find(tag, pos)) {
            pos += tag.size();
            auto end = text.find('"', pos);
            if (end == S::npos || end - pos > 64)
                break;
            spelled.emplace(lowercase(text.substr(pos, end - pos)), text.substr(pos, end - pos));
        }
    }
    std::set<S> ids;
    for (const auto &name : image.list_files("/Windows/servicing/Editions")) {
        constexpr std::string_view suffix = "edition.xml";
        auto folded_name = lowercase(name);
        if (folded_name.size() <= suffix.size() || !folded_name.ends_with(suffix))
            continue;
        auto id = folded_name.substr(0, folded_name.size() - suffix.size());
        if (id == lowercase(edition))
            continue;
        auto it = spelled.find(id);
        ids.insert(it != spelled.end() ? it->second : id);
    }
    const auto virtuals = virtual_editions(image);
    const auto parent = lowercase(parent_edition(virtuals, edition));
    out["offline_editions"] = J(Json::arrayValue);
    for (const auto &id : ids) {
        out["target_editions"].append(id);
        auto it = virtuals.find(lowercase(id));
        if (it != virtuals.end() && lowercase(it->second.second) == parent)
            out["offline_editions"].append(id);
    }
    return out;
}
// DISM /Get-ReservedStorageState: ReserveManager's ShippedWithReserves flag
// (absent on the UUP-built base and on the Microsoft-serviced image) plus the
// reserve sizing policy (REG_QWORD byte counts).
J image_reserved_storage(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image reserved-storage DISK");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    HiveEdit software(image.hive("SOFTWARE"));
    const S key = "Microsoft\\Windows\\CurrentVersion\\ReserveManager";
    J out;
    auto shipped = software.read(key, "ShippedWithReserves");
    const bool enabled = shipped && shipped->type == 4 && shipped->bytes.size() == 4 &&
                         (shipped->bytes[0] | shipped->bytes[1] | shipped->bytes[2] | shipped->bytes[3]);
    out["reserved_storage_enabled"] = enabled;
    out["shipped_with_reserves"] = shipped ? J(enabled ? 1 : 0) : J();
    for (const char *name : {"BaseHardReserveSize", "BaseSoftReserveSize", "MinDiskSize", "HardReserveAdjustment"})
        if (auto v = software.read(key, name); v && v->type == 11 && v->bytes.size() == 8) {
            uint64_t n = 0;
            for (unsigned i = 0; i < 8; ++i)
                n |= uint64_t(v->bytes[i]) << (8 * i);
            out[name] = Json::UInt64(n);
        }
    return out;
}
// An in-place edit of one machine hive of an offline raw or QCOW2 image: `edit` changes
// the parsed hive and returns whether it did; a change is written to NTFS,
// read back and synced.
template <class F> bool edit_offline_hive(const S &path, const S &name, F edit) {
    Fd disk(path, O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    const auto before = image.hive(name);
    HiveEdit hive(before);
    if (!edit(hive))
        return false;
    image.replace_hive(name, before, hive.finish());
    raw->sync();
    return true;
}
uint64_t filetime_now() {
    using Ticks = std::chrono::duration<int64_t, std::ratio<1, 10000000>>;
    return uint64_t(std::chrono::duration_cast<Ticks>(std::chrono::system_clock::now().time_since_epoch()).count()) +
           116444736000000000ULL;
}
struct tm filetime_utc(uint64_t now) {
    const time_t seconds = time_t((now - 116444736000000000ULL) / 10000000ULL);
    struct tm tm {};
    gmtime_r(&seconds, &tm);
    return tm;
}
// DISM's UTC stamp. No field is zero-padded: DISM wrote
// "2026/12/10:18:0:46.331" and "17:27:57.7".
S dism_stamp(uint64_t now) {
    const auto tm = filetime_utc(now);
    char stamp[48];
    std::snprintf(stamp, sizeof stamp, "%d/%d/%d:%d:%d:%d.%u", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                  tm.tm_hour, tm.tm_min, tm.tm_sec, unsigned(now / 10000 % 1000));
    return stamp;
}
// Every DISM session over an image restamps the active servicing stack's
// COMPONENTS ServicingStackVersions entry as "<dism_stamp> <version>".
S stamp_servicing_stack(HiveEdit &components, uint64_t now) {
    const S stamp = dism_stamp(now);
    auto active = components.read("ServicingStackVersions", "LastWCPVersionToAccessStore");
    require(active && active->type == 1 && active->bytes.size() >= 2 && active->bytes.size() % 2 == 0,
            "image has no valid WCP store version");
    S version;
    for (size_t i = 0; i + 1 < active->bytes.size() && (active->bytes[i] || active->bytes[i + 1]); i += 2) {
        require(!active->bytes[i + 1] && active->bytes[i] >= 0x20 && active->bytes[i] < 0x7f,
                "invalid WCP store version");
        version += char(active->bytes[i]);
    }
    require(!version.empty() && version.size() < 128, "invalid WCP store version");
    auto entry = components.read("ServicingStackVersions", version);
    require(entry && entry->type == 1, "active servicing stack has no ServicingStackVersions entry");
    components.set("ServicingStackVersions", version, reg_string(stamp + " " + version));
    return version;
}
// DISM /Set-TimeZone on an offline image: the active control set's
// TimeZoneInformation from the zone's REG_TZI_FORMAT (biases, then the
// standard and daylight SYSTEMTIMEs, stored as TIME_FIELDS) and its MUI
// names. A zone with Dynamic DST uses its newest rule, as the 26100.1 base
// holds Pacific Standard Time (the 2007 rule, not TZI's 2006 one).
J image_set_timezone(const std::vector<S> &a) {
    require(a.size() == 3 && !a[2].empty() && a[2].size() <= 128 && a[2].find('\\') == S::npos,
            "usage: wintool image set-timezone DISK \"Time Zone Name\"");
    J out;
    {
        Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk image(disk.n);
        HiveEdit software(image.hive("SOFTWARE"));
        const S zones = "Microsoft\\Windows NT\\CurrentVersion\\Time Zones";
        S key;
        for (const auto &z : software.children(zones))
            if (lowercase(z) == lowercase(a[2]))
                key = z;
        require(!key.empty(), "unknown time zone: " + a[2]);
        auto tzi = software.read(zones + "\\" + key, "TZI");
        auto std_name = software.read(zones + "\\" + key, "MUI_Std");
        auto dlt_name = software.read(zones + "\\" + key, "MUI_Dlt");
        require(tzi && tzi->type == 3 && tzi->bytes.size() == 44 && std_name && std_name->type == 1 && dlt_name &&
                    dlt_name->type == 1,
                "incomplete time zone definition: " + key);
        const S dynamic = zones + "\\" + key + "\\Dynamic DST";
        if (auto last = software.read(dynamic, "LastEntry")) {
            require(last->type == 4 && last->bytes.size() == 4, "invalid dynamic DST range: " + key);
            uint32_t year = 0;
            std::memcpy(&year, last->bytes.data(), 4);
            tzi = software.read(dynamic, std::to_string(year));
            require(tzi && tzi->type == 3 && tzi->bytes.size() == 44, "missing newest dynamic DST rule: " + key);
        }
        auto dword = [&](size_t at) {
            return HiveValue{4, {tzi->bytes.begin() + at, tzi->bytes.begin() + at + 4}};
        };
        std::vector<std::pair<S, HiveValue>> values{
            {"Bias", dword(0)},
            {"StandardBias", dword(4)},
            {"DaylightBias", dword(8)},
            {"StandardStart", time_fields(tzi->bytes, 12)},
            {"DaylightStart", time_fields(tzi->bytes, 28)},
            {"StandardName", *std_name},
            {"DaylightName", *dlt_name},
            {"TimeZoneKeyName", reg_string(key)},
            {"DynamicDaylightTimeDisabled", reg_dword(0)}};
        out["time_zone"] = key;
        out["changed"] = edit_offline_hive(a[1], "SYSTEM", [&](HiveEdit &system) {
            const S target = current_control_set(system) + "\\Control\\TimeZoneInformation";
            require(system.has_key(target), "image has no TimeZoneInformation");
            bool changed = false;
            for (const auto &[name, value] : values)
                if (system.read(target, name) != value) {
                    system.set(target, name, value);
                    changed = true;
                }
            return changed;
        });
    }
    return out;
}
// Re-arm first-boot Setup after a failed specialize pass. Setup records the
// failure in SYSTEM\Setup (SysprepStatus GeneralizationState 6, a
// ChildCompletion entry, SetupType 2), and every later boot stops at "Found
// failed generalization state [6] --> system is in an invalid state". The
// Setup state is put back to what install.wim holds before its first boot
// (26100 and 28000 images alike): SetupType 1, SetupPhase 4, CmdLine
// oobe\windeploy.exe, OOBEInProgress 1, SystemSetupInProgress 1, RestartSetup 0,
// and Setup\Status holding only SysprepStatus\GeneralizationState 4. The next
// boot then runs specialize again. Only an image still in first-boot Setup
// (windeploy pending, OOBE and system setup in progress) is accepted.
J image_reset_specialize(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image reset-specialize DISK");
    J out;
    out["changed"] = edit_offline_hive(a[1], "SYSTEM", [&](HiveEdit &system) {
        const S setup = "Setup", status = "Setup\\Status", sysprep = "Setup\\Status\\SysprepStatus";
        require(system.has_key(setup), "image has no Setup key");
        auto dword = [&](const S &key, const S &name) -> J {
            auto v = system.read(key, name);
            if (!v || v->type != 4 || v->bytes.size() != 4)
                return J();
            return J(Json::UInt(v->bytes[0] | v->bytes[1] << 8 | v->bytes[2] << 16 | uint32_t(v->bytes[3]) << 24));
        };
        J before;
        for (const char *name : {"SetupType", "SetupPhase", "OOBEInProgress", "SystemSetupInProgress", "RestartSetup"})
            before[name] = dword(setup, name);
        auto cmd = system.read(setup, "CmdLine");
        const S windeploy = "oobe\\windeploy.exe";
        const bool pending = cmd && cmd->type == 1 && cmd->bytes == reg_string(windeploy).bytes;
        before["CmdLine"] = pending ? J(windeploy) : J();
        if (system.has_key(sysprep))
            for (const auto &name : system.values(sysprep))
                before["SysprepStatus"][name] = dword(sysprep, name);
        before["StatusKeys"] = J(Json::arrayValue);
        if (system.has_key(status))
            for (const auto &k : system.children(status))
                before["StatusKeys"].append(k);
        out["before"] = before;
        require(pending && before["OOBEInProgress"] == J(1u) && before["SystemSetupInProgress"] == J(1u),
                "image is not in first-boot Setup (CmdLine oobe\\windeploy.exe, OOBEInProgress and "
                "SystemSetupInProgress 1); refusing to re-run specialize on an installed system");
        bool changed = false;
        auto put = [&](const S &key, const S &name, const HiveValue &value) {
            if (system.read(key, name) != value) {
                system.set(key, name, value);
                changed = true;
            }
        };
        put(setup, "SetupType", reg_dword(1));
        put(setup, "SetupPhase", reg_dword(4));
        put(setup, "RestartSetup", reg_dword(0));
        // Setup\Status as install.wim ships it: SysprepStatus with GeneralizationState only.
        if (system.has_key(status)) {
            for (const auto &k : system.children(status))
                if (lowercase(k) != "sysprepstatus") {
                    system.delete_tree(status + "\\" + k);
                    changed = true;
                }
            for (const auto &name : system.values(status))
                changed |= system.retire_value(status, name, true);
        }
        if (!system.has_key(sysprep)) {
            system.ensure(sysprep);
            changed = true;
        }
        for (const auto &name : system.values(sysprep))
            if (lowercase(name) != "generalizationstate")
                changed |= system.retire_value(sysprep, name, true);
        put(sysprep, "GeneralizationState", reg_dword(4));
        return changed;
    });
    return out;
}
// DISM /Cleanup-Image /StartComponentCleanup on an offline image whose component
// store is unchanged since its last scavenge (a freshly applied install.wim):
// SideBySide's LastScavengeCookie still equals PublisherPolicyChangeTime, so CSI
// skips the scavenge ("Store coherency cookie matches last scavenge cookie"), and
// no package is Superseded (0x50). DISM 10.0.28000 on 26200.8037 Pro then
// changes three values and no file: it deletes COMPONENTS\CCPInterface\Progress
// (the key stays), restamps the active stack's ServicingStackVersions entry
// ("Y/M/D:h:m:s.ms <version>" in UTC, unpadded) and sets SideBySide's
// LastSuccessfullScavenge to the current FILETIME. A changed store or superseded
// packages get the real cleanup, scavenge_components().
//
// --reset-base (/StartComponentCleanup /ResetBase) on the same image also runs
// CBS's deep clean: it "prunes" visible packages that have a higher installed
// version of name~key~arch~lang (88 of the 90 there, all Staged) by staging
// them again, which changes no package and no file, and the scavenge is skipped
// as above. On top of the three values it sets Component Based Servicing's
// LastModified_UTC and LastResetBase_UTC ("YYYY/MM/DD/hh:mm:ss" UTC) and
// increments NextExecutionSequence (the prune session uses the old one). The
// session's history (SessionsPending\<id> and an entry in
// \Windows\servicing\Sessions\Sessions.xml, whose Resolve list comes from CBS's
// planner) is not written. A visible package with a higher version that is not
// Staged, or whose higher versions are not installed, would really be removed
// or staged: refused as unverified.
J image_cleanup_components(const std::vector<S> &a) {
    const bool reset_base = a.size() == 3 && a[2] == "--reset-base", check = a.size() == 3 && a[2] == "--check";
    require(a.size() == 2 || reset_base || check,
            "usage: wintool image cleanup-components DISK [--check|--reset-base]");
    bool changed = false;
    const S sxs = "Microsoft\\Windows\\CurrentVersion\\SideBySide";
    const S cbs = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing";
    const S packages = cbs + "\\Packages";
    J out;
    {
        Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk image(disk.n);
        HiveEdit software(image.hive("SOFTWARE"));
        auto cookie = software.read(sxs, "LastScavengeCookie");
        auto policy = software.read(sxs, "PublisherPolicyChangeTime");
        changed = !(cookie && policy && cookie->type == 11 && cookie->bytes.size() == 8 && *cookie == *policy);
        unsigned superseded = 0;
        for (const auto &name : software.children(packages)) {
            auto state = software.read(packages + "\\" + name, "CurrentState");
            if (state && *state == reg_dword(0x50))
                ++superseded;
        }
        changed = changed || superseded; // an older wintool left the cookie as it was
        if (reset_base && !changed) {
            auto dword = [&](const S &key, const S &name) -> uint32_t {
                auto v = software.read(key, name);
                if (!v || v->type != 4 || v->bytes.size() != 4)
                    return 0;
                return uint32_t(v->bytes[0]) | uint32_t(v->bytes[1]) << 8 | uint32_t(v->bytes[2]) << 16 |
                       uint32_t(v->bytes[3]) << 24;
            };
            struct Entry {
                std::array<unsigned, 4> version;
                uint32_t state, visibility;
                S name;
            };
            std::map<S, std::vector<Entry>> families;
            for (const auto &name : software.children(packages)) {
                const auto cut = name.rfind('~');
                Entry e{{}, dword(packages + "\\" + name, "CurrentState"),
                        dword(packages + "\\" + name, "Visibility"), name};
                if (cut == S::npos || sscanf(name.c_str() + cut + 1, "%u.%u.%u.%u", &e.version[0], &e.version[1],
                                             &e.version[2], &e.version[3]) != 4)
                    continue;
                families[lowercase(name.substr(0, cut))].push_back(std::move(e));
            }
            unsigned candidates = 0;
            for (const auto &[family, entries] : families)
                for (const auto &e : entries) {
                    bool higher = false, installed = false;
                    for (const auto &o : entries)
                        if (o.version > e.version) {
                            higher = true;
                            installed |= o.state == 0x70;
                        }
                    if (e.visibility != 1 || !higher)
                        continue;
                    require(e.state == 0x40 && installed,
                            e.name + " is superseded but not a staged older version (unverified reset base)");
                    ++candidates;
                }
            out["superseded_staged"] = candidates;
        }
    }
    if (changed || check)
        return scavenge_components(a[1], check, reset_base);
    const uint64_t now = filetime_now();
    const auto tm = filetime_utc(now);
    out["changed_components"] = edit_offline_hive(a[1], "COMPONENTS", [&](HiveEdit &components) {
        out["servicing_stack"] = stamp_servicing_stack(components, now);
        components.retire_value("CCPInterface", "Progress", true);
        return true;
    });
    HiveValue filetime{11, {}};
    for (unsigned i = 0; i < 8; ++i)
        filetime.bytes.push_back(uint8_t(now >> (8 * i)));
    out["changed_software"] = edit_offline_hive(a[1], "SOFTWARE", [&](HiveEdit &software) {
        software.set(sxs, "LastSuccessfullScavenge", filetime);
        if (reset_base) {
            auto next = software.read(cbs, "NextExecutionSequence");
            require(next && next->type == 4 && next->bytes.size() == 4,
                    "image has no Component Based Servicing NextExecutionSequence");
            const uint32_t sequence = uint32_t(next->bytes[0]) | uint32_t(next->bytes[1]) << 8 |
                                      uint32_t(next->bytes[2]) << 16 | uint32_t(next->bytes[3]) << 24;
            require(sequence < 0xffffffffU, "NextExecutionSequence overflow");
            char utc[32];
            std::strftime(utc, sizeof utc, "%Y/%m/%d/%H:%M:%S", &tm);
            software.set(cbs, "LastModified_UTC", reg_string(utc));
            software.set(cbs, "LastResetBase_UTC", reg_string(utc));
            software.set(cbs, "NextExecutionSequence", reg_dword(sequence + 1));
            out["execution_sequence"] = sequence;
            out["last_reset_base"] = utc;
        }
        return true;
    });
    out["last_cleanup"] = dism_stamp(now);
    return out;
}
// DISM /Cleanup-Image /AnalyzeComponentStore on an offline image (read-only).
// Checked against DISM 10.0.28000 on x64 Pro 26200.8037 (its CBS log gives the
// bytes: Explorer 11660897075, Shared 8005775812, Non-volatile 3478511419):
// - Explorer size: every name under \Windows\WinSxS, hardlinks counted per name
//   (exact).
// - Each file once: Shared with Windows when it has a name outside WinSxS (more
//   links than names inside), otherwise Backups and Disabled Features. DISM put
//   one shared 98304-byte file there too because enumerating its hardlinks was
//   denied on the host (SenseTask.exe); 1003 more bytes differ.
// - Cache and Temporary Data: WinSxS\Temp and \ManifestCache (0 in the
//   reference, so unverified).
// - Date of Last Cleanup: SideBySide\LastSuccessfullScavenge (UTC here; DISM
//   prints host local time).
// - Reclaimable packages: visible packages CBS calls "deeply superseded": a
//   higher version of name~key~arch~lang is installed, the package is not
//   permanent (an Owners value 0x..80 or permanence="permanent") nor an
//   OnDemand Pack, Language Pack or Product, and every other owner is deeply
//   superseded as well (2 in the reference: RollupFix and FodMetadataServicing
//   26100.1742). Cleanup is recommended when there is one (unverified beyond
//   that image).
// DISM /Cleanup-Image /CheckHealth for an offline image: it only reports the
// corruption marker an earlier /ScanHealth left. Checked on 26200.8037 (.38
// rb\chk): ScanHealth that finds a bad payload file writes SideBySide
// StoreCorruptTimestamp (REG_SZ, a FILETIME in hex), and a later clean scan
// deletes it again; CheckHealth says "repairable" whenever that value is a
// string (any text, even empty) and ignores it as a DWORD. The other traces
// (CBS Corrupt/LastCorruptionDetected, SideBySide CorruptionsDetected and
// CorruptionFlags) stay after a clean scan and do not matter.
J image_check_health(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image check-health DISK");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    HiveEdit software(image.hive("SOFTWARE"));
    const auto v = software.read("Microsoft\\Windows\\CurrentVersion\\SideBySide", "StoreCorruptTimestamp");
    const bool repairable = v && v->type == 1;
    J out;
    out["state"] = repairable ? "repairable" : "healthy";
    out["message"] =
        repairable ? "The component store is repairable." : "No component store corruption detected.";
    if (repairable)
        out["corrupt_timestamp"] = reg_text(*v);
    return out;
}
// DISM /Cleanup-Image /ScanHealth for an offline image: CSI checks every
// component of COMPONENTS DerivedData\Components against its manifest in
// WinSxS\Manifests ("Hashes for file member [l:12]'bitsctrs.ini' do not
// match."). Here: each manifest must be present and readable, and each <file>
// with a SHA-256 hash must be in WinSxS\<component> (a staged component's
// DCS-compressed copy is expanded) with those bytes. Checked on 26200.8037
// (.38 rb\chk) for one corrupted payload file, where DISM wrote:
//   SOFTWARE ...\SideBySide StoreCorruptTimestamp and CorruptionsDetected:
//     REG_SZ, the scan's FILETIME as 16 lowercase hex digits;
//   ...\SideBySide\CorruptionFlags CorruptPayloadFile (the same string),
//     Flags dword 8, LastCorruption dword 4;
//   ...\Component Based Servicing Corrupt dword 0, LastCorruptionDetected
//     REG_QWORD FILETIME;
// and a later clean scan deleted only StoreCorruptTimestamp. CorruptionFlags
// is written only for payload corruption (the only kind observed).
J image_scan_health(const std::vector<S> &a) {
    require(a.size() == 2 || (a.size() == 3 && a[2] == "--no-write"),
            "usage: wintool image scan-health DISK [--no-write]");
    const bool write = a.size() == 2;
    struct Member {
        S component, name, digest; // digest: lowercase hex SHA-256
    };
    J out;
    out["corrupt"] = J(Json::arrayValue);
    size_t manifest_missing = 0, manifest_corrupt = 0, payload_missing = 0, payload_corrupt = 0, files = 0;
    auto report = [&](const S &kind, const S &component, const S &name) {
        if (out["corrupt"].size() < 1000) {
            J c;
            c["kind"] = kind;
            c["component"] = component;
            if (!name.empty())
                c["file"] = name;
            out["corrupt"].append(std::move(c));
        }
    };
    {
        Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk image(disk.n);
        std::vector<S> components;
        {
            HiveEdit hive(image.hive("COMPONENTS"));
            components = hive.children("DerivedData\\Components");
        }
        std::map<S, S> manifests; // lowercase store name -> file name as spelled
        for (const auto &n : image.list_files("/Windows/WinSxS/Manifests"))
            if (lowercase(n).ends_with(".manifest"))
                manifests.emplace(lowercase(n.substr(0, n.size() - 9)), n);
        std::vector<S> present, paths;
        for (const auto &c : components) {
            require(!c.empty() && c.size() <= 255 && c.find_first_of("/\\:") == S::npos,
                    "invalid component name: " + c);
            auto it = manifests.find(lowercase(c));
            if (it == manifests.end()) {
                ++manifest_missing;
                report("manifest_missing", c, {});
                continue;
            }
            present.push_back(c);
            paths.push_back("/Windows/WinSxS/Manifests/" + it->second);
        }
        out["components"] = Json::UInt64(components.size());
        const auto dictionary = installed_manifest_dictionary(image);
        auto local = [](xmlNodePtr n, const char *name) { return xmlStrEqual(n->name, BAD_CAST name); };
        std::vector<Member> members;
        image.read_files(paths, 32U << 20, [&](size_t i, std::span<const uint8_t> bytes, int err) {
            const S &c = present[i];
            if (err) {
                ++manifest_missing;
                report("manifest_missing", c, {});
                return;
            }
            std::vector<uint8_t> xml(bytes.begin(), bytes.end());
            try {
                if (xml.size() >= 4 && !memcmp(xml.data(), "DCM\1", 4))
                    xml = decode_manifest(dictionary, xml);
            } catch (const std::exception &) {
                xml.clear();
            }
            std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
                xml.empty() ? nullptr
                            : xmlReadMemory(reinterpret_cast<const char *>(xml.data()), int(xml.size()), nullptr,
                                            nullptr,
                                            XML_PARSE_NONET | XML_PARSE_NOBLANKS | XML_PARSE_HUGE |
                                                XML_PARSE_NOWARNING | XML_PARSE_NOERROR),
                xmlFreeDoc);
            auto root = doc ? xmlDocGetRootElement(doc.get()) : nullptr;
            if (!root || !local(root, "assembly")) {
                ++manifest_corrupt;
                report("manifest_corrupt", c, {});
                return;
            }
            for (auto f = xmlFirstElementChild(root); f; f = xmlNextElementSibling(f)) {
                if (!local(f, "file"))
                    continue;
                auto v = xmlGetProp(f, BAD_CAST "name");
                S name = v ? reinterpret_cast<const char *>(v) : "";
                xmlFree(v);
                S method, value;
                for (auto h = xmlFirstElementChild(f); h; h = xmlNextElementSibling(h)) {
                    if (!local(h, "hash"))
                        continue;
                    for (auto d = xmlFirstElementChild(h); d; d = xmlNextElementSibling(d))
                        if (local(d, "DigestMethod")) {
                            auto m = xmlGetProp(d, BAD_CAST "Algorithm");
                            method = m ? reinterpret_cast<const char *>(m) : "";
                            xmlFree(m);
                        } else if (local(d, "DigestValue")) {
                            auto t = xmlNodeGetContent(d);
                            value = t ? reinterpret_cast<const char *>(t) : "";
                            xmlFree(t);
                        }
                }
                if (!method.ends_with("#sha256"))
                    continue; // not hashed (or not by SHA-256): nothing to compare
                std::replace(name.begin(), name.end(), '\\', '/');
                bool valid = !name.empty() && name.size() <= 1024;
                for (size_t at = 0; valid;) {
                    auto j = name.find('/', at);
                    auto part = name.substr(at, j == S::npos ? S::npos : j - at);
                    valid = !part.empty() && part != "." && part != ".." && part.find(':') == S::npos;
                    if (j == S::npos)
                        break;
                    at = j + 1;
                }
                auto digest = sha256_b64(value);
                if (!valid || digest.empty()) {
                    ++manifest_corrupt;
                    report("manifest_corrupt", c, name);
                    continue;
                }
                members.push_back({c, std::move(name), std::move(digest)});
            }
        });
        // A component without any WinSxS folder had its payload removed (a
        // superseded version scavenged: curl 10.0.26100.1301 on the 26100.8037
        // reference, 12793 files that DISM does not report). Only a file
        // missing from a folder that exists counts as corruption.
        std::set<S> folders;
        for (const auto &d : image.list_files("/Windows/WinSxS", true))
            folders.insert(lowercase(d));
        paths.clear();
        std::set<S> removed;
        for (const auto &m : members)
            paths.push_back("/Windows/WinSxS/" + m.component + "/" + m.name);
        files = members.size();
        image.read_files(paths, size_t(4) << 30, [&](size_t i, std::span<const uint8_t> bytes, int err) {
            const auto &m = members[i];
            if (err == ENOENT) {
                if (!folders.contains(lowercase(m.component))) {
                    removed.insert(lowercase(m.component));
                    return;
                }
                ++payload_missing;
                report("payload_missing", m.component, m.name);
                return;
            }
            require(!err, "cannot read WinSxS\\" + m.component + "\\" + m.name + ": " + std::strerror(err));
            bool good = bytes_sha256(bytes) == m.digest;
            if (!good && psfx::is_dcs(bytes)) {
                try {
                    good = bytes_sha256(psfx::unpack_dcs(bytes)) == m.digest;
                } catch (const std::exception &) {
                }
            }
            if (!good) {
                ++payload_corrupt;
                report("payload_corrupt", m.component, m.name);
            }
        });
        out["payload_removed_components"] = Json::UInt64(removed.size());
    }
    out["files"] = Json::UInt64(files);
    out["manifest_missing"] = Json::UInt64(manifest_missing);
    out["manifest_corrupt"] = Json::UInt64(manifest_corrupt);
    out["payload_missing"] = Json::UInt64(payload_missing);
    out["payload_corrupt"] = Json::UInt64(payload_corrupt);
    const bool corrupt = manifest_missing + manifest_corrupt + payload_missing + payload_corrupt > 0;
    out["state"] = corrupt ? "repairable" : "healthy";
    out["message"] = corrupt ? "The component store is repairable." : "No component store corruption detected.";
    if (!write)
        return out;
    const uint64_t now = filetime_now();
    char hexstamp[17];
    std::snprintf(hexstamp, sizeof hexstamp, "%016llx", (unsigned long long)now);
    out["changed_components"] = edit_offline_hive(a[1], "COMPONENTS", [&](HiveEdit &components) {
        stamp_servicing_stack(components, now);
        return true;
    });
    out["changed_software"] = edit_offline_hive(a[1], "SOFTWARE", [&](HiveEdit &software) {
        const S sxs = "Microsoft\\Windows\\CurrentVersion\\SideBySide";
        const S cbs = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing";
        if (!corrupt)
            return software.retire_value(sxs, "StoreCorruptTimestamp", true);
        software.set(sxs, "StoreCorruptTimestamp", reg_string(hexstamp));
        software.set(sxs, "CorruptionsDetected", reg_string(hexstamp));
        if (payload_missing + payload_corrupt) {
            const S flags = sxs + "\\CorruptionFlags";
            software.ensure(flags);
            uint32_t old = 0;
            if (auto v = software.read(flags, "Flags"); v && v->type == 4 && v->bytes.size() == 4)
                old = uint32_t(v->bytes[0]) | uint32_t(v->bytes[1]) << 8 | uint32_t(v->bytes[2]) << 16 |
                      uint32_t(v->bytes[3]) << 24;
            software.set(flags, "CorruptPayloadFile", reg_string(hexstamp));
            software.set(flags, "Flags", reg_dword(old | 8));
            software.set(flags, "LastCorruption", reg_dword(4));
        }
        HiveValue filetime{11, {}};
        for (unsigned i = 0; i < 8; ++i)
            filetime.bytes.push_back(uint8_t(now >> (8 * i)));
        software.set(cbs, "Corrupt", reg_dword(0));
        software.set(cbs, "LastCorruptionDetected", filetime);
        return true;
    });
    if (corrupt)
        out["corrupt_timestamp"] = hexstamp;
    return out;
}
// DISM /Cleanup-Image /SPSuperseded [/HideSP] on an offline image. Windows 10
// and later have no service pack backup: DISM 10.0.28000 on 26200.8037 (.38
// rb\sp) prints "Service Pack Cleanup cannot proceed: No Service Pack backup
// files were found.", succeeds, and only restamps ServicingStackVersions.
J image_sp_superseded(const std::vector<S> &a) {
    require(a.size() == 2 || (a.size() == 3 && a[2] == "--hide-sp"),
            "usage: wintool image sp-superseded DISK [--hide-sp]");
    J out;
    out["message"] = "Service Pack Cleanup cannot proceed: No Service Pack backup files were found.";
    out["hide_sp"] = a.size() == 3;
    const uint64_t now = filetime_now();
    out["changed_components"] = edit_offline_hive(a[1], "COMPONENTS", [&](HiveEdit &components) {
        stamp_servicing_stack(components, now);
        return true;
    });
    return out;
}
// DISM /Cleanup-Image /RevertPendingActions on an offline image schedules the
// revert for the next boot. DISM 10.0.28000 on 26200.8037 (.38 rb\sp, SOFTWARE
// diff): CBS ExecuteState 3 -> 0x14, SessionsPending Exclusive dword 4, every
// existing SessionsPending\<session> gets RebootCounter dword 1, SideBySide\
// Configuration DontRunPoqexecInSmss is deleted, and ServicingStackVersions is
// restamped; nothing else. A second run with ExecuteState already 0x14 fails
// with 0x800f082f and changes nothing.
J image_revert_pending(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image revert-pending DISK");
    const S cbs = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing";
    const S pending = cbs + "\\SessionsPending";
    J out;
    out["sessions"] = J(Json::arrayValue);
    {
        Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk image(disk.n);
        HiveEdit software(image.hive("SOFTWARE"));
        const auto state = software.read(cbs, "ExecuteState");
        require(!(state && state->type == 4 && state->bytes == reg_dword(0x14).bytes),
                "error 0x800f082f: a revert of pending actions is already scheduled");
    }
    out["changed_software"] = edit_offline_hive(a[1], "SOFTWARE", [&](HiveEdit &software) {
        software.set(cbs, "ExecuteState", reg_dword(0x14));
        software.ensure(pending);
        software.set(pending, "Exclusive", reg_dword(4));
        for (const auto &id : software.children(pending)) {
            software.set(pending + "\\" + id, "RebootCounter", reg_dword(1));
            out["sessions"].append(id);
        }
        software.retire_value("Microsoft\\Windows\\CurrentVersion\\SideBySide\\Configuration",
                              "DontRunPoqexecInSmss", true);
        return true;
    });
    const uint64_t now = filetime_now();
    out["changed_components"] = edit_offline_hive(a[1], "COMPONENTS", [&](HiveEdit &components) {
        stamp_servicing_stack(components, now);
        return true;
    });
    out["message"] = "The operation completed. Revert of pending actions will be attempted after the reboot.";
    return out;
}
J image_analyze_components(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image analyze-components DISK");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    J out;
    {
        auto files = image.walk_files("/Windows/WinSxS");
        std::map<uint64_t, unsigned> names;
        uint64_t explorer = 0;
        for (const auto &f : files) {
            explorer += f.size;
            ++names[f.id];
        }
        uint64_t shared = 0, own = 0, volatile_bytes = 0;
        std::set<uint64_t> seen;
        for (const auto &f : files) {
            if (!seen.insert(f.id).second)
                continue;
            const S top = lowercase(f.path.substr(0, f.path.find('/', 1)));
            if (top == "/temp" || top == "/manifestcache")
                volatile_bytes += f.size;
            else if (f.links > names[f.id])
                shared += f.size;
            else
                own += f.size;
        }
        out["files"] = Json::UInt64(files.size());
        out["explorer_size"] = Json::UInt64(explorer);
        out["actual_size"] = Json::UInt64(shared + own + volatile_bytes);
        out["shared_with_windows"] = Json::UInt64(shared);
        out["backups_and_disabled_features"] = Json::UInt64(own);
        out["cache_and_temporary_data"] = Json::UInt64(volatile_bytes);
    }
    HiveEdit software(image.hive("SOFTWARE"));
    if (auto v = software.read("Microsoft\\Windows\\CurrentVersion\\SideBySide", "LastSuccessfullScavenge");
        v && v->type == 11 && v->bytes.size() == 8) {
        uint64_t ft = 0;
        for (unsigned i = 0; i < 8; ++i)
            ft |= uint64_t(v->bytes[i]) << (8 * i);
        out["last_cleanup_filetime"] = Json::UInt64(ft);
        if (ft >= 116444736000000000ULL) {
            const time_t seconds = time_t((ft - 116444736000000000ULL) / 10000000ULL);
            struct tm tm {};
            gmtime_r(&seconds, &tm);
            char stamp[32];
            std::strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S", &tm);
            out["last_cleanup_utc"] = stamp;
        }
    }
    const S root = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";
    auto dword = [&](const S &key, const S &name) -> std::optional<uint32_t> {
        auto v = software.read(key, name);
        if (!v || v->type != 4 || v->bytes.size() != 4)
            return std::nullopt;
        return uint32_t(v->bytes[0]) | uint32_t(v->bytes[1]) << 8 | uint32_t(v->bytes[2]) << 16 |
               uint32_t(v->bytes[3]) << 24;
    };
    struct Package {
        S name;
        uint32_t state = 0, visibility = 0;
        std::vector<S> owners; // lowercase, other than itself
        bool permanent_owner = false;
        std::array<unsigned, 4> version{};
        S family;
    };
    std::map<S, Package> packages; // by lowercase identity
    std::map<S, std::vector<std::pair<std::array<unsigned, 4>, S>>> families;
    for (const auto &name : software.children(root)) {
        const S key = root + "\\" + name;
        Package p;
        p.name = name;
        p.state = dword(key, "CurrentState").value_or(0);
        p.visibility = dword(key, "Visibility").value_or(0);
        if (software.has_key(key + "\\Owners"))
            for (const auto &owner : software.values(key + "\\Owners")) {
                if (auto v = dword(key + "\\Owners", owner); v && (*v & 0xff) == 0x80)
                    p.permanent_owner = true;
                if (lowercase(owner) != lowercase(name))
                    p.owners.push_back(lowercase(owner));
            }
        const auto cut = name.rfind('~');
        if (cut == S::npos ||
            sscanf(name.c_str() + cut + 1, "%u.%u.%u.%u", &p.version[0], &p.version[1], &p.version[2],
                   &p.version[3]) != 4)
            continue;
        p.family = lowercase(name.substr(0, cut));
        families[p.family].emplace_back(p.version, lowercase(name));
        packages.emplace(lowercase(name), std::move(p));
    }
    // releaseType and permanence from the package's .mum; nullopt when unreadable.
    std::map<S, std::optional<std::pair<S, bool>>> mums;
    auto mum = [&](const Package &p) -> const std::optional<std::pair<S, bool>> & {
        auto [it, fresh] = mums.try_emplace(lowercase(p.name));
        if (!fresh)
            return it->second;
        std::vector<uint8_t> bytes;
        try {
            bytes = image.read("/Windows/servicing/Packages/" + p.name + ".mum", 16U << 20);
        } catch (const std::runtime_error &) {
            return it->second;
        }
        std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
            xmlReadMemory(reinterpret_cast<const char *>(bytes.data()), int(bytes.size()), nullptr, nullptr,
                          XML_PARSE_NONET | XML_PARSE_NOBLANKS),
            xmlFreeDoc);
        if (!doc)
            return it->second;
        auto prop = [](xmlNode *n, const char *name) {
            S s;
            if (auto v = xmlGetProp(n, BAD_CAST name)) {
                s = reinterpret_cast<const char *>(v);
                xmlFree(v);
            }
            return s;
        };
        auto assembly = xmlDocGetRootElement(doc.get());
        S release;
        bool permanent = prop(assembly, "permanence") == "permanent";
        for (auto n = xmlFirstElementChild(assembly); n; n = xmlNextElementSibling(n))
            if (xmlStrEqual(n->name, BAD_CAST "package")) {
                release = prop(n, "releaseType");
                permanent |= prop(n, "permanence") == "permanent";
                break;
            }
        it->second = std::pair{release, permanent};
        return it->second;
    };
    std::map<S, bool> deep;
    std::function<bool(const S &, unsigned)> deeply_superseded = [&](const S &id, unsigned depth) -> bool {
        if (auto it = deep.find(id); it != deep.end())
            return it->second;
        auto found = packages.find(id);
        if (found == packages.end() || depth > 32)
            return false;
        deep[id] = false; // an ownership cycle is not superseded
        const Package &p = found->second;
        bool higher = false;
        for (const auto &[version, other] : families[p.family])
            if (version > p.version) {
                const uint32_t state = packages.at(other).state;
                higher |= state == 0x70 || state == 0x80;
            }
        if (!higher || p.permanent_owner)
            return false;
        const auto &m = mum(p);
        if (!m || m->second || m->first == "OnDemand Pack" || m->first == "Language Pack" || m->first == "Product")
            return false;
        for (const auto &owner : p.owners)
            if (!deeply_superseded(owner, depth + 1))
                return false;
        return deep[id] = true;
    };
    out["reclaimable"] = J(Json::arrayValue);
    for (const auto &[id, p] : packages)
        if (p.visibility == 1 && deeply_superseded(id, 0))
            out["reclaimable"].append(p.name);
    out["reclaimable_packages"] = out["reclaimable"].size();
    out["cleanup_recommended"] = out["reclaimable"].size() > 0;
    return out;
}
// DISM /Set-ReservedStorageState /State:Enabled|Disabled on an offline image:
// ReserveManager's ShippedWithReserves (a REG_DWORD) in the image's SOFTWARE
// hive. The hive is replaced in place and read back; the sizing policy and
// every other value are left as they are.
J image_set_reserved_storage(const std::vector<S> &a) {
    require(a.size() == 3 && (a[2] == "enabled" || a[2] == "disabled"),
            "usage: wintool image set-reserved-storage DISK enabled|disabled");
    const S key = "Microsoft\\Windows\\CurrentVersion\\ReserveManager";
    const uint32_t wanted = a[2] == "enabled" ? 1 : 0;
    J out;
    out["changed"] = edit_offline_hive(a[1], "SOFTWARE", [&](HiveEdit &software) {
        require(software.has_key("Microsoft\\Windows\\CurrentVersion"), "image has no CurrentVersion key");
        auto old = software.read(key, "ShippedWithReserves");
        out["previous"] = old ? J(old->type == 4 && old->bytes.size() == 4 &&
                                          (old->bytes[0] | old->bytes[1] | old->bytes[2] | old->bytes[3])
                                      ? 1
                                      : 0)
                              : J();
        if (old == reg_dword(wanted))
            return false;
        software.ensure(key);
        software.set(key, "ShippedWithReserves", reg_dword(wanted));
        return true;
    });
    out["reserved_storage_enabled"] = bool(wanted);
    return out;
}
} // namespace
// A private host directory under TMPDIR (or /var/tmp), removed with its
// contents when it goes out of scope: where a driver archive is unpacked.
struct DriverScratch {
    std::filesystem::path path;
    DriverScratch() {
        const char *t = std::getenv("TMPDIR");
        S tmpl = S(t && *t ? t : "/var/tmp") + "/wintool-driver-XXXXXX";
        require(mkdtemp(tmpl.data()) != nullptr, "cannot create a directory under " + tmpl.substr(0, tmpl.rfind('/')));
        path = tmpl;
    }
    DriverScratch(const DriverScratch &) = delete;
    DriverScratch &operator=(const DriverScratch &) = delete;
    ~DriverScratch() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};
// Error helper for unreadable or malformed driver pack folders/files.
[[noreturn]] void driver_pack_invalid(const S &path, const S &reason) {
    throw UserError("driver_pack_invalid", "invalid driver pack " + path + ": " + reason,
                    {{"path", path}, {"reason", reason}});
}
bool path_is_inside_or_equal(const fs::path &candidate, const fs::path &dir) {
    auto ci = candidate.begin(), di = dir.begin();
    for (; di != dir.end(); ++di, ++ci) {
        if (ci == candidate.end() || *ci != *di)
            return false;
    }
    return true;
}
fs::path canonical_pack_root(const S &dir) {
    std::error_code ec;
    const fs::path root_canon = fs::canonical(dir, ec);
    if (ec)
        driver_pack_invalid(dir, ec.message());
    return root_canon;
}
fs::path validate_pack_path(const fs::path &p, const fs::path &root_canon) {
    std::error_code ec;
    const auto st = fs::symlink_status(p, ec);
    if (ec)
        driver_pack_invalid(p.string(), ec.message());
    const fs::path resolved = fs::canonical(p, ec);
    if (ec) {
        driver_pack_invalid(p.string(),
                            fs::is_symlink(st) ? "symbolic link target is invalid or unreadable: " + ec.message()
                                               : ec.message());
    }
    if (!path_is_inside_or_equal(resolved, root_canon))
        driver_pack_invalid(p.string(), "path escapes driver pack root");
    return resolved;
}
void validate_pack_tree(const fs::path &subdir, const fs::path &root_canon) {
    (void)validate_pack_path(subdir, root_canon);
    std::error_code ec;
    for (const auto &entry : fs::recursive_directory_iterator(subdir, ec)) {
        if (ec)
            driver_pack_invalid(subdir.string(), ec.message());
        std::error_code sec;
        if (entry.is_symlink(sec) || sec)
            (void)validate_pack_path(entry.path(), root_canon);
    }
    if (ec)
        driver_pack_invalid(subdir.string(), ec.message());
}
std::optional<fs::path> find_top_level_ci(const fs::path &dir, const S &target_lower, const fs::path &root_canon) {
    std::error_code ec;
    std::vector<fs::path> matches;
    for (const auto &entry : fs::directory_iterator(dir, ec)) {
        if (ec)
            driver_pack_invalid(dir.string(), ec.message());
        if (lowercase(entry.path().filename().string()) == target_lower)
            matches.push_back(entry.path());
    }
    if (ec)
        driver_pack_invalid(dir.string(), ec.message());
    if (matches.empty())
        return std::nullopt;
    if (matches.size() > 1)
        driver_pack_invalid(dir.string(), "multiple entries match " + target_lower + " (case-insensitive)");
    (void)validate_pack_path(matches.front(), root_canon);
    return matches.front();
}
// The INFs of DIR (its subdirectories too with recurse), sorted.
std::vector<S> driver_infs(const S &dir, bool recurse) {
    namespace fs = std::filesystem;
    const fs::path root_canon = canonical_pack_root(dir);
    std::vector<S> infs;
    auto visit = [&](const fs::directory_entry &e) {
        std::error_code sec;
        const fs::path p = e.path();
        if (e.is_symlink(sec) || sec)
            (void)validate_pack_path(p, root_canon);
        if (fs::is_regular_file(p, sec) && !sec && p.extension().string().size() == 4 &&
            lowercase(p.extension().string()) == ".inf") {
            (void)validate_pack_path(p, root_canon);
            infs.push_back(p.string());
        }
    };
    std::error_code ec;
    if (recurse) {
        for (const auto &e : fs::recursive_directory_iterator(dir, ec))
            visit(e);
    } else {
        for (const auto &e : fs::directory_iterator(dir, ec))
            visit(e);
    }
    if (ec)
        driver_pack_invalid(dir, ec.message());
    std::sort(infs.begin(), infs.end());
    return infs;
}
// The DRIVERS hive of an image (empty when the image has none).
std::vector<uint8_t> drivers_hive_bytes(const ServicingDisk &image) {
    for (const auto &f : image.list_files("/Windows/System32/config"))
        if (lowercase(f) == "drivers")
            return image.hive("DRIVERS");
    return {};
}
// SYSTEM, SOFTWARE and (when present) DRIVERS of one image, edited together.
struct DriverHives {
    std::vector<uint8_t> system_before, software_before, drivers_before;
    HiveEdit system, software;
    std::optional<HiveEdit> drivers;
    explicit DriverHives(const ServicingDisk &image)
        : system_before(image.hive("SYSTEM")), software_before(image.hive("SOFTWARE")),
          drivers_before(drivers_hive_bytes(image)), system(system_before), software(software_before) {
        if (!drivers_before.empty())
            drivers.emplace(drivers_before);
    }
    HiveEdit *drivers_edit() { return drivers ? &*drivers : nullptr; }
    void check() const {
        (void)system.finish();
        (void)software.finish();
        if (drivers)
            (void)drivers->finish();
    }
    void write(ServicingDisk &image) {
        image.replace_hive("SYSTEM", system_before, system.finish());
        image.replace_hive("SOFTWARE", software_before, software.finish());
        if (drivers && drivers->changed())
            image.replace_hive("DRIVERS", drivers_before, drivers->finish());
    }
};
S read_pack_text(const S &path, const fs::path &root_canon) {
    (void)validate_pack_path(path, root_canon);
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        driver_pack_invalid(path, std::strerror(errno));
    Fd f(fd);
    struct stat st{};
    if (fstat(f.n, &st) != 0)
        driver_pack_invalid(path, std::strerror(errno));
    if (!S_ISREG(st.st_mode))
        driver_pack_invalid(path, "not a regular file");
    if (uint64_t(st.st_size) > max_xml)
        driver_pack_invalid(path, "file is too large");
    S b(size_t(st.st_size), '\0');
    size_t done = 0;
    while (done < b.size()) {
        const auto n = read(f.n, b.data() + done, b.size() - done);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            driver_pack_invalid(path, std::strerror(errno));
        if (n == 0)
            driver_pack_invalid(path, "unexpected end of file");
        done += size_t(n);
    }
    return b;
}
bool valid_replaced_inf_name(const S &name) {
    return name.size() > 4 && name.ends_with(".inf") && name.find_first_of("/\\") == S::npos;
}
// Parses a windows-drivers-replaces.txt table: `<folder> <old.inf> [<old2.inf> ...]`.
std::vector<std::pair<S, S>> read_driver_replaces(const S &replaces_file, const fs::path &root_canon) {
    const S text = read_pack_text(replaces_file, root_canon);
    std::vector<std::pair<S, S>> rules;
    std::istringstream in(text);
    S line;
    size_t line_no = 0;
    while (std::getline(in, line)) {
        ++line_no;
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        const auto first = line.find_first_not_of(" \t");
        if (first == S::npos || line[first] == '#')
            continue;
        std::vector<S> cols;
        size_t pos = first;
        while (pos < line.size()) {
            const auto end = line.find_first_of(" \t", pos);
            cols.push_back(end == S::npos ? line.substr(pos) : line.substr(pos, end - pos));
            if (end == S::npos)
                break;
            pos = line.find_first_not_of(" \t", end);
            if (pos == S::npos)
                break;
        }
        if (cols.size() < 2)
            driver_pack_invalid(replaces_file, "line " + std::to_string(line_no) + " must name a folder and an INF");
        S folder = cols[0];
        while (!folder.empty() && (folder.back() == '/' || folder.back() == '\\'))
            folder.pop_back();
        const fs::path fp(folder);
        if (folder.empty() || fp.is_absolute() ||
            std::any_of(fp.begin(), fp.end(), [](const fs::path &q) { return q == ".."; }))
            driver_pack_invalid(replaces_file,
                                "line " + std::to_string(line_no) + ": invalid folder name \"" + cols[0] + "\"");
        for (size_t i = 1; i < cols.size(); ++i) {
            const S inf = lowercase(cols[i]);
            if (!valid_replaced_inf_name(inf))
                driver_pack_invalid(replaces_file,
                                    "line " + std::to_string(line_no) + ": invalid INF name \"" + cols[i] + "\"");
            rules.emplace_back(folder, inf);
        }
    }
    return rules;
}
struct DriverReplaceRule {
    size_t inf_index = 0;
    S folder_id;
    S replaces_inf;
};
std::vector<DriverReplaceRule> collect_dir_replaces(const S &root, bool recurse, const std::vector<S> &infs) {
    const fs::path root_canon = canonical_pack_root(root);
    std::vector<fs::path> files;
    auto visit = [&](const fs::directory_entry &e) {
        std::error_code ec;
        const fs::path p = e.path();
        if (e.is_symlink(ec) || ec)
            (void)validate_pack_path(p, root_canon);
        if (fs::is_regular_file(p, ec) && !ec && lowercase(p.filename().string()) == "windows-drivers-replaces.txt") {
            (void)validate_pack_path(p, root_canon);
            files.push_back(p);
        }
    };
    std::error_code ec;
    if (recurse) {
        for (const auto &e : fs::recursive_directory_iterator(root, ec))
            visit(e);
    } else {
        for (const auto &e : fs::directory_iterator(root, ec))
            visit(e);
    }
    if (ec)
        driver_pack_invalid(root, ec.message());
    std::sort(files.begin(), files.end());
    std::vector<DriverReplaceRule> out;
    std::set<std::pair<size_t, S>> seen;
    for (const auto &file : files) {
        const fs::path base = file.parent_path();
        for (const auto &[folder, replaced_inf] : read_driver_replaces(file.string(), root_canon)) {
            const fs::path target_dir = (base / folder).lexically_normal();
            const S folder_id = fs::path(folder).filename().string();
            for (size_t idx = 0; idx < infs.size(); ++idx) {
                const fs::path inf_parent = fs::path(infs[idx]).parent_path().lexically_normal();
                if (path_is_inside_or_equal(inf_parent, target_dir) && seen.insert({idx, replaced_inf}).second)
                    out.push_back({idx, folder_id.empty() ? folder : folder_id, replaced_inf});
            }
        }
    }
    return out;
}
static void load_rollback_free_bitmap(RollbackDisk &guarded, const ServicingDisk &image) {
    RollbackDisk::FreeClusterMap map;
    if (image.read_ntfs_bitmap(map.part_start, map.part_size, map.cluster_size, map.nr_clusters, map.bitmap))
        guarded.set_free_cluster_map(std::move(map));
}
// Import every INF into the image: a trial over private changed sectors of
// the read-only disk first, so a package that fails (an unsupported INF
// directive) leaves the image as it was, rather than its files staged without
// their registry; then the package files are written and SYSTEM, SOFTWARE and
// DRIVERS replaced.
J add_driver_infs(const S &disk_path, const std::vector<S> &infs, bool force = false,
                  const std::vector<DriverReplaceRule> &replaces = {}) {
    const auto apply = [&](ServicingDisk &image, DriverHives &hives) {
        J out;
        out["drivers"] = J(Json::arrayValue);
        out["removed"] = J(Json::arrayValue);
        size_t added = 0, present = 0;
        for (const auto &inf : infs) {
            const S name = fs::path(inf).filename().string();
            J row;
            try {
                row = add_driver_package(image, hives.system, hives.software, hives.drivers_edit(), inf, force);
                const bool row_changed = !row.isMember("changed") || row["changed"].asBool();
                row.removeMember("changed");
                if (row_changed) {
                    row["status"] = "added";
                    ++added;
                } else {
                    row["status"] = "present";
                    ++present;
                }
            } catch (const DriverPresent &e) {
                row["driver_store_name"] = e.package;
                row["original_file_name"] = name;
                row["status"] = "present";
                ++present;
            }
            out["drivers"].append(row);
        }
        bool changed = added > 0;
        if (!replaces.empty()) {
            std::set<S> given;
            for (const auto &row : out["drivers"])
                given.insert(lowercase(row["driver_store_name"].asString()));
            for (const auto &rule : replaces) {
                const S by = out["drivers"][Json::ArrayIndex(rule.inf_index)]["driver_store_name"].asString();
                for (const auto &old : replaced_drivers(hives.system, hives.drivers_edit(), rule.replaces_inf, by)) {
                    J row = remove_driver_package(image, hives.system, hives.software, hives.drivers_edit(), old);
                    if (given.contains(lowercase(row["driver_store_name"].asString())))
                        driver_pack_invalid(rule.folder_id, "replaces " + rule.replaces_inf + ", which is being added as well");
                    row["original_file_name"] = rule.replaces_inf;
                    row["replaced_by"] = rule.folder_id;
                    out["removed"].append(row);
                    changed = true;
                }
            }
        }
        J rows = out["drivers"];
        for (const auto &row : out["removed"])
            rows.append(row);
        out["device_names"] = driver_device_names(read_device_display_names(hives.system), rows);
        out["added"] = Json::UInt64(added);
        out["present"] = Json::UInt64(present);
        out["changed"] = changed;
        return out;
    };
    {
        Fd ro(disk_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk trial(ro.n);
        DriverHives hives(trial);
        J out = apply(trial, hives);
        if (!out["changed"].asBool())
            return out;
        hives.check();
    }
    Fd disk(disk_path, O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    return wt_rollback::run_with_disk_rollback(
        *raw, "add_drivers", [] { wt_ntfs_bcache_invalidate(); },
        [&](RollbackDisk &guarded) {
            const auto layout = read_layout(guarded);
            ServicingDisk image(layout);
            load_rollback_free_bitmap(guarded, image);
            DriverHives hives(image);
            J out = apply(image, hives);
            hives.write(image);
            return out;
        });
}
// DISM /Add-Driver /Driver:INF|DIR [/Recurse] on an offline image (see
// driver_store.cpp), and a driver .cab or .zip: unpacked to a scratch
// directory and searched with its subdirectories. The package's OemPath then
// names that scratch directory.
J image_add_driver(const std::vector<S> &a) {
    bool recurse = false, force = false;
    for (size_t i = 3; i < a.size(); ++i)
        (a[i] == "--force" ? force : a[i] == "--recurse" ? recurse : throw std::runtime_error("unknown option: " + a[i])) = true;
    require(a.size() >= 3, "usage: wintool image add-driver DISK INF|DIR|CAB|ZIP [--recurse] [--force]");
    namespace fs = std::filesystem;
    const auto ext = lowercase(fs::path(a[2]).extension().string());
    std::optional<DriverScratch> scratch;
    std::vector<S> infs;
    S replaces_root;
    bool replaces_recurse = false;
    J unpacked;
    if (fs::is_directory(a[2])) {
        infs = driver_infs(a[2], recurse);
        replaces_root = a[2];
        replaces_recurse = recurse;
    } else if (ext == ".cab" || ext == ".zip") {
        { Fd archive(a[2], O_RDONLY | O_CLOEXEC | O_NONBLOCK); }
        require(fs::is_regular_file(a[2]), "not a regular file: " + a[2]);
        scratch.emplace();
        unpacked["archive"] = a[2];
        unpacked["members"] = Json::UInt64(unpack_driver_archive(a[2], scratch->path.string()));
        infs = driver_infs(scratch->path.string(), true);
        replaces_root = scratch->path.string();
        replaces_recurse = true;
    } else
        infs.push_back(a[2]);
    if (infs.empty())
        throw UserError("driver_not_found",
                        "no driver (.inf file) in " + a[2] +
                            (fs::is_directory(a[2]) && !recurse ? "; its subfolders were not searched (--recurse)" : ""),
                        {{"name", a[2]}});
    std::vector<DriverReplaceRule> replaces;
    if (!replaces_root.empty())
        replaces = collect_dir_replaces(replaces_root, replaces_recurse, infs);
    J out = add_driver_infs(a[1], infs, force, replaces);
    if (scratch)
        out["unpacked"] = unpacked;
    return out;
}
// Download a driver update from the Microsoft Update Catalog (`catalog
// search` gives its update ID) to a scratch directory, unpack its cabinets and
// import every INF in them, as `image add-driver` does. The download goes
// through https_proxy like `catalog download`.
J image_add_catalog_driver(const std::vector<S> &a) {
    require(a.size() == 3, "usage: wintool image add-catalog-driver DISK UPDATE_ID");
    {
        // The disk must exist before anything is downloaded.
        Fd ro(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    }
    DriverScratch scratch;
    auto update = download_update(a[2], scratch.path.string(), true);
    std::vector<S> infs;
    for (const auto &f : update["files"]) {
        if (!f.isMember("extracted"))
            continue;
        for (auto &inf : driver_infs(f["extracted"]["dir"].asString(), true))
            infs.push_back(std::move(inf));
    }
    if (infs.empty())
        throw UserError("driver_not_found", "no driver (.inf file) in the update " + a[2] + " (" + update["title"].asString() + ")",
                        {{"name", update["title"].asString()}});
    J out = add_driver_infs(a[1], infs);
    out["update_id"] = update["update_id"];
    out["title"] = update["title"];
    out["files"] = J(Json::arrayValue);
    for (const auto &f : update["files"]) {
        J row;
        row["name"] = f["name"];
        row["size"] = f["size"];
        if (f.isMember("sha256"))
            row["sha256"] = f["sha256"];
        if (f.isMember("sha1"))
            row["sha1"] = f["sha1"];
        out["files"].append(row);
    }
    return out;
}
J image_remove_driver(const std::vector<S> &a) {
    require(a.size() >= 3, "usage: wintool image remove-driver DISK oemN.inf...");
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    return wt_rollback::run_with_disk_rollback(
        *raw, "remove_drivers", [] { wt_ntfs_bcache_invalidate(); },
        [&](RollbackDisk &guarded) {
            const auto layout = read_layout(guarded);
            ServicingDisk image(layout);
            load_rollback_free_bitmap(guarded, image);
            DriverHives hives(image);
            const auto names_before = read_device_display_names(hives.system);
            J out;
            out["removed"] = J(Json::arrayValue);
            for (size_t i = 2; i < a.size(); i++)
                out["removed"].append(
                    remove_driver_package(image, hives.system, hives.software, hives.drivers_edit(), a[i]));
            out["device_names"] = driver_device_names(names_before, out["removed"]);
            hives.write(image);
            return out;
        });
}
// Offline `devcon install HARDWARE-ID`: the root device node a root-enumerated
// driver binds to (DroidVM's pvmpower: ROOT\PVMPOWER), for PnP to install from
// the driver store at first boot (see driver_store.hpp).
J image_add_root_device(const std::vector<S> &a) {
    require(a.size() == 3, "usage: wintool image add-root-device DISK HARDWARE-ID");
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    const auto before = image.hive("SYSTEM");
    HiveEdit system(before);
    const auto drivers_bytes = drivers_hive_bytes(image);
    std::optional<HiveEdit> drivers;
    if (!drivers_bytes.empty())
        drivers.emplace(drivers_bytes);
    J out = add_root_device(system, drivers ? &*drivers : nullptr, a[2]);
    image.replace_hive("SYSTEM", before, system.finish());
    raw->sync();
    return out;
}
// Windows starts from a disk image on a partition of the machine, by winvdisks (see driver_store.hpp).
J image_set_boot_disk(const std::vector<S> &a) {
    const S usage = "usage: wintool image set-boot-disk DISK --partition GUID --path PATH [--format vhdx] [--read-only|--writable] [--update-only]";
    require(a.size() >= 2, usage);
    BootDisk disk{"", "", "vhdx", true, false, true, true};
    bool format_given = false, writable_given = false;
    for (size_t i = 2; i < a.size(); ++i) {
        if (a[i] == "--read-only") {
            disk.writable = false;
            writable_given = true;
            continue;
        }
        if (a[i] == "--writable") {
            disk.writable = true;
            writable_given = true;
            continue;
        }
        if (a[i] == "--update-only") {
            disk.update_only = true;
            continue;
        }
        if (a[i] == "--format")
            format_given = true;
        S &value = a[i] == "--partition" ? disk.partition : a[i] == "--path" ? disk.path : a[i] == "--format" ? disk.format
                   : throw std::runtime_error("unknown option: " + a[i]);
        require(i + 1 < a.size(), usage);
        value = a[++i];
    }
    if (disk.update_only) {
        disk.update_format = format_given;
        disk.update_writable = writable_given;
    }
    require(!disk.partition.empty() && !disk.path.empty(), usage);
    std::array<uint8_t, 16> guid;
    // The driver takes it with braces only.
    if (disk.partition.front() != '{')
        disk.partition = "{" + disk.partition + "}";
    require(parse_windows_guid(disk.partition, guid), "not the GUID of a partition: " + disk.partition);
    require(disk.path.front() == '/' && disk.path.back() != '/', "not the path of a file from the root of its partition: " + disk.path);
    require(!disk.format.empty() && disk.format.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789") == S::npos,
            "invalid disk format: " + disk.format);
    Fd fd(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(fd.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    if (disk.update_only) {
        const auto system_before = image.hive("SYSTEM");
        HiveEdit system(system_before);
        J out = update_boot_disk(system, disk);
        if (out["changed"].asBool()) {
            const auto system_after = system.finish();
            image.replace_hive("SYSTEM", system_before, system_after);
            raw->sync();
        }
        return out;
    }
    DriverHives hives(image);
    J out = set_boot_disk(image, hives.system, hives.software, hives.drivers_edit(), disk);
    if (out["changed"].asBool()) {
        hives.check();
        hives.write(image);
        raw->sync();
    }
    return out;
}
// DISM /Export-Driver: copy each third-party package's DriverStore folder to
// DEST\<driver store name>\ (all oemN.inf packages, or the ones named).
J image_export_driver(const std::vector<S> &a) {
    require(a.size() >= 3, "usage: wintool image export-driver DISK DEST [oemN.inf...]");
    namespace fs = std::filesystem;
    std::set<S> wanted;
    for (size_t i = 3; i < a.size(); i++)
        wanted.insert(lowercase(a[i]));
    const auto list = image_drivers({"drivers", a[1]});
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    J out;
    out["exported"] = J(Json::arrayValue);
    std::set<S> found;
    for (const auto &d : list["drivers"]) {
        const S published = lowercase(d["published_name"].asString());
        if (!wanted.empty() && !wanted.count(published))
            continue;
        found.insert(published);
        const S name = d["driver_store_name"].asString();
        require(!name.empty() && name.find_first_of("/\\") == S::npos && name != "." && name != "..",
                "invalid driver store name " + name);
        const fs::path dest = fs::path(a[2]) / name;
        require(!fs::exists(dest), dest.string() + " already exists");
        size_t files = 0;
        uint64_t bytes = 0;
        // Recursive copy; package subdirectories are kept (depth-limited).
        std::function<void(const S &, const fs::path &, int)> copy = [&](const S &dir, const fs::path &to, int depth) {
            require(depth < 8, "driver package directory too deep: " + dir);
            fs::create_directories(to);
            auto named = [&](const S &entry) {
                require(entry.find_first_of("/\\") == S::npos && entry != "." && entry != "..",
                        "invalid file name in " + dir);
                return dir + "/" + entry;
            };
            for (const auto &entry : image.list_files(dir, true))
                if (entry != "." && entry != "..")
                    copy(named(entry), to / entry, depth + 1);
            for (const auto &entry : image.list_files(dir)) {
                const auto data = image.read(named(entry), 256U << 20);
                std::ofstream f(to / entry, std::ios::binary | std::ios::trunc);
                f.write(reinterpret_cast<const char *>(data.data()), std::streamsize(data.size()));
                require(bool(f), "cannot write " + (to / entry).string());
                files++;
                bytes += data.size();
            }
        };
        copy("/Windows/System32/DriverStore/FileRepository/" + name, dest, 0);
        J e;
        e["published_name"] = published;
        e["driver_store_name"] = name;
        e["original_file_name"] = d["original_file_name"];
        e["destination"] = dest.string();
        e["files"] = Json::UInt64(files);
        e["bytes"] = Json::UInt64(bytes);
        out["exported"].append(std::move(e));
    }
    for (const auto &w : wanted)
        require(found.count(w), "no driver package published as " + w);
    out["count"] = out["exported"].size();
    return out;
}
// DISM /Get-DriverInfo /Driver:DRIVER for an offline image (read-only). DRIVER
// is a published name (oemN.inf, from the driver store), an inbox INF name
// (\Windows\INF\NAME), or a host path to an INF (anything with a '/').
// Checked line by line against DISM 10.0.28000 on x64 Pro 26200.8037 for 18
// inbox INFs and a third-party arm64 INF (13090 hardware IDs):
// - one entry per model line of every [Manufacturer] entry's decorated models
//   section, grouped by the decoration's architecture (NTamd64 -> amd64);
//   Manufacturer and Description are the expanded strings (blanks inside
//   quotes kept); a line without a hardware ID has a null one; the fields
//   after it are the compatible IDs;
// - Exclude IDs: the ExcludeId directives of the model's DDInstall section
//   (<install>.NT<arch>, .NT, or the bare name);
// - Service Name: the AddService with SPSVCINST_ASSOCSERVICE (0x2) in
//   <DDInstall>.Services, following Needs= into the INF's own sections and
//   those of Include= INFs (beside the INF, then \Windows\INF);
// - Boot Critical: the INF is registered in the SYSTEM hive's DriverDatabase
//   (DISM: Yes for the 15 inbox INFs there, No for hdaudio, monitor,
//   netvwifimp; for a published oemN.inf or a host INF this is unverified).
// - Class Description: the image's ControlSet001\Control\Class\{GUID}
//   ClassDesc, resolved (see below); absent when DISM prints none.
// An undecorated models section is taken as x86 (no reference).
J image_driver_info(const std::vector<S> &a) {
    require(a.size() == 3 && !a[2].empty() && a[2].size() <= 4096, "usage: wintool image driver-info DISK DRIVER");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    HiveEdit system(image.hive("SYSTEM"));
    const S db = "DriverDatabase";
    // Image directories listed once: folded name -> name as stored.
    std::map<S, std::map<S, S>> listings;
    auto image_file = [&](const S &dir, const S &name) -> std::optional<S> {
        auto [it, fresh] = listings.try_emplace(dir);
        if (fresh)
            for (const auto &e : image.list_files(dir))
                it->second.emplace(lowercase(e), e);
        auto f = it->second.find(lowercase(name));
        if (f == it->second.end())
            return std::nullopt;
        return dir + "/" + f->second;
    };
    const bool host = a[2].find('/') != S::npos;
    S published = a[2], store_path, store_dir;
    std::vector<uint8_t> bytes;
    bool boot_critical = false;
    if (host) {
        std::ifstream f(a[2], std::ios::binary);
        require(bool(f), "cannot read " + a[2]);
        bytes.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
        require(!bytes.empty() && bytes.size() <= (64U << 20), a[2] + " is empty or larger than 64 MiB");
        store_path = a[2];
    } else {
        require(a[2].find('\\') == S::npos && a[2] != "." && a[2] != "..", "invalid driver name: " + a[2]);
        S package;
        for (const char *hive_name : {"SYSTEM", "DRIVERS"}) {
            HiveEdit hive(image.hive(hive_name));
            if (!hive.has_key(db + "\\DriverInfFiles"))
                continue;
            for (const auto &inf : hive.children(db + "\\DriverInfFiles")) {
                if (lowercase(inf) != lowercase(a[2]))
                    continue;
                published = inf;
                if (S(hive_name) == "SYSTEM")
                    boot_critical = true;
                if (lowercase(inf).starts_with("oem") && package.empty())
                    if (auto v = hive.read(db + "\\DriverInfFiles\\" + inf, "Active");
                        v && (v->type == 1 || v->type == 2))
                        package = reg_text(*v);
            }
        }
        std::optional<S> path;
        if (!package.empty()) {
            require(package.find_first_of("/\\") == S::npos && package != "." && package != "..",
                    "invalid driver store package name: " + package);
            const auto cut = lowercase(package).find(".inf_");
            require(cut != S::npos, "unexpected driver store package name: " + package);
            store_dir = "/Windows/System32/DriverStore/FileRepository/" + package;
            path = image_file(store_dir, package.substr(0, cut + 4));
            require(path.has_value(), "driver store package " + package + " has no " + package.substr(0, cut + 4));
        } else {
            require(!lowercase(a[2]).starts_with("oem"), "no driver package published as " + a[2]);
            path = image_file("/Windows/INF", a[2]);
            require(path.has_value(), "no INF named " + a[2] + " in \\Windows\\INF");
        }
        bytes = image.read(*path, 64U << 20);
        store_path = *path;
        std::replace(store_path.begin(), store_path.end(), '/', '\\');
    }
    // INFs by where they were read (the INF itself first).
    std::vector<std::unique_ptr<Inf>> infs;
    std::map<S, Inf *> loaded;
    infs.push_back(std::make_unique<Inf>(bytes));
    Inf &inf = *infs.front();
    auto include = [&](const S &name) -> Inf * {
        if (name.empty() || name.find_first_of("/\\") != S::npos)
            return nullptr;
        std::vector<uint8_t> data;
        S where;
        if (host) {
            const fs::path dir = fs::path(a[2]).parent_path();
            std::error_code ec;
            for (const auto &e : fs::directory_iterator(dir.empty() ? fs::path(".") : dir, ec))
                if (e.is_regular_file() && lowercase(e.path().filename().string()) == lowercase(name)) {
                    where = "h:" + e.path().string();
                    break;
                }
        } else if (!store_dir.empty())
            if (auto p = image_file(store_dir, name))
                where = "i:" + *p;
        if (where.empty())
            if (auto p = image_file("/Windows/INF", name))
                where = "i:" + *p;
        if (where.empty())
            return nullptr;
        if (auto it = loaded.find(where); it != loaded.end())
            return it->second;
        if (where[0] == 'h') {
            std::ifstream f(where.substr(2), std::ios::binary);
            data.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
        } else
            data = image.read(where.substr(2), 64U << 20);
        Inf *p = nullptr;
        if (!data.empty() && data.size() <= (64U << 20)) {
            infs.push_back(std::make_unique<Inf>(data));
            p = infs.back().get();
        }
        loaded.emplace(where, p);
        return p;
    };
    // %KEY% from the INF's [Strings]; an undefined key stays as written.
    auto expand = [](const Inf &in, const S &text) {
        S out;
        for (size_t i = 0; i < text.size(); i++) {
            const auto close = text[i] == '%' ? text.find('%', i + 1) : S::npos;
            if (close == S::npos) {
                out += text[i];
                continue;
            }
            const S key = text.substr(i + 1, close - i - 1);
            out += key.empty() ? S("%") : in.has_string(key) ? in.string(key) : "%" + key + "%";
            i = close;
        }
        return out;
    };
    auto directive = [](const InfLine &l, const char *name) { return l.has_key && lowercase(l.key) == name; };
    // The associated service of a DDInstall section's .Services, through
    // Needs= and Include=.
    auto service_of = [&](const S &install) {
        std::vector<Inf *> pool{&inf};
        std::set<std::pair<const Inf *, S>> seen;
        auto add_includes = [&](const std::vector<InfLine> &lines) {
            for (const auto &l : lines)
                if (directive(l, "include"))
                    for (const auto &n : l.fields)
                        if (auto *p = include(n); p && std::find(pool.begin(), pool.end(), p) == pool.end())
                            pool.push_back(p);
        };
        if (auto *s = inf.section(install))
            add_includes(*s);
        std::function<S(const S &, unsigned)> walk = [&](const S &name, unsigned depth) -> S {
            if (depth > 16)
                return {};
            for (size_t k = 0; k < pool.size(); k++) {
                Inf *p = pool[k];
                const auto *lines = p->section(name);
                if (!lines || !seen.insert({p, lowercase(name)}).second)
                    continue;
                add_includes(*lines);
                for (const auto &l : *lines) {
                    if (directive(l, "addservice") && l.fields.size() > 1) {
                        const S flags = expand(*p, l.fields[1]);
                        char *end = nullptr;
                        const unsigned long v = flags.empty() ? 0 : strtoul(flags.c_str(), &end, 0);
                        if (!flags.empty() && end && *end == 0 && (v & 2))
                            return l.fields[0];
                    } else if (directive(l, "needs"))
                        for (const auto &n : l.fields)
                            if (!n.empty())
                                if (auto r = walk(n, depth + 1); !r.empty())
                                    return r;
                }
            }
            return {};
        };
        return walk(install + ".Services", 0);
    };
    static const std::map<S, S> arches{
        {"ntamd64", "amd64"}, {"ntarm64", "arm64"}, {"ntx86", "x86"}, {"ntia64", "ia64"}, {"ntarm", "arm"}};
    std::vector<S> order;
    std::map<S, J> groups;
    std::map<S, S> services; // install section (folded) -> service
    uint64_t count = 0;
    if (const auto *manufacturers = inf.section("Manufacturer"))
        for (const auto &m : *manufacturers) {
            if (m.fields.empty() || m.fields[0].empty())
                continue;
            const S manufacturer = expand(inf, m.has_key ? m.key : m.fields[0]);
            const S base = m.fields[0];
            std::vector<std::pair<S, S>> targets; // architecture, models section
            if (m.fields.size() == 1)
                targets.emplace_back("x86", base);
            for (size_t i = 1; i < m.fields.size(); i++) {
                const S &d = m.fields[i];
                auto it = arches.find(lowercase(d.substr(0, d.find('.'))));
                if (it != arches.end())
                    targets.emplace_back(it->second, base + "." + d);
            }
            for (const auto &[arch, models] : targets) {
                const auto *lines = inf.section(models);
                if (!lines)
                    continue;
                for (const auto &l : *lines) {
                    if (!l.has_key || l.fields.empty() || l.fields[0].empty())
                        continue;
                    S install;
                    for (const auto &n : {l.fields[0] + ".NT" + arch, l.fields[0] + ".NT", l.fields[0]})
                        if (inf.has_section(n)) {
                            install = n;
                            break;
                        }
                    J d;
                    d["manufacturer"] = manufacturer;
                    d["description"] = expand(inf, l.key);
                    d["architecture"] = arch;
                    d["hardware_id"] = l.fields.size() > 1 && !l.fields[1].empty() ? J(l.fields[1]) : J();
                    d["compatible_ids"] = J(Json::arrayValue);
                    for (size_t i = 2; i < l.fields.size(); i++)
                        if (!l.fields[i].empty())
                            d["compatible_ids"].append(l.fields[i]);
                    d["exclude_ids"] = J(Json::arrayValue);
                    S service;
                    if (!install.empty()) {
                        for (const auto &x : *inf.section(install))
                            if (directive(x, "excludeid"))
                                for (const auto &id : x.fields)
                                    if (!id.empty())
                                        d["exclude_ids"].append(id);
                        auto [it, fresh] = services.try_emplace(lowercase(install));
                        if (fresh)
                            it->second = service_of(install);
                        service = it->second;
                    }
                    d["service_name"] = service;
                    if (!groups.count(arch)) {
                        order.push_back(arch);
                        groups[arch] = J(Json::arrayValue);
                    }
                    groups[arch].append(std::move(d));
                    ++count;
                }
            }
        }
    J out;
    out["published_name"] = published;
    out["driver_store_path"] = store_path;
    out["class_name"] = inf.value("Version", "Class");
    const auto version = driver_inf_version(bytes);
    S guid = version.class_guid;
    for (auto &c : guid)
        c = char(std::toupper(static_cast<unsigned char>(c)));
    out["class_guid"] = guid;
    char date[16];
    snprintf(date, sizeof date, "%04u-%02u-%02u", unsigned(version.date_year), unsigned(version.date_month),
             unsigned(version.date_day));
    out["date"] = date;
    out["version"] = std::to_string(version.version[0]) + "." + std::to_string(version.version[1]) + "." +
                     std::to_string(version.version[2]) + "." + std::to_string(version.version[3]);
    out["boot_critical"] = boot_critical;
    // Class Description: the image's ClassDesc. "@file.inf,%key%;text" gives the
    // text after ';'; "@path,-id" the string id of the module's MUI in the
    // image's default UI language (DISM showed both kinds that way).
    auto dword_of = [](const std::optional<HiveValue> &v) -> std::optional<uint32_t> {
        if (!v || v->type != 4 || v->bytes.size() != 4)
            return std::nullopt;
        return uint32_t(v->bytes[0]) | uint32_t(v->bytes[1]) << 8 | uint32_t(v->bytes[2]) << 16 |
               uint32_t(v->bytes[3]) << 24;
    };
    S ui_language;
    uint32_t ui_lcid = 0;
    {
        const S langs = "ControlSet001\\Control\\MUI\\UILanguages";
        uint32_t wanted = 0;
        if (auto v = system.read("ControlSet001\\Control\\Nls\\Language", "Default");
            v && (v->type == 1 || v->type == 2))
            wanted = uint32_t(strtoul(reg_text(*v).c_str(), nullptr, 16));
        if (system.has_key(langs))
            for (const auto &l : system.children(langs))
                if (auto lcid = dword_of(system.read(langs + "\\" + l, "LCID"));
                    lcid && (ui_language.empty() || *lcid == wanted)) {
                    ui_language = l;
                    ui_lcid = *lcid;
                }
    }
    auto class_text = [&](const S &raw) -> std::optional<S> {
        if (raw.empty() || raw[0] != '@')
            return raw;
        if (auto semi = raw.find(';'); semi != S::npos)
            return raw.substr(semi + 1);
        const auto comma = raw.rfind(',');
        if (comma == S::npos || comma + 2 >= raw.size() || raw[comma + 1] != '-' || ui_language.empty())
            return std::nullopt;
        char *end = nullptr;
        const unsigned long id = strtoul(raw.c_str() + comma + 2, &end, 10);
        if (!end || *end || id > 0xffff)
            return std::nullopt;
        S path = raw.substr(1, comma - 1);
        if (lowercase(path).starts_with("%systemroot%"))
            path = "\\Windows" + path.substr(12);
        std::replace(path.begin(), path.end(), '\\', '/');
        const auto slash = path.rfind('/');
        if (slash == S::npos || !path.starts_with("/Windows/") || path.find("/../") != S::npos)
            return std::nullopt;
        try {
            auto mui = image_file(path.substr(0, slash) + "/" + ui_language, path.substr(slash + 1) + ".mui");
            if (!mui)
                return std::nullopt;
            const auto table = pe_string_table(image.read(*mui, 64U << 20), ui_lcid);
            if (auto it = table.find(uint32_t(id)); it != table.end())
                return it->second;
        } catch (const std::exception &) {
        }
        return std::nullopt;
    };
    const S classes = "ControlSet001\\Control\\Class";
    if (system.has_key(classes))
        for (const auto &k : system.children(classes))
            if (lowercase(k) == lowercase(guid)) {
                if (auto v = system.read(classes + "\\" + k, "ClassDesc"); v && (v->type == 1 || v->type == 2)) {
                    out["image_class_desc"] = reg_text(*v);
                    if (auto text = class_text(reg_text(*v)))
                        out["class_description"] = *text;
                }
                break;
            }
    out["architectures"] = J(Json::arrayValue);
    for (const auto &arch : order) {
        J g;
        g["architecture"] = arch;
        g["drivers"] = std::move(groups[arch]);
        out["architectures"].append(std::move(g));
    }
    out["count"] = Json::UInt64(count);
    return out;
}
// Setup's implicit answer file, %WINDIR%\Panther\unattend.xml: the image's first
// boot reads it for the specialize and oobeSystem passes (local accounts, OOBE,
// computer name, first-logon commands). DISM /Apply-Unattend instead applies only
// the offlineServicing pass to the image; that pass, and windowsPE, are not run
// from this file, and the output lists them as not applied.
J image_set_unattend(const std::vector<S> &a) {
    require(a.size() == 3, "usage: wintool image set-unattend DISK FILE");
    std::ifstream in(a[2], std::ios::binary);
    require(bool(in), "cannot read " + a[2]);
    const std::vector<uint8_t> xml((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    require(!xml.empty() && xml.size() <= (4U << 20), "the answer file is empty or larger than 4 MiB");
    static const std::set<S> known{"windowsPE",   "offlineServicing", "generalize", "specialize",
                                   "auditSystem", "auditUser",        "oobeSystem"};
    std::set<S> passes;
    {
        std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
            xmlReadMemory(reinterpret_cast<const char *>(xml.data()), int(xml.size()), "unattend.xml", nullptr,
                          XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING),
            xmlFreeDoc);
        require(bool(doc), a[2] + " is not well-formed XML");
        const auto root = xmlDocGetRootElement(doc.get());
        require(root && root->ns && xmlStrEqual(root->name, BAD_CAST "unattend") &&
                    xmlStrEqual(root->ns->href, BAD_CAST "urn:schemas-microsoft-com:unattend"),
                a[2] + " is not an answer file (no unattend root in urn:schemas-microsoft-com:unattend)");
        for (auto n = root->children; n; n = n->next) {
            if (n->type != XML_ELEMENT_NODE || !xmlStrEqual(n->name, BAD_CAST "settings"))
                continue;
            auto *p = xmlGetProp(n, BAD_CAST "pass");
            const S pass = p ? reinterpret_cast<const char *>(p) : "";
            xmlFree(p);
            require(known.count(pass), "unknown configuration pass \"" + pass + "\" in " + a[2]);
            passes.insert(pass);
        }
    }
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    const S dir = "/Windows/Panther", path = dir + "/unattend.xml";
    J out;
    out["path"] = "\\Windows\\Panther\\unattend.xml";
    out["bytes"] = Json::UInt64(xml.size());
    out["created_directory"] = false;
    if (!image.has_directory(dir)) {
        // As Setup creates it: owned by SY, DACL inherited from \Windows (Windows 11 26200).
        image.directory(dir, inherited_security_descriptor(image.directory_security("/Windows"), true, "SY"));
        out["created_directory"] = true;
    }
    std::optional<std::vector<uint8_t>> before;
    for (const auto &f : image.list_files(dir))
        if (lowercase(f) == "unattend.xml")
            before = image.read(path, 4U << 20);
    if (!before) {
        image.store_file(dir, "unattend.xml", xml,
                         inherited_security_descriptor(image.directory_security(dir), false));
        out["action"] = "created";
    } else if (*before == xml)
        out["action"] = "unchanged";
    else {
        image.replace_unattend(*before, xml);
        out["action"] = "replaced";
    }
    raw->sync();
    out["passes"] = J(Json::arrayValue);
    out["not_applied"] = J(Json::arrayValue);
    for (const auto &p : passes) {
        out["passes"].append(p);
        if (p == "windowsPE" || p == "offlineServicing")
            out["not_applied"].append(p);
    }
    return out;
}
// The DCM manifest dictionary of the image's own servicing stack: wcp.dll of
// the WCP version that last accessed the component store, as SOFTWARE's
// Component Based Servicing\Version registers it.
std::vector<uint8_t> installed_manifest_dictionary(ServicingDisk &disk) {
    auto ascii = [](const std::optional<HiveValue> &v) {
        S s;
        if (v && (v->type == 1 || v->type == 2))
            for (size_t i = 0; i + 1 < v->bytes.size() && (v->bytes[i] || v->bytes[i + 1]); i += 2)
                s += v->bytes[i + 1] || v->bytes[i] > 0x7e ? '?' : char(v->bytes[i]);
        return s;
    };
    HiveEdit components(disk.hive("COMPONENTS"));
    auto version = ascii(components.read("ServicingStackVersions", "LastWCPVersionToAccessStore"));
    version = version.substr(0, version.find(' '));
    require(!version.empty() && version.size() <= 32 && version.find_first_not_of("0123456789.") == S::npos,
            "image has no valid WCP store version");
    HiveEdit software(disk.hive("SOFTWARE"));
    auto location = lowercase(ascii(
        software.read("Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Version", version)));
    const S prefix = "%systemroot%\\winsxs\\";
    require(location.starts_with(prefix), "servicing stack " + version + " is not registered");
    auto stack = location.substr(prefix.size());
    require(stack.find("_microsoft-windows-servicingstack_31bf3856ad364e35_" + version + "_") != S::npos &&
                stack.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.-_") == S::npos,
            "unexpected servicing stack location: " + stack);
    return wcp_manifest_dictionary(disk.read("/Windows/WinSxS/" + stack + "/wcp.dll", 32U << 20));
}
// The packages an image already stages (CurrentState 0x40): each .mum and .cat
// in servicing\Packages (or its MumX container), the component manifests in
// WinSxS\Manifests and every file whole in its component's WinSxS folder. As
// with a package cabinet, the catalogs and the owning manifests' digests
// verify the members, not where they are read from.
class StagedContents final : public PackageMetadata {
    ServicingDisk &disk;
    mutable std::optional<std::map<S, S>> manifests; // lowercase store name to its spelling
    mutable std::set<S> used;                        // members read, for names()
    // Component files, read on the calling thread before the restore pipeline
    // hands them to its workers: the NTFS layer is not reentrant.
    mutable std::map<S, std::vector<uint8_t>> files;
    // resolve_payload reads the manifests of a package from several threads.
    mutable std::mutex reading;
    static bool plain(const S &s) {
        return !s.empty() && s.size() <= 255 && s != "." && s != ".." &&
               s.find_first_of("/\\:*?\"<>|") == S::npos;
    }
    const std::map<S, S> &store() const {
        if (!manifests) {
            manifests.emplace();
            for (auto &n : disk.list_files("/Windows/WinSxS/Manifests"))
                manifests->emplace(lowercase(n), n);
        }
        return *manifests;
    }
    S path(const S &name) const {
        auto slash = name.find('/');
        if (slash != S::npos) {
            require(name.find('/', slash + 1) == S::npos && plain(name.substr(0, slash)) &&
                        plain(name.substr(slash + 1)),
                    "invalid staged component member: " + name);
            return "/Windows/WinSxS/" + name;
        }
        require(plain(name), "invalid staged package member: " + name);
        auto key = lowercase(name);
        if (key.ends_with(".mum") || key.ends_with(".cat"))
            return "/Windows/servicing/Packages/" + name;
        if (key.ends_with(".manifest"))
            return "/Windows/WinSxS/Manifests/" + name;
        return {};
    }

  public:
    explicit StagedContents(ServicingDisk &d) : disk(d) {}
    void prefetch_members(const std::vector<std::string> &members) const override {
        for (const auto &name : members) {
            if (name.find('/') == S::npos || files.contains(name))
                continue;
            auto data = disk.read(path(name), 256U << 20);
            // A staged component keeps its files compressed in the store.
            if (psfx::is_dcs(data))
                data = psfx::unpack_dcs(data);
            files.emplace(name, std::move(data));
        }
    }
    std::string exact_manifest(const std::string &prefix) const override {
        auto key = lowercase(prefix);
        S match;
        const auto &m = store();
        for (auto it = m.lower_bound(key); it != m.end() && it->first.starts_with(key); ++it) {
            if (it->first.size() != key.size() + 16 + 9 || !it->first.ends_with(".manifest"))
                continue;
            require(match.empty(), "ambiguous component store identity");
            match = it->second.substr(0, it->second.size() - 9);
        }
        return match;
    }
    bool contains(const std::string &name) const override {
        auto key = lowercase(name);
        if (key.ends_with(".manifest") && name.find('/') == S::npos)
            return plain(name) && store().contains(key);
        auto p = path(name);
        if (p.empty())
            return false;
        try {
            (void)disk.read(p, 256U << 20);
            return true;
        } catch (const std::runtime_error &) {
            return (key.ends_with(".mum") || key.ends_with(".cat")) && !disk.container_metadata(name).empty();
        }
    }
    std::vector<uint8_t> read(const std::string &name, size_t limit) const override {
        if (name.find('/') != S::npos) {
            auto it = files.find(name);
            require(it != files.end() && it->second.size() <= limit, "store file was not prefetched: " + name);
            return it->second;
        }
        auto p = path(name);
        require(!p.empty(), "unknown staged member: " + name);
        std::lock_guard lock(reading);
        auto key = lowercase(name);
        std::vector<uint8_t> data;
        try {
            data = disk.read(p, std::min(limit, size_t(256U << 20)));
        } catch (const std::runtime_error &) {
            if (!key.ends_with(".mum") && !key.ends_with(".cat"))
                throw;
            data = disk.container_metadata(name);
            require(!data.empty() && data.size() <= limit, "missing staged package member: " + name);
        }
        used.insert(name);
        return data;
    }
    // Only the members this installation has read: the store holds every
    // other component and package too, which this package does not carry.
    std::vector<std::string> names(const std::string &suffix) const override {
        auto wanted = lowercase(suffix);
        std::vector<S> out;
        for (const auto &n : used)
            if (lowercase(n).ends_with(wanted))
                out.push_back(n);
        return out;
    }
};
// The staged packages an optional feature brings in: an installed package's
// update that detects the feature (<detectUpdate><parent name="TelnetClient"/>)
// names its content package by a hidden edge, which the image keeps staged
// (0x40) with that owner's mark 0x30040 until the feature is selected.
// With installed, the content an enabled feature installed (0x70, mark 0x30070).
std::vector<std::pair<S, S>> feature_content(ServicingDisk &disk, const S &feature, bool installed = false) {
    HiveEdit software(disk.hive("SOFTWARE"));
    const S root = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";
    auto dword = [&](const S &key, const S &name) -> std::optional<uint32_t> {
        auto v = software.read(key, name);
        if (!v || v->type != 4 || v->bytes.size() != 4)
            return std::nullopt;
        return uint32_t(v->bytes[0]) | uint32_t(v->bytes[1]) << 8 | uint32_t(v->bytes[2]) << 16 |
               uint32_t(v->bytes[3]) << 24;
    };
    std::map<S, std::set<S>> staged_by_owner; // installed owner to its staged children (lowercase)
    for (const auto &package : software.children(root)) {
        const S key = root + "\\" + package;
        if (dword(key, "CurrentState") != (installed ? 0x70U : 0x40U) || !software.has_key(key + "\\Owners"))
            continue;
        for (const auto &owner : software.values(key + "\\Owners")) {
            auto state = dword(root + "\\" + owner, "CurrentState");
            // After a Disable-Feature the FOD owner is itself staged and owns
            // itself (0x20040); enabling installs it with its content.
            const bool self_owned = !installed && state == 0x40U &&
                                    dword(root + "\\" + owner + "\\Owners", owner) == 0x20040U;
            if ((state == 0x70U || state == 0x80U || self_owned) &&
                dword(key + "\\Owners", owner) == (installed ? 0x30070U : 0x30040U))
                staged_by_owner[owner].insert(lowercase(package));
        }
    }
    auto text = [](xmlNode *n, const char *name) {
        S s;
        if (auto v = xmlGetProp(n, BAD_CAST name)) {
            s = reinterpret_cast<const char *>(v);
            xmlFree(v);
        }
        return s;
    };
    auto kids = [](xmlNode *n, const char *name) {
        std::vector<xmlNode *> out;
        for (auto c = n ? xmlFirstElementChild(n) : nullptr; c; c = xmlNextElementSibling(c))
            if (xmlStrEqual(c->name, BAD_CAST name))
                out.push_back(c);
        return out;
    };
    // An update detecting the feature can itself be detected: a language
    // FOD's TelnetClient-Content follows the neutral FOD's update of that name.
    struct Edge {
        S owner, update, detects, child;
    };
    std::vector<Edge> edges;
    for (const auto &[owner, staged] : staged_by_owner) {
        auto mum = disk.package_mum(owner);
        std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
            xmlReadMemory(reinterpret_cast<const char *>(mum.data()), int(mum.size()), nullptr, nullptr,
                          XML_PARSE_NONET | XML_PARSE_NOBLANKS),
            xmlFreeDoc);
        require(bool(doc), "unreadable package manifest: " + owner);
        for (auto pkg : kids(xmlDocGetRootElement(doc.get()), "package"))
            for (auto update : kids(pkg, "update")) {
                S detects;
                for (auto applicable : kids(update, "applicable"))
                    for (auto detect : kids(applicable, "detectUpdate"))
                        for (auto parent : kids(detect, "parent"))
                            if (detects.empty())
                                detects = lowercase(text(parent, "name"));
                if (detects.empty())
                    continue;
                for (auto edge : kids(update, "package")) {
                    auto ids = kids(edge, "assemblyIdentity");
                    require(text(edge, "integrate") == "hidden" && ids.size() == 1,
                            "unsupported feature content edge in " + owner);
                    auto lang = text(ids[0], "language");
                    S child = text(ids[0], "name") + "~" + text(ids[0], "publicKeyToken") + "~" +
                              text(ids[0], "processorArchitecture") + "~" + (lang == "neutral" ? "" : lang) +
                              "~" + text(ids[0], "version");
                    // Content another owner already installed, or one this
                    // owner does not stage, is not this feature's to install.
                    if (staged.contains(lowercase(child)))
                        edges.push_back({owner, lowercase(text(update, "name")), detects, child});
                }
            }
    }
    std::set<S> wanted{lowercase(feature)};
    std::vector<bool> taken(edges.size());
    std::vector<std::pair<S, S>> out;
    for (bool grew = true; grew;) {
        grew = false;
        for (size_t i = 0; i < edges.size(); ++i)
            if (!taken[i] && wanted.contains(edges[i].detects)) {
                taken[i] = true;
                out.emplace_back(edges[i].owner, edges[i].child);
                grew |= wanted.insert(edges[i].update).second;
            }
    }
    // Of FOD owners a Disable-Feature left staged, only the newest of each
    // family is installed again with its content; an older one stays staged
    // (TFTP-Client-FOD 1742 and its Opt-Package 26100.1) unless it owns the
    // same content (zh-CN 1742), which then supersedes it.
    auto version = [](const S &package) {
        std::array<unsigned, 4> v{};
        auto cut = package.rfind('~');
        if (cut != S::npos)
            sscanf(package.c_str() + cut + 1, "%u.%u.%u.%u", &v[0], &v[1], &v[2], &v[3]);
        return v;
    };
    auto family = [](const S &package) { return lowercase(package.substr(0, package.rfind('~'))); };
    std::map<S, S> newest; // family of staged owners -> newest
    for (const auto &[owner, child] : out)
        if (dword(root + "\\" + owner, "CurrentState") == 0x40U) {
            auto &n = newest[family(owner)];
            if (n.empty() || version(owner) > version(n))
                n = owner;
        }
    std::set<S> newest_children;
    for (const auto &[owner, child] : out)
        if (auto it = newest.find(family(owner)); it != newest.end() && it->second == owner)
            newest_children.insert(lowercase(child));
    std::erase_if(out, [&](const std::pair<S, S> &e) {
        auto it = newest.find(family(e.first));
        return it != newest.end() && it->second != e.first && !newest_children.contains(lowercase(e.second));
    });
    return out;
}
// DISM /Enable-Feature /FeatureName for a feature whose content the image
// stages: the declaring package's update is selected (Updates\<feature> 1,
// Notifications\OptionalFeatures\<feature>), and each staged content package
// is installed from the image's own store by the engine that installs
// cumulative updates (projection, CSI registry, winners, deployments), its
// owner's mark following it to 0x30070.
J image_enable_feature(const std::vector<S> &a) {
    require(a.size() == 3 && !a[2].empty() && a[2].size() <= 256,
            "usage: wintool image enable-feature DISK FEATURE");
    J out;
    auto enable = [&](ServicingDisk &disk) {
        auto features = offline_features(disk);
        auto it = features.find(lowercase(a[2]));
        require(it != features.end(), "feature not found: " + a[2]);
        const auto &f = it->second;
        require(f.value <= 255, "not an optional feature: " + f.name);
        require(f.state == "Disabled", "feature is " + f.state + ": " + f.name);
        auto content = feature_content(disk, f.name);
        require(!content.empty(), "feature content is not staged in the image: " + f.name);
        LcuSource source(std::make_unique<StagedContents>(disk), installed_manifest_dictionary(disk));
        source.staged_store = true;
        std::map<S, S> prior;
        J installed(Json::arrayValue);
        std::set<S> applied; // a language package can have several FOD owners
        for (const auto &[owner, child] : content) {
            if (!applied.insert(lowercase(child)).second)
                continue;
            auto r = apply_package(source, child, disk, prior, [](const char *, uint64_t, uint64_t) {},
                                   CbsIntent::install);
            installed.append(std::move(r));
        }
        RegistryTransaction registry(disk);
        registry.select_feature(f.package, f.name, content);
        (void)registry.finish_fusion();
        J result;
        result["feature"] = f.name;
        result["package"] = f.package;
        result["content"] = std::move(installed);
        result["registry"] = registry.commit();
        result["migration_manifests"] = Json::UInt64(disk.add_migration_manifests(source.migration_manifests));
        disk.flush_catalogs();
        return result;
    };
    uint64_t trial_bytes = 0;
    {
        Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk trial(disk.n);
        (void)enable(trial);
        trial_bytes = trial.changed_bytes();
    }
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    out = enable(image);
    raw->sync();
    out["trial_changed_bytes"] = Json::UInt64(trial_bytes);
    return out;
}
// What image servicing cannot yet take back from a live component: only
// projected files, Winners and installed marks are removed.
// `superseded`: the component goes because an update supersedes its last package. DISM
// then leaves its sources in WBEM\CIMOM "Autorecover MOFs" (cli.mof and cliegaliases.mof
// of the WMIC base component, KB5143899 on x64 26200.8037), and its InboxApplications
// entry goes with its registry keys (Microsoft.MicrosoftEdgeDevToolsClient there).
static S uninstall_blocker(const CbsComponent &c, bool superseded = false) {
    if (!c.registry_policies.empty() || !c.profile_actions.empty())
        return "registry policies or profiles";
    // A svchost group membership goes with its own service.
    for (const auto &g : c.service_groups)
        if (std::none_of(c.services.begin(), c.services.end(),
                         [&](const auto &s) { return lowercase(s.name) == lowercase(g.service); }))
            return "service group " + g.group;
    for (const auto &s : c.services)
        // Triggers live below the service key and go with it (SgrmBroker).
        if ((!superseded && !s.triggers.empty()) || s.inherited_driver || !s.alias.empty() ||
            !s.group_sibling.empty())
            return "service " + s.name;
    if (!c.performance.empty())
        return "performance providers";
    if (!c.transports.empty() || !c.namespace_services.empty() || c.winsock_application || !c.network_protocols.empty() ||
        !c.network_filters.empty())
        return "network registrations";
    if (c.wcm || c.opaque_wcm || (!superseded && (!c.mof_entries.empty() || !c.registered_mofs.empty())))
        return "WCM or WMI";
    if (superseded && !c.unmodelled_services.empty())
        return "service " + *c.unmodelled_services.begin();
    if (!c.firewall.rules.empty() || !c.firewall.authenticated_execute_url.empty())
        return "firewall";
    if (!c.driver_inf.empty() || c.assembly.type == "dualModeDriver" || c.device_install || c.boot_recovery ||
        !c.efi_transports.empty())
        return "driver or boot";
    if (!c.sysprep_hooks.empty() || c.sysprep_registry || !c.setup_exports.empty() ||
        (c.appx_inbox && !superseded))
        return "sysprep or setup";
    // Uninstall reads publishers back from the manifest and removes native
    // tasks from TaskCache itself.
    for (const auto &action : c.other_actions)
        if (action != "event provider registration" && action != "retained task needs a native owner")
            return "advanced installer " + action;
    if (c.mui_cache || !c.classic_counter_inis.empty() || c.data_migration ||
        !c.deferred_directories.empty() || c.time_zone_update || !c.timezone_resources.empty())
        return "advanced installer";
    for (const auto &[_, f] : c.files)
        if (f.mutable_system_data || f.inf_file || f.nested_print_file || f.lodctr_dat)
            return "file " + f.name;
    return {};
}
// The live names a component's files have: (member of the store, path).
static std::vector<std::pair<S, S>> component_projections(const ServicingDisk &disk, const CbsComponent &c) {
    std::vector<std::pair<S, S>> out;
    for (const auto &[name, file] : c.files) {
        std::set<S> seen;
        std::vector<S> targets;
        // A folder in the name (AIX\AppxBlockMap.xml) is one of the store, not of the
        // live path.
        if (!file.destination.empty())
            targets.push_back(disk.destination(file.destination, c.assembly.arch) + "/" +
                              (file.live_name.empty() ? file.name.substr(file.name.find_last_of("/\\") + 1)
                                                      : file.live_name));
        for (const auto &link : file.links)
            targets.push_back(disk.destination(link, c.assembly.arch));
        for (auto &target : targets) {
            if (!seen.insert(lowercase(target)).second)
                continue;
            auto slash = target.rfind('/');
            require(slash != S::npos && slash > 0 && slash + 1 < target.size(), "invalid component projection");
            out.emplace_back(file.name, std::move(target));
        }
    }
    return out;
}
// What an update leaves behind when it supersedes packages, as DISM does it: their
// installed marks go, and with them every component no installed package holds any more
// (superseded_content()). A component that cannot be uninstalled stays installed, and
// the receipt says so.
struct SupersededPlan {
    J report;
    SupersededContent content;
    std::vector<CbsComponent> leaving;
    std::vector<std::vector<std::pair<S, S>>> projections; // of each of them
    std::set<S> going;
    // Live paths, and references of files, that other live components declare.
    std::set<S> taken, unclear;
};
// Writes nothing: if this fails, the image is as it was.
static SupersededPlan plan_superseded_content(ServicingDisk &disk, RegistryTransaction &registry,
                                              std::span<const uint8_t> dictionary) {
    SupersededPlan plan;
    auto &[result, content, leaving, projections, going, taken, unclear] = plan;
    StagedContents meta(disk);
    std::map<S, CbsComponent> parsed;
    std::set<S> drivers; // INFs of the drivers that stay
    content = registry.superseded_content(dictionary, [&](const SupersededContent::Component &c) -> S {
        const auto name = lowercase(c.assembly.name);
        for (const S suffix : {".resources", "-languagepack"})
            if (name.ends_with(suffix) && drivers.contains(name.substr(0, name.size() - suffix.size())))
                return "its driver stays";
        auto it = parsed.find(c.store_name);
        if (it == parsed.end())
            try {
                it = parsed.emplace(c.store_name, read_component(meta, dictionary, c.store_name)).first;
            } catch (const std::runtime_error &e) {
                return S("its manifest is not modelled: ") + e.what();
            }
        auto why = uninstall_blocker(it->second, true);
        if (!why.empty() && name.starts_with("dual_"))
            drivers.insert(name.substr(5));
        return why;
    });
    size_t marks = 0;
    for (const auto &[_, names] : content.marks)
        marks += names.size();
    result["deployment_owners_added"] = Json::UInt64(content.owners.size());
    result["installed_marks"] = Json::UInt64(marks);
    result["retired_versions"] = Json::UInt64(content.retired.size());
    result["uninstalled"] = J(Json::arrayValue);
    for (const auto &c : content.uninstalled) {
        result["uninstalled"].append(c.store_name);
        going.insert(c.store_name);
        leaving.push_back(std::move(parsed.at(c.store_name)));
    }
    parsed.clear();
    result["kept"] = J(Json::arrayValue);
    for (const auto &[name, why] : content.kept) {
        J item;
        item["component"] = name;
        item["reason"] = why;
        result["kept"].append(std::move(item));
    }
    // A path another live component declares as well (a file that moved to a new
    // component) is that component's now.
    std::set<S> references;
    for (const auto &c : leaving)
        for (const auto &[member, target] : projections.emplace_back(component_projections(disk, c))) {
            references.insert(csi_file_reference(member));
            references.insert(csi_file_reference(target.substr(target.rfind('/') + 1)));
        }
    std::map<S, std::set<S>> owners; // live component -> the references it shares
    for (const auto &[reference, names] : registry.live_file_owners(content, references))
        for (const auto &name : names)
            owners[name].insert(reference);
    for (const auto &[name, shared] : owners)
        try {
            for (const auto &[_, target] : component_projections(disk, read_component(meta, dictionary, name)))
                taken.insert(lowercase(target));
        } catch (const std::runtime_error &) { // its manifest is not modelled
            unclear.insert(shared.begin(), shared.end());
        }
    registry.spare_live_declarations(leaving, dictionary, content);
    return plan;
}
static J carry_out(SupersededPlan plan, ServicingDisk &disk, RegistryTransaction &registry,
                   std::span<const uint8_t> dictionary, std::vector<S> &migration) {
    auto &[result, content, leaving, projections, going, taken, unclear] = plan;
    result["winners"] = Json::UInt64(registry.retire_superseded_content(content));
    size_t files = 0, foreign = 0, registry_keys = 0, declarations = 0;
    for (size_t i = 0; i < leaving.size(); ++i) {
        const auto &c = leaving[i];
        for (const auto &[member, target] : projections[i]) {
            const auto slash = target.rfind('/');
            if (taken.contains(lowercase(target)) ||
                unclear.contains(csi_file_reference(target.substr(slash + 1)))) {
                ++foreign;
                continue;
            }
            try {
                disk.remove_projection(c.identity, member, target.substr(0, slash), target.substr(slash + 1));
                ++files;
            } catch (const std::system_error &e) {
                // Another file has taken the name: not this component's any more.
                if (e.code().value() != EEXIST)
                    throw;
                ++foreign;
            }
        }
        registry_keys += registry.uninstall_registry(c, dictionary, going);
        declarations += registry.uninstall_declarations(c, dictionary);
        if (c.migration_manifest)
            migration.push_back(c.identity + ".manifest");
    }
    result["files"] = Json::UInt64(files);
    result["files_of_others"] = Json::UInt64(foreign);
    result["registry_keys_removed"] = Json::UInt64(registry_keys);
    result["registrations_removed"] = Json::UInt64(declarations);
    return result;
}
// The image works with the old components installed, so an update whose cleanup cannot be
// planned goes on without it, with a warning in the receipt. Once writing has begun a
// failure is one of the update.
static J retire_superseded_content(ServicingDisk &disk, RegistryTransaction &registry,
                                   std::span<const uint8_t> dictionary, std::vector<S> &migration) {
    std::optional<SupersededPlan> plan;
    try {
        plan = plan_superseded_content(disk, registry, dictionary);
    } catch (const std::bad_alloc &) {
        throw;
    } catch (const std::exception &e) {
        J skipped;
        skipped["warning"] = S("superseded components stay installed: ") + e.what();
        return skipped;
    }
    wt_spill::trim_heap_deep();
    auto out = carry_out(std::move(*plan), disk, registry, dictionary, migration);
    plan.reset();
    wt_spill::trim_heap_deep();
    return out;
}
// The same for an image an older wintool serviced, before it first boots. Such an image
// kept the components of superseded packages installed, and packages without an owner.
J image_retire_superseded(const std::vector<S> &a) {
    require(a.size() == 2 || (a.size() == 3 && a[2] == "--check"),
            "usage: wintool image retire-superseded DISK [--check]");
    const bool check = a.size() == 3;
    auto retire = [&](ServicingDisk &disk) {
        HiveCache hive_cache;
        disk.use_hive_cache(&hive_cache);
        struct DetachHives {
            ServicingDisk &d;
            ~DetachHives() { d.use_hive_cache(nullptr); }
        } detach_hives{disk};
        const auto dictionary = installed_manifest_dictionary(disk);
        RegistryTransaction registry(disk);
        std::vector<S> migration;
        const auto packages = registry.supersede_installed_packages();
        auto plan = plan_superseded_content(disk, registry, dictionary);
        J result = check ? plan.report : carry_out(std::move(plan), disk, registry, dictionary, migration);
        result["superseded_packages"] = packages;
        if (check)
            return result;
        result["registry"] = registry.commit();
        disk.flush_hives();
        result["migration_manifests"] = Json::UInt64(disk.remove_migration_manifests(migration));
        return result;
    };
    J out;
    uint64_t trial_bytes = 0;
    {
        Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk trial(disk.n);
        out = retire(trial);
        trial_bytes = trial.changed_bytes();
    }
    if (check)
        return out;
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    out = retire(image);
    raw->sync();
    out["trial_changed_bytes"] = Json::UInt64(trial_bytes);
    return out;
}
// DISM /Disable-Feature for a feature whose content packages are installed:
// their live components are uninstalled (projections, Winners, installed
// marks, migration list), the packages go back to staged, and the declaring
// package deselects the feature. The store keeps the expanded files.
// Uninstall the live components of installed packages (disable-feature, and
// remove-capability before its purge): their installed marks go, and every
// component no other installed deployment still owns loses its projected
// files, winner, registry keys and declarations.
static J uninstall_live_payloads(ServicingDisk &disk, RegistryTransaction &registry,
                                 std::span<const uint8_t> dictionary,
                                 const std::vector<std::pair<S, CbsPayload>> &payloads, std::vector<S> &migration) {
    // CSI counts a component's owners: the deployments holding it (c!
    // marks). Once these packages' installed marks are gone, a component
    // another installed deployment still owns stays as it is
    // (EnterpriseClientSync-Host-Adm 26100.1, also under an 8036
    // deployment: DISM keeps its Winners and PolicyDefinitions files).
    size_t marks = 0;
    for (const auto &[child, payload] : payloads)
        marks += registry.retire_installed_marks(payload, child);
    std::set<S> going;
    for (const auto &[child, payload] : payloads)
        for (const auto &c : payload.components)
            if (payload.live_components.contains(c.identity) && !registry.installed_owner(c.identity))
                going.insert(c.identity);
    size_t registry_keys = 0, declarations = 0, kept = 0;
    std::set<S> retired;
    J removed(Json::arrayValue);
    for (const auto &[child, payload] : payloads) {
        J p;
        p["package"] = child;
        size_t files = 0, components = 0;
        for (const auto &c : payload.components) {
            if (!payload.live_components.contains(c.identity))
                continue;
            if (!going.contains(c.identity)) {
                ++kept;
                continue;
            }
            if (!retired.insert(c.identity).second)
                continue;
            auto why = uninstall_blocker(c);
            require(why.empty(), "cannot uninstall " + c.identity + " yet: " + why);
            ++components;
            for (const auto &[member, target] : component_projections(disk, c)) {
                const auto slash = target.rfind('/');
                disk.remove_projection(c.identity, member, target.substr(0, slash), target.substr(slash + 1));
                ++files;
            }
            registry.retire_winner(c.assembly);
            // The native parser does not model every key; the manifest is read back.
            registry_keys += registry.uninstall_registry(c, dictionary, going);
            declarations += registry.uninstall_declarations(c, dictionary);
            if (c.migration_manifest)
                migration.push_back(c.identity + ".manifest");
        }
        for (const auto &d : payload.deployment_roots)
            if (d.live && retired.insert(d.assembly.store_name()).second)
                registry.retire_winner(d.assembly);
        p["components"] = Json::UInt64(components);
        p["files"] = Json::UInt64(files);
        removed.append(std::move(p));
    }
    J result;
    result["content"] = std::move(removed);
    result["registry_keys_removed"] = Json::UInt64(registry_keys);
    result["installed_marks"] = Json::UInt64(marks);
    result["kept_components"] = Json::UInt64(kept);
    result["registrations_removed"] = Json::UInt64(declarations);
    return result;
}
J image_disable_feature(const std::vector<S> &a) {
    require(a.size() == 3 && !a[2].empty() && a[2].size() <= 256,
            "usage: wintool image disable-feature DISK FEATURE");
    auto disable = [&](ServicingDisk &disk) {
        auto features = offline_features(disk);
        auto it = features.find(lowercase(a[2]));
        require(it != features.end(), "feature not found: " + a[2]);
        const auto &f = it->second;
        require(f.value <= 255, "not an optional feature: " + f.name);
        require(f.state == "Enabled", "feature is " + f.state + ": " + f.name);
        auto content = feature_content(disk, f.name, true);
        require(!content.empty(), "feature content is not installed in the image: " + f.name);
        // The hives stay in memory for the whole uninstall; the cache also
        // holds the index of registry keys the store's manifests declare.
        HiveCache hive_cache;
        disk.use_hive_cache(&hive_cache);
        struct DetachHives {
            ServicingDisk &d;
            ~DetachHives() { d.use_hive_cache(nullptr); }
        } detach_hives{disk};
        StagedContents meta(disk);
        const auto dictionary = installed_manifest_dictionary(disk);
        RegistryTransaction registry(disk);
        std::vector<S> migration;
        std::vector<std::pair<S, CbsPayload>> payloads;
        for (const auto &[owner, child] : content)
            payloads.emplace_back(child, resolve_payload(meta, dictionary, child, false));
        J result = uninstall_live_payloads(disk, registry, dictionary, payloads, migration);
        registry.deselect_feature(f.package, f.name, content);
        result["feature"] = f.name;
        result["package"] = f.package;
        result["registry"] = registry.commit();
        disk.flush_hives();
        result["migration_manifests"] = Json::UInt64(disk.remove_migration_manifests(migration));
        return result;
    };
    uint64_t trial_bytes = 0;
    {
        Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk trial(disk.n);
        (void)disable(trial);
        trial_bytes = trial.changed_bytes();
    }
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    J out = disable(image);
    raw->sync();
    out["trial_changed_bytes"] = Json::UInt64(trial_bytes);
    return out;
}
// A package older than the installed OS build (an FOD at 26100.1 on 26100.8037)
// is brought up to date by the next cumulative update: DISM sets LCUReoffer and
// the OS product's ReofferUpdate so Windows Update offers that update again.
static bool request_lcu_reoffer(ServicingDisk &disk, const S &package) {
    auto revision = [](const S &v) {
        std::array<unsigned long, 4> n{};
        size_t pos = 0;
        for (auto &x : n) {
            auto dot = v.find('.', pos);
            x = std::strtoul(v.substr(pos, dot - pos).c_str(), nullptr, 10);
            if (dot == S::npos)
                break;
            pos = dot + 1;
        }
        return n;
    };
    const auto before = disk.hive("SOFTWARE");
    HiveEdit software(before);
    const S targeting = "Microsoft\\Windows NT\\CurrentVersion\\Update\\TargetingInfo\\Installed";
    S product;
    if (software.has_key(targeting))
        for (const auto &p : software.children(targeting))
            if (auto primary = software.read(targeting + "\\" + p, "PrimaryOSProduct");
                primary && primary->type == 1 && reg_text(*primary) == "1")
                product = targeting + "\\" + p;
    if (product.empty())
        return false;
    auto os = software.read(product, "Version");
    if (!os || os->type != 1)
        return false;
    const auto pv = revision(package.substr(package.rfind('~') + 1)), ov = revision(reg_text(*os));
    // Same major.minor and an older revision (the build may differ: 26100 FODs
    // serve 26200, whose packages keep 26100 versions).
    if (pv[0] != ov[0] || pv[1] != ov[1] || pv[3] >= ov[3])
        return false;
    const S cbs = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing";
    software.set(cbs, "LCUReoffer", reg_dword(1));
    software.set(product, "ReofferUpdate", reg_string("1"));
    disk.replace_hive("SOFTWARE", before, software.finish());
    return true;
}
static bool language_pack(PackageMetadata &contents, const S &root) {
    auto mum = contents.read(root + ".mum", 32U << 20);
    static const S tag = "releaseType=\"Language Pack\"";
    return std::search(mum.begin(), mum.end(), tag.begin(), tag.end()) != mum.end();
}
// DISM /Add-Package of a language pack (Microsoft-Windows-Client-LanguagePack-
// Package): each package it names, but for those of neutral packages the image
// lacks, is installed or staged as its own parents decide, the way the
// cumulative update engine executes a planned transaction; the pack then owns
// them as hidden children (0x30070, staged ones included) and is visible itself.
static J install_language_pack(std::unique_ptr<PackageCabinet> contents, const S &root, ServicingDisk &disk,
                               UupProgress progress) {
    progress("resolve_cbs_transaction", 0, 0);
    CbsPackages installed;
    CbsFeatures features;
    CbsOwners owners;
    auto id = read_cbs_identity([&](const S &p) { return disk.read(p, 256U << 20); }, "", &installed, &features,
                                &owners);
    require(!id["reboot_pending"].asBool() && !id["packages_pending"].asBool(), "unfinished CBS transaction");
    const S arch = id["architecture"].asString();
    require(lowercase(root).find("~" + arch + "~") != S::npos, "language pack architecture mismatch");
    auto *meta = contents.get();
    LcuSource source(std::move(contents), installed_manifest_dictionary(disk));
    source.superseded_components = true;
    CbsPackages required;
    CbsExecution execution;
    auto plan = select_language_pack(*meta, installed, root, features, owners,
                                     [&](const S &p) { return disk.read(p, 256U << 20); },
                                     lowercase(id["edition"].asString()), &required, &execution);
    auto &graph = plan["payload_graph"];
    if (auto rules = graph["unresolved_rules"].getMemberNames(); !rules.empty())
        throw std::runtime_error("unresolved language pack condition: CBS rule " + rules.front() + " for " +
                                 graph["unresolved_rules"][rules.front()]["example"].asString());
    require(!execution.order.empty(), "language pack applies to nothing in this image");
    for (const auto &[name, wanted] : required) {
        if (execution.packages.contains(name))
            continue;
        auto mum = disk.package_mum(name);
        auto cat = disk.read("/Windows/servicing/Packages/" + name + ".cat", 64U << 20);
        (void)verify_cbs_package_metadata(name, mum, cat);
    }
    source.index_payloads();
    HiveCache hive_cache;
    hive_cache.live_edits = true;
    disk.use_hive_cache(&hive_cache);
    struct DetachHives {
        ServicingDisk &d;
        ~DetachHives() { d.use_hive_cache(nullptr); }
    } detach_hives{disk};
    std::map<S, S> prior;
    J backups(Json::arrayValue);
    struct DeferMofs {
        DeferMofs() { RegistryTransaction::defer_new_mofs(true); }
        ~DeferMofs() { RegistryTransaction::defer_new_mofs(false); }
    } defer_mofs;
    PayloadProgressTracker byte_progress(
        "install_package_content", execution.order.size(), 0,
        [&](const J &ev) { emit_progress_json(ev, progress); });
    byte_progress.emit_start();
    size_t done_count = 0;
    for (const auto &name : execution.order) {
        auto r = execute_selected(source, name, execution.packages.at(name), disk, prior,
                                  nullptr, arch, &byte_progress);
        for (const auto &b : r["recovery_backups"])
            backups.append(b);
        trim_heap();
        byte_progress.finish_item(++done_count, name);
    }
    std::vector<S> children;
    for (const char *bucket : {"installed_parent_children", "staged_parent_children", "other_parent_children"})
        for (const auto &c : plan[bucket])
            if (execution.packages.contains(c.asString()))
                children.push_back(c.asString());
    auto mum = meta->read(root + ".mum", 32U << 20), cat = meta->catalog(root);
    S name = root;
    // Its capability (Language.UI.Client~~~ja-JP~) and Foundation parent
    // (PackageDetect, 2) are indexed, as in DISM's.
    auto capability = package_indexes(mum, nullptr, &name);
    require(lowercase(name) == lowercase(root), "package MUM identity mismatch");
    bool self = verify_cbs_package_metadata(name, mum, cat);
    disk.metadata("/Windows/servicing/Packages", name + ".mum", mum);
    disk.package_catalog(name, cat);
    J out;
    {
        RegistryTransaction reg(disk);
        reg.compile_deferred_mofs();
        reg.register_installed_container(name, self, children, 3, true, true);
        reg.register_package_indexes(name, capability);
        std::vector<S> packages;
        for (const auto &[n, action] : execution.packages)
            packages.push_back(n);
        reg.register_language_pack(name, packages);
        (void)reg.finish_fusion();
        out["registry"] = reg.commit();
    }
    source.metadata.finish_preload();
    psfx::clear_dcs_cache();
    clear_catalog_cache();
    wt_spill::trim_heap_deep();
    progress("flush_registry", 0, 0);
    disk.flush_hives_and_clear(true);
    disk.flush_retained_mofs();
    if (!disk.fast_build())
        disk.flush_catalogs();
    J states(Json::objectValue);
    for (const auto &[n, action] : execution.packages)
        states[std::to_string(action.state)] = states.get(std::to_string(action.state), 0).asUInt() + 1;
    out["package_states"] = states;
    out["children"] = Json::UInt64(children.size());
    out["recovery_backups"] = std::move(backups);
    out["scope"] = "cbs_language_pack_install";
    out["migration_manifests"] = Json::UInt64(disk.add_migration_manifests(source.migration_manifests));
    return out;
}
// DISM /Add-Package of a .NET Framework cumulative update
// (Package_for_DotNetRollup_481, e.g. KB5137299): the packages it names whose
// parents the image has, each update installed or staged by whether the image
// has the component it updates; an older rollup and its packages are superseded.
static J install_dotnet_rollup(std::unique_ptr<PackageCabinet> contents, const S &root, ServicingDisk &disk,
                               UupProgress progress) {
    progress("resolve_cbs_transaction", 0, 0);
    CbsPackages installed;
    auto id = read_cbs_identity([&](const S &p) { return disk.read(p, 256U << 20); }, "", &installed);
    require(!id["reboot_pending"].asBool() && !id["packages_pending"].asBool(), "unfinished CBS transaction");
    const S arch = id["architecture"].asString();
    require(lowercase(root).find("~" + arch + "~") != S::npos, ".NET update architecture mismatch");
    auto *meta = contents.get();
    LcuSource source(std::move(contents), installed_manifest_dictionary(disk));
    CbsExecution execution;
    J out;
    {
        HiveEdit software(disk.hive("SOFTWARE"));
        const S winners = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\";
        out["plan"] = select_dotnet_rollup(
            *meta, installed, root, arch,
            [&](const CsiIdentity &c) {
                auto key = winners + c.family_name();
                if (lowercase(c.scope) != "nonsxs") // side by side: one version per branch
                    key += "\\" + c.version.substr(0, c.version.find('.', c.version.find('.') + 1));
                return software.has_key(key);
            },
            execution);
    }
    source.index_payloads();
    HiveCache hive_cache;
    hive_cache.live_edits = true;
    disk.use_hive_cache(&hive_cache);
    struct DetachHives {
        ServicingDisk &d;
        ~DetachHives() { d.use_hive_cache(nullptr); }
    } detach_hives{disk};
    std::map<S, S> prior;
    J backups(Json::arrayValue);
    struct DeferMofs {
        DeferMofs() { RegistryTransaction::defer_new_mofs(true); }
        ~DeferMofs() { RegistryTransaction::defer_new_mofs(false); }
    } defer_mofs;
    PayloadProgressTracker byte_progress(
        "install_rollup_payloads", execution.order.size(), 0,
        [&](const J &ev) { emit_progress_json(ev, progress); });
    byte_progress.emit_start();
    size_t done_count = 0;
    for (const auto &name : execution.order) {
        try {
            auto r = execute_selected(source, name, execution.packages.at(name), disk, prior,
                                      nullptr, arch, &byte_progress);
            for (const auto &b : r["recovery_backups"])
                backups.append(b);
        } catch (const std::exception &e) {
            throw std::runtime_error(name + ": " + e.what());
        }
        trim_heap();
        byte_progress.finish_item(++done_count, name);
    }
    auto mum = meta->read(root + ".mum", 32U << 20), cat = meta->catalog(root);
    S name = root;
    const auto indexes = package_indexes(mum, nullptr, &name);
    require(lowercase(name) == lowercase(root), "package MUM identity mismatch");
    const bool self = verify_cbs_package_metadata(name, mum, cat);
    disk.metadata("/Windows/servicing/Packages", name + ".mum", mum);
    disk.package_catalog(name, cat);
    {
        RegistryTransaction reg(disk);
        reg.compile_deferred_mofs();
        reg.register_installed_container(name, self, execution.order, 3, true, true);
        reg.register_package_indexes(name, indexes);
        out["registry"] = reg.commit();
    }
    progress("cleanup_superseded", 0, 0);
    source.release_after_payloads();
    psfx::clear_dcs_cache();
    clear_catalog_cache();
    if (!disk.fast_build())
        disk.flush_catalogs(false);
    hive_cache.backup_flagged.reset();
    hive_cache.install_members.clear();
    disk.trim_live_hives(0);
    disk.release_live_hives();
    wt_spill::trim_heap_deep();
    {
        RegistryTransaction reg(disk);
        out["superseded_packages"] = reg.supersede_installed_packages();
        std::vector<S> migration;
        out["superseded_content"] = retire_superseded_content(disk, reg, source.dictionary, migration);
        (void)reg.finish_fusion();
        reg.store_changed();
        (void)reg.commit();
        (void)disk.remove_migration_manifests(migration);
    }
    hive_cache.declared_index.reset();
    hive_cache.backup_flagged.reset();
    hive_cache.install_members.clear();
    source.metadata.finish_preload();
    psfx::clear_dcs_cache();
    clear_catalog_cache();
    wt_spill::trim_heap_deep();
    progress("flush_registry", 0, 0);
    disk.flush_hives_and_clear(true);
    disk.flush_retained_mofs();
    if (!disk.fast_build())
        disk.flush_catalogs();
    out["children"] = Json::UInt64(execution.order.size());
    out["recovery_backups"] = std::move(backups);
    out["scope"] = "cbs_dotnet_rollup_install";
    out["migration_manifests"] = Json::UInt64(disk.add_migration_manifests(source.migration_manifests));
    return out;
}
// DISM /Add-Package /PackagePath:CAB for a complete CBS package cabinet (a UUP
// Feature on Demand such as OpenSSH-Server-Package~31bf3856ad364e35~arm64~~.cab):
// the package update.mum declares is installed with the closure the cabinet
// carries, by the engine that installs cumulative updates (component store,
// projection, CSI registry, services, firewall rules, catalogs). It is first
// installed on private changed sectors over the read-only disk, and written
// only if that completed.
namespace {
// A PSFX cumulative update MSU (<KB>.wim + .psf, a servicing stack cabinet,
// onepackage.AggregatedMetadata.cab) applied to an existing image: the step
// install_checkpoint takes comes from the MSU's own LCU and SSU CompDBs
// (rollup version edge, stack version, payload hashes), and the payloads are
// checked against those hashes first. The image may be anywhere on the
// rollup's edge (OSVersion <= image < TargetOSVersion, same build, or the
// 26200 enablement build of a 26100 rollup), unlike a UUP build that starts
// at the edge's exact OSVersion.
bool psfx_msu(int fd) {
    char magic[8]{}; // wimlib prints a complaint about anything else
    if (pread(fd, magic, sizeof magic, 0) != ssize_t(sizeof magic) || memcmp(magic, "MSWIM\0\0\0", 8))
        return false;
    try {
        return locate_msu(fd).psf.length != 0;
    } catch (const std::exception &) {
        return false;
    }
}
J install_psfx_msu(int fd, ServicingDisk &disk, UupProgress progress) {
    auto aggregate_range = msu_member(fd, "onepackage.AggregatedMetadata.cab");
    require(aggregate_range.length <= (8U << 20), "oversized aggregated metadata");
    Cabinet aggregate(fd, aggregate_range.offset, aggregate_range.length);
    auto compdb = [&](const S &prefix) -> std::pair<Doc, S> {
        S found;
        for (size_t i = 0; i < aggregate.count(); ++i) {
            const S n = aggregate.name(i);
            if (lowercase(n).starts_with(lowercase(prefix)) && lowercase(n).ends_with(".xml.cab")) {
                require(found.empty(), "ambiguous " + prefix + " in the MSU metadata");
                found = n;
            }
        }
        require(!found.empty(), "MSU metadata has no " + prefix);
        auto nested = aggregate.member(found, 4U << 20);
        Cabinet inner(nested);
        require(inner.count() == 1, "unexpected " + found);
        auto xml = inner.member(inner.name(0), 1U << 20);
        return {parse(S(xml.begin(), xml.end())), found.substr(prefix.size(), found.size() - prefix.size() - 8)};
    };
    auto [lcu_doc, kb] = compdb("LCUCompDB_");
    auto [ssu_doc, ssu_kb] = compdb("SSUCompDB_");
    auto lroot = xmlDocGetRootElement(lcu_doc.get()), sroot = xmlDocGetRootElement(ssu_doc.get());
    auto feature = child(child(lroot, "Features"), "Feature");
    require(named(lroot, "CompDB") && attr(lroot, "Type") == "BuildUpdate" && feature &&
                attr(feature, "Type") == "CumulativeUpdate" && attr(feature, "FeatureID") == "CumulativeUpdate_" + kb,
            "invalid cumulative update metadata");
    auto sfeature = child(child(sroot, "Features"), "Feature");
    require(named(sroot, "CompDB") && sfeature && attr(sfeature, "Type") == "ServicingStackUpdate",
            "invalid servicing stack metadata");
    const S from = attr(lroot, "OSVersion"), to = attr(lroot, "TargetOSVersion");
    const auto parts = locate_msu(fd);
    // Payload hashes from the CompDBs.
    std::map<S, std::pair<S, uint64_t>> payloads; // lowercase path -> sha256 hex, size
    auto collect = [&](xmlNode *r) {
        visit(child(r, "Packages"), "PayloadItem", [&](xmlNode *n) {
            payloads[lowercase(attr(n, "Path"))] = {sha256_b64(attr(n, "PayloadHash")), number(attr(n, "PayloadSize"))};
        });
    };
    collect(lroot);
    collect(sroot);
    const uint64_t verify_total = parts.metadata.length + parts.psf.length + parts.mumx.length + parts.stack.length;
    uint64_t verify_done = 0;
    auto last_verify_emit = std::chrono::steady_clock::time_point{};
    auto emit_verify = [&](bool force) {
        if (!g_uup_progress_json && !progress)
            return;
        const auto now = std::chrono::steady_clock::now();
        if (!force && last_verify_emit != std::chrono::steady_clock::time_point{} &&
            now - last_verify_emit < std::chrono::milliseconds(200))
            return;
        last_verify_emit = now;
        J ev(Json::objectValue);
        ev["phase"] = "verify_package";
        ev["done"] = Json::UInt64(verify_done);
        if (verify_total)
            ev["total"] = Json::UInt64(verify_total);
        emit_progress_json(ev, progress);
    };
    emit_verify(true);
    auto check = [&](const S &suffix, UpdateRange range) -> S {
        const S *hash = nullptr;
        for (const auto &[path, v] : payloads)
            if (path.ends_with(suffix)) {
                require(!hash, "ambiguous MSU payload *" + suffix);
                require(v.second == range.length, "MSU payload size differs from its CompDB: *" + suffix);
                hash = &v.first;
            }
        require(hash && !hash->empty(), "CompDB names no payload *" + suffix);
        Sha sha;
        std::vector<uint8_t> buf(8U << 20);
        for (uint64_t off = 0; off < range.length;) {
            const size_t n = size_t(std::min<uint64_t>(buf.size(), range.length - off));
            require(pread(fd, buf.data(), n, off_t(range.offset + off)) == ssize_t(n), "cannot read the MSU");
            sha.add(buf.data(), n);
            off += n;
            verify_done += n;
            emit_verify(false);
        }
        require(sha.finish() == *hash, "MSU payload does not match its CompDB: *" + suffix);
        return *hash;
    };
    check(".wim", parts.metadata);
    check(".psf", parts.psf);
    if (parts.mumx.length)
        check(".mumx.esd", parts.mumx);
    const S stack_sha = check(".cab", parts.stack);
    emit_verify(true);

    // The image: identity, edition, default UI language.
    CbsPackages installed;
    auto identity = read_cbs_identity([&](const S &p) { return disk.read(p, 256U << 20); }, "", &installed);
    const S arch = identity["architecture"].asString(), version = identity["version"].asString();
    require(lowercase(attr(lroot, "BuildArch")) == arch || (arch == "amd64" && lowercase(attr(lroot, "BuildArch")) == "x64"),
            "update architecture " + attr(lroot, "BuildArch") + " does not match the image (" + arch + ")");
    auto split = [](const S &v) {
        std::vector<uint64_t> out;
        for (size_t at = 0;;) {
            auto j = v.find('.', at);
            out.push_back(number(v.substr(at, j == S::npos ? S::npos : j - at)));
            if (j == S::npos)
                break;
            at = j + 1;
        }
        require(out.size() == 4, "invalid version " + v);
        return out;
    };
    const auto vf = split(from), vt = split(to), vi = split(version);
    // An enablement package changes the build number that Windows shows, but not the build
    // it was made from. Its Foundation package still names that one, and so does the .msu.
    std::set<uint64_t> bases;
    for (const auto &[package, state] : installed)
        if (lowercase(package).starts_with("microsoft-windows-foundation-package~"))
            bases.insert(split(package.substr(package.rfind('~') + 1))[2]);
    const bool same_build = bases.empty() ? vi[2] == vt[2] : bases.contains(vt[2]);
    require(same_build && vf[2] == vt[2] && vi[3] >= vf[3] && vi[3] < vt[3],
            "image " + version + " is not on the update's edge " + from + " -> " + to);
    S language;
    {
        HiveEdit system(disk.hive("SYSTEM"));
        const S control = control_set(system) + "\\Control";
        auto install = system.read(control + "\\Nls\\Language", "InstallLanguage");
        require(install && (install->type == 1 || install->type == 2), "image has no InstallLanguage");
        const auto lcid = std::stoul(reg_text(*install), nullptr, 16);
        for (const auto &lang : system.children(control + "\\MUI\\UILanguages"))
            if (auto id = system.read(control + "\\MUI\\UILanguages\\" + lang, "LCID");
                id && id->type == 4 && id->bytes.size() == 4 && (id->bytes[0] | id->bytes[1] << 8) == lcid)
                language = lang;
        require(!language.empty(), "no installed UI language has the InstallLanguage LCID");
    }
    J step;
    step["kb"] = kb;
    step["from"] = version;
    step["to"] = to;
    step["image_to"] = "10.0." + std::to_string(vi[2]) + "." + std::to_string(vt[3]);
    step["stack_version"] = attr(sroot, "TargetOSVersion");
    J stack;
    stack["sha256"] = stack_sha;
    stack["bytes"] = Json::UInt64(parts.stack.length);
    step["servicing_stack"].append(stack);
    CbsPackages required;
    J out;
    out["kb"] = kb;
    out["servicing_stack_kb"] = ssu_kb;
    out["from"] = version;
    out["edge"] = from + " -> " + to;
    out["language"] = language;
    out["receipt"] = install_checkpoint(fd, step, disk, arch, lowercase(identity["edition"].asString()), language,
                                        progress ? progress : +[](const char *, uint64_t, uint64_t) {}, required);
    return out;
}
} // namespace
// A cumulative update is written straight to the image, so a volume that fills up on
// the way leaves a half-updated Windows. The old versions stay in the component
// store: KB5143579 (4.60 GB) took 10.49 GB on an arm64 26100.9457 image and KB5132061
// (4.47 GB) 10.28 GB, 2.3 times the package. Ask for 2.5 times, and for what Windows
// itself needs: with less than its reserved storage free, it signs in to an empty desktop.
static void require_update_space(const ServicingDisk &disk, uint64_t package, bool ignore_reserve) {
    const uint64_t free = disk.free_space(), update = package / 2 * 5,
                   reserve = ignore_reserve ? 0 : disk.windows_reserve();
    if (free < update + reserve)
        // Read by programs: the names and their order stay as they are.
        throw UupBuildError("insufficient_space", "insufficient_space: required=" + std::to_string(update + reserve) +
                                                      " update=" + std::to_string(update) + " reserve=" +
                                                      std::to_string(reserve) + " available=" + std::to_string(free));
}
J image_add_package(const std::vector<S> &a, UupProgress progress = nullptr) {
    const bool ignore_reserve = a.size() == 4 && a[3] == "--ignore-reserve";
    require(a.size() == 3 || ignore_reserve, "usage: wintool image add-package DISK PACKAGE [--ignore-reserve] [--progress]");
    UupProgress noop = +[](const char *, uint64_t, uint64_t) {};
    UupProgress safe_progress = progress ? progress : noop;
    Fd cab(a[2], O_RDONLY | O_CLOEXEC);
    struct NgenTickler {
        NgenTickler() { RegistryTransaction::flag_ngen_tickler(true); }
        ~NgenTickler() { RegistryTransaction::flag_ngen_tickler(false); }
    } ngen_tickler;
    if (psfx_msu(cab.n)) {
        // No trial pass: a cumulative update's private changed sectors would
        // hold gigabytes. The installer checks the CBS state at the end; run
        // it on a copy when the image matters.
        Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
        auto raw = open_writable_disk(disk.n);
        const auto layout = read_layout(*raw);
        ServicingDisk image(layout);
        ServicingDisk::NtfsCacheScope ntfs_cache;
        struct stat package{};
        require(!fstat(cab.n, &package), "cannot read " + a[2]);
        require_update_space(image, uint64_t(package.st_size), ignore_reserve);
        const auto before = missing_service_files(image);
        // A task the update leaves unchanged (containers-client-manager-cleanup
        // 8115: CmCleanup) keeps the registration the image had before.
        TaskBaseline tasks(image.hive_blob("SOFTWARE"));
        image.use_task_baseline(tasks);
        auto out = install_psfx_msu(cab.n, image, safe_progress);
        ntfs_cache.flush();
        raw->sync();
        out["missing_service_files"] = newly_missing_service_files(image, before);
        return out;
    }
    S root;
    auto install = [&](ServicingDisk &disk, UupProgress p) {
        std::unique_ptr<PackageCabinet> contents = open_package_file(cab.n);
        root = contents->root_package();
        if (language_pack(*contents, root))
            return install_language_pack(std::move(contents), root, disk, p);
        if (lowercase(root).starts_with("package_for_dotnetrollup_"))
            return install_dotnet_rollup(std::move(contents), root, disk, p);
        LcuSource source(std::move(contents), installed_manifest_dictionary(disk));
        std::map<S, S> prior;
        auto r = apply_package(source, root, disk, prior, p, CbsIntent::install, true);
        p("flush_registry", 0, 0);
        disk.flush_catalogs();
        r["migration_manifests"] = Json::UInt64(disk.add_migration_manifests(source.migration_manifests));
        {
            RegistryTransaction reg(disk);
            (void)reg.finish_fusion();
            reg.store_changed();
            (void)reg.commit();
        }
        r["lcu_reoffer"] = request_lcu_reoffer(disk, root);
        return r;
    };
    uint64_t trial_bytes = 0;
    {
        safe_progress("preflight_image", 0, 0);
        struct SuppressProgressJson {
            UupProgressJson saved;
            SuppressProgressJson() : saved(g_uup_progress_json) { g_uup_progress_json = nullptr; }
            ~SuppressProgressJson() { g_uup_progress_json = saved; }
        } suppress_trial_progress;
        Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk trial(disk.n);
        ServicingDisk::NtfsCacheScope ntfs_cache;
        TaskBaseline tasks(trial.hive_blob("SOFTWARE")); // as above (.NET's NGEN tasks)
        trial.use_task_baseline(tasks);
        (void)install(trial, noop);
        ntfs_cache.flush();
        trial_bytes = trial.changed_bytes();
    }
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    ServicingDisk::NtfsCacheScope ntfs_cache;
    TaskBaseline tasks(image.hive_blob("SOFTWARE"));
    image.use_task_baseline(tasks);
    J out;
    const auto before = missing_service_files(image);
    out["package"] = root;
    out["result"] = install(image, safe_progress);
    ntfs_cache.flush();
    raw->sync();
    safe_progress("verify_serviced_image", 0, 0);
    out["missing_service_files"] = newly_missing_service_files(image, before);
    out["trial_changed_bytes"] = Json::UInt64(trial_bytes);
    return out;
}
// The capabilities CBS indexes (CapabilityIndex), with the state of each
// package providing one: DISM /Get-Capabilities for what the image holds.
static J installed_capabilities(const HiveEdit &software) {
    const S root = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\";
    J out(Json::arrayValue);
    if (!software.has_key(root + "CapabilityIndex"))
        return out;
    for (const auto &cap : software.children(root + "CapabilityIndex")) {
        const S key = root + "CapabilityIndex\\" + cap;
        for (const auto &package : software.values(key)) {
            auto identity = software.read(key, package);
            if (!identity || identity->type != 1)
                continue;
            J c;
            c["capability"] = reg_text(*identity);
            c["package"] = package;
            auto state = software.read(root + "Packages\\" + package, "CurrentState");
            uint32_t code = 0;
            if (state && state->type == 4 && state->bytes.size() == 4)
                memcpy(&code, state->bytes.data(), 4);
            c["state"] = code == 0x70 ? "Installed" : code == 0x40 ? "Staged" : code ? "Other" : "Not Present";
            c["state_code"] = Json::UInt(code);
            out.append(std::move(c));
        }
    }
    return out;
}
J image_capabilities(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image capabilities DISK");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    HiveEdit software(image.hive("SOFTWARE"));
    // DISM lists a capability once: Installed when a providing package is.
    std::map<S, J> merged;
    for (const auto &c : installed_capabilities(software)) {
        auto &m = merged[c["capability"].asString()];
        if (m.isNull()) {
            m["capability"] = c["capability"];
            m["state"] = "Not Present";
            m["packages"] = J(Json::arrayValue);
        }
        m["packages"].append(c["package"]);
        auto state = c["state"].asString();
        if (state == "Installed" || (state == "Staged" && m["state"].asString() != "Installed"))
            m["state"] = state;
    }
    J out;
    out["capabilities"] = J(Json::arrayValue);
    for (auto &[_, m] : merged)
        out["capabilities"].append(std::move(m));
    return out;
}
// A byte count as DISM prints Download/Install Size: decimal units (1000),
// truncated to two decimals ("11.97 KB" for 11973, "172.52 MB" for
// 172522028, "58.10 KB" for 58109).
static S dism_size(uint64_t n) {
    if (n < 1000)
        return std::to_string(n) + " bytes";
    static const char *units[] = {"KB", "MB", "GB", "TB"};
    uint64_t div = 1000;
    size_t u = 0;
    while (u + 1 < std::size(units) && n / div >= 1000)
        div *= 1000, u++;
    uint64_t hundredths = n / (div / 100);
    char buf[64];
    snprintf(buf, sizeof buf, "%llu.%02llu %s", (unsigned long long)(hundredths / 100),
             (unsigned long long)(hundredths % 100), units[u]);
    return buf;
}
// DISM /Get-CapabilityInfo for an offline image (x64 Pro 26200.8037, DISM
// 10.0.28000): Download Size is 0 offline; Install Size is the sum of the
// <packageExtended packageSize=""/> the capability's packages declare, its
// language variants' included (VBSCRIPT~~~~ is 22.83 KB from its wow64 zh-CN
// package; Microsoft.Windows.Sense.Client~~~~ adds its neutral and zh-CN
// sizes). Display Name and Description are the LocalizedString of the
// capability's Feature in servicing\FodMetadata\metadata\
// DesktopTargetCompDB_FOD_Metadata_Neutral.xml (FeatureID Name~lang~1.0 for
// Name~~~Lang~0.0.1.0, "VBSCRIPT~" for VBSCRIPT~~~~), here in the image's
// default UI language unless --language names one (whether DISM uses the
// image's or its own UI language is not known: both were zh-CN).
J image_capability_info(const std::vector<S> &args) {
    auto a = args;
    S language;
    if (a.size() == 5 && a[3] == "--language") {
        language = a[4];
        a.resize(3);
    }
    require(a.size() == 3 && !a[2].empty() && a[2].size() <= 256 && a[2].find_first_of("/\\") == S::npos,
            "usage: wintool image capability-info DISK CAPABILITY [--language LANG]");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    HiveEdit software(image.hive("SOFTWARE"));
    const S cbs = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\";
    // Name~~~Language~Version split; a bare Name matches every identity.
    auto split = [](const S &id) {
        std::vector<S> f;
        size_t s = 0;
        for (;;) {
            auto e = id.find('~', s);
            f.push_back(id.substr(s, e == S::npos ? S::npos : e - s));
            if (e == S::npos)
                break;
            s = e + 1;
        }
        return f;
    };
    const auto want = split(a[2]);
    const bool bare = want.size() == 1;
    require(bare || want.size() == 5, "capability identity is Name or Name~~~Language~Version: " + a[2]);
    struct Pkg {
        S name, capability, arch, lang;
        std::vector<uint32_t> version;
        uint32_t state = 0;
    };
    std::vector<Pkg> pkgs;
    S identity;
    if (software.has_key(cbs + "CapabilityIndex"))
        for (const auto &c : software.children(cbs + "CapabilityIndex")) {
            if (lowercase(c) != lowercase(want[0]))
                continue;
            const S key = cbs + "CapabilityIndex\\" + c;
            for (const auto &package : software.values(key)) {
                auto v = software.read(key, package);
                if (!v || v->type != 1)
                    continue;
                auto id = reg_text(*v);
                auto f = split(id);
                if (f.size() != 5)
                    continue;
                if (!bare && (lowercase(f[4]) != lowercase(want[4]) ||
                              (!want[3].empty() && lowercase(f[3]) != lowercase(want[3]))))
                    continue;
                // The identity DISM reports: the language asked for (neutral
                // for a bare Name).
                if (lowercase(f[3]) == lowercase(bare ? S() : want[3]))
                    identity = id;
                Pkg p;
                p.name = package;
                p.capability = id;
                auto pf = split(package);
                if (pf.size() == 5) {
                    p.arch = lowercase(pf[2]);
                    p.lang = pf[3];
                    for (size_t s = 0; s <= pf[4].size();) {
                        auto e = pf[4].find('.', s);
                        p.version.push_back(uint32_t(strtoul(pf[4].substr(s, e - s).c_str(), nullptr, 10)));
                        if (e == S::npos)
                            break;
                        s = e + 1;
                    }
                }
                if (auto st = software.read(cbs + "Packages\\" + package, "CurrentState");
                    st && st->type == 4 && st->bytes.size() == 4)
                    memcpy(&p.state, st->bytes.data(), 4);
                pkgs.push_back(std::move(p));
            }
        }
    require(!pkgs.empty() && !identity.empty(), "capability not found: " + a[2]);
    J out;
    out["capability"] = identity;
    out["name"] = split(identity)[0];
    // Installed when a package providing the reported identity is.
    S state = "Not Present";
    for (const auto &p : pkgs)
        if (lowercase(p.capability) == lowercase(identity)) {
            if (p.state == 0x70)
                state = "Installed";
            else if (p.state == 0x40 && state != "Installed")
                state = "Staged";
        }
    out["state"] = state;
    uint64_t install = 0;
    J packages(Json::arrayValue);
    for (const auto &p : pkgs) {
        J pj;
        pj["package"] = p.name;
        pj["capability"] = p.capability;
        pj["state_code"] = Json::UInt(p.state);
        try {
            auto mum = image.read("/Windows/servicing/Packages/" + p.name + ".mum", 16U << 20);
            std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
                xmlReadMemory(reinterpret_cast<const char *>(mum.data()), int(mum.size()), nullptr, nullptr,
                              XML_PARSE_NONET | XML_PARSE_NOBLANKS),
                xmlFreeDoc);
            if (doc)
                for (auto n = xmlFirstElementChild(xmlDocGetRootElement(doc.get())); n; n = xmlNextElementSibling(n))
                    if (xmlStrEqual(n->name, BAD_CAST "package"))
                        for (auto e = xmlFirstElementChild(n); e; e = xmlNextElementSibling(e))
                            if (xmlStrEqual(e->name, BAD_CAST "packageExtended"))
                                if (auto v = xmlGetProp(e, BAD_CAST "packageSize")) {
                                    uint64_t size = strtoull(reinterpret_cast<const char *>(v), nullptr, 10);
                                    xmlFree(v);
                                    pj["package_size"] = Json::UInt64(size);
                                    install += size;
                                }
        } catch (const std::exception &) {
            pj["mum"] = "missing";
        }
        packages.append(std::move(pj));
    }
    // The image's default UI language: Nls\Language Default (an LCID) named by
    // the MUI\UILanguages key whose LCID it is.
    if (language.empty()) {
        HiveEdit system(image.hive("SYSTEM"));
        if (const auto cs_name = try_current_control_set(system)) {
            const S cs = *cs_name + "\\Control";
            uint32_t lcid = 0;
            if (auto v = system.read(cs + "\\Nls\\Language", "Default"); v && (v->type == 1 || v->type == 2))
                lcid = uint32_t(strtoul(reg_text(*v).c_str(), nullptr, 16));
            auto langs = system.children(cs + "\\MUI\\UILanguages");
            for (const auto &l : langs)
                if (auto v = system.read(cs + "\\MUI\\UILanguages\\" + l, "LCID");
                    v && v->type == 4 && v->bytes.size() == 4 && lcid &&
                    (uint32_t(v->bytes[0]) | uint32_t(v->bytes[1]) << 8) == lcid)
                    language = l;
            if (language.empty() && langs.size() == 1)
                language = langs.front();
        }
        if (language.empty())
            language = "en-US";
    }
    out["language"] = language;
    try {
        auto meta = image.read("/Windows/servicing/FodMetadata/metadata/DesktopTargetCompDB_FOD_Metadata_Neutral.xml",
                               64U << 20);
        std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
            xmlReadMemory(reinterpret_cast<const char *>(meta.data()), int(meta.size()), nullptr, nullptr,
                          XML_PARSE_NONET | XML_PARSE_NOBLANKS | XML_PARSE_HUGE),
            xmlFreeDoc);
        auto id = split(identity);
        S version = id[4];
        if (version.starts_with("0.0."))
            version = version.substr(4);
        auto prop = [](xmlNode *n, const char *name) {
            S s;
            if (auto v = xmlGetProp(n, BAD_CAST name)) {
                s = reinterpret_cast<const char *>(v);
                xmlFree(v);
            }
            return s;
        };
        auto child = [](xmlNode *n, const char *name) {
            for (auto c = n ? xmlFirstElementChild(n) : nullptr; c; c = xmlNextElementSibling(c))
                if (xmlStrEqual(c->name, BAD_CAST name))
                    return c;
            return (xmlNode *)nullptr;
        };
        if (doc)
            for (auto f = xmlFirstElementChild(child(xmlDocGetRootElement(doc.get()), "Features")); f;
                 f = xmlNextElementSibling(f)) {
                auto fid = split(prop(f, "FeatureID"));
                fid.resize(3);
                if (lowercase(fid[0]) != lowercase(id[0]) || lowercase(fid[1]) != lowercase(id[3]) ||
                    fid[2] != version)
                    continue;
                out["feature"] = prop(f, "FeatureID");
                xmlNode *chosen = nullptr;
                for (const S &want_lang : {language, S("en-US")})
                    for (auto l = xmlFirstElementChild(child(f, "LocalizedStrings")); l && !chosen;
                         l = xmlNextElementSibling(l))
                        if (lowercase(prop(l, "Language")) == lowercase(want_lang))
                            chosen = l;
                if (chosen) {
                    out["display_name"] = prop(chosen, "DisplayName");
                    out["description"] = prop(chosen, "Description");
                }
                break;
            }
    } catch (const std::exception &) {
        // No FOD metadata: DISM's strings are unknown.
    }
    out["download_size"] = 0;
    out["download_size_text"] = dism_size(0);
    out["install_size"] = Json::UInt64(install);
    out["install_size_text"] = dism_size(install);
    out["packages"] = std::move(packages);
    return out;
}
// A capability as DISM names it, Name~~~Language~Version, or its Name alone:
// whether a declared identity (capability_identity's spelling) is that one.
static bool capability_matches(const S &wanted, const S &identity) {
    auto w = lowercase(wanted), id = lowercase(identity);
    if (w.find('~') == S::npos)
        return id.substr(0, id.find('~')) == w;
    return w == id;
}
// What DISM /Remove-Capability purges (x64 Pro 26200.8037, App.StepsRecorder):
// every package the CapabilityIndex lists for the capability (all languages,
// architectures and versions, installed or staged), the owners that only own
// such packages (their -Wrapper packages; the rollup owning a wrapper stays),
// then every deployment whose CBS marks all name purged packages, every
// component and catalog only those deployments hold, and their versioned
// family entries.
struct CapabilityPurge {
    S capability;
    std::set<S> packages;              // CBS package names as registered
    std::set<S> indexed;               // those the CapabilityIndex lists (not their owners)
    std::set<S> deployments;           // CanonicalData\Deployments names
    std::set<S> components;            // DerivedData\Components names
    std::set<S> catalogs;              // CanonicalData\Catalogs thumbprints
    std::map<S, std::set<S>> families; // VersionedIndex family key -> v! versions
    // Package (lowercase) -> its updates' deployment state as the CBS marks
    // record it: 112 with an i! (installed) mark, 64 staged only.
    std::map<S, std::map<S, uint32_t>> selections;
    std::set<S> family_names; // the purged components' family names (SideBySide Winners)
};
static void add_store_content(CapabilityPurge &p, const HiveEdit &components, const std::set<S> &going);
static CapabilityPurge capability_purge(ServicingDisk &image, const S &wanted) {
    const S cbs = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\";
    HiveEdit software(image.hive("SOFTWARE"));
    CapabilityPurge p;
    const S base = wanted.substr(0, wanted.find('~'));
    S key;
    if (software.has_key(cbs + "CapabilityIndex"))
        for (const auto &c : software.children(cbs + "CapabilityIndex"))
            if (lowercase(c) == lowercase(base))
                key = cbs + "CapabilityIndex\\" + c;
    require(!key.empty(), "capability not found: " + wanted);
    // The version DISM names (Name~~~~0.0.1.0) selects the language variants too.
    const auto tail = wanted.rfind('~');
    const S version = wanted.find('~') == S::npos ? S() : lowercase(wanted.substr(tail + 1));
    bool installed = false;
    for (const auto &package : software.values(key)) {
        auto identity = software.read(key, package);
        if (!identity || identity->type != 1)
            continue;
        const S id = reg_text(*identity);
        if (!version.empty() && lowercase(id.substr(id.rfind('~') + 1)) != version)
            continue;
        if (!software.has_key(cbs + "Packages\\" + package))
            continue;
        p.packages.insert(package);
        p.indexed.insert(package);
        if (capability_matches(wanted, id)) {
            auto state = software.read(cbs + "Packages\\" + package, "CurrentState");
            installed = installed || (state && state->type == 4 && state->bytes.size() == 4 &&
                                      state->bytes[0] == 0x70 && !state->bytes[1] && !state->bytes[2] &&
                                      !state->bytes[3]);
            if (p.capability.empty())
                p.capability = id;
        }
    }
    require(installed, "capability is not installed: " + wanted);
    // Owners that own nothing but purged packages go with them.
    std::map<S, std::set<S>> owned; // owner (lowercase) -> packages it owns (lowercase)
    std::map<S, S> spelled;
    for (const auto &package : software.children(cbs + "Packages")) {
        spelled[lowercase(package)] = package;
        if (software.has_key(cbs + "Packages\\" + package + "\\Owners"))
            for (const auto &owner : software.values(cbs + "Packages\\" + package + "\\Owners"))
                owned[lowercase(owner)].insert(lowercase(package));
    }
    std::set<S> going;
    for (const auto &n : p.packages)
        going.insert(lowercase(n));
    for (bool grew = true; grew;) {
        grew = false;
        for (const auto &n : std::set<S>(going)) {
            const S k = cbs + "Packages\\" + spelled.at(n) + "\\Owners";
            if (!software.has_key(k))
                continue;
            for (const auto &owner : software.values(k)) {
                const S o = lowercase(owner);
                if (going.contains(o) || !spelled.contains(o) || o == n)
                    continue;
                bool only = true;
                for (const auto &child : owned[o])
                    only = only && going.contains(child);
                if (only && going.insert(o).second) {
                    p.packages.insert(spelled.at(o));
                    grew = true;
                }
            }
        }
    }
    add_store_content(p, HiveEdit(image.hive("COMPONENTS")), going);
    return p;
}
// What the component store holds for the packages `going` (lowercase) alone.
static void add_store_content(CapabilityPurge &p, const HiveEdit &components, const std::set<S> &going) {
    const S deployments = "CanonicalData\\Deployments", comps = "DerivedData\\Components",
            catalogs = "CanonicalData\\Catalogs";
    std::set<S> gone_deployments; // lowercase
    for (const auto &d : components.children(deployments)) {
        size_t marks = 0, ours = 0;
        for (const auto &v : components.values(deployments + "\\" + d)) {
            if (v.size() < 6 || v[1] != '!' || v.compare(2, 4, "CBS_"))
                continue;
            ++marks;
            auto value = components.read(deployments + "\\" + d, v);
            // i! (installed) and p! marks carry the s! (staged) mark's data.
            auto mark = value ? CbsSourceMark::parse("s" + v.substr(1), *value) : std::nullopt;
            if (mark && going.contains(lowercase(mark->package))) {
                ++ours;
                auto &state = p.selections[lowercase(mark->package)][mark->update];
                if (v[0] == 'i')
                    state = 112;
                else if (!state)
                    state = 64;
            }
        }
        if (marks && marks == ours) {
            p.deployments.insert(d);
            gone_deployments.insert(lowercase(d));
        }
    }
    auto held_only_by_purged = [&](const S &k) {
        size_t holders = 0;
        for (const auto &v : components.values(k)) {
            if (!v.starts_with("c!"))
                continue;
            ++holders;
            if (!gone_deployments.contains(lowercase(v.substr(2))))
                return false;
        }
        return holders > 0;
    };
    for (const auto &c : components.children(comps))
        if (held_only_by_purged(comps + "\\" + c))
            p.components.insert(c);
    if (components.has_key(catalogs))
        for (const auto &t : components.children(catalogs))
            if (held_only_by_purged(catalogs + "\\" + t))
                p.catalogs.insert(t);
    // VersionedIndex\<stack>\ComponentFamilies\<family>\v!<version>, the
    // family named by the component's identity (its "identity" app id).
    std::map<S, std::set<S>> versions; // family (lowercase) -> versions
    for (const auto &c : p.components) {
        auto v = components.read(comps + "\\" + c, "identity");
        require(v && v->type == 3, "component without identity: " + c);
        const S text(v->bytes.begin(), v->bytes.end());
        const auto id = CsiIdentity::from_app_id(text);
        require(lowercase(id.store_name()) == lowercase(c), "component identity does not name its key: " + c);
        versions[lowercase(id.family_name())].insert("v!" + id.version);
        p.family_names.insert(lowercase(id.family_name()));
    }
    const S index = "DerivedData\\VersionedIndex";
    for (const auto &stack : components.children(index)) {
        const S families = index + "\\" + stack + "\\ComponentFamilies";
        if (!components.has_key(families))
            continue;
        for (const auto &family : components.children(families)) {
            auto it = versions.find(lowercase(family));
            if (it == versions.end())
                continue;
            const S fk = families + "\\" + family;
            for (const auto &v : components.children(fk))
                if (it->second.contains(v))
                    p.families[fk].insert(v);
        }
    }
}
// Deletes the packages' .mum and .cat files and the store's payload folders,
// manifests and catalogs.
static void remove_purged_files(ServicingDisk &image, const CapabilityPurge &p, J &out) {
    auto listed = [&](const S &dir, bool directories = false) {
        std::set<S> names;
        if (image.has_directory(dir))
            for (const auto &name : image.list_files(dir, directories))
                names.insert(lowercase(name));
        return names;
    };
    size_t files = 0, folders = 0, manifests = 0, catalog_files = 0;
    const auto metadata = listed("/Windows/servicing/Packages"), store = listed("/Windows/WinSxS", true),
               manifest_files = listed("/Windows/WinSxS/Manifests"), catalogs = listed("/Windows/WinSxS/Catalogs");
    for (const auto &name : p.packages)
        for (const char *ext : {".mum", ".cat"})
            if (metadata.contains(lowercase(name + ext))) {
                image.remove_store_entry(0, name + ext);
                ++files;
            }
    for (const auto &c : p.components) {
        if (store.contains(lowercase(c))) {
            image.remove_store_entry(1, c);
            ++folders;
        }
        if (manifest_files.contains(lowercase(c + ".manifest"))) {
            image.remove_store_entry(2, c);
            ++manifests;
        }
    }
    for (const auto &t : p.catalogs)
        if (catalogs.contains(lowercase(t + ".cat"))) {
            image.remove_store_entry(3, t);
            ++catalog_files;
        }
    out["package_files_removed"] = Json::UInt64(files);
    out["payload_folders_removed"] = Json::UInt64(folders);
    out["manifests_removed"] = Json::UInt64(manifests);
    out["catalog_files_removed"] = Json::UInt64(catalog_files);
}
// Deletes the purged deployments, components, catalogs and family versions from
// COMPONENTS (a family without versions goes).
static void remove_purged_keys(HiveEdit &h, const CapabilityPurge &p) {
    for (const auto &d : p.deployments)
        h.delete_tree("CanonicalData\\Deployments\\" + d);
    for (const auto &c : p.components)
        h.delete_tree("DerivedData\\Components\\" + c);
    for (const auto &t : p.catalogs)
        h.delete_tree("CanonicalData\\Catalogs\\" + t);
    for (const auto &[family, vs] : p.families) {
        for (const auto &v : vs)
            h.delete_tree(family + "\\" + v);
        const auto left = h.children(family);
        if (std::none_of(left.begin(), left.end(), [](const S &child) { return child.starts_with("v!"); }))
            h.delete_tree(family);
    }
}
// DISM /StartComponentCleanup on an updated image. Checked against DISM
// 10.0.28000 on x64 Pro 26200.8037 with KB5143899 added (4962 packages, 5126
// deployments, 37814 components). The checkpoint is the newest rollup whose
// package says ExpressType="Baseline" (26100.1742): the payload of later
// updates is a delta to it.
// - Of the packages after the checkpoint go the superseded ones, and the staged
//   ones that have a higher version (1283). Older superseded packages become
//   staged again (104).
// - A replaced servicing stack goes with the packages only it owns (3).
// - Deployments only these packages mark go (948), with the components (6293)
//   and catalogs (664) only those hold, and the old stack's VersionedIndex.
// DISM also takes up its own bookkeeping, which Windows redoes: copies of boot
// files in WinSxS\Backup (component flags 0x40) and missing baseline files.
struct Scavenge {
    CapabilityPurge purge;
    std::set<S> going;    // purge.packages in lowercase
    std::set<S> restaged; // lowercase
    S checkpoint, last_rollup;
};
static Scavenge plan_scavenge(ServicingDisk &image, J &out) {
    const S cbs = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";
    const HiveEdit software(image.hive("SOFTWARE")), components(image.hive("COMPONENTS"));
    struct Package {
        S name;
        std::array<unsigned, 4> version;
        uint32_t state;
    };
    std::map<S, Package> packages;                    // lowercase name
    std::map<S, std::array<unsigned, 4>> newest;      // family
    auto family = [](const S &name) { return name.substr(0, name.rfind('~')); };
    for (const auto &name : software.children(cbs)) {
        Package p{name, {}, 0};
        const auto state = software.read(cbs + "\\" + name, "CurrentState");
        const auto cut = name.rfind('~');
        require(state && state->type == 4 && state->bytes.size() == 4 && cut != S::npos &&
                    sscanf(name.c_str() + cut + 1, "%u.%u.%u.%u", &p.version[0], &p.version[1], &p.version[2],
                           &p.version[3]) == 4,
                "unexpected package registration: " + name);
        p.state = state->bytes[0];
        const S key = lowercase(name);
        auto &top = newest[family(key)];
        top = std::max(top, p.version);
        packages.emplace(key, std::move(p));
    }
    Scavenge plan;
    std::array<unsigned, 4> checkpoint{}, rollup{};
    for (const auto &[key, p] : packages) {
        if (!key.starts_with("package_for_rollupfix~"))
            continue;
        if (p.state == 0x50 && p.version > rollup) {
            rollup = p.version;
            plan.last_rollup = p.name.substr(p.name.rfind('~') + 1);
        }
        if (p.version <= checkpoint)
            continue;
        // A rollup whose manifest cannot be read (a missing file or container) stops the
        // cleanup: it might be the checkpoint.
        const auto mum = image.package_mum(p.name);
        const S text(mum.begin(), mum.end());
        const auto at = text.find("customInformation");
        if (at != S::npos && text.substr(at, text.find('>', at) - at).find("ExpressType=\"Baseline\"") != S::npos) {
            checkpoint = p.version;
            plan.checkpoint = p.name;
        }
    }
    require(!plan.checkpoint.empty(), "image has no baseline cumulative update (unverified cleanup)");
    // 26100.1742.1.10, 10.0.26100.1742 and 11.0.26100.1742 all have revision 1742.
    const unsigned build = checkpoint[0], base = checkpoint[1];
    auto revision = [&](const Package &p) -> std::optional<unsigned> {
        for (size_t i = 0; i + 1 < p.version.size(); ++i)
            if (p.version[i] == build)
                return p.version[i + 1];
        return std::nullopt;
    };
    size_t other = 0;
    for (const auto &[key, p] : packages) {
        if (p.state != 0x50 && p.state != 0x40)
            continue;
        const auto r = revision(p);
        if (!r) { // a .NET rollup numbers its packages differently: no reference
            other += p.state == 0x50;
            continue;
        }
        if (*r <= base) {
            if (p.state == 0x50)
                plan.restaged.insert(key);
        } else if (p.state == 0x50 || newest.at(family(key)) > p.version)
            plan.going.insert(key);
    }
    // Replaced servicing stacks. They stay "installed", so their components have winners.
    std::array<unsigned, 4> stack{};
    std::set<S> stacks;
    for (const auto &[key, p] : packages)
        if (key.starts_with("package_for_servicingstack_") && p.state == 0x70)
            stack = std::max(stack, p.version);
    for (const auto &[key, p] : packages)
        if (key.starts_with("package_for_servicingstack_") && p.state == 0x70 && p.version < stack)
            stacks.insert(key);
    for (bool grew = !stacks.empty(); grew;) {
        grew = false;
        for (const auto &[key, p] : packages) {
            const S owners = cbs + "\\" + p.name + "\\Owners";
            if (stacks.contains(key) || !software.has_key(owners))
                continue;
            size_t others = 0;
            bool only = true;
            for (const auto &owner : software.values(owners))
                if (lowercase(owner) != key) {
                    ++others;
                    only = only && stacks.contains(lowercase(owner));
                }
            if (others && only)
                grew |= stacks.insert(key).second;
        }
    }
    // Nothing installed may go: a component with a winner is live.
    CapabilityPurge superseded;
    add_store_content(superseded, components, plan.going);
    const S winners = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners";
    auto live = [&](const S &component) -> bool {
        const auto v = components.read("DerivedData\\Components\\" + component, "identity");
        require(v && v->type == 3, "component without identity: " + component);
        const auto id = CsiIdentity::from_app_id(S(v->bytes.begin(), v->bytes.end()));
        const S fk = winners + "\\" + id.family_name();
        if (software.has_key(fk))
            for (const auto &branch : software.children(fk))
                if (software.read(fk + "\\" + branch, id.version))
                    return true;
        return false;
    };
    for (const auto &c : superseded.components)
        require(!live(c), "a superseded package still holds an installed component: " + c);
    plan.going.insert(stacks.begin(), stacks.end());
    add_store_content(plan.purge, components, plan.going);
    for (const auto &key : plan.going)
        plan.purge.packages.insert(packages.at(key).name);
    out["checkpoint"] = plan.checkpoint;
    out["packages"] = Json::UInt64(packages.size());
    out["packages_removed"] = Json::UInt64(plan.going.size());
    out["packages_staged"] = Json::UInt64(plan.restaged.size());
    out["servicing_stack_packages_removed"] = Json::UInt64(stacks.size());
    out["superseded_packages_kept"] = Json::UInt64(other);
    out["deployments_removed"] = Json::UInt64(plan.purge.deployments.size());
    out["components_removed"] = Json::UInt64(plan.purge.components.size());
    out["catalogs_removed"] = Json::UInt64(plan.purge.catalogs.size());
    return plan;
}
static void scavenge_components_hive(HiveEdit &h, const Scavenge &plan) {
    remove_purged_keys(h, plan.purge);
    const S deployments = "CanonicalData\\Deployments";
    std::set<S> gone;
    for (const auto &d : plan.purge.deployments)
        gone.insert(lowercase(d));
    // The marks of removed packages on what stays, and of removed deployments.
    for (const auto &[d, marks] : h.child_values(deployments, ""))
        for (const auto &v : marks) {
            if (v.size() < 6 || v[1] != '!' || v.compare(2, 4, "CBS_"))
                continue;
            const auto value = h.read(deployments + "\\" + d, v);
            const auto mark = value ? CbsSourceMark::parse("s" + v.substr(1), *value) : std::nullopt;
            if (mark && plan.going.contains(lowercase(mark->package)))
                h.retire_value(deployments + "\\" + d, v, true);
        }
    for (const S holder : {"DerivedData\\Components", "CanonicalData\\Catalogs"})
        if (h.has_key(holder))
            for (const auto &[name, marks] : h.child_values(holder, "c!"))
                for (const auto &v : marks)
                    if (gone.contains(lowercase(v.substr(2))))
                        h.retire_value(holder + "\\" + name, v, true);
    // Only the active servicing stack's index stays.
    const auto active = h.read("ServicingStackVersions", "LastWCPVersionToAccessStore");
    require(active && active->type == 1, "image has no valid WCP store version");
    const S index = "DerivedData\\VersionedIndex", version = lowercase(reg_text(*active));
    const auto stacks = h.children(index);
    if (std::any_of(stacks.begin(), stacks.end(), [&](const S &s) { return lowercase(s) == version; }))
        for (const auto &s : stacks)
            if (lowercase(s) != version)
                h.delete_tree(index + "\\" + s);
}
static void scavenge_software_hive(HiveEdit &h, const Scavenge &plan, uint64_t now, bool reset_base) {
    const S cbs = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing",
            sxs = "Microsoft\\Windows\\CurrentVersion\\SideBySide";
    for (const auto &name : plan.purge.packages)
        h.delete_tree(cbs + "\\Packages\\" + name);
    for (const auto &name : h.children(cbs + "\\Packages")) {
        const S key = cbs + "\\Packages\\" + name;
        if (plan.restaged.contains(lowercase(name)))
            h.set(key, "CurrentState", reg_dword(0x40));
        if (!h.has_key(key + "\\Owners"))
            continue;
        for (const auto &owner : h.values(key + "\\Owners")) {
            if (plan.going.contains(lowercase(owner))) {
                h.retire_value(key + "\\Owners", owner, true);
                continue;
            }
            // The low word is the state the owner wants, the high one says why.
            auto value = h.read(key + "\\Owners", owner);
            if (plan.restaged.contains(lowercase(owner)) && value && value->type == 4 && value->bytes.size() == 4 &&
                value->bytes[0] != 0x40) {
                value->bytes[0] = 0x40;
                h.set(key + "\\Owners", owner, *value);
            }
        }
    }
    for (const char *index : {"\\PackageIndex", "\\PackageDetect", "\\UpdateDetect", "\\CapabilityIndex"})
        if (h.has_key(cbs + index))
            for (const auto &k : h.children(cbs + index)) {
                const S key = cbs + index + "\\" + k;
                for (const auto &v : h.values(key))
                    if (plan.going.contains(lowercase(v)))
                        h.retire_value(key, v, true);
                h.delete_empty_key(key);
            }
    // Families without an installed version lose their Winners key.
    std::map<S, std::set<S>> versions; // family (lowercase) -> removed versions
    for (const auto &[family, vs] : plan.purge.families)
        for (const auto &v : vs)
            versions[lowercase(family.substr(family.rfind('\\') + 1))].insert(v.substr(2));
    const S winners = sxs + "\\Winners";
    for (const auto &family : h.children(winners)) {
        const S fk = winners + "\\" + family;
        const auto removed = versions.find(lowercase(family));
        for (const auto &branch : h.children(fk)) {
            const S bk = fk + "\\" + branch;
            const auto names = h.values(bk);
            size_t left = 0, retired = 0;
            for (const auto &v : names) {
                if (v.empty())
                    continue;
                if (removed != versions.end() && removed->second.contains(v))
                    ++retired;
                else
                    ++left;
            }
            if (!left) {
                h.delete_tree(bk);
                continue;
            }
            if (!retired)
                continue;
            const auto winner = h.read(bk, "");
            require(winner && winner->type == 1 && !removed->second.contains(reg_text(*winner)),
                    "a removed version is the winner of " + family);
            for (const auto &v : removed->second)
                h.retire_value(bk, v, true);
        }
        if (h.children(fk).empty())
            h.delete_tree(fk);
    }
    const auto tm = filetime_utc(now);
    char utc[32];
    std::strftime(utc, sizeof utc, "%Y/%m/%d/%H:%M:%S", &tm);
    HiveValue filetime{11, {}};
    for (unsigned i = 0; i < 8; ++i)
        filetime.bytes.push_back(uint8_t(now >> (8 * i)));
    const auto next = h.read(cbs, "NextExecutionSequence");
    require(next && next->type == 4 && next->bytes.size() == 4,
            "image has no Component Based Servicing NextExecutionSequence");
    const uint32_t sequence = uint32_t(next->bytes[0]) | uint32_t(next->bytes[1]) << 8 |
                              uint32_t(next->bytes[2]) << 16 | uint32_t(next->bytes[3]) << 24;
    require(sequence < 0xffffffffU, "NextExecutionSequence overflow");
    h.set(cbs, "NextExecutionSequence", reg_dword(sequence + 1));
    h.set(cbs, "LastModified_UTC", reg_string(utc));
    h.set(cbs + "\\Notifications", "LastModified_UTC", reg_string(utc));
    // The update before the installed one can no longer be returned to.
    if (!plan.last_rollup.empty()) {
        h.set(cbs, "LCUUIUninstallVersion", reg_string(plan.last_rollup));
        h.set(cbs, "LCUUIUninstallTime", reg_dword(uint32_t((now - 116444736000000000ULL) / 10000000ULL)));
    }
    h.set(sxs, "LastScavengeCookie", filetime);
    h.set(sxs, "PublisherPolicyChangeTime", filetime);
    h.set(sxs, "LastSuccessfullScavenge", filetime);
    if (reset_base)
        h.set(cbs, "LastResetBase_UTC", reg_string(utc));
    h.set(sxs, "LastScavengeFlags", reg_dword(reset_base ? 0x67 : 0x27));
    h.set(sxs, "MaintenanceFlags", reg_dword(0x80000007U));
}
// The hives go first: files left behind by an interrupted cleanup waste space,
// registrations without their files are a corrupt store.
//
// reset_base: DISM /ResetBase after such a cleanup removed no package and no file
// (92 packages "pruned", 0 removed, the checkpoint included): later updates need
// the checkpoint's payload. It only says that the installed updates are the base now,
// so they can no longer be uninstalled (LastResetBase_UTC, LastScavengeFlags 0x67).
static J scavenge_components(const S &path, bool check, bool reset_base) {
    J out;
    Scavenge plan;
    {
        Fd disk(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk image(disk.n);
        plan = plan_scavenge(image, out);
    }
    if (check)
        return out;
    require(!reset_base || !out["superseded_packages_kept"].asUInt64(),
            "superseded packages would stay (unverified reset base)");
    const uint64_t now = filetime_now();
    Fd disk(path, O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    const uint64_t free = image.free_space();
    const auto old_components = image.hive("COMPONENTS"), old_software = image.hive("SOFTWARE");
    HiveEdit components(old_components), software(old_software);
    scavenge_components_hive(components, plan);
    out["servicing_stack"] = stamp_servicing_stack(components, now);
    scavenge_software_hive(software, plan, now, reset_base);
    const auto new_components = components.finish(), new_software = software.finish();
    image.replace_hive("COMPONENTS", old_components, new_components);
    image.replace_hive("SOFTWARE", old_software, new_software);
    raw->sync();
    remove_purged_files(image, plan.purge, out);
    raw->sync();
    out["freed_bytes"] = Json::Int64(int64_t(image.free_space()) - int64_t(free));
    out["last_cleanup"] = dism_stamp(now);
    return out;
}
J image_remove_capability(const std::vector<S> &a) {
    require((a.size() == 3 || (a.size() == 4 && a[3] == "--plan")) && !a[2].empty() && a[2].size() <= 256,
            "usage: wintool image remove-capability DISK CAPABILITY [--plan]");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    auto p = capability_purge(image, a[2]);
    J out;
    out["capability"] = p.capability;
    for (const auto &[field, set] : {std::pair<const char *, const std::set<S> *>{"packages", &p.packages},
                                     {"deployments", &p.deployments},
                                     {"components", &p.components},
                                     {"catalogs", &p.catalogs}}) {
        out[field] = J(Json::arrayValue);
        for (const auto &s : *set)
            out[field].append(s);
    }
    out["families"] = J(Json::objectValue);
    for (const auto &[k, vs] : p.families)
        for (const auto &v : vs)
            out["families"][k].append(v);
    if (a.size() == 4)
        return out;
    // DISM queues NGen uninstall and reinstall work (.NETFramework\NGenQueue)
    // when .NET assemblies go (PowerShell ISE); that is not modelled.
    for (const auto &c : p.components)
        require(!lowercase(c).starts_with("msil_"),
                "the capability has .NET assemblies (" + c + "); DISM's NGen queue update is not modelled");
    const S cbs = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing";
    // 1. The installed packages' live components are uninstalled as Disable-
    //    Feature uninstalls a feature's content (tried on a read-only view first).
    auto uninstall = [&](ServicingDisk &d) {
        std::vector<S> installed;
        {
            HiveEdit software(d.hive("SOFTWARE"));
            // The owners (wrappers) only name these packages; their content is the packages'.
            for (const auto &name : p.indexed)
                if (software.read(cbs + "\\Packages\\" + name, "CurrentState") == reg_dword(0x70))
                    installed.push_back(name);
        }
        HiveCache hive_cache;
        d.use_hive_cache(&hive_cache);
        struct DetachHives {
            ServicingDisk &d;
            ~DetachHives() { d.use_hive_cache(nullptr); }
        } detach_hives{d};
        StagedContents meta(d);
        const auto dictionary = installed_manifest_dictionary(d);
        RegistryTransaction registry(d);
        std::vector<S> migration;
        std::vector<std::pair<S, CbsPayload>> payloads;
        for (const auto &name : installed) {
            auto sel = p.selections.find(lowercase(name));
            require(sel != p.selections.end(), "installed package has no CBS deployment marks: " + name);
            payloads.emplace_back(name, resolve_payload(meta, dictionary, name, false, &sel->second));
        }
        J r = uninstall_live_payloads(d, registry, dictionary, payloads, migration);
        r["registry"] = registry.commit();
        d.flush_hives();
        r["migration_manifests"] = Json::UInt64(d.remove_migration_manifests(migration));
        return r;
    };
    {
        Fd ro(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk trial(ro.n);
        (void)uninstall(trial);
    }
    {
        Fd rw(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
        auto raw = open_writable_disk(rw.n);
        const auto layout = read_layout(*raw);
        ServicingDisk image(layout);
        out["uninstall"] = uninstall(image);
        raw->sync();
        // 2. The packages' metadata and the purged store entries.
        remove_purged_files(image, p, out);
        raw->sync();
    }
    // 3. COMPONENTS: the purged deployments, components, catalogs and family
    //    versions (a family without versions goes), then the servicing stamp
    //    DISM writes (as /Cleanup-Image does).
    using Ticks = std::chrono::duration<int64_t, std::ratio<1, 10000000>>;
    const uint64_t now =
        uint64_t(std::chrono::duration_cast<Ticks>(std::chrono::system_clock::now().time_since_epoch()).count()) +
        116444736000000000ULL;
    const time_t seconds = time_t((now - 116444736000000000ULL) / 10000000ULL);
    struct tm tm {};
    gmtime_r(&seconds, &tm);
    char stamp[48];
    std::snprintf(stamp, sizeof stamp, "%d/%d/%d:%d:%d:%d.%u", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                  tm.tm_hour, tm.tm_min, tm.tm_sec, unsigned(now / 10000 % 1000));
    char utc[32];
    std::strftime(utc, sizeof utc, "%Y/%m/%d/%H:%M:%S", &tm);
    HiveValue filetime{11, {}};
    for (unsigned i = 0; i < 8; ++i)
        filetime.bytes.push_back(uint8_t(now >> (8 * i)));
    out["changed_components"] = edit_offline_hive(a[1], "COMPONENTS", [&](HiveEdit &h) {
        remove_purged_keys(h, p);
        auto active = h.read("ServicingStackVersions", "LastWCPVersionToAccessStore");
        require(active && active->type == 1 && active->bytes.size() >= 2 && active->bytes.size() % 2 == 0,
                "image has no valid WCP store version");
        S version;
        for (size_t i = 0; i + 1 < active->bytes.size() && (active->bytes[i] || active->bytes[i + 1]); i += 2)
            version += char(active->bytes[i]);
        require(h.read("ServicingStackVersions", version).has_value(),
                "active servicing stack has no ServicingStackVersions entry");
        // DISM also rewrote CCPInterface\Progress (to 0x15, 0x15); its meaning is
        // unknown, so it is left as it is.
        h.set("ServicingStackVersions", version, reg_string(S(stamp) + " " + version));
        return true;
    });
    // 4. SOFTWARE: the packages' CBS keys and index entries, the removed FOD
    //    marker, the CBS sequence and the store's scavenge stamps.
    out["changed_software"] = edit_offline_hive(a[1], "SOFTWARE", [&](HiveEdit &h) {
        std::set<S> going;
        for (const auto &name : p.packages) {
            going.insert(lowercase(name));
            h.delete_tree(cbs + "\\Packages\\" + name);
        }
        for (const char *index : {"\\PackageIndex", "\\CapabilityIndex"})
            if (h.has_key(cbs + index))
                for (const auto &k : h.children(cbs + index))
                    for (const auto &v : h.values(cbs + index + "\\" + k))
                        if (going.contains(lowercase(v)))
                            h.retire_value(cbs + index + "\\" + k, v);
        h.set(cbs + "\\Features on Demand\\Removed FOD Markers", p.capability, reg_dword(1));
        h.set(cbs + "\\Notifications", "LastModified_UTC", reg_string(utc));
        // The uninstall emptied the purged families' Winners keys; DISM deletes them.
        const S winners = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners";
        for (const auto &family : h.children(winners)) {
            if (!p.family_names.contains(lowercase(family)))
                continue;
            const S fk = winners + "\\" + family;
            for (const auto &branch : h.children(fk))
                h.delete_empty_key(fk + "\\" + branch);
            h.delete_empty_key(fk);
        }
        auto next = h.read(cbs, "NextExecutionSequence");
        require(next && next->type == 4 && next->bytes.size() == 4,
                "image has no Component Based Servicing NextExecutionSequence");
        const uint32_t sequence = uint32_t(next->bytes[0]) | uint32_t(next->bytes[1]) << 8 |
                                  uint32_t(next->bytes[2]) << 16 | uint32_t(next->bytes[3]) << 24;
        require(sequence < 0xffffffffU, "NextExecutionSequence overflow");
        h.set(cbs, "LastModified_UTC", reg_string(utc));
        h.set(cbs, "NextExecutionSequence", reg_dword(sequence + 1));
        const S sxs = "Microsoft\\Windows\\CurrentVersion\\SideBySide";
        h.set(sxs, "LastScavengeCookie", filetime);
        h.set(sxs, "PublisherPolicyChangeTime", filetime);
        h.set(sxs, "LastScavengeFlags", reg_dword(7));
        h.set(sxs, "MaintenanceFlags", reg_dword(0));
        return true;
    });
    return out;
}
// DISM /Remove-Package of a capability's package removes the capability: for
// Microsoft-Windows-PowerShell-ISE-FOD-Package~...~amd64~~10.0.26100.8036 DISM
// purged all 13 ISE packages (wow64 and zh-CN too) and set the Removed FOD
// Marker, as /Remove-Capability does (x64 Pro 26200.8037). Other packages
// (and language variants named directly) have no reference and are refused.
J image_remove_package(const std::vector<S> &a) {
    require((a.size() == 3 || (a.size() == 4 && a[3] == "--plan")) && !a[2].empty() && a[2].size() <= 256,
            "usage: wintool image remove-package DISK PACKAGE [--plan]");
    S capability;
    {
        Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk image(disk.n);
        HiveEdit software(image.hive("SOFTWARE"));
        const S cbs = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\";
        bool known = false;
        for (const auto &p : software.children(cbs + "Packages"))
            known = known || lowercase(p) == lowercase(a[2]);
        require(known, "package not found: " + a[2]);
        if (software.has_key(cbs + "CapabilityIndex"))
            for (const auto &c : software.children(cbs + "CapabilityIndex"))
                for (const auto &v : software.values(cbs + "CapabilityIndex\\" + c))
                    if (lowercase(v) == lowercase(a[2]))
                        if (auto id = software.read(cbs + "CapabilityIndex\\" + c, v); id && id->type == 1)
                            capability = reg_text(*id);
    }
    require(!capability.empty(), "only a capability's package can be removed (no reference for " + a[2] + ")");
    // Name~~~Language~Version: a language variant's removal has no reference.
    require(capability.find("~~~~") != S::npos,
            a[2] + " provides the language variant " + capability + " (no reference)");
    std::vector<S> args{"remove-capability", a[1], capability};
    if (a.size() == 4)
        args.push_back("--plan");
    J out = image_remove_capability(args);
    out["package"] = a[2];
    return out;
}
// DISM /Add-Capability /CapabilityName:NAME /Source:SOURCE /LimitAccess. SOURCE
// is a directory of Feature on Demand cabinets (a UUP download, an FOD ISO's
// root) or one cabinet. The package whose MUM declares NAME is installed as
// image add-package installs it, after the capabilities it depends on that the
// image does not have installed yet. A capability the image already has
// installed is left as it is, as DISM does.
J image_add_capability(const std::vector<S> &a) {
    require(a.size() == 4 && !a[2].empty() && a[2].size() <= 256,
            "usage: wintool image add-capability DISK CAPABILITY SOURCE");
    J installed;
    S arch;
    {
        Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk image(disk.n);
        HiveEdit software(image.hive("SOFTWARE"));
        installed = installed_capabilities(software);
        auto id = read_cbs_identity([&](const S &p) { return image.read(p, 256U << 20); }, "");
        arch = lowercase(id["architecture"].asString());
    }
    auto has = [&](const S &name) {
        for (const auto &c : installed)
            if (c["state"].asString() == "Installed" && capability_matches(name, c["capability"].asString()))
                return true;
        return false;
    };
    struct Offer {
        S path, package;
        std::map<S, S> provides, depends; // capability name -> identity
        bool satellites = false;
    };
    std::vector<Offer> offers;
    std::vector<S> cabs;
    constexpr std::string_view satellite_tag = "<satelliteInfo";
    struct stat st{};
    check_open(stat(a[3].c_str(), &st), a[3]);
    if (S_ISDIR(st.st_mode)) {
        std::unique_ptr<DIR, int (*)(DIR *)> dir(opendir(a[3].c_str()), closedir);
        if (!dir)
            file_unreadable(a[3]);
        // Cabinets by content: a UUP download names its files by hash.
        while (auto *e = readdir(dir.get())) {
            S name = e->d_name, path = a[3] + "/" + name;
            struct stat fs{};
            if (name == "." || name == ".." || stat(path.c_str(), &fs) != 0 || !S_ISREG(fs.st_mode) ||
                fs.st_size < 64)
                continue;
            Fd fd(path, O_RDONLY | O_CLOEXEC);
            char magic[4]{};
            if (fd.n >= 0 && pread(fd.n, magic, 4, 0) == 4 && !memcmp(magic, "MSCF", 4))
                cabs.push_back(path);
        }
        std::sort(cabs.begin(), cabs.end());
    } else
        cabs.push_back(a[3]);
    require(cabs.size() <= 20000, "too many cabinets under " + a[3]);
    for (const auto &path : cabs) {
        Fd fd(path, O_RDONLY | O_CLOEXEC);
        if (fd.n < 0)
            continue;
        std::vector<uint8_t> mum;
        try {
            Cabinet cab(fd.n);
            bool listed = false;
            for (size_t i = 0; i < cab.count() && !listed; ++i)
                listed = lowercase(cab.name(i)) == "update.mum";
            if (!listed)
                continue;
            mum = cab.member("update.mum", 16U << 20);
        } catch (const std::exception &) {
            continue; // not a package cabinet
        }
        Offer o;
        o.path = path;
        bool on_demand = false;
        auto action = package_indexes(mum, &on_demand, &o.package);
        if (action.capabilities.empty())
            continue;
        // name~token~arch~language~version: only packages for the image's architecture.
        auto first = o.package.find('~'), second = first == S::npos ? S::npos : o.package.find('~', first + 1);
        if (second == S::npos ||
            lowercase(o.package.substr(second + 1, o.package.find('~', second + 1) - second - 1)) != arch)
            continue;
        o.provides = action.capabilities;
        o.depends = action.capability_dependencies;
        o.satellites = std::search(mum.begin(), mum.end(), satellite_tag.begin(), satellite_tag.end()) != mum.end();
        offers.push_back(std::move(o));
    }
    auto find_offer = [&](const S &wanted) -> const Offer * {
        const Offer *found = nullptr;
        for (const auto &o : offers)
            for (const auto &[_, identity] : o.provides)
                if (capability_matches(wanted, identity)) {
                    require(!found || found->package == o.package,
                            "several packages under " + a[3] + " declare capability " + wanted);
                    found = &o;
                }
        return found;
    };
    // Dependencies first; each package once.
    std::vector<const Offer *> order;
    std::set<S> visiting;
    std::function<void(const S &)> visit = [&](const S &wanted) {
        if (has(wanted))
            return;
        auto *o = find_offer(wanted);
        require(o != nullptr, "capability not found under " + a[3] + ": " + wanted);
        if (std::find(order.begin(), order.end(), o) != order.end())
            return;
        require(visiting.insert(o->package).second, "capability dependency cycle at " + wanted);
        // DISM installs such a capability with its WOW64 and language
        // satellites, and only from a UUP source ("Skip non UUP local source
        // when installing FOD with satellite": Tpm.TpmDiagnostics 26100).
        require(!o->satellites, "capability " + wanted + " has architecture or language satellites (" + o->package +
                                    "), which add-capability does not install yet");
        for (const auto &[_, identity] : o->depends)
            visit(identity);
        order.push_back(o);
    };
    J out;
    out["capability"] = a[2];
    out["installed"] = J(Json::arrayValue);
    if (has(a[2])) {
        out["already_installed"] = true;
        return out;
    }
    visit(a[2]);
    for (const auto *o : order) {
        J r = image_add_package({"add-package", a[1], o->path});
        r["cabinet"] = o->path;
        out["installed"].append(std::move(r));
    }
    return out;
}
// An offline registry key as reg.exe names it: the hive and the path inside it
// (empty for the hive's root). HKLM\SOFTWARE, SYSTEM, SAM, SECURITY, COMPONENTS
// and DRIVERS are the files in System32\config; HKU\.DEFAULT is config\DEFAULT,
// HKU\DefaultUser the default profile's Users\Default\NTUSER.DAT.
struct OfflineKey {
    S hive, root, path;
};
OfflineKey offline_key(const S &key) {
    S k = key;
    if (lowercase(k).starts_with("hkey_local_machine\\"))
        k = "HKLM" + k.substr(18);
    else if (lowercase(k).starts_with("hkey_users\\"))
        k = "HKU" + k.substr(10);
    while (k.size() > 1 && k.back() == '\\')
        k.pop_back();
    const auto lower = lowercase(k);
    static const std::vector<std::pair<S, S>> roots{
        {"HKLM\\SOFTWARE", "SOFTWARE"}, {"HKLM\\SYSTEM", "SYSTEM"},         {"HKLM\\SAM", "SAM"},
        {"HKLM\\SECURITY", "SECURITY"}, {"HKLM\\COMPONENTS", "COMPONENTS"}, {"HKLM\\DRIVERS", "DRIVERS"},
        {"HKU\\.DEFAULT", "DEFAULT"},   {"HKU\\DefaultUser", "NTUSER"}};
    for (const auto &[root, hive] : roots) {
        const auto prefix = lowercase(root);
        if (lower == prefix || lower.starts_with(prefix + "\\")) {
            OfflineKey out{hive, root, lower == prefix ? S{} : k.substr(prefix.size() + 1)};
            require(out.path.size() <= 8192 && out.path.find("\\\\") == S::npos && !out.path.starts_with('\\') &&
                        out.path.find('\0') == S::npos,
                    "invalid registry key: " + key);
            return out;
        }
    }
    throw std::runtime_error("KEY must be under HKLM\\SOFTWARE, HKLM\\SYSTEM, HKLM\\SAM, HKLM\\SECURITY, "
                             "HKLM\\COMPONENTS, HKLM\\DRIVERS, HKU\\.DEFAULT or HKU\\DefaultUser: " +
                             key);
}
// SYSTEM's CurrentControlSet is the control set Select\Current names.
S resolve_control_set(const HiveEdit &h, const OfflineKey &key) {
    const auto first = key.path.substr(0, key.path.find('\\'));
    if (key.hive != "SYSTEM" || lowercase(first) != "currentcontrolset")
        return key.path;
    return current_control_set(h) + key.path.substr(first.size());
}
// The path HiveEdit takes for the values of a key, and the name reg.exe gives it.
S values_path(const S &path) { return path.empty() ? S(HiveEdit::root) : path; }
S full_key_name(const OfflineKey &key, const S &path) { return key.root + (path.empty() ? S{} : "\\" + path); }
// UTF-16LE registry text up to its first NUL; unpaired surrogates become U+FFFD.
S registry_utf8(const uint8_t *p, size_t n) {
    S out;
    auto put = [&](uint32_t c) {
        if (c < 0x80)
            out += char(c);
        else if (c < 0x800) {
            out += char(0xc0 | c >> 6);
            out += char(0x80 | (c & 0x3f));
        } else if (c < 0x10000) {
            out += char(0xe0 | c >> 12);
            out += char(0x80 | ((c >> 6) & 0x3f));
            out += char(0x80 | (c & 0x3f));
        } else {
            out += char(0xf0 | c >> 18);
            out += char(0x80 | ((c >> 12) & 0x3f));
            out += char(0x80 | ((c >> 6) & 0x3f));
            out += char(0x80 | (c & 0x3f));
        }
    };
    for (size_t i = 0; i + 1 < n; i += 2) {
        uint32_t c = p[i] | p[i + 1] << 8;
        if (!c)
            break;
        if (c >= 0xd800 && c < 0xdc00 && i + 3 < n) {
            uint32_t d = p[i + 2] | p[i + 3] << 8;
            if (d >= 0xdc00 && d < 0xe000) {
                put(0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00));
                i += 2;
                continue;
            }
        }
        put(c >= 0xd800 && c < 0xe000 ? 0xfffd : c);
    }
    return out;
}
J registry_value_json(const S &name, const HiveValue &v) {
    static const char *const names[] = {"REG_NONE",
                                        "REG_SZ",
                                        "REG_EXPAND_SZ",
                                        "REG_BINARY",
                                        "REG_DWORD",
                                        "REG_DWORD_BIG_ENDIAN",
                                        "REG_LINK",
                                        "REG_MULTI_SZ",
                                        "REG_RESOURCE_LIST",
                                        "REG_FULL_RESOURCE_DESCRIPTOR",
                                        "REG_RESOURCE_REQUIREMENTS_LIST",
                                        "REG_QWORD"};
    J o;
    o["name"] = name;
    o["type_id"] = Json::UInt(v.type);
    o["type"] = v.type < 12 ? S(names[v.type]) : "0x" + [&] {
        char t[16];
        std::snprintf(t, sizeof t, "%x", v.type);
        return S(t);
    }();
    S hex;
    for (auto c : v.bytes) {
        hex += "0123456789abcdef"[c >> 4];
        hex += "0123456789abcdef"[c & 15];
    }
    o["hex"] = hex;
    const auto &b = v.bytes;
    if (v.type == 1 || v.type == 2 || v.type == 6)
        o["data"] = registry_utf8(b.data(), b.size());
    else if (v.type == 7) {
        o["data"] = J(Json::arrayValue);
        for (size_t i = 0; i + 1 < b.size();) {
            size_t end = i;
            while (end + 1 < b.size() && (b[end] || b[end + 1]))
                end += 2;
            if (end == i)
                break; // the terminating empty string
            o["data"].append(registry_utf8(b.data() + i, end - i));
            i = end + 2;
        }
    } else if (v.type == 4 && b.size() == 4)
        o["data"] = Json::UInt(b[0] | b[1] << 8 | b[2] << 16 | uint32_t(b[3]) << 24);
    else if (v.type == 5 && b.size() == 4)
        o["data"] = Json::UInt(b[3] | b[2] << 8 | b[1] << 16 | uint32_t(b[0]) << 24);
    else if (v.type == 11 && b.size() == 8) {
        uint64_t n = 0;
        for (int i = 7; i >= 0; --i)
            n = n << 8 | b[i];
        o["data"] = Json::UInt64(n);
    } else
        o["data"] = J(Json::nullValue);
    return o;
}
// `reg query KEY` on an offline image: the key's subkey names and its values
// (type, decoded data where the type has a text or number form, raw hex).
J image_reg_list(const std::vector<S> &a) {
    bool with_subkey_values = false;
    std::set<S> filter_names;
    if (a.size() == 4 && a[3] == "--subkey-values") {
        with_subkey_values = true;
    } else if (a.size() == 4 && a[3].rfind("--subkey-values=", 0) == 0) {
        with_subkey_values = true;
        S list = a[3].substr(16);
        size_t pos = 0;
        while (pos <= list.size()) {
            size_t comma = list.find(',', pos);
            S item = list.substr(pos, comma == S::npos ? S::npos : comma - pos);
            if (!item.empty()) filter_names.insert(lowercase(item));
            if (comma == S::npos) break;
            pos = comma + 1;
        }
    } else {
        require(a.size() == 3, "usage: wintool image reg-list DISK KEY [--subkey-values[=Name1,Name2]]");
    }
    const auto key = offline_key(a[2]);
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    HiveEdit h(image.hive(key.hive));
    const auto path = resolve_control_set(h, key);
    require(path.empty() || h.has_key(path), "registry key not found: " + a[2]);
    J out;
    out["hive"] = key.hive;
    out["key"] = full_key_name(key, path);
    out["subkeys"] = J(Json::arrayValue);
    auto subkeys = h.children(path);
    std::sort(subkeys.begin(), subkeys.end(), [](const S &x, const S &y) { return lowercase(x) < lowercase(y); });
    for (const auto &s : subkeys)
        out["subkeys"].append(s);
    out["values"] = J(Json::arrayValue);
    for (const auto &name : h.values(values_path(path)))
        if (auto v = h.read(values_path(path), name))
            out["values"].append(registry_value_json(name, *v));
    if (with_subkey_values) {
        out["subkey_values"] = J(Json::objectValue);
        for (const auto &s : subkeys) {
            const S child_path = path.empty() ? s : (path + "\\" + s);
            J vals(Json::arrayValue);
            for (const auto &name : h.values(child_path)) {
                if (!filter_names.empty() && !filter_names.count(lowercase(name))) continue;
                if (auto v = h.read(child_path, name)) {
                    J entry = registry_value_json(name, *v);
                    if (!filter_names.empty()) entry.removeMember("hex");
                    vals.append(std::move(entry));
                }
            }
            out["subkey_values"][s] = std::move(vals);
        }
    }
    return out;
}
// Undo what earlier wintool versions got wrong in an image, as long as it has
// not booted yet:
// - big values written as one cell, in every hive wintool writes. Windows
//   deletes them when it loads the hive (unsplit_big_values()).
// - deployments with a staged mark only. The scavenger of the first boot deletes
//   them, and the serviced content of disabled features with them.
// A hive that cannot be read is reported and the others are still done.
J image_repair_hives(const std::vector<S> &a) {
    require(a.size() == 2 || (a.size() == 3 && a[2] == "--check"),
            "usage: wintool image repair-hives DISK [--check]");
    const bool check = a.size() == 3;
    Fd disk(a[1], (check ? O_RDONLY : O_RDWR) | O_CLOEXEC | O_NONBLOCK);
    auto raw = check ? open_disk(disk.n) : open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    std::vector<S> names{"SYSTEM", "SOFTWARE", "SCHEMA", "COMPONENTS", "DRIVERS", "DEFAULT"};
    for (const auto &name : image.user_profile_hives())
        names.push_back(name);
    J out;
    out["values"] = J(Json::arrayValue);
    bool changed = false;
    for (const auto &name : names) {
        std::vector<uint8_t> before;
        std::vector<UnsplitValue> found;
        try {
            before = image.hive(name);
            found = unsplit_big_values(before);
        } catch (const std::exception &e) {
            out["errors"][name] = e.what();
            continue;
        }
        std::vector<uint8_t> after;
        if (!found.empty())
            after = compact_hive(before);
        if (name == "COMPONENTS") {
            HiveEdit components(after.empty() ? before : after);
            const auto added = add_payload_marks(components);
            out["payload_marks"] = Json::UInt64(added);
            if (added)
                after = components.finish();
        }
        if (!check && !after.empty()) {
            image.replace_hive(name, before, after);
            changed = true;
        }
        for (const auto &v : found) {
            J item;
            item["hive"] = name;
            item["key"] = v.key;
            item["name"] = v.name;
            item["size"] = v.size;
            out["values"].append(item);
        }
    }
    if (changed)
        raw->sync();
    out["changed"] = changed;
    return out;
}
// `reg add KEY /f` without a value: create the key (and missing parents).
J image_reg_create_key(const std::vector<S> &a) {
    require(a.size() == 3, "usage: wintool image reg-create-key DISK KEY");
    const auto key = offline_key(a[2]);
    require(!key.path.empty(), "cannot create a hive root: " + a[2]);
    J out;
    out["hive"] = key.hive;
    out["changed"] = edit_offline_hive(a[1], key.hive, [&](HiveEdit &h) {
        const auto path = resolve_control_set(h, key);
        out["key"] = key.root + "\\" + path;
        const bool existed = h.has_key(path);
        out["action"] = existed ? "unchanged" : "created_key";
        if (existed)
            return false;
        h.ensure(path);
        return true;
    });
    return out;
}
// `reg delete KEY /f`: the key and everything under it; never a hive root.
J image_reg_delete_key(const std::vector<S> &a) {
    require(a.size() == 3, "usage: wintool image reg-delete-key DISK KEY");
    const auto key = offline_key(a[2]);
    require(!key.path.empty(), "cannot delete a hive root: " + a[2]);
    J out;
    out["hive"] = key.hive;
    out["changed"] = edit_offline_hive(a[1], key.hive, [&](HiveEdit &h) {
        const auto path = resolve_control_set(h, key);
        out["key"] = key.root + "\\" + path;
        require(h.has_key(path), "registry key not found: " + a[2]);
        h.delete_key_tree(path);
        out["action"] = "deleted_key";
        return true;
    });
    return out;
}
// `reg delete KEY /v NAME /f` (an empty NAME is the default value, /ve).
// The key stays even when it loses its last value.
J image_reg_delete_value(const std::vector<S> &a) {
    require(a.size() == 4, "usage: wintool image reg-delete-value DISK KEY NAME");
    const auto key = offline_key(a[2]);
    J out;
    out["hive"] = key.hive;
    out["name"] = a[3];
    out["changed"] = edit_offline_hive(a[1], key.hive, [&](HiveEdit &h) {
        const auto path = resolve_control_set(h, key);
        out["key"] = full_key_name(key, path);
        require(h.has_key(values_path(path)), "registry key not found: " + a[2]);
        require(h.retire_value(values_path(path), a[3], true), "registry value not found: " + a[3]);
        out["action"] = "deleted_value";
        return true;
    });
    return out;
}
// `reg add KEY /v NAME /t TYPE /d DATA /f` on an offline image, KEY as for
// reg-list (CurrentControlSet is Select\Current's control set). A missing
// key is created with its parent's security. REG_MULTI_SZ items are separated
// by a literal \0, REG_BINARY is hex, REG_DWORD and REG_QWORD decimal or 0x hex.
J image_set_registry(const std::vector<S> &a) {
    require(a.size() == 6, "usage: wintool image set-registry DISK KEY NAME TYPE DATA");
    const auto offline = offline_key(a[2]);
    const auto &hive = offline.hive;
    const auto &name = a[3], &data = a[5];
    auto type_name = a[4];
    for (auto &c : type_name)
        c = char(std::toupper(static_cast<unsigned char>(c)));
    auto number = [&](uint64_t max) {
        errno = 0;
        char *end = nullptr;
        auto v = std::strtoull(data.c_str(), &end, 0);
        require(!data.empty() && data[0] != '-' && !errno && end && !*end && v <= max,
                "invalid " + type_name + " data: " + data);
        return v;
    };
    HiveValue value;
    if (type_name == "REG_SZ" || type_name == "REG_EXPAND_SZ")
        value = {type_name == "REG_SZ" ? 1U : 2U, reg_utf16(data)};
    else if (type_name == "REG_DWORD")
        value = reg_dword(uint32_t(number(0xffffffffULL)));
    else if (type_name == "REG_QWORD") {
        auto v = number(~0ULL);
        value.type = 11;
        for (int i = 0; i < 8; ++i)
            value.bytes.push_back(uint8_t(v >> (8 * i)));
    } else if (type_name == "REG_MULTI_SZ") {
        value.type = 7;
        size_t start = 0;
        while (!data.empty()) {
            auto end = data.find("\\0", start);
            auto item = reg_utf16(data.substr(start, end == S::npos ? S::npos : end - start));
            value.bytes.insert(value.bytes.end(), item.begin(), item.end());
            if (end == S::npos)
                break;
            start = end + 2;
        }
        value.bytes.push_back(0);
        value.bytes.push_back(0);
    } else if (type_name == "REG_BINARY") {
        value.type = 3;
        require(data.size() % 2 == 0 && data.find_first_not_of("0123456789abcdefABCDEF") == S::npos,
                "invalid REG_BINARY data (hex digits): " + data);
        for (size_t i = 0; i < data.size(); i += 2)
            value.bytes.push_back(uint8_t(std::stoul(data.substr(i, 2), nullptr, 16)));
    } else
        throw std::runtime_error("unsupported registry type: " + a[4]);
    J out;
    out["hive"] = hive;
    out["name"] = name;
    out["type"] = type_name;
    out["changed"] = edit_offline_hive(a[1], hive, [&](HiveEdit &h) {
        const auto resolved = resolve_control_set(h, offline);
        out["key"] = full_key_name(offline, resolved);
        const auto path = values_path(resolved);
        const bool existed = h.has_key(path);
        const auto before = existed ? h.read(path, name) : std::nullopt;
        out["action"] = !existed ? "created_key" : !before ? "created" : *before == value ? "unchanged" : "replaced";
        if (before && *before == value)
            return false;
        h.set(path, name, value);
        return true;
    });
    return out;
}
// `certutil -addstore STORE CERT` for the image's LocalMachine stores (ROOT, CA,
// TrustedPublisher, TrustedPeople, Disallowed): SOFTWARE\Microsoft\SystemCertificates\
// <store>\Certificates\<SHA-1 thumbprint>, whose Blob holds the serialized
// properties CERT_SHA1_HASH_PROP_ID (3) and CERT_CERT_PROP_ID (32, the DER
// certificate), each as id, 1, length, data, as the image's own CA store keeps
// its intermediates. The certificate is DER or PEM.
struct Certificate {
    S thumbprint;
    J about;
    std::vector<uint8_t> der, blob;
};
Certificate read_certificate(const S &path) {
    std::vector<uint8_t> der;
    {
        std::ifstream f(path, std::ios::binary);
        require(bool(f), "cannot read " + path);
        der.assign(std::istreambuf_iterator<char>(f), {});
    }
    require(!der.empty() && der.size() <= (1U << 20), "invalid certificate file size: " + path);
    using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;
    X509Ptr cert(nullptr, X509_free);
    if (der[0] == 0x30) {
        const unsigned char *p = der.data();
        cert.reset(d2i_X509(nullptr, &p, long(der.size())));
        require(cert && p == der.data() + der.size(), "not a DER certificate: " + path);
    } else {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new_mem_buf(der.data(), int(der.size())), BIO_free);
        cert.reset(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
        require(bool(cert), "not a DER or PEM certificate: " + path);
        unsigned char *out = nullptr;
        int n = i2d_X509(cert.get(), &out);
        require(n > 0, "cannot encode certificate");
        der.assign(out, out + n);
        OPENSSL_free(out);
    }
    unsigned char sha1[EVP_MAX_MD_SIZE];
    unsigned int sha1_len = 0;
    require(EVP_Digest(der.data(), der.size(), sha1, &sha1_len, EVP_sha1(), nullptr) && sha1_len == 20,
            "SHA-1 of the certificate");
    S thumbprint;
    for (unsigned i = 0; i < sha1_len; ++i) {
        char h[3];
        std::snprintf(h, sizeof h, "%02X", sha1[i]);
        thumbprint += h;
    }
    auto text = [](auto print) {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
        print(bio.get());
        char *data = nullptr;
        auto n = BIO_get_mem_data(bio.get(), &data);
        return S(data, size_t(n > 0 ? n : 0));
    };
    J out;
    out["thumbprint"] = thumbprint;
    out["subject"] = text([&](BIO *b) { X509_NAME_print_ex(b, X509_get_subject_name(cert.get()), 0, XN_FLAG_RFC2253); });
    out["issuer"] = text([&](BIO *b) { X509_NAME_print_ex(b, X509_get_issuer_name(cert.get()), 0, XN_FLAG_RFC2253); });
    out["not_before"] = text([&](BIO *b) { ASN1_TIME_print(b, X509_get0_notBefore(cert.get())); });
    out["not_after"] = text([&](BIO *b) { ASN1_TIME_print(b, X509_get0_notAfter(cert.get())); });
    // A board without a set clock checks signatures before not_before: say so.
    if (ASN1_TIME_cmp_time_t(X509_get0_notBefore(cert.get()), std::time(nullptr)) > 0)
        out["warning"] = "not valid before " + out["not_before"].asString() + " (later than this host's clock)";
    auto property = [](std::vector<uint8_t> &blob, uint32_t id, std::span<const uint8_t> data) {
        for (uint32_t v : {id, 1U, uint32_t(data.size())})
            for (int i = 0; i < 4; ++i)
                blob.push_back(uint8_t(v >> (8 * i)));
        blob.insert(blob.end(), data.begin(), data.end());
    };
    std::vector<uint8_t> blob;
    property(blob, 3, std::span<const uint8_t>(sha1, sha1_len));
    property(blob, 32, der);
    return {thumbprint, out, std::move(der), std::move(blob)};
}
// Adds the names to `stores`, as Windows spells them and each once.
void add_certificate_store(std::vector<S> &stores, const S &name) {
    static const std::vector<S> known{"ROOT", "CA", "TrustedPublisher", "TrustedPeople", "Disallowed"};
    auto it = std::find_if(known.begin(), known.end(), [&](const S &k) { return lowercase(k) == lowercase(name); });
    require(it != known.end(), "unsupported certificate store: " + name +
                                   " (ROOT, CA, TrustedPublisher, TrustedPeople, Disallowed)");
    if (std::find(stores.begin(), stores.end(), *it) == stores.end())
        stores.push_back(*it);
}
// What was done in each store; `h` is SOFTWARE.
J put_certificate(HiveEdit &h, const Certificate &cert, const std::vector<S> &stores, bool &changed) {
    J rows(Json::arrayValue);
    for (const auto &store : stores) {
        const S base = "Microsoft\\SystemCertificates\\" + store;
        const S key = base + "\\Certificates\\" + cert.thumbprint;
        J row;
        row["store"] = store;
        const bool existed = h.has_key(key);
        const auto before = existed ? h.read(key, "Blob") : std::nullopt;
        bool same = false;
        if (before && before->type == 3) {
            // Windows adds properties of its own; the certificate is what must match.
            for (size_t i = 0; i + 12 <= before->bytes.size();) {
                uint32_t id = 0, len = 0;
                for (int j = 0; j < 4; ++j) {
                    id |= uint32_t(before->bytes[i + j]) << (8 * j);
                    len |= uint32_t(before->bytes[i + 8 + j]) << (8 * j);
                }
                if (len > before->bytes.size() - i - 12)
                    break;
                if (id == 32)
                    same = std::equal(cert.der.begin(), cert.der.end(), before->bytes.begin() + i + 12,
                                      before->bytes.begin() + i + 12 + len) &&
                           len == cert.der.size();
                i += 12 + len;
            }
        }
        if (same)
            row["action"] = "present";
        else {
            if (!h.has_key(base)) {
                h.ensure(base + "\\CRLs");
                h.ensure(base + "\\CTLs");
            }
            h.set(key, "Blob", HiveValue{3, cert.blob});
            row["action"] = before ? "replaced" : "added";
            changed = true;
        }
        rows.append(row);
    }
    return rows;
}
J image_add_certificate(const std::vector<S> &a) {
    require(a.size() >= 4, "usage: wintool image add-certificate DISK CERT STORE [STORE ...]");
    const auto cert = read_certificate(a[2]);
    std::vector<S> stores;
    for (size_t i = 3; i < a.size(); ++i)
        add_certificate_store(stores, a[i]);
    J out = cert.about;
    out["changed"] = edit_offline_hive(a[1], "SOFTWARE", [&](HiveEdit &h) {
        bool changed = false;
        out["stores"] = put_certificate(h, cert, stores, changed);
        return changed;
    });
    return out;
}
// A folder of driver packages with a manifest.json, as the DroidVM and AuxiliaryOS Apps bring one:
//   "drivers": [{"id", "path" (drivers/<id>), "rootDevice", "cert", "set", "replaces": [INF]}], "cert": FILE,
//   "certs": [FILE | {"path", "stores"}]
// Drivers of one "set" only work together in the same version. "replaces": INFs of the same provider that the driver
// takes the place of, such as an extension that is part of it now: they go out of the image with it.
struct DriverPacks {
    using Certs = std::vector<std::pair<S, std::vector<S>>>; // and the stores that each belongs in
    struct Driver {
        S id, root_device, set, dir;
        std::vector<S> infs;
        Certs certs; // what it may be signed with
        std::vector<S> replaces;
        bool from_manifest = false;
    };
    std::vector<Driver> drivers;
    std::map<S, Certs> certs;         // of each folder
    std::map<S, std::set<S>> members; // the INFs of each set
};
S inf_name(const S &path) {
    return lowercase(std::filesystem::path(path).filename().string());
}
S inf_version(const S &path) {
    std::ifstream f(path, std::ios::binary);
    require(bool(f), "cannot read " + path);
    const std::vector<uint8_t> bytes(std::istreambuf_iterator<char>(f), {});
    const auto info = driver_inf_version(bytes);
    const auto &v = info.version;
    return std::to_string(v[0]) + "." + std::to_string(v[1]) + "." + std::to_string(v[2]) + "." + std::to_string(v[3]);
}
// A driver takes the place of the one with its ID from a folder before.
// manifest.json is optional: when present it governs the pack; when absent, every folder with INF files
// becomes a driver (id = folder name), certificates/ is loaded if present, and windows-drivers-replaces.txt
// is applied if present.
void read_driver_pack(DriverPacks &packs, const S &dir) {
    namespace fs = std::filesystem;
    const int dir_fd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0)
        driver_pack_invalid(dir, std::strerror(errno));
    close(dir_fd);

    const fs::path root_canon = canonical_pack_root(dir);
    std::error_code ec;
    const auto manifest_opt = find_top_level_ci(dir, "manifest.json", root_canon);
    const bool has_manifest = manifest_opt.has_value();

    if (!has_manifest) {
        validate_pack_tree(dir, root_canon);
        std::vector<S> all_infs;
        try {
            all_infs = driver_infs(dir, true);
        } catch (const fs::filesystem_error &e) {
            driver_pack_invalid(e.path1().empty() ? dir : e.path1().string(), e.code().message());
        }
        if (all_infs.empty())
            throw UserError("driver_not_found", "no driver (.inf file) in " + dir, {{"name", dir}});

        const fs::path root_norm = fs::path(dir).lexically_normal();
        auto folder_basename = [](const fs::path &p) -> S {
            fs::path n = p.lexically_normal();
            if (!n.has_filename() && n.has_parent_path())
                n = n.parent_path();
            S name = n.filename().string();
            if (name.empty() || name == "." || name == "..") {
                std::error_code cec;
                const fs::path c = fs::weakly_canonical(p, cec);
                if (!cec && !c.filename().empty())
                    name = c.filename().string();
            }
            return name.empty() ? p.string() : name;
        };

        std::map<fs::path, std::vector<S>> by_dir;
        for (const auto &inf : all_infs)
            by_dir[fs::path(inf).parent_path().lexically_normal()].push_back(inf);
        std::map<S, size_t> name_counts;
        for (const auto &[folder, _] : by_dir)
            ++name_counts[folder_basename(folder)];

        DriverPacks::Certs certs;
        if (const auto certs_opt = find_top_level_ci(dir, "certificates", root_canon);
            certs_opt && fs::is_directory(*certs_opt, ec)) {
            const fs::path &certs_dir = *certs_opt;
            std::vector<fs::path> cert_files;
            for (const auto &entry : fs::directory_iterator(certs_dir, ec)) {
                if (ec)
                    driver_pack_invalid(certs_dir.string(), ec.message());
                std::error_code fe;
                if (entry.is_symlink(fe) || fe)
                    (void)validate_pack_path(entry.path(), root_canon);
                if (!entry.is_regular_file(fe))
                    continue;
                const S ext = lowercase(entry.path().extension().string());
                if (ext == ".cer" || ext == ".crt" || ext == ".pem" || ext == ".der")
                    cert_files.push_back(entry.path());
            }
            if (ec)
                driver_pack_invalid(certs_dir.string(), ec.message());
            std::sort(cert_files.begin(), cert_files.end());
            for (const auto &cf : cert_files)
                certs.push_back({cf.string(), {"ROOT", "TrustedPublisher"}});
        }

        std::map<fs::path, std::vector<S>> replaces_by_dir;
        if (const auto replaces_opt = find_top_level_ci(dir, "windows-drivers-replaces.txt", root_canon)) {
            for (const auto &[folder, inf] : read_driver_replaces(replaces_opt->string(), root_canon)) {
                auto &list = replaces_by_dir[(root_norm / folder).lexically_normal()];
                if (std::find(list.begin(), list.end(), inf) == list.end())
                    list.push_back(inf);
            }
        }

        for (auto &[folder, infs] : by_dir) {
            const S base_name = folder_basename(folder);
            S id = base_name;
            if (name_counts[base_name] > 1) {
                std::error_code rec;
                const fs::path rel = fs::relative(folder, root_norm, rec);
                if (!rec && !rel.empty() && rel != ".")
                    id = rel.generic_string();
            }
            DriverPacks::Driver driver{id, "", "", dir, std::move(infs), certs, {}, /*from_manifest=*/false};
            if (const auto it = replaces_by_dir.find(folder); it != replaces_by_dir.end())
                driver.replaces = it->second;
            const auto at = std::find_if(packs.drivers.begin(), packs.drivers.end(),
                                         [&](const auto &d) { return lowercase(d.id) == lowercase(driver.id); });
            if (at != packs.drivers.end()) {
                driver_pack_invalid(dir, "duplicate driver id \"" + driver.id + "\" (already provided by " + at->dir + ")");
            }
            packs.drivers.push_back(std::move(driver));
        }
        packs.certs[dir] = std::move(certs);
        return;
    }

    const fs::path manifest_path = *manifest_opt;
    J manifest;
    {
        const auto text = read_pack_text(manifest_path.string(), root_canon);
        Json::CharReaderBuilder b;
        std::unique_ptr<Json::CharReader> r(b.newCharReader());
        S error;
        if (!r->parse(text.data(), text.data() + text.size(), &manifest, &error) || !manifest.isObject() ||
            !manifest["drivers"].isArray())
            driver_pack_invalid(manifest_path.string(), error.empty() ? "it lists no drivers" : error);
    }
    const auto inside = [&](const S &name) {
        const fs::path p(name);
        if (name.empty() || !p.is_relative() ||
            std::any_of(p.begin(), p.end(), [](const fs::path &q) { return q == ".."; }))
            driver_pack_invalid(manifest_path.string(), "not a path in it: " + name);
        const fs::path cand = fs::path(dir) / p;
        std::error_code sec;
        const auto st = fs::symlink_status(cand, sec);
        if (sec == std::errc::no_such_file_or_directory || st.type() == fs::file_type::not_found)
            throw UserError("driver_not_found", "the driver pack lacks " + name, {{"name", name}});
        if (sec)
            driver_pack_invalid(cand.string(), sec.message());
        (void)validate_pack_path(cand, root_canon);
        return cand.string();
    };
    DriverPacks::Certs certs;
    const auto cert = [&](const S &name, const J &stores) {
        const S path = inside(name);
        auto at = std::find_if(certs.begin(), certs.end(), [&](const auto &c) { return c.first == path; });
        if (at == certs.end())
            at = certs.insert(at, {path, {}});
        for (const auto &store : stores)
            add_certificate_store(at->second, store.asString());
        return path;
    };
    for (const auto &c : manifest["certs"])
        (void)(c.isString() ? cert(c.asString(), J()) : cert(c["path"].asString(), c["stores"]));
    if (manifest["cert"].isString())
        (void)cert(manifest["cert"].asString(), J());
    std::vector<std::pair<DriverPacks::Driver, S>> drivers; // and the certificate that it names
    std::set<S> seen_manifest_ids;
    for (const auto &d : manifest["drivers"]) {
        DriverPacks::Driver driver{d["id"].asString(), d["rootDevice"].asString(), d["set"].asString(), dir, {}, {}, {},
                                   /*from_manifest=*/true};
        if (driver.id.empty())
            driver_pack_invalid(manifest_path.string(), "a driver without an ID");
        if (!seen_manifest_ids.insert(lowercase(driver.id)).second)
            driver_pack_invalid(manifest_path.string(), "duplicate driver id \"" + driver.id + "\" in manifest");
        for (const auto &r : d["replaces"]) {
            const S name = r.isString() ? lowercase(r.asString()) : S();
            if (!valid_replaced_inf_name(name))
                driver_pack_invalid(manifest_path.string(),
                                    driver.id + " replaces something that is not the name of an INF");
            driver.replaces.push_back(name);
        }
        const S folder = inside(d["path"].isString() && !d["path"].asString().empty() ? d["path"].asString() : "drivers/" + driver.id);
        validate_pack_tree(folder, root_canon);
        driver.infs = driver_infs(folder, true);
        if (driver.infs.empty())
            throw UserError("driver_not_found", "no driver (.inf file) in " + folder, {{"name", driver.id}});
        if (!driver.set.empty())
            for (const auto &inf : driver.infs)
                packs.members[driver.set].insert(inf_name(inf));
        drivers.emplace_back(std::move(driver), d["cert"].isString() ? cert(d["cert"].asString(), J()) : S());
    }
    for (auto &[_, stores] : certs)
        if (stores.empty())
            stores = {"ROOT", "TrustedPublisher"};
    for (auto &[driver, named] : drivers) {
        for (const auto &c : certs)
            if (named.empty() || c.first == named)
                driver.certs.push_back(c);
        const auto at = std::find_if(packs.drivers.begin(), packs.drivers.end(), [&](const auto &d) { return d.id == driver.id; });
        if (at == packs.drivers.end())
            packs.drivers.push_back(std::move(driver));
        else if (!at->from_manifest)
            driver_pack_invalid(dir, "duplicate driver id \"" + driver.id + "\" (already provided by manifest-less pack " + at->dir + ")");
        else
            *at = std::move(driver);
    }
    packs.certs[dir] = std::move(certs);
}
// The drivers of a pack, the certificates that they are signed with, and the devices that nothing finds by itself: in one
// go, and when one part fails nothing is written. What the image has already is no error.
J image_add_driver_pack(const std::vector<S> &a, UupProgress progress = nullptr) {
    const S usage = "usage: wintool image add-driver-pack DISK DIR... [--only ID]... [--force] [--no-certificates] "
                    "[--no-root-devices] [--progress]";
    require(a.size() >= 3, usage);
    std::vector<S> dirs;
    std::set<S> only;
    bool force = false, certificates = true, root_devices = true;
    for (size_t i = 2; i < a.size(); ++i)
        if (!a[i].starts_with("--"))
            dirs.push_back(a[i]);
        else if (a[i] == "--force")
            force = true;
        else if (a[i] == "--no-certificates")
            certificates = false;
        else if (a[i] == "--no-root-devices")
            root_devices = false;
        else if (a[i] == "--only") {
            require(i + 1 < a.size(), usage);
            only.insert(a[++i]);
        } else
            throw std::runtime_error("unknown option: " + a[i]);
    require(!dirs.empty(), usage);
    DriverPacks pack;
    for (const auto &dir : dirs)
        read_driver_pack(pack, dir);
    for (const auto &id : only)
        if (std::none_of(pack.drivers.begin(), pack.drivers.end(), [&](const auto &d) { return d.id == id; }))
            throw UserError("driver_not_found", "the driver pack has no driver " + id, {{"name", id}});
    if (!only.empty())
        std::erase_if(pack.drivers, [&](const auto &d) { return !only.contains(d.id); });
    // One from a folder before that a driver of a later one replaces is not added first.
    std::set<S> replaced;
    for (const auto &d : pack.drivers)
        for (const auto &inf : d.replaces)
            if (std::none_of(d.infs.begin(), d.infs.end(), [&](const S &own) { return inf_name(own) == inf; }))
                replaced.insert(inf);
    std::erase_if(pack.drivers, [&](const auto &d) {
        return std::all_of(d.infs.begin(), d.infs.end(), [&](const S &inf) { return replaced.contains(inf_name(inf)); });
    });
    require(!pack.drivers.empty(), "invalid driver pack: it lists no drivers");
    // One certificate can be there under several names.
    std::vector<std::pair<Certificate, std::vector<S>>> certs;
    DriverPacks::Certs wanted;
    std::set<S> from;
    for (const auto &d : pack.drivers)
        if (!only.empty())
            wanted.insert(wanted.end(), d.certs.begin(), d.certs.end());
        else if (from.insert(d.dir).second) // all of a folder that is used
            wanted.insert(wanted.end(), pack.certs[d.dir].begin(), pack.certs[d.dir].end());
    if (certificates)
        for (const auto &[path, stores] : wanted) {
            auto cert = read_certificate(path);
            auto at = std::find_if(certs.begin(), certs.end(), [&](const auto &c) { return c.first.thumbprint == cert.thumbprint; });
            if (at == certs.end())
                at = certs.insert(at, {std::move(cert), {}});
            for (const auto &store : stores)
                add_certificate_store(at->second, store);
        }
    size_t infs = 0;
    std::vector<S> roots;
    for (const auto &d : pack.drivers) {
        infs += d.infs.size();
        if (root_devices && !d.root_device.empty() && std::none_of(roots.begin(), roots.end(), [&](const S &r) { return lowercase(r) == lowercase(d.root_device); }))
            roots.push_back(d.root_device);
    }

    const auto run = [&](ServicingDisk &image, DriverHives &hives, const char *phase) {
        const auto tell = [&](size_t done, const S &item) {
            J e;
            e["phase"] = phase;
            e["done"] = Json::UInt64(done);
            e["total"] = Json::UInt64(infs);
            if (!item.empty())
                e["item"] = item;
            emit_progress_json(e, progress);
        };
        J out;
        bool changed = false;
        out["certificates"] = J(Json::arrayValue);
        for (const auto &[cert, stores] : certs) {
            J row = cert.about;
            row["stores"] = put_certificate(hives.software, cert, stores, changed);
            out["certificates"].append(row);
        }
        out["drivers"] = J(Json::arrayValue);
        size_t done = 0, added = 0;
        for (const auto &d : pack.drivers)
            for (const auto &inf : d.infs) {
                const S name = std::filesystem::path(inf).filename().string();
                tell(done++, name);
                J row;
                try {
                    row = add_driver_package(image, hives.system, hives.software, hives.drivers_edit(), inf, force);
                    const bool row_changed = !row.isMember("changed") || row["changed"].asBool();
                    row.removeMember("changed");
                    if (row_changed) {
                        row["status"] = "added";
                        ++added;
                    } else {
                        row["status"] = "present";
                    }
                } catch (const DriverPresent &e) {
                    row["driver_store_name"] = e.package;
                    row["original_file_name"] = name;
                    row["status"] = "present";
                }
                row["id"] = d.id;
                row["from"] = d.dir;
                out["drivers"].append(row);
            }
        tell(infs, "");
        // After the new ones: a service that both have stays, and is theirs then.
        std::set<S> given;
        for (const auto &row : out["drivers"])
            given.insert(lowercase(row["driver_store_name"].asString()));
        out["removed"] = J(Json::arrayValue);
        for (const auto &d : pack.drivers)
            for (const auto &inf : d.replaces) {
                const auto by = std::find_if(out["drivers"].begin(), out["drivers"].end(), [&](const J &row) { return row["id"] == d.id; });
                for (const auto &old : replaced_drivers(hives.system, hives.drivers_edit(), inf, (*by)["driver_store_name"].asString())) {
                    // The names of a trial and of the real run are the same.
                    J row = remove_driver_package(image, hives.system, hives.software, hives.drivers_edit(), old);
                    require(!given.contains(lowercase(row["driver_store_name"].asString())),
                            "invalid driver pack: " + d.id + " replaces " + inf + ", which the pack has as well");
                    row["original_file_name"] = inf;
                    row["replaced_by"] = d.id;
                    out["removed"].append(row);
                    changed = true;
                }
            }
        // The versions that a set has now: what this gives, and what the image has of the others.
        const auto stored = stored_driver_versions(hives.system, hives.drivers_edit());
        for (const auto &[set, members] : pack.members) {
            if (std::none_of(pack.drivers.begin(), pack.drivers.end(), [&](const auto &d) { return d.set == set; }))
                continue;
            std::map<S, S> versions;
            for (const auto &inf : members)
                if (const auto at = stored.find(inf); at != stored.end())
                    versions.insert(*at);
            for (const auto &d : pack.drivers)
                if (d.set == set)
                    for (const auto &inf : d.infs)
                        versions[inf_name(inf)] = inf_version(inf);
            S list;
            std::set<S> different;
            for (const auto &[inf, version] : versions) {
                list += (list.empty() ? "" : ", ") + inf + " " + version;
                different.insert(version);
            }
            if (different.size() > 1)
                throw UserError("driver_invalid", "the drivers of the set " + set + " must have the same version: " + list,
                                {{"name", set}, {"reason", "its drivers must have the same version: " + list}});
        }
        out["root_devices"] = J(Json::arrayValue);
        for (const auto &id : roots) {
            J row;
            row["hardware_id"] = id;
            row["action"] = "present";
            if (find_root_device(hives.system, id).empty()) {
                row = add_root_device(hives.system, hives.drivers_edit(), id);
                row["action"] = "added";
                changed = true;
            }
            out["root_devices"].append(row);
        }
        J rows = out["drivers"];
        for (const auto &row : out["removed"])
            rows.append(row);
        out["device_names"] = driver_device_names(read_device_display_names(hives.system), rows);
        out["changed"] = changed || added;
        return out;
    };
    {
        Fd ro(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk trial(ro.n);
        DriverHives hives(trial);
        J out = run(trial, hives, "check_drivers");
        if (!out["changed"].asBool())
            return out;
        hives.check();
    }
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    return wt_rollback::run_with_disk_rollback(
        *raw, "add_driver_pack", [] { wt_ntfs_bcache_invalidate(); },
        [&](RollbackDisk &guarded) {
            const auto layout = read_layout(guarded);
            ServicingDisk image(layout);
            load_rollback_free_bitmap(guarded, image);
            DriverHives hives(image);
            J out = run(image, hives, "add_drivers");
            hives.write(image);
            return out;
        });
}
// The script `image stage-driver` leaves in \Windows\wintool: it runs as SYSTEM
// before logon and imports every staged package folder that has no .done
// marker with pnputil, as an online `pnputil /add-driver /subdirs /install`.
// Started by Winlogon from HKLM\SYSTEM\Setup CmdLine ("winlogon": it puts
// SetupType 0 and an empty CmdLine back before anything else, so it runs once
// whether Winlogon then continues or restarts) or, while Windows setup has not
// finished, by Setup\Scripts\SetupComplete.cmd ("setupcomplete").
static const char first_boot_script[] =
    "@echo off\r\n"
    "rem wintool first boot driver import (wintool image stage-driver).\r\n"
    "rem Imports each package folder in %SystemRoot%\\wintool\\drivers without a .done marker:\r\n"
    "rem pnputil /add-driver FOLDER\\*.inf /subdirs /install. Log: %SystemRoot%\\wintool\\firstboot.log\r\n"
    "rem Run it again as administrator after a failure (a wrong clock, a missing certificate).\r\n"
    "setlocal EnableExtensions EnableDelayedExpansion\r\n"
    "set \"BASE=%SystemRoot%\\wintool\"\r\n"
    "set \"LOG=%SystemRoot%\\wintool\\firstboot.log\"\r\n"
    "if /i \"%~1\"==\"winlogon\" (\r\n"
    "    reg add HKLM\\SYSTEM\\Setup /v SetupType /t REG_DWORD /d 0 /f >>\"%LOG%\" 2>&1\r\n"
    "    reg add HKLM\\SYSTEM\\Setup /v CmdLine /t REG_SZ /d \"\" /f >>\"%LOG%\" 2>&1\r\n"
    ")\r\n"
    "echo !DATE! !TIME! start %~1 >>\"%LOG%\"\r\n"
    "for /d %%D in (\"%BASE%\\drivers\\*\") do (\r\n"
    "    if exist \"%%D.done\" (\r\n"
    "        echo %%~nxD: imported before >>\"%LOG%\"\r\n"
    "    ) else (\r\n"
    "        echo !DATE! !TIME! pnputil /add-driver \"%%D\\*.inf\" /subdirs /install >>\"%LOG%\"\r\n"
    "        \"%SystemRoot%\\System32\\pnputil.exe\" /add-driver \"%%D\\*.inf\" /subdirs /install >>\"%LOG%\" 2>&1\r\n"
    "        set RC=!ERRORLEVEL!\r\n"
    "        echo %%~nxD: pnputil exit !RC! >>\"%LOG%\"\r\n"
    "        if \"!RC!\"==\"0\" echo !RC!>\"%%D.done\"\r\n"
    "        if \"!RC!\"==\"3010\" echo !RC!>\"%%D.done\"\r\n"
    "    )\r\n"
    ")\r\n"
    "echo !DATE! !TIME! end >>\"%LOG%\"\r\n"
    "exit /b 0\r\n";
static const char first_boot_cmdline[] = "cmd.exe /c %SystemRoot%\\wintool\\firstboot.cmd winlogon";
static const char setup_complete_call[] = "call \"%SystemRoot%\\wintool\\firstboot.cmd\" setupcomplete";
// For a Windows that rejects the DriverStore entry an offline import writes
// (26H1 28000: the package's ManifestHash is computed by PnP; Device Manager
// shows code 28, "needs repair"): copy each package folder DIR to
// \Windows\wintool\drivers\<DIR's name> and have the first boot import them
// with pnputil, as an administrator would. A test-signed package also needs its
// certificate in ROOT and TrustedPublisher (image add-certificate) and a clock
// inside the certificate's validity. Without a DIR it only arms the next boot
// again (folders whose import failed are retried).
J image_stage_driver(const std::vector<S> &a) {
    require(a.size() >= 2, "usage: wintool image stage-driver DISK [DIR ...]");
    namespace fs = std::filesystem;
    struct Package {
        S name;
        std::vector<std::pair<S, std::vector<uint8_t>>> files; // relative path with '/', bytes
        std::set<S> dirs;
    };
    std::vector<Package> packages;
    auto valid_leaf = [](const S &s) {
        return !s.empty() && s.size() <= 128 && s != "." && s != ".." && s.back() != '.' && s.back() != ' ' &&
               s.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._- ") == S::npos;
    };
    std::set<S> names;
    for (size_t i = 2; i < a.size(); ++i) {
        require(fs::is_directory(a[i]), "not a directory: " + a[i]);
        Package p;
        p.name = fs::path(a[i]).lexically_normal().filename().string();
        if (p.name.empty())
            p.name = fs::path(a[i]).lexically_normal().parent_path().filename().string();
        require(valid_leaf(p.name), "unsupported package folder name: " + p.name);
        require(names.insert(lowercase(p.name)).second, "two package folders named " + p.name);
        bool inf = false;
        uint64_t total = 0;
        std::vector<fs::path> entries;
        for (const auto &e : fs::recursive_directory_iterator(a[i]))
            entries.push_back(e.path());
        std::sort(entries.begin(), entries.end());
        for (const auto &path : entries) {
            auto rel = fs::relative(path, a[i]).generic_string();
            for (const auto &part : fs::path(rel))
                require(valid_leaf(part.string()), "unsupported file name in " + a[i] + ": " + rel);
            require(!fs::is_symlink(path), "symbolic link in " + a[i] + ": " + rel);
            if (fs::is_directory(path)) {
                p.dirs.insert(rel);
                continue;
            }
            require(fs::is_regular_file(path), "not a regular file: " + path.string());
            std::ifstream f(path, std::ios::binary);
            require(bool(f), "cannot read " + path.string());
            std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(f)), {});
            total += bytes.size();
            require(total <= (1ULL << 30), "package folder larger than 1 GiB: " + a[i]);
            auto ext = path.extension().string();
            inf = inf || lowercase(ext) == ".inf";
            p.files.emplace_back(rel, std::move(bytes));
        }
        require(inf, "no INF in " + a[i]);
        packages.push_back(std::move(p));
    }
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    const auto before = image.hive("SYSTEM");
    HiveEdit system(before);
    J out;
    // The trigger, decided before any write.
    const auto setup_type = system.read("Setup", "SetupType");
    const auto cmdline = system.read("Setup", "CmdLine");
    require(setup_type && setup_type->type == 4 && setup_type->bytes.size() == 4, "image has no Setup\\SetupType");
    const uint32_t type = setup_type->bytes[0] | setup_type->bytes[1] << 8 | setup_type->bytes[2] << 16 |
                          uint32_t(setup_type->bytes[3]) << 24;
    const S line = cmdline && (cmdline->type == 1 || cmdline->type == 2) ? reg_text(*cmdline) : S{};
    S trigger;
    if (line == first_boot_cmdline)
        trigger = "winlogon";
    else if (type == 0) {
        require(line.empty(), "Setup\\CmdLine is set with SetupType 0: " + line);
        trigger = "winlogon";
    } else
        trigger = "setupcomplete";
    const S scripts = "/Windows/Setup/Scripts", complete = "SetupComplete.cmd";
    S complete_text;
    bool complete_exists = false;
    if (trigger == "setupcomplete" && image.has_directory(scripts))
        for (const auto &f : image.list_files(scripts))
            if (lowercase(f) == lowercase(complete)) {
                auto b = image.read(scripts + "/" + f, 1U << 20);
                complete_text.assign(b.begin(), b.end());
                complete_exists = true;
                require(lowercase(complete_text).find(lowercase(setup_complete_call)) != S::npos,
                        "\\Windows\\Setup\\Scripts\\" + f + " exists without the line `" + setup_complete_call +
                            "`: add it there, then run stage-driver again");
            }
    // Files.
    const S base = "/Windows/wintool", drivers = base + "/drivers";
    const auto windows_sd = image.directory_security("/Windows");
    const auto dir_sd = inherited_security_descriptor(windows_sd, true);
    image.directory(base, dir_sd);
    const auto base_sd = image.directory_security(base);
    image.store_file(base, "firstboot.cmd",
                     std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(first_boot_script),
                                              sizeof first_boot_script - 1),
                     inherited_security_descriptor(base_sd, false));
    image.directory(drivers, inherited_security_descriptor(base_sd, true));
    const auto drivers_sd = image.directory_security(drivers);
    out["packages"] = J(Json::arrayValue);
    for (const auto &p : packages) {
        J row;
        row["folder"] = "C:\\Windows\\wintool\\drivers\\" + p.name;
        const S top = drivers + "/" + p.name;
        row["action"] = image.has_directory(top) ? "present" : "staged";
        image.directory(top, inherited_security_descriptor(drivers_sd, true));
        for (const auto &d : p.dirs)
            image.directory(top + "/" + d, inherited_security_descriptor(drivers_sd, true));
        uint64_t bytes = 0;
        for (const auto &[rel, data] : p.files) {
            const auto slash = rel.rfind('/');
            const S dir = slash == S::npos ? top : top + "/" + rel.substr(0, slash);
            // An identical file already there is kept; a different one is an error.
            try {
                image.store_file(dir, slash == S::npos ? rel : rel.substr(slash + 1), data,
                                 inherited_security_descriptor(image.directory_security(dir), false));
            } catch (const std::system_error &e) {
                if (e.code().value() != EEXIST)
                    throw;
                throw std::runtime_error("C:\\Windows\\wintool\\drivers\\" + p.name + " already holds a different " +
                                         rel + ": stage this version from a folder with another name");
            }
            bytes += data.size();
        }
        row["files"] = Json::UInt64(p.files.size());
        row["bytes"] = Json::UInt64(bytes);
        out["packages"].append(row);
    }
    // The trigger.
    out["script"] = "C:\\Windows\\wintool\\firstboot.cmd";
    out["log"] = "C:\\Windows\\wintool\\firstboot.log";
    out["trigger"] = trigger;
    if (trigger == "winlogon") {
        out["setup_cmdline"] = first_boot_cmdline;
        system.set("Setup", "CmdLine", reg_string(first_boot_cmdline));
        system.set("Setup", "SetupType", reg_dword(2));
        image.replace_hive("SYSTEM", before, system.finish());
    } else {
        out["setup_complete"] = "C:\\Windows\\Setup\\Scripts\\SetupComplete.cmd";
        if (!complete_exists) {
            if (!image.has_directory("/Windows/Setup/Scripts"))
                image.directory(scripts, inherited_security_descriptor(image.directory_security("/Windows/Setup"), true));
            const S text = S("@echo off\r\n") + setup_complete_call + "\r\n";
            image.store_file(scripts, complete, std::span<const uint8_t>(
                                                    reinterpret_cast<const uint8_t *>(text.data()), text.size()),
                             inherited_security_descriptor(image.directory_security(scripts), false));
        }
    }
    raw->sync();
    return out;
}
// The active (winning) version of a component family, as SideBySide\Winners
// records it: the family key's default names the active major.minor branch,
// whose default names the version. Empty when the image has no such family.
static CsiIdentity active_component(HiveEdit &software, const S &name, const S &arch, const S &scope,
                                    const S &type = "") {
    CsiIdentity id{name, "neutral", "", "31bf3856ad364e35", arch, scope, type, ""};
    const S family = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" + id.family_name();
    auto text = [](const std::optional<HiveValue> &v) {
        S s;
        if (v && v->type == 1)
            for (size_t i = 0; i + 1 < v->bytes.size() && (v->bytes[i] || v->bytes[i + 1]); i += 2)
                s += v->bytes[i + 1] || v->bytes[i] > 0x7e ? '?' : char(v->bytes[i]);
        return s;
    };
    const S branch = text(software.read(family, ""));
    if (branch.empty())
        return {};
    id.version = text(software.read(family + "\\" + branch, ""));
    require(!id.version.empty() && id.version.find_first_not_of("0123456789.") == S::npos,
            "invalid winner of " + name);
    return id;
}
// `wintool image component-manifest DISK NAME ARCH`: the decoded manifest of a
// nonSxS component's winning version (diagnostics for settings overrides).
J image_component_manifest(const std::vector<S> &a) {
    require(a.size() == 4 || (a.size() == 5 && !a[4].empty() &&
                              a[4].find_first_not_of("0123456789.") == S::npos),
            "usage: wintool image component-manifest DISK NAME ARCH [VERSION]\n"
            "       wintool image component-manifest DISK --decode FILE");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    // A manifest outside the image (an update's DCM\1 manifest), decoded with the
    // image's installed manifest dictionary.
    if (a.size() == 4 && a[2] == "--decode") {
        Fd file(a[3], O_RDONLY | O_CLOEXEC);
        struct stat st {};
        require(fstat(file.n, &st) == 0 && S_ISREG(st.st_mode) && st.st_size <= (32 << 20),
                "not a manifest file: " + a[3]);
        std::vector<uint8_t> xml(size_t(st.st_size));
        require(pread(file.n, xml.data(), xml.size(), 0) == ssize_t(xml.size()), "cannot read " + a[3]);
        if (xml.size() >= 4 && !std::memcmp(xml.data(), "DCM\1", 4))
            xml = decode_manifest(installed_manifest_dictionary(image), xml);
        J out;
        out["manifest"] = S(xml.begin(), xml.end());
        return out;
    }
    HiveEdit software(image.hive("SOFTWARE"));
    auto id = active_component(software, a[2], a[3], "nonSxS");
    // A driver package (dual_NAME.inf in the store).
    if (id.version.empty() && lowercase(a[2]).ends_with(".inf"))
        id = active_component(software, a[2], a[3], "nonSxS", "dualModeDriver");
    require(!id.version.empty(), "no winning version of " + a[2] + " (" + a[3] + ")");
    // Another registered version of the same component (a predecessor).
    if (a.size() == 5) {
        id.version = a[4];
        require(HiveEdit(image.hive("COMPONENTS")).has_key("DerivedData\\Components\\" + id.store_name()),
                "the store has no " + id.store_name());
    }
    auto xml = image.read("/Windows/WinSxS/Manifests/" + id.store_name() + ".manifest", 32U << 20);
    if (xml.size() >= 4 && !std::memcmp(xml.data(), "DCM\1", 4))
        xml = decode_manifest(installed_manifest_dictionary(image), xml);
    J out;
    out["identity"] = id.store_name();
    out["manifest"] = S(xml.begin(), xml.end());
    return out;
}
// One registry write of a settings override: hive, key under it (a SYSTEM key
// still names CurrentControlSet), value name and data.
struct SettingWrite {
    S hive, key, name;
    HiveValue value;
    S setting;
};
// The registry writes of an answer file's offlineServicing component settings,
// each through the WCM schema its component's winning manifest declares (a
// regkey handler, legacyName or the setting's own name, legacyType), as DISM
// /Apply-Unattend and /Set-Edition's settings override apply them. A component
// the image does not have is skipped with a warning, as DISM does
// (hr=0x221006, "Unable to find a component"); an unsupported setting fails.
static std::vector<SettingWrite> offline_servicing_writes(ServicingDisk &image, xmlNode *root, J &out) {
    auto local = [](xmlNode *n) { return S(reinterpret_cast<const char *>(n->name)); };
    auto prop = [](xmlNode *n, const char *name, const char *ns = nullptr) {
        auto *p = ns ? xmlGetNsProp(n, BAD_CAST name, BAD_CAST ns) : xmlGetProp(n, BAD_CAST name);
        S s = p ? reinterpret_cast<const char *>(p) : "";
        xmlFree(p);
        return s;
    };
    constexpr auto wcm = "http://schemas.microsoft.com/WMIConfig/2002/State",
                   xsd = "http://www.w3.org/2001/XMLSchema";
    HiveEdit software(image.hive("SOFTWARE"));
    std::optional<std::vector<uint8_t>> dictionary;
    std::vector<SettingWrite> writes;
    out["skipped_components"] = J(Json::arrayValue);
    for (auto s = xmlFirstElementChild(root); s; s = xmlNextElementSibling(s)) {
        if (local(s) != "settings" || prop(s, "pass") != "offlineServicing")
            continue;
        for (auto c = xmlFirstElementChild(s); c; c = xmlNextElementSibling(c)) {
            require(local(c) == "component", "unexpected element in offlineServicing settings: " + local(c));
            const S name = prop(c, "name"), arch = prop(c, "processorArchitecture");
            require(!name.empty() && (arch == "amd64" || arch == "arm64" || arch == "x86" || arch == "wow64") &&
                        lowercase(prop(c, "publicKeyToken")) == "31bf3856ad364e35" &&
                        lowercase(prop(c, "language")) == "neutral" &&
                        lowercase(prop(c, "versionScope")) == "nonsxs",
                    "unsupported component identity in offlineServicing settings: " + name + " (" + arch + ")");
            auto id = active_component(software, name, arch, "nonSxS");
            if (id.version.empty()) {
                out["skipped_components"].append(name + " (" + arch + ")");
                continue;
            }
            auto xml = image.read("/Windows/WinSxS/Manifests/" + id.store_name() + ".manifest", 32U << 20);
            if (xml.size() >= 4 && !std::memcmp(xml.data(), "DCM\1", 4)) {
                if (!dictionary)
                    dictionary = installed_manifest_dictionary(image);
                xml = decode_manifest(*dictionary, xml);
            }
            std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
                xmlReadMemory(reinterpret_cast<const char *>(xml.data()), int(xml.size()), "manifest", nullptr,
                              XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING),
                xmlFreeDoc);
            require(bool(doc), "invalid manifest of " + id.store_name());
            // The schema's top-level elements, by setting name.
            std::map<S, xmlNode *> schema;
            std::function<void(xmlNode *)> walk = [&](xmlNode *n) {
                for (auto e = xmlFirstElementChild(n); e; e = xmlNextElementSibling(e)) {
                    if (local(e) == "schema" && e->ns && xmlStrEqual(e->ns->href, BAD_CAST xsd)) {
                        for (auto x = xmlFirstElementChild(e); x; x = xmlNextElementSibling(x))
                            if (local(x) == "element" && !prop(x, "name").empty())
                                schema.emplace(prop(x, "name"), x);
                    } else
                        walk(e);
                }
            };
            walk(xmlDocGetRootElement(doc.get()));
            for (auto v = xmlFirstElementChild(c); v; v = xmlNextElementSibling(v)) {
                const S setting = name + "/" + local(v);
                auto it = schema.find(local(v));
                require(it != schema.end(), "component " + id.store_name() + " declares no setting " + local(v));
                xmlNode *e = it->second;
                require(!xmlFirstElementChild(v) && !xmlFirstElementChild(e),
                        "unsupported structured setting " + setting);
                const S passes = prop(e, "passes", wcm), scope = prop(e, "scope", wcm),
                        type = prop(e, "type"), legacy = prop(e, "legacyType", wcm);
                if (!passes.empty() && (" " + passes + " ").find(" offlineServicing ") == S::npos) {
                    out["not_applied_settings"].append(setting + " (passes: " + passes + ")");
                    continue;
                }
                S handler = prop(e, "handler", wcm);
                require(handler.starts_with("regkey('") && handler.ends_with("')") && handler.size() > 10,
                        "unsupported handler of " + setting + ": " + handler);
                S key = handler.substr(8, handler.size() - 10);
                require(key.find_first_of("'()/") == S::npos && key.find("\\\\") == S::npos && key.back() != '\\',
                        "invalid handler key of " + setting + ": " + key);
                const S folded = lowercase(key);
                SettingWrite w;
                w.setting = setting;
                for (auto [prefix, hive, sub] :
                     {std::tuple<S, S, S>{"hkey_local_machine\\software\\", "SOFTWARE", ""},
                      {"hklm\\software\\", "SOFTWARE", ""},
                      {"hkey_local_machine\\system\\", "SYSTEM", ""},
                      {"hklm\\system\\", "SYSTEM", ""},
                      {"hkey_classes_root\\", "SOFTWARE", "Classes\\"},
                      {"hkey_current_user\\", "NTUSER", ""}})
                    if (folded.starts_with(prefix)) {
                        w.hive = hive;
                        w.key = sub + key.substr(prefix.size());
                        break;
                    }
                require(!w.hive.empty() && (w.hive == "NTUSER") == (scope == "perUser") &&
                            (scope == "perUser" || scope == "allUsers"),
                        "unsupported registry scope of " + setting + ": " + key);
                w.name = xmlHasNsProp(e, BAD_CAST "legacyName", BAD_CAST wcm) ? prop(e, "legacyName", wcm)
                                                                             : local(v);
                auto *t = xmlNodeGetContent(v);
                const S text = t ? reinterpret_cast<const char *>(t) : "";
                xmlFree(t);
                if (legacy == "REG_DWORD") {
                    uint64_t n = 0;
                    if (type == "xsd:boolean") {
                        require(text == "true" || text == "false" || text == "1" || text == "0",
                                "invalid boolean for " + setting + ": " + text);
                        n = text == "true" || text == "1";
                    } else {
                        require(type == "xsd:unsignedInt" || type == "xsd:int" || type == "xsd:integer",
                                "unsupported type of " + setting + ": " + type);
                        auto [p, ec] = std::from_chars(text.data(), text.data() + text.size(), n);
                        require(ec == std::errc{} && p == text.data() + text.size() && n <= 0xffffffffULL,
                                "invalid number for " + setting + ": " + text);
                    }
                    w.value = reg_dword(uint32_t(n));
                } else if (legacy == "REG_SZ" || legacy == "REG_EXPAND_SZ") {
                    require(type == "xsd:string", "unsupported type of " + setting + ": " + type);
                    w.value = {legacy == "REG_SZ" ? 1U : 2U, reg_utf16(text)};
                } else if (legacy == "REG_MULTI_SZ") {
                    // A WCM multiString: items separated by spaces, a literal
                    // space inside an item written &#x20; ("Terminal&#x20;Server").
                    require(type == "wcm:multiString", "unsupported type of " + setting + ": " + type);
                    w.value.type = 7;
                    size_t start = 0;
                    while (start < text.size()) {
                        auto end = text.find(' ', start);
                        S item = text.substr(start, end == S::npos ? S::npos : end - start);
                        for (size_t at; (at = item.find("&#x20;")) != S::npos;)
                            item.replace(at, 6, " ");
                        if (!item.empty()) {
                            auto u = reg_utf16(item);
                            w.value.bytes.insert(w.value.bytes.end(), u.begin(), u.end());
                        }
                        if (end == S::npos)
                            break;
                        start = end + 1;
                    }
                    w.value.bytes.push_back(0);
                    w.value.bytes.push_back(0);
                } else
                    throw std::runtime_error("unsupported legacyType of " + setting + ": " + legacy);
                writes.push_back(std::move(w));
            }
        }
    }
    return writes;
}
// Write settings overrides; returns the changed ones (JSON) per hive.
static J apply_setting_writes(const S &path, const std::vector<SettingWrite> &writes) {
    J out(Json::objectValue);
    for (const char *hive : {"SOFTWARE", "SYSTEM", "NTUSER"}) {
        J changed(Json::arrayValue);
        bool any = std::any_of(writes.begin(), writes.end(), [&](const auto &w) { return w.hive == hive; });
        if (!any)
            continue;
        edit_offline_hive(path, hive, [&](HiveEdit &h) {
            S control;
            if (S(hive) == "SYSTEM")
                control = current_control_set(h);
            bool edited = false;
            for (const auto &w : writes) {
                if (w.hive != hive)
                    continue;
                S key = w.key;
                if (!control.empty() && lowercase(key.substr(0, key.find('\\'))) == "currentcontrolset")
                    key = control + key.substr(key.find('\\'));
                if (h.has_key(key) && h.read(key, w.name) == w.value)
                    continue;
                h.set(key, w.name, w.value);
                changed.append(w.setting + " -> " + S(hive) + "\\" + key + "\\" + w.name);
                edited = true;
            }
            return edited;
        });
        out[hive] = std::move(changed);
    }
    return out;
}
// DISM /Apply-Unattend: the offlineServicing pass's component settings, each
// written through its component's WCM schema. Other passes are not run.
J image_apply_unattend(const std::vector<S> &a) {
    require(a.size() == 3, "usage: wintool image apply-unattend DISK FILE");
    std::ifstream in(a[2], std::ios::binary);
    require(bool(in), "cannot read " + a[2]);
    const std::vector<uint8_t> xml((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    require(!xml.empty() && xml.size() <= (4U << 20), "the answer file is empty or larger than 4 MiB");
    std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
        xmlReadMemory(reinterpret_cast<const char *>(xml.data()), int(xml.size()), "unattend.xml", nullptr,
                      XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING),
        xmlFreeDoc);
    require(bool(doc), a[2] + " is not well-formed XML");
    auto root = xmlDocGetRootElement(doc.get());
    require(root && xmlStrEqual(root->name, BAD_CAST "unattend"), a[2] + " is not an answer file");
    J out;
    out["not_applied_settings"] = J(Json::arrayValue);
    std::vector<SettingWrite> writes;
    {
        Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk image(disk.n);
        writes = offline_servicing_writes(image, root, out);
    }
    out["settings"] = Json::UInt64(writes.size());
    out["changed"] = apply_setting_writes(a[1], writes);
    return out;
}
// \Windows\System32\OEMDefaultAssociations.xml, the image's default app
// associations (DISM /Get-, /Import-, /Remove-DefaultAppAssociations; DISM's
// /Export- needs a signed-in user and fails offline).
static const S default_associations_dir = "/Windows/System32";
static std::optional<std::vector<uint8_t>> read_default_associations(ServicingDisk &image) {
    for (const auto &f : image.list_files(default_associations_dir))
        if (lowercase(f) == "oemdefaultassociations.xml")
            return image.read(default_associations_dir + "/" + f, 16U << 20);
    return std::nullopt;
}
J image_default_associations(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image default-app-associations DISK");
    Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ServicingDisk image(disk.n);
    const auto xml = read_default_associations(image);
    require(bool(xml), "the image has no OEM default associations file (\\Windows\\System32\\OEMDefaultAssociations.xml)");
    J out;
    out["path"] = "\\Windows\\System32\\OEMDefaultAssociations.xml";
    out["bytes"] = Json::UInt64(xml->size());
    out["content"] = S(xml->begin(), xml->end());
    out["associations"] = J(Json::arrayValue);
    // DISM prints the file as it is; the parsed list is only a convenience.
    std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
        xmlReadMemory(reinterpret_cast<const char *>(xml->data()), int(xml->size()), "OEMDefaultAssociations.xml",
                      nullptr, XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING),
        xmlFreeDoc);
    out["well_formed"] = bool(doc);
    if (doc)
        for (auto n = xmlDocGetRootElement(doc.get()) ? xmlDocGetRootElement(doc.get())->children : nullptr; n;
             n = n->next) {
            if (n->type != XML_ELEMENT_NODE || !xmlStrEqual(n->name, BAD_CAST "Association"))
                continue;
            J e;
            for (const char *k : {"Identifier", "ProgId", "ApplicationName"}) {
                xmlChar *p = xmlGetProp(n, BAD_CAST k);
                e[k] = p ? reinterpret_cast<const char *>(p) : "";
                xmlFree(p);
            }
            out["associations"].append(e);
        }
    return out;
}
// As DISM: the file is copied as it is (not parsed) and always written anew,
// inheriting the System32 ACL, owned by Administrators.
J image_import_default_associations(const std::vector<S> &a) {
    require(a.size() == 3, "usage: wintool image import-default-app-associations DISK FILE");
    std::ifstream in(a[2], std::ios::binary);
    require(bool(in), "cannot read " + a[2]);
    const std::vector<uint8_t> xml((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    require(xml.size() <= (16U << 20), a[2] + " is larger than 16 MiB");
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    const auto before = read_default_associations(image);
    J out;
    out["path"] = "\\Windows\\System32\\OEMDefaultAssociations.xml";
    out["bytes"] = Json::UInt64(xml.size());
    out["replaced_bytes"] = before ? J(Json::UInt64(before->size())) : J();
    if (before)
        image.remove_default_associations();
    image.store_file(default_associations_dir, "OEMDefaultAssociations.xml", xml,
                     inherited_security_descriptor(image.directory_security(default_associations_dir), false));
    raw->sync();
    out["changed"] = !before || *before != xml;
    return out;
}
J image_remove_default_associations(const std::vector<S> &a) {
    require(a.size() == 2, "usage: wintool image remove-default-app-associations DISK");
    Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
    auto raw = open_writable_disk(disk.n);
    const auto layout = read_layout(*raw);
    ServicingDisk image(layout);
    const auto before = read_default_associations(image);
    // DISM fails (error 2) when there is no file to remove.
    require(bool(before), "the image has no OEM default associations file to remove");
    image.remove_default_associations();
    raw->sync();
    J out;
    out["removed_bytes"] = Json::UInt64(before->size());
    out["changed"] = true;
    return out;
}
// The local name of an element (licenses and pkeyconfig use prefixed namespaces).
static bool xml_named(xmlNode *n, const char *name) {
    return n && n->type == XML_ELEMENT_NODE && xmlStrEqual(n->name, BAD_CAST name);
}
static S xml_text(xmlNode *n) {
    xmlChar *c = xmlNodeGetContent(n);
    S s = c ? reinterpret_cast<const char *>(c) : "";
    xmlFree(c);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())))
        s.pop_back();
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b])))
        ++b;
    return s.substr(b);
}
static S xml_child_text(xmlNode *n, const char *name) {
    for (auto c = n->children; c; c = c->next)
        if (xml_named(c, name))
            return xml_text(c);
    return {};
}
static S xml_attr(xmlNode *n, const char *name) {
    xmlChar *p = xmlGetProp(n, BAD_CAST name);
    S s = p ? reinterpret_cast<const char *>(p) : "";
    xmlFree(p);
    return s;
}
template <class F> static void xml_walk(xmlNode *n, F f) {
    for (; n; n = n->next) {
        if (n->type == XML_ELEMENT_NODE) {
            f(n);
            xml_walk(n->children, f);
        }
    }
}
using XmlDoc = std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)>;
static XmlDoc parse_xml(std::span<const uint8_t> bytes, const S &what) {
    XmlDoc doc(xmlReadMemory(reinterpret_cast<const char *>(bytes.data()), int(bytes.size()), what.c_str(), nullptr,
                             XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING | XML_PARSE_HUGE),
               xmlFreeDoc);
    require(doc && xmlDocGetRootElement(doc.get()), what + " is not well-formed XML");
    return doc;
}
static std::vector<uint8_t> base64_decode(S b64) {
    b64.erase(std::remove_if(b64.begin(), b64.end(), [](char c) { return std::isspace(static_cast<unsigned char>(c)); }),
              b64.end());
    require(b64.size() % 4 == 0, "invalid base64 data");
    std::vector<uint8_t> out(b64.size() / 4 * 3);
    if (b64.empty())
        return out;
    int n = EVP_DecodeBlock(out.data(), reinterpret_cast<const uint8_t *>(b64.data()), int(b64.size()));
    require(n >= 0 && size_t(n) == out.size(), "invalid base64 data");
    for (size_t i = b64.size(); i-- > 0 && b64[i] == '=';)
        out.pop_back();
    return out;
}
// A 5x5 product key in the Windows 8 and later format (one N, whose position
// carries the key's most significant base-24 digit) to its group and serial.
static std::pair<uint32_t, uint32_t> product_key_group(const S &key) {
    static constexpr std::string_view digits = "BCDFGHJKMPQRTVWXY2346789";
    require(key.size() == 29 && key[5] == '-' && key[11] == '-' && key[17] == '-' && key[23] == '-',
            "invalid product key: it is not XXXXX-XXXXX-XXXXX-XXXXX-XXXXX");
    S s;
    for (char c : key)
        if (c != '-')
            s += char(std::toupper(static_cast<unsigned char>(c)));
    const auto n = s.find('N');
    require(n != S::npos && s.find('N', n + 1) == S::npos, "invalid product key: a key of Windows 8 or later has the letter N exactly once");
    S rest = s.substr(0, n) + s.substr(n + 1);
    rest = rest.substr(1, n) + rest[0] + rest.substr(n + 1);
    unsigned __int128 v = n;
    for (char c : rest) {
        const auto d = digits.find(c);
        require(d != std::string_view::npos, "invalid product key character");
        v = v * 24 + d;
    }
    return {uint32_t(v & 0xfffff), uint32_t((v >> 20) & 0x3fffffff)};
}
// pkeyconfig.xrm-ms: the key group's configuration (its edition) and the
// part number of the key range holding the serial.
struct KeyConfig {
    S act_config_id, edition, key_type, part_number;
};
static KeyConfig key_config(ServicingDisk &image, uint32_t group, uint32_t serial) {
    const auto license = image.read("/Windows/System32/spp/tokens/pkeyconfig/pkeyconfig.xrm-ms", 16U << 20);
    auto doc = parse_xml(license, "pkeyconfig.xrm-ms");
    S data;
    xml_walk(xmlDocGetRootElement(doc.get()), [&](xmlNode *n) {
        if (xml_named(n, "infoBin") && xml_attr(n, "name") == "pkeyConfigData")
            data = xml_text(n);
    });
    require(!data.empty(), "pkeyconfig.xrm-ms has no pkeyConfigData");
    auto config = parse_xml(base64_decode(data), "pkeyConfigData");
    KeyConfig k;
    xml_walk(xmlDocGetRootElement(config.get()), [&](xmlNode *n) {
        if (xml_named(n, "Configuration") && xml_child_text(n, "RefGroupId") == std::to_string(group)) {
            require(k.act_config_id.empty(), "product key group " + std::to_string(group) + " is ambiguous");
            k.act_config_id = lowercase(xml_child_text(n, "ActConfigId"));
            k.edition = xml_child_text(n, "EditionId");
            k.key_type = xml_child_text(n, "ProductKeyType");
        }
    });
    require(!k.act_config_id.empty(), "the image's pkeyconfig has no product key group " + std::to_string(group));
    xml_walk(xmlDocGetRootElement(config.get()), [&](xmlNode *n) {
        if (!xml_named(n, "KeyRange") || lowercase(xml_child_text(n, "RefActConfigId")) != k.act_config_id)
            return;
        const auto start = std::stoull(xml_child_text(n, "Start")), end = std::stoull(xml_child_text(n, "End"));
        if (serial >= start && serial <= end && xml_child_text(n, "IsValid") == "true")
            k.part_number = xml_child_text(n, "PartNumber");
    });
    require(!k.part_number.empty(), "the product key's serial is in no valid key range");
    if (k.part_number.starts_with("[") && k.part_number.find(']') != S::npos)
        k.part_number = k.part_number.substr(k.part_number.find(']') + 1);
    return k;
}
// pkeyhelper.dll's table of OS products: package family name, store content
// ID and generic key, as consecutive UTF-16 strings.
static S os_product_content_id(ServicingDisk &image, const S &pfn) {
    const auto dll = image.read("/Windows/System32/pkeyhelper.dll", 64U << 20);
    auto wide = reg_utf16(pfn);
    auto at = std::search(dll.begin(), dll.end(), wide.begin(), wide.end());
    require(at != dll.end() && (at - dll.begin()) % 2 == 0 && at - dll.begin() >= 2 && !at[-1] && !at[-2] &&
                std::search(at + 1, dll.end(), wide.begin(), wide.end()) == dll.end(),
            "pkeyhelper.dll has no single entry for " + pfn);
    size_t p = size_t(at - dll.begin()) + wide.size();
    while (p + 1 < dll.size() && !dll[p] && !dll[p + 1])
        p += 2;
    S id;
    for (; p + 1 < dll.size() && (dll[p] || dll[p + 1]) && id.size() <= 36; p += 2)
        id += dll[p + 1] ? '?' : char(dll[p]);
    bool guid = id.size() == 36;
    for (size_t i = 0; guid && i < id.size(); ++i)
        guid = (i == 8 || i == 13 || i == 18 || i == 23) ? id[i] == '-' : std::isxdigit(static_cast<unsigned char>(id[i]));
    require(guid, "pkeyhelper.dll has no content ID after " + pfn);
    return lowercase(id);
}
// The policies of an edition's SKU licenses
// (\Windows\System32\spp\tokens\skus\<ID>\*-ppdlic.xrm-ms): each name's value
// from the highest-priority license declaring it, as ProductPolicy stores it.
struct PolicyValue {
    unsigned priority = 0;
    uint16_t type = 0;
    std::vector<uint8_t> data;
};
static std::map<S, PolicyValue> edition_policies(ServicingDisk &image, const S &edition, J &out) {
    const S dir = "/Windows/System32/spp/tokens/skus/" + edition;
    require(image.has_directory(dir), "the image has no licenses for " + edition);
    std::map<S, PolicyValue> policies;
    out["licenses"] = J(Json::arrayValue);
    for (const auto &file : image.list_files(dir)) {
        if (!lowercase(file).ends_with("-ppdlic.xrm-ms"))
            continue;
        auto doc = parse_xml(image.read(dir + "/" + file, 16U << 20), file);
        unsigned priority = 0;
        bool has_priority = false;
        xml_walk(xmlDocGetRootElement(doc.get()), [&](xmlNode *n) {
            if (xml_named(n, "priority")) {
                priority = unsigned(std::stoul(xml_text(n)));
                has_priority = true;
            }
        });
        require(has_priority, file + " has no priority");
        J lic;
        lic["file"] = file;
        lic["priority"] = priority;
        out["licenses"].append(lic);
        xml_walk(xmlDocGetRootElement(doc.get()), [&](xmlNode *n) {
            static const std::map<S, uint16_t> kinds{
                {"policyInt", 4}, {"policySum", 4}, {"policyStr", 1}, {"policyBin", 3}};
            if (n->type != XML_ELEMENT_NODE)
                return;
            auto kind = kinds.find(reinterpret_cast<const char *>(n->name));
            if (kind == kinds.end())
                return;
            const S name = xml_attr(n, "name"), text = xml_text(n);
            require(!name.empty(), file + " has a policy without a name");
            auto &slot = policies[name];
            if (slot.type && slot.priority >= priority)
                return;
            PolicyValue v{priority, kind->second, {}};
            if (kind->second == 4) {
                const auto n32 = uint32_t(std::stoll(text, nullptr, 0));
                v.data = reg_dword(n32).bytes;
            } else if (kind->second == 1)
                v.data = text.empty() ? std::vector<uint8_t>{} : reg_utf16(text);
            else
                v.data = base64_decode(text);
            slot = std::move(v);
        });
    }
    require(!policies.empty(), "the image has no product policy licenses for " + edition);
    return policies;
}
// ProductOptions\ProductPolicy with the same names, each taking the edition's
// license value: a 20-byte header (size, value bytes, trailer bytes, 0, 1),
// entries sorted by name (size, name size, type, data size, flags, reserved,
// name, data, 1-4 zero bytes to a 4-byte boundary), and the trailer.
static std::vector<uint8_t> product_policy(std::span<const uint8_t> blob, const std::map<S, PolicyValue> &policies,
                                           J &out) {
    auto u16 = [&](size_t at) { return uint16_t(blob[at] | blob[at + 1] << 8); };
    auto u32 = [&](size_t at) { return uint32_t(u16(at) | uint32_t(u16(at + 2)) << 16); };
    require(blob.size() >= 20 && u32(0) == blob.size() && u32(16) == 1 &&
                uint64_t(20) + u32(4) + u32(8) == blob.size(),
            "unsupported ProductPolicy layout");
    const size_t end = 20 + u32(4);
    std::vector<uint8_t> values;
    out["kept_policies"] = J(Json::arrayValue);
    size_t count = 0;
    S previous;
    for (size_t p = 20; p < end;) {
        require(p + 16 <= end, "truncated ProductPolicy entry");
        const size_t size = u16(p), nsize = u16(p + 2), dsize = u16(p + 6);
        const uint16_t type = u16(p + 4);
        require(size >= 16 + nsize + dsize && p + size <= end && nsize % 2 == 0, "invalid ProductPolicy entry");
        S name;
        for (size_t i = 0; i < nsize; i += 2) {
            require(!blob[p + 17 + i] && blob[p + 16 + i] >= 0x20 && blob[p + 16 + i] < 0x7f,
                    "non-ASCII ProductPolicy name");
            name += char(blob[p + 16 + i]);
        }
        require(name > previous, "ProductPolicy names are not sorted");
        previous = name;
        std::vector<uint8_t> data(blob.begin() + p + 16 + nsize, blob.begin() + p + 16 + nsize + dsize);
        auto v = policies.find(name);
        if (v == policies.end())
            out["kept_policies"].append(name);
        else {
            require(v->second.type == type, "policy " + name + " changes its type");
            data = v->second.data;
        }
        require(data.size() <= 0xffff, "oversized policy " + name);
        // At least one byte of zero padding, up to a 4-byte boundary.
        size_t entry = (16 + nsize + data.size() + 4) & ~size_t(3);
        std::vector<uint8_t> e(entry, 0);
        auto put16 = [&](size_t at, size_t x) {
            e[at] = uint8_t(x);
            e[at + 1] = uint8_t(x >> 8);
        };
        put16(0, entry);
        put16(2, nsize);
        put16(4, type);
        put16(6, data.size());
        std::copy(blob.begin() + p + 8, blob.begin() + p + 16 + nsize, e.begin() + 8);
        std::copy(data.begin(), data.end(), e.begin() + 16 + nsize);
        values.insert(values.end(), e.begin(), e.end());
        ++count;
        p += size;
    }
    out["policies"] = Json::UInt64(count);
    std::vector<uint8_t> result(20);
    result.insert(result.end(), values.begin(), values.end());
    result.insert(result.end(), blob.begin() + end, blob.end());
    auto put32 = [&](size_t at, uint32_t x) {
        for (unsigned i = 0; i < 4; ++i)
            result[at + i] = uint8_t(x >> (8 * i));
    };
    put32(0, uint32_t(result.size()));
    put32(4, uint32_t(values.size()));
    put32(8, uint32_t(blob.size() - end));
    put32(12, 0);
    put32(16, 1);
    return result;
}
namespace {
std::map<S, std::pair<S, S>> virtual_editions(const ServicingDisk &image) {
    auto mappings = parse_xml(image.read("/Windows/servicing/Editions/EditionMappings.xml", 4U << 20),
                              "EditionMappings.xml");
    std::map<S, std::pair<S, S>> out;
    xml_walk(xmlDocGetRootElement(mappings.get()), [&](xmlNode *n) {
        if (xml_named(n, "Edition") && xml_attr(n, "virtual") == "true")
            out[lowercase(xml_child_text(n, "Name"))] = {xml_child_text(n, "Name"),
                                                         xml_child_text(n, "ParentEdition")};
    });
    return out;
}
S parent_edition(const std::map<S, std::pair<S, S>> &virtuals, const S &edition) {
    auto it = virtuals.find(lowercase(edition));
    return it != virtuals.end() ? it->second.second : edition;
}
} // namespace
// DISM /Set-Edition /ProductKey to a virtual edition (EditionMappings.xml:
// Enterprise, Education, ... over Professional), which changes no package:
// the edition ID, the key's OS product (package family name from the
// license's Kernel-ProductInfo and the key range's part number, content ID
// from pkeyhelper.dll), ProductPolicy from the edition's SKU licenses, the
// edition answer file's offlineServicing settings, and \Windows\<ID>.xml.
// The key itself is not installed: ProductId and the DigitalProductIds (a
// signed, time-stamped PidGenX value) are left to the key's first install.
J image_set_edition(const std::vector<S> &a) {
    require(a.size() == 4, "usage: wintool image set-edition DISK EDITION PRODUCT_KEY");
    J out;
    S target, pfn, content_id, current;
    std::vector<uint8_t> answer, policy;
    std::vector<SettingWrite> writes;
    {
        Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk image(disk.n);
        HiveEdit software(image.hive("SOFTWARE"));
        auto edition = software.read("Microsoft\\Windows NT\\CurrentVersion", "EditionID");
        require(edition && edition->type == 1, "missing current edition");
        current = reg_text(*edition);
        out["current_edition"] = current;
        const auto virtuals = virtual_editions(image);
        auto t = virtuals.find(lowercase(a[2]));
        require(t != virtuals.end(), a[2] + " is not a virtual edition of this image (EditionMappings.xml); "
                                             "changing to it needs edition packages");
        target = t->second.first;
        const S parent = t->second.second;
        const S current_parent = parent_edition(virtuals, current);
        require(lowercase(current) != lowercase(target), "the image is already " + target);
        require(lowercase(parent) == lowercase(current_parent),
                target + " is a virtual edition of " + parent + ", not of the image's " + current_parent);
        out["target_edition"] = target;
        out["parent_edition"] = parent;
        S answer_name;
        for (const auto &f : image.list_files("/Windows/servicing/Editions"))
            if (lowercase(f) == lowercase(target + "Edition.xml"))
                answer_name = f;
        require(!answer_name.empty(), "the image has no " + target + "Edition.xml");
        answer = image.read("/Windows/servicing/Editions/" + answer_name, 4U << 20);

        const auto [group, serial] = product_key_group(a[3]);
        const auto key = key_config(image, group, serial);
        require(lowercase(key.edition) == lowercase(target),
                "the product key is for " + key.edition + ", not " + target);
        out["product_key_type"] = key.key_type;
        out["part_number"] = key.part_number;
        out["act_config_id"] = key.act_config_id;

        auto policies = edition_policies(image, target, out);
        auto info = policies.find("Kernel-ProductInfo");
        require(info != policies.end() && info->second.type == 4, "the licenses of " + target + " have no Kernel-ProductInfo");
        const auto &d = info->second.data;
        const uint32_t product_info = d[0] | d[1] << 8 | d[2] << 16 | uint32_t(d[3]) << 24;
        pfn = "Microsoft.Windows." + std::to_string(product_info) + "." + key.part_number + "_8wekyb3d8bbwe";
        content_id = os_product_content_id(image, pfn);
        out["os_product_pfn"] = pfn;
        out["os_product_content_id"] = content_id;

        HiveEdit system(image.hive("SYSTEM"));
        const S control = current_control_set(system) + "\\Control\\ProductOptions";
        auto blob = system.read(control, "ProductPolicy");
        require(blob && blob->type == 3, "the image has no ProductPolicy");
        policy = product_policy(blob->bytes, policies, out);

        auto doc = parse_xml(answer, answer_name);
        out["not_applied_settings"] = J(Json::arrayValue);
        writes = offline_servicing_writes(image, xmlDocGetRootElement(doc.get()), out);
        // Checked before anything is written.
        for (const auto &f : image.list_files("/Windows/"))
            if (lowercase(f) == lowercase(target + ".xml"))
                require(image.read("/Windows/" + f, 4U << 20) == answer,
                        "\\Windows\\" + f + " exists with other content");
    }
    out["changed"] = J(Json::objectValue);
    const S dpk2 = "Microsoft\\Windows NT\\CurrentVersion\\DefaultProductKey2";
    out["changed"]["SOFTWARE"] = edit_offline_hive(a[1], "SOFTWARE", [&](HiveEdit &h) {
        require(h.has_key(dpk2), "the image has no DefaultProductKey2");
        bool changed = false;
        for (const auto &[key, name, value] :
             std::vector<std::tuple<S, S, HiveValue>>{{"Microsoft\\Windows NT\\CurrentVersion", "EditionID", reg_string(target)},
                                                      {dpk2, "EditionId", reg_string(target)},
                                                      {dpk2, "OSProductPfn", reg_string(pfn)},
                                                      {dpk2, "OSProductContentId", reg_string(content_id)}})
            if (h.read(key, name) != value) {
                h.set(key, name, value);
                changed = true;
            }
        return changed;
    });
    out["changed"]["SYSTEM"] = edit_offline_hive(a[1], "SYSTEM", [&](HiveEdit &h) {
        const S control = current_control_set(h) + "\\Control\\ProductOptions";
        bool changed = false;
        for (const auto &[name, value] : std::vector<std::pair<S, HiveValue>>{
                 {"ProductPolicy", HiveValue{3, policy}},
                 {"OSProductPfn", reg_string(pfn)},
                 {"OSProductContentId", reg_string(content_id)}})
            if (h.read(control, name) != value) {
                h.set(control, name, value);
                changed = true;
            }
        return changed;
    });
    out["settings"] = Json::UInt64(writes.size());
    out["changed_settings"] = apply_setting_writes(a[1], writes);
    {
        Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
        auto raw = open_writable_disk(disk.n);
        const auto layout = read_layout(*raw);
        ServicingDisk image(layout);
        const S name = target + ".xml";
        out["edition_file"] = "\\Windows\\" + name;
        std::optional<std::vector<uint8_t>> before;
        for (const auto &f : image.list_files("/Windows/"))
            if (lowercase(f) == lowercase(name))
                before = image.read("/Windows/" + f, 4U << 20);
        if (!before) {
            image.store_file("/Windows", name, answer,
                             inherited_security_descriptor(image.directory_security("/Windows"), false));
            raw->sync();
            out["edition_file_action"] = "created";
        } else {
            require(*before == answer, "\\Windows\\" + name + " exists with other content");
            out["edition_file_action"] = "unchanged";
        }
    }
    out["product_key_installed"] = false;
    return out;
}
// A CatRoot2 copy on the host as the image names its files: the catalog
// database directories as wintool spells them, file names lowercase.
static CatRoot2Files load_catroot2_copy(const fs::path &root) {
    static const std::map<S, S> dirs{{"{127d0a1d-4ef2-11d1-8608-00c04fc295ee}", "{127D0A1D-4EF2-11D1-8608-00C04FC295EE}"},
                                     {"{f750e6c3-38ee-11d1-85e5-00c04fc295ee}", "{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"}};
    require(fs::is_directory(root), "missing CatRoot2 copy " + root.string());
    CatRoot2Files out;
    for (const auto &e : fs::recursive_directory_iterator(root)) {
        const auto rel = fs::relative(e.path(), root);
        const S top = lowercase(rel.begin()->string());
        if (e.is_directory()) {
            require(std::distance(rel.begin(), rel.end()) == 1 && dirs.count(top),
                    "unexpected directory in the CatRoot2 copy: " + rel.string());
            continue;
        }
        require(e.is_regular_file() && !e.is_symlink() && e.file_size() <= (256U << 20) && out.size() < 256,
                "unexpected entry in the CatRoot2 copy: " + rel.string());
        S name = lowercase(rel.filename().string());
        if (std::distance(rel.begin(), rel.end()) == 2)
            name = dirs.at(top) + "/" + name;
        std::ifstream in(e.path(), std::ios::binary);
        std::vector<uint8_t> data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        require(in.good() || in.eof(), "cannot read " + e.path().string());
        require(data.size() == e.file_size(), "short read of " + e.path().string());
        require(out.emplace(name, std::move(data)).second, "duplicate CatRoot2 name " + name);
    }
    return out;
}
// Import a recovery of the image's CatRoot2 that Windows' own ESE made:
// DIR/before is a copy of the image's \Windows\System32\catroot2 and DIR/after
// the same copy after JetInit (both catalog databases mapped) and JetTerm.
// Only a header-only recovery is accepted (check_catroot2_recovery). Files
// are written one at a time, archived logs first and the checkpoint last; a
// disk whose files are each in the before or the after state (an interrupted
// import) is completed, and --rollback puts every file back to before.
J image_import_catroot2(const std::vector<S> &a) {
    const bool rollback = a.size() == 4 && a[3] == "--rollback";
    require(a.size() == 3 || rollback, "usage: wintool image import-catroot2 DISK DIR [--rollback]");
    const auto before = load_catroot2_copy(fs::path(a[2]) / "before");
    const auto after = load_catroot2_copy(fs::path(a[2]) / "after");
    const auto order = check_catroot2_recovery(before, after);
    const auto &from = rollback ? after : before;
    const auto &to = rollback ? before : after;
    J out;
    out["direction"] = rollback ? "rollback" : "import";
    std::vector<S> pending;
    bool fresh = !rollback; // every recovered file still as DIR/before has it
    // The copies' digests, recorded when a fresh import has checked DIR/before
    // against the disk; a later resume or rollback must use the same copies.
    J record(Json::objectValue);
    for (const auto &name : order) {
        auto b = before.find(name), f = after.find(name);
        record[name]["before"] = b == before.end() ? S() : bytes_sha256(b->second);
        record[name]["after"] = f == after.end() ? S() : bytes_sha256(f->second);
    }
    const fs::path manifest = fs::path(a[2]) / "wintool-catroot2.json";
    {
        Fd disk(a[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        ServicingDisk image(disk.n);
        const auto current = image.catroot2_files();
        for (const auto &[name, data] : current)
            require(before.count(name) || after.count(name), "CatRoot2 file outside the recovery: " + name);
        auto state = [&](const S &name) -> J {
            auto c = current.find(name);
            auto b = before.find(name), f = after.find(name);
            const bool is_before = b == before.end() ? c == current.end() : c != current.end() && c->second == b->second;
            const bool is_after = f == after.end() ? c == current.end() : c != current.end() && c->second == f->second;
            require(is_before || is_after, "the image's CatRoot2 " + name + " is neither the recovery's input nor its result");
            return is_after && !is_before ? "after" : is_before && !is_after ? "before" : "same";
        };
        // Every file that the recovery leaves alone must be as both copies have it.
        for (const auto &[name, data] : before)
            if (std::find(order.begin(), order.end(), name) == order.end())
                require(state(name) == "same", "the image's CatRoot2 " + name + " differs from the recovery's");
        out["files"] = J(Json::objectValue);
        for (const auto &name : order) {
            auto s = state(name);
            out["files"][name] = s;
            if (s.asString() != (rollback ? "before" : "after"))
                pending.push_back(name);
            if (s.asString() == "after")
                fresh = false;
        }
    }
    if (rollback)
        std::reverse(pending.begin(), pending.end());
    out["written"] = J(Json::arrayValue);
    if (!pending.empty() && fresh) {
        std::ofstream m(manifest, std::ios::binary | std::ios::trunc);
        m << compact(record);
        m.close();
        require(m.good(), "cannot write " + manifest.string());
        out["manifest"] = manifest.string();
    } else if (!pending.empty()) {
        // DIR/before is no longer what the disk has (rollback, or a resumed
        // import): only the copies a fresh import recorded are trusted.
        std::ifstream m(manifest, std::ios::binary);
        J recorded;
        Json::CharReaderBuilder rb;
        S errors;
        require(m && Json::parseFromStream(rb, m, &recorded, &errors) && recorded == record,
                "DIR/before or DIR/after are not the copies the disk was imported from (" + manifest.string() +
                    " missing or different)");
        out["manifest"] = manifest.string();
    }
    if (!pending.empty()) {
        Fd disk(a[1], O_RDWR | O_CLOEXEC | O_NONBLOCK);
        auto raw = open_writable_disk(disk.n);
        const auto layout = read_layout(*raw);
        ServicingDisk image(layout);
        static const std::vector<uint8_t> none;
        for (const auto &name : pending) {
            auto f = from.find(name), t = to.find(name);
            image.write_catroot2_file(name, f == from.end() ? none : f->second, t == to.end() ? none : t->second);
            raw->sync();
            out["written"].append(name);
        }
        if (!rollback) // the imported catalog database opens as wintool's own servicing reads it
            CatalogDatabase reopened(
                image.read("/Windows/System32/catroot2/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/catdb", 256U << 20),
                image.read("/Windows/System32/catroot2/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/catdb.jfm", 4U << 20));
    }
    out["changed"] = !pending.empty();
    return out;
}
// `wintool image ACTION DISK ...`: DISM-style operations on a built image.
// Reads and set-* accept a raw or a standalone QCOW2 v2/v3 disk; set-* edits it in place.
Json::Value run_image(const std::vector<std::string> &args, UupProgress progress) {
    require(!args.empty(), "missing image action");
    if (args[0] == "add-package")
        return image_add_package(args, progress);
    if (args[0] == "add-driver-pack")
        return image_add_driver_pack(args, progress);
    static const std::map<S, J (*)(const std::vector<S> &)> actions{
        {"packages", image_packages},
        {"package-info", image_package_info},
        {"features", image_features},
        {"feature-info", image_feature_info},
        {"info", image_info},
        {"intl", image_intl},
        {"set-user-locale", image_set_user_locale},
        {"set-sys-locale", image_set_sys_locale},
        {"set-ui-lang", image_set_ui_lang},
        {"cleanup-components", image_cleanup_components},
        {"analyze-components", image_analyze_components},
        {"check-health", image_check_health},
        {"scan-health", image_scan_health},
        {"check-services", image_check_services},
        {"sp-superseded", image_sp_superseded},
        {"revert-pending", image_revert_pending},
        {"set-input-locale", image_set_input_locale},
        {"drivers", image_drivers},
        {"driver-info", image_driver_info},
        {"default-app-associations", image_default_associations},
        {"import-default-app-associations", image_import_default_associations},
        {"remove-default-app-associations", image_remove_default_associations},
        {"appx", image_appx},
        {"remove-appx", image_remove_appx},
        {"add-appx", image_add_appx},
        {"gen-langini", image_gen_langini},
        {"set-setup-ui-lang", image_set_setup_ui_lang},
        {"set-appx-data-file", image_set_appx_data_file},
        {"optimize-appx", image_optimize_appx},
        {"target-editions", image_target_editions},
        {"reserved-storage", image_reserved_storage},
        {"set-reserved-storage", image_set_reserved_storage},
        {"set-timezone", image_set_timezone},
        {"add-driver", image_add_driver},
        {"add-catalog-driver", image_add_catalog_driver},
        {"remove-driver", image_remove_driver},
        {"add-root-device", image_add_root_device},
        {"set-boot-disk", image_set_boot_disk},
        {"export-driver", image_export_driver},
        {"set-unattend", image_set_unattend},
        {"component-manifest", image_component_manifest},
        {"apply-unattend", image_apply_unattend},
        {"set-edition", image_set_edition},
        {"import-catroot2", image_import_catroot2},
        {"reset-specialize", image_reset_specialize},
        {"add-package", [](const std::vector<S> &a) { return image_add_package(a, nullptr); }},
        {"capabilities", image_capabilities},
        {"capability-info", image_capability_info},
        {"set-sys-ui-lang", image_set_sys_ui_lang},
        {"set-layered-driver", image_set_layered_driver},
        {"set-all-intl", image_set_all_intl},
        {"nonremovable-apps", image_nonremovable_apps},
        {"set-nonremovable-app", image_set_nonremovable_app},
        {"add-capability", image_add_capability},
        {"remove-capability", image_remove_capability},
        {"remove-package", image_remove_package},
        {"enable-feature", image_enable_feature},
        {"disable-feature", image_disable_feature},
        {"retire-superseded", image_retire_superseded},
        {"set-registry", image_set_registry},
        {"tweak-presets", image_tweak_presets},
        {"get-tweaks", image_get_tweaks},
        {"set-tweaks", image_set_tweaks},
        {"sipolicy-status", image_sipolicy_status},
        {"deploy-sipolicy", image_deploy_sipolicy},
        {"remove-sipolicy", image_remove_sipolicy},
        {"diagnose-boot", image_diagnose_boot},
        {"repair-boot", image_repair_boot},
        {"reg-list", image_reg_list},
        {"repair-hives", image_repair_hives},
        {"reg-create-key", image_reg_create_key},
        {"reg-delete-key", image_reg_delete_key},
        {"reg-delete-value", image_reg_delete_value},
        {"add-certificate", image_add_certificate},
        {"stage-driver", image_stage_driver}};
    auto it = actions.find(args[0]);
    require(it != actions.end(), "unknown image action: " + args[0]);
    return it->second(args);
}
Json::Value run_uup(const std::vector<std::string> &args, UupProgress progress) {
    auto a = args;
    require(!a.empty(), "missing UUP command");
    if (a[0] == "verify-stack")
        return verify_stack_projection(a, progress);
    if (a[0] == "verify-package")
        return verify_package_projection(a, progress);
    if (a[0] == "apply-file")
        return apply_component(a, progress);
    if (a[0] == "build" || a[0] == "servicing-plan" || a[0] == "apps" || (a[0] == "variants" && a.size() > 3))
        return build_uup(a, progress);
    if (a[0] == "options" || a[0] == "updates" || a[0] == "variants" || a[0] == "packages")
        return uup_api::browse(a);
    if (a[0] == "release")
        return release_name(a, progress);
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
    Fd dir(a[3], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    lock_cache(dir.n, a[3], LOCK_EX);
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
    DownloadBatch fetch_batch = prepare_download_batch(u["files"], dir.n, keys, progress);
    for (size_t i = 0; i < keys.size(); ++i) {
        fetched += download(u, std::span<const S>(keys).subspan(i), dir.n, locations, progress, supplied,
                            allow_http, false, nullptr, &fetch_batch);
        ++verified;
        if (fetch_batch.download_files == 0 || i + 1 == keys.size())
            progress("verified_files", verified, keys.size());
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

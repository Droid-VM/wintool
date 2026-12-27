// A local, same-UID, SOCK_SEQPACKET protocol. Only the exec'd child parses image data.
#include "jobs.hpp"
#include "uup_api.hpp"
#include "receipt.hpp"
#include <json/json.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <map>
#include <fstream>
#include <sys/file.h>
#include <sstream>
#include <poll.h>
#include <stdexcept>
#include <string_view>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {
namespace fs = std::filesystem;
using J = Json::Value;
std::string encode(const J &j) {
    Json::StreamWriterBuilder b;
    b["indentation"] = "";
    return Json::writeString(b, j);
}
J decode(const std::string &s) {
    Json::CharReaderBuilder b;
    b["failIfExtra"] = true;
    b["rejectDupKeys"] = true;
    auto p = std::unique_ptr<Json::CharReader>(b.newCharReader());
    J j;
    std::string err;
    if (!p->parse(s.data(), s.data() + s.size(), &j, &err) || !j.isObject())
        throw std::runtime_error("invalid request object");
    return j;
}
struct FD {
    int v = -1;
    explicit FD(int fd = -1) : v(fd) {}
    ~FD() {
        if (v >= 0)
            close(v);
    }
    FD(const FD &) = delete;
    FD &operator=(const FD &) = delete;
    FD(FD &&o) noexcept : v(o.v) {
        o.v = -1;
    }
    FD &operator=(FD &&o) noexcept {
        std::swap(v, o.v);
        return *this;
    }
};
sockaddr_un address(const std::string &p) {
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    if (p.empty() || p.size() >= sizeof(a.sun_path))
        throw std::runtime_error("bad socket path");
    memcpy(a.sun_path, p.c_str(), p.size() + 1);
    return a;
}
std::string id() {
    uint8_t bytes[12];
    if (getrandom(bytes, sizeof bytes, 0) != sizeof bytes)
        throw std::runtime_error("no job randomness");
    std::string out;
    for (auto n : bytes) {
        const char *d = "0123456789abcdef";
        out += d[n >> 4];
        out += d[n & 15];
    }
    return out;
}
void reply(int fd, const J &j) {
    auto s = encode(j);
    send(fd, s.data(), s.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
}
bool finished(const J &j) {
    return j["state"] == "succeeded" || j["state"] == "failed" || j["state"] == "cancelled";
}
struct Job {
    J view, plan;
    std::string destination, identity;
    pid_t pid = -1;
    uint64_t seq_reserved = 0;
    FD pipe, ack;
    std::string buffer, key;
};
void seq(Job &j) {
    j.view["seq"] = Json::UInt64(j.view["seq"].asUInt64() + 1);
}
struct Server {
    std::map<std::string, Job> jobs;
    std::map<std::string, std::string> keys;
    std::string current;
    std::map<int, std::string> watches;
    std::map<int, FD> clients;
    fs::path journal;
    explicit Server(fs::path path) : journal(std::move(path)) {
        if (mkdir(journal.c_str(), 0700) < 0 && errno != EEXIST)
            throw std::runtime_error("cannot create task journal");
        struct stat st{};
        if (lstat(journal.c_str(), &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
            (st.st_mode & 0077))
            throw std::runtime_error("task journal is not an owner-only directory");
        for (auto &e : fs::directory_iterator(journal)) {
            auto file = e.path();
            if (file.extension() != ".json")
                continue;
            auto jid = file.stem().string();
            if (jid.size() != 24 || jid.find_first_not_of("0123456789abcdef") != jid.npos ||
                fs::is_symlink(file) || !fs::is_regular_file(file) || fs::file_size(file) > 131072)
                throw std::runtime_error("invalid persisted job");
            std::ifstream in(file);
            std::ostringstream os;
            os << in.rdbuf();
            auto r = decode(os.str());
            auto &j = jobs[jid];
            j.view = r["view"];
            j.plan = r["plan"];
            j.key = r["key"].asString();
            j.destination = r["destination"].asString();
            j.identity = r["identity"].asString();
            if (j.view["job_id"] != jid)
                throw std::runtime_error("job receipt mismatch");
            if (!j.key.empty())
                keys[j.key] = jid;
            if (!finished(j.view)) {
                j.view["seq"] = r.get("seq_reserved", j.view["seq"]);
                struct stat dst{};
                bool published = false;
                if (!j.identity.empty() && !lstat(j.destination.c_str(), &dst) && S_ISREG(dst.st_mode)) {
                    auto identity = file_identity(dst.st_dev, dst.st_ino, dst.st_size);
                    published = identity == j.identity;
                }
                j.view["state"] = published ? "succeeded" : "failed";
                j.view["recovered"] = true;
                if (!published)
                    j.view["error"] = "supervisor interrupted before publication";
                seq(j);
                save(j);
            }
        }
    }
    void save(Job &j) {
        J r;
        // Reserve sequence numbers in blocks. Progress samples stay in RAM;
        // a recovered snapshot still advances past every observed sample.
        j.seq_reserved = j.view["seq"].asUInt64() + 1024;
        r["seq_reserved"] = Json::UInt64(j.seq_reserved);
        r["view"] = j.view;
        r["plan"] = j.plan;
        r["key"] = j.key;
        r["destination"] = j.destination;
        r["identity"] = j.identity;
        auto base = journal / j.view["job_id"].asString();
        auto tmp = base.string() + ".tmp";
        FD fd(open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600));
        if (fd.v < 0)
            throw std::runtime_error("cannot create task receipt");
        auto data = encode(r);
        size_t pos = 0;
        while (pos < data.size()) {
            auto n = write(fd.v, data.data() + pos, data.size() - pos);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                throw std::runtime_error("cannot write task receipt");
            pos += n;
        }
        if (fdatasync(fd.v) || rename(tmp.c_str(), (base.string() + ".json").c_str()))
            throw std::runtime_error("cannot commit task receipt");
        FD dir(open(journal.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (dir.v < 0 || fsync(dir.v))
            throw std::runtime_error("cannot sync journal");
    }
    void closeclient(int c) {
        watches.erase(c);
        clients.erase(c);
    }
    void notify(Job &j, bool durable = true) {
        seq(j);
        if (durable || j.view["seq"].asUInt64() >= j.seq_reserved)
            save(j);
        for (auto it = watches.begin(); it != watches.end();) {
            if (it->second != j.view["job_id"].asString()) {
                ++it;
                continue;
            }
            int c = it->first;
            ++it;
            reply(c, j.view);
            closeclient(c);
        }
    }
    void event(Job &job, const std::string &line) {
        J e;
        try {
            e = decode(line);
        } catch (...) {
            return;
        }
        if (!e["phase"].isString())
            return;
        if (e.isMember("result") && encode(e["result"]).size() > 48 * 1024) {
            job.view["error"] = "inspection result exceeds RPC packet limit; use CLI";
            notify(job);
            return;
        }
        bool transition = job.view["phase"] != e["phase"];
        job.view["phase"] = e["phase"];
        job.view["progress"]["done"] = e["done"];
        job.view["progress"]["total"] = e["total"];
        if (e["phase"] == "apply_windows")
            job.view["progress"]["unit"] = "uncompressed_bytes";
        else if (e["phase"] == "transfer" || e["phase"] == "resume_transfer" ||
                 e["phase"] == "verify_package" || e["phase"] == "plan_download")
            job.view["progress"]["unit"] = "bytes";
        else if (e["phase"] == "verified_files" || e["phase"] == "read_manifest" ||
                 e["phase"] == "verify_resources" || e["phase"] == "index_cabinets")
            job.view["progress"]["unit"] = "files";
        else
            job.view["progress"].removeMember("unit");
        if (e.isMember("error")) {
            job.view["error"] = e["error"];
            job.view["failed_phase"] = e["failed_phase"];
            job.view["error_code"] = e["error_code"];
            if (e.isMember("details"))
                job.view["details"] = e["details"];
        }
        for (const char *field : {"boot_configured", "allocated_bytes", "host_write_bytes",
                                  "peak_rss_kib", "elapsed_ms", "result"})
            if (e.isMember(field))
                job.view[field] = e[field];
        if (e["phase"] == "commit")
            job.identity = e["identity"].asString();
        notify(job, transition);
        if (e["phase"] == "commit") {
            char ok = job.view["state"] == "cancelling" ? 'N' : 'Y';
            (void)write(job.ack.v, &ok, 1);
        }
    }
    void drain(Job &job) {
        char b[4096];
        ssize_t n;
        while ((n = read(job.pipe.v, b, sizeof b)) > 0) {
            job.buffer.append(b, n);
            size_t pos;
            while ((pos = job.buffer.find('\n')) != std::string::npos) {
                auto line = job.buffer.substr(0, pos);
                job.buffer.erase(0, pos + 1);
                event(job, line);
            }
            if (job.buffer.size() > 1048576)
                job.buffer.clear();
        }
    }
    void reap() {
        if (current.empty())
            return;
        auto &j = jobs.at(current);
        drain(j);
        int status = 0;
        if (waitpid(j.pid, &status, WNOHANG) != j.pid)
            return;
        drain(j);
        j.pipe = FD();
        j.ack = FD();
        j.pid = -1;
        bool cancelled = j.view["state"] == "cancelling";
        if (WIFEXITED(status) && !WEXITSTATUS(status) && !j.view.isMember("error"))
            j.view["state"] = "succeeded";
        else if (cancelled && ((WIFEXITED(status) && WEXITSTATUS(status) == 130) || WIFSIGNALED(status)))
            j.view["state"] = "cancelled";
        else
            j.view["state"] = "failed";
        j.view["exit"] = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
        notify(j);
        current.clear();
    }
    static bool catalog_operation(const std::string &op) {
        return op == "uup.updates" || op == "uup.variants" || op == "uup.packages" || op == "uup.plan";
    }
    static std::vector<std::string> catalog_args(const std::string &op, const J &plan,
                                                 const std::string &out) {
        std::vector<std::string> args{"wintool", "--uup-worker", op.substr(4)};
        if (op != "uup.updates") {
            if (!plan["id"].isString() || !plan["revision"].isUInt() || !plan["revision"].asUInt())
                throw std::runtime_error("expected update id and positive numeric revision");
            args.push_back(plan["id"].asString());
            args.push_back(plan["revision"].asString());
        }
        if (op == "uup.plan")
            args.push_back(out);
        auto opt = [&](const char *field) {
            if (plan.isMember(field)) {
                if (!plan[field].isString())
                    throw std::runtime_error("expected string in UUP option");
                args.push_back(std::string("--") + field);
                args.push_back(plan[field].asString());
            }
        };
        if (op == "uup.updates") {
            opt("architecture");
            opt("q");
        }
        if (op == "uup.packages" || op == "uup.plan") {
            opt("language");
            opt("edition");
        }
        if (op == "uup.updates" || op == "uup.packages") {
            opt("cursor");
            auto limit = plan.get("limit", 24);
            if (!limit.isUInt() || !limit.asUInt() || limit.asUInt() > 24)
                throw std::runtime_error("UUP RPC pages allow 1 to 24 items");
            args.push_back("--limit");
            args.push_back(limit.asString());
        }
        return args;
    }
    J submit(const J &r, std::vector<FD> &fds) {
        auto plan = r["plan"];
        if (!plan.isObject())
            throw std::runtime_error("missing plan");
        std::string key = r.get("key", "").asString();
        std::string src = plan.get("source", "").asString(), out = plan.get("output", "").asString();
        std::string operation = plan.get("operation", "build").asString();
        bool fetch = operation == "uup.fetch", check_image = operation == "uup.check-image";
        bool composing = operation == "uup.build";
        bool local_variants =
            operation == "uup.variants" && (!fds.empty() || plan.isMember("cache_dir"));
        bool cache_job = fetch || check_image;
        std::string cache;
        bool catalog = catalog_operation(operation), lock_plan = operation == "uup.plan";
        if (!composing && !cache_job && !catalog && operation != "build" && operation != "plan" &&
            operation != "inspect")
            throw std::runtime_error("unknown job operation");
        bool build = operation == "build";
        if (cache_job) {
            auto valid_hash = [](const J &v) {
                if (!v.isString())
                    return false;
                auto s = v.asString();
                return s.size() == 64 && s.find_first_not_of("0123456789abcdef") == s.npos;
            };
            if (!valid_hash(plan["lock"]) || (plan.isMember("sha256") && !valid_hash(plan["sha256"])))
                throw std::runtime_error("expected update lock and optional package SHA-256");
        }
        if (plan.isMember("allow_http")) {
            if ((!fetch && !composing && !local_variants) || !plan["allow_http"].isBool())
                throw std::runtime_error("allow_http must be a boolean on a UUP download or build job");
            if (!plan["allow_http"].asBool())
                plan.removeMember("allow_http");
        }
        if (check_image &&
            (!plan["sha256"].isString() || !plan["index"].isUInt() || !plan["index"].asUInt()))
            throw std::runtime_error("image check requires metadata SHA-256 and image index");
        if (composing) {
            bool automatic = !plan.isMember("lock");
            for (auto &field : plan.getMemberNames()) {
                if (field != "operation" && field != "source" && field != "output" &&
                    field != "cache_dir" && field != "lock" && field != "architecture" &&
                    field != "catalog_build" && field != "language" && field != "edition" &&
                    field != "base_only" && field != "offline" && field != "allow_http" &&
                    field != "size_mib" && field != "sector_size")
                    throw std::runtime_error("unknown UUP build option: " + field);
            }
            if (automatic) {
                if (!src.empty() || !plan.get("architecture", "arm64").isString() ||
                    !plan.get("catalog_build", "").isString())
                    throw std::runtime_error("invalid automatic UUP build selection");
            } else if (!plan["lock"].isString() || plan.isMember("architecture") ||
                       plan.isMember("catalog_build"))
                throw std::runtime_error("expected a catalog lock without automatic selection options");
            if (!plan["language"].isString() || !plan["edition"].isString() ||
                !plan.get("size_mib", 40960).isUInt() || !plan.get("sector_size", 512).isUInt() ||
                !plan.get("offline", false).isBool() ||
                !plan.get("base_only", false).isBool())
                throw std::runtime_error("invalid UUP build options");
            cache = plan.get("cache_dir", "").asString();
            if (fds.empty()) {
                if ((!automatic && !fs::path(src).is_absolute()) || !fs::path(cache).is_absolute() ||
                    !fs::path(out).is_absolute())
                    throw std::runtime_error("expected absolute catalog, cache and output paths");
            } else {
                if (fds.size() != (automatic ? 2u : 3u) || !cache.empty() || !src.empty() ||
                    out.empty() || out == "." || out == ".." || fs::path(out).filename() != out)
                    throw std::runtime_error("expected optional catalog fd, cache directory fd, output "
                                             "directory fd and new filename");
                if (!automatic) {
                    struct stat st{};
                    auto fd = fds[0].v;
                    int flags = fcntl(fd, F_GETFL);
                    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || flags < 0 ||
                        (flags & O_ACCMODE) != O_RDONLY)
                        throw std::runtime_error("invalid read-only catalog fd");
                    plan["source_identity"] = file_identity(st.st_dev, st.st_ino, st.st_size);
                    src = "/proc/self/fd/" + std::to_string(fd);
                }
                auto dirpath = [&](int fd, const char *key) {
                    struct stat st{};
                    if (fstat(fd, &st) || !S_ISDIR(st.st_mode))
                        throw std::runtime_error("expected directory descriptor");
                    plan[key] = std::to_string(st.st_dev) + ":" + std::to_string(st.st_ino);
                    return "/proc/self/fd/" + std::to_string(fd);
                };
                cache = dirpath(fds[fds.size() - 2].v, "cache_identity");
                out = dirpath(fds.back().v, "directory_identity") + "/" + out;
            }
            if (automatic)
                plan["api"] = uup_api::endpoint();
        } else if (catalog) {
            // A misspelled selection field must not turn an edition plan into a whole-revision fetch.
            for (const auto &k : plan.getMemberNames()) {
                bool common = k == "operation";
                bool identity = operation != "uup.updates" && (k == "id" || k == "revision");
                bool search = operation == "uup.updates" && (k == "architecture" || k == "q");
                bool filter =
                    (operation == "uup.packages" || lock_plan) && (k == "language" || k == "edition");
                bool page = (operation == "uup.packages" || operation == "uup.updates") &&
                            (k == "limit" || k == "cursor");
                if (!(common || identity || search || filter || page || (lock_plan && k == "output") ||
                      (local_variants && (k == "cache_dir" || k == "offline" || k == "allow_http"))))
                    throw std::runtime_error("unknown UUP catalog plan field");
            }
            if (!src.empty())
                throw std::runtime_error("online catalog jobs do not take a source");
            if (local_variants) {
                cache = plan.get("cache_dir", "").asString();
                if (!out.empty() || !plan.get("offline", false).isBool())
                    throw std::runtime_error("invalid cached variants options");
                if (fds.empty()) {
                    if (!fs::path(cache).is_absolute())
                        throw std::runtime_error("expected absolute cache directory");
                } else {
                    struct stat st{};
                    if (fds.size() != 1 || !cache.empty() || fstat(fds[0].v, &st) ||
                        !S_ISDIR(st.st_mode))
                        throw std::runtime_error("expected cache directory fd");
                    plan["cache_identity"] = std::to_string(st.st_dev) + ":" + std::to_string(st.st_ino);
                    cache = "/proc/self/fd/" + std::to_string(fds[0].v);
                }
            } else if (lock_plan) {
                if (fds.empty()) {
                    if (!fs::path(out).is_absolute() || fs::path(out).filename().empty())
                        throw std::runtime_error("plan output must be an absolute new filename");
                } else {
                    struct stat dir{};
                    if (fds.size() != 1 || fstat(fds[0].v, &dir) || !S_ISDIR(dir.st_mode) ||
                        out.empty() || out == "." || out == ".." || out != fs::path(out).filename())
                        throw std::runtime_error("expected output directory fd and a new filename");
                    plan["directory_identity"] =
                        std::to_string(dir.st_dev) + ":" + std::to_string(dir.st_ino);
                    out = "/proc/self/fd/" + std::to_string(fds[0].v) + "/" + out;
                }
            } else if (!fds.empty() || !out.empty())
                throw std::runtime_error("catalog browsing does not take files");
            plan["api"] = uup_api::endpoint();
        } else {
            if (!fds.empty() && fds.size() != ((build || cache_job) ? 2u : 1u))
                throw std::runtime_error("expected source fd and destination directory fd");
            if (fds.empty()) {
                if (!fs::path(src).is_absolute() ||
                    ((build || cache_job) && !fs::path(out).is_absolute()))
                    throw std::runtime_error("local path submissions require absolute paths");
            } else {
                struct stat a{}, b{};
                if (fstat(fds[0].v, &a) || !S_ISREG(a.st_mode) || !src.empty())
                    throw std::runtime_error("invalid source fd");
                int access = fcntl(fds[0].v, F_GETFL);
                if (access < 0 || (access & O_ACCMODE) != O_RDONLY)
                    throw std::runtime_error("expected a read-only source");
                plan["source_identity"] = file_identity(a.st_dev, a.st_ino, a.st_size);
                src = "/proc/self/fd/" + std::to_string(fds[0].v);
                if (cache_job) {
                    if (!out.empty() || fstat(fds[1].v, &b) || !S_ISDIR(b.st_mode))
                        throw std::runtime_error("expected cache directory fd without a path");
                    plan["directory_identity"] =
                        std::to_string(b.st_dev) + ":" + std::to_string(b.st_ino);
                    out = "/proc/self/fd/" + std::to_string(fds[1].v);
                } else if (build) {
                    if (fstat(fds[1].v, &b) || !S_ISDIR(b.st_mode) || out.empty() || out == "." ||
                        out == ".." || out != fs::path(out).filename())
                        throw std::runtime_error("invalid destination directory or filename");
                    plan["directory_identity"] =
                        std::to_string(b.st_dev) + ":" + std::to_string(b.st_ino);
                    out = "/proc/self/fd/" + std::to_string(fds[1].v) + "/" + out;
                }
            }
        }
        if (key.size() > 256)
            throw std::runtime_error("key too long");
        if (!key.empty() && keys.count(key)) {
            auto &j = jobs.at(keys.at(key));
            if (j.plan != plan)
                throw std::runtime_error("idempotency conflict");
            return j.view;
        }
        if (!current.empty())
            throw std::runtime_error("worker busy");
        if (jobs.size() >= 256)
            throw std::runtime_error("job history full; forget completed jobs");
        std::vector<std::string> args;
        if (composing) {
            args = {"wintool", "--uup-worker", "build"};
            if (plan.isMember("lock"))
                args.insert(args.end(), {src, plan["lock"].asString()});
            else {
                if (plan.isMember("architecture"))
                    args.insert(args.end(), {"--architecture", plan["architecture"].asString()});
                if (plan.isMember("catalog_build"))
                    args.insert(args.end(), {"--catalog-build", plan["catalog_build"].asString()});
            }
            args.insert(args.end(),
                        {"--cache-dir", cache, "--output", out, "--language",
                         plan["language"].asString(), "--edition", plan["edition"].asString(),
                         "--size-mib", plan.get("size_mib", 40960).asString(), "--sector-size",
                         plan.get("sector_size", 512).asString()});
            if (plan.get("offline", false).asBool())
                args.push_back("--offline");
            if (plan.get("base_only", false).asBool())
                args.push_back("--base-only");
            if (plan.get("allow_http", false).asBool())
                args.push_back("--allow-http");
        } else if (catalog) {
            args = catalog_args(operation, plan, out);
            if (local_variants) {
                args.insert(args.end(), {"--cache-dir", cache});
                if (plan.get("offline", false).asBool())
                    args.push_back("--offline");
                if (plan.get("allow_http", false).asBool())
                    args.push_back("--allow-http");
            }
        } else if (check_image) {
            args = {"wintool",
                    "--uup-worker",
                    "check-image",
                    src,
                    plan["lock"].asString(),
                    out,
                    plan["sha256"].asString(),
                    plan["index"].asString()};
        } else if (fetch) {
            args = {"wintool", "--uup-worker", "fetch", src, plan["lock"].asString(), out};
            if (plan.isMember("sha256"))
                args.push_back(plan["sha256"].asString());
            if (plan.get("allow_http", false).asBool())
                args.emplace_back("--allow-http");
        } else {
            std::string fmt = plan.get("format", "qcow2").asString();
            auto index = plan.get("index", 1);
            auto size = plan.get("size_mib", 40960), sector = plan.get("sector_size", 512);
            if (!index.isUInt() || !size.isUInt() || !sector.isUInt() || (fmt != "qcow2" && fmt != "raw"))
                throw std::runtime_error("invalid plan options");
            args = {"wintool",    "--worker",      src,       "--output",      out, "--format", fmt,
                    "--size-mib", size.asString(), "--index", index.asString(), "--sector-size",
                    sector.asString()};
            if (plan.get("data_only", false).asBool())
                args.emplace_back("--data-only");
            if (!build) {
                args[1] = operation == "inspect" ? "--inspect-worker" : "--plan-worker";
            }
            if (operation == "inspect")
                args.resize(3);
        }
        for (auto &s : args)
            if (s.find('\0') != s.npos)
                throw std::runtime_error("NUL in argument");
        std::vector<char *> av;
        for (auto &s : args)
            av.push_back(s.data());
        av.push_back(nullptr);
        int pair[2];
        if (pipe2(pair, O_CLOEXEC))
            throw std::runtime_error("pipe failed");
        FD readpipe(pair[0]), writepipe(pair[1]);
        fcntl(readpipe.v, F_SETFL, O_NONBLOCK);
        auto jid = id();
        auto parent = getpid();
        fs::path destination;
        if (build || composing)
            destination = fs::canonical(fs::path(out).parent_path()) / fs::path(out).filename();
        int ctrl[2];
        if (pipe2(ctrl, O_CLOEXEC))
            throw std::runtime_error("cannot create commit channel");
        FD ackread(ctrl[0]), ackwrite(ctrl[1]);
        pid_t child = fork();
        if (child < 0)
            throw std::runtime_error("fork failed");
        if (!child) {
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            if (getppid() != parent)
                _exit(125);
            if (dup2(writepipe.v, STDOUT_FILENO) < 0)
                _exit(126);
            if (fcntl(ackread.v, F_SETFD, 0) < 0 ||
                setenv("WINTOOL_COMMIT_FD", std::to_string(ackread.v).c_str(), 1))
                _exit(126);
            for (auto &f : fds)
                if (fcntl(f.v, F_SETFD, 0) < 0)
                    _exit(126);
            execv("/proc/self/exe", av.data());
            _exit(127);
        }
        auto &j = jobs[jid];
        j.pid = child;
        j.pipe = std::move(readpipe);
        j.ack = std::move(ackwrite);
        j.destination = destination.string();
        j.key = key;
        j.plan = plan;
        j.view["version"] = 1;
        j.view["job_id"] = jid;
        j.view["seq"] = Json::UInt64(1);
        j.view["state"] = "running";
        j.view["phase"] = fetch ? "resolve" : catalog ? "catalog" : "inspect";
        j.view["progress"] = Json::objectValue;
        if (!key.empty())
            keys[key] = jid;
        current = jid;
        save(j);
        return j.view;
    }
    void request(int c) {
        char text[16384], control[CMSG_SPACE(sizeof(int) * 4)]{};
        iovec io{text, sizeof text};
        msghdr msg{};
        msg.msg_iov = &io;
        msg.msg_iovlen = 1;
        msg.msg_control = control;
        msg.msg_controllen = sizeof control;
        auto n = recvmsg(c, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        std::vector<FD> fds;
        for (auto *p = CMSG_FIRSTHDR(&msg); n >= 0 && p; p = CMSG_NXTHDR(&msg, p))
            if (p->cmsg_level == SOL_SOCKET && p->cmsg_type == SCM_RIGHTS) {
                auto *v = reinterpret_cast<int *>(CMSG_DATA(p));
                for (size_t k = 0; k < (p->cmsg_len - CMSG_LEN(0)) / sizeof(int); k++)
                    fds.emplace_back(v[k]);
            }
        if (n <= 0) {
            closeclient(c);
            return;
        }
        try {
            if (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))
                throw std::runtime_error("request exceeds limit");
            auto r = decode({text, size_t(n)});
            if (r.get("version", 1) != 1)
                throw std::runtime_error("unsupported protocol version");
            std::string op = r["op"].asString();
            J result;
            if (op == "submit")
                result = submit(r, fds);
            else if (op == "inspect" || op == "plan" || op == "uup.fetch" || op == "uup.check-image" ||
                     op == "uup.build" || catalog_operation(op)) {
                r["plan"]["operation"] = op;
                result = submit(r, fds);
            } else if (op == "capabilities") {
                result["version"] = 1;
                result["concurrent_workers"] = 1;
                result["fd_submit"] = true;
                for (auto op : {"inspect", "plan", "submit", "status", "subscribe", "cancel", "forget",
                                "uup.fetch", "uup.updates", "uup.variants", "uup.packages", "uup.plan",
                                "uup.check-image", "uup.build"})
                    result["operations"].append(op);
                for (auto fmt : {"raw", "qcow2"})
                    result["output_formats"].append(fmt);
                result["history"] = "journaled snapshots";
            } else {
                auto it = jobs.find(r["job_id"].asString());
                if (it == jobs.end())
                    throw std::runtime_error("unknown job");
                auto &j = it->second;
                if (op == "forget") {
                    if (!finished(j.view))
                        throw std::runtime_error("cannot forget active job");
                    auto jid = it->first;
                    fs::remove(journal / (jid + ".json"));
                    if (!j.key.empty())
                        keys.erase(j.key);
                    jobs.erase(it);
                    J ok;
                    ok["forgotten"] = jid;
                    reply(c, ok);
                    closeclient(c);
                    return;
                } else if (op == "cancel" && !finished(j.view) && j.view["phase"] != "commit" &&
                           j.view["phase"] != "complete") {
                    if (kill(j.pid, SIGTERM))
                        throw std::runtime_error("cannot cancel worker");
                    j.view["state"] = "cancelling";
                    notify(j);
                } else if (op == "subscribe" && !finished(j.view) &&
                           r.get("after_seq", 0).asUInt64() == j.view["seq"].asUInt64()) {
                    watches[c] = it->first;
                    return; // long-poll the next snapshot
                } else if (op != "status" && op != "cancel" && op != "subscribe")
                    throw std::runtime_error("unknown operation");
                result = j.view;
            }
            reply(c, result);
        } catch (const std::exception &e) {
            J j;
            j["error"] = e.what();
            reply(c, j);
        }
        closeclient(c);
    }
};
volatile sig_atomic_t shutdown_flag;
void halt(int) {
    shutdown_flag = 1;
}
} // namespace
int serve(const std::string &path) {
    auto a = address(path);
    auto parent = fs::path(path).parent_path();
    if (parent.empty())
        parent = ".";
    struct stat st{};
    if (stat(parent.c_str(), &st) || st.st_uid != geteuid() || (st.st_mode & 0077))
        throw std::runtime_error("socket requires a private owner-only directory");
    FD lock(open((path + ".lock").c_str(), O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (lock.v < 0 || flock(lock.v, LOCK_EX | LOCK_NB))
        throw std::runtime_error("job supervisor already running or lock not available");
    if (!lstat(path.c_str(), &st)) {
        FD probe(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0));
        if (!S_ISSOCK(st.st_mode) || probe.v < 0 || connect(probe.v, (sockaddr *)&a, sizeof a) == 0 ||
            errno != ECONNREFUSED)
            throw std::runtime_error("socket path is in use");
        if (unlink(path.c_str()))
            throw std::runtime_error("cannot clear stale socket");
    }
    FD fd(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (fd.v < 0 || bind(fd.v, (sockaddr *)&a, sizeof a))
        throw std::runtime_error("cannot bind job socket");
    struct Cleanup {
        std::string p;
        ~Cleanup() {
            unlink(p.c_str());
        }
    } cleanup{path};
    if (chmod(path.c_str(), 0600) || listen(fd.v, 16))
        throw std::runtime_error("cannot listen");
    struct sigaction sa{};
    sa.sa_handler = halt;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    Server s(path + ".jobs");
    while (!shutdown_flag) {
        s.reap();
        std::vector<pollfd> p = {{fd.v, POLLIN, 0}};
        if (!s.current.empty())
            p.push_back({s.jobs.at(s.current).pipe.v, POLLIN, 0});
        for (auto &[k, v] : s.clients)
            p.push_back({k, POLLIN, 0});
        if (poll(p.data(), p.size(), 100) < 0) {
            if (errno == EINTR)
                continue;
            throw std::runtime_error("poll failed");
        }
        for (auto e : p) {
            if (!e.revents)
                continue;
            if (e.fd == fd.v) {
                FD other(accept4(fd.v, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
                struct ucred cred{};
                socklen_t n = sizeof cred;
                if (other.v >= 0 && s.clients.size() < 32 &&
                    !getsockopt(other.v, SOL_SOCKET, SO_PEERCRED, &cred, &n) && cred.uid == geteuid()) {
                    int k = other.v;
                    s.clients.emplace(k, std::move(other));
                }
            } else if (s.clients.count(e.fd)) {
                if (s.watches.count(e.fd))
                    s.closeclient(e.fd);
                else
                    s.request(e.fd);
            }
        }
    }
    if (!s.current.empty()) {
        auto &j = s.jobs.at(s.current);
        kill(j.pid, SIGKILL);
        waitpid(j.pid, nullptr, 0);
    }
    return 0;
}
int rpc_call(const std::string &path, const std::string &request) {
    auto a = address(path);
    FD fd(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0));
    if (fd.v < 0 || connect(fd.v, (sockaddr *)&a, sizeof a))
        throw std::runtime_error("cannot connect to job supervisor");
    if (send(fd.v, request.data(), request.size(), MSG_NOSIGNAL) != (ssize_t)request.size())
        throw std::runtime_error("send failed");
    char b[65536];
    auto n = recv(fd.v, b, sizeof b, 0);
    if (n <= 0)
        throw std::runtime_error("job supervisor disconnected");
    std::string result(b, n);
    std::cout << result << '\n';
    return decode(result).isMember("error") ? 1 : 0;
}

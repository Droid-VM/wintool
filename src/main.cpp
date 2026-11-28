#include "disk.hpp"
#include "media.hpp"
#include "bcd.hpp"
#include "volumes.h"
#include "jobs.hpp"
#include "uup.hpp"
#include "uup_image.hpp"
#include "receipt.hpp"
#include <wimlib.h>
#include <json/json.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <cerrno>
#include <algorithm>
#include <charconv>
#include <chrono>
#include <clocale>
#include <cstring>
#include <filesystem>
#include <vector>
#include <poll.h>
#include <sys/resource.h>
#include <fstream>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <system_error>

namespace fs = std::filesystem;
static Source *input;
static Layout *target;
static bool readonly = false;
extern "C" int wt_readonly() {
    return readonly;
}
static std::string failure;
static const char *active_phase = "inspect";
static int device_error;
static volatile sig_atomic_t stop_requested;
static void stop(int) {
    stop_requested = 1;
}
static void checked() {
    if (stop_requested)
        throw std::runtime_error("cancelled");
}
static const Slice &part(int i) {
    return i == WT_ESP ? target->esp : target->windows;
}
extern "C" uint64_t wt_size(int i) {
    return part(i).size;
}
extern "C" uint64_t wt_start(int i) {
    return part(i).start;
}
template <class F> static int adapter(F f) noexcept {
    try {
        f();
        return 0;
    } catch (const std::system_error &e) {
        failure = e.what();
        device_error = errno = e.code().value();
    } catch (const std::exception &e) {
        failure = e.what();
        errno = EIO;
    }
    return -1;
}
extern "C" int wt_read(int i, uint64_t o, void *p, size_t n) {
    return adapter([&] { part(i).read(o, p, n); });
}
extern "C" int wt_write(int i, uint64_t o, const void *p, size_t n) {
    return adapter([&] {
        checked();
        part(i).write(o, p, n);
    });
}
extern "C" int wt_sync() {
    return adapter([&] { target->esp.disk.sync(); });
}
extern "C" int wt_media_dup_fd() {
    return fcntl(input->fd, F_DUPFD_CLOEXEC, 3);
}
extern "C" uint64_t wt_media_size() {
    return input->image->size;
}
extern "C" int wt_media_pread(void *p, size_t n, off_t o) {
    return adapter([&] {
        checked();
        input->image->read(o, p, n);
    });
}
static std::string json(const Json::Value &v) {
    Json::StreamWriterBuilder b;
    b["indentation"] = "";
    return Json::writeString(b, v);
}
static void phase(const char *name, uint64_t done = 0, uint64_t total = 0) {
    active_phase = name;
    Json::Value v;
    v["phase"] = name;
    v["done"] = Json::UInt64(done);
    v["total"] = total ? Json::Value(Json::UInt64(total)) : Json::Value();
    std::cout << json(v) << '\n' << std::flush;
}
static void wc(int r, const char *where) {
    if (r)
        throw std::runtime_error(std::string(where) + ": " +
                                 wimlib_get_error_string((wimlib_error_code)r) +
                                 (failure.empty() ? "" : "; " + failure));
}
static wimlib_progress_status progress(wimlib_progress_msg m, union wimlib_progress_info *i, void *) {
    if (stop_requested)
        return WIMLIB_PROGRESS_STATUS_ABORT;
    static auto prev = std::chrono::steady_clock::time_point{};
    auto now = std::chrono::steady_clock::now();
    if (m == WIMLIB_PROGRESS_MSG_EXTRACT_STREAMS && now - prev >= std::chrono::seconds(1)) {
        prev = now;
        phase("apply_windows", i->extract.completed_bytes, i->extract.total_bytes);
    }
    return WIMLIB_PROGRESS_STATUS_CONTINUE;
}
struct Wim {
    WIMStruct *w = nullptr;
    wimlib_wim_info info{};
    bool own = true;
    explicit Wim(WIMStruct *borrowed) : w(borrowed), own(false) {
        wc(wimlib_get_wim_info(w, &info), "inspect UUP OS");
    }
    explicit Wim(Source &s) {
        input = &s;
        wc(wimlib_open_wim("wintool:source", WIMLIB_OPEN_FLAG_ERROR_IF_SPLIT, &w), "open image");
        wc(wimlib_get_wim_info(w, &info), "inspect");
    }
    ~Wim() {
        if (own) {
            wimlib_free(w);
            input = nullptr;
        }
    }
    std::string prop(int i, const char *k) {
        auto *p = wimlib_get_image_property(w, i, k);
        return p ? p : "";
    }
    Json::Value describe(int i) {
        Json::Value v;
        v["index"] = i;
        v["name"] = prop(i, "NAME");
        v["edition"] = prop(i, "WINDOWS/EDITIONID");
        auto a = prop(i, "WINDOWS/ARCH");
        v["arch"] = a == "12" ? "arm64" : a == "9" ? "x64" : a;
        v["language"] = prop(i, "WINDOWS/LANGUAGES/DEFAULT");
        v["build"] = prop(i, "WINDOWS/VERSION/BUILD");
        v["expanded_bytes"] = prop(i, "TOTALBYTES");
        return v;
    }
};
static int visit(const struct wimlib_dir_entry *, void *) {
    return 0;
}
static void preflight(Wim &w, int i, bool boot) {
    if (i < 1 || (unsigned)i > w.info.image_count)
        throw std::runtime_error("invalid edition index");
    if (!boot)
        return;
    auto arch = w.prop(i, "WINDOWS/ARCH");
    if (arch != "9" && arch != "12")
        throw std::runtime_error("expected x64 or ARM64 Windows");
    for (auto p : {"/Windows/Boot/EFI/bootmgfw.efi", "/Windows/System32/config/BCD-Template",
                   "/Windows/System32/winload.efi"})
        wc(wimlib_iterate_dir_tree(w.w, i, p, 0, visit, nullptr), p);
}
static unsigned number(std::string_view s) {
    unsigned n;
    auto [end, e] = std::from_chars(s.data(), s.data() + s.size(), n);
    if (e != std::errc{} || end != s.data() + s.size())
        throw std::runtime_error("invalid unsigned integer");
    return n;
}
struct Options {
    std::string src, out, format = "qcow2";
    unsigned index = 1, mib = 40960;
    bool boot = true;
};
static Options options(int argc, char **argv, int start) {
    if (start >= argc)
        throw std::runtime_error("missing input");
    Options o;
    o.src = argv[start++];
    for (int i = start; i < argc; i++) {
        std::string k = argv[i];
        if (k == "--data-only") {
            o.boot = false;
            continue;
        }
        if (i + 1 >= argc)
            throw std::runtime_error("option needs value: " + k);
        std::string v = argv[++i];
        if (k == "--output")
            o.out = v;
        else if (k == "--format")
            o.format = v;
        else if (k == "--index")
            o.index = number(v);
        else if (k == "--size-mib")
            o.mib = number(v);
        else
            throw std::runtime_error("unknown option " + k);
    }
    if (o.mib < 512 || o.mib > 262144 || (o.format != "raw" && o.format != "qcow2"))
        throw std::runtime_error("invalid disk format or size");
    return o;
}
static Bytes file_from_windows(const char *path) {
    void *ptr = nullptr;
    size_t n = 0;
    if (wt_get_ntfs_file(path, &ptr, &n, 64 << 20) || !ptr)
        throw std::runtime_error(std::string("cannot read deployed ") + path);
    std::unique_ptr<void, decltype(&free)> mem(ptr, free);
    return Bytes((uint8_t *)ptr, (uint8_t *)ptr + n);
}
static void fatok(int r) {
    if (r)
        throw std::runtime_error("FatFs error " + std::to_string(r));
}
struct BootEntry {
    std::string source, relative;
    bool dir;
};
struct BootTree {
    std::string prefix;
    std::vector<BootEntry> files;
};
static int add_boot_entry(const wimlib_dir_entry *e, void *ctx) noexcept {
    try {
        auto &tree = *static_cast<BootTree *>(ctx);
        std::string path = e->full_path;
        std::replace(path.begin(), path.end(), '\\', '/');
        if (path.size() == tree.prefix.size())
            return 0;
        if (path.size() <= tree.prefix.size() ||
            strncasecmp(path.c_str(), tree.prefix.c_str(), tree.prefix.size()) ||
            path[tree.prefix.size()] != '/')
            return WIMLIB_ERR_INVALID_PARAM;
        auto relative = path.substr(tree.prefix.size() + 1);
        if (relative.empty() || relative.size() > 1024 || tree.files.size() >= 4096 ||
            e->attributes & WIMLIB_FILE_ATTRIBUTE_REPARSE_POINT)
            return WIMLIB_ERR_UNSUPPORTED_FILE;
        for (auto &token : fs::path(relative)) {
            std::string part = token.string();
            if (part.empty() || part == "." || part == ".." || part.back() == '.' ||
                part.back() == ' ' || part.find_first_of(":*?\"<>|") != part.npos ||
                !std::all_of(part.begin(), part.end(),
                             [](unsigned char c) { return c >= 32 && c < 127; }))
                return WIMLIB_ERR_UNSUPPORTED_FILE;
        }
        tree.files.push_back({path, relative, bool(e->attributes & WIMLIB_FILE_ATTRIBUTE_DIRECTORY)});
        return 0;
    } catch (...) {
        return WIMLIB_ERR_NOMEM;
    }
}
static void copy_boot_tree(Wim &w, unsigned index, const std::string &source, const std::string &dest,
                           bool required) {
    BootTree t{source, {}};
    int r = wimlib_iterate_dir_tree(w.w, index, source.c_str(), WIMLIB_ITERATE_DIR_TREE_FLAG_RECURSIVE,
                                    add_boot_entry, &t);
    if (r == WIMLIB_ERR_PATH_DOES_NOT_EXIST && !required)
        return;
    wc(r, "enumerate Windows boot resources");
    fatok(wt_fat_dir(dest.c_str()));
    for (auto &e : t.files) {
        checked();
        auto path = dest + "/" + e.relative;
        if (e.dir)
            fatok(wt_fat_dir(path.c_str()));
        else {
            // BCD is built separately from the installed system's template.
            if (!strcasecmp(e.relative.c_str(), "BCD"))
                continue;
            auto bytes = file_from_windows(e.source.c_str());
            fatok(wt_fat_put(path.c_str(), bytes.data(), bytes.size()));
        }
    }
}
static void install_boot(Wim &w, unsigned index, const Layout &l) {
    auto efi = file_from_windows("/Windows/Boot/EFI/bootmgfw.efi");
    auto tpl = file_from_windows("/Windows/System32/config/BCD-Template");
    auto bcd = make_bcd(tpl, l, w.prop(index, "NAME"));
    fatok(wt_fat_open());
    for (auto p : {"EFI", "EFI/BOOT", "EFI/Microsoft", "EFI/Microsoft/Boot"})
        fatok(wt_fat_dir(p));
    copy_boot_tree(w, index, "/Windows/Boot/EFI", "EFI/Microsoft/Boot", true);
    copy_boot_tree(w, index, "/Windows/Boot/Fonts", "EFI/Microsoft/Boot/Fonts", false);
    copy_boot_tree(w, index, "/Windows/Boot/Resources", "EFI/Microsoft/Boot/Resources", false);
    fatok(wt_fat_put(w.prop(index, "WINDOWS/ARCH") == "12" ? "EFI/BOOT/BOOTAA64.EFI"
                                                           : "EFI/BOOT/BOOTX64.EFI",
                     efi.data(), efi.size()));
    fatok(wt_fat_put("EFI/Microsoft/Boot/BCD", bcd.data(), bcd.size()));
    fatok(wt_fat_close());
}
static void verify_geometry(const Layout &l) {
    uint8_t h[512];
    l.esp.disk.read(512, h, 512);
    if (memcmp(h, "EFI PART", 8))
        throw std::runtime_error("missing primary GPT");
    l.esp.disk.read(l.esp.disk.size - 512, h, 512);
    if (memcmp(h, "EFI PART", 8))
        throw std::runtime_error("missing backup GPT");
    l.esp.read(0, h, sizeof h);
    if (memcmp(h + 82, "FAT32", 5))
        throw std::runtime_error("missing ESP FAT32");
    l.windows.read(0, h, sizeof h);
    if (memcmp(h + 3, "NTFS    ", 8))
        throw std::runtime_error("missing NTFS");
}
struct Output {
    int fd = -1, dir = -1;
    std::string name;
    explicit Output(const std::string &path) {
        if (path.empty())
            throw std::runtime_error("--output required");
        fs::path f(path);
        name = f.filename();
        if (name.empty() || name == "." || name == "..")
            throw std::runtime_error("invalid output filename");
        dir = open((f.has_parent_path() ? f.parent_path() : fs::path(".")).c_str(),
                   O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dir < 0)
            throw std::system_error(errno, std::generic_category(), "open output directory");
        struct stat st{};
        if (fstatat(dir, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
            close(dir);
            throw std::runtime_error("target already exists or is inaccessible");
        }
        // No orphan to unlink after SIGKILL; one inode, even while publishing.
        fd = openat(dir, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
        if (fd < 0) {
            int e = errno;
            close(dir);
            throw std::system_error(e, std::generic_category(),
                                    "target filesystem must support unnamed temporary inodes");
        }
    }
    void publish() {
        checked();
        auto src = "/proc/self/fd/" + std::to_string(fd);
        if (linkat(AT_FDCWD, src.c_str(), dir, name.c_str(), AT_SYMLINK_FOLLOW) < 0)
            throw std::system_error(errno, std::generic_category(), "publish without overwrite");
        if (fsync(dir) < 0)
            throw std::system_error(errno, std::generic_category(),
                                    "output linked but directory sync failed");
    }
    ~Output() {
        if (fd >= 0)
            close(fd);
        if (dir >= 0)
            close(dir);
    }
};
static Json::Value verify_file(const char *, bool);
static uint64_t host_write_bytes() {
    std::ifstream f("/proc/self/io");
    std::string key;
    uint64_t value;
    while (f >> key >> value)
        if (key == "write_bytes:")
            return value;
    return 0;
}
static Json::Value build_disk(Wim &w, const Options &o, Json::Value origin = Json::nullValue) {
    auto begin = std::chrono::steady_clock::now();
    auto before = host_write_bytes();
    preflight(w, o.index, o.boot);
    checked();
    Output dst(o.out);
    auto disk = create_disk(dst.fd, uint64_t(o.mib) << 20, o.format);
    phase("partition");
    auto layout = partition_disk(*disk);
    target = &layout;
    phase("format");
    fatok(wt_format_esp());
    if (wt_format_ntfs())
        throw std::runtime_error("NTFS quick format failed: " + failure);
    phase("apply_windows");
    wimlib_register_progress_function(w.w, progress, nullptr);
    wc(wimlib_extract_image(w.w, o.index, "wintool:windows", WIMLIB_EXTRACT_FLAG_NTFS), "apply WIM");
    if (o.boot) {
        phase("configure_boot");
        install_boot(w, o.index, layout);
    }
    phase("verify");
    disk->sync();
    auto self = "/proc/self/fd/" + std::to_string(dst.fd);
    (void)verify_file(self.c_str(), o.boot);
    checked();
    struct stat identity{};
    if (fstat(dst.fd, &identity))
        throw std::system_error(errno, std::generic_category(), "stat finished image");
    active_phase = "commit";
    Json::Value receipt;
    receipt["phase"] = active_phase;
    receipt["identity"] = file_identity(identity.st_dev, identity.st_ino, identity.st_size);
    std::cout << json(receipt) << '\n' << std::flush;
    if (const char *ack = getenv("WINTOOL_COMMIT_FD")) {
        int fd = number(ack);
        pollfd p{fd, POLLIN, 0};
        char c = 0;
        if (poll(&p, 1, 30000) != 1 || read(fd, &c, 1) != 1 || c != 'Y')
            throw std::runtime_error("commit not acknowledged");
    }
    dst.publish();
    Json::Value v;
    v["phase"] = "complete";
    v["output"] = o.out;
    v["boot_configured"] = o.boot;
    v["host_write_bytes"] = Json::UInt64(host_write_bytes() - before);
    v["allocated_bytes"] = Json::UInt64(uint64_t(identity.st_blocks) * 512);
    v["elapsed_ms"] = Json::Int64(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begin)
            .count());
    struct rusage usage{};
    if (!getrusage(RUSAGE_SELF, &usage))
        v["peak_rss_kib"] = Json::Int64(usage.ru_maxrss);
    if (!origin.isNull())
        v["source"] = std::move(origin);
    return v;
}
static void build(const Options &o) {
    Source source(o.src);
    Wim w(source);
    std::cout << json(build_disk(w, o)) << '\n';
}
Json::Value write_uup_disk(WIMStruct *image, unsigned index, const std::string &output,
                           unsigned size_mib, Json::Value origin) {
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
    Wim w(image);
    Options o;
    o.index = index;
    o.out = output;
    o.mib = size_mib;
    return build_disk(w, o, std::move(origin));
}
static Json::Value verify_file(const char *path, bool boot) {
    int f = open(path, O_RDONLY | O_CLOEXEC);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open disk");
    struct Close {
        int fd;
        ~Close() {
            close(fd);
        }
    } closefd{f};
    auto disk = open_disk(f);
    auto l = read_layout(*disk);
    target = &l;
    readonly = true;
    verify_geometry(l);
    Json::Value result;
    result["gpt"] = "both copies valid";
    result["ntfs_bytes"] = Json::UInt64(l.windows.size);
    if (boot) {
        fatok(wt_fat_open());
        auto get = [](const char *p) {
            void *b = nullptr;
            size_t n = 0;
            fatok(wt_fat_get(p, &b, &n, 64 << 20));
            std::unique_ptr<void, decltype(&free)> hold(b, free);
            return Bytes((uint8_t *)b, (uint8_t *)b + n);
        };
        auto bcd = get("EFI/Microsoft/Boot/BCD");
        result["bcd"] = verify_bcd(bcd, l);
        auto bootmgr = get("EFI/Microsoft/Boot/bootmgfw.efi");
        if (bootmgr.size() < 64 || memcmp(bootmgr.data(), "MZ", 2))
            throw std::runtime_error("invalid boot manager");
        uint32_t pe = 0;
        memcpy(&pe, bootmgr.data() + 0x3c, 4);
        range(pe, 6, bootmgr.size());
        if (memcmp(bootmgr.data() + pe, "PE\0\0", 4))
            throw std::runtime_error("invalid EFI executable");
        uint16_t machine = 0;
        memcpy(&machine, bootmgr.data() + pe + 4, 2);
        if (machine != 0xaa64 && machine != 0x8664)
            throw std::runtime_error("unsupported EFI machine");
        result["arch"] = machine == 0xaa64 ? "arm64" : "x64";
        if (get(machine == 0xaa64 ? "EFI/BOOT/BOOTAA64.EFI" : "EFI/BOOT/BOOTX64.EFI") != bootmgr)
            throw std::runtime_error("fallback bootloader mismatch");
        fatok(wt_fat_close());
        auto loader = file_from_windows("/Windows/System32/winload.efi");
        if (loader.size() < 64 || memcmp(loader.data(), "MZ", 2))
            throw std::runtime_error("invalid winload.efi");
        uint32_t off;
        memcpy(&off, loader.data() + 0x3c, 4);
        range(off, 6, loader.size());
        if (memcmp(loader.data() + off, "PE\0\0", 4) || memcmp(loader.data() + off + 4, &machine, 2))
            throw std::runtime_error("EFI/Windows loader architecture mismatch");
    }
    result["boot_files_verified"] = boot;
    return result;
}
static Json::Value partition_estimate(unsigned mib) {
    Json::Value a(Json::arrayValue);
    auto add = [&](const char *kind, uint64_t start, uint64_t bytes) {
        Json::Value p;
        p["kind"] = kind;
        p["offset"] = Json::UInt64(start);
        p["bytes"] = Json::UInt64(bytes);
        a.append(p);
    };
    add("esp-fat32", 1ULL << 20, 260ULL << 20);
    add("msr", 261ULL << 20, 16ULL << 20);
    add("windows-ntfs", 277ULL << 20, uint64_t(mib - 278) << 20);
    return a;
}
static int usage() {
    std::cerr
        << "wintool inspect SOURCE\nwintool plan|build SOURCE [--index N] [--size-mib N] "
           "[--format raw|qcow2] --output FILE [--data-only]\n"
           "wintool verify DISK [--data-only]\nwintool bcd list HIVE | bcd set INPUT NEW_OUTPUT "
           "OBJECT KEY VALUE\nwintool serve SOCKET | rpc SOCKET JSON\n"
           "wintool uup updates [--architecture ARCH] [--q TEXT] [--limit N] [--cursor TOKEN]\n"
           "wintool uup variants UUID REV [--cache-dir DIR [--offline] [--allow-http]]\n"
           "wintool uup packages UUID REV [--language LANG] [--edition SKU] [--limit N] [--cursor "
           "TOKEN]\n"
           "wintool uup plan UUID REV NEW_CATALOG [--language LANG] [--edition SKU]\n"
           "wintool uup build [CATALOG LOCK] --cache-dir DIR --language LANG --edition SKU\n"
           "    --output NEW.qcow2 [--architecture arm64|amd64] [--catalog-build BUILD.REVISION]\n"
           "    [--size-mib N] [--offline] [--base-only] [--allow-http]\n"
           "  Without a catalog, pin the most recently listed matching update (default: arm64) in DIR.\n"
           "  --base-only: deploy the CompDB OSVersion, without slipstreaming a newer catalog update.\n"
           "wintool uup check-image CATALOG LOCK CACHE_DIR METADATA_SHA256 INDEX\n"
           "wintool uup fetch CATALOG LOCK CACHE_DIR [PACKAGE_SHA256] [--allow-http]\n"
           "  --allow-http: permit publisher-issued HTTP for public packages; requires an HTTPS "
           "v1 lock and SHA-256.\n"
           "wintool uup list CATALOG | files CATALOG LOCK\n"
           "Catalog endpoint: WINTOOL_UUP_API (default https://api.classfun.cn/uup/v1)\n"
           "Direct WU: scan ARCH CLIENT_BUILD NEW_CATALOG | import-sync ARCH CLIENT_BUILD "
           "SOAP_XML NEW_CATALOG\n"
           "Offline: compdb XML | select CATALOG LOCK NEW_CATALOG COMPDB_XML...\n"
           "         fetch-resolved CATALOG LOCK CACHE_DIR LOCATIONS_XML [PACKAGE_SHA256]\n";
    return 2;
}
int main(int argc, char **argv) {
    setlocale(LC_ALL, "");
    wimlib_set_print_errors(true);
    signal(SIGPIPE, SIG_IGN);
    try {
        if (argc < 2)
            return usage();
        std::string cmd = argv[1];
        bool uup_build = cmd == "uup" && argc > 2 && std::string_view(argv[2]) == "build";
        bool background = (cmd == "--worker" || cmd == "--inspect-worker" || cmd == "--plan-worker" ||
                           cmd == "--uup-worker");
        if (background) {
            struct rlimit lim{};
            if (!getrlimit(RLIMIT_AS, &lim)) {
                lim.rlim_cur = std::min<rlim_t>(lim.rlim_cur, 2ULL << 30);
                if (setrlimit(RLIMIT_AS, &lim))
                    throw std::runtime_error("worker memory limit failed");
            }
            (void)nice(5);
        }
        auto result = [&](Json::Value v) {
            if (background) {
                Json::Value e;
                e["phase"] = "complete";
                e["result"] = std::move(v);
                v = std::move(e);
            }
            std::cout << json(v) << '\n';
        };
        if (cmd == "uup" && (argc == 2 || (argc == 3 && (std::string_view(argv[2]) == "--help" ||
                                                         std::string_view(argv[2]) == "-h")))) {
            usage();
            return argc == 2 ? 2 : 0;
        }
        if ((cmd == "uup" && !uup_build) || cmd == "--uup-worker") {
            auto progress = +[](const char *name, uint64_t done, uint64_t total) {
                active_phase = name;
                Json::Value e;
                e["phase"] = name;
                e["done"] = Json::UInt64(done);
                if (total)
                    e["total"] = Json::UInt64(total);
                std::cerr << json(e) << '\n';
            };
            const bool compose = argc > 2 && std::string_view(argv[2]) == "build";
            auto begin = std::chrono::steady_clock::now();
            auto before = compose ? host_write_bytes() : 0;
            auto v = run_uup({argv + 2, argv + argc}, background ? phase : progress);
            if (compose) {
                v["disk_stage_ms"] = v["elapsed_ms"];
                v["disk_stage_write_bytes"] = v["host_write_bytes"];
                v["elapsed_ms"] = Json::Int64(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                  std::chrono::steady_clock::now() - begin)
                                                  .count());
                v["host_write_bytes"] = Json::UInt64(host_write_bytes() - before);
            }
            result(std::move(v));
        } else if ((cmd == "inspect" || cmd == "--inspect-worker") && argc == 3) {
            Source s(argv[2]);
            Wim w(s);
            Json::Value v;
            v["source"] = s.kind;
            v["member"] = s.member;
            v["compression"] = wimlib_get_compression_type_string(
                static_cast<wimlib_compression_type>(w.info.compression_type));
            v["bytes"] = Json::UInt64(s.image->size);
            v["images"] = Json::arrayValue;
            for (unsigned i = 1; i <= w.info.image_count; i++)
                v["images"].append(w.describe(i));
            result(v);
        } else if (cmd == "verify" &&
                   (argc == 3 || (argc == 4 && std::string(argv[3]) == "--data-only")))
            std::cout << json(verify_file(argv[2], argc == 3)) << '\n';
        else if (cmd == "plan" || cmd == "--plan-worker") {
            auto o = options(argc, argv, 2);
            Source s(o.src);
            Wim w(s);
            preflight(w, o.index, o.boot);
            auto v = w.describe(o.index);
            v["format"] = o.format;
            v["disk_mib"] = o.mib;
            v["boot_requested"] = o.boot;
            v["intermediate_images"] = 0;
            auto fields = partition_estimate(o.mib);
            v["partitions"] = fields;
            result(v);
        } else if (cmd == "build" || uup_build) {
            if (!uup_build)
                options(argc, argv, 2);
            struct sigaction sa{};
            sa.sa_handler = stop;
            sigemptyset(&sa.sa_mask);
            sigaction(SIGINT, &sa, nullptr);
            sigaction(SIGTERM, &sa, nullptr);
            auto parent = getpid();
            pid_t pid = fork();
            if (pid < 0)
                throw std::runtime_error("fork failed");
            if (!pid) {
                if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
                    _exit(125);
                argv[1] = const_cast<char *>(uup_build ? "--uup-worker" : "--worker");
                execv("/proc/self/exe", argv);
                _exit(127);
            }
            int status = 0;
            for (;;) {
                if (stop_requested)
                    kill(pid, SIGTERM);
                if (waitpid(pid, &status, 0) == pid)
                    break;
                if (errno != EINTR)
                    throw std::runtime_error("waitpid failed");
            }
            return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
        } else if (cmd == "--worker") {
            signal(SIGINT, stop);
            signal(SIGTERM, stop);
            build(options(argc, argv, 2));
        } else if (cmd == "bcd" && argc == 4 && std::string(argv[2]) == "list")
            std::cout << json(list_bcd(argv[3])) << '\n';
        else if (cmd == "bcd" && argc == 8 && std::string(argv[2]) == "set")
            edit_bcd(argv[3], argv[4], argv[5], argv[6], argv[7]);
        else if (cmd == "serve" && argc == 3)
            return serve(argv[2]);
        else if (cmd == "rpc" && argc == 4)
            return rpc_call(argv[2], argv[3]);
        else
            return usage();
        return 0;
    } catch (const std::exception &e) {
        if (argc > 1 && std::string(argv[1]).ends_with("worker")) {
            Json::Value v;
            v["phase"] = "error";
            v["error"] = e.what();
            auto *sys = dynamic_cast<const std::system_error *>(&e);
            int code = device_error ? device_error : (sys ? sys->code().value() : 0);
            auto *uup = dynamic_cast<const UupBuildError *>(&e);
            v["failed_phase"] = active_phase;
            v["error_code"] = stop_requested                                   ? "cancelled"
                              : dynamic_cast<const UupHttpOptInRequired *>(&e) ? "http_opt_in_required"
                              : uup                                            ? uup->code
                              : code == ENOSPC                                 ? "disk_full"
                              : code == EEXIST                                 ? "output_exists"
                                                                               : "operation_failed";
            std::cout << json(v) << '\n' << std::flush;
        }
        std::cerr << "wintool: " << e.what() << '\n';
        return stop_requested ? 130 : 1;
    }
}

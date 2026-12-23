#include "image_export.hpp"
#include "media.hpp"
#include "volumes.h"
extern "C" {
#include "udfread.h"
}
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <map>
#include <memory>
#include <stdexcept>
#include <sys/resource.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {

std::string lower_ascii(std::string s) {
    for (char &c : s)
        if (c >= 'A' && c <= 'Z')
            c = char(c - 'A' + 'a');
    return s;
}

std::string upper_iso_ident(const std::string &name, bool is_dir) {
    std::string out;
    out.reserve(name.size() + 2);
    for (unsigned char c : name) {
        if (c >= 'a' && c <= 'z')
            out.push_back(char(c - 'a' + 'A'));
        else if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-')
            out.push_back(char(c));
        else
            out.push_back('_');
    }
    if (out.empty())
        out = "_";
    if (out.size() > 200)
        out.resize(200);
    if (!is_dir)
        out += ";1";
    return out;
}

std::vector<uint8_t> utf8_to_utf16be(const std::string &s, bool add_version) {
    std::vector<uint8_t> out;
    out.reserve(s.size() * 2 + 4);
    auto emit = [&](uint16_t u) {
        out.push_back(uint8_t(u >> 8));
        out.push_back(uint8_t(u & 0xff));
    };
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        uint32_t cp = 0;
        if (c < 0x80) {
            cp = c;
            ++i;
        } else if ((c & 0xe0) == 0xc0 && i + 1 < s.size()) {
            cp = ((c & 0x1f) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3f);
            i += 2;
        } else if ((c & 0xf0) == 0xe0 && i + 2 < s.size()) {
            cp = ((c & 0x0f) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3f) << 6) |
                 (static_cast<unsigned char>(s[i + 2]) & 0x3f);
            i += 3;
        } else if ((c & 0xf8) == 0xf0 && i + 3 < s.size()) {
            cp = ((c & 0x07) << 18) | ((static_cast<unsigned char>(s[i + 1]) & 0x3f) << 12) |
                 ((static_cast<unsigned char>(s[i + 2]) & 0x3f) << 6) |
                 (static_cast<unsigned char>(s[i + 3]) & 0x3f);
            i += 4;
        } else {
            cp = '_';
            ++i;
        }
        if (cp <= 0xFFFF)
            emit(uint16_t(cp));
        else
            emit('_');
        if (out.size() >= 200)
            break;
    }
    if (add_version) {
        emit(';');
        emit('1');
    }
    return out;
}

void put16_le(uint8_t *p, uint16_t v) {
    p[0] = uint8_t(v & 0xff);
    p[1] = uint8_t(v >> 8);
}
void put16_be(uint8_t *p, uint16_t v) {
    p[0] = uint8_t(v >> 8);
    p[1] = uint8_t(v & 0xff);
}
void put16_both(uint8_t *p, uint16_t v) {
    put16_le(p, v);
    put16_be(p + 2, v);
}
void put32_le(uint8_t *p, uint32_t v) {
    p[0] = uint8_t(v & 0xff);
    p[1] = uint8_t((v >> 8) & 0xff);
    p[2] = uint8_t((v >> 16) & 0xff);
    p[3] = uint8_t((v >> 24) & 0xff);
}
void put32_be(uint8_t *p, uint32_t v) {
    p[0] = uint8_t((v >> 24) & 0xff);
    p[1] = uint8_t((v >> 16) & 0xff);
    p[2] = uint8_t((v >> 8) & 0xff);
    p[3] = uint8_t(v & 0xff);
}
void put32_both(uint8_t *p, uint32_t v) {
    put32_le(p, v);
    put32_be(p + 4, v);
}

void write_all(int fd, const void *buf, size_t n) {
    const auto *p = static_cast<const uint8_t *>(buf);
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            throw std::system_error(errno ? errno : EIO, std::generic_category(), "write ISO");
        p += size_t(w);
        n -= size_t(w);
    }
}

void write_zeros(int fd, uint64_t n) {
    static const std::array<uint8_t, 65536> zero{};
    while (n) {
        size_t chunk = std::min<uint64_t>(n, zero.size());
        write_all(fd, zero.data(), chunk);
        n -= chunk;
    }
}

struct WimExportProgressCtx {
    const char *phase_name;
    ExportProgressFn cb;
    volatile sig_atomic_t *stop;
    std::chrono::steady_clock::time_point last{};
};

wimlib_progress_status wim_export_progress(wimlib_progress_msg msg, union wimlib_progress_info *info,
                                           void *raw_ctx) {
    auto *ctx = static_cast<WimExportProgressCtx *>(raw_ctx);
    if (ctx->stop && *ctx->stop)
        return WIMLIB_PROGRESS_STATUS_ABORT;
    if (msg == WIMLIB_PROGRESS_MSG_WRITE_STREAMS && ctx->cb) {
        auto now = std::chrono::steady_clock::now();
        if (now - ctx->last >= std::chrono::seconds(1) ||
            info->write_streams.completed_bytes >= info->write_streams.total_bytes) {
            ctx->last = now;
            ctx->cb(ctx->phase_name, info->write_streams.completed_bytes, info->write_streams.total_bytes);
        }
    }
    return WIMLIB_PROGRESS_STATUS_CONTINUE;
}

void wim_check(int rc, const char *where) {
    if (rc)
        throw std::runtime_error(std::string(where) + ": " +
                                 wimlib_get_error_string(static_cast<wimlib_error_code>(rc)));
}

bool is_bootable_wim_image(WIMStruct *src_wim, unsigned index, bool force_bootable) {
    if (force_bootable)
        return true;
    wimlib_wim_info info{};
    if (wimlib_get_wim_info(src_wim, &info) == 0 && info.boot_index == index)
        return true;
    const char *inst = wimlib_get_image_property(src_wim, int(index), "WINDOWS/INSTALLATIONTYPE");
    if (inst && strcasecmp(inst, "WindowsPE") == 0)
        return true;
    return false;
}

void export_wim_file(WIMStruct *src_wim, unsigned index, const std::string &tmp_path,
                     const std::string &format, const char *phase_name,
                     ExportProgressFn progress, volatile sig_atomic_t *stop_flag,
                     bool force_bootable = false) {
    const bool solid = (format == "esd");
    const bool bootable = is_bootable_wim_image(src_wim, index, force_bootable);
    WIMStruct *dst = nullptr;
    wim_check(wimlib_create_new_wim(solid ? WIMLIB_COMPRESSION_TYPE_LZMS : WIMLIB_COMPRESSION_TYPE_LZX, &dst),
              "create output WIM");
    std::unique_ptr<WIMStruct, decltype(&wimlib_free)> hold(dst, wimlib_free);
    WimExportProgressCtx pctx{phase_name, progress, stop_flag, {}};
    wimlib_register_progress_function(dst, wim_export_progress, &pctx);
    const int export_flags = bootable ? WIMLIB_EXPORT_FLAG_BOOT : 0;
    wim_check(wimlib_export_image(src_wim, int(index), dst, nullptr, nullptr, export_flags), "export image");
    int flags = solid ? WIMLIB_WRITE_FLAG_SOLID : 0;
    if (solid)
        wim_check(wimlib_set_output_pack_chunk_size(dst, 16U << 20), "set ESD solid chunk size");
    if (progress)
        progress(phase_name, 0, 0);
    unsigned threads = solid ? 1 : 2;
    wim_check(wimlib_write(dst, tmp_path.c_str(), WIMLIB_ALL_IMAGES, flags, threads), "write output WIM");
}

// Extract one file from a WIM image directly to a file on disk inside scratch_parent (0 RAM).
bool extract_wim_member_to_file(WIMStruct *wim, unsigned index, const std::string &wim_path,
                                const std::string &scratch_parent, const std::string &dst_file) {
    std::string dir = scratch_parent + "/wim-ext-" +
                      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    fs::create_directories(dir);
    struct RmDir {
        std::string d;
        ~RmDir() {
            std::error_code ec;
            fs::remove_all(d, ec);
        }
    } rm{dir};
    const char *p = wim_path.c_str();
    int rc = wimlib_extract_paths(wim, int(index), dir.c_str(), &p, 1,
                                  WIMLIB_EXTRACT_FLAG_NO_ACLS | WIMLIB_EXTRACT_FLAG_NO_ATTRIBUTES);
    if (rc)
        return false;
    fs::path extracted = fs::path(dir) / (wim_path.starts_with("/") ? wim_path.substr(1) : wim_path);
    if (!fs::is_regular_file(extracted)) {
        bool found = false;
        for (auto &ent : fs::recursive_directory_iterator(dir)) {
            if (ent.is_regular_file()) {
                extracted = ent.path();
                found = true;
                break;
            }
        }
        if (!found)
            return false;
    }
    std::error_code ec;
    fs::rename(extracted, dst_file, ec);
    if (ec) {
        fs::copy_file(extracted, dst_file, fs::copy_options::overwrite_existing, ec);
        if (ec)
            return false;
    }
    return fs::is_regular_file(dst_file);
}

// Walk all files in a UDF ISO source (excluding sources/install.wim and sources/install.esd)
// and stage them into stage_dir.
void copy_udf_iso_tree(int iso_fd, const std::string &stage_dir, std::vector<IsoFileEntry> &entries) {
    std::unique_ptr<udfread, decltype(&udfread_close)> udf(udfread_init(), udfread_close);
    if (!udf || udfread_open(udf.get(), ("/proc/self/fd/" + std::to_string(iso_fd)).c_str()))
        return;

    std::vector<std::string> stack{""};
    std::vector<uint8_t> buf(262144);
    while (!stack.empty()) {
        std::string cur = stack.back();
        stack.pop_back();
        std::string udf_dir_path = cur.empty() ? "/" : ("/" + cur);
        std::unique_ptr<UDFDIR, decltype(&udfread_closedir)> d(udfread_opendir(udf.get(), udf_dir_path.c_str()),
                                                               udfread_closedir);
        if (!d)
            continue;
        udfread_dirent e{};
        while (udfread_readdir(d.get(), &e)) {
            std::string name = e.d_name;
            if (name == "." || name == "..")
                continue;
            std::string rel = cur.empty() ? name : (cur + "/" + name);
            std::string lrel = lower_ascii(rel);
            if (e.d_type == UDF_DT_DIR) {
                stack.push_back(rel);
                continue;
            }
            if (lrel == "sources/install.wim" || lrel == "sources/install.esd")
                continue;
            std::string udf_file_path = "/" + rel;
            std::unique_ptr<UDFFILE, decltype(&udfread_file_close)> f(
                udfread_file_open(udf.get(), udf_file_path.c_str()), udfread_file_close);
            if (!f)
                continue;
            int64_t sz = udfread_file_size(f.get());
            if (sz < 0)
                continue;
            fs::path host_dest = fs::path(stage_dir) / rel;
            fs::create_directories(host_dest.parent_path());
            int out_fd = open(host_dest.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (out_fd < 0)
                throw std::system_error(errno, std::generic_category(), "stage ISO file " + rel);
            int64_t rem = sz;
            while (rem > 0) {
                size_t want = size_t(std::min<int64_t>(rem, int64_t(buf.size())));
                ssize_t got = udfread_file_read(f.get(), buf.data(), want);
                if (got <= 0) {
                    close(out_fd);
                    throw std::runtime_error("short read from source ISO: " + rel);
                }
                write_all(out_fd, buf.data(), size_t(got));
                rem -= got;
            }
            close(out_fd);
            IsoFileEntry ent;
            ent.iso_path = rel;
            ent.host_path = host_dest.string();
            ent.size = uint64_t(sz);
            entries.push_back(std::move(ent));
        }
    }
}

struct IsoNode {
    std::string name;
    bool is_dir = false;
    const IsoFileEntry *file = nullptr;
    std::map<std::string, std::unique_ptr<IsoNode>> children; // keyed by lowercase name
    uint32_t iso_dir_lba = 0, iso_dir_size = 0;
    uint32_t joliet_dir_lba = 0, joliet_dir_size = 0;
    uint32_t file_lba = 0;
    uint16_t path_table_id = 0;
    uint16_t parent_id = 1;
};

constexpr uint32_t kSector = 2048;
constexpr uint64_t kMaxExtent = 0xFFFFF800ULL; // 4 GiB - 2 KiB, multiple of 2048

std::vector<uint8_t> build_dir_extent(const IsoNode &dir, const IsoNode &parent, bool joliet) {
    std::vector<uint8_t> out;
    auto append_record = [&](const std::vector<uint8_t> &ident, uint32_t lba, uint32_t size, uint8_t flags) {
        size_t len = 33 + ident.size() + ((ident.size() % 2 == 0) ? 1 : 0);
        if (len > 254)
            throw std::runtime_error("ISO directory record too long");
        size_t mod = out.size() % kSector;
        if (mod && mod + len > kSector)
            out.resize(out.size() + (kSector - mod), 0);
        size_t base = out.size();
        out.resize(base + len, 0);
        uint8_t *r = out.data() + base;
        r[0] = uint8_t(len);
        r[1] = 0;
        put32_both(r + 2, lba);
        put32_both(r + 10, size);
        r[18] = 126; // 2026
        r[19] = 1;
        r[20] = 1;
        r[25] = flags;
        put16_both(r + 28, 1); // volume sequence number
        r[32] = uint8_t(ident.size());
        memcpy(r + 33, ident.data(), ident.size());
    };

    uint32_t self_lba = joliet ? dir.joliet_dir_lba : dir.iso_dir_lba;
    uint32_t self_sz = joliet ? dir.joliet_dir_size : dir.iso_dir_size;
    uint32_t par_lba = joliet ? parent.joliet_dir_lba : parent.iso_dir_lba;
    uint32_t par_sz = joliet ? parent.joliet_dir_size : parent.iso_dir_size;
    append_record({0x00}, self_lba, self_sz, 0x02);
    append_record({0x01}, par_lba, par_sz, 0x02);

    struct ChildRec {
        std::vector<uint8_t> ident;
        const IsoNode *node;
    };
    std::vector<ChildRec> recs;
    recs.reserve(dir.children.size());
    for (const auto &[_, child] : dir.children) {
        std::vector<uint8_t> id;
        if (joliet) {
            id = utf8_to_utf16be(child->name, !child->is_dir);
        } else {
            std::string s = upper_iso_ident(child->name, child->is_dir);
            id.assign(s.begin(), s.end());
        }
        recs.push_back({std::move(id), child.get()});
    }
    std::sort(recs.begin(), recs.end(), [](const ChildRec &a, const ChildRec &b) { return a.ident < b.ident; });

    for (const auto &cr : recs) {
        const IsoNode *n = cr.node;
        if (n->is_dir) {
            append_record(cr.ident, joliet ? n->joliet_dir_lba : n->iso_dir_lba,
                          joliet ? n->joliet_dir_size : n->iso_dir_size, 0x02);
        } else {
            uint64_t total = n->file->size;
            if (total == 0) {
                append_record(cr.ident, n->file_lba, 0, 0x00);
            } else {
                uint64_t off = 0;
                uint32_t lba = n->file_lba;
                while (off < total) {
                    uint64_t chunk = std::min<uint64_t>(total - off, kMaxExtent);
                    bool more = (off + chunk < total);
                    append_record(cr.ident, lba, uint32_t(chunk), more ? 0x80 : 0x00);
                    off += chunk;
                    lba += uint32_t((chunk + kSector - 1) / kSector);
                }
            }
        }
    }
    if (out.empty() || (out.size() % kSector) != 0)
        out.resize(((out.size() + kSector - 1) / kSector) * kSector, 0);
    return out;
}

std::vector<uint8_t> build_path_table(const std::vector<IsoNode *> &bfs, bool joliet, bool big_endian) {
    std::vector<uint8_t> out;
    for (const IsoNode *n : bfs) {
        std::vector<uint8_t> id;
        if (n->path_table_id == 1) {
            id = {0x00};
        } else if (joliet) {
            id = utf8_to_utf16be(n->name, false);
        } else {
            std::string s = upper_iso_ident(n->name, true);
            id.assign(s.begin(), s.end());
        }
        size_t base = out.size();
        size_t len = 8 + id.size() + (id.size() % 2);
        out.resize(base + len, 0);
        uint8_t *p = out.data() + base;
        p[0] = uint8_t(id.size());
        p[1] = 0;
        uint32_t lba = joliet ? n->joliet_dir_lba : n->iso_dir_lba;
        if (big_endian) {
            put32_be(p + 2, lba);
            put16_be(p + 6, n->parent_id);
        } else {
            put32_le(p + 2, lba);
            put16_le(p + 6, n->parent_id);
        }
        memcpy(p + 8, id.data(), id.size());
    }
    return out;
}

} // namespace

void write_bootable_iso(const std::vector<IsoFileEntry> &raw_entries, const std::string &efisys_iso_path,
                        const std::string &volume_id, const std::string &output,
                        ExportProgressFn progress, volatile sig_atomic_t *stop_flag) {
    std::vector<IsoFileEntry> entries = raw_entries;
    for (auto &e : entries) {
        if (!e.host_path.empty()) {
            struct stat st{};
            if (stat(e.host_path.c_str(), &st) || !S_ISREG(st.st_mode))
                throw std::runtime_error("ISO input file missing: " + e.host_path);
            e.size = uint64_t(st.st_size);
        } else {
            e.size = e.data.size();
        }
    }

    IsoNode root;
    root.is_dir = true;
    std::vector<IsoNode *> file_nodes;
    IsoNode *efisys_node = nullptr;
    const std::string want_efisys = lower_ascii(efisys_iso_path);

    for (const auto &e : entries) {
        IsoNode *cur = &root;
        std::string p = e.iso_path;
        std::replace(p.begin(), p.end(), '\\', '/');
        while (!p.empty() && p.front() == '/')
            p.erase(p.begin());
        size_t start = 0;
        while (start < p.size()) {
            size_t slash = p.find('/', start);
            std::string seg = (slash == std::string::npos) ? p.substr(start) : p.substr(start, slash - start);
            if (seg.empty()) {
                start = slash + 1;
                continue;
            }
            bool last = (slash == std::string::npos);
            std::string key = lower_ascii(seg);
            auto &slot = cur->children[key];
            if (!slot) {
                slot = std::make_unique<IsoNode>();
                slot->name = seg;
                slot->is_dir = !last;
            }
            cur = slot.get();
            if (last) {
                cur->is_dir = false;
                cur->file = &e;
                file_nodes.push_back(cur);
                if (!want_efisys.empty() && lower_ascii(p) == want_efisys)
                    efisys_node = cur;
                break;
            }
            start = slash + 1;
        }
    }

    // BFS directory numbering for Path Tables.
    std::vector<IsoNode *> bfs;
    std::map<IsoNode *, IsoNode *> parent_map;
    bfs.push_back(&root);
    parent_map[&root] = &root;
    root.path_table_id = 1;
    root.parent_id = 1;
    for (size_t i = 0; i < bfs.size(); ++i) {
        IsoNode *d = bfs[i];
        std::vector<IsoNode *> subdirs;
        for (const auto &[_, child] : d->children)
            if (child->is_dir)
                subdirs.push_back(child.get());
        std::sort(subdirs.begin(), subdirs.end(),
                  [](const IsoNode *a, const IsoNode *b) { return lower_ascii(a->name) < lower_ascii(b->name); });
        for (IsoNode *sd : subdirs) {
            sd->path_table_id = uint16_t(bfs.size() + 1);
            sd->parent_id = d->path_table_id;
            parent_map[sd] = d;
            bfs.push_back(sd);
        }
    }

    // First pass: measure directory sizes so we can lay out LBAs deterministically.
    for (IsoNode *d : bfs) {
        d->iso_dir_size = uint32_t(build_dir_extent(*d, *parent_map[d], false).size());
        d->joliet_dir_size = uint32_t(build_dir_extent(*d, *parent_map[d], true).size());
    }

    const bool has_boot = (efisys_node != nullptr && efisys_node->file->size > 0);
    uint32_t next_lba = 16;
    const uint32_t pvd_lba = next_lba++;
    const uint32_t brvd_lba = has_boot ? next_lba++ : 0;
    const uint32_t svd_lba = next_lba++;
    const uint32_t term_lba = next_lba++;
    (void)pvd_lba;
    (void)brvd_lba;
    (void)svd_lba;
    (void)term_lba;
    const uint32_t boot_cat_lba = has_boot ? next_lba++ : 0;

    // Measure path table sizes (independent of LBAs).
    const uint32_t pt_iso_size = uint32_t(build_path_table(bfs, false, false).size());
    const uint32_t pt_iso_sectors = (pt_iso_size + kSector - 1) / kSector;
    const uint32_t pt_iso_l_lba = next_lba;
    next_lba += pt_iso_sectors;
    const uint32_t pt_iso_m_lba = next_lba;
    next_lba += pt_iso_sectors;

    const uint32_t pt_jol_size = uint32_t(build_path_table(bfs, true, false).size());
    const uint32_t pt_jol_sectors = (pt_jol_size + kSector - 1) / kSector;
    const uint32_t pt_jol_l_lba = next_lba;
    next_lba += pt_jol_sectors;
    const uint32_t pt_jol_m_lba = next_lba;
    next_lba += pt_jol_sectors;

    for (IsoNode *d : bfs) {
        d->iso_dir_lba = next_lba;
        next_lba += d->iso_dir_size / kSector;
    }
    for (IsoNode *d : bfs) {
        d->joliet_dir_lba = next_lba;
        next_lba += d->joliet_dir_size / kSector;
    }

    // Place boot files (especially efisys.bin) first so they sit at low LBAs.
    std::stable_partition(file_nodes.begin(), file_nodes.end(),
                          [&](const IsoNode *n) { return n == efisys_node; });

    uint64_t total_file_bytes = 0;
    for (IsoNode *f : file_nodes) {
        f->file_lba = next_lba;
        uint64_t sectors = (f->file->size + kSector - 1) / kSector;
        if (sectors == 0)
            sectors = 1;
        next_lba += uint32_t(sectors);
        total_file_bytes += f->file->size;
    }
    const uint32_t volume_sectors = next_lba;

    std::string tmp_path = output + ".tmp." + std::to_string(getpid());
    int fd = open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0)
        throw std::system_error(errno, std::generic_category(), "create " + tmp_path);
    struct TmpCleanup {
        int fd;
        std::string path;
        bool commit = false;
        ~TmpCleanup() {
            if (fd >= 0)
                close(fd);
            if (!commit)
                unlink(path.c_str());
        }
    } guard{fd, tmp_path, false};

    // 1. System Area (16 sectors = 32 KiB zeros).
    write_zeros(fd, 16 * kSector);

    // Helper to build PVD (type=1) or SVD (type=2, Joliet).
    auto make_vd = [&](bool joliet) {
        std::array<uint8_t, kSector> s{};
        s[0] = joliet ? 2 : 1;
        memcpy(s.data() + 1, "CD001", 5);
        s[6] = 1;
        if (joliet) {
            auto fill_u16 = [&](size_t off, size_t bytes, const std::string &str) {
                auto u = utf8_to_utf16be(str, false);
                size_t n = std::min(bytes, u.size());
                memcpy(s.data() + off, u.data(), n);
                for (size_t i = n; i + 1 < bytes; i += 2) {
                    s[off + i] = 0x00;
                    s[off + i + 1] = ' ';
                }
            };
            fill_u16(8, 32, "");
            fill_u16(40, 32, volume_id);
            // Joliet UCS-2 Level 3 escape sequence: %/E
            s[88] = 0x25;
            s[89] = 0x2F;
            s[90] = 0x45;
        } else {
            memset(s.data() + 8, ' ', 32);
            memset(s.data() + 40, ' ', 32);
            std::string vid = upper_iso_ident(volume_id, true);
            memcpy(s.data() + 40, vid.data(), std::min<size_t>(32, vid.size()));
        }
        put32_both(s.data() + 80, volume_sectors);
        put16_both(s.data() + 120, 1); // volume set size
        put16_both(s.data() + 124, 1); // volume seq number
        put16_both(s.data() + 128, kSector);
        put32_both(s.data() + 132, joliet ? pt_jol_size : pt_iso_size);
        put32_le(s.data() + 140, joliet ? pt_jol_l_lba : pt_iso_l_lba);
        put32_be(s.data() + 148, joliet ? pt_jol_m_lba : pt_iso_m_lba);
        // Root directory record (34 bytes at offset 156).
        uint8_t *rr = s.data() + 156;
        rr[0] = 34;
        put32_both(rr + 2, joliet ? root.joliet_dir_lba : root.iso_dir_lba);
        put32_both(rr + 10, joliet ? root.joliet_dir_size : root.iso_dir_size);
        rr[18] = 126;
        rr[19] = 1;
        rr[20] = 1;
        rr[25] = 0x02;
        put16_both(rr + 28, 1);
        rr[32] = 1;
        rr[33] = 0x00;
        memset(s.data() + 190, ' ', 128 * 4);
        memcpy(s.data() + 813, "2026010100000000", 16);
        memcpy(s.data() + 830, "2026010100000000", 16);
        memcpy(s.data() + 847, "0000000000000000", 16);
        memcpy(s.data() + 864, "0000000000000000", 16);
        s[881] = 1; // file structure version
        return s;
    };

    // 2. PVD (sector 16)
    auto pvd = make_vd(false);
    write_all(fd, pvd.data(), pvd.size());

    // 3. El Torito BRVD (optional, sector 17)
    if (has_boot) {
        std::array<uint8_t, kSector> br{};
        br[0] = 0;
        memcpy(br.data() + 1, "CD001", 5);
        br[6] = 1;
        memcpy(br.data() + 7, "EL TORITO SPECIFICATION", 23);
        put32_le(br.data() + 71, boot_cat_lba);
        write_all(fd, br.data(), br.size());
    }

    // 4. Joliet SVD
    auto svd = make_vd(true);
    write_all(fd, svd.data(), svd.size());

    // 5. Volume Descriptor Set Terminator
    std::array<uint8_t, kSector> term{};
    term[0] = 255;
    memcpy(term.data() + 1, "CD001", 5);
    term[6] = 1;
    write_all(fd, term.data(), term.size());

    // 6. El Torito Boot Catalog
    if (has_boot) {
        std::array<uint8_t, kSector> cat{};
        // Validation Entry (UEFI platform ID = 0xEF)
        cat[0] = 0x01;
        cat[1] = 0xEF;
        memcpy(cat.data() + 4, "wintool", 7);
        cat[30] = 0x55;
        cat[31] = 0xAA;
        uint16_t sum = 0;
        for (size_t i = 0; i < 32; i += 2)
            sum = uint16_t(sum + (uint16_t(cat[i]) | (uint16_t(cat[i + 1]) << 8)));
        put16_le(cat.data() + 28, uint16_t(0 - sum));
        // Initial/Default Entry
        uint64_t boot_secs_512 = (efisys_node->file->size + 511) / 512;
        cat[32] = 0x88; // bootable
        cat[33] = 0x00; // no emulation
        put16_le(cat.data() + 38, boot_secs_512 <= 0xFFFF ? uint16_t(boot_secs_512) : 0);
        put32_le(cat.data() + 40, efisys_node->file_lba);
        write_all(fd, cat.data(), cat.size());
    }

    // 7. Path Tables (ISO L/M, Joliet L/M)
    auto write_padded = [&](const std::vector<uint8_t> &b) {
        write_all(fd, b.data(), b.size());
        size_t rem = b.size() % kSector;
        if (rem)
            write_zeros(fd, kSector - rem);
    };
    write_padded(build_path_table(bfs, false, false));
    write_padded(build_path_table(bfs, false, true));
    write_padded(build_path_table(bfs, true, false));
    write_padded(build_path_table(bfs, true, true));

    // 8. Directory extents (ISO, then Joliet)
    for (IsoNode *d : bfs) {
        auto b = build_dir_extent(*d, *parent_map[d], false);
        write_all(fd, b.data(), b.size());
    }
    for (IsoNode *d : bfs) {
        auto b = build_dir_extent(*d, *parent_map[d], true);
        write_all(fd, b.data(), b.size());
    }

    // 9. Stream file extents
    std::vector<uint8_t> io_buf(1U << 20);
    uint64_t written_bytes = 0;
    auto last_report = std::chrono::steady_clock::now();
    if (progress)
        progress("write_iso", 0, total_file_bytes);

    for (IsoNode *f : file_nodes) {
        if (stop_flag && *stop_flag)
            throw std::runtime_error("cancelled");
        if (!f->file->host_path.empty()) {
            int in_fd = open(f->file->host_path.c_str(), O_RDONLY | O_CLOEXEC);
            if (in_fd < 0)
                throw std::system_error(errno, std::generic_category(), "open " + f->file->host_path);
            uint64_t rem = f->file->size;
            while (rem > 0) {
                if (stop_flag && *stop_flag) {
                    close(in_fd);
                    throw std::runtime_error("cancelled");
                }
                size_t want = size_t(std::min<uint64_t>(rem, io_buf.size()));
                ssize_t n = read(in_fd, io_buf.data(), want);
                if (n < 0 && errno == EINTR)
                    continue;
                if (n <= 0) {
                    close(in_fd);
                    throw std::runtime_error("short read staging " + f->file->iso_path);
                }
                write_all(fd, io_buf.data(), size_t(n));
                rem -= uint64_t(n);
                written_bytes += uint64_t(n);
                auto now = std::chrono::steady_clock::now();
                if (progress && now - last_report >= std::chrono::seconds(1)) {
                    last_report = now;
                    progress("write_iso", written_bytes, total_file_bytes);
                }
            }
            close(in_fd);
        } else if (!f->file->data.empty()) {
            write_all(fd, f->file->data.data(), f->file->data.size());
            written_bytes += f->file->data.size();
        }
        uint64_t pad = (f->file->size == 0) ? kSector : ((kSector - (f->file->size % kSector)) % kSector);
        if (pad)
            write_zeros(fd, pad);
    }
    if (progress)
        progress("write_iso", total_file_bytes, total_file_bytes);
    if (fsync(fd) < 0)
        throw std::system_error(errno, std::generic_category(), "fsync ISO");
    close(fd);
    guard.fd = -1;
    if (rename(tmp_path.c_str(), output.c_str()) < 0)
        throw std::system_error(errno, std::generic_category(), "publish " + output);
    guard.commit = true;
}

Json::Value export_wim_or_esd(WIMStruct *src_wim, unsigned index, const std::string &output,
                              const std::string &format, Json::Value origin,
                              ExportProgressFn progress, volatile sig_atomic_t *stop_flag,
                              bool force_bootable) {
    auto begin = std::chrono::steady_clock::now();
    struct stat st{};
    if (lstat(output.c_str(), &st) == 0)
        throw std::system_error(EEXIST, std::generic_category(), output);
    std::string tmp_path = output + ".tmp." + std::to_string(getpid());
    struct TmpCleanup {
        std::string path;
        bool commit = false;
        ~TmpCleanup() {
            if (!commit)
                unlink(path.c_str());
        }
    } guard{tmp_path, false};

    const bool bootable = is_bootable_wim_image(src_wim, index, force_bootable);
    const char *phase_name = (format == "esd") ? "write_esd" : "write_wim";
    export_wim_file(src_wim, index, tmp_path, format, phase_name, progress, stop_flag, bootable);
    if (rename(tmp_path.c_str(), output.c_str()) < 0)
        throw std::system_error(errno, std::generic_category(), "publish " + output);
    guard.commit = true;

    struct stat out_st{};
    stat(output.c_str(), &out_st);
    Json::Value v(Json::objectValue);
    v["phase"] = "complete";
    v["output"] = output;
    v["format"] = format;
    v["bootable"] = bootable;
    v["bytes"] = Json::UInt64(out_st.st_size > 0 ? out_st.st_size : 0);
    v["elapsed_ms"] = Json::Int64(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begin).count());
    struct rusage ru{};
    if (!getrusage(RUSAGE_SELF, &ru))
        v["peak_rss_kib"] = Json::Int64(ru.ru_maxrss);
    if (!origin.isNull())
        v["source"] = std::move(origin);
    return v;
}

Json::Value export_iso_from_wim(Source *source, WIMStruct *src_wim, unsigned index,
                                const std::string &output, Json::Value origin,
                                ExportProgressFn progress, volatile sig_atomic_t *stop_flag) {
    auto begin = std::chrono::steady_clock::now();
    struct stat st{};
    if (lstat(output.c_str(), &st) == 0)
        throw std::system_error(EEXIST, std::generic_category(), output);

    std::string stage_dir = output + ".stage." + std::to_string(getpid());
    fs::create_directories(stage_dir);
    struct StageCleanup {
        std::string dir;
        ~StageCleanup() {
            std::error_code ec;
            fs::remove_all(dir, ec);
        }
    } cleanup{stage_dir};

    std::vector<IsoFileEntry> entries;
    std::string efisys_path;

    // If source is an ISO/UDF media, carry over its boot/setup files (boot.wim, efisys.bin, setup.exe, ...).
    if (source && source->fd >= 0 && (source->kind == "udf" || source->kind == "iso9660")) {
        copy_udf_iso_tree(source->fd, stage_dir, entries);
        for (const auto &e : entries) {
            std::string lp = lower_ascii(e.iso_path);
            if (lp == "efi/microsoft/boot/efisys.bin") {
                efisys_path = e.iso_path;
                break;
            }
            if (lp == "efi/microsoft/boot/efisys_noprompt.bin" && efisys_path.empty())
                efisys_path = e.iso_path;
        }
    }

    // Export the selected Windows image as sources/install.wim.
    std::string install_wim_host = stage_dir + "/install.wim";
    export_wim_file(src_wim, index, install_wim_host, "wim", "write_wim", progress, stop_flag);
    {
        IsoFileEntry wim_ent;
        wim_ent.iso_path = "sources/install.wim";
        wim_ent.host_path = install_wim_host;
        entries.push_back(std::move(wim_ent));
    }

    // If we had no ISO boot shell (e.g. standalone WIM/ESD or UUP), populate UEFI boot assets from the image.
    if (efisys_path.empty()) {
        const char *arch_prop = wimlib_get_image_property(src_wim, int(index), "WINDOWS/ARCH");
        const bool is_arm64 = arch_prop && std::string_view(arch_prop) == "12";
        unsigned staged_idx = 0;
        auto add_from_wim = [&](const std::string &wim_src, const std::string &iso_dst) -> bool {
            std::string host = stage_dir + "/wim-asset-" + std::to_string(++staged_idx);
            if (!extract_wim_member_to_file(src_wim, index, wim_src, stage_dir, host))
                return false;
            struct stat st{};
            if (stat(host.c_str(), &st) || st.st_size <= 0) {
                unlink(host.c_str());
                return false;
            }
            IsoFileEntry e;
            e.iso_path = iso_dst;
            e.host_path = host;
            e.size = uint64_t(st.st_size);
            entries.push_back(std::move(e));
            return true;
        };
        const std::string efi_boot_bin = is_arm64 ? "efi/boot/bootaa64.efi" : "efi/boot/bootx64.efi";
        add_from_wim("/Windows/Boot/EFI/bootmgfw.efi", efi_boot_bin);
        add_from_wim("/Windows/Boot/EFI/bootmgfw.efi", "bootmgr.efi");
        if (add_from_wim("/Windows/Boot/DVD/EFI/en-US/efisys.bin", "efi/microsoft/boot/efisys.bin") ||
            add_from_wim("/Windows/Boot/DVD/EFI/efisys.bin", "efi/microsoft/boot/efisys.bin") ||
            add_from_wim("/Windows/Boot/DVD/EFI/en-US/efisys_noprompt.bin", "efi/microsoft/boot/efisys.bin"))
            efisys_path = "efi/microsoft/boot/efisys.bin";
        add_from_wim("/Windows/Boot/DVD/EFI/BCD", "efi/microsoft/boot/bcd");
        if (!add_from_wim("/Windows/Boot/DVD/EFI/boot.sdi", "boot/boot.sdi"))
            add_from_wim("/Windows/Boot/PXE/boot.sdi", "boot/boot.sdi");
        add_from_wim("/Windows/System32/Recovery/Winre.wim", "sources/boot.wim");
    }

    write_bootable_iso(entries, efisys_path, "WINTOOL_WIN11", output, progress, stop_flag);

    struct stat out_st{};
    stat(output.c_str(), &out_st);
    Json::Value v(Json::objectValue);
    v["phase"] = "complete";
    v["output"] = output;
    v["format"] = "iso";
    v["bootable_uefi"] = !efisys_path.empty();
    v["bytes"] = Json::UInt64(out_st.st_size > 0 ? out_st.st_size : 0);
    v["elapsed_ms"] = Json::Int64(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begin).count());
    struct rusage ru{};
    if (!getrusage(RUSAGE_SELF, &ru))
        v["peak_rss_kib"] = Json::Int64(ru.ru_maxrss);
    if (!origin.isNull())
        v["source"] = std::move(origin);
    return v;
}

static void capture_ntfs_wim_file(const std::string &image_name, const std::string &tmp_path,
                                  const std::string &format, const char *phase_name,
                                  ExportProgressFn progress, volatile sig_atomic_t *stop_flag) {
    const bool solid = (format == "esd");
    WIMStruct *dst = nullptr;
    wim_check(wimlib_create_new_wim(solid ? WIMLIB_COMPRESSION_TYPE_LZMS : WIMLIB_COMPRESSION_TYPE_LZX, &dst),
              "create output WIM");
    std::unique_ptr<WIMStruct, decltype(&wimlib_free)> hold(dst, wimlib_free);
    WimExportProgressCtx pctx{phase_name, progress, stop_flag, {}};
    wimlib_register_progress_function(dst, wim_export_progress, &pctx);
    if (progress)
        progress("scan_windows", 0, 0);
    wim_check(wimlib_add_image(dst, "wintool:windows", image_name.empty() ? "Windows" : image_name.c_str(),
                               nullptr, WIMLIB_ADD_FLAG_NTFS),
              "capture Windows NTFS volume");
    if (progress)
        progress(phase_name, 0, 0);
    int flags = solid ? WIMLIB_WRITE_FLAG_SOLID : 0;
    if (solid)
        wim_check(wimlib_set_output_pack_chunk_size(dst, 16U << 20), "set ESD solid chunk size");
    unsigned threads = solid ? 1 : 2;
    wim_check(wimlib_write(dst, tmp_path.c_str(), WIMLIB_ALL_IMAGES, flags, threads), "write captured WIM");
}

Json::Value export_wim_or_esd_from_ntfs(const std::string &image_name, const std::string &output,
                                        const std::string &format, Json::Value origin,
                                        ExportProgressFn progress, volatile sig_atomic_t *stop_flag) {
    auto begin = std::chrono::steady_clock::now();
    struct stat st{};
    if (lstat(output.c_str(), &st) == 0)
        throw std::system_error(EEXIST, std::generic_category(), output);
    std::string tmp_path = output + ".tmp." + std::to_string(getpid());
    struct TmpCleanup {
        std::string path;
        bool commit = false;
        ~TmpCleanup() {
            if (!commit)
                unlink(path.c_str());
        }
    } guard{tmp_path, false};

    const char *phase_name = (format == "esd") ? "write_esd" : "write_wim";
    capture_ntfs_wim_file(image_name, tmp_path, format, phase_name, progress, stop_flag);
    if (rename(tmp_path.c_str(), output.c_str()) < 0)
        throw std::system_error(errno, std::generic_category(), "publish " + output);
    guard.commit = true;

    struct stat out_st{};
    stat(output.c_str(), &out_st);
    Json::Value v(Json::objectValue);
    v["phase"] = "complete";
    v["output"] = output;
    v["format"] = format;
    v["bytes"] = Json::UInt64(out_st.st_size > 0 ? out_st.st_size : 0);
    v["elapsed_ms"] = Json::Int64(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begin).count());
    struct rusage ru{};
    if (!getrusage(RUSAGE_SELF, &ru))
        v["peak_rss_kib"] = Json::Int64(ru.ru_maxrss);
    if (!origin.isNull())
        v["source"] = std::move(origin);
    return v;
}

Json::Value export_iso_from_ntfs(const std::string &image_name, bool is_arm64, const std::string &output,
                                 Json::Value origin, ExportProgressFn progress,
                                 volatile sig_atomic_t *stop_flag) {
    auto begin = std::chrono::steady_clock::now();
    struct stat st{};
    if (lstat(output.c_str(), &st) == 0)
        throw std::system_error(EEXIST, std::generic_category(), output);

    std::string stage_dir = output + ".stage." + std::to_string(getpid());
    fs::create_directories(stage_dir);
    struct StageCleanup {
        std::string dir;
        ~StageCleanup() {
            std::error_code ec;
            fs::remove_all(dir, ec);
        }
    } cleanup{stage_dir};

    std::vector<IsoFileEntry> entries;
    std::string install_wim_host = stage_dir + "/install.wim";
    capture_ntfs_wim_file(image_name, install_wim_host, "wim", "write_wim", progress, stop_flag);
    {
        IsoFileEntry wim_ent;
        wim_ent.iso_path = "sources/install.wim";
        wim_ent.host_path = install_wim_host;
        entries.push_back(std::move(wim_ent));
    }

    unsigned ntfs_idx = 0;
    auto add_from_ntfs = [&](const char *ntfs_path, const std::string &iso_dst) -> bool {
        std::string host = stage_dir + "/ntfs-asset-" + std::to_string(++ntfs_idx);
        int fd = open(host.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd < 0)
            return false;
        uint64_t sz = 0;
        int rc = wt_ntfs_fs_get(ntfs_path, fd, &sz);
        close(fd);
        if (rc != 0 || sz == 0) {
            unlink(host.c_str());
            return false;
        }
        IsoFileEntry e;
        e.iso_path = iso_dst;
        e.host_path = host;
        e.size = sz;
        entries.push_back(std::move(e));
        return true;
    };

    const std::string efi_boot_bin = is_arm64 ? "efi/boot/bootaa64.efi" : "efi/boot/bootx64.efi";
    add_from_ntfs("/Windows/Boot/EFI/bootmgfw.efi", efi_boot_bin);
    add_from_ntfs("/Windows/Boot/EFI/bootmgfw.efi", "bootmgr.efi");
    std::string efisys_path;
    if (add_from_ntfs("/Windows/Boot/DVD/EFI/en-US/efisys.bin", "efi/microsoft/boot/efisys.bin") ||
        add_from_ntfs("/Windows/Boot/DVD/EFI/efisys.bin", "efi/microsoft/boot/efisys.bin") ||
        add_from_ntfs("/Windows/Boot/DVD/EFI/en-US/efisys_noprompt.bin", "efi/microsoft/boot/efisys.bin"))
        efisys_path = "efi/microsoft/boot/efisys.bin";
    add_from_ntfs("/Windows/Boot/DVD/EFI/BCD", "efi/microsoft/boot/bcd");
    if (!add_from_ntfs("/Windows/Boot/DVD/EFI/boot.sdi", "boot/boot.sdi"))
        add_from_ntfs("/Windows/Boot/PXE/boot.sdi", "boot/boot.sdi");
    add_from_ntfs("/Windows/System32/Recovery/Winre.wim", "sources/boot.wim");

    write_bootable_iso(entries, efisys_path, "WINTOOL_WIN11", output, progress, stop_flag);

    struct stat out_st{};
    stat(output.c_str(), &out_st);
    Json::Value v(Json::objectValue);
    v["phase"] = "complete";
    v["output"] = output;
    v["format"] = "iso";
    v["bootable_uefi"] = !efisys_path.empty();
    v["bytes"] = Json::UInt64(out_st.st_size > 0 ? out_st.st_size : 0);
    v["elapsed_ms"] = Json::Int64(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begin).count());
    struct rusage ru{};
    if (!getrusage(RUSAGE_SELF, &ru))
        v["peak_rss_kib"] = Json::Int64(ru.ru_maxrss);
    if (!origin.isNull())
        v["source"] = std::move(origin);
    return v;
}

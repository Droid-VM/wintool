#include "bcd.hpp"
#include <hivex.h>
#include <algorithm>
#include <iconv.h>
#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <charconv>
#include <memory>
#include <regex>
#include <stdexcept>
#include <system_error>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
const char *manager = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}";

using Hive = std::unique_ptr<hive_h, decltype(&hivex_close)>;
struct Fd {
    int fd;
    ~Fd() {
        if (fd >= 0)
            close(fd);
    }
    std::string path() const {
        return "/proc/self/fd/" + std::to_string(fd);
    }
};
void check(bool value, const char *msg) {
    if (!value)
        throw std::runtime_error(std::string(msg) + ": " + strerror(errno));
}
Hive open_h(const std::string &path, bool write) {
    Hive h(hivex_open(path.c_str(), write ? HIVEX_OPEN_WRITE : 0), hivex_close);
    check(bool(h), "open registry hive");
    return h;
}
hive_node_h child(hive_h *h, hive_node_h parent, const char *name, bool create = false) {
    auto n = hivex_node_get_child(h, parent, name);
    if (!n && create)
        n = hivex_node_add_child(h, parent, name);
    if (!n)
        throw std::runtime_error(std::string("missing BCD key: ") + name);
    return n;
}
bool guid_name(const std::string &s) {
    static const std::regex pattern(
        R"(\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\})");
    return std::regex_match(s, pattern);
}
Bytes wide(const std::string &s) {
    if (s.find('\0') != s.npos || s.size() > 65536)
        throw std::runtime_error("invalid BCD string");
    Bytes out(2 * s.size() + 2);
    char *src = const_cast<char *>(s.data()), *dst = (char *)out.data();
    size_t in = s.size(), remaining = out.size() - 2;
    auto cd = iconv_open("UTF-16LE", "UTF-8");
    if (cd == (iconv_t)-1)
        throw std::runtime_error("UTF-16 converter unavailable");
    auto result = iconv(cd, &src, &in, &dst, &remaining);
    iconv_close(cd);
    if (result == (size_t)-1 || in)
        throw std::runtime_error("invalid UTF-8 BCD string");
    out.resize(dst - (char *)out.data() + 2);
    return out;
}
void put(hive_h *h, hive_node_h n, const char *key, hive_type t, const Bytes &b) {
    hive_set_value v{const_cast<char *>(key), t, b.size(),
                     reinterpret_cast<char *>(const_cast<uint8_t *>(b.data()))};
    check(hivex_node_set_value(h, n, &v, 0) == 0, "set hive value");
}
void element(hive_h *h, hive_node_h obj, const char *id, hive_type t, const Bytes &b) {
    put(h, child(h, child(h, obj, "Elements", true), id, true), "Element", t, b);
}
Bytes integer(uint64_t v) {
    Bytes b(8);
    for (int i = 0; i < 8; i++)
        b[i] = v >> (i * 8);
    return b;
}
Bytes dev(const Layout &l, const std::array<uint8_t, 16> &p) {
    // BCD partition-device record: 16-byte parent object, 0x48-byte descriptor.
    Bytes b(0x58);
    b[0x10] = 6;
    b[0x18] = 0x48;
    std::copy(p.begin(), p.end(), b.begin() + 0x20);
    std::copy(l.disk_id.begin(), l.disk_id.end(), b.begin() + 0x38);
    return b;
}
struct Names {
    hive_node_h *ptr;
    ~Names() {
        free(ptr);
    }
};
uint32_t type_of(hive_h *h, hive_node_h obj) {
    auto dn = hivex_node_get_child(h, obj, "Description");
    if (!dn)
        return 0;
    auto v = hivex_node_get_value(h, dn, "Type");
    return v ? static_cast<uint32_t>(hivex_value_dword(h, v)) : 0;
}
std::string name_of(hive_h *h, hive_node_h n) {
    std::unique_ptr<char, decltype(&free)> s(hivex_node_name(h, n), free);
    check(bool(s), "read key name");
    return s.get();
}
void commit(hive_h *h, int fd) {
    std::string p = "/proc/self/fd/" + std::to_string(fd);
    check(hivex_commit(h, p.c_str(), 0) == 0, "commit BCD");
}
} // namespace
Json::Value list_bcd(const std::string &path) {
    auto hive = open_h(path, false);
    auto *h = hive.get();
    auto objs = child(h, hivex_root(h), "Objects");
    Names list{hivex_node_children(h, objs)};
    check(list.ptr, "enumerate objects");
    Json::Value result(Json::arrayValue);
    for (auto p = list.ptr; *p; p++) {
        Json::Value row;
        row["id"] = name_of(h, *p);
        row["type"] = type_of(h, *p);
        row["elements"] = Json::arrayValue;
        auto e = hivex_node_get_child(h, *p, "Elements");
        if (e) {
            Names keys{hivex_node_children(h, e)};
            check(keys.ptr, "enumerate elements");
            for (auto k = keys.ptr; *k; k++) {
                auto id = name_of(h, *k);
                row["elements"].append(id);
                auto v = hivex_node_get_value(h, *k, "Element");
                if (!v)
                    continue;
                if (id == "12000004" || id == "12000002" || id == "23000003") {
                    std::unique_ptr<char, decltype(&free)> str(hivex_value_string(h, v), free);
                    if (str)
                        row[id == "12000004"   ? "description"
                            : id == "12000002" ? "application_path"
                                               : "default_object"] = str.get();
                } else if (id == "25000004") {
                    size_t n;
                    hive_type t;
                    std::unique_ptr<char, decltype(&free)> b(hivex_value_value(h, v, &t, &n), free);
                    if (b && t == hive_t_binary && n == 8) {
                        uint64_t q = 0;
                        for (int i = 7; i >= 0; i--)
                            q = (q << 8) | (unsigned char)b.get()[i];
                        row["timeout"] = Json::UInt64(q);
                    }
                }
            }
        }
        result.append(row);
    }
    return result;
}
void edit_bcd(const std::string &input, const std::string &output, const std::string &object,
              const std::string &key, const std::string &value) {
    auto hive = open_h(input, true);
    auto *h = hive.get();
    auto objects = child(h, hivex_root(h), "Objects");
    if (!guid_name(object))
        throw std::runtime_error("invalid object GUID");
    auto obj = child(h, objects, object.c_str());
    if (key == "description")
        element(h, obj, "12000004", hive_t_string, wide(value));
    else if (key == "path")
        element(h, obj, "12000002", hive_t_string, wide(value));
    else if (key == "timeout" && strcasecmp(object.c_str(), manager) == 0) {
        unsigned v = 0;
        auto [p, e] = std::from_chars(value.data(), value.data() + value.size(), v);
        if (e != std::errc{} || p != value.data() + value.size())
            throw std::runtime_error("invalid timeout");
        element(h, obj, "25000004", hive_t_binary, integer(v));
    } else if (key == "default" && strcasecmp(object.c_str(), manager) == 0) {
        if (!guid_name(value) || type_of(h, child(h, objects, value.c_str())) != 0x10200003)
            throw std::runtime_error("not a Windows loader");
        element(h, obj, "23000003", hive_t_string, wide(value));
    } else if (key == "display-order" && strcasecmp(object.c_str(), manager) == 0) {
        Bytes out;
        size_t pos = 0;
        for (;;) {
            auto next = value.find(',', pos);
            auto guid = value.substr(pos, next == value.npos ? next : next - pos);
            if (!guid_name(guid))
                throw std::runtime_error("invalid display-order GUID");
            child(h, objects, guid.c_str());
            auto b = wide(guid);
            out.insert(out.end(), b.begin(), b.end());
            if (next == value.npos)
                break;
            pos = next + 1;
        }
        out.resize(out.size() + 2);
        element(h, obj, "24000001", hive_t_multiple_strings, out);
    } else
        throw std::runtime_error("unsupported BCD edit");
    Fd out{open(output.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600)};
    check(out.fd >= 0, "create new BCD");
    try {
        commit(h, out.fd);
        check(fsync(out.fd) == 0, "sync BCD");
    } catch (...) {
        unlink(output.c_str());
        throw;
    }
}
Bytes make_bcd(const Bytes &source, const Layout &l, const std::string &description) {
    Fd src{memfd_create("wintool-bcd-template", MFD_CLOEXEC)},
        out{memfd_create("wintool-bcd", MFD_CLOEXEC)};
    check(src.fd >= 0 && out.fd >= 0, "allocate memory hive");
    check(write(src.fd, source.data(), source.size()) == (ssize_t)source.size(), "copy template");
    auto hive = open_h(src.path(), true);
    auto *h = hive.get();
    // BCD-Template is not a deployed system store. Boot Manager can load
    // Windows without these markers, but Sysprep refuses the store in specialize.
    auto meta = child(h, hivex_root(h), "Description", true);
    put(h, meta, "KeyName", hive_t_string, wide("BCD00000000"));
    const Bytes one{1, 0, 0, 0};
    put(h, meta, "System", hive_t_dword, one);
    put(h, meta, "TreatAsSystem", hive_t_dword, one);
    auto objs = child(h, hivex_root(h), "Objects");
    auto mgr = child(h, objs, manager);
    Names list{hivex_node_children(h, objs)};
    check(list.ptr, "list template objects");
    hive_node_h loader = 0;
    for (auto p = list.ptr; *p; p++)
        if (type_of(h, *p) == 0x10200003) {
            // Microsoft ships both a WinPE loader and an installed-OS loader.
            auto elements = child(h, *p, "Elements");
            auto winpe = hivex_node_get_child(h, elements, "26000022");
            if (winpe) {
                auto value = hivex_node_get_value(h, winpe, "Element");
                hive_type t;
                size_t len;
                std::unique_ptr<char, decltype(&free)> bytes(hivex_value_value(h, value, &t, &len),
                                                             free);
                if (!bytes || t != hive_t_binary || len != 1)
                    throw std::runtime_error("invalid WinPE flag");
                if (bytes.get()[0])
                    continue;
            }
            if (loader)
                throw std::runtime_error("ambiguous installed-OS loaders");
            loader = *p;
        }
    if (!loader)
        throw std::runtime_error("BCD template lacks Windows OS loader");
    auto id = wide(name_of(h, loader));
    element(h, mgr, "23000003", hive_t_string, id);
    id.resize(id.size() + 2);
    element(h, mgr, "24000001", hive_t_multiple_strings, id);
    element(h, mgr, "11000001", hive_t_binary, dev(l, l.esp_id));
    element(h, mgr, "12000002", hive_t_string, wide("\\EFI\\Microsoft\\Boot\\bootmgfw.efi"));
    element(h, loader, "11000001", hive_t_binary, dev(l, l.os_id));
    element(h, loader, "21000001", hive_t_binary, dev(l, l.os_id));
    element(h, loader, "12000002", hive_t_string, wide("\\Windows\\System32\\winload.efi"));
    // BCD-Template leaves the installed OS loader unnamed. Boot Manager needs
    // its description even when it is the only entry and there is no menu.
    element(h, loader, "12000004", hive_t_string, wide(description.empty() ? "Windows" : description));
    element(h, loader, "22000002", hive_t_string, wide("\\Windows"));
    commit(h, out.fd);
    struct stat st{};
    check(!fstat(out.fd, &st) && st.st_size > 0 && st.st_size <= 64 * 1024 * 1024, "BCD size");
    Bytes b(st.st_size);
    check(pread(out.fd, b.data(), b.size(), 0) == (ssize_t)b.size(), "read completed BCD");
    return b;
}
Json::Value verify_bcd(const Bytes &data, const Layout &l) {
    Fd fd{memfd_create("wintool-verify-bcd", MFD_CLOEXEC)};
    check(fd.fd >= 0, "create memory hive");
    check(write(fd.fd, data.data(), data.size()) == (ssize_t)data.size(), "copy hive");
    auto hive = open_h(fd.path(), false);
    auto *h = hive.get();
    auto meta = child(h, hivex_root(h), "Description");
    auto key_name = hivex_node_get_value(h, meta, "KeyName");
    std::unique_ptr<char, decltype(&free)> name(key_name ? hivex_value_string(h, key_name) : nullptr, free);
    if (!name || strcmp(name.get(), "BCD00000000"))
        throw std::runtime_error("invalid BCD system store KeyName");
    for (const char *flag : {"System", "TreatAsSystem"}) {
        auto v = hivex_node_get_value(h, meta, flag);
        hive_type type;
        size_t size;
        if (!v || hivex_value_type(h, v, &type, &size) || type != hive_t_dword || size != 4 ||
            hivex_value_dword(h, v) != 1)
            throw std::runtime_error(std::string("missing or invalid BCD system store flag: ") + flag);
    }
    auto objs = child(h, hivex_root(h), "Objects");
    auto mgr = child(h, objs, manager);
    auto value = [&](hive_node_h obj, const char *id, hive_type expected) {
        auto el = child(h, child(h, obj, "Elements"), id);
        auto v = hivex_node_get_value(h, el, "Element");
        if (!v)
            throw std::runtime_error("BCD element has no value");
        size_t n;
        hive_type t;
        std::unique_ptr<char, decltype(&free)> b(hivex_value_value(h, v, &t, &n), free);
        if (!b || t != expected || n > 65536)
            throw std::runtime_error("wrong BCD element type");
        return Bytes(b.get(), b.get() + n);
    };
    auto val = value(mgr, "23000003", hive_t_string);
    std::string id;
    if (val.size() != 78 || val[76] || val[77])
        throw std::runtime_error("invalid boot manager default");
    for (size_t i = 0; i < 76; i += 2) {
        if (val[i + 1])
            throw std::runtime_error("invalid loader GUID");
        id += char(val[i]);
    }
    if (!guid_name(id))
        throw std::runtime_error("invalid loader GUID");
    auto loader = child(h, objs, id.c_str());
    auto desc = hivex_node_get_child(h, child(h, loader, "Elements"), "12000004");
    auto entry = desc ? hivex_node_get_value(h, desc, "Element") : 0;
    std::unique_ptr<char, decltype(&free)> label(entry ? hivex_value_string(h, entry) : nullptr, free);
    if (!label || !*label)
        throw std::runtime_error("default Windows loader needs a non-empty description (BCD 12000004)");
    if (type_of(h, loader) != 0x10200003 ||
        value(loader, "11000001", hive_t_binary) != dev(l, l.os_id) ||
        value(loader, "21000001", hive_t_binary) != dev(l, l.os_id) ||
        value(mgr, "11000001", hive_t_binary) != dev(l, l.esp_id) ||
        value(loader, "12000002", hive_t_string) != wide("\\Windows\\System32\\winload.efi"))
        throw std::runtime_error("BCD boot devices or loader path do not match the disk");
    Json::Value result;
    result["default_loader"] = id;
    result["loader_description"] = label.get();
    result["system_store"] = true;
    result["partition_references"] = "match";
    return result;
}

#include "bcd.hpp"
#include <hivex.h>
#include <algorithm>
#include <iconv.h>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <charconv>
#include <memory>
#include <regex>
#include <stdexcept>
#include <system_error>
#include <cctype>
#include <iostream>
#include <optional>
#include <sys/random.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <set>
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
};
void check(bool value, const char *msg) {
    if (!value)
        throw std::runtime_error(std::string(msg) + ": " + strerror(errno));
}
Hive open_h_mem(const Bytes &b, bool write) {
    Hive h(hivex_open_mem(b.data(), b.size(), write ? HIVEX_OPEN_WRITE : 0), hivex_close);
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
Bytes dev(const std::array<uint8_t, 16> &disk, const std::array<uint8_t, 16> &p) {
    // BCD partition-device record: 16-byte parent object, 0x48-byte descriptor.
    Bytes b(0x58);
    b[0x10] = 6;
    b[0x18] = 0x48;
    std::copy(p.begin(), p.end(), b.begin() + 0x20);
    std::copy(disk.begin(), disk.end(), b.begin() + 0x38);
    return b;
}
Bytes dev(const Layout &l, const std::array<uint8_t, 16> &p) {
    return dev(l.disk_id, p);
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
Bytes commit_mem(hive_h *h) {
    size_t sz = 0;
    const void *ptr = hivex_commit_mem(h, &sz);
    check(ptr != nullptr && sz > 0 && sz <= 64 * 1024 * 1024, "commit BCD");
    const auto *p = static_cast<const uint8_t *>(ptr);
    return Bytes(p, p + sz);
}
} // namespace
namespace {
// ---- bcdedit-style store editing -------------------------------------------
// A BCD element ID carries its value format in bits 24-27 and its class
// (1 library, 2 application, 3 device, 4 template) in bits 28-31.
enum Format : unsigned { device = 1, string = 2, object = 3, object_list = 4, integer_fmt = 5, boolean = 6, integer_list = 7 };
unsigned format_of(uint32_t id) {
    return (id >> 24) & 0xf;
}
// Scope: L any object (library elements), M boot manager, O OS loader (and its
// inherited settings).
struct ElementName {
    const char *name;
    uint32_t id;
    char scope;
};
const ElementName element_names[] = {
    // Library
    {"device", 0x11000001, 'L'}, {"path", 0x12000002, 'L'}, {"description", 0x12000004, 'L'},
    {"locale", 0x12000005, 'L'}, {"inherit", 0x14000006, 'L'}, {"truncatememory", 0x15000007, 'L'},
    {"recoverysequence", 0x14000008, 'L'}, {"recoveryenabled", 0x16000009, 'L'},
    {"badmemorylist", 0x1700000a, 'L'}, {"badmemoryaccess", 0x1600000b, 'L'},
    {"firstmegabytepolicy", 0x1500000c, 'L'}, {"bootdebug", 0x16000010, 'L'}, {"debugtype", 0x15000011, 'L'},
    {"debugaddress", 0x15000012, 'L'}, {"debugport", 0x15000013, 'L'}, {"baudrate", 0x15000014, 'L'},
    {"channel", 0x15000015, 'L'}, {"targetname", 0x12000016, 'L'}, {"noumex", 0x16000017, 'L'},
    {"debugstart", 0x15000018, 'L'}, {"busparams", 0x12000019, 'L'}, {"hostip", 0x1500001a, 'L'},
    {"port", 0x1500001b, 'L'}, {"dhcp", 0x1600001c, 'L'}, {"key", 0x1200001d, 'L'},
    {"bootems", 0x16000020, 'L'}, {"emsport", 0x15000022, 'L'}, {"emsbaudrate", 0x15000023, 'L'},
    {"loadoptions", 0x12000030, 'L'}, {"advancedoptions", 0x16000040, 'L'}, {"optionsedit", 0x16000041, 'L'},
    {"graphicsmodedisabled", 0x16000046, 'L'}, {"configaccesspolicy", 0x15000047, 'L'},
    {"nointegritychecks", 0x16000048, 'L'}, {"testsigning", 0x16000049, 'L'}, {"fontpath", 0x1200004a, 'L'},
    {"extendedinput", 0x16000050, 'L'}, {"graphicsresolution", 0x15000052, 'L'},
    {"restartonfailure", 0x16000053, 'L'}, {"highestmode", 0x16000054, 'L'},
    {"isolatedcontext", 0x16000060, 'L'}, {"displaymessage", 0x15000065, 'L'},
    {"displaymessageoverride", 0x15000066, 'L'}, {"nobootuxlogo", 0x16000067, 'L'},
    {"nobootuxtext", 0x16000068, 'L'}, {"nobootuxprogress", 0x16000069, 'L'}, {"nobootuxfade", 0x1600006a, 'L'},
    {"flightsigning", 0x1600007e, 'L'},
    // Boot manager
    {"displayorder", 0x24000001, 'M'}, {"bootsequence", 0x24000002, 'M'}, {"default", 0x23000003, 'M'},
    {"timeout", 0x25000004, 'M'}, {"resume", 0x26000005, 'M'}, {"resumeobject", 0x23000006, 'M'},
    {"toolsdisplayorder", 0x24000010, 'M'}, {"displaybootmenu", 0x26000020, 'M'},
    {"noerrordisplay", 0x26000021, 'M'}, {"bcddevice", 0x21000022, 'M'}, {"bcdfilepath", 0x22000023, 'M'},
    {"persistbootsequence", 0x26000031, 'M'},
    // OS loader
    {"osdevice", 0x21000001, 'O'}, {"systemroot", 0x22000002, 'O'}, {"resumeobject", 0x23000003, 'O'},
    {"detecthal", 0x26000010, 'O'}, {"kernel", 0x22000011, 'O'}, {"hal", 0x22000012, 'O'},
    {"dbgtransport", 0x22000013, 'O'}, {"nx", 0x25000020, 'O'}, {"pae", 0x25000021, 'O'},
    {"winpe", 0x26000022, 'O'}, {"nocrashautoreboot", 0x26000024, 'O'}, {"lastknowngood", 0x26000025, 'O'},
    {"nolowmem", 0x26000030, 'O'}, {"removememory", 0x25000031, 'O'}, {"increaseuserva", 0x25000032, 'O'},
    {"vga", 0x26000040, 'O'}, {"quietboot", 0x26000041, 'O'}, {"novesa", 0x26000042, 'O'},
    {"onecpu", 0x26000060, 'O'}, {"numproc", 0x25000061, 'O'}, {"maxproc", 0x26000062, 'O'},
    {"usefirmwarepcisettings", 0x26000070, 'O'}, {"msi", 0x25000071, 'O'}, {"safeboot", 0x25000080, 'O'},
    {"safebootalternateshell", 0x26000081, 'O'}, {"bootlog", 0x26000090, 'O'}, {"sos", 0x26000091, 'O'},
    {"debug", 0x260000a0, 'O'}, {"halbreakpoint", 0x260000a1, 'O'}, {"useplatformclock", 0x260000a2, 'O'},
    {"forcelegacyplatform", 0x260000a3, 'O'}, {"useplatformtick", 0x260000a4, 'O'},
    {"disabledynamictick", 0x260000a5, 'O'}, {"tscsyncpolicy", 0x250000a6, 'O'}, {"ems", 0x260000b0, 'O'},
    {"driverloadfailurepolicy", 0x250000c1, 'O'}, {"bootmenupolicy", 0x250000c2, 'O'},
    {"onetimeadvancedoptions", 0x260000c3, 'O'}, {"bootstatuspolicy", 0x250000e0, 'O'},
    {"disableelamdrivers", 0x260000e1, 'O'}, {"hypervisorlaunchtype", 0x250000f0, 'O'},
    {"hypervisorpath", 0x220000f1, 'O'}, {"hypervisordebug", 0x260000f2, 'O'},
    {"hypervisordebugtype", 0x250000f3, 'O'}, {"hypervisordebugport", 0x250000f4, 'O'},
    {"hypervisorbaudrate", 0x250000f5, 'O'}, {"hypervisorchannel", 0x250000f6, 'O'}, {"bootux", 0x250000f7, 'O'},
    {"hypervisordisableslat", 0x260000f8, 'O'}, {"hypervisorbusparams", 0x220000f9, 'O'},
    {"hypervisornumproc", 0x250000fa, 'O'}, {"hypervisorrootprocpernode", 0x250000fb, 'O'},
    {"hypervisoruselargevtlb", 0x260000fc, 'O'}, {"hypervisorhostip", 0x250000fd, 'O'},
    {"hypervisorhostport", 0x250000fe, 'O'}, {"hypervisordebugpages", 0x250000ff, 'O'},
    {"tpmbootentropy", 0x25000100, 'O'}, {"hypervisorusekey", 0x22000110, 'O'},
    {"hypervisoriommupolicy", 0x25000115, 'O'}, {"hypervisorschedulertype", 0x2500011a, 'O'},
    // Device options ({ramdiskoptions} and other ramdisk SDI options)
    {"ramdiskimageoffset", 0x35000001, 'D'}, {"ramdisktftpclientport", 0x35000002, 'D'},
    {"ramdisksdidevice", 0x31000003, 'D'}, {"ramdisksdipath", 0x32000004, 'D'},
    {"ramdiskimagelength", 0x35000005, 'D'}, {"exportascd", 0x36000006, 'D'},
    {"ramdisktftpblocksize", 0x35000007, 'D'}, {"ramdisktftpwindowsize", 0x35000008, 'D'},
    {"ramdiskmcenabled", 0x36000009, 'D'}, {"ramdiskmctftpfallback", 0x3600000a, 'D'},
    {"ramdisktftpvarwindow", 0x3600000b, 'D'},
};
// Named values of enumerated integer elements, as bcdedit accepts them.
struct EnumName {
    uint32_t id;
    const char *name;
    uint64_t value;
};
const EnumName enum_names[] = {
    {0x25000020, "optin", 0}, {0x25000020, "optout", 1}, {0x25000020, "alwaysoff", 2},
    {0x25000020, "alwayson", 3}, {0x25000021, "default", 0}, {0x25000021, "forceenable", 1},
    {0x25000021, "forcedisable", 2}, {0x25000080, "minimal", 0}, {0x25000080, "network", 1},
    {0x25000080, "dsrepair", 2}, {0x250000c2, "legacy", 0}, {0x250000c2, "standard", 1},
    {0x250000e0, "displayallfailures", 0}, {0x250000e0, "ignoreallfailures", 1},
    {0x250000e0, "ignoreshutdownfailures", 2}, {0x250000e0, "ignorebootfailures", 3},
    {0x250000e0, "ignorecheckpointfailures", 4}, {0x250000e0, "displayshutdownfailures", 5},
    {0x250000e0, "displaybootfailures", 6}, {0x250000e0, "displaycheckpointfailures", 7},
    {0x250000f0, "off", 0}, {0x250000f0, "auto", 1}, {0x15000011, "serial", 0}, {0x15000011, "1394", 1},
    // debugtype NET is 3 (bcdedit 10.0.28000), LOCAL 4.
    {0x15000011, "usb", 2}, {0x15000011, "net", 3}, {0x15000011, "local", 4}, {0x15000047, "default", 0},
    {0x250000f3, "serial", 0}, {0x250000f3, "1394", 1}, {0x250000f3, "net", 3},
    {0x15000047, "disallowmm", 1}, {0x250000a6, "default", 0}, {0x250000a6, "legacy", 1},
    {0x250000a6, "enhanced", 2}, {0x250000c1, "useerrorcontrol", 0}, {0x250000c1, "allowall", 1},
    {0x25000071, "default", 0}, {0x25000071, "forcedisable", 1},
};
} // namespace

std::optional<uint64_t> bcd_enum_value(uint32_t id, const std::string &name) {
    for (const auto &e : enum_names)
        if (e.id == id && name == e.name)
            return e.value;
    return std::nullopt;
}

std::optional<std::string> bcd_enum_name(uint32_t id, uint64_t value) {
    for (const auto &e : enum_names)
        if (e.id == id && e.value == value)
            return e.name;
    return std::nullopt;
}

namespace {
const std::pair<const char *, const char *> aliases[] = {
    {"{bootmgr}", "{9dea862c-5cdd-4e70-acc1-f32b344d4795}"},
    {"{fwbootmgr}", "{a5a30fa2-3d06-4e9f-b5f4-a01df9d1fcba}"},
    {"{memdiag}", "{b2721d73-1db4-4c62-bf78-c548a880142d}"},
    {"{ntldr}", "{466f5a88-0af2-4f76-9038-095b170dc21c}"},
    {"{badmemory}", "{5189b25c-5558-4bf2-bca4-289b11bd29e2}"},
    {"{dbgsettings}", "{4636856e-540f-4170-a130-a84776f4c654}"},
    {"{emssettings}", "{0ce4991b-e6b3-4b16-b23c-5e0d9250e5d9}"},
    {"{globalsettings}", "{7ea2e1ac-2e61-4728-aaa3-896d9d0a9f0e}"},
    {"{bootloadersettings}", "{6efb52bf-1766-41db-a6b3-0ee5eff72bd7}"},
    {"{hypervisorsettings}", "{7ff607e0-4395-11db-b0de-0800200c9a66}"},
    {"{resumeloadersettings}", "{1afa9c49-16ab-4a5c-901b-212802da9460}"},
    {"{ramdiskoptions}", "{ae5534e0-a924-466c-b836-758539a3ee3a}"},
};
const std::pair<uint32_t, const char *> object_types[] = {
    {0x10100001, "fwbootmgr"}, {0x10100002, "bootmgr"}, {0x10200003, "osloader"},
    {0x10200004, "resume"}, {0x10200005, "memdiag"}, {0x10300006, "ntldr"},
    {0x10400008, "bootsector"}, {0x20100000, "inherit"}, {0x20200003, "inherit-osloader"},
    {0x20200004, "inherit-resume"}, {0x30000000, "device"},
};
const char *store_path = "EFI/Microsoft/Boot/BCD";

std::string lower(std::string s) {
    for (auto &c : s)
        c = char(tolower((unsigned char)c));
    return s;
}
char scope_of(uint32_t type) {
    if (type == 0x10100001 || type == 0x10100002)
        return 'M';
    if (type == 0x10200003 || type == 0x20200003)
        return 'O';
    if (type >> 28 == 3)
        return 'D';
    return 'L';
}
std::string hex_id(uint32_t id) {
    char b[9];
    snprintf(b, sizeof b, "%08x", id);
    return b;
}
// The bcdedit name of an element on an object of `type`, or its hex ID.
std::string element_label(uint32_t id, uint32_t type) {
    const char scope = scope_of(type);
    for (const auto &e : element_names)
        if (e.id == id && (e.scope == 'L' || e.scope == scope))
            return e.name;
    return hex_id(id);
}
uint32_t element_id(const std::string &raw, uint32_t type) {
    auto name = lower(raw);
    auto hex = name.starts_with("0x") ? name.substr(2) : name;
    if (hex.size() == 8 && hex.find_first_not_of("0123456789abcdef") == std::string::npos)
        return uint32_t(std::stoul(hex, nullptr, 16));
    const char scope = scope_of(type);
    const ElementName *found = nullptr;
    for (const auto &e : element_names)
        if (name == e.name && (e.scope == 'L' || e.scope == scope) && (!found || e.scope != 'L'))
            found = &e;
    if (!found)
        throw std::runtime_error("unknown BCD element for this object: " + raw);
    return found->id;
}
std::string alias_of(const std::string &guid) {
    for (const auto &[alias, id] : aliases)
        if (lower(guid) == id)
            return alias;
    return {};
}
std::string type_name(uint32_t type) {
    for (const auto &[t, name] : object_types)
        if (t == type)
            return name;
    return hex_id(type);
}

// A BCD hive held in memory and edited through hivex.
class Store {
    Bytes backing;
    Hive hive{nullptr, hivex_close};

  public:
    explicit Store(const Bytes &b, bool write) {
        if (!write)
            backing = b;
        hive = open_h_mem(write ? b : backing, write);
        child(hive.get(), hivex_root(hive.get()), "Objects");
    }
    hive_h *h() const {
        return hive.get();
    }
    hive_node_h objects() const {
        return child(h(), hivex_root(h()), "Objects");
    }
    Bytes save() const {
        return commit_mem(h());
    }
    std::vector<hive_node_h> object_nodes() const {
        Names list{hivex_node_children(h(), objects())};
        check(list.ptr, "enumerate objects");
        std::vector<hive_node_h> out;
        for (auto p = list.ptr; *p; p++)
            out.push_back(*p);
        return out;
    }
    // The raw value of an element, or nullopt.
    std::optional<std::pair<hive_type, Bytes>> element(hive_node_h obj, uint32_t id) const {
        auto els = hivex_node_get_child(h(), obj, "Elements");
        auto el = els ? hivex_node_get_child(h(), els, hex_id(id).c_str()) : 0;
        auto v = el ? hivex_node_get_value(h(), el, "Element") : 0;
        if (!v)
            return std::nullopt;
        size_t n;
        hive_type t;
        std::unique_ptr<char, decltype(&free)> b(hivex_value_value(h(), v, &t, &n), free);
        check(bool(b), "read BCD element");
        return std::make_pair(t, Bytes(b.get(), b.get() + n));
    }
    // A GUID or alias ({default} follows the boot manager) to the object key.
    hive_node_h resolve(const std::string &name, std::string *guid = nullptr) const {
        auto id = lower(name);
        if (id == "{default}") {
            auto mgr = hivex_node_get_child(h(), objects(), manager);
            auto def = mgr ? element(mgr, 0x23000003) : std::nullopt;
            if (!def)
                throw std::runtime_error("the boot manager has no default entry");
            id = lower(text(def->second));
        }
        for (const auto &[alias, value] : aliases)
            if (id == alias)
                id = value;
        if (!guid_name(id))
            throw std::runtime_error("invalid BCD object: " + name);
        for (auto n : object_nodes())
            if (lower(name_of(h(), n)) == id) {
                if (guid)
                    *guid = name_of(h(), n);
                return n;
            }
        throw std::runtime_error("no such BCD object: " + name);
    }
    static std::string text(const Bytes &b) {
        std::string s;
        for (size_t i = 0; i + 1 < b.size(); i += 2) {
            char16_t c = char16_t(b[i] | b[i + 1] << 8);
            if (!c)
                break;
            if (c < 0x80)
                s += char(c);
            else if (c < 0x800) {
                s += char(0xc0 | c >> 6);
                s += char(0x80 | (c & 0x3f));
            } else {
                s += char(0xe0 | c >> 12);
                s += char(0x80 | (c >> 6 & 0x3f));
                s += char(0x80 | (c & 0x3f));
            }
        }
        return s;
    }
    static std::vector<std::string> texts(const Bytes &b) {
        std::vector<std::string> out;
        size_t start = 0;
        for (size_t i = 0; i + 1 < b.size(); i += 2)
            if (!b[i] && !b[i + 1]) {
                if (i == start)
                    break;
                out.push_back(text(Bytes(b.begin() + start, b.begin() + i + 2)));
                start = i + 2;
            }
        return out;
    }
    void set(hive_node_h obj, uint32_t id, hive_type t, const Bytes &b) {
        put(h(), child(h(), child(h(), obj, "Elements", true), hex_id(id).c_str(), true), "Element", t, b);
    }
    bool remove(hive_node_h obj, uint32_t id) {
        auto els = hivex_node_get_child(h(), obj, "Elements");
        auto el = els ? hivex_node_get_child(h(), els, hex_id(id).c_str()) : 0;
        if (!el)
            return false;
        check(hivex_node_delete_child(h(), el) == 0, "delete BCD element");
        return true;
    }
};

// bcdedit stores hostip 192.168.0.65 as 0xc0a80041: the first octet is the high byte.
std::string ipv4(uint64_t v) {
    return std::to_string(v >> 24 & 0xff) + "." + std::to_string(v >> 16 & 0xff) + "." +
           std::to_string(v >> 8 & 0xff) + "." + std::to_string(v & 0xff);
}
uint64_t number(const std::string &s) {
    uint64_t v = 0;
    const bool hex = s.starts_with("0x") || s.starts_with("0X");
    auto b = s.data() + (hex ? 2 : 0), e = s.data() + s.size();
    auto [p, ec] = std::from_chars(b, e, v, hex ? 16 : 10);
    if (b == e || ec != std::errc{} || p != e)
        throw std::runtime_error("invalid BCD integer: " + s);
    return v;
}

struct Target {
    std::string path;
    bool disk = false;
    BcdDiskIds ids;
};
Bytes load(Target &t) {
    Fd f{open(t.path.c_str(), O_RDONLY | O_CLOEXEC)};
    check(f.fd >= 0, "open BCD target");
    char magic[4] = {};
    check(pread(f.fd, magic, 4, 0) == 4, "read BCD target");
    if (memcmp(magic, "regf", 4)) {
        t.disk = true;
        return read_esp_file(t.path, store_path, &t.ids);
    }
    struct stat st{};
    check(!fstat(f.fd, &st) && st.st_size > 0 && st.st_size <= 64 * 1024 * 1024, "BCD size");
    Bytes b(st.st_size);
    check(pread(f.fd, b.data(), b.size(), 0) == (ssize_t)b.size(), "read BCD");
    return b;
}
void save(const Target &t, const Bytes &b) {
    if (t.disk) {
        write_esp_file(t.path, store_path, b);
        return;
    }
    // A hive file is replaced atomically next to itself.
    const auto next = t.path + ".wintool-new";
    {
        Fd out{open(next.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600)};
        check(out.fd >= 0, "create new BCD");
        if (write(out.fd, b.data(), b.size()) != (ssize_t)b.size() || fsync(out.fd)) {
            unlink(next.c_str());
            check(false, "write new BCD");
        }
    }
    if (rename(next.c_str(), t.path.c_str())) {
        unlink(next.c_str());
        check(false, "replace BCD");
    }
}

// ---- device elements ---------------------------------------------------------
// A device element (format 1) is a 16-byte options object (the ramdisk SDI
// options of a ramdisk device, else zero) and a device descriptor, as bootmgr's
// BL_DEVICE_DESCRIPTOR: u32 type, u32 flags, u32 size (with this header), u32 0.
//   5 boot       0x38 zero bytes (size 0x48)
//   6 partition  16 bytes partition (GPT partition GUID, or MBR byte offset u64),
//                then a local device; a hard disk pads to size 0x48
//   0 disk       a local device
//   8 locate     u32 kind (0 by element, 1 by path), u32 element, u32 offset of a
//                parent descriptor from this one (0: none), UTF-16 path
// Local device: u32 kind, then for 0 (hard disk) and 6 (virtual disk) u32 0 GPT /
// 1 MBR and a 16-byte disk signature (GPT disk GUID, or MBR u32 signature), a
// virtual disk followed by the descriptor of its file; 3 (ramdisk) u64 base, u64
// size, u32 offset and a file path; 5 (file) a file path. File path: u32 1, u32
// length (from the 1), u32 5, the parent device's descriptor, UTF-16 path.
// Verified against bcdedit 10.0.28000 (stores built with every bcdedit device
// syntax, and the Windows Setup and WinPE media stores).
//
// Text form (bcdedit's, with partitions spelled out since there are no drive
// letters): boot | partition=PART | file=[PARENT]PATH | ramdisk=[PARENT]PATH,{OPTIONS}
// | vhd=[PARENT]PATH[,locate=custom:ELEMENT] | vdisk=<DEVICE> | disk=gpt:{DISK} |
// disk=mbr:0xSIGNATURE | locate[=custom:ELEMENT] | locate=\PATH, with ",options={GUID}"
// for options on another device. PART: gpt:{DISK}:{PARTITION} | mbr:0xSIGNATURE:0xOFFSET
// | esp | windows (the target disk's own), followed by <DEVICE> for a partition of a
// virtual disk. PARENT: boot, locate..., a PART, or any device.
uint32_t rd32(const Bytes &b, size_t o) {
    return uint32_t(b[o]) | uint32_t(b[o + 1]) << 8 | uint32_t(b[o + 2]) << 16 | uint32_t(b[o + 3]) << 24;
}
uint64_t rd64(const Bytes &b, size_t o) {
    return rd32(b, o) | uint64_t(rd32(b, o + 4)) << 32;
}
void wr32(Bytes &b, uint32_t v) {
    for (int i = 0; i < 4; i++)
        b.push_back(uint8_t(v >> (8 * i)));
}
void wr64(Bytes &b, uint64_t v) {
    wr32(b, uint32_t(v));
    wr32(b, uint32_t(v >> 32));
}
bool zero(const Bytes &b, size_t from, size_t to) {
    return std::all_of(b.begin() + from, b.begin() + to, [](uint8_t c) { return !c; });
}
std::string guid_at(const Bytes &b, size_t o) {
    char out[39];
    snprintf(out, sizeof out, "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}", rd32(b, o),
             unsigned(b[o + 4] | b[o + 5] << 8), unsigned(b[o + 6] | b[o + 7] << 8), b[o + 8], b[o + 9], b[o + 10],
             b[o + 11], b[o + 12], b[o + 13], b[o + 14], b[o + 15]);
    return out;
}
std::array<uint8_t, 16> guid_bytes(const std::string &raw) {
    std::string g = lower(raw);
    for (const auto &[alias, id] : aliases)
        if (g == alias)
            g = id;
    if (!guid_name(g))
        throw std::runtime_error("invalid GUID in BCD device: " + raw);
    auto hx = [&](size_t p, size_t n) { return std::stoull(g.substr(p, n), nullptr, 16); };
    std::array<uint8_t, 16> out{};
    uint32_t d1 = uint32_t(hx(1, 8));
    unsigned d2 = unsigned(hx(10, 4)), d3 = unsigned(hx(15, 4));
    for (int i = 0; i < 4; i++)
        out[i] = uint8_t(d1 >> (8 * i));
    out[4] = uint8_t(d2), out[5] = uint8_t(d2 >> 8), out[6] = uint8_t(d3), out[7] = uint8_t(d3 >> 8);
    out[8] = uint8_t(hx(20, 2)), out[9] = uint8_t(hx(22, 2));
    for (int i = 0; i < 6; i++)
        out[10 + i] = uint8_t(hx(25 + 2 * i, 2));
    return out;
}
std::string guid_label(const Bytes &b, size_t o) {
    auto g = guid_at(b, o);
    auto a = alias_of(g);
    return a.empty() ? g : a;
}
// A NUL-terminated UTF-16 path filling exactly [from, to).
std::optional<std::string> path_at(const Bytes &b, size_t from, size_t to) {
    if (to < from + 2 || (to - from) % 2 || b[to - 1] || b[to - 2])
        return std::nullopt;
    for (size_t i = from; i + 2 < to; i += 2)
        if (!b[i] && !b[i + 1])
            return std::nullopt;
    return Store::text(Bytes(b.begin() + from, b.begin() + to));
}
std::string hex_text(uint64_t v, int width = 0) {
    char out[24];
    snprintf(out, sizeof out, "0x%0*llx", width, (unsigned long long)v);
    return out;
}

std::optional<std::string> render_desc(const Bytes &b, size_t o, size_t end, const Target &t, bool parent,
                                       int depth);
// GPT or MBR partition/disk signature at [d, ...): partition 16 bytes, local kind,
// partition style, signature.
std::optional<std::string> render_part(const Bytes &b, size_t d, size_t e, const Target &t, int depth) {
    if (e - d < 0x28)
        return std::nullopt;
    const uint32_t local = rd32(b, d + 16), style = rd32(b, d + 20);
    std::string spec;
    if (style == 0) {
        auto disk = guid_at(b, d + 24), part = guid_at(b, d);
        if (local == 0 && t.disk && std::equal(t.ids.disk_id.begin(), t.ids.disk_id.end(), b.begin() + d + 24) &&
            (std::equal(t.ids.esp_id.begin(), t.ids.esp_id.end(), b.begin() + d) ||
             std::equal(t.ids.os_id.begin(), t.ids.os_id.end(), b.begin() + d)))
            spec = std::equal(t.ids.esp_id.begin(), t.ids.esp_id.end(), b.begin() + d) ? "esp" : "windows";
        else
            spec = "gpt:" + disk + ":" + part;
    } else if (style == 1) {
        if (rd64(b, d + 8) || !zero(b, d + 28, d + 40))
            return std::nullopt;
        spec = "mbr:" + hex_text(rd32(b, d + 24), 8) + ":" + hex_text(rd64(b, d));
    } else
        return std::nullopt;
    if (local == 0)
        return e - d == 0x38 && zero(b, d + 0x28, e) ? std::optional(spec) : std::nullopt;
    if (local != 6)
        return std::nullopt;
    auto inner = render_desc(b, d + 0x28, e, t, false, depth + 1);
    if (!inner || d + 0x28 + rd32(b, d + 0x28 + 8) != e)
        return std::nullopt;
    return spec + "<" + *inner + ">";
}
// A file path at p: "[PARENT]PATH" and where it ends.
std::optional<std::pair<std::string, size_t>> render_file(const Bytes &b, size_t p, size_t e, const Target &t,
                                                          int depth) {
    if (e - p < 12 + 16 || rd32(b, p) != 1 || rd32(b, p + 8) != 5)
        return std::nullopt;
    const size_t len = rd32(b, p + 4), dev = p + 12;
    if (len > e - p || len < 12 + 16)
        return std::nullopt;
    const size_t size = rd32(b, dev + 8);
    if (size < 16 || size > len - 12)
        return std::nullopt;
    auto parent = render_desc(b, dev, dev + size, t, true, depth + 1);
    auto path = path_at(b, dev + size, p + len);
    if (!parent || !path)
        return std::nullopt;
    return std::make_pair("[" + *parent + "]" + *path, p + len);
}
std::optional<std::string> render_desc(const Bytes &b, size_t o, size_t end, const Target &t, bool parent,
                                       int depth) {
    if (depth > 8 || end < o || end - o < 16)
        return std::nullopt;
    const uint32_t type = rd32(b, o), flags = rd32(b, o + 4), size = rd32(b, o + 8);
    if (size < 16 || size > end - o || rd32(b, o + 12))
        return std::nullopt;
    const size_t d = o + 16, e = o + size;
    switch (type) {
    case 5: // boot
        if (size == 0x48 && !flags && zero(b, d, e))
            return "boot";
        return std::nullopt;
    case 6: { // partition
        auto part = render_part(b, d, e, t, depth);
        if (!part || flags)
            return std::nullopt;
        return parent ? *part : "partition=" + *part;
    }
    case 0: { // disk
        if (e - d < 4)
            return std::nullopt;
        const uint32_t local = rd32(b, d);
        if (local == 5) {
            auto f = render_file(b, d + 4, e, t, depth);
            return f && f->second == e ? std::optional("file=" + f->first) : std::nullopt;
        }
        if (local == 3) {
            if (e - d < 24 || rd64(b, d + 4) || rd64(b, d + 12) || rd32(b, d + 20))
                return std::nullopt;
            auto f = render_file(b, d + 24, e, t, depth);
            return f && f->second == e ? std::optional("ramdisk=" + f->first) : std::nullopt;
        }
        if (local == 6) {
            if (e - d < 24 + 16 || rd32(b, d + 4) || !zero(b, d + 8, d + 24))
                return std::nullopt;
            auto inner = render_desc(b, d + 24, e, t, false, depth + 1);
            if (!inner || d + 24 + rd32(b, d + 24 + 8) != e)
                return std::nullopt;
            return "vdisk=<" + *inner + ">";
        }
        if (local == 0 && e - d >= 24) {
            const uint32_t style = rd32(b, d + 4);
            if (style == 0)
                return "disk=gpt:" + guid_at(b, d + 8);
            if (style == 1 && zero(b, d + 12, d + 24))
                return "disk=mbr:" + hex_text(rd32(b, d + 8), 8);
        }
        return std::nullopt;
    }
    case 8: { // locate
        if (e - d < 14 || flags)
            return std::nullopt;
        const uint32_t kind = rd32(b, d), element = rd32(b, d + 4), off = rd32(b, d + 8);
        if (kind == 1 && !element && !off) {
            auto path = path_at(b, d + 12, e);
            return path ? std::optional("locate=" + *path) : std::nullopt;
        }
        if (kind != 0)
            return std::nullopt;
        if (!off)
            return e == d + 14 && !b[d + 12] && !b[d + 13] ? std::optional("locate=custom:" + hex_id(element))
                                                          : std::nullopt;
        // A virtual disk found by its file: bcdedit's vhd=[PARENT]PATH.
        if (off != 0x1e || b[d + 12] || b[d + 13])
            return std::nullopt;
        const size_t v = o + off;
        if (e - v < 16 + 4 + 20 || rd32(b, v) != 0 || rd32(b, v + 4) || rd32(b, v + 8) != e - v ||
            rd32(b, v + 16) != 6 || rd32(b, v + 20) || !zero(b, v + 24, v + 40))
            return std::nullopt;
        const size_t f = v + 40;
        if (e - f < 20 || rd32(b, f) != 0 || rd32(b, f + 4) || rd32(b, f + 8) != e - f || rd32(b, f + 16) != 5)
            return std::nullopt;
        auto file = render_file(b, f + 20, e, t, depth);
        if (!file || file->second != e)
            return std::nullopt;
        return "vhd=" + file->first + ",locate=custom:" + hex_id(element);
    }
    }
    return std::nullopt;
}

// Text -> descriptor.
struct DeviceWriter {
    const Target &t;
    uint32_t id; // the element, for locate's default
    static Bytes header(uint32_t type, uint32_t flags, const Bytes &data) {
        Bytes out;
        wr32(out, type);
        wr32(out, flags);
        wr32(out, uint32_t(16 + data.size()));
        wr32(out, 0);
        out.insert(out.end(), data.begin(), data.end());
        return out;
    }
    uint32_t default_locate() const {
        return id == 0x21000001 ? 0x22000002 : 0x12000002;
    }
    static size_t closing(const std::string &s, size_t open, char a, char z) {
        int depth = 0;
        for (size_t i = open; i < s.size(); i++)
            if (s[i] == a)
                depth++;
            else if (s[i] == z && !--depth)
                return i;
        throw std::runtime_error("unbalanced " + std::string(1, a) + " in BCD device: " + s);
    }
    static uint32_t element_text(const std::string &v) {
        if (!lower(v).starts_with("custom:") || v.size() != 15 ||
            v.find_first_not_of("0123456789abcdefABCDEF", 7) != std::string::npos)
            throw std::runtime_error("expected locate=custom:XXXXXXXX in BCD device: " + v);
        return uint32_t(std::stoul(v.substr(7), nullptr, 16));
    }
    static uint64_t hex_number(const std::string &v) {
        if (!lower(v).starts_with("0x"))
            throw std::runtime_error("expected a 0x number in BCD device: " + v);
        return number(v);
    }
    // PART: the partition's descriptor.
    Bytes partition(const std::string &spec) const {
        std::string base = spec, nested;
        if (auto lt = spec.find('<'); lt != std::string::npos) {
            if (closing(spec, lt, '<', '>') != spec.size() - 1)
                throw std::runtime_error("trailing text after <...> in BCD device: " + spec);
            base = spec.substr(0, lt);
            nested = spec.substr(lt + 1, spec.size() - lt - 2);
        }
        Bytes data;
        uint32_t style = 0;
        std::array<uint8_t, 16> sig{};
        auto lb = lower(base);
        if (lb == "esp" || lb == "windows") {
            if (!t.disk)
                throw std::runtime_error("partition=esp|windows needs a disk target");
            auto &p = lb == "esp" ? t.ids.esp_id : t.ids.os_id;
            data.insert(data.end(), p.begin(), p.end());
            sig = t.ids.disk_id;
        } else if (lb.starts_with("gpt:") && lb.size() == 4 + 38 + 1 + 38 && lb[42] == ':') {
            auto p = guid_bytes(base.substr(43));
            data.insert(data.end(), p.begin(), p.end());
            sig = guid_bytes(base.substr(4, 38));
        } else if (lb.starts_with("mbr:") && lb.find(':', 4) != std::string::npos) {
            auto colon = lb.find(':', 4);
            uint64_t s = hex_number(base.substr(4, colon - 4));
            if (s > UINT32_MAX)
                throw std::runtime_error("MBR disk signature is 32 bits: " + base);
            wr64(data, hex_number(base.substr(colon + 1)));
            wr64(data, 0);
            style = 1;
            for (int i = 0; i < 4; i++)
                sig[i] = uint8_t(s >> (8 * i));
        } else
            throw std::runtime_error("expected gpt:{DISK}:{PARTITION}, mbr:0xSIGNATURE:0xOFFSET, esp or windows: " +
                                     spec);
        wr32(data, nested.empty() ? 0 : 6);
        wr32(data, style);
        data.insert(data.end(), sig.begin(), sig.end());
        if (nested.empty())
            data.resize(0x38);
        else {
            auto inner = device(nested, false);
            data.insert(data.end(), inner.begin(), inner.end());
        }
        return header(6, 0, data);
    }
    // "[PARENT]PATH" as a file path.
    Bytes file_path(const std::string &s) const {
        if (s.empty() || s[0] != '[')
            throw std::runtime_error("expected [PARENT]PATH in BCD device: " + s);
        auto close = closing(s, 0, '[', ']');
        auto dev = device(s.substr(1, close - 1), true);
        auto path = wide(s.substr(close + 1));
        Bytes out;
        wr32(out, 1);
        wr32(out, uint32_t(12 + dev.size() + path.size()));
        wr32(out, 5);
        out.insert(out.end(), dev.begin(), dev.end());
        out.insert(out.end(), path.begin(), path.end());
        return out;
    }
    Bytes device(const std::string &s, bool parent) const {
        auto l = lower(s);
        auto after = [&](size_t n) { return s.substr(n); };
        if (l == "boot")
            return header(5, 0, Bytes(0x38));
        if (l.starts_with("partition="))
            return partition(after(10));
        if (l.starts_with("hd_partition="))
            return partition(after(13));
        if (parent && (l == "esp" || l == "windows" || l.starts_with("gpt:") || l.starts_with("mbr:")))
            return partition(s);
        if (l.starts_with("file=")) {
            Bytes d;
            wr32(d, 5);
            auto f = file_path(after(5));
            d.insert(d.end(), f.begin(), f.end());
            return header(0, 0, d);
        }
        if (l.starts_with("ramdisk=")) {
            Bytes d;
            wr32(d, 3);
            d.resize(4 + 20);
            auto f = file_path(after(8));
            d.insert(d.end(), f.begin(), f.end());
            return header(0, 1, d);
        }
        if (l.starts_with("vhd=")) {
            auto rest = after(4);
            uint32_t element = default_locate();
            if (auto c = lower(rest).rfind(",locate="); c != std::string::npos) {
                element = element_text(rest.substr(c + 8));
                rest = rest.substr(0, c);
            }
            Bytes file;
            wr32(file, 5);
            auto f = file_path(rest);
            file.insert(file.end(), f.begin(), f.end());
            Bytes v;
            wr32(v, 6);
            v.resize(4 + 20);
            auto fd = header(0, 0, file);
            v.insert(v.end(), fd.begin(), fd.end());
            Bytes loc;
            wr32(loc, 0);
            wr32(loc, element);
            wr32(loc, 0x1e);
            wr32(loc, 0); // empty path (2 bytes) + start of the parent
            loc.resize(14);
            auto vd = header(0, 0, v);
            loc.insert(loc.end(), vd.begin(), vd.end());
            return header(8, 0, loc);
        }
        if (l.starts_with("vdisk=<") && l.back() == '>') {
            if (closing(s, 6, '<', '>') != s.size() - 1)
                throw std::runtime_error("trailing text after vdisk=<...>: " + s);
            Bytes v;
            wr32(v, 6);
            v.resize(4 + 20);
            auto inner = device(s.substr(7, s.size() - 8), false);
            v.insert(v.end(), inner.begin(), inner.end());
            return header(0, 0, v);
        }
        if (l.starts_with("disk=gpt:") || l.starts_with("disk=mbr:")) {
            Bytes d;
            wr32(d, 0);
            if (l[5] == 'g') {
                wr32(d, 0);
                auto g = guid_bytes(after(9));
                d.insert(d.end(), g.begin(), g.end());
            } else {
                wr32(d, 1);
                auto sig = hex_number(after(9));
                if (sig > UINT32_MAX)
                    throw std::runtime_error("MBR disk signature is 32 bits: " + s);
                wr32(d, uint32_t(sig));
                d.resize(24);
            }
            return header(0, 0, d);
        }
        if (l == "locate" || l.starts_with("locate=")) {
            Bytes d;
            auto v = l == "locate" ? std::string() : after(7);
            if (v.empty() || lower(v).starts_with("custom:")) {
                wr32(d, 0);
                wr32(d, v.empty() ? default_locate() : element_text(v));
                wr32(d, 0);
                d.resize(14);
            } else {
                wr32(d, 1);
                wr32(d, 0);
                wr32(d, 0);
                auto p = wide(v);
                d.insert(d.end(), p.begin(), p.end());
            }
            return header(8, 0, d);
        }
        throw std::runtime_error("unknown BCD device (boot, partition=, file=, ramdisk=, vhd=, vdisk=, disk=, "
                                 "locate): " + s);
    }
    // A whole element: options GUID and descriptor.
    Bytes element(const std::string &s) const {
        std::array<uint8_t, 16> options{};
        std::string dev = s;
        auto l = lower(s);
        if (l.starts_with("ramdisk=")) {
            // ramdisk=[PARENT]PATH,{OPTIONS}: the options follow the last comma.
            auto c = s.rfind(',');
            if (c == std::string::npos)
                throw std::runtime_error("expected ramdisk=[PARENT]PATH,{OPTIONS}: " + s);
            options = guid_bytes(s.substr(c + 1));
            dev = s.substr(0, c);
        } else if (auto c = l.rfind(",options="); c != std::string::npos) {
            options = guid_bytes(s.substr(c + 9));
            dev = s.substr(0, c);
        }
        Bytes out(options.begin(), options.end());
        auto d = device(dev, false);
        out.insert(out.end(), d.begin(), d.end());
        return out;
    }
};
// The text of a device element, when it encodes back to the same bytes.
std::optional<std::string> render_device(const Target &t, uint32_t id, const Bytes &b) {
    if (b.size() < 32)
        return std::nullopt;
    auto dev = render_desc(b, 16, b.size(), t, false, 0);
    if (!dev || 16 + rd32(b, 16 + 8) != b.size())
        return std::nullopt;
    std::string s = *dev;
    if (s.starts_with("ramdisk="))
        s += "," + guid_label(b, 0);
    else if (!zero(b, 0, 16))
        s += ",options=" + guid_label(b, 0);
    try {
        if (DeviceWriter{t, id}.element(s) == b)
            return s;
    } catch (const std::exception &) {
    }
    return std::nullopt;
}

Json::Value decode(const Store &s, const Target &t, uint32_t id, hive_type type, const Bytes &b) {
    switch (format_of(id)) {
    case string:
        return Store::text(b);
    case object: {
        auto g = Store::text(b);
        auto a = alias_of(g);
        return a.empty() ? Json::Value(g) : Json::Value(a);
    }
    case object_list: {
        Json::Value out(Json::arrayValue);
        for (const auto &g : Store::texts(b)) {
            auto a = alias_of(g);
            out.append(a.empty() ? g : a);
        }
        return out;
    }
    case boolean:
        if (type == hive_t_binary && !b.empty() && b.size() <= 8)
            return std::any_of(b.begin(), b.end(), [](uint8_t x) { return x != 0; });
        break;
    case integer_fmt:
        // Microsoft's template stores some integers short (timeout: one byte).
        if (type == hive_t_binary && !b.empty() && b.size() <= 8) {
            uint64_t v = 0;
            for (int i = int(b.size()) - 1; i >= 0; i--)
                v = v << 8 | b[i];
            if (auto name = bcd_enum_name(id, v))
                return *name;
            if (id == 0x1500001a || id == 0x250000fd)
                return ipv4(v);
            return Json::UInt64(v);
        }
        break;
    case integer_list:
        if (type == hive_t_binary && b.size() % 8 == 0) {
            Json::Value out(Json::arrayValue);
            for (size_t i = 0; i < b.size(); i += 8) {
                uint64_t v = 0;
                for (int k = 7; k >= 0; k--)
                    v = v << 8 | b[i + k];
                out.append(Json::UInt64(v));
            }
            return out;
        }
        break;
    case device:
        if (type == hive_t_binary)
            if (auto text = render_device(t, id, b))
                return *text;
        break;
    }
    (void)s;
    std::string hex = "hex:";
    for (auto c : b) {
        char x[3];
        snprintf(x, sizeof x, "%02x", c);
        hex += x;
    }
    return hex;
}
std::pair<hive_type, Bytes> encode(const Store &s, const Target &t, uint32_t id, const std::string &value) {
    auto v = lower(value);
    if (v.starts_with("hex:")) {
        Bytes b;
        auto hex = v.substr(4);
        if (hex.size() % 2 || hex.find_first_not_of("0123456789abcdef") != std::string::npos)
            throw std::runtime_error("invalid hex BCD value");
        for (size_t i = 0; i < hex.size(); i += 2)
            b.push_back(uint8_t(std::stoul(hex.substr(i, 2), nullptr, 16)));
        return {format_of(id) == string || format_of(id) == object ? hive_t_string
                : format_of(id) == object_list                     ? hive_t_multiple_strings
                                                                   : hive_t_binary,
                b};
    }
    switch (format_of(id)) {
    case string:
        return {hive_t_string, wide(value)};
    case object: {
        std::string guid;
        s.resolve(value, &guid);
        return {hive_t_string, wide(guid)};
    }
    case object_list: {
        Bytes out;
        size_t pos = 0;
        while (pos <= value.size()) {
            auto next = value.find(',', pos);
            std::string guid;
            s.resolve(value.substr(pos, next == std::string::npos ? next : next - pos), &guid);
            auto b = wide(guid);
            out.insert(out.end(), b.begin(), b.end());
            if (next == std::string::npos)
                break;
            pos = next + 1;
        }
        out.resize(out.size() + 2);
        return {hive_t_multiple_strings, out};
    }
    case boolean:
        if (v == "on" || v == "yes" || v == "true" || v == "1")
            return {hive_t_binary, Bytes{1}};
        if (v == "off" || v == "no" || v == "false" || v == "0")
            return {hive_t_binary, Bytes{0}};
        throw std::runtime_error("expected on|off for a boolean BCD element: " + value);
    case integer_fmt: {
        if (auto ev = bcd_enum_value(id, v))
            return {hive_t_binary, integer(*ev)};
        if ((id == 0x1500001a || id == 0x250000fd) && std::count(v.begin(), v.end(), '.') == 3) {
            uint64_t ip = 0;
            size_t pos = 0;
            for (int i = 0; i < 4; i++) {
                auto next = v.find('.', pos);
                auto part = number(v.substr(pos, next == std::string::npos ? next : next - pos));
                if (part > 255)
                    throw std::runtime_error("invalid IPv4 address: " + value);
                ip |= part << (8 * (3 - i));
                pos = next + 1;
            }
            return {hive_t_binary, integer(ip)};
        }
        return {hive_t_binary, integer(number(v))};
    }
    case integer_list: {
        Bytes out;
        size_t pos = 0;
        while (pos <= v.size()) {
            auto next = v.find(',', pos);
            auto b = integer(number(v.substr(pos, next == std::string::npos ? next : next - pos)));
            out.insert(out.end(), b.begin(), b.end());
            if (next == std::string::npos)
                break;
            pos = next + 1;
        }
        return {hive_t_binary, out};
    }
    case device:
        return {hive_t_binary, DeviceWriter{t, id}.element(value)};
    }
    throw std::runtime_error("unsupported BCD element format: " + hex_id(id));
}

Json::Value describe(const Store &s, const Target &t, hive_node_h obj) {
    Json::Value row;
    const auto guid = name_of(s.h(), obj);
    const auto type = type_of(s.h(), obj);
    row["id"] = guid;
    if (auto a = alias_of(guid); !a.empty())
        row["alias"] = a;
    row["type"] = type_name(type);
    row["elements"] = Json::objectValue;
    if (auto els = hivex_node_get_child(s.h(), obj, "Elements")) {
        Names keys{hivex_node_children(s.h(), els)};
        check(keys.ptr, "enumerate elements");
        for (auto k = keys.ptr; *k; k++) {
            auto name = name_of(s.h(), *k);
            if (name.size() != 8 || name.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
                continue;
            uint32_t id = uint32_t(std::stoul(name, nullptr, 16));
            if (auto v = s.element(obj, id))
                row["elements"][element_label(id, type)] = decode(s, t, id, v->first, v->second);
        }
    }
    return row;
}
// Remove `guid` from the boot manager's object lists.
void unlist(Store &s, const std::string &guid) {
    auto mgr = hivex_node_get_child(s.h(), s.objects(), manager);
    if (!mgr)
        return;
    for (uint32_t id : {0x24000001u, 0x24000002u, 0x24000010u}) {
        auto v = s.element(mgr, id);
        if (!v)
            continue;
        Bytes out;
        for (const auto &g : Store::texts(v->second))
            if (lower(g) != lower(guid)) {
                auto b = wide(g);
                out.insert(out.end(), b.begin(), b.end());
            }
        out.resize(out.size() + 2);
        s.set(mgr, id, hive_t_multiple_strings, out);
    }
}
void copy_key_across(hive_h *src_h, hive_node_h src, hive_h *dst_h, hive_node_h dst) {
    std::unique_ptr<hive_value_h, decltype(&free)> values(hivex_node_values(src_h, src), free);
    check(bool(values), "read BCD values");
    std::vector<hive_set_value> set;
    std::vector<std::unique_ptr<char, decltype(&free)>> keep;
    for (auto v = values.get(); *v; v++) {
        hive_type t;
        size_t n;
        keep.emplace_back(hivex_value_key(src_h, *v), free);
        char *key = keep.back().get();
        keep.emplace_back(hivex_value_value(src_h, *v, &t, &n), free);
        check(key && keep.back(), "read BCD value");
        set.push_back({key, t, n, keep.back().get()});
    }
    check(hivex_node_set_values(dst_h, dst, set.size(), set.data(), 0) == 0, "copy BCD values");
    Names kids{hivex_node_children(src_h, src)};
    check(kids.ptr, "read BCD keys");
    for (auto k = kids.ptr; *k; k++)
        copy_key_across(src_h, *k, dst_h, child(dst_h, dst, name_of(src_h, *k).c_str(), true));
}
void copy_key(hive_h *h, hive_node_h src, hive_node_h dst) {
    copy_key_across(h, src, h, dst);
}
std::string new_guid() {
    uint8_t b[16];
    check(getrandom(b, sizeof b, 0) == sizeof b, "random GUID");
    b[6] = uint8_t((b[6] & 0x0f) | 0x40);
    b[8] = uint8_t((b[8] & 0x3f) | 0x80);
    char out[39];
    snprintf(out, sizeof out, "{%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x}", b[0], b[1],
             b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return out;
}
int bcd_usage() {
    std::cerr << "usage: wintool bcd COMMAND TARGET ...   (TARGET: a BCD hive file or a disk image)\n"
                 "  enum TARGET [OBJECT]\n"
                 "  set TARGET OBJECT ELEMENT VALUE\n"
                 "  deletevalue TARGET OBJECT ELEMENT\n"
                 "  copy TARGET OBJECT DESCRIPTION\n"
                 "  delete TARGET OBJECT\n"
                 "  default TARGET OBJECT\n"
                 "  timeout TARGET SECONDS\n"
                 "  displayorder TARGET OBJECT[,OBJECT...] [--addfirst|--addlast|--remove]\n"
                 "  export TARGET NEW_FILE\n"
                 "  import TARGET FILE\n"
                 "  rebuild DISK [DESCRIPTION]\n";
    return 2;
}
} // namespace

int bcd_command(int argc, char **argv) {
    // argv[0] is "bcd".
    if (argc < 3)
        return bcd_usage();
    const std::string cmd = argv[1];
    std::vector<std::string> a(argv + 2, argv + argc);
    if (cmd == "rebuild" && (a.size() == 1 || a.size() == 2)) {
        // Inspect existing BCD (if readable) before rebuilding so we can preserve
        // testsigning, nointegritychecks, and recoverysequence (+ its referenced objects),
        // and report any extra boot entries that will be dropped.
        bool old_readable = false;
        bool old_testsigning = false;
        bool old_nointegritychecks = false;
        Bytes old_raw;
        std::vector<std::string> preserved_rec_guids;
        Json::Value dropped_entries(Json::arrayValue);
        try {
            Target ot{a[0]};
            old_raw = load(ot);
            Store os(old_raw, false);
            old_readable = true;
            auto old_def = os.resolve("{default}");
            std::string old_def_guid = lower(name_of(os.h(), old_def));
            if (auto ts = os.element(old_def, 0x16000049u); ts && !ts->second.empty() && ts->second[0] != 0) {
                old_testsigning = true;
            }
            if (auto ni = os.element(old_def, 0x16000048u); ni && !ni->second.empty() && ni->second[0] != 0) {
                old_nointegritychecks = true;
            }
            if (auto rs = os.element(old_def, 0x14000008u); rs) {
                for (const auto &g : Store::texts(rs->second)) {
                    if (!g.empty()) preserved_rec_guids.push_back(g);
                }
            }
            // Collect extra osloader / boot entries (other than {default} and preserved recoverysequence).
            std::set<std::string> rec_set;
            for (const auto &g : preserved_rec_guids) rec_set.insert(lower(g));
            for (auto obj : os.object_nodes()) {
                const auto g = name_of(os.h(), obj);
                const auto gl = lower(g);
                const uint32_t tp = type_of(os.h(), obj);
                if (tp == 0x10200003u && gl != old_def_guid && !rec_set.count(gl)) {
                    Json::Value item(Json::objectValue);
                    item["id"] = g;
                    if (auto d = os.element(obj, 0x12000004u)) {
                        item["description"] = Store::text(d->second);
                    }
                    dropped_entries.append(std::move(item));
                }
            }
        } catch (...) {
            old_readable = false;
            old_raw.clear();
        }

        Json::Value out = rebuild_esp_bcd(a[0], a.size() == 2 ? a[1] : "Windows");
        // Apply safe rescue boot flags + preserved signing & WinRE recoverysequence on the rebuilt BCD.
        Target rt{a[0]};
        auto rbytes = load(rt);
        Store rs(rbytes, true);
        auto def = rs.resolve("{default}");
        const uint32_t dtype = type_of(rs.h(), def);
        std::vector<std::pair<std::string, std::string>> to_set = {
            {"bootmenupolicy", "standard"},
            {"recoveryenabled", "yes"},
            {"bootstatuspolicy", "ignoreallfailures"},
        };
        if (old_testsigning) to_set.emplace_back("testsigning", "yes");
        if (old_nointegritychecks) to_set.emplace_back("nointegritychecks", "yes");
        for (const auto &[el, val] : to_set) {
            const uint32_t eid = element_id(el, dtype);
            auto [ht, hdata] = encode(rs, rt, eid, val);
            rs.set(def, eid, ht, hdata);
        }

        bool preserved_recovery = false;
        if (old_readable && !old_raw.empty() && !preserved_rec_guids.empty()) {
            try {
                Store os(old_raw, false);
                Bytes seq_multi;
                size_t copied = 0;
                for (const auto &g : preserved_rec_guids) {
                    auto src_obj = hivex_node_get_child(os.h(), os.objects(), g.c_str());
                    if (!src_obj) continue;
                    auto dst_obj = child(rs.h(), rs.objects(), g.c_str(), true);
                    copy_key_across(os.h(), src_obj, rs.h(), dst_obj);
                    auto w = wide(g);
                    seq_multi.insert(seq_multi.end(), w.begin(), w.end());
                    ++copied;
                }
                // Also preserve {ramdiskoptions} if present in old store and not already in new store.
                constexpr const char *kRamdiskGuid = "{ae5534e0-a924-466c-b836-758539a3ee3a}";
                if (auto src_ram = hivex_node_get_child(os.h(), os.objects(), kRamdiskGuid)) {
                    if (!hivex_node_get_child(rs.h(), rs.objects(), kRamdiskGuid)) {
                        copy_key_across(os.h(), src_ram, rs.h(), child(rs.h(), rs.objects(), kRamdiskGuid, true));
                    }
                }
                if (copied > 0) {
                    seq_multi.resize(seq_multi.size() + 2);
                    rs.set(def, 0x14000008u, hive_t_multiple_strings, seq_multi);
                    preserved_recovery = true;
                }
            } catch (...) {
                preserved_recovery = false;
            }
        }

        save(rt, rs.save());
        out["safe_flags_applied"] = true;
        out["test_signing_preserved"] = old_testsigning;
        out["no_integrity_checks_preserved"] = old_nointegritychecks;
        out["test_signing_unknown"] = !old_readable;
        out["recovery_sequence_preserved"] = preserved_recovery;
        out["dropped_entries"] = dropped_entries;
        std::cout << Json::writeString(Json::StreamWriterBuilder{}, out) << '\n';
        return 0;
    }
    Target t{a[0]};
    auto bytes = load(t);
    Json::Value out;
    out["target"] = t.disk ? "disk" : "file";
    auto finish = [&](Store &s) {
        save(t, s.save());
        std::cout << Json::writeString(Json::StreamWriterBuilder{}, out) << '\n';
        return 0;
    };
    if (cmd == "enum" && a.size() <= 2) {
        Store s(bytes, false);
        out["objects"] = Json::arrayValue;
        if (a.size() == 2)
            out["objects"].append(describe(s, t, s.resolve(a[1])));
        else
            for (auto n : s.object_nodes())
                out["objects"].append(describe(s, t, n));
        std::cout << Json::writeString(Json::StreamWriterBuilder{}, out) << '\n';
        return 0;
    }
    if (cmd == "export" && a.size() == 2) {
        Store check_store(bytes, false);
        Fd f{open(a[1].c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600)};
        check(f.fd >= 0, "create exported BCD");
        check(write(f.fd, bytes.data(), bytes.size()) == (ssize_t)bytes.size() && !fsync(f.fd), "write BCD");
        out["exported"] = a[1];
        std::cout << Json::writeString(Json::StreamWriterBuilder{}, out) << '\n';
        return 0;
    }
    if (cmd == "import" && a.size() == 2) {
        Target src{a[1]};
        Bytes incoming;
        try {
            incoming = load(src); // a store, or a disk that has one
            Store s(incoming, false);
            (void)s.resolve("{bootmgr}");
        } catch (const std::exception &e) {
            throw std::runtime_error("not a Windows boot configuration (BCD): " +
                                     a[1].substr(a[1].rfind('/') + 1) + " (" + e.what() + ")");
        }
        save(t, incoming);
        out["imported"] = a[1];
        std::cout << Json::writeString(Json::StreamWriterBuilder{}, out) << '\n';
        return 0;
    }
    Store s(bytes, true);
    if (cmd == "set" && a.size() == 4) {
        std::string guid;
        auto obj = s.resolve(a[1], &guid);
        auto id = element_id(a[2], type_of(s.h(), obj));
        auto [type, value] = encode(s, t, id, a[3]);
        s.set(obj, id, type, value);
        out["object"] = guid;
        out["element"] = element_label(id, type_of(s.h(), obj));
        out["value"] = decode(s, t, id, type, value);
        return finish(s);
    }
    if (cmd == "deletevalue" && a.size() == 3) {
        std::string guid;
        auto obj = s.resolve(a[1], &guid);
        auto id = element_id(a[2], type_of(s.h(), obj));
        if (!s.remove(obj, id))
            throw std::runtime_error("the object has no such element: " + a[2]);
        out["object"] = guid;
        out["deleted"] = element_label(id, type_of(s.h(), obj));
        return finish(s);
    }
    if (cmd == "copy" && a.size() == 3) {
        auto src = s.resolve(a[1]);
        auto guid = new_guid();
        copy_key(s.h(), src, child(s.h(), s.objects(), guid.c_str(), true));
        s.set(s.resolve(guid), 0x12000004, hive_t_string, wide(a[2]));
        out["created"] = guid;
        return finish(s);
    }
    if (cmd == "delete" && a.size() == 2) {
        std::string guid;
        auto obj = s.resolve(a[1], &guid);
        auto type = type_of(s.h(), obj);
        if (type == 0x10100001 || type == 0x10100002)
            throw std::runtime_error("refusing to delete a boot manager");
        auto mgr = hivex_node_get_child(s.h(), s.objects(), manager);
        if (auto def = mgr ? s.element(mgr, 0x23000003) : std::nullopt;
            def && lower(Store::text(def->second)) == lower(guid))
            throw std::runtime_error("refusing to delete the default entry; set another default first");
        unlist(s, guid);
        check(hivex_node_delete_child(s.h(), obj) == 0, "delete BCD object");
        out["deleted"] = guid;
        return finish(s);
    }
    if (cmd == "default" && a.size() == 2) {
        std::string guid;
        auto obj = s.resolve(a[1], &guid);
        if (type_of(s.h(), obj) != 0x10200003)
            throw std::runtime_error("the default must be a Windows OS loader");
        s.set(s.resolve("{bootmgr}"), 0x23000003, hive_t_string, wide(guid));
        out["default"] = guid;
        return finish(s);
    }
    if (cmd == "timeout" && a.size() == 2) {
        s.set(s.resolve("{bootmgr}"), 0x25000004, hive_t_binary, integer(number(a[1])));
        out["timeout"] = Json::UInt64(number(a[1]));
        return finish(s);
    }
    if (cmd == "displayorder" && (a.size() == 2 || a.size() == 3)) {
        auto mgr = s.resolve("{bootmgr}");
        std::vector<std::string> list;
        if (auto v = s.element(mgr, 0x24000001))
            list = Store::texts(v->second);
        std::vector<std::string> given;
        size_t pos = 0;
        while (pos <= a[1].size()) {
            auto next = a[1].find(',', pos);
            std::string guid;
            s.resolve(a[1].substr(pos, next == std::string::npos ? next : next - pos), &guid);
            given.push_back(guid);
            if (next == std::string::npos)
                break;
            pos = next + 1;
        }
        const std::string mode = a.size() == 3 ? a[2] : "";
        auto without = [&](std::vector<std::string> l) {
            std::erase_if(l, [&](const std::string &g) {
                return std::any_of(given.begin(), given.end(), [&](const std::string &x) { return lower(x) == lower(g); });
            });
            return l;
        };
        if (mode.empty())
            list = given;
        else if (mode == "--addfirst") {
            auto rest = without(list);
            list = given;
            list.insert(list.end(), rest.begin(), rest.end());
        } else if (mode == "--addlast") {
            list = without(list);
            list.insert(list.end(), given.begin(), given.end());
        } else if (mode == "--remove")
            list = without(list);
        else
            return bcd_usage();
        Bytes b;
        for (const auto &g : list) {
            auto w = wide(g);
            b.insert(b.end(), w.begin(), w.end());
        }
        b.resize(b.size() + 2);
        s.set(mgr, 0x24000001, hive_t_multiple_strings, b);
        out["displayorder"] = Json::arrayValue;
        for (const auto &g : list)
            out["displayorder"].append(g);
        return finish(s);
    }
    return bcd_usage();
}
Bytes make_bcd(const Bytes &source, const Layout &l, const std::string &description) {
    auto hive = open_h_mem(source, true);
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
            // The x64 template also holds the BIOS pair (\system32\winload.exe);
            // the disk boots through UEFI, so only the winload.efi loader applies.
            // BCD-Template keeps the application path as 42000002 (12000002 once deployed).
            auto path = hivex_node_get_child(h, elements, "12000002");
            if (!path)
                path = hivex_node_get_child(h, elements, "42000002");
            if (path) {
                auto value = hivex_node_get_value(h, path, "Element");
                hive_type t;
                size_t len;
                std::unique_ptr<char, decltype(&free)> bytes(hivex_value_value(h, value, &t, &len), free);
                if (!bytes || t != hive_t_string || len % 2)
                    throw std::runtime_error("invalid OS loader path");
                std::string ascii;
                for (size_t i = 0; i + 1 < len && (bytes.get()[i] || bytes.get()[i + 1]); i += 2)
                    ascii += bytes.get()[i + 1] ? char(0x7f) : char(std::tolower((unsigned char)bytes.get()[i]));
                if (ascii.size() >= 4 && ascii.ends_with(".exe"))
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
    return commit_mem(h);
}
Json::Value verify_bcd(const Bytes &data, const Layout &l) {
    auto hive = open_h_mem(data, false);
    auto *h = hive.get();
    // Boot Manager loads Windows from a store without System and
    // TreatAsSystem, but Sysprep's specialize pass opens the system store and
    // refuses one without them ("File is not system store", 0xC0000098), so
    // first boot fails with "Windows could not complete the installation".
    // KeyName is not checked: it is the key the store was last loaded under
    // (BCD00000001 when Setup edits the target's store from WinPE).
    auto meta = child(h, hivex_root(h), "Description");
    for (const char *flag : {"System", "TreatAsSystem"}) {
        auto v = hivex_node_get_value(h, meta, flag);
        hive_type type;
        size_t size;
        if (!v || hivex_value_type(h, v, &type, &size) || type != hive_t_dword || size != 4 ||
            hivex_value_dword(h, v) != 1)
            throw std::runtime_error(std::string("BCD store is not marked as the system store (Description ") +
                                     flag + " is not 1): Sysprep specialize refuses it");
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
    // Paths on NTFS are case-insensitive: bcdboot writes \Windows\system32\winload.efi.
    auto same_path = [](Bytes a, Bytes b) {
        auto fold = [](Bytes &x) {
            for (size_t i = 0; i + 1 < x.size(); i += 2)
                if (!x[i + 1] && x[i] >= 'A' && x[i] <= 'Z')
                    x[i] += 'a' - 'A';
        };
        fold(a);
        fold(b);
        return a == b;
    };
    if (type_of(h, loader) != 0x10200003 ||
        value(loader, "11000001", hive_t_binary) != dev(l, l.os_id) ||
        value(loader, "21000001", hive_t_binary) != dev(l, l.os_id) ||
        value(mgr, "11000001", hive_t_binary) != dev(l, l.esp_id) ||
        !same_path(value(loader, "12000002", hive_t_string), wide("\\Windows\\System32\\winload.efi")))
        throw std::runtime_error("BCD boot devices or loader path do not match the disk");
    Json::Value result;
    result["default_loader"] = id;
    result["loader_description"] = label.get();
    result["system_store"] = true;
    result["partition_references"] = "match";
    return result;
}

#include "csi_paths.hpp"
#include "hive_edit.hpp"
#include <algorithm>
#include <stdexcept>
namespace {
using S = std::string;
S fold(S s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}
void need(bool v, const S &why) {
    if (!v)
        throw std::runtime_error(why);
}
enum class ArchView { native, x86_wow, arm_wow };
ArchView arch_view(const S &arch) {
    // wow64_ components (e.g. the x86 .NET ClickOnce shim) live in the x86 view.
    if (arch == "x86" || arch == "arm64.x86" || arch == "wow64")
        return ArchView::x86_wow;
    // Pre-24H2 ARM64 Windows images also host 32-bit ARM components in SysArm32.
    if (arch == "arm64.arm" || arch == "arm")
        return ArchView::arm_wow;
    // An msil (managed, architecture-neutral) component resolves in the native view.
    need(arch == "arm64" || arch == "amd64" || arch == "neutral" || arch == "msil",
         "unsupported CSI architecture: " + arch);
    return ArchView::native;
}
void validate(const S &path) {
    need(!path.empty() && path[0] == '/' && path.size() <= 2048, "invalid guest path");
    for (size_t pos = 1; pos < path.size();) {
        auto end = path.find('/', pos);
        auto part = path.substr(pos, end - pos);
        // The one '$' name an inbox component owns: Explorer's
        // $(runtime.bootDrive)\$Recycle.Bin.
        if (pos == 1 && fold(part) == "$recycle.bin")
            part = "Recycle.Bin";
        need(!part.empty() && part != "." && part != ".." && part.size() <= 255 &&
                 !part.ends_with(' ') && !part.ends_with('.') &&
                 part.find_first_of(":$\\*?\"<>|") == S::npos &&
                 std::none_of(part.begin(), part.end(), [](unsigned char c) { return c < 32; }),
             "invalid CSI path segment: " + path);
        if (end == S::npos)
            break;
        pos = end + 1;
    }
}
bool below(const S &p, const S &root) {
    return p == root || (p.size() > root.size() && p.starts_with(root) && p[root.size()] == '/');
}
} // namespace
CsiPaths CsiPaths::canonical() {
    CsiPaths out;
    out.drive = "C:";
    out.native = {{"runtime.windows", "/Windows"},
                  {"runtime.systemroot", "/Windows"},
                  {"runtime.system", "/Windows/System"},
                  {"runtime.system32", "/Windows/System32"},
                  // Named by native components too (IE-HTMLApplication 2454: mshta.exe in SysWOW64).
                  {"runtime.syswow64", "/Windows/SysWOW64"},
                  {"runtime.wbem", "/Windows/System32/wbem"},
                  {"runtime.drivers", "/Windows/System32/drivers"},
                  {"runtime.inf", "/Windows/INF"},
                  {"runtime.fonts", "/Windows/Fonts"},
                  {"runtime.help", "/Windows/Help"},
                  {"runtime.apppatch", "/Windows/apppatch"},
                  {"runtime.programfiles", "/Program Files"},
                  {"runtime.programfilesx86", "/Program Files (x86)"},
                  {"runtime.commonfiles", "/Program Files/Common Files"},
                  {"runtime.commonfilesx86", "/Program Files (x86)/Common Files"},
                  {"runtime.programdata", "/ProgramData"},
                  {"runtime.startmenu", "/ProgramData/Microsoft/Windows/Start Menu"},
                  {"runtime.startup", "/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp"},
                  {"runtime.documentssettings", "/Users"},
                  {"runtime.public", "/Users/Public"},
                  {"runtime.userprofile", "/Users/Default"}};
    out.wow = out.native;
    out.wow["runtime.system32"] = "/Windows/SysWOW64";
    out.wow["runtime.wbem"] = "/Windows/SysWOW64/wbem";
    out.wow["runtime.programfiles"] = "/Program Files (x86)";
    out.wow["runtime.commonfiles"] = "/Program Files (x86)/Common Files";
    // The WOW drivers directory holds x86 driver resources (the reference 1742
    // image: SysWOW64\drivers\en-US\ndiscap.sys.mui, SysWOW64\drivers\afunix.sys).
    out.wow["runtime.drivers"] = "/Windows/SysWOW64/drivers";
    out.arm_wow = out.native;
    out.arm_wow["runtime.system32"] = "/Windows/SysArm32";
    out.arm_wow["runtime.wbem"] = "/Windows/SysArm32/wbem";
    out.arm_wow["runtime.drivers"] = "/Windows/SysArm32/drivers";
    out.arm_wow["runtime.programfiles"] = "/Program Files (Arm)";
    out.arm_wow["runtime.commonfiles"] = "/Program Files (Arm)/Common Files";
    return out;
}
CsiPaths CsiPaths::installed(const HiveEdit &h) {
    CsiPaths out = canonical();
    const S cv = "Microsoft\\Windows\\CurrentVersion",
            profile = "Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
    auto value = [&](const S &key, const S &n) {
        auto v = h.read(key, n);
        return v ? reg_text(*v) : S{};
    };
    auto root = value("Microsoft\\Windows NT\\CurrentVersion", "SystemRoot");
    need(root.size() == 10 &&
             ((root[0] >= 'a' && root[0] <= 'z') || (root[0] >= 'A' && root[0] <= 'Z')) &&
             fold(root.substr(1)) == ":\\windows",
         "unsupported Windows installation root");
    out.drive = root.substr(0, 2);
    std::map<S, S> vars{{"%systemdrive%", out.drive}, {"%systemroot%", root}, {"%windir%", root}};
    auto guest = [&](S path) -> S {
        size_t pos = 0;
        while ((pos = path.find('%', pos)) != S::npos) {
            auto end = path.find('%', pos + 1);
            if (end == S::npos)
                return {};
            auto i = vars.find(fold(path.substr(pos, end - pos + 1)));
            if (i == vars.end())
                return {};
            path.replace(pos, end - pos + 1, i->second);
            pos += i->second.size();
        }
        if (path.size() < 4 || fold(path.substr(0, 2)) != fold(out.drive) || path[2] != '\\')
            return {};
        path = path.substr(2);
        std::replace(path.begin(), path.end(), '\\', '/');
        while (path.size() > 1 && path.back() == '/')
            path.pop_back();
        validate(path);
        return path.size() > 1 ? path : S{};
    };
    auto record = [&](auto &view, const S &macro, const S &val) {
        auto path = guest(val);
        if (path.empty())
            view.erase(macro);
        else
            view[macro] = std::move(path);
    };
    for (auto [label, native, x86, arm] :
         {std::tuple{"runtime.programfiles", "ProgramFilesDir", "ProgramFilesDir (x86)", "ProgramFilesDir (Arm)"},
          std::tuple{"runtime.commonfiles", "CommonFilesDir", "CommonFilesDir (x86)", "CommonFilesDir (Arm)"}}) {
        record(out.native, label, value(cv, native));
        record(out.wow, label, value(cv, x86));
        if (auto v = value(cv, arm); !v.empty())
            record(out.arm_wow, label, v);
    }
    // The explicit x86 locations are the same in every view.
    for (auto *view : {&out.native, &out.wow, &out.arm_wow}) {
        record(*view, "runtime.programfilesx86", value(cv, "ProgramFilesDir (x86)"));
        record(*view, "runtime.commonfilesx86", value(cv, "CommonFilesDir (x86)"));
    }
    auto add_var = [&](const S &k, const S &v) {
        auto g = guest(v);
        if (!g.empty()) {
            std::replace(g.begin(), g.end(), '/', '\\');
            vars[k] = out.drive + g;
        }
    };
    auto pd = value(profile, "ProgramData");
    add_var("%programdata%", pd);
    add_var("%allusersprofile%", pd);
    add_var("%profilesdirectory%", value(profile, "ProfilesDirectory"));
    auto menu = value(cv + "\\Explorer\\User Shell Folders", "Common Start Menu");
    if (menu.empty())
        menu = value(cv + "\\Explorer\\Shell Folders", "Common Start Menu");
    auto startup = value(cv + "\\Explorer\\User Shell Folders", "Common Startup");
    if (startup.empty())
        startup = value(cv + "\\Explorer\\Shell Folders", "Common Startup");
    for (auto *view : {&out.native, &out.wow, &out.arm_wow}) {
        record(*view, "runtime.startup", startup);
        record(*view, "runtime.programdata", pd);
        record(*view, "runtime.userprofile", value(profile, "Default"));
        record(*view, "runtime.documentssettings", value(profile, "ProfilesDirectory"));
        record(*view, "runtime.public", value(profile, "Public"));
        record(*view, "runtime.startmenu", menu);
    }
    return out;
}
bool CsiPaths::permits(const S &path) const {
    validate(path);
    for (const auto *view : {&native, &wow, &arm_wow})
        for (const auto &[_, root] : *view)
            if (below(fold(path), fold(root)))
                return true;
    return false;
}
S CsiPaths::destination(const S &raw, const S &arch) const {
    auto path = raw;
    std::replace(path.begin(), path.end(), '\\', '/');
    auto end = path.find(')');
    need(path.starts_with("$(") && end != S::npos && (end + 1 == path.size() || path[end + 1] == '/'),
         "unsupported component macro: " + raw);
    const auto view = arch_view(arch);
    const auto &roots = view == ArchView::arm_wow ? arm_wow : (view == ArchView::x86_wow ? wow : native);
    auto macro = fold(path.substr(2, end - 2));
    S root;
    if (macro != "runtime.bootdrive") {
        auto found = roots.find(macro);
        need(found != roots.end(), "unsupported or unconfigured CSI path: " + raw);
        root = found->second;
        if (macro == "runtime.drivers")
            need(arch == "arm64" || arch == "amd64" || view != ArchView::native,
                 "unsupported driver architecture");
    }
    auto dest = root + path.substr(end + 1);
    if (dest.ends_with('/'))
        dest.pop_back();
    validate(dest);
    // Top-level system-drive directories that inbox components own.
    const bool boot_root = macro == "runtime.bootdrive" &&
                           (below(fold(dest), fold(S("/PerfLogs"))) || fold(dest) == "/$recycle.bin" ||
                            // The empty inetpub folder the 2025 updates create (IIS servercommon).
                            below(fold(dest), fold(S("/inetpub"))) ||
                            // WinRE's Recovery folder (package06 9457; the same, with the same
                            // descriptor, in the base and the DISM reference).
                            below(fold(dest), fold(S("/Recovery"))));
    need(boot_root || permits(dest), "destination outside configured Windows roots: " + raw);
    return dest;
}
std::map<S, S> CsiPaths::registry_macros(const S &arch) const {
    const auto view = arch_view(arch);
    auto result = view == ArchView::arm_wow ? arm_wow : (view == ArchView::x86_wow ? wow : native);
    for (auto &[_, path] : result) {
        std::replace(path.begin(), path.end(), '/', '\\');
        path = drive + path;
    }
    result["runtime.bootdrive"] = drive;
    return result;
}

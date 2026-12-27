// DISM /Add-ProvisionedAppxPackage for an offline image:
//  - of a bundle, the application package for the image architecture and the
//    resource packages for its display languages and the usual scales are
//    expanded to Program Files\WindowsApps\<full name> (every part but
//    [Content_Types].xml), and the bundle's own footprint (AppxBlockMap.xml,
//    AppxSignature.p7x, AppxMetadata\AppxBundleManifest.xml) to
//    WindowsApps\<Name_BundleVersion_neutral_~_PublisherId>;
//  - a framework given with the app is expanded the same way, unless the image
//    has that framework in the same or a higher version;
//  - AppxAllUserStore: Deprovisioned\<family> goes; Applications\<bundle, or
//    the single package> (manifest Path, RequiresAllUserStoreRefresh=1) and
//    Staged\<family>\<each package> (Path). Applications and the bundle and
//    application packages under Staged get one subkey per dependency naming its
//    manifest: the frameworks given, in the highest version the image has;
//  - ProgramData\Microsoft\Windows\AppxProvisioning.xml, first copied from
//    System32, lists at the end of <Provisioned> the bundle, the application
//    package, the resource packages and the new frameworks; the license is
//    copied verbatim to ClipSVC\Install\Apps\<lowercase family>.xml.
// Payload parts are checked against the package's AppxBlockMap.xml and the
// bundle manifest against the bundle's; the AppxSignature.p7x itself is copied
// unverified (the caller checks packages from Microsoft by their SHA-256).
#include "appx_provision.hpp"
#include "appx_package.hpp"
#include "file_security.hpp"
#include "hive_edit.hpp"
#include "uup_apps.hpp"
#include "zip.hpp"
#include <libxml/parser.h>
#include <algorithm>
#include <array>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>

namespace {
using S = std::string;
using B = std::vector<uint8_t>;
using J = Json::Value;
using Version = std::array<uint64_t, 4>;
const S apps_dir = "/Program Files/WindowsApps/", apps_path = "%SYSTEMDRIVE%\\Program Files\\WindowsApps\\";
const S store = "Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore";
void require(bool ok, const S &message) {
    if (!ok)
        throw std::runtime_error(message);
}
S lower(S s) {
    for (char &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}
// The first element named `local` (any namespace) below `n` in document order.
xmlNodePtr element(xmlNodePtr n, const char *local) {
    for (auto c = n ? xmlFirstElementChild(n) : nullptr; c; c = xmlNextElementSibling(c)) {
        if (xmlStrEqual(c->name, BAD_CAST local))
            return c;
        if (auto d = element(c, local))
            return d;
    }
    return nullptr;
}
S prop(xmlNodePtr n, const char *name) {
    auto v = n ? xmlGetProp(n, BAD_CAST name) : nullptr;
    S s = v ? reinterpret_cast<const char *>(v) : "";
    xmlFree(v);
    return s;
}
bool flag(xmlNodePtr n) {
    auto v = n ? xmlNodeGetContent(n) : nullptr;
    const S s = v ? lower(reinterpret_cast<const char *>(v)) : "";
    xmlFree(v);
    return s == "true" || s == "1";
}
using XmlDoc = std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)>;
XmlDoc parse(std::span<const uint8_t> bytes, const S &what) {
    XmlDoc doc(xmlReadMemory(reinterpret_cast<const char *>(bytes.data()), int(bytes.size()), nullptr, nullptr,
                             XML_PARSE_NONET | XML_PARSE_NOBLANKS | XML_PARSE_NOWARNING | XML_PARSE_NOERROR),
               xmlFreeDoc);
    require(doc && xmlDocGetRootElement(doc.get()), "unreadable " + what);
    return doc;
}
Version version(const S &v) {
    Version out{};
    size_t at = 0;
    for (int i = 0; i < 4; ++i) {
        const auto end = v.find('.', at);
        const S part = v.substr(at, end == S::npos ? S::npos : end - at);
        require(!part.empty() && part.size() <= 5 && part.find_first_not_of("0123456789") == S::npos &&
                    std::stoul(part) <= 65535 && (i == 3) == (end == S::npos),
                "invalid package version: " + v);
        out[i] = std::stoul(part);
        at = end + 1;
    }
    return out;
}
// A file or folder name wintool writes below WindowsApps (printable ASCII).
bool leaf(const S &s) {
    return !s.empty() && s.size() <= 255 && s != "." && s != ".." && s.find_first_of("\\/:*?\"<>|") == S::npos &&
           std::all_of(s.begin(), s.end(), [](unsigned char c) { return c >= 32 && c < 127; });
}
// The fields of Name_Version_Architecture_ResourceId_PublisherId.
std::vector<S> fields(const S &full) {
    std::vector<S> out;
    for (size_t at = 0;;) {
        auto j = full.find('_', at);
        out.push_back(full.substr(at, j == S::npos ? S::npos : j - at));
        if (j == S::npos)
            return out;
        at = j + 1;
    }
}
S full_name(const S &name, const S &ver, const S &arch, const S &resource, const S &publisher) {
    (void)version(ver);
    const S full = name + "_" + ver + "_" + (arch.empty() ? "neutral" : lower(arch)) + "_" + resource + "_" + publisher;
    require(leaf(full) && name.find('_') == S::npos && !name.empty() && resource.find('_') == S::npos,
            "invalid package identity " + full);
    return full;
}
S family_of(const S &full) {
    const auto f = fields(full);
    return f.front() + "_" + f.back();
}
B part(const ZipArchive &zip, const S &name, const S &what) {
    auto e = zip.find(name);
    require(e != nullptr, what + " has no " + name);
    return zip.read(*e);
}
S control_set(const HiveEdit &system) {
    const auto v = system.read("Select", "Current");
    require(v && v->type == 4 && v->bytes.size() == 4 && v->bytes[0] && !v->bytes[1] && !v->bytes[2] && !v->bytes[3],
            "SYSTEM hive has no current control set");
    const S n = std::to_string(v->bytes[0]);
    return "ControlSet" + S(3 - n.size(), '0') + n;
}
S backslashes(S s) {
    std::replace(s.begin(), s.end(), '/', '\\');
    return s;
}

// A package whose parts were all checked against its block map.
struct Package {
    B own; // the bytes, when a bundle held them compressed
    std::optional<ZipArchive> zip;
    S full, arch, resource;
    Version ver{};
    bool framework = false;
    struct Need {
        S name, publisher, text;
        Version min;
    };
    std::vector<Need> needs;
    std::vector<std::pair<S, const ZipEntry *>> files; // path below the package folder ('/')
    std::set<S> dirs;                                  // parents before children

    // Without `contents` only the manifest is read: enough to name a framework.
    Package(std::span<const uint8_t> bytes, B &&copy, const S &what, bool contents = true) : own(std::move(copy)) {
        zip.emplace(own.empty() ? bytes : std::span<const uint8_t>(own));
        auto doc = parse(part(*zip, "AppxManifest.xml", what), what + " AppxManifest.xml");
        const auto root = xmlDocGetRootElement(doc.get()), id = element(root, "Identity");
        require(xmlStrEqual(root->name, BAD_CAST "Package") && id, what + " is not an AppX package");
        resource = prop(id, "ResourceId");
        arch = prop(id, "ProcessorArchitecture").empty() ? "neutral" : lower(prop(id, "ProcessorArchitecture"));
        full = full_name(prop(id, "Name"), prop(id, "Version"), arch, resource, appx_publisher_id(prop(id, "Publisher")));
        ver = version(prop(id, "Version"));
        framework = flag(element(element(root, "Properties"), "Framework"));
        if (auto deps = element(root, "Dependencies"))
            for (auto d = xmlFirstElementChild(deps); d; d = xmlNextElementSibling(d))
                if (xmlStrEqual(d->name, BAD_CAST "PackageDependency"))
                    needs.push_back({prop(d, "Name"), appx_publisher_id(prop(d, "Publisher")), prop(d, "MinVersion"),
                                     version(prop(d, "MinVersion"))});
        if (!contents)
            return;
        const auto map = appx_block_map(part(*zip, "AppxBlockMap.xml", what));
        const std::set<S> footprint{"AppxBlockMap.xml", "AppxSignature.p7x", "AppxMetadata/CodeIntegrity.cat"};
        std::set<S> seen;
        size_t mapped = 0;
        for (const auto &e : zip->entries()) {
            if (e.name == "[Content_Types].xml" || e.name.ends_with("/"))
                continue;
            const S path = opc_part_path(e.name);
            require(seen.insert(lower(path)).second, "duplicate part " + path);
            for (size_t at = 0;;) {
                const auto j = path.find('/', at);
                require(leaf(path.substr(at, j == S::npos ? S::npos : j - at)),
                        "unsupported part name in " + what + ": " + path);
                if (j == S::npos)
                    break;
                dirs.insert(path.substr(0, j));
                at = j + 1;
            }
            if (auto m = map.find(backslashes(path)); m != map.end()) {
                require(appx_blocks_match(m->second, zip->read(e)), path + " of " + what + " does not match its block map");
                ++mapped;
            } else
                require(footprint.count(path), path + " is not in the block map of " + what);
            files.emplace_back(path, &e);
        }
        require(mapped == map.size(), "block map of " + what + " names parts the package lacks");
    }
};
struct Bundle {
    ZipArchive zip;
    S full, name, publisher;
    std::map<S, B> footprint;
    struct Entry {
        S file, full, arch, resource;
        bool stub = false;
    };
    std::vector<Entry> entries;

    explicit Bundle(std::span<const uint8_t> bytes) : zip(bytes) {
        const auto manifest = part(zip, "AppxMetadata/AppxBundleManifest.xml", "bundle");
        const auto map = appx_block_map(part(zip, "AppxBlockMap.xml", "bundle"));
        auto listed = map.find("AppxMetadata\\AppxBundleManifest.xml");
        require(listed == map.end() || appx_blocks_match(listed->second, manifest),
                "AppxBundleManifest.xml does not match the bundle block map");
        auto doc = parse(manifest, "AppxBundleManifest.xml");
        const auto root = xmlDocGetRootElement(doc.get()), id = element(root, "Identity");
        require(xmlStrEqual(root->name, BAD_CAST "Bundle") && id, "not an AppX bundle manifest");
        name = prop(id, "Name");
        publisher = appx_publisher_id(prop(id, "Publisher"));
        full = full_name(name, prop(id, "Version"), "", "~", publisher);
        std::set<S> inside;
        const auto packages = element(root, "Packages");
        require(packages != nullptr, "bundle manifest lists no packages");
        for (auto p = xmlFirstElementChild(packages); p; p = xmlNextElementSibling(p)) {
            if (!xmlStrEqual(p->name, BAD_CAST "Package"))
                continue;
            const S type = prop(p, "Type");
            require(type == "application" || type == "resource", "unknown package type " + type + " in bundle");
            Entry e;
            e.file = prop(p, "FileName");
            e.arch = prop(p, "Architecture").empty() ? "neutral" : lower(prop(p, "Architecture"));
            e.resource = prop(p, "ResourceId");
            e.stub = lower(prop(p, "IsStub")) == "true";
            e.full = full_name(name, prop(p, "Version"), e.arch, e.resource, publisher);
            require((type == "resource") == !e.resource.empty(), "unexpected resource package " + e.full);
            inside.insert(lower(backslashes(e.file)));
            if (const ZipEntry *held = find(e.file)) {
                // The Terminal kit's bundle map lists only AppxBundleManifest.xml; a
                // package it does list must match.
                auto m = map.find(backslashes(e.file));
                require(m == map.end() || (held->method == 0 ? appx_blocks_match(m->second, zip.stored(*held))
                                                             : appx_blocks_match(m->second, zip.read(*held))),
                        e.file + " does not match the bundle block map");
            }
            entries.push_back(std::move(e));
        }
        for (const auto &e : zip.entries()) {
            const S path = opc_part_path(e.name);
            if (e.name == "[Content_Types].xml" || e.name.ends_with("/") || inside.count(lower(backslashes(path))))
                continue;
            require(path == "AppxBlockMap.xml" || path == "AppxSignature.p7x" ||
                        path == "AppxMetadata/AppxBundleManifest.xml",
                    "unexpected bundle part " + path);
            footprint[path] = zip.read(e);
        }
        require(footprint.size() == 3, "bundle lacks its footprint files");
    }
    const ZipEntry *find(const S &file) const {
        for (const auto &e : zip.entries())
            if (lower(backslashes(opc_part_path(e.name))) == lower(backslashes(file)))
                return &e;
        return nullptr;
    }
    // The application package first, then the resource packages in manifest order.
    std::vector<const Entry *> choose(const S &arch, const std::set<S> &languages, bool prefer_stub) const {
        const bool stub = prefer_stub && std::any_of(entries.begin(), entries.end(), [&](const Entry &e) {
                              return e.stub && e.resource.empty() && (e.arch == arch || e.arch == "neutral");
                          });
        std::vector<const Entry *> native, neutral, resources;
        std::set<unsigned> scales;
        for (const auto &e : entries) {
            if (e.stub != stub)
                continue;
            if (!e.resource.empty()) {
                resources.push_back(&e);
                if (auto s = scale(e))
                    scales.insert(s);
            } else if (e.arch == arch)
                native.push_back(&e);
            else if (e.arch == "neutral")
                neutral.push_back(&e);
        }
        auto out = native.empty() ? neutral : native;
        require(out.size() == 1, name + " has " + std::to_string(out.size()) + " packages for " + arch);
        const auto wanted = uup_scales(scales);
        for (const auto *e : resources) {
            const S id = lower(e->resource), language = "split.language-";
            if (auto s = scale(*e) ? wanted.count(scale(*e)) != 0
                                   : id.starts_with(language) &&
                                         std::any_of(languages.begin(), languages.end(), [&](const S &l) {
                                             return uup_language_applies(id.substr(language.size()), l);
                                         }))
                out.push_back(e);
        }
        return out;
    }

  private:
    static unsigned scale(const Entry &e) {
        const S id = lower(e.resource), prefix = "split.scale-";
        if (!id.starts_with(prefix))
            return 0;
        const S n = id.substr(prefix.size());
        require(!n.empty() && n.size() <= 4 && n.find_first_not_of("0123456789") == S::npos && std::stoul(n),
                "invalid scale package " + e.full);
        return unsigned(std::stoul(n));
    }
};
} // namespace

struct AppxProvisioner::Impl {
    static constexpr const char *provisioning = "/ProgramData/Microsoft/Windows/AppxProvisioning.xml";
    static constexpr const char *licenses = "/ProgramData/Microsoft/Windows/ClipSVC/Install/Apps";
    ServicingDisk &image;
    B hive_before, xml_before;
    HiveEdit software;
    bool xml_exists = false, changed = false;
    S arch, xml;
    std::set<S> languages;
    std::map<S, std::pair<Version, S>> known; // packages on the image: lowercase full name -> version, full name

    explicit Impl(ServicingDisk &disk) : image(disk), hive_before(disk.hive("SOFTWARE")), software(hive_before) {
        {
            HiveEdit system(image.hive("SYSTEM"));
            const S control = control_set(system) + "\\Control";
            auto v = system.read(control + "\\Session Manager\\Environment", "PROCESSOR_ARCHITECTURE");
            require(v && (v->type == 1 || v->type == 2), "image has no PROCESSOR_ARCHITECTURE");
            const S p = lower(reg_text(*v));
            arch = p == "amd64" ? "x64" : p;
            require(arch == "x64" || arch == "arm64" || arch == "x86", "unsupported image architecture " + p);
            for (const auto &l : system.children(control + "\\MUI\\UILanguages"))
                languages.insert(lower(l));
        }
        // Every package an app or framework registration names, with its folder.
        auto note = [&](const S &full) {
            const auto f = fields(full);
            if (f.size() == 5 && f[3].empty() && !known.count(lower(full)) && image.has_directory(apps_dir + full))
                known[lower(full)] = {version(f[1]), full};
        };
        for (const S sub : {"\\Applications", "\\Staged"})
            for (const auto &k : keys(store + sub))
                for (const auto &p : keys(store + sub + "\\" + k)) {
                    note(p);
                    if (sub == "\\Staged")
                        for (const auto &d : keys(store + sub + "\\" + k + "\\" + p))
                            note(d);
                }
        xml_before = image.appx_file(provisioning, 16U << 20, &xml_exists);
        const auto start = xml_exists ? xml_before : image.read("/Windows/System32/AppxProvisioning.xml", 16U << 20);
        xml.assign(start.begin(), start.end());
        if (xml.find("</Provisioned>") == S::npos) {
            const auto end = xml.rfind("</AppxProvisionList>");
            require(end != S::npos, "AppxProvisioning.xml has no <AppxProvisionList>");
            xml.insert(end, "<Provisioned></Provisioned>");
        }
    }
    std::vector<S> keys(const S &path) const {
        return software.has_key(path) ? software.children(path) : std::vector<S>{};
    }
    void list(const S &full, const S &attributes) {
        const auto at = xml.rfind("</Provisioned>");
        xml.insert(at, "<Package FullName=\"" + full + "\"" + attributes + "/>");
    }
    void set_path(const S &key, const S &path) {
        software.ensure(key);
        software.set(key, "Path", HiveValue{1, reg_utf16(path)});
    }
    void register_package(const S &key, const S &path, const std::vector<S> &dependencies) {
        set_path(key, path);
        for (const auto &d : dependencies)
            set_path(key + "\\" + d, apps_path + d + "\\AppxManifest.xml");
    }
    // The newest framework on the image or among `given` for a dependency.
    const S *framework(const S &name, const S &publisher, const Version &min, const S &for_arch) const {
        const std::pair<Version, S> *best = nullptr;
        for (const auto &[_, v] : known) {
            const auto f = fields(v.second);
            if (lower(f[0]) == lower(name) && f[4] == publisher &&
                (lower(f[2]) == for_arch || lower(f[2]) == "neutral") && v.first >= min && (!best || v.first > best->first))
                best = &v;
        }
        return best ? &best->second : nullptr;
    }
    uint64_t write(const Package &p) {
        const S root = apps_dir + p.full, family = family_of(p.full);
        using L = AppxLevel;
        image.appx_directory(root, appx_security(family, p.framework, L::package));
        const auto dir = appx_security(family, p.framework, L::directory), file = appx_security(family, p.framework, L::file);
        for (const auto &d : p.dirs)
            image.appx_directory(root + "/" + d, dir);
        uint64_t bytes = 0;
        for (const auto &[path, entry] : p.files) {
            const auto data = p.zip->read(*entry);
            const auto slash = path.rfind('/');
            image.store_file(slash == S::npos ? root : root + "/" + path.substr(0, slash),
                             slash == S::npos ? path : path.substr(slash + 1), data, file);
            bytes += data.size();
        }
        return bytes;
    }
    J add(const AppxSource &source);
};

J AppxProvisioner::Impl::add(const AppxSource &source) {
    // Read and check everything before the first write.
    std::optional<Bundle> bundle;
    std::vector<std::unique_ptr<Package>> packages, frameworks;
    if (ZipArchive(source.package).find("AppxMetadata/AppxBundleManifest.xml")) {
        bundle.emplace(source.package);
        for (const auto *e : bundle->choose(arch, languages, source.prefer_stub)) {
            B copy;
            std::span<const uint8_t> bytes;
            if (const auto *held = bundle->find(e->file)) {
                if (held->method == 0)
                    bytes = bundle->zip.stored(*held);
                else
                    copy = bundle->zip.read(*held);
            } else if (source.beside)
                bytes = source.beside(e->file, e->full);
            require(!bytes.empty() || !copy.empty(), "bundle lacks its package " + e->file);
            packages.push_back(std::make_unique<Package>(bytes, std::move(copy), e->file));
            require(lower(packages.back()->full) == lower(e->full), e->file + " is not the bundle's " + e->full);
        }
    } else {
        packages.push_back(std::make_unique<Package>(source.package, B{}, "package"));
        const auto &p = *packages.back();
        require(p.resource.empty() && (p.arch == arch || p.arch == "neutral"), p.full + " is not an app for " + arch);
    }
    const Package &main = *packages.front();
    require(!main.framework, main.full + " is a framework, not an app");
    const S family = family_of(main.full), &top = bundle ? bundle->full : main.full;
    for (const S sub : {"\\Applications", "\\Staged"})
        for (const auto &k : keys(store + sub)) {
            const auto f = fields(k);
            require(lower(k) != lower(family) && (f.size() != 5 || lower(family_of(k)) != lower(family)),
                    "package family " + family + " is already provisioned (" + k + ")");
        }
    for (const auto &p : packages)
        require(!image.has_directory(apps_dir + p->full), "WindowsApps\\" + p->full + " already exists");
    require(!bundle || !image.has_directory(apps_dir + bundle->full), "WindowsApps\\" + top + " already exists");
    if (!source.license.empty())
        (void)parse(source.license, "license of " + family);

    // Frameworks the image does not have yet; those of another architecture are not for it.
    const S wanted = main.arch == "neutral" ? arch : main.arch;
    std::vector<S> dependencies;
    auto depend = [&](const S &name, const S &publisher, const Version &min, const S &text) {
        const S *f = framework(name, publisher, min, wanted);
        require(f != nullptr, family + " needs " + name + " " + text + ", which is neither given nor in the image");
        if (std::find(dependencies.begin(), dependencies.end(), *f) == dependencies.end())
            dependencies.push_back(*f);
    };
    for (const auto &bytes : source.frameworks) {
        const Package f(bytes, B{}, "framework", false);
        require(f.framework, f.full + " is not a framework");
        if (f.arch != wanted && f.arch != "neutral")
            continue;
        const auto id = fields(f.full);
        if (!framework(id[0], id[4], f.ver, wanted)) {
            require(!image.has_directory(apps_dir + f.full), "WindowsApps\\" + f.full + " is not registered");
            frameworks.push_back(std::make_unique<Package>(bytes, B{}, f.full));
            known[lower(f.full)] = {f.ver, f.full};
        }
        depend(id[0], id[4], {}, id[1]);
    }
    for (const auto &n : main.needs)
        depend(n.name, n.publisher, n.min, n.text);

    changed = true;
    J out;
    uint64_t bytes = 0;
    out["packages"] = out["frameworks"] = out["dependencies"] = J(Json::arrayValue);
    for (const auto &p : packages) {
        bytes += write(*p);
        out["packages"].append(p->full);
    }
    if (bundle) {
        const S root = apps_dir + bundle->full;
        using L = AppxLevel;
        image.appx_directory(root, appx_security(family, false, L::package));
        image.appx_directory(root + "/AppxMetadata", appx_security(family, false, L::directory));
        const auto file = appx_security(family, false, L::file);
        for (const auto &[path, data] : bundle->footprint) {
            const auto slash = path.rfind('/');
            image.store_file(slash == S::npos ? root : root + "/" + path.substr(0, slash),
                             slash == S::npos ? path : path.substr(slash + 1), data, file);
            bytes += data.size();
        }
    }
    for (const auto &f : frameworks) {
        bytes += write(*f);
        out["frameworks"].append(f->full);
        set_path(store + "\\Staged\\" + family_of(f->full) + "\\" + f->full, apps_path + f->full + "\\AppxManifest.xml");
    }

    for (const auto &k : keys(store + "\\Deprovisioned"))
        if (lower(k) == lower(family))
            software.delete_tree(store + "\\Deprovisioned\\" + k);
    const S top_path = apps_path + top + (bundle ? "\\AppxMetadata\\AppxBundleManifest.xml" : "\\AppxManifest.xml");
    register_package(store + "\\Applications\\" + top, top_path, dependencies);
    software.set(store + "\\Applications\\" + top, "RequiresAllUserStoreRefresh", HiveValue{4, {1, 0, 0, 0}});
    const S staged = store + "\\Staged\\" + family + "\\", from = bundle ? " ProvisionSourceIsBundle=\"true\"" : "";
    if (bundle) {
        register_package(staged + top, top_path, dependencies);
        list(top, " PackageType=\"bundle\"");
    }
    for (const auto &p : packages) {
        const bool resource = !p->resource.empty();
        register_package(staged + p->full, apps_path + p->full + "\\AppxManifest.xml",
                         resource ? std::vector<S>{} : dependencies);
        list(p->full, from + (resource ? " PackageType=\"resource\"" : ""));
    }
    for (const auto &f : frameworks)
        list(f->full, " PackageType=\"framework\"");

    if (!source.license.empty()) {
        const S dir = licenses, name = lower(family) + ".xml";
        if (!image.has_directory(dir))
            image.appx_directory(dir, appx_license_security());
        bool exists = false;
        const auto before = image.appx_file(dir + "/" + name, 1U << 20, &exists);
        if (!exists)
            image.store_file(dir, name, source.license, inherited_security_descriptor(image.appx_security(dir), false));
        else if (before != source.license)
            image.replace_appx_state(dir + "/" + name, before, source.license);
    }
    out["family"] = family;
    out["provisioned"] = top;
    out["bytes"] = Json::UInt64(bytes);
    out["licensed"] = !source.license.empty();
    for (const auto &d : dependencies)
        out["dependencies"].append(d);
    return out;
}

AppxProvisioner::AppxProvisioner(ServicingDisk &image) : impl(std::make_unique<Impl>(image)) {}
AppxProvisioner::~AppxProvisioner() = default;
J AppxProvisioner::add(const AppxSource &app) {
    return impl->add(app);
}
void AppxProvisioner::finish() {
    if (!impl->changed)
        return;
    const B after(impl->xml.begin(), impl->xml.end());
    const S path = Impl::provisioning;
    if (impl->xml_exists)
        impl->image.replace_appx_state(path, impl->xml_before, after);
    else {
        const auto slash = path.rfind('/');
        impl->image.store_file(path.substr(0, slash), path.substr(slash + 1), after, appx_provisioning_security());
    }
    impl->image.replace_hive("SOFTWARE", impl->hive_before, impl->software.finish());
    impl->changed = false;
}

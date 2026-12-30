#include "uup_apps.hpp"
#include <libxml/parser.h>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <memory>
#include <stdexcept>

namespace {
using S = std::string;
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
using Doc = std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)>;
Doc parse(const char *data, size_t size) {
    require(size <= (32U << 20), "app CompDB exceeds size limit");
    Doc d(xmlReadMemory(data, int(size), nullptr, nullptr,
                        XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING | XML_PARSE_HUGE),
          xmlFreeDoc);
    require(d && xmlDocGetRootElement(d.get()) && !d->intSubset &&
                xmlStrEqual(xmlDocGetRootElement(d.get())->name, BAD_CAST "CompDB"),
            "expected a Microsoft CompDB XML");
    return d;
}
S attr(xmlNode *n, const char *name) {
    auto v = n ? xmlGetProp(n, BAD_CAST name) : nullptr;
    S s = v ? reinterpret_cast<const char *>(v) : "";
    xmlFree(v);
    return s;
}
xmlNode *child(xmlNode *n, const char *name) {
    for (auto c = n ? xmlFirstElementChild(n) : nullptr; c; c = xmlNextElementSibling(c))
        if (xmlStrEqual(c->name, BAD_CAST name))
            return c;
    return nullptr;
}
template <class F> void each(xmlNode *n, const char *name, F f) {
    for (auto c = n ? xmlFirstElementChild(n) : nullptr; c; c = xmlNextElementSibling(c))
        if (xmlStrEqual(c->name, BAD_CAST name))
            f(c);
}
uint64_t number(const S &s) {
    uint64_t n = 0;
    auto [p, e] = std::from_chars(s.data(), s.data() + s.size(), n);
    require(!s.empty() && e == std::errc{} && p == s.data() + s.size(), "invalid number in app CompDB");
    return n;
}
S sha256_hex(const S &base64) {
    std::array<unsigned char, 48> raw{};
    require(base64.size() == 44 &&
                EVP_DecodeBlock(raw.data(), reinterpret_cast<const unsigned char *>(base64.data()), 44) == 33 &&
                base64[43] == '=' && base64[42] != '=',
            "app CompDB payload lacks a SHA-256");
    static constexpr char digits[] = "0123456789abcdef";
    S out;
    for (size_t i = 0; i < 32; ++i) {
        out += digits[raw[i] >> 4];
        out += digits[raw[i] & 15];
    }
    return out;
}
std::array<S, 5> fields(const S &id) {
    std::array<S, 5> f;
    size_t at = 0;
    for (size_t i = 0; i < 5; ++i) {
        const auto end = id.find('_', at);
        require((end == S::npos) == (i == 4), "invalid app package name " + id);
        f[i] = id.substr(at, end == S::npos ? S::npos : end - at);
        at = end + 1;
    }
    require(!f[0].empty() && !f[1].empty() && !f[2].empty() && !f[4].empty(), "invalid app package name " + id);
    return f;
}
} // namespace

bool uup_language_applies(const S &tag, const S &language) {
    // Resource packages name a script where the display language has a region.
    static const std::map<S, S> scripts{{"zh-cn", "zh-hans"},       {"zh-sg", "zh-hans"},    {"zh-tw", "zh-hant"},
                                        {"zh-hk", "zh-hant"},       {"zh-mo", "zh-hant"},    {"sr-latn-rs", "sr-latn"},
                                        {"az-latn-az", "az-latn"}, {"fil-ph", "fil-latn"}};
    const S t = lower(tag), l = lower(language);
    if (t.empty())
        return false;
    if (auto s = scripts.find(l); s != scripts.end() && t == s->second)
        return true;
    return l == t || (l.starts_with(t) && l[t.size()] == '-' && !t.starts_with("zh"));
}
std::set<unsigned> uup_scales(const std::set<unsigned> &offered) {
    std::set<unsigned> out;
    auto take = [&](unsigned wanted, unsigned other) {
        for (unsigned s : {wanted, other})
            if (offered.count(s)) {
                out.insert(s);
                return;
            }
    };
    take(100, 100);
    take(140, 125);
    take(180, 200);
    return out;
}
std::set<S> uup_edition_apps(std::string_view compdb) {
    auto doc = parse(compdb.data(), compdb.size());
    std::set<S> out;
    each(child(xmlDocGetRootElement(doc.get()), "Features"), "Feature", [&](xmlNode *edition) {
        each(child(edition, "Dependencies"), "Feature", [&](xmlNode *f) {
            if (attr(f, "Group") == "PreinstalledApps")
                out.insert(lower(attr(f, "FeatureID")));
        });
    });
    return out;
}
UupApps::UupApps(std::span<const uint8_t> compdb, const S &architecture)
    : arch(architecture == "amd64" ? "x64" : architecture) {
    require(arch == "x64" || arch == "arm64", "unsupported app architecture " + architecture);
    auto doc = parse(reinterpret_cast<const char *>(compdb.data()), compdb.size());
    const auto root = xmlDocGetRootElement(doc.get());
    require(attr(root, "Product") == "Desktop" && lower(attr(root, "BuildArch")) == architecture,
            "app CompDB architecture mismatch");
    std::map<S, xmlNode *> payloads;
    each(child(root, "Packages"), "Package", [&](xmlNode *p) {
        require(payloads.emplace(attr(p, "ID"), p).second, "duplicate package in app CompDB");
    });
    each(child(root, "Features"), "Feature", [&](xmlNode *f) {
        if (attr(f, "Group") != "PreinstalledApps")
            return;
        UupApp app;
        app.family = attr(f, "FeatureID");
        const S type = attr(f, "Type");
        require(type == "MSIXBundle" || type == "MSIX" || type == "MSIXFramework",
                "unknown app type " + type + " of " + app.family);
        app.framework = type == "MSIXFramework";
        each(child(f, "InitialIntents"), "InitialIntent",
             [&](xmlNode *i) { app.prefer_stub |= attr(i, "Value") == "PREFERSTUB"; });
        each(child(f, "Dependencies"), "Feature",
             [&](xmlNode *d) { app.dependencies.push_back(attr(d, "FeatureID")); });
        each(child(f, "CustomInformation"), "CustomInfo", [&](xmlNode *c) {
            if (attr(c, "Key") == "licensedata") {
                auto text = xmlNodeGetContent(c);
                app.license = text ? reinterpret_cast<const char *>(text) : "";
                xmlFree(text);
            }
        });
        each(child(f, "Packages"), "Package", [&](xmlNode *p) {
            UupAppPackage package;
            package.id = attr(p, "ID");
            const auto name = fields(package.id);
            require(lower(name[0] + "_" + name[4]) == lower(app.family),
                    package.id + " is not a package of " + app.family);
            S kind = attr(p, "PackageType");
            if ((package.stub = kind.starts_with("Stub")))
                kind.erase(0, 4);
            static const std::map<S, UupAppPackage::Kind> kinds{{"MSIXBundlePackage", UupAppPackage::bundle},
                                                                {"MSIXMainPackage", UupAppPackage::main},
                                                                {"MSIXResourcePackage", UupAppPackage::resource},
                                                                {"MSIXFrameworkPackage", UupAppPackage::framework}};
            auto k = kinds.find(kind);
            require(k != kinds.end(), "unknown package type " + kind + " of " + package.id);
            package.kind = k->second;
            auto payload = payloads.find(package.id);
            require(payload != payloads.end(), "app CompDB has no payload for " + package.id);
            each(child(payload->second, "Payload"), "PayloadItem", [&](xmlNode *i) {
                UupAppFile file;
                require(attr(i, "PayloadType") == "Canonical", "unsupported payload type of " + package.id);
                file.sha256 = sha256_hex(attr(i, "PayloadHash"));
                file.size = number(attr(i, "PayloadSize"));
                const S path = attr(i, "Path");
                file.name = path.substr(path.find_last_of("\\/") + 1); // npos + 1 is 0
                package.files.push_back(std::move(file));
            });
            require(package.files.size() == 1, "expected one file for " + package.id);
            app.packages.push_back(std::move(package));
        });
        const S key = lower(app.family);
        require(!app.packages.empty() && apps.emplace(key, std::move(app)).second,
                "empty or repeated app in CompDB: " + key);
    });
    for (const auto &[_, app] : apps)
        for (const auto &d : app.dependencies) {
            auto f = find(d);
            require(f && f->framework, app.family + " needs " + d + ", which the app CompDB lacks");
        }
}
const UupApp *UupApps::find(const S &family) const {
    auto i = apps.find(lower(family));
    return i == apps.end() ? nullptr : &i->second;
}
UupAppChoice UupApps::choose(const UupApp &app, const S &language) const {
    UupAppChoice out;
    out.stub = app.prefer_stub && std::any_of(app.packages.begin(), app.packages.end(), [](const auto &p) {
                   return p.stub && p.kind == UupAppPackage::main;
               });
    const UupAppPackage *main = nullptr;
    std::set<unsigned> offered;
    std::vector<std::pair<const UupAppPackage *, S>> resources; // with the resource id, without "split."
    for (const auto &p : app.packages) {
        const auto name = fields(p.id);
        if (p.kind == UupAppPackage::bundle)
            out.packages.insert(out.packages.begin(), &p);
        else if (p.stub != out.stub)
            continue;
        else if (p.kind == UupAppPackage::resource) {
            S id = lower(name[3]);
            if (id.starts_with("split."))
                id.erase(0, 6);
            if (id.starts_with("scale-"))
                offered.insert(unsigned(number(id.substr(6))));
            resources.emplace_back(&p, id);
        } else if (const S a = lower(name[2]); a == arch || (a == "neutral" && !main)) {
            // A framework for ARM64 also lists its 32-bit ARM package.
            require(!main || lower(fields(main->id)[2]) != arch, "two packages of " + app.family + " for " + arch);
            main = &p;
        }
    }
    // Clipchamp lists only its bundle, which then holds every package itself.
    const bool whole = !main && app.packages.size() == 1 && out.packages.size() == 1 && resources.empty() &&
                       !app.framework;
    require(main || whole, app.family + " has no package for " + arch);
    if (main)
        out.packages.push_back(main);
    const auto scales = uup_scales(offered);
    for (const auto &[p, id] : resources)
        if (id.starts_with("scale-") ? scales.count(unsigned(number(id.substr(6)))) != 0
                                     : id.starts_with("language-") && uup_language_applies(id.substr(9), language))
            out.packages.push_back(p);
    for (const auto *p : out.packages)
        for (const auto &f : p->files)
            out.bytes += f.size;
    return out;
}

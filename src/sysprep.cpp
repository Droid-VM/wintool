#include "sysprep.hpp"
#include "servicing_disk.hpp"
#include <libxml/parser.h>
#include <algorithm>
#include <memory>
#include <stdexcept>
namespace {
using S = std::string;
void need(bool ok) {
    if (!ok)
        throw std::runtime_error("unrecognized offline Sysprep provider registration");
}
// Native and guest architectures whose providers sit in the action files: ARM64
// images (arm64, arm64.x86, x86) and x64 images (amd64, wow64; CommonLog
// 26100.10248 in KB5143899 rebinds its amd64 Generalize entry, checked against
// DISM on Windows).
bool known_arch(const S &arch) {
    return arch == "arm64" || arch == "arm64.x86" || arch == "arm64.arm" || arch == "x86" || arch == "arm" ||
           arch == "amd64" || arch == "wow64";
}
bool is(xmlNode *n, const char *key) {
    return n && !n->ns && xmlStrEqual(n->name, BAD_CAST key);
}
S prop(xmlNode *n, const char *k) {
    if (!n)
        return {};
    xmlChar *s = xmlGetProp(n, BAD_CAST k);
    if (!s)
        return {};
    S v(reinterpret_cast<const char *>(s));
    xmlFree(s);
    return v;
}
xmlNode *only(xmlNode *n, const char *key) {
    xmlNode *v = nullptr;
    for (auto x = xmlFirstElementChild(n); x; x = xmlNextElementSibling(x))
        if (is(x, key)) {
            need(!v);
            v = x;
        }
    return v;
}
using Doc = std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)>;
Doc action_document(std::span<const uint8_t> before) {
    const S dtd = "<!DOCTYPE";
    need(std::search(before.begin(), before.end(), dtd.begin(), dtd.end()) == before.end());
    Doc doc(xmlReadMemory(reinterpret_cast<const char *>(before.data()), before.size(), nullptr, nullptr,
                          XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING),
            xmlFreeDoc);
    need(doc && !doc->intSubset && !doc->extSubset &&
         is(xmlDocGetRootElement(doc.get()), "sysprepInformation"));
    return doc;
}
} // namespace
std::vector<uint8_t> rebind_sysprep_registry(std::span<const uint8_t> before, const CsiIdentity &old,
                                             const CsiIdentity &updated,
                                             const SysprepRegistryActions &declaration) {
    if (!declaration.groups.empty()) {
        // A provider with several action groups: the action file holds the
        // order and every group verbatim, in manifest order.
        need(old.name == updated.name && old.arch == updated.arch && old.token == updated.token &&
             known_arch(old.arch) && declaration.groups.size() <= 8 &&
             (declaration.stage == "Generalize" || declaration.stage == "Specialize" ||
              declaration.stage == "Cleanup"));
        auto doc = action_document(before);
        bool found = false;
        for (auto op = xmlFirstElementChild(xmlDocGetRootElement(doc.get())); op;
             op = xmlNextElementSibling(op)) {
            if (!is(op, "imaging"))
                continue;
            auto id = only(op, "assemblyIdentity");
            if (prop(id, "name") != old.name || prop(id, "processorArchitecture") != old.arch)
                continue;
            if (!found && prop(id, "version") != old.version)
                throw std::runtime_error("Sysprep registration of " + old.name + " (" + old.arch +
                                         ") is bound to " + prop(id, "version") + ", not the predecessor " +
                                         old.version);
            auto order = only(op, "sysprepOrder");
            need(!found && prop(op, "exclude").empty() &&
                 xmlChildElementCount(op) == 2 + declaration.groups.size() &&
                 prop(id, "publicKeyToken") == old.token && prop(id, "versionScope") == "NonSxS" &&
                 order && prop(order, "order") == declaration.order && !xmlChildElementCount(order));
            auto group = xmlNextElementSibling(order);
            for (const auto &[tag, rows] : declaration.groups) {
                if (rows.size() == 1 && rows.front().first.empty()) {
                    // An element holding its own attributes (sysprepModule).
                    const auto &attrs = rows.front().second;
                    size_t count = 0;
                    for (auto a = group ? group->properties : nullptr; a; a = a->next)
                        ++count;
                    need(group && is(group, tag.c_str()) && !xmlChildElementCount(group) &&
                         count == attrs.size() &&
                         std::all_of(attrs.begin(), attrs.end(),
                                     [&](const auto &kv) { return prop(group, kv.first.c_str()) == kv.second; }));
                    group = xmlNextElementSibling(group);
                    continue;
                }
                need(group && is(group, tag.c_str()) && !group->properties &&
                     xmlChildElementCount(group) == rows.size());
                auto row = xmlFirstElementChild(group);
                for (const auto &[row_tag, attrs] : rows) {
                    size_t count = 0;
                    for (auto a = row->properties; a; a = a->next)
                        ++count;
                    need(is(row, row_tag.c_str()) && !xmlChildElementCount(row) && count == attrs.size() &&
                         std::all_of(attrs.begin(), attrs.end(),
                                     [&](const auto &kv) { return prop(row, kv.first.c_str()) == kv.second; }));
                    row = xmlNextElementSibling(row);
                }
                group = xmlNextElementSibling(group);
            }
            need(xmlSetProp(id, BAD_CAST "version", BAD_CAST updated.version.c_str()) != nullptr);
            found = true;
        }
        if (!found)
            throw std::runtime_error("no Sysprep registration of " + old.name + " (" + old.arch + ")");
        xmlChar *raw = nullptr;
        int len = 0;
        xmlDocDumpMemory(doc.get(), &raw, &len);
        std::unique_ptr<xmlChar, decltype(xmlFree)> guard(raw, xmlFree);
        need(raw && len > 0 && len <= 4 << 20);
        return {raw, raw + len};
    }
    // Equal versions re-verify an entry already bound to this version.
    need(old.name == updated.name && old.arch == updated.arch && old.token == updated.token &&
         !declaration.entries.empty() &&
         declaration.entries.size() <= 128 &&
         (((declaration.files || !declaration.rows.empty()) && known_arch(old.arch) &&
           (declaration.stage == "Generalize" || declaration.stage == "Specialize" ||
            declaration.stage == "Cleanup")) ||
          (old.name == "Microsoft-Windows-WofUtil" && known_arch(old.arch) &&
           declaration.stage == "Specialize" && declaration.entries.size() == 2) ||
          (old.name == "Microsoft-Windows-TPM-Driver-WMI" && known_arch(old.arch) &&
           declaration.stage == "Generalize")));
    auto doc = action_document(before);
    bool found = false;
    auto fields = [](xmlNode *n, std::initializer_list<std::string_view> allowed) {
        for (auto a = n->properties; a; a = a->next)
            if (a->ns || std::find(allowed.begin(), allowed.end(),
                                   reinterpret_cast<const char *>(a->name)) == allowed.end())
                return false;
        return true;
    };
    for (auto op = xmlFirstElementChild(xmlDocGetRootElement(doc.get())); op;
         op = xmlNextElementSibling(op)) {
        if (!is(op, "imaging"))
            continue;
        auto id = only(op, "assemblyIdentity");
        if (prop(id, "name") != old.name || prop(id, "processorArchitecture") != old.arch)
            continue;
        auto order = only(op, "sysprepOrder"),
             actions = only(op, declaration.files ? "fileActions" : "registryActions");
        if (!found && prop(id, "version") != old.version)
            throw std::runtime_error("Sysprep registration of " + old.name + " (" + old.arch + ") is bound to " +
                                     prop(id, "version") + ", not the predecessor " + old.version);
        need(
            !found && fields(op, {"exclude"}) && prop(op, "exclude").empty() &&
            xmlChildElementCount(op) == 3 &&
            fields(id, {"name", "version", "processorArchitecture", "publicKeyToken", "versionScope"}) &&
            !xmlChildElementCount(id) && prop(id, "publicKeyToken") == old.token &&
            prop(id, "versionScope") == "NonSxS" && prop(id, "version") == old.version && order &&
            fields(order, {"order"}) && !xmlChildElementCount(order) &&
            prop(order, "order") == declaration.order && actions && fields(actions, {}) &&
            xmlChildElementCount(actions) == declaration.entries.size());
        size_t i = 0;
        for (auto row = xmlFirstElementChild(actions); row; row = xmlNextElementSibling(row), ++i) {
            const auto &[path, name] = declaration.entries.at(i);
            if (!declaration.rows.empty()) {
                // The action file holds the manifest's row verbatim.
                const auto &[tag, attrs] = declaration.rows.at(i);
                size_t count = 0;
                for (auto a = row->properties; a; a = a->next)
                    ++count;
                need(is(row, tag.c_str()) && !xmlChildElementCount(row) && count == attrs.size() &&
                     std::all_of(attrs.begin(), attrs.end(),
                                 [&](const auto &kv) { return prop(row, kv.first.c_str()) == kv.second; }));
            } else if (declaration.files)
                need(is(row, "deleteFile") && fields(row, {"path"}) && !xmlChildElementCount(row) &&
                     prop(row, "path") == path);
            else
                need((name.empty() ? is(row, "deleteKey") && fields(row, {"path"})
                                   : is(row, "deleteValue") && fields(row, {"path", "name"})) &&
                     !xmlChildElementCount(row) && prop(row, "path") == path && prop(row, "name") == name);
        }
        need(xmlSetProp(id, BAD_CAST "version", BAD_CAST updated.version.c_str()) != nullptr);
        found = true;
    }
    if (!found)
        throw std::runtime_error("no Sysprep registration of " + old.name + " (" + old.arch + ")");
    xmlChar *raw = nullptr;
    int len = 0;
    xmlDocDumpMemory(doc.get(), &raw, &len);
    std::unique_ptr<xmlChar, decltype(xmlFree)> guard(raw, xmlFree);
    need(raw && len > 0 && len <= 4 << 20);
    return {raw, raw + len};
}
void verify_staged_sysprep(ServicingDisk &disk, const S &assembly,
                           const std::map<S, std::set<S>> &stages) {
    auto fold = [](S s) {
        for (char &c : s)
            if (c >= 'A' && c <= 'Z')
                c += 32;
        return s;
    };
    for (const auto &[stage, modules] : stages) {
        need(stage == "generalize" || stage == "specialize" || stage == "respecialize" || stage == "cleanup");
        const S file = stage == "generalize"     ? "Generalize.xml"
                       : stage == "respecialize" ? "Respecialize.xml"
                       : stage == "cleanup"      ? "Cleanup.xml"
                                                 : "Specialize.xml";
        auto doc = action_document(disk.read("/Windows/System32/Sysprep/ActionFiles/" + file, 4U << 20));
        auto visit = [&](auto &self, xmlNode *n) -> void {
            if (is(n, "assemblyIdentity"))
                need(fold(prop(n, "name")) != fold(assembly));
            auto module = fold(prop(n, "moduleName"));
            if (!module.empty()) {
                auto pos = module.find_last_of("\\/");
                need(!modules.contains(pos == module.npos ? module : module.substr(pos + 1)));
            }
            for (auto x = xmlFirstElementChild(n); x; x = xmlNextElementSibling(x))
                self(self, x);
        };
        visit(visit, xmlDocGetRootElement(doc.get()));
    }
}
void rebind_stack_specialize(ServicingDisk &disk, const std::set<S> &arches, const S &previous,
                             const S &version) {
    if (arches.empty())
        return;
    auto before = disk.read("/Windows/System32/Sysprep/ActionFiles/Specialize.xml", 4U << 20);
    auto doc = action_document(before);
    auto root = xmlDocGetRootElement(doc.get());
    need(is(root, "sysprepInformation"));
    std::set<S> found;
    bool changed = false;
    for (auto op = xmlFirstElementChild(root); op; op = xmlNextElementSibling(op)) {
        if (!is(op, "imaging"))
            continue;
        auto id = only(op, "assemblyIdentity");
        if (prop(id, "name") != "Microsoft-Windows-ServicingStack")
            continue;
        auto arch = prop(id, "processorArchitecture");
        if (!arches.contains(arch))
            continue;
        auto order = only(op, "sysprepOrder"), actions = only(op, "registryActions"),
             del = actions ? only(actions, "deleteValue") : nullptr;
        need(prop(id, "publicKeyToken") == "31bf3856ad364e35" && prop(id, "versionScope") == "NonSxS" &&
             prop(op, "exclude").empty() && xmlChildElementCount(op) == 3 && order && actions && del &&
             xmlChildElementCount(actions) == 1 && prop(order, "order") == "0x1c00" &&
             prop(del, "name") == "DecompressOverride" &&
             prop(del, "path") ==
                 "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SideBySide" &&
             found.insert(arch).second);
        auto v = prop(id, "version");
        need(v == previous || v == version);
        if (v != version) {
            need(xmlSetProp(id, BAD_CAST "version", BAD_CAST version.c_str()) != nullptr);
            changed = true;
        }
    }
    need(found == arches);
    if (changed) {
        xmlChar *raw = nullptr;
        int len = 0;
        xmlDocDumpMemory(doc.get(), &raw, &len);
        std::unique_ptr<xmlChar, decltype(xmlFree)> hold(raw, xmlFree);
        need(raw && len > 0 && len <= 4 << 20);
        disk.replace_sysprep("Specialize", before, {raw, size_t(len)});
    }
}

std::vector<uint8_t> rebind_sysprep_action(std::span<const uint8_t> before, const CsiIdentity &old,
                                           const CsiIdentity &updated, const SysprepHook &expected) {
    auto attrs = [](xmlNode *n, std::initializer_list<std::string_view> keys) {
        for (auto a = n->properties; a; a = a->next)
            if (a->ns || std::find(keys.begin(), keys.end(), reinterpret_cast<const char *>(a->name)) ==
                             keys.end())
                return false;
        return true;
    };
    need(old.name == updated.name && old.token == updated.token && old.arch == updated.arch &&
         old.family_name() == updated.family_name() && !expected.modules.empty() &&
         expected.modules.size() <= 3);
    auto doc = action_document(before);
    bool found = false, changed = false;
    for (auto op = xmlFirstElementChild(xmlDocGetRootElement(doc.get())); op;
         op = xmlNextElementSibling(op)) {
        if (!is(op, "imaging"))
            continue;
        auto id = only(op, "assemblyIdentity");
        if (prop(id, "name") != old.name || prop(id, "processorArchitecture") != old.arch)
            continue;
        auto order = only(op, "sysprepOrder");
        need(!found && attrs(op, {"exclude"}) && prop(op, "exclude").empty() &&
             xmlChildElementCount(op) == 2 + expected.modules.size() &&
             attrs(id, {"name", "processorArchitecture", "publicKeyToken", "version", "versionScope"}) &&
             prop(id, "publicKeyToken") == old.token && prop(id, "versionScope") == "NonSxS" &&
             !xmlChildElementCount(id) && order && attrs(order, {"order"}) &&
             !xmlChildElementCount(order) && prop(order, "order") == expected.order);
        size_t i = 0;
        for (auto item = xmlFirstElementChild(op); item; item = xmlNextElementSibling(item)) {
            if (item == id || item == order)
                continue;
            auto &module = expected.modules.at(i++);
            need(is(item, module.validate ? "sysprepValidate" : "sysprepModule") && !xmlChildElementCount(item) &&
                 attrs(item, {"moduleName", "methodName", "moduleType"}) &&
                 prop(item, "moduleName") == module.module &&
                 prop(item, "methodName") == module.method && prop(item, "moduleType") == module.mode &&
                 (!module.mode.empty() || !xmlHasProp(item, BAD_CAST "moduleType")));
        }
        auto version = prop(id, "version");
        need(version == old.version || version == updated.version);
        if (version != updated.version) {
            need(xmlSetProp(id, BAD_CAST "version", BAD_CAST updated.version.c_str()) != nullptr);
            changed = true;
        }
        found = true;
    }
    need(found);
    if (!changed)
        return {before.begin(), before.end()};
    xmlChar *raw = nullptr;
    int size = 0;
    xmlDocDumpMemory(doc.get(), &raw, &size);
    std::unique_ptr<xmlChar, decltype(xmlFree)> hold(raw, xmlFree);
    need(raw && size > 0 && size <= 4 << 20);
    return {raw, raw + size};
}
void rebind_sysprep_hooks(ServicingDisk &disk, const CsiIdentity &old, const CsiIdentity &updated,
                          const std::map<S, SysprepHook> &hooks) {
    for (const auto &[stage, expected] : hooks) {
        need(stage == "generalize" || stage == "cleanup" || stage == "specialize" || stage == "respecialize");
        S name = stage == "generalize"     ? "Generalize"
                 : stage == "cleanup"      ? "Cleanup"
                 : stage == "respecialize" ? "Respecialize"
                                           : "Specialize";
        auto before = disk.read("/Windows/System32/Sysprep/ActionFiles/" + name + ".xml", 4U << 20);
        auto next = rebind_sysprep_action(before, old, updated, expected);
        if (next != before)
            disk.replace_sysprep(name, before, next);
    }
}
void update_sysprep_hooks(ServicingDisk &disk, const CsiIdentity &old, const CsiIdentity &updated,
                          const std::map<S, SysprepHook> &prior, const std::map<S, SysprepHook> &hooks) {
    // A module provider whose hosting DLL moved while keeping its stage, order,
    // and entry points (WindowsUpdateClient-Core: wuauserv.dll -> wuaueng.dll).
    need(!hooks.empty() && prior.size() == hooks.size());
    for (const auto &[stage, expected] : hooks) {
        auto pit = prior.find(stage);
        need(pit != prior.end() && pit->second.order == expected.order &&
             pit->second.modules.size() == expected.modules.size());
        for (size_t i = 0; i < expected.modules.size(); ++i)
            need(pit->second.modules[i].validate == expected.modules[i].validate &&
                 pit->second.modules[i].method == expected.modules[i].method &&
                 pit->second.modules[i].mode == expected.modules[i].mode);
        need(stage == "generalize" || stage == "cleanup" || stage == "specialize" || stage == "respecialize");
        S name = stage == "generalize"     ? "Generalize"
                 : stage == "cleanup"      ? "Cleanup"
                 : stage == "respecialize" ? "Respecialize"
                                           : "Specialize";
        auto before = disk.read("/Windows/System32/Sysprep/ActionFiles/" + name + ".xml", 4U << 20);
        auto rebound = rebind_sysprep_action(before, old, updated, pit->second);
        auto doc = action_document(rebound);
        bool updated_op = false;
        for (auto op = xmlFirstElementChild(xmlDocGetRootElement(doc.get())); op; op = xmlNextElementSibling(op)) {
            if (!is(op, "imaging"))
                continue;
            auto id = only(op, "assemblyIdentity");
            if (prop(id, "name") != updated.name || prop(id, "processorArchitecture") != updated.arch)
                continue;
            need(!updated_op);
            auto order = only(op, "sysprepOrder");
            size_t i = 0;
            for (auto item = xmlFirstElementChild(op); item; item = xmlNextElementSibling(item)) {
                if (item == id || item == order)
                    continue;
                const auto &m = expected.modules.at(i++);
                need(xmlSetProp(item, BAD_CAST "moduleName", BAD_CAST m.module.c_str()) != nullptr);
            }
            need(i == expected.modules.size());
            updated_op = true;
        }
        need(updated_op);
        xmlChar *raw = nullptr;
        int len = 0;
        xmlDocDumpMemory(doc.get(), &raw, &len);
        std::unique_ptr<xmlChar, decltype(xmlFree)> hold(raw, xmlFree);
        need(raw && len > 0 && len <= 4 << 20);
        std::vector<uint8_t> next(raw, raw + len);
        if (next != before)
            disk.replace_sysprep(name, before, next);
    }
}
std::vector<uint8_t> add_sysprep_registry(std::span<const uint8_t> before, const CsiIdentity &id,
                                          const SysprepRegistryActions &declaration) {
    // A provider the predecessor did not declare (CMISetup 9278, Setup-Component
    // 9444): Sysprep finds it as one more imaging entry, appended after the
    // existing ones, holding the manifest's rows verbatim.
    need(known_arch(id.arch) && declaration.groups.empty() &&
         !declaration.files && !declaration.rows.empty() && declaration.rows.size() <= 128 &&
         (declaration.stage == "Generalize" || declaration.stage == "Specialize" ||
          declaration.stage == "Cleanup") &&
         !declaration.order.empty());
    auto doc = action_document(before);
    auto root = xmlDocGetRootElement(doc.get());
    for (auto op = xmlFirstElementChild(root); op; op = xmlNextElementSibling(op))
        if (is(op, "imaging")) {
            auto other = only(op, "assemblyIdentity");
            if (prop(other, "name") == id.name && prop(other, "processorArchitecture") == id.arch)
                throw std::runtime_error("new Sysprep provider of " + id.name + " (" + id.arch +
                                         ") is already registered");
        }
    auto child = [](xmlNode *parent, const char *tag, bool newline) {
        if (newline)
            need(xmlAddChild(parent, xmlNewText(BAD_CAST "\n")) != nullptr);
        auto n = xmlNewChild(parent, nullptr, BAD_CAST tag, nullptr);
        need(n != nullptr);
        return n;
    };
    auto set = [](xmlNode *n, const S &k, const S &v) {
        need(xmlNewProp(n, BAD_CAST k.c_str(), BAD_CAST v.c_str()) != nullptr);
    };
    auto op = child(root, "imaging", false);
    set(op, "exclude", "");
    auto ident = child(op, "assemblyIdentity", false);
    set(ident, "name", id.name);
    set(ident, "version", id.version);
    set(ident, "publicKeyToken", id.token);
    set(ident, "processorArchitecture", id.arch);
    set(ident, "versionScope", "NonSxS");
    set(child(op, "sysprepOrder", true), "order", declaration.order);
    auto group = child(op, "registryActions", true);
    for (const auto &[tag, attrs] : declaration.rows) {
        need(tag == "setValue" || tag == "deleteValue" || tag == "deleteKey");
        auto row = child(group, tag.c_str(), true);
        for (const auto &[k, v] : attrs)
            set(row, k, v);
    }
    xmlChar *raw = nullptr;
    int len = 0;
    xmlDocDumpMemory(doc.get(), &raw, &len);
    std::unique_ptr<xmlChar, decltype(xmlFree)> guard(raw, xmlFree);
    need(raw && len > 0 && len <= 4 << 20);
    return {raw, raw + len};
}
void add_sysprep_hooks(ServicingDisk &disk, const CsiIdentity &id, const std::map<S, SysprepHook> &hooks) {
    // Module providers the predecessor did not declare (UpdateOrchestratorCore
    // 9278: usosvc.dll GeneralizeForImaging): one imaging entry appended per stage.
    need(id.arch == "arm64" || id.arch == "arm64.x86" || id.arch == "arm64.arm" || id.arch == "amd64" ||
         id.arch == "wow64");
    for (const auto &[stage, expected] : hooks) {
        need((stage == "generalize" || stage == "cleanup" || stage == "specialize" || stage == "respecialize") &&
             !expected.modules.empty() && expected.modules.size() <= 3 && !expected.order.empty());
        S name = stage == "generalize"     ? "Generalize"
                 : stage == "cleanup"      ? "Cleanup"
                 : stage == "respecialize" ? "Respecialize"
                                           : "Specialize";
        auto before = disk.read("/Windows/System32/Sysprep/ActionFiles/" + name + ".xml", 4U << 20);
        auto doc = action_document(before);
        auto root = xmlDocGetRootElement(doc.get());
        for (auto op = xmlFirstElementChild(root); op; op = xmlNextElementSibling(op))
            if (is(op, "imaging")) {
                auto other = only(op, "assemblyIdentity");
                if (prop(other, "name") == id.name && prop(other, "processorArchitecture") == id.arch)
                    throw std::runtime_error("new Sysprep provider of " + id.name + " (" + id.arch +
                                             ") is already registered");
            }
        auto child = [](xmlNode *parent, const char *tag, bool newline) {
            if (newline)
                need(xmlAddChild(parent, xmlNewText(BAD_CAST "\n")) != nullptr);
            auto n = xmlNewChild(parent, nullptr, BAD_CAST tag, nullptr);
            need(n != nullptr);
            return n;
        };
        auto set = [](xmlNode *n, const S &k, const S &v) {
            need(xmlNewProp(n, BAD_CAST k.c_str(), BAD_CAST v.c_str()) != nullptr);
        };
        auto op = child(root, "imaging", false);
        set(op, "exclude", "");
        auto ident = child(op, "assemblyIdentity", false);
        set(ident, "name", id.name);
        set(ident, "version", id.version);
        set(ident, "publicKeyToken", id.token);
        set(ident, "processorArchitecture", id.arch);
        set(ident, "versionScope", "NonSxS");
        set(child(op, "sysprepOrder", true), "order", expected.order);
        for (const auto &m : expected.modules) {
            auto n = child(op, m.validate ? "sysprepValidate" : "sysprepModule", true);
            set(n, "methodName", m.method);
            set(n, "moduleName", m.module);
            if (!m.mode.empty())
                set(n, "moduleType", m.mode);
        }
        xmlChar *raw = nullptr;
        int len = 0;
        xmlDocDumpMemory(doc.get(), &raw, &len);
        std::unique_ptr<xmlChar, decltype(xmlFree)> hold(raw, xmlFree);
        need(raw && len > 0 && len <= 4 << 20);
        disk.replace_sysprep(name, before, {raw, size_t(len)});
    }
}
std::vector<uint8_t> update_sysprep_registry(std::span<const uint8_t> before, const CsiIdentity &old,
                                             const CsiIdentity &updated, const SysprepRegistryActions &prior,
                                             const SysprepRegistryActions &declaration) {
    if (!prior.groups.empty() || !declaration.groups.empty()) {
        // A provider with several action groups whose rows change (Management
        // Service WinRT 9278: same fileActions, three more registryActions rows):
        // the entry is verified against the predecessor's groups, then each
        // group takes the new rows verbatim. Module elements may not change.
        need(prior.groups.size() == declaration.groups.size() && declaration.groups.size() <= 8 &&
             !prior.files && !declaration.files && prior.stage == declaration.stage &&
             prior.order == declaration.order);
        for (size_t i = 0; i < declaration.groups.size(); ++i) {
            const auto &[tag, rows] = declaration.groups[i];
            need(prior.groups[i].first == tag && !rows.empty() && rows.size() <= 128);
            if (rows.size() == 1 && rows.front().first.empty())
                need(prior.groups[i].second == rows);
        }
        auto rebound = rebind_sysprep_registry(before, old, updated, prior);
        auto doc = action_document(rebound);
        xmlNode *op_found = nullptr;
        for (auto op = xmlFirstElementChild(xmlDocGetRootElement(doc.get())); op; op = xmlNextElementSibling(op)) {
            if (!is(op, "imaging"))
                continue;
            auto id = only(op, "assemblyIdentity");
            if (prop(id, "name") == updated.name && prop(id, "processorArchitecture") == updated.arch) {
                need(!op_found);
                op_found = op;
            }
        }
        need(op_found != nullptr);
        auto group = xmlNextElementSibling(only(op_found, "sysprepOrder"));
        for (const auto &[tag, rows] : declaration.groups) {
            need(group && is(group, tag.c_str()));
            if (!(rows.size() == 1 && rows.front().first.empty())) {
                while (auto c = group->children) {
                    xmlUnlinkNode(c);
                    xmlFreeNode(c);
                }
                for (const auto &[row_tag, attrs] : rows) {
                    need(xmlAddChild(group, xmlNewText(BAD_CAST "\n")) != nullptr);
                    auto row = xmlNewChild(group, nullptr, BAD_CAST row_tag.c_str(), nullptr);
                    need(row != nullptr);
                    for (const auto &[k, v] : attrs)
                        need(xmlNewProp(row, BAD_CAST k.c_str(), BAD_CAST v.c_str()) != nullptr);
                }
            }
            group = xmlNextElementSibling(group);
        }
        xmlChar *raw = nullptr;
        int len = 0;
        xmlDocDumpMemory(doc.get(), &raw, &len);
        std::unique_ptr<xmlChar, decltype(xmlFree)> guard(raw, xmlFree);
        need(raw && len > 0 && len <= 4 << 20);
        return {raw, raw + len};
    }
    // A changed registry-action provider (SecureBoot-FirmwareUpdate 9457 sets
    // AvailableUpdates to 0x8402): the entry must hold the predecessor's rows,
    // then takes the new version and the new rows verbatim.
    need(prior.groups.empty() && declaration.groups.empty() && !prior.files && !declaration.files &&
         !prior.rows.empty() && !declaration.rows.empty() && declaration.rows.size() <= 128 &&
         prior.stage == declaration.stage && prior.order == declaration.order);
    auto rebound = rebind_sysprep_registry(before, old, updated, prior);
    auto doc = action_document(rebound);
    xmlNode *group = nullptr;
    for (auto op = xmlFirstElementChild(xmlDocGetRootElement(doc.get())); op; op = xmlNextElementSibling(op)) {
        if (!is(op, "imaging"))
            continue;
        auto id = only(op, "assemblyIdentity");
        if (prop(id, "name") == updated.name && prop(id, "processorArchitecture") == updated.arch) {
            need(!group);
            group = only(op, "registryActions");
        }
    }
    need(group != nullptr);
    while (auto c = group->children) {
        xmlUnlinkNode(c);
        xmlFreeNode(c);
    }
    for (const auto &[tag, attrs] : declaration.rows) {
        need(tag == "setValue" || tag == "deleteValue" || tag == "deleteKey");
        need(xmlAddChild(group, xmlNewText(BAD_CAST "\n")) != nullptr);
        auto row = xmlNewChild(group, nullptr, BAD_CAST tag.c_str(), nullptr);
        need(row != nullptr);
        for (const auto &[k, v] : attrs)
            need(xmlNewProp(row, BAD_CAST k.c_str(), BAD_CAST v.c_str()) != nullptr);
    }
    xmlChar *raw = nullptr;
    int len = 0;
    xmlDocDumpMemory(doc.get(), &raw, &len);
    std::unique_ptr<xmlChar, decltype(xmlFree)> guard(raw, xmlFree);
    need(raw && len > 0 && len <= 4 << 20);
    return {raw, raw + len};
}

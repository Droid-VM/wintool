#include "stack_install.hpp"
#include "component.hpp"
#include "catalog.hpp"
#include "file_security.hpp"
#include "registry_txn.hpp"
#include "pe_version.hpp"
#include "spill_store.hpp"
#include "sysprep.hpp"
#include <chrono>
#include <cstdio>
#include <ctime>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <stdexcept>

namespace {
using S = std::string;
void need(bool v, const S &why) {
    if (!v)
        throw std::runtime_error(why);
}
S version_string(const std::optional<HiveValue> &value) {
    need(value && value->type == 1 && value->bytes.size() >= 4 && value->bytes.size() % 2 == 0 &&
             value->bytes.size() <= 256,
         "invalid installed WCP version");
    S out;
    for (size_t i = 0; i + 2 < value->bytes.size(); i += 2) {
        need(!value->bytes[i + 1] && value->bytes[i] >= 32 && value->bytes[i] < 127,
             "invalid WCP version encoding");
        out += char(value->bytes[i]);
    }
    need(!value->bytes.back() && !value->bytes[value->bytes.size() - 2] &&
             out.find_first_not_of(
                 "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz. ()-_") == S::npos,
         "invalid WCP version key");
    return out;
}
S access_date(const S &engine) {
    auto now = std::chrono::system_clock::now();
    auto sec = std::chrono::floor<std::chrono::seconds>(now);
    auto t = std::chrono::system_clock::to_time_t(sec);
    std::tm tm{};
    need(gmtime_r(&t, &tm) != nullptr, "invalid WCP access time");
    char buf[64];
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - sec).count();
    std::snprintf(buf, sizeof(buf), "%d/%d/%d:%d:%d:%d.%03d ", tm.tm_year + 1900, tm.tm_mon + 1,
                  tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, int(ms));
    return S(buf) + engine;
}
void package_files(ServicingDisk &disk, const S &name, const std::vector<uint8_t> &mum,
                   const std::vector<uint8_t> &cat) {
    disk.metadata("/Windows/servicing/Packages", name + ".mum", mum);
    disk.package_catalog(name, cat);
}
} // namespace
Json::Value stage_stack(ServicingDisk &disk, StackContents &archive, const StackPlan &plan,
                        UupProgress progress, bool install) {
    size_t files = 0, assemblies = 0, live_files = 0, dirs = 0;
    std::map<S, S> active_stacks;
    uint64_t bytes = 0;
    Json::Value report;
    S before_version, engine;
    std::set<S> specialize;
    std::map<S, uint32_t> indexed;
    if (install) {
        HiveEdit initial(*disk.hive_blob("COMPONENTS"));
        before_version =
            version_string(initial.read("ServicingStackVersions", "LastWCPVersionToAccessStore"));
        need(initial.has_key("DerivedData\\VersionedIndex\\" + before_version + "\\ComponentFamilies"),
             "missing current WCP component-family index");
    }
    report["shared_packages"] = Json::Value(Json::arrayValue);
    std::set<S> handled_wrappers;
    for (auto &leaf : plan.payloads) {
        // Stack manifests in OnePackage are full XML and their file streams
        // have already been reconstructed, including all inter-file deltas.
        auto pkg = resolve_payload(archive, {}, leaf, true);
        need(pkg.external_dependencies.empty(), "SSU needs an external deployment basis");
        package_files(disk, pkg.package_identity, pkg.mum, pkg.catalog);
        RegistryTransaction registry(disk);
        auto native = plan.root.find("~arm64~") != S::npos ? "arm64" : "amd64";
        for (auto &component : pkg.components) {
            need(component.staged_declarations.empty() && component.staged_clr_files.empty() && component.tasks.empty(),
                 "unsupported deferred SSU installer");
            auto active = registry.select_winner(component.assembly, native);
            need(!component.boot_recovery && (!install || (active && component.other_actions.empty())),
                 "SSU activation requires a newer winner or unimplemented CSI action: " +
                     component.identity);
            if (install) {
                if (component.specialize_policy)
                    specialize.insert(component.assembly.arch);
                indexed.emplace(component.assembly.family_name() + "\\v!" + component.assembly.version,
                                component.version_index_flags);
            }
            // These four declaration kinds are retained in the versioned
            // manifest. They do not authorize running a guest executable.
            // Keep them explicit until their CSI registration has been verified.
            for (const auto &a : component.other_actions) {
                need(a == "memberships" || a == "imaging" || a == "migration" ||
                         (a.starts_with("conditional_dependency") || a == "registry_overridable_declaration"),
                     "unsupported servicing-stack component action: " + a);
                report["retained_manifest_actions"][a] =
                    report["retained_manifest_actions"].get(a, 0).asUInt() + 1;
            }
            auto security = [&](const S &name, bool borrowed = false) {
                if (name.empty())
                    return std::vector<uint8_t>{};
                auto def = component.file_sddl.find(name);
                need(def != component.file_sddl.end(), "unknown SSU security descriptor");
                return def->second == "(inherit)" ? std::vector<uint8_t>{}
                       : borrowed                 ? borrowed_directory_security_descriptor(def->second)
                                                  : file_security_descriptor(def->second);
            };
            if (active)
                for (const auto &[path, descriptor] : component.directories) {
                    disk.directory(disk.destination(path, component.assembly.arch),
                                   security(descriptor, component.borrowed_directories.contains(path)),
                                   !component.borrowed_directories.contains(path),component.uncompressed_directories.contains(path));
                    ++dirs;
                }
            if (active)
                registry.apply(component);
            if (active && component.assembly.name == "Microsoft-Windows-ServicingStack") {
                need(active_stacks.emplace(component.assembly.arch, component.identity).second,
                     "duplicate active SSU architecture");
            }
            disk.metadata("/Windows/WinSxS/Manifests", component.identity + ".manifest",
                          component.stored_manifest);
            std::map<S, uint32_t> flags;
            for (auto &[key, entry] : component.files) {
                const bool new_attributed =
                    entry.dos_attributes &&
                    !disk.file_attributes(component.identity, entry.name, entry.dos_attributes, false);
                auto data = archive.read(component.identity + "/" + key, 128U << 20);
                if (entry.pe_trust != PeCatalogTrust::none) {
                    (void)verify_pe_catalog_pages(pkg.catalog,data,entry.pe_trust==PeCatalogTrust::image_and_pages,entry.drm_level);
                    disk.verify_package_catalog(pkg.package_identity, pkg.catalog);
                }
                std::array<uint8_t, 32> hash{};
                unsigned n = 0;
                need(EVP_Digest(data.data(), data.size(), hash.data(), &n, EVP_sha256(), nullptr) &&
                         n == hash.size() && hash == entry.digest,
                     "SSU file differs from component manifest: " + key);
                registry.verify_event_module(component.identity,entry.name,data);
                if (entry.destination.empty() || !active) {
                    disk.versioned_file(component.identity, entry.name, data,
                                        security(entry.descriptor));
                } else {
                    auto dest = disk.destination(entry.destination, component.assembly.arch);
                    disk.put(component.identity, entry.name, dest, data, security(entry.descriptor));
                    ++live_files;
                }
                if (active)
                    for (const auto &alias : entry.links) {
                        auto target = disk.destination(alias, component.assembly.arch);
                        auto pos = target.rfind('/');
                        need(pos != S::npos && pos > 0, "invalid SSU link target");
                        disk.put(component.identity, entry.name, target.substr(0, pos), data,
                                 security(entry.descriptor), target.substr(pos + 1));
                    }
                if (entry.dos_attributes)
                    (void)disk.file_attributes(component.identity, entry.name, entry.dos_attributes,
                                               new_attributed);
                flags.emplace(key, 1);
                bytes += data.size();
                ++files;
            }
            registry.stage_content(component, flags);
            ++assemblies;
            progress("stage_servicing_stack", assemblies, 0);
        }
        registry.stage_deployments(pkg, {}, install);
        if (auto it = plan.contents.find(leaf); it != plan.contents.end() && !it->second.empty()) {
            if (install)
                registry.register_installed_container(leaf, true, it->second, 3, false);
            else
                registry.register_staged_container(leaf, true, it->second, false);
            handled_wrappers.insert(leaf);
        } else if (std::find(plan.wrappers.begin(), plan.wrappers.end(), leaf) != plan.wrappers.end()) {
            handled_wrappers.insert(leaf);
        }
        if (install)
            registry.register_installed_leaf(pkg);
        else
            registry.register_staged_package(pkg);
        report["shared_packages"].append(registry.commit());
    }
    // Container packages carry their own MUM and catalog. These names are
    // from validated assembly identities, not the physical "update.mum" alias.
    auto container = [&](const S &id, const S &member) {
        package_files(disk, id, archive.read(member + ".mum", 16U << 20),
                      archive.read(member + ".cat", 64U << 20));
        RegistryTransaction reg(disk);
        if (install)
            reg.register_installed_container(id, true, plan.contents.at(id), 3, id == plan.root);
        else
            reg.register_staged_container(id, true, plan.contents.at(id), id == plan.root);
        report["container_packages"].append(reg.commit());
    };
    for (const auto &wrapper : plan.wrappers)
        if (!handled_wrappers.contains(wrapper))
            container(wrapper, wrapper);
    container(plan.root, "update");
    // Drop open live libhivex handles before opening individual hives for
    // verification and version-index migration so only one hive lives in RAM.
    disk.release_live_hives();
    // Reopen SOFTWARE; the stack selected by each registry view
    // must point at the component whose WCP bytes came from this verified CAB.
    need(active_stacks.contains(plan.root.find("~arm64~") != S::npos ? "arm64" : "amd64"),
         "missing active native servicing-stack assembly");
    {
        HiveEdit software(*disk.hive_blob("SOFTWARE"));
        for (const auto &[arch, identity] : active_stacks) {
            auto key = machine_key_view(
                "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based "
                "Servicing\\Version",
                0, arch);
            auto selected = software.read(key.key, plan.version);
            need(selected == HiveValue{2, reg_utf16("%SystemRoot%\\winsxs\\" + identity)},
                 "offline SSU version points to another assembly");
            auto name = identity + "/wcp.dll";
            auto expected = archive.read(name, 32U << 20);
            if (install) {
                auto stamp = stack_engine_version(expected, plan.version);
                need(engine.empty() || engine == stamp, "servicing stack architecture version disagreement");
                engine = stamp;
            }
            need(disk.read("/Windows/WinSxS/" + name, 32U << 20) == expected,
                 "offline SSU engine does not match CAB");
        }
    }
    wt_spill::trim_heap();
    if (install) {
        auto before_blob = disk.hive_blob("COMPONENTS");
        {
            HiveEdit current(*before_blob);
            need(!engine.empty() &&
                     version_string(current.read("ServicingStackVersions", "LastWCPVersionToAccessStore")) ==
                         before_version,
                 "concurrent WCP index change");
            auto key = "DerivedData\\VersionedIndex\\" + before_version + "\\ComponentFamilies\\";
            for (const auto &[member, flags] : indexed)
                need(current.read(key + member, "") == reg_dword(flags),
                     "SSU component flags differ from the parsed manifest: " + member);
        }
        wt_spill::trim_heap();
        rebind_stack_specialize(disk, specialize, before_version.substr(0, before_version.find(' ')),
                                plan.version);
        disk.release_live_hives();
        if (engine != before_version) {
            std::shared_ptr<const wt_spill::SpillBlob> after_blob;
            {
                HiveEdit current(*before_blob);
                current.move_version_index(before_version, engine);
                current.set("ServicingStackVersions", engine, reg_string(access_date(engine)));
                current.set("ServicingStackVersions", "LastWCPVersionToAccessStore", reg_string(engine));
                after_blob = current.finish_to_blob();
            }
            wt_spill::trim_heap();
            disk.replace_hive_blob("COMPONENTS", *before_blob, *after_blob);
        }
        before_blob.reset();
        wt_spill::trim_heap();
        {
            HiveEdit confirmed(*disk.hive_blob("COMPONENTS"));
            need(version_string(confirmed.read("ServicingStackVersions", "LastWCPVersionToAccessStore")) ==
                     engine,
                 "WCP index engine readback mismatch");
            auto key = "DerivedData\\VersionedIndex\\" + engine + "\\ComponentFamilies\\";
            for (const auto &[member, flags] : indexed)
                need(confirmed.read(key + member, "") == reg_dword(flags),
                     "WCP family registration not persisted");
        }
        wt_spill::trim_heap();
        report["component_index_version"] = engine;
        report["verified_index_entries"] = Json::UInt64(indexed.size());
        report["specialize_providers"] = Json::UInt64(specialize.size());
    }
    report["verified_engine_views"] = Json::UInt64(active_stacks.size());
    report["stack_version"] = plan.version;
    report["package"] = plan.root;
    report["files"] = Json::UInt64(files);
    report["bytes"] = Json::UInt64(bytes);
    report["projected_files"] = Json::UInt64(live_files);
    report["directory_actions"] = Json::UInt64(dirs);
    report["components"] = Json::UInt64(assemblies);
    report["scope"] = install ? "servicing_stack_install" : "servicing_stack_staging";
    report["servicing_applied"] = false;
    if (!disk.fast_build())
        disk.flush_catalogs();
    return report;
}

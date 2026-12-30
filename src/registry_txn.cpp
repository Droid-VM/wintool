#include "registry_txn.hpp"
#include "delta.hpp"
#include "cbs.hpp"
#include "catalog.hpp"
#include "pe_version.hpp"
#include "csi_paths.hpp"
#include "csi_mark.hpp"
#include "file_security.hpp"
#include "inf_media.hpp"
#include "windows_guid.hpp"
#include "mof_schema.hpp"
#include "mof_tpm.hpp"
#include "mof_compiler.hpp"
#include "perf_ini.hpp"
#include "spill_store.hpp"
#include "sysprep.hpp"
#include <ctime>
#include <map>
#include <unordered_map>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <thread>
#include <charconv>
#include <set>
#include <tuple>
#include <array>
#include <openssl/evp.h>
#include "driver_inf.hpp"
#include "inf.hpp"
#include <stdexcept>

namespace {
using S = std::string;
using Bytes = std::vector<uint8_t>;
void need(bool v, const char *m) {
    if (!v)
        throw std::runtime_error(m);
}
struct State {
    std::shared_ptr<const wt_spill::SpillBlob> original; // empty for a live hive
    std::shared_ptr<HiveEdit> owned;
    HiveEdit &edit;
    bool live = false;
    explicit State(std::shared_ptr<const wt_spill::SpillBlob> raw)
        : original(std::move(raw)), owned(std::make_shared<HiveEdit>(*original)), edit(*owned) {}
    // The hive install_checkpoint keeps open across transactions.
    explicit State(std::shared_ptr<HiveEdit> shared) : owned(std::move(shared)), edit(*owned), live(true) {
        edit.begin_transaction();
    }
    ~State() {
        if (live)
            edit.end_transaction();
    }
    State(const State &) = delete;
    State &operator=(const State &) = delete;
};
// A registered MOF is retained (the caller has proven it byte-identical to its
// registered, signed predecessor, so Windows does not recompile it). Check that
// every class it declares is stored. A stored class may differ: classes shared
// by several MOFs (WPP CtlGuid, EventTrace, PlugPlay) keep the last compiled
// definition. Instances (provider registrations) were compiled with the
// predecessor and cannot be compared this way.
// A component's retained MOFs are compiled together in autorecover order: a class
// two of them declare differently (MSFT_NetImPlatAdapter in MsNetImPlatform.mof
// and NetSwitchTeam.mof) is stored as the last one compiled it.
std::vector<wmi::MofSource> parse_retained_mof_batch(const std::vector<std::span<const uint8_t>> &sources) {
    std::vector<wmi::MofSource> mofs;
    for (const auto &s : sources) {
        mofs.push_back(wmi::parse_mof(s));
        need(!mofs.back().instances.empty() || !mofs.back().classes.empty(), "retained MOF declares nothing");
        if (mofs.back().classes.empty())
            mofs.pop_back();
    }
    if (mofs.empty())
        return mofs;
    // Only a class's last declaration is stored; an earlier one (MSFT_NetImPlatAdapter
    // in MsNetImPlatform.mof, before NetSwitchTeam.mof adds NumberOfFailures) was
    // updated by it, with its subclasses.
    std::set<std::pair<wmi::U16, wmi::U16>> later;
    for (auto m = mofs.rbegin(); m != mofs.rend(); ++m)
        std::erase_if(m->classes, [&](const wmi::MofClass &cls) {
            return !later.emplace(wmi::folded(cls.name_space), wmi::folded(cls.name)).second;
        });
    return mofs;
}
void verify_retained_mof_batch(wmi::Repository &repo, const std::vector<wmi::MofSource> &mofs) {
    if (mofs.empty())
        return;
    std::vector<const wmi::MofSource *> order;
    order.reserve(mofs.size());
    for (const auto &m : mofs)
        order.push_back(&m);
    auto report = wmi::compile_mof_classes(repo, order, 0);
    // A MOF the image never compiled offline (EventTracingManagement.mof: none of
    // its classes is in the base repository) stays uncompiled; a partial set is not.
    need(report.added == 0 || (report.changed == 0 && report.unchanged == 0),
         "retained MOF classes are missing from the WMI repository");
}
void verify_retained_mof_classes(ServicingDisk &disk, const std::vector<std::span<const uint8_t>> &sources) {
    auto mofs = parse_retained_mof_batch(sources);
    if (mofs.empty())
        return;
    const S root = "/Windows/System32/wbem/Repository/";
    auto file = [&](const char *leaf) { return disk.read(root + leaf, 256U << 20); };
    wmi::Repository repo({file("MAPPING1.MAP"), file("MAPPING2.MAP"), file("MAPPING3.MAP")}, file("INDEX.BTR"),
                         file("OBJECTS.DATA"));
    verify_retained_mof_batch(repo, mofs);
}
void verify_retained_mof_classes(ServicingDisk &disk, std::span<const uint8_t> source) {
    verify_retained_mof_classes(disk, std::vector<std::span<const uint8_t>>{source});
}
// A source's entry in the autorecover list: its directory macro as the
// variable CSI writes, the rest lower case
// ("%windir%\system32\wbem\ja-jp\cimwin32.mfl", "%ProgramFiles%\windows defender\...").
S autorecover_name(const S &dir, const S &leaf) {
    static const std::pair<std::string_view, std::string_view> roots[] = {
        {"$(runtime.wbem)\\", "%windir%\\system32\\wbem\\"},
        {"$(runtime.system32)\\", "%windir%\\system32\\"},
        {"$(runtime.programfiles)\\", "%ProgramFiles%\\"}};
    for (auto [macro, var] : roots)
        if (dir.starts_with(macro))
            return S(var) + dir.substr(macro.size()) + leaf;
    throw std::runtime_error("MOF source outside the autorecover roots: " + dir + leaf);
}
// The manifest form of a file digest: base64 of its SHA-256.
S base64_sha256(std::span<const uint8_t> bytes) {
    unsigned char hash[32], encoded[45]{};
    unsigned length = 0;
    need(EVP_Digest(bytes.data(), bytes.size(), hash, &length, EVP_sha256(), nullptr) && length == 32 &&
             EVP_EncodeBlock(encoded, hash, 32) == 44,
         "cannot hash file");
    return reinterpret_cast<const char *>(encoded);
}
uint32_t number(const std::optional<HiveValue> &v) {
    need(v && v->type == 4 && v->bytes.size() == 4, "invalid offline control-set number");
    uint32_t n = 0;
    for (unsigned i = 0; i < 4; ++i)
        n |= uint32_t(v->bytes[i]) << (8 * i);
    return n;
}
S ascii_sz(const std::optional<HiveValue> &v) {
    need(v && (v->type == 1 || v->type == 2) && v->bytes.size() >= 2 && !(v->bytes.size() % 2),
         "invalid offline registry path");
    const auto &b = v->bytes;
    S out;
    for (size_t i = 0; i + 2 < b.size(); i += 2) {
        need(b[i] >= 32 && b[i] < 127 && b[i + 1] == 0, "unsupported registry path encoding");
        out += char(b[i]);
    }
    need(!b.back() && !b[b.size() - 2], "unterminated offline registry path");
    return out;
}
std::array<unsigned, 4> parse_version(const S &s, size_t parts) {
    std::array<unsigned, 4> parsed{};
    size_t pos = 0;
    for (size_t i = 0; i < parts; ++i) {
        auto end = i + 1 == parts ? s.size() : s.find('.', pos);
        need(end != s.npos && end > pos, "invalid Windows component winner version");
        auto [p, e] = std::from_chars(s.data() + pos, s.data() + end, parsed[i]);
        need(e == std::errc{} && p == s.data() + end && parsed[i] <= 65535,
             "invalid Windows winner version");
        pos = end + 1;
    }
    return parsed;
}
S active_component_families(const HiveEdit &edit) {
    auto current = ascii_sz(edit.read("ServicingStackVersions", "LastWCPVersionToAccessStore"));
    need(!current.empty() && current.size() < 128 &&
             current.find_first_not_of(
                 "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz. ()-_") == current.npos,
         "invalid active CSI index version");
    auto parent = "DerivedData\\VersionedIndex\\" + current + "\\ComponentFamilies";
    need(edit.has_key(parent), "active component family index not present");
    return parent;
}
S staged_family_version(const HiveEdit &inventory, const S &family,
                        const std::array<unsigned, 4> &wanted, bool before = false) {
    std::array<unsigned, 4> best{};
    S result;
    for (const auto &key : inventory.children(family)) {
        if (!key.starts_with("v!"))
            continue;
        // A version key without flags is no staged member: x64 26200.8037 has
        // microsoft.hostcompute.powershell.cmdlets v!10.0.26100.1 bare, and
        // DISM leaves it so when it adds 8972 (0x46).
        auto flags = inventory.read(family + "\\" + key, "");
        if (!flags)
            continue;
        auto v = parse_version(key.substr(2), 4);
        if (std::equal(v.begin(), v.begin() + 3, wanted.begin()) &&
            (before ? v < wanted : v <= wanted) && (result.empty() || v > best) &&
            (number(flags) & 0xc0) == 0x40) {
            best = v;
            result = key.substr(2);
        }
    }
    return result;
}
// A changed MOF/MFL source the mof installer compiles into the native WMI
// repository once its file is projected.
struct PendingMofSource {
    S path, digest, label;
    std::vector<wmi::MofInstance> instances; // of the registered predecessor
    std::vector<std::pair<wmi::U16, wmi::U16>> deleted_instances; // likewise
    // A new component's source (a language pack's MFL): compiled whole,
    // its namespaces too, and appended to the autorecover list as this.
    S autorecover;
    // Signed files of its component beside it that it may #include, by
    // folded name: their digests.
    std::map<S, S> includes;
};
bool ngen_tickler = false; // flag_ngen_tickler()
// What register_fusion() left for finish_fusion(): whether an assembly changed,
// and the queues of .NETFramework\NGenQueue that got entries.
bool gac_changed = false;
std::set<S> native_image_queues;
const S ngen_queue = "Microsoft\\.NETFramework\\NGenQueue\\";
// Appends commands to a queue, whose entries are the keys Default\1, 2, ...
void queue_native_images(HiveEdit &edit, const S &side, const std::vector<S> &commands) {
    const S queue = ngen_queue + side + "\\Default";
    unsigned last = 0;
    for (const auto &key : edit.children(queue)) {
        unsigned n = 0;
        auto [end, error] = std::from_chars(key.data(), key.data() + key.size(), n);
        if (error == std::errc{} && end == key.data() + key.size())
            last = std::max(last, n);
    }
    for (const auto &command : commands)
        edit.set(queue + "\\" + std::to_string(++last), "", reg_string(command));
}
// New sources left for compile_deferred_mofs() while defer_new_mofs(true).
std::optional<std::vector<PendingMofSource>> deferred_new_mofs;
// New InboxApplications registrations left for verify_deferred_inbox_apps()
// while defer_new_inbox_checks(true): (leaf, component version, family).
struct PendingInboxCheck {
    S leaf, version, family;
};
std::optional<std::vector<PendingInboxCheck>> deferred_inbox_checks;
// Language resources that installed drivers name but the image does not have yet,
// left for verify_deferred_driver_resources() while defer_new_driver_resources(true).
struct PendingDriverResource {
    CsiIdentity request;
    S language;
    std::array<unsigned, 4> version; // of the driver that names it
};
std::optional<std::vector<PendingDriverResource>> deferred_driver_resources;
// Component records the running language pack created: a component one of its
// staged packages registered first is still new when another installs it
// (wow64 AppID.Resources ja-JP gets CF 0x100 in DISM's).
std::set<std::string> language_pack_records;
} // namespace
struct RegistryTransaction::Impl {
    ServicingDisk &disk;
    std::map<S, std::unique_ptr<State>> states;
    // Sources to compile at commit (in commit order).
    using PendingMof = PendingMofSource;
    std::vector<PendingMof> pending_mofs;
    std::vector<std::vector<wmi::MofSource>> retained_mof_batches;
    std::map<S, S> runtime;
    using Channels = std::map<S, CompiledChannel>;
    std::map<std::pair<S, S>, std::map<S, Channels>> pending_templates;
    std::set<std::pair<S, S>> pending_messages;
    // Event modules of other components whose new build this transaction writes
    // (folded leaf -> the component whose publisher waits for it).
    std::map<S, S> deferred_external_modules;
    std::map<S, S> package_modules; // package_modules()
    // Publisher registrations to write once their compiled template assigns ids.
    std::map<std::pair<S, S>, EventProvider> pending_publishers;
    std::map<std::pair<S,S>,EventTemplateIndex> retained_shared_imports;
    struct PriorEventMessages {
        std::set<S> sites;
        EventMessageBindings bindings;
    };
    std::map<std::pair<S, S>, PriorEventMessages> prior_event_messages;
    std::map<std::pair<S, S>, std::set<S>> setup_exports;
    std::map<std::pair<S, S>, std::map<uint32_t, S>> pending_perf_texts;
    std::vector<PerfExpansion> perf_expansions;
    std::map<std::pair<S, S>, Bytes> previous_transports;
    // Transports an update adds (kd_02_1d0f.dll, 7309): projected by their manifest
    // only; offline DISM leaves the ESP set as it was.
    std::set<std::pair<S, S>> added_transports;
    // Components whose unsupported declarations equal their installed
    // predecessor's and are kept as they are (com-dtc-runtime 7920).
    std::set<S> retained_actions;
    // image add-package (DISM /Add-Package of a Feature on Demand): a new
    // component registers the firewall rules it declares, and a new deployment
    // gets the p! mark and the CF flags of the Microsoft-serviced store.
    bool feature = false;
    bool expand_store = false;
    std::optional<CsiPaths> layout;
    std::map<S, S> previous_winners;
    std::map<S, std::vector<S>> pnp_resource_claims;
    std::map<S, MediaInfContract> included_media_predecessors;
    std::map<S, std::map<S,HiveValue>> included_media_claims;
    std::map<S, std::set<S>> included_media_live_keys;
    // Mutable defaults a component newly declares in a kept key ("key\\name",
    // lowercase): written when absent, unlike retained defaults.
    std::map<S, std::set<S>> new_registry_defaults;
    std::map<S, std::map<S, RegistryEntry>> previous_registry_values; // registry_declaration_update
    // Values an updated component no longer declares, by component (lowercase key -> names).
    std::map<S, std::map<S, std::set<S>>> retired_registry_values;
    // Services a component moves to another svchost group (memberships_move_service_groups).
    std::map<S, std::vector<ServiceGroupMove>> service_group_moves;
    // Components whose legacy service ACL declaration ("((A;") changed: the
    // service installer writes the new one.
    std::set<S> legacy_acl_updates;
    // Opaque WCM schemas whose changed declaration is recompiled (wcm_compiled_metadata).
    std::set<S> recompiled_wcm;
    // Components whose WCM schema family is new to the image, compiled from scratch.
    std::set<S> new_wcm_families;
    struct SelectedDriverModel {
        std::set<S> hardware, strings;
        // Configuration keys (model\properties\{guid}\nnnn, folded) whose new
        // declaration replaces the carried value.
        std::set<S> refreshed;
        // Configuration keys the new INF no longer declares: not carried.
        std::set<S> dropped;
    };
    std::map<S, SelectedDriverModel> selected_driver_models;
    // WINEVT publishers registered here; commit lists them in the EventLog sessions.
    std::set<S> written_publishers;
    unsigned control = 0;
    size_t entries = 0, keys = 0, assemblies = 0, file_refs = 0;
    // older_branches: those of newer_winners that lost to a NonSxS family's
    // newer active version branch (installed all the same).
    size_t winners = 0, newer_winners = 0, older_branches = 0;
    bool superseded_components = false;
    // spare_live_declarations(): the values ("hive\\key", lowercase names) and the
    // "task ", "service " and "publisher " names an uninstall must leave.
    std::map<S, std::set<S>> spared_values;
    std::set<S> spared;
    std::set<S> kept_files; // component/file a staging left as the store keeps it
    // Component records with a WinSxS\Backup file flag (0x40), by store name
    // without version and hash; built on first use.
    std::optional<std::map<S, std::vector<S>>> backup_flagged;
    size_t deployments = 0, ownership_edges = 0, source_marks = 0, installed_marks = 0;
    std::optional<uint32_t> package_state;
    S staged_identity;
    std::optional<bool> whole_aces;
    explicit Impl(ServicingDisk &d) : disk(d) {}
    bool committed = false;
    std::set<S> suspended_changed;
    // A live hive changed by a transaction that did not commit cannot be
    // rolled back: poison the cache so the checkpoint fails as a whole.
    ~Impl() {
        if (!committed) {
            bool dirty = !suspended_changed.empty();
            for (auto &[name, s] : states)
                if (s && s->live && s->edit.changed()) {
                    dirty = true;
                    break;
                }
            if (dirty)
                disk.poison_live_hives();
        }
    }
    // 28000 (26H1) stores a generic container ACE of a key whole, mapped to
    // concrete rights with its inheritance flags; earlier builds split it.
    bool whole_generic_registry_aces() {
        if (!whole_aces) {
            auto v = state("SOFTWARE").edit.read("Microsoft\\Windows NT\\CurrentVersion", "CurrentBuild");
            uint32_t build = 0;
            if (v && (v->type == 1 || v->type == 2)) {
                auto t = reg_text(*v);
                std::from_chars(t.data(), t.data() + t.size(), build);
            }
            whole_aces = build >= 28000;
        }
        return *whole_aces;
    }
    State &state(const S &name) {
        auto &p = states[name];
        if (!p) {
            auto live = disk.live_hive(name);
            p = live ? std::make_unique<State>(std::move(live)) : std::make_unique<State>(disk.hive_blob(name));
        }
        return *p;
    }
    // Boot-critical driver packages (pci, usbport, stornvme, BasicRender, ...)
    // are registered in SYSTEM\DriverDatabase, the others in the DRIVERS hive.
    // The two INF sets are disjoint (190 and 197 INFs in the base and the
    // reference), and an update keeps an INF in the database that has it.
    S driver_hive(const S &inf) {
        if (!inf.empty() && state("SYSTEM").edit.has_key("DriverDatabase\\DriverInfFiles\\" + inf))
            return "SYSTEM";
        return "DRIVERS";
    }
    void select_control() {
        if (control)
            return;
        control = number(state("SYSTEM").edit.read("Select", "Current"));
        need(control && control <= 999, "invalid active control set");
    }
    // The architecture of the native components beside this one. A pure x86, an
    // msil or a wow64 component (the .NET Framework has all three on arm64 too)
    // does not tell it; the image's own environment does.
    S native_arch(const S &arch) {
        if (arch == "amd64" || arch == "arm64")
            return arch;
        if (arch == "arm64.x86" || arch == "arm64.arm")
            return "arm64";
        select_control();
        char cs[24];
        std::snprintf(cs, sizeof cs, "ControlSet%03u", control);
        auto v = state("SYSTEM").edit.read(S(cs) + "\\Control\\Session Manager\\Environment", "PROCESSOR_ARCHITECTURE");
        if (!v || (v->type != 1 && v->type != 2))
            return arch == "wow64" ? "amd64" : "arm64";
        const auto name = reg_text(*v); // "amd64" offline, "AMD64" once booted
        return name == "amd64" || name == "AMD64" ? "amd64" : "arm64";
    }
    void read_runtime(const S &arch) {
        if (!layout)
            layout = CsiPaths::installed(state("SOFTWARE").edit);
        runtime = layout->registry_macros(arch);
    }
    // A path as value name (SdbUpdates\ManifestedMergeStubSdbs:
    // $(runtime.windows)\AppPatch\MergeSdbFilesSource\sysMerge.sdb) is stored
    // expanded. Left as declared, Windows could not merge its compatibility
    // database, and no packaged application started.
    S value_name(const S &name, const S &arch) {
        if (name.find("$(") == S::npos)
            return name;
        read_runtime(arch);
        return registry_value_name(name, runtime);
    }
    // Folded names, for a comparison with those in a hive.
    std::set<S> value_names(const std::set<S> &names, const S &arch) {
        std::set<S> result;
        for (const auto &name : names) {
            auto stored = value_name(name, arch);
            for (auto &x : stored)
                if (x >= 'A' && x <= 'Z')
                    x += 32;
            result.insert(std::move(stored));
        }
        return result;
    }
};
RegistryTransaction::RegistryTransaction(ServicingDisk &d) : impl(std::make_unique<Impl>(d)) {}
RegistryTransaction::~RegistryTransaction() = default;
namespace {
HiveValue merge_multi(HiveValue next, const std::optional<HiveValue> &old) {
    if (!old)
        return next;
    auto items = registry_multi_items(next);
    auto extra = registry_multi_items(*old);
    for (auto &item : extra)
        if (std::find(items.begin(), items.end(), item) == items.end())
            items.push_back(std::move(item));
    HiveValue result{7, {}};
    for (auto &item : items)
        result.bytes.insert(result.bytes.end(), item.begin(), item.end());
    if (result.bytes.empty())
        result.bytes.resize(2);
    result.bytes.resize(result.bytes.size() + 2);
    return result;
}
std::pair<uint64_t, uint64_t> driver_version(const HiveValue &v) {
    need(v.type == 3 && v.bytes.size() == 48 && v.bytes[0] == 255 && v.bytes[1] == 255,
         "unsupported driver version record");
    auto u64 = [&](unsigned pos) {
        uint64_t n = 0;
        for (unsigned i = 0; i < 8; ++i)
            n |= uint64_t(v.bytes[pos + i]) << (8 * i);
        return n;
    };
    return {u64(24), u64(32)};
}
S folded(S s) {
    for (auto &x : s)
        if (x >= 'A' && x <= 'Z')
            x += 32;
    return s;
}
void append_service_names(HiveEdit &sw, const S &key, const S &group, const std::vector<S> &services,
                          bool first = false) {
    auto prior = sw.read(key, group);
    auto items = prior ? registry_multi_items(*prior) : std::vector<Bytes>{};
    auto size = items.size();
    for (const auto &entry : services) {
        unsigned matches = 0;
        for (const auto &item : items)
            if (folded(reg_text({1, item})) == folded(entry))
                ++matches;
        need(matches <= 1, "duplicate service list registration");
        if (!matches)
            items.insert(first ? items.begin() : items.end(), reg_utf16(entry));
    }
    if (size == items.size())
        return;
    Bytes encoded;
    for (const auto &item : items)
        encoded.insert(encoded.end(), item.begin(), item.end());
    encoded.resize(encoded.size() + 2);
    sw.replace(key, group, {7, std::move(encoded)});
}
void append_svchost_members(HiveEdit &sw, const S &group, const std::vector<S> &services, bool first = false) {
    append_service_names(sw, "Microsoft\\Windows NT\\CurrentVersion\\Svchost", group, services, first);
}
// A Start Menu shortcut whose declared resource strings changed (ODBC
// Administrator 7019 for WOW64: %systemroot%\system32\odbcint.dll instead of
// $(runtime.system32)). The link is a file of the component, delivered with the
// update; the installed one must carry the old declaration's strings (no ID list,
// no link info). The folder's desktop.ini names the shortcut "@<path>,-<id>" from
// its displayResource "<path>,<id>", written as declared: an online x64 26100
// store has "@%systemroot%\system32\odbcint.dll,-1693" after 7019.
void update_start_menu_shortcut(ServicingDisk &disk, const ShortcutChange &ch) {
    auto get = [](const std::map<S, S> &m, const char *k) {
        auto it = m.find(k);
        return it == m.end() ? S() : it->second;
    };
    const S dir = get(ch.after, "destinationPath"), name = get(ch.after, "destinationName");
    const S prefix = "$(runtime.startmenu)\\programs";
    need(folded(dir).starts_with(prefix) && dir == get(ch.before, "destinationPath") &&
             name == get(ch.before, "destinationName") && folded(name).ends_with(".lnk") &&
             name.find_first_of("\\/") == S::npos,
         "unsupported Start Menu shortcut location");
    S folder = dir.substr(prefix.size());
    std::replace(folder.begin(), folder.end(), '\\', '/');
    while (folder.starts_with("/"))
        folder.erase(0, 1);
    const S base = "/ProgramData/Microsoft/Windows/Start Menu/Programs/";
    const S rel = folder.empty() ? name : folder + "/" + name;
    const auto lnk = disk.read(base + rel, 1U << 20);
    auto u32 = [&](size_t p) {
        need(p + 4 <= lnk.size(), "truncated shell link");
        return uint32_t(lnk[p]) | uint32_t(lnk[p + 1]) << 8 | uint32_t(lnk[p + 2]) << 16 | uint32_t(lnk[p + 3]) << 24;
    };
    static const uint8_t clsid[16] = {0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46};
    const uint32_t flags = u32(20);
    need(u32(0) == 0x4c && std::equal(clsid, clsid + 16, lnk.begin() + 4) && !(flags & 3) && (flags & 0x80) &&
             (flags & 0x4) && (flags & 0x40),
         "unsupported shell link layout");
    // StringData: NAME, RELATIVE_PATH, WORKING_DIR, ARGUMENTS, ICON_LOCATION.
    size_t at = 76;
    std::map<uint32_t, S> text;
    for (uint32_t bit : {0x4U, 0x8U, 0x10U, 0x20U, 0x40U}) {
        if (!(flags & bit))
            continue;
        need(at + 2 <= lnk.size(), "truncated shell link string");
        size_t n = lnk[at] | size_t(lnk[at + 1]) << 8;
        need(at + 2 + 2 * n <= lnk.size(), "truncated shell link string");
        S s;
        for (size_t i = 0; i < n; ++i) {
            uint16_t c = lnk[at + 2 + 2 * i] | uint16_t(lnk[at + 3 + 2 * i]) << 8;
            need(c >= 0x20 && c < 0x7f, "unsupported shell link text");
            s += char(c);
        }
        text[bit] = s;
        at += 2 + 2 * n;
    }
    // The installed strings follow the old declaration, with $(runtime.system32)
    // written as the link's working directory.
    need(get(ch.before, "workingDirectory") == "$(runtime.system32)" &&
             get(ch.after, "workingDirectory") == "$(runtime.system32)" && text.contains(0x10),
         "unsupported shortcut working directory");
    const S sys = text[0x10];
    auto expand = [&](S v) {
        for (size_t p; (p = folded(v).find("$(runtime.system32)")) != S::npos;)
            v.replace(p, 19, sys);
        return v;
    };
    auto icon = [&](const S &v, S &path) {
        auto comma = v.rfind(',');
        need(comma != S::npos && comma + 1 < v.size(), "unsupported shortcut icon location");
        path = v.substr(0, comma);
        return std::stoi(v.substr(comma + 1));
    };
    S old_icon, new_icon;
    const int old_index = icon(get(ch.before, "iconPath"), old_icon), new_index = icon(get(ch.after, "iconPath"), new_icon);
    need(text[0x4] == expand(get(ch.before, "description")) && text[0x40] == expand(old_icon) &&
             int32_t(u32(56)) == old_index && new_index == old_index,
         ("installed shortcut differs from its signed declaration: " + rel).c_str());
    // The link itself is a file of the component, delivered in the update and
    // projected with its other files (hard-linked into the Start Menu).
    // desktop.ini: "<name>=@<path>,-<id>" from displayResource "<path>,<id>".
    const S old_display = get(ch.before, "displayResource"), new_display = get(ch.after, "displayResource");
    if (old_display == new_display)
        return;
    const S ini_rel = folder.empty() ? S("desktop.ini") : folder + "/desktop.ini";
    const auto ini = disk.read(base + ini_rel, 1U << 20);
    const bool utf16 = ini.size() >= 2 && ini[0] == 0xff && ini[1] == 0xfe;
    S body;
    if (utf16) {
        need(ini.size() % 2 == 0, "unsupported desktop.ini encoding");
        for (size_t i = 2; i < ini.size(); i += 2) {
            need(!ini[i + 1] && ini[i], "unsupported desktop.ini text");
            body += char(ini[i]);
        }
    } else {
        need(!ini.empty() &&
                 !(ini.size() >= 2 && ((ini[0] == 0xfe && ini[1] == 0xff) ||
                                       (ini.size() >= 3 && ini[0] == 0xef && ini[1] == 0xbb && ini[2] == 0xbf))),
             "unsupported desktop.ini encoding");
        for (uint8_t b : ini) {
            need(b == '\t' || b == '\r' || b == '\n' || (b >= 0x20 && b < 0x7f),
                 "unsupported desktop.ini text");
            body += char(b);
        }
    }
    auto localized = [&](const S &display) {
        S path;
        int id = icon(display, path);
        need(id > 0, "unsupported shortcut display resource");
        return "@" + path + ",-" + std::to_string(id);
    };
    S old_path;
    const int old_id = icon(old_display, old_path);
    const S key = folded(name) + "=";
    size_t found = S::npos, count = 0;
    for (size_t p = 0; p < body.size();) {
        auto end = body.find("\r\n", p);
        auto line = body.substr(p, end == S::npos ? S::npos : end - p);
        if (folded(line).starts_with(key)) {
            found = p;
            ++count;
        }
        if (end == S::npos)
            break;
        p = end + 2;
    }
    need(count == 1, "shortcut is not named once in its desktop.ini");
    auto end = body.find("\r\n", found);
    auto value = body.substr(found + key.size(), (end == S::npos ? body.size() : end) - found - key.size());
    auto leaf = old_path.substr(old_path.rfind('\\') + 1);
    need(value.starts_with("@") && folded(value).ends_with(folded("\\" + leaf + ",-" + std::to_string(old_id))),
         ("desktop.ini entry differs from its signed declaration: " + name).c_str());
    body.replace(found + key.size(), value.size(), localized(new_display));
    Bytes out;
    if (utf16) {
        out = {0xff, 0xfe};
        for (char c : body) {
            out.push_back(uint8_t(c));
            out.push_back(0);
        }
    } else {
        out.assign(body.begin(), body.end());
    }
    disk.replace_start_menu(ini_rel, ini, out);
}
// Drop a moved or removed service from its previous svchost group's list, if it
// is there. A group without services goes (DISM /Disable-Feature IIS-FTPSvc
// deletes the ftpsvc value; IsoEnvBroker's group is gone on an online 28000.3782
// system whose later updates no longer have the component).
void remove_svchost_member(HiveEdit &sw, const S &group, const S &service) {
    const S key = "Microsoft\\Windows NT\\CurrentVersion\\Svchost";
    auto prior = sw.read(key, group);
    if (!prior || prior->type != 7)
        return;
    auto items = registry_multi_items(*prior);
    if (!std::erase_if(items, [&](const Bytes &item) { return folded(reg_text({1, item})) == folded(service); }))
        return;
    if (items.empty()) {
        sw.retire_list(key, group);
        return;
    }
    Bytes encoded;
    for (const auto &item : items)
        encoded.insert(encoded.end(), item.begin(), item.end());
    encoded.resize(encoded.size() + 2);
    sw.replace(key, group, {7, std::move(encoded)});
}

// A Chinese image can install a Chinese printer resource for one INF and
// only its configured fallback for another. Resolve each signed family
// separately; never infer a fallback merely from an en-US directory.
S staged_localized_resource(const HiveEdit &inventory, const S &index, const HiveEdit &system,
                            const S &mui, const HiveEdit &software, const CsiIdentity &request,
                            S culture, const std::array<unsigned, 4> &wanted, bool live_driver) {
    std::set<S> visited;
    for (;;) {
        culture = folded(culture);
        need(!culture.empty() && culture.size() <= 85 &&
                 culture.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") == culture.npos &&
                 visited.size() < 8 && visited.insert(culture).second,
             "invalid staged UI language fallback chain");
        std::vector<S> scopes{request.scope};
        if (request.scope.empty())
            scopes.push_back("nonSxS");
        std::optional<CsiIdentity> found;
        bool registered = false;
        for (const auto &scope : scopes) {
            auto id = request;
            id.language = culture;
            id.scope = scope;
            auto family = index + "\\" + id.family_name();
            if (!inventory.has_key(family))
                continue;
            registered = true;
            id.version = staged_family_version(inventory, family, wanted);
            // A nonSxS family has one projected version; the dependency's version
            // is a floor. A satellite newer than the request (c_generic.inf 8521
            // with its zh-CN c_generic.inf.Resources 8972) is the one it binds to.
            if (id.version.empty() && folded(scope) == "nonsxs")
                id.version = staged_family_version(inventory, family, {wanted[0], wanted[1], wanted[2], ~0u});
            if (id.version.empty())
                continue;
            need(!found, "ambiguous staged localization scope");
            found = std::move(id);
        }
        if (found) {
            if (visited.size() > 1 && live_driver) {
                auto key = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" +
                           found->family_name() + "\\" + std::to_string(wanted[0]) + "." +
                           std::to_string(wanted[1]);
                need(software.read(key, "") == reg_string(found->version) &&
                         software.read(key, found->version) == HiveValue{3, {1}},
                     "driver localization fallback is not the registered winner");
            }
            return found->store_name();
        }
        if (registered)
            throw std::runtime_error("registered localization family has no compatible staged version: " +
                                     request.name + " " + culture);
        auto fallback = system.read(mui + "\\" + culture, "DefaultFallback");
        if (!fallback || fallback->type != 1)
            throw std::runtime_error("staged localization dependency missing for " + request.name +
                                     " / " + culture);
        culture = reg_text(*fallback);
    }
}
// Whether an INF's Active package (folded) is the one of the image's own
// architecture, which an x86 package staged for x86 clients never replaces.
bool native_driver_package(const S &active, const S &inf) {
    return active.starts_with(inf + "_arm64_") || active.starts_with(inf + "_amd64_");
}
} // namespace
void RegistryTransaction::require_driver_upgrade(const CbsComponent &d) {
    need(!d.driver_inf.empty() && !d.driver_repository.empty(), "incomplete driver metadata");
    if (d.inf_staged_driver) {
        // No manifest version to compare: stage_inf_driver checks the new INF.
        need(!d.device_install, "INF-staged driver with a device installation");
        return;
    }
    if (d.device_install) {
        // A factory image can require publishing the INF without having a
        // device instance to reconfigure. Never report completion if an
        // installed or matching device would require an offline reinstall.
        const S prefix = "hkey_local_machine\\system\\driverdatabase\\deviceids\\";
        std::set<S> ids;
        for (const auto &key : d.registry) {
            auto path = folded(key.name);
            if (path.starts_with(prefix))
                ids.insert(path.substr(prefix.size()));
        }
        need(!ids.empty(), "extended driver has no verified device IDs");
        auto &sys = impl->state("SYSTEM").edit;
        impl->select_control();
        size_t count = 0;
        for (const auto &cs : sys.children("")) {
            auto k = folded(cs);
            if (k.size() != 13 || !k.starts_with("controlset") ||
                k.find_first_not_of("0123456789", 10) != S::npos)
                continue;
            S tree = cs + "\\Enum";
            if (!sys.has_key(tree))
                continue;
            for (const auto &bus : sys.children(tree))
                for (const auto &model : sys.children(tree + "\\" + bus)) {
                    auto device = tree + "\\" + bus + "\\" + model;
                    for (const auto &instance : sys.children(device)) {
                        need(++count <= 65536, "excessive offline device inventory");
                        auto node = device + "\\" + instance;
                        bool match = ids.contains(folded(bus + "\\" + model));
                        for (auto field : {"HardwareID", "CompatibleIDs"})
                            if (auto val = sys.read(node, field)) {
                                for (const auto &one : registry_multi_items(*val))
                                    if (ids.contains(folded(ascii_sz(HiveValue{1, one}))))
                                        match = true;
                            }
                        if (auto drv = sys.read(node, "Driver")) {
                            auto key = ascii_sz(drv);
                            need(key.find('/') == key.npos && key.find(':') == key.npos,
                                 "invalid offline device class binding");
                            if (auto inf = sys.read(cs + "\\Control\\Class\\" + key, "InfPath"))
                                match |= folded(ascii_sz(inf)) == d.driver_inf;
                        }
                        if (match)
                            throw std::runtime_error("device instance requires explicit reinstall: " +
                                                     node);
                    }
                }
        }
    }
    auto &edit = impl->state(impl->driver_hive(d.driver_inf)).edit;
    need(edit.has_key("DriverDatabase"), "missing offline driver database");
    const S packages = "DriverDatabase\\DriverPackages\\", target = packages + d.driver_repository;
    std::optional<HiveValue> version, signer, provider;
    for (const auto &k : d.registry) {
        auto path = machine_key(k.name, 1);
        if (path.hive != "DRIVERS" || folded(path.key) != folded(target))
            continue;
        for (const auto &v : k.entries) {
            auto n = folded(v.name);
            if (n == "version")
                version = driver_registry_data(v, {});
            else if (n == "signerscore")
                signer = driver_registry_data(v, {});
            else if (n == "provider")
                provider = driver_registry_data(v, {});
        }
    }
    need(version && signer && provider, "missing driver version, signer rank or provider");
    auto next = driver_version(*version);
    auto score = number(signer);
    auto active = edit.read("DriverDatabase\\DriverInfFiles\\" + d.driver_inf, "Active");
    if (!active)
        return;
    auto repo = folded(ascii_sz(active));
    // The INF's Active entry is shared by every architecture: an x86 print
    // driver (x86_dual_ntprint.inf) is staged next to the active arm64 one.
    if ((d.assembly.arch != "arm64" && repo.starts_with(d.driver_inf + "_arm64_")) ||
        (d.assembly.arch != "amd64" && repo.starts_with(d.driver_inf + "_amd64_")))
        return;
    if (!repo.starts_with(d.driver_inf + "_" + d.assembly.arch + "_") || repo.find_first_of("/\\:") != repo.npos)
        throw std::runtime_error("active driver is not the same INF family: " + d.identity + " active " + repo);
    auto prior = edit.read(packages + repo, "Version"),
         old_score = edit.read(packages + repo, "SignerScore");
    need(prior && old_score && edit.read(packages + repo, "Provider") == provider,
         "cannot compare active driver publisher/rank");
    auto old = driver_version(*prior);
    need(std::equal(version->bytes.begin() + 8, version->bytes.begin() + 24, prior->bytes.begin() + 8),
         "driver class changed");
    if (repo == d.driver_repository)
        need(old == next && score == number(old_score), "conflicting driver repository version");
    else
        need(score < number(old_score) || (score == number(old_score) && next > old),
             "ambiguous or lower priority inbox driver replacement");
}
std::map<S, bool> RegistryTransaction::prepare_nested_driver(const CbsComponent &c,
                                                             std::span<const uint8_t> dictionary) {
    need(!c.driver_inf.empty() && !c.driver_repository.empty() && !c.boot_recovery &&
             (c.assembly.arch == "arm64" || c.assembly.arch == "amd64" || c.assembly.arch == "x86" ||
              c.assembly.arch == "arm") &&
             c.assembly.type == "dualModeDriver",
         "unrecognized nested driver deployment");
    auto old = c.assembly;
    auto choice = impl->previous_winners.find(c.identity);
    need(choice != impl->previous_winners.end(), "nested driver has no installed predecessor");
    old.version = choice->second;
    auto ver = parse_version(old.version, 4), wanted = parse_version(c.assembly.version, 4);
    need(std::equal(ver.begin(), ver.begin() + 3, wanted.begin()) && ver <= wanted,
         "nested driver has no predecessor in the current build");
    auto &disk = impl->disk;
    auto &drivers = impl->state(impl->driver_hive(c.driver_inf)).edit;
    // The native driver's predecessor is the INF's Active package. The x86
    // one staged for x86 clients is listed next to it in the INF's package
    // list (ntprint.inf: x86_..., arm64_...; Active stays arm64).
    auto prefix = c.driver_inf + "_" + c.assembly.arch + "_";
    S old_repo;
    if (c.assembly.arch == "arm64" || c.assembly.arch == "amd64")
        old_repo = folded(ascii_sz(drivers.read("DriverDatabase\\DriverInfFiles\\" + c.driver_inf, "Active")));
    else if (auto list = drivers.read("DriverDatabase\\DriverInfFiles\\" + c.driver_inf, ""); list && list->type == 7)
        for (const auto &item : registry_multi_items(*list)) {
            auto name = folded(reg_text({1, item}));
            if (!name.starts_with(prefix))
                continue;
            need(old_repo.empty(), "ambiguous predecessor driver repository");
            old_repo = name;
        }
    // x64 8037's repositories nest Amd64 (11 of 12; one amd64).
    const S nest = c.assembly.arch == "arm64" ? "arm64"
                   : c.assembly.arch == "amd64" ? "Amd64"
                   : c.assembly.arch == "arm" ? "arm" : "I386";
    const S spool_arch = c.assembly.arch == "arm64" ? "arm64"
                         : c.assembly.arch == "amd64" ? "x64"
                         : c.assembly.arch == "arm" ? "arm" : "w32x86";
    need(old_repo.starts_with(prefix) && old_repo.size() == prefix.size() + 16 &&
             old_repo.find_first_not_of("0123456789abcdef", prefix.size()) == S::npos,
         "invalid predecessor driver repository");
    const auto stem = old.store_name();
    verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &path) { return disk.read(path, 256U << 20); }, {stem},
                                 dictionary);
    auto xml = disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
    if (xml.size() >= 4 && !memcmp(xml.data(), "DCM\1", 4))
        xml = decode_manifest(dictionary, xml);
    const auto &cs = impl->state("COMPONENTS").edit;
    std::map<S, bool> projections;
    for (const auto &[relative, f] : c.files) {
        if (relative.find('/') == S::npos)
            continue;
        if (c.inf_staged_driver && !f.nested_print_file) {
            // tsprint.inf: arm64\tsprint.dll lives only in WinSxS and its repository.
            projections.emplace(relative, false);
            continue;
        }
        if (!f.nested_print_file)
            throw std::runtime_error("unsupported nested member: " + relative);
        auto flags = number(cs.read("DerivedData\\Components\\" + stem, csi_file_reference(f.name)));
        auto bytes = disk.read("/Windows/WinSxS/" + stem + "/" + relative, 128U << 20);
        if (!(flags == 1 || flags == 0x101 || flags == 0x201) ||
            !manifest_projects_file(xml, stem, folded(f.name), folded(f.destination), bytes, c.assembly.arch))
            throw std::runtime_error("nested printer member differs from its registered predecessor: " + relative);
        S resolved_dest = f.destination;
        if (folded(resolved_dest) == "$(runtime.system32)\\spool\\drivers\\%ws\\3\\")
            resolved_dest = "$(runtime.system32)\\spool\\drivers\\" + spool_arch + "\\3\\";
        projections.emplace(relative,
                            disk.driver_projection(stem, f.name, old_repo,
                                                   disk.destination(resolved_dest, c.assembly.arch)));
    }
    // These implicit directories are part of the package, not spooler setup.
    // Use the existing same-family subdirectory as the security template.
    const S store = "/Windows/WinSxS/", repo = "/Windows/System32/DriverStore/FileRepository/";
    disk.directory(store + c.identity + "/" + nest, disk.directory_security(store + stem + "/" + nest));
    if (c.inf_staged_driver) // a new package folder, secured like the one it replaces
        disk.directory(repo + c.driver_repository, disk.directory_security(repo + old_repo));
    disk.directory(repo + c.driver_repository + "/" + nest,
                   disk.directory_security(repo + old_repo + "/" + nest));
    return projections;
}
std::string RegistryTransaction::inf_staged_repository(const CbsComponent &d) {
    need(d.inf_staged_driver && !d.driver_inf.empty(), "not an INF-staged driver");
    auto &edit = impl->state(impl->driver_hive(d.driver_inf)).edit;
    auto active = edit.read("DriverDatabase\\DriverInfFiles\\" + d.driver_inf, "Active");
    if (!active)
        throw std::runtime_error("INF-staged driver has no active repository: " + d.driver_inf);
    const auto repo = folded(ascii_sz(active));
    const auto prefix = d.driver_inf + "_" + d.assembly.arch + "_";
    if (!(repo.starts_with(prefix) && repo.size() == prefix.size() + 16 &&
          repo.find_first_not_of("0123456789abcdef", prefix.size()) == S::npos))
        throw std::runtime_error("invalid active repository for INF-staged driver: " + repo);
    need(folded(ascii_sz(edit.read("DriverDatabase\\DriverPackages\\" + repo, ""))) == d.driver_inf,
         "INF-staged driver repository registration mismatch");
    return repo;
}
void RegistryTransaction::stage_inf_driver(const CbsComponent &d, std::span<const uint8_t> inf,
                                           uint64_t file_bytes) {
    need(d.inf_staged_driver && !d.driver_repository.empty() && !d.replaced_repository.empty() &&
             d.driver_repository != d.replaced_repository,
         "INF-staged driver has no replacement repository");
    auto &edit = impl->state(impl->driver_hive(d.driver_inf)).edit;
    const S packages = "DriverDatabase\\DriverPackages\\", old_key = packages + d.replaced_repository,
            key = packages + d.driver_repository, inf_key = "DriverDatabase\\DriverInfFiles\\" + d.driver_inf;
    auto prior = edit.read(old_key, "Version");
    need(prior && prior->type == 3 && prior->bytes.size() == 48, "INF-staged driver has no prior version");
    auto next = driver_package_version(driver_inf_version(inf), driver_processor_architecture(d.assembly.arch));
    // Same header (architecture) and class; DriverVer may only move forward.
    need(std::equal(next.begin(), next.begin() + 24, prior->bytes.begin()),
         "INF-staged driver class or architecture changed");
    auto u64 = [](const std::vector<uint8_t> &b, size_t at) {
        uint64_t v = 0;
        for (unsigned i = 0; i < 8; ++i)
            v |= uint64_t(b[at + i]) << (8 * i);
        return v;
    };
    need(u64(next, 32) >= u64(prior->bytes, 32), "INF-staged driver version decreases");
    // The predecessor holds exactly the values a staged package gets (no
    // Configurations or other subkeys), all of them carried but the two recomputed.
    std::set<S> names;
    for (const auto &n : edit.values(old_key))
        names.insert(folded(n));
    const bool has_status = names.contains("statusflags");
    need((names == std::set<S>{"", "provider", "signerscore", "filesize", "statusflags", "version"} ||
          names == std::set<S>{"", "provider", "signerscore", "filesize", "version"}) &&
             edit.children(old_key).empty() && !edit.has_key(key),
         "unexpected INF-staged predecessor package");
    // FileSize is the sum of the package files; the offline store has no PNF.
    std::vector<uint8_t> size(8);
    for (unsigned i = 0; i < 8; ++i)
        size[i] = uint8_t(file_bytes >> (8 * i));
    edit.ensure(key);
    edit.set_security(key, edit.security(old_key));
    for (const auto *n : {"", "Provider", "SignerScore"})
        edit.set(key, n, *edit.read(old_key, n));
    if (has_status)
        edit.set(key, "StatusFlags", *edit.read(old_key, "StatusFlags"));
    edit.set(key, "Version", HiveValue{3, std::move(next)});
    edit.set(key, "FileSize", HiveValue{11, std::move(size)});
    // The INF's registration names the new package, which replaces the old
    // one in its package list (as in the reference).
    need(folded(ascii_sz(edit.read(inf_key, "Active"))) == d.replaced_repository,
         "INF-staged driver is no longer the active package");
    edit.set(inf_key, "Active", reg_string(d.driver_repository));
    auto list = edit.read(inf_key, "");
    need(list && list->type == 7, "INF-staged driver has no package list");
    HiveValue packages_list{7, {}};
    bool replaced = false;
    for (const auto &item : registry_multi_items(*list)) {
        if (folded(reg_text({1, item})) == d.replaced_repository) {
            auto entry = reg_string(d.driver_repository);
            packages_list.bytes.insert(packages_list.bytes.end(), entry.bytes.begin(), entry.bytes.end());
            replaced = true;
        } else
            packages_list.bytes.insert(packages_list.bytes.end(), item.begin(), item.end());
    }
    need(replaced, "INF-staged predecessor missing from its package list");
    packages_list.bytes.resize(packages_list.bytes.size() + 2);
    edit.set(inf_key, "", packages_list);
    edit.retire_driver_package(d.replaced_repository);
    impl->disk.remove_driver_repository(d.replaced_repository);
}
void RegistryTransaction::verify_driver(const CbsComponent &d) const {
    auto &edit = impl->state(impl->driver_hive(d.driver_inf)).edit;
    const S inf_key = "DriverDatabase\\DriverInfFiles\\" + d.driver_inf;
    const auto active = folded(ascii_sz(edit.read(inf_key, "Active")));
    if ((d.assembly.arch == "x86" || d.assembly.arch == "arm") && native_driver_package(active, d.driver_inf)) {
        // Staged for x86 clients: listed, while the native package stays active.
        auto list = edit.read(inf_key, "");
        bool listed = false;
        if (list && list->type == 7)
            for (const auto &item : registry_multi_items(*list))
                listed |= folded(reg_text({1, item})) == d.driver_repository;
        need(listed, "driver INF registration mismatch");
    } else
        need(active == d.driver_repository, "driver INF registration mismatch");
    need(folded(ascii_sz(edit.read("DriverDatabase\\DriverPackages\\" + d.driver_repository, ""))) ==
             d.driver_inf,
         "driver repository registration mismatch");
    if (d.assembly.arch == "arm64" && d.driver_inf == "ks.inf") {
        MediaInfValues declared;
        constexpr std::string_view hklm = "hkey_local_machine\\",
                                   control = "system\\currentcontrolset\\control\\";
        for (const auto &key : d.registry) {
            auto path = folded(key.name);
            if (!path.starts_with(hklm))
                continue;
            path.erase(0, hklm.size());
            if (!path.starts_with(control))
                continue;
            auto kind = path.substr(control.size());
            if (!kind.starts_with("mediacategories\\") && !kind.starts_with("mediainterfaces\\"))
                continue;
            for (const auto &v : key.entries)
                need(declared.emplace(std::pair{path, folded(v.name)}, driver_registry_data(v, {}))
                         .second,
                     "duplicate KS resource in signed manifest");
        }
        const auto inf = impl->disk.read("/Windows/System32/DriverStore/FileRepository/" +
                                             d.driver_repository + "/" + d.driver_inf,
                                         1U << 20);
        std::array<uint8_t, 32> hash{};
        unsigned len = 0;
        need(EVP_Digest(inf.data(), inf.size(), hash.data(), &len, EVP_sha256(), nullptr) &&
                 len == hash.size() && hash == d.files.at(d.driver_inf).digest,
             "installed media INF does not match its signed file digest");
        auto contract = media_inf_declarations(inf);
        need(contract.values == declared,
             "installed KS media INF disagrees with its signed component manifest");
        auto previous = impl->included_media_predecessors.find(d.identity);
        need(previous != impl->included_media_predecessors.end() &&
                 previous->second.device_notifications == contract.device_notifications,
             "included device callback has been added or changed; native rebinding required");
        need(!edit.has_key("DriverDatabase\\DriverPackages\\" + d.driver_repository +
                           "\\Configurations") &&
                 !edit.read("DriverDatabase\\DriverInfFiles\\" + d.driver_inf, "Configurations"),
             "unexpected stand-alone media INF activation");
        const auto &software = impl->state("SOFTWARE").edit;
        if (auto plan = impl->included_media_claims.find(d.identity);
            plan != impl->included_media_claims.end())
            for (const auto &[key, owners] : plan->second)
                need(software.read(key, "Owners") == owners, "included PnP owners readback mismatch");

        for (const auto &[callback, command] : contract.device_notifications)
            need(!software.read("Microsoft\\Windows\\CurrentVersion\\RunOnce", callback),
                 "media driver update has pending device setup");
    }
}
// Write a WINEVT publisher registration from its declaration: the publisher
// values, its channel reference table and the channels it owns. A changed
// declaration (Microsoft-Windows-MF 9444 renames a channel) replaces the table;
// an owned channel the declaration no longer names is removed. A new channel
// gets the defaults Windows writes (reference 1742 image: Application or System
// isolation access, Admin and Operational enabled, Analytic and Debug not).
// Deferred channel ids come from the module's compiled template.
static void write_event_publisher(HiveEdit &edit, const EventProvider &p, const std::map<S, uint32_t> &ids) {
    const S base = "Microsoft\\Windows\\CurrentVersion\\WINEVT\\";
    const S pub = base + "Publishers\\" + p.guid, refs = pub + "\\ChannelReferences";
    std::set<S> owned_before;
    std::map<S, S> spelled;
    if (edit.has_key(refs)) {
        for (const auto &slot : edit.children(refs)) {
            auto name = edit.read(refs + "\\" + slot, "");
            if (edit.read(refs + "\\" + slot, "Flags") == reg_dword(0) && name && name->type == 1) {
                owned_before.insert(folded(reg_text(*name)));
                spelled[folded(reg_text(*name))] = reg_text(*name);
            }
        }
        edit.retire_channel_references(p.guid);
    }
    edit.ensure(pub);
    edit.set(pub, "", reg_string(p.provider));
    edit.set(pub, "ResourceFileName", HiveValue{2, reg_utf16(p.module)});
    edit.set(pub, "MessageFileName", HiveValue{2, reg_utf16(p.message_module.empty() ? p.module : p.message_module)});
    if (!p.parameters.empty())
        edit.set(pub, "ParameterFileName", HiveValue{2, reg_utf16(p.parameters)});
    else
        (void)edit.retire_value(pub, "ParameterFileName");
    if (!p.channels.empty()) {
        edit.ensure(refs);
        edit.set(refs, "Count", reg_dword(uint32_t(p.channels.size())));
    }
    std::set<S> owned_now;
    for (size_t i = 0; i < p.channels.size(); ++i) {
        const auto &ch = p.channels[i];
        uint32_t id = ch.id;
        if (id == UINT32_MAX) {
            auto assigned = ids.find(ch.name);
            need(assigned != ids.end() && assigned->second >= 16 && assigned->second <= 255,
                 "WINEVT channel id not assigned by the compiled template");
            id = assigned->second;
        }
        const S slot = refs + "\\" + std::to_string(i);
        edit.ensure(slot);
        edit.set(slot, "", reg_string(ch.name));
        edit.set(slot, "Id", reg_dword(id));
        edit.set(slot, "Flags", reg_dword(ch.imported ? 1 : 0));
        if (ch.imported)
            continue;
        owned_now.insert(folded(ch.name));
        const S key = base + "Channels\\" + ch.name;
        if (edit.has_key(key)) {
            auto owner = edit.read(key, "OwningPublisher");
            need(owner && owner->type == 1 && folded(reg_text(*owner)) == folded(p.guid),
                 "WINEVT channel is owned by another publisher");
        } else {
            need(ch.isolation != 2 || !ch.access.empty(), "new custom-isolation channel has no access");
            static const S application =
                "O:BAG:SYD:(A;;0x2;;;S-1-15-2-1)(A;;0x2;;;S-1-15-3-1024-3153509613-960666767-3724611135-"
                "2725662640-12138253-543910227-1950414635-4190290187)(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x7;;;SO)"
                "(A;;0x3;;;IU)(A;;0x3;;;SU)(A;;0x3;;;S-1-5-3)(A;;0x3;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)";
            static const S system = "O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x3;;;BO)(A;;0x5;;;SO)(A;;0x1;;;IU)"
                                    "(A;;0x3;;;SU)(A;;0x1;;;S-1-5-3)(A;;0x2;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)";
            edit.ensure(key);
            edit.set(key, "OwningPublisher", reg_string(p.guid));
            edit.set(key, "Enabled", reg_dword(ch.enabled ? uint32_t(*ch.enabled) : uint32_t(ch.type <= 1)));
            edit.set(key, "Isolation", reg_dword(ch.isolation));
            edit.set(key, "ChannelAccess",
                     reg_string(!ch.access.empty() ? ch.access : ch.isolation == 1 ? system : application));
        }
        edit.set(key, "Type", reg_dword(ch.type));
        edit.set(key, "Isolation", reg_dword(ch.isolation));
        if (ch.enabled)
            edit.set(key, "Enabled", reg_dword(uint32_t(*ch.enabled)));
        if (!ch.access.empty())
            edit.set(key, "ChannelAccess", reg_string(ch.access));
        for (const auto &[name, setting] : ch.settings)
            edit.set(key, name, reg_dword(setting));
        for (const auto &[name, setting] : ch.text_settings)
            edit.set(key, name, reg_string(setting));
    }
    for (const auto &name : owned_before)
        if (!owned_now.contains(name) && edit.has_key(base + "Channels\\" + spelled.at(name)))
            edit.retire_event_channel(spelled.at(name), p.guid);
}
// The autologger sessions, EventLog-Application and EventLog-System among them.
static RegistryTarget event_loggers(unsigned control) {
    return machine_key_view("hkey_local_machine\\system\\currentcontrolset\\control\\wmi\\autologger", control, "amd64");
}
// The EventLog sessions list a publisher in their autologger entries; DISM drops
// those with it (WorkFolders: EventLog-Application, though no channel imports it).
static void retire_event_loggers(HiveEdit &sys, const S &loggers, const S &guid) {
    if (!sys.has_key(loggers))
        return;
    for (const auto &session : sys.children(loggers)) {
        const S entry = loggers + "\\" + session + "\\" + guid;
        if (!folded(session).starts_with("eventlog-") || !sys.has_key(entry))
            continue;
        need(sys.children(entry).empty(), "unexpected EventLog autologger provider subkeys");
        sys.delete_tree(entry);
    }
}
// The EventLog sessions enable each publisher for the channels they collect:
// EventLog-Application the Application channel, HardwareEvents and the enabled
// Admin and Operational channels with Application isolation, EventLog-System the
// System channel and those with System isolation. Channel n of the publisher's
// table is keyword bit 63-n. This gives all 493 entries of an amd64 26200 image
// after DISM added LCU 10253, 14 of them written by that update. Without its entry
// a publisher's events do not reach the logs.
static void sync_event_loggers(HiveEdit &edit, HiveEdit &sys, const S &loggers, const S &guid) {
    const S base = "Microsoft\\Windows\\CurrentVersion\\WINEVT\\", refs = base + "Publishers\\" + guid + "\\ChannelReferences";
    uint64_t application = 0, system = 0;
    if (edit.has_key(refs))
        for (const auto &slot : edit.children(refs)) {
            auto name = edit.read(refs + "\\" + slot, "");
            if (!name || name->type != 1 || slot.find_first_not_of("0123456789") != S::npos || slot.size() > 2 ||
                std::stoul(slot) > 63)
                continue;
            const uint64_t bit = 0x8000000000000000ULL >> std::stoul(slot);
            const auto channel = folded(reg_text(*name));
            if (channel == "application" || channel == "hardwareevents") {
                application |= bit;
                continue;
            }
            if (channel == "system") {
                system |= bit;
                continue;
            }
            const S key = base + "Channels\\" + reg_text(*name);
            if (!edit.has_key(key))
                continue;
            auto type = edit.read(key, "Type"), isolation = edit.read(key, "Isolation");
            if (edit.read(key, "Enabled") != reg_dword(1) || (type != reg_dword(0) && type != reg_dword(1)))
                continue;
            if (!isolation || isolation == reg_dword(0))
                application |= bit;
            else if (isolation == reg_dword(1))
                system |= bit;
        }
    for (const auto &[session, keywords] : {std::pair{S("EventLog-Application"), application}, {S("EventLog-System"), system}}) {
        const S parent = loggers + "\\" + session, entry = parent + "\\" + guid;
        if (!sys.has_key(parent))
            continue;
        if (!keywords) {
            if (sys.has_key(entry)) {
                need(sys.children(entry).empty(), "unexpected EventLog autologger provider subkeys");
                sys.delete_tree(entry);
            }
            continue;
        }
        auto qword = [](uint64_t v) {
            HiveValue r{11, {}};
            for (unsigned i = 0; i < 8; ++i)
                r.bytes.push_back(uint8_t(v >> (8 * i)));
            return r;
        };
        if (sys.has_key(entry)) {
            // Its other values may be the machine's.
            sys.set(entry, "MatchAnyKeyword", qword(keywords));
            continue;
        }
        sys.ensure(entry);
        sys.set(entry, "Enabled", reg_dword(1));
        sys.set(entry, "EnableLevel", reg_dword(0));
        sys.set(entry, "LoggerName", reg_string(session));
        sys.set(entry, "MatchAnyKeyword", qword(keywords));
        sys.set(entry, "MatchAllKeyword", qword(0));
        sys.set(entry, "EnableProperty", reg_dword(1));
    }
}
// A provider of this component under a new GUID: the channels both declare go to
// the new publisher with their settings, the others and the old publisher go.
// write_event_publisher then registers the new one.
static void replace_event_publisher(HiveEdit &edit, HiveEdit &sys, const S &loggers, const EventProvider &old,
                                    const EventProvider &p) {
    const S base = "Microsoft\\Windows\\CurrentVersion\\WINEVT\\", pub = base + "Publishers\\" + old.guid;
    need(edit.read(pub, "") == reg_string(old.provider), "WINEVT publisher belongs to another provider");
    for (const auto &ch : old.channels) {
        const S key = base + "Channels\\" + ch.name;
        if (ch.imported || !edit.has_key(key))
            continue;
        auto owner = edit.read(key, "OwningPublisher");
        need(owner && owner->type == 1 && folded(reg_text(*owner)) == folded(old.guid),
             "WINEVT channel is owned by another publisher");
        if (std::any_of(p.channels.begin(), p.channels.end(),
                        [&](const auto &c) { return !c.imported && folded(c.name) == folded(ch.name); }))
            edit.set(key, "OwningPublisher", reg_string(p.guid));
        else
            edit.retire_event_channel(ch.name, old.guid);
    }
    retire_event_loggers(sys, loggers, old.guid);
    edit.delete_tree(pub);
}
void RegistryTransaction::verify_bindings(const CbsComponent &c, bool install,
                                          std::span<const uint8_t> dictionary,
                                          std::vector<RegisteredTask> *feature_predecessor) {
    if (c.requires_software_hive)
        need(impl->state("SOFTWARE").edit.has_key("Microsoft\\Windows NT\\CurrentVersion"),
             "declared offline SOFTWARE hive is absent");
    if (c.requires_control_set) {
        impl->select_control();
        char cs[20];
        snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
        need(impl->state("SYSTEM").edit.has_key(cs),
             "declared CurrentControlSet has no offline control set");
    }
    // A component the store already holds under this very manifest (a language
    // pack's en-US vmsp.resources), staged again: its declarations were bound
    // when it was first registered. One a newer installed version supersedes
    // (the pack's en-US kernelbase.resources .1 under the 7920 winner) never
    // goes live: DISM registers it and binds nothing.
    if (!install) {
        if (stored_component(c))
            return;
        if (impl->superseded_components)
            if (auto w = impl->previous_winners.find(c.identity);
                w != impl->previous_winners.end() &&
                parse_version(w->second, 4) > parse_version(c.assembly.version, 4))
                return;
    }
    // A component new to this image cannot keep a predecessor's registration of
    // a service the parser does not understand: it would be left unregistered
    // (whesvc and McmSvc had only their Parameters key).
    if (install && !c.unmodelled_services.empty() && (c.assembly.arch == "arm64" || c.assembly.arch == "amd64") &&
        !impl->previous_winners.contains(c.identity)) {
        S names;
        for (const auto &name : c.unmodelled_services)
            names += (names.empty() ? "" : ", ") + name;
        throw std::runtime_error("new service declaration is not understood: " + names);
    }
    if (install) {
        for (const auto &[kind, _] : c.staged_declarations) {
            // An updated MSIL assembly whose directories (PowerShell LocalAccounts'
            // module folder in System32) are declared as by its installed
            // predecessor: that install created them, nothing new applies.
            if (kind == "directories" && c.assembly.arch == "msil") {
                auto prev = impl->previous_winners.find(c.identity);
                if (prev == impl->previous_winners.end()) {
                    // A new MSIL assembly (IdentityServer Deployment.Core.Resources
                    // zh-CN 8457): CSI creates its declared directories. The DISM
                    // reference has Windows\ADFS\zh-HANS with the resources DLL.
                    need(!c.deferred_directories.empty(), "new MSIL directory has no live installer");
                    for (const auto &[path, descriptor] : c.deferred_directories) {
                        std::vector<uint8_t> sd;
                        if (!descriptor.empty()) {
                            auto def = c.file_sddl.find(descriptor);
                            need(def != c.file_sddl.end() && !def->second.empty() && def->second != "(inherit)",
                                 "unresolved MSIL directory security descriptor");
                            sd = file_security_descriptor(def->second);
                        }
                        const auto dir = impl->disk.destination(path, c.assembly.arch);
                        need(dir.starts_with("/Windows/") && dir.find("/WinSxS") == S::npos,
                             "new MSIL directory outside the Windows tree");
                        impl->disk.directory(dir, sd);
                    }
                    continue;
                }
                CsiIdentity old = c.assembly;
                old.version = prev->second;
                const auto stem = old.store_name();
                verify_registered_components(impl->state("COMPONENTS").edit,
                                             [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem},
                                             dictionary);
                auto manifest = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
                if (manifest.size() >= 4 && !memcmp(manifest.data(), "DCM\1", 4))
                    manifest = decode_manifest(dictionary, manifest);
                need(same_staged_declarations(manifest, old, c), "changed MSIL directory declaration");
                continue;
            }
            // A file-less component that only declares the publishers of another
            // component's module (Hyper-V-Hypervisor-Events: hvloader.dll),
            // updated with the same declaration (8737 over the installed 26100.1
            // under Undocked-Hypervisor-Drivers 10248): its publishers are
            // registered already and nothing new applies.
            if (kind == "instrumentation" && !c.staged_publishers.empty()) {
                S before;
                if (auto w = impl->previous_winners.find(c.identity); w != impl->previous_winners.end())
                    before = w->second;
                else {
                    const auto wanted = parse_version(c.assembly.version, 4);
                    const S group = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" +
                                    c.assembly.family_name() + "\\" + std::to_string(wanted[0]) + "." +
                                    std::to_string(wanted[1]);
                    if (auto selected = impl->state("SOFTWARE").edit.read(group, ""))
                        before = ascii_sz(selected);
                }
                need(!before.empty() && before != c.assembly.version,
                     "external event publishers without an installed predecessor");
                CsiIdentity old = c.assembly;
                old.version = before;
                const auto stem = old.store_name();
                verify_registered_components(impl->state("COMPONENTS").edit,
                                             [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem},
                                             dictionary);
                auto manifest = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
                if (manifest.size() >= 4 && !memcmp(manifest.data(), "DCM\1", 4))
                    manifest = decode_manifest(dictionary, manifest);
                need(same_staged_declarations(manifest, old, c), "changed external event publishers");
                auto &sw = impl->state("SOFTWARE").edit;
                for (const auto &guid : c.staged_publishers) {
                    bool found = false;
                    for (const auto &k : sw.children("Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers"))
                        if (folded(k) == guid) {
                            found = true;
                            break;
                        }
                    if (!found)
                        throw std::runtime_error("external event publisher " + guid + " is not registered");
                }
                continue;
            }
            if ((kind == "registryKeys" && c.inherited_xml.contains(kind)) ||
                (kind == "mof" && !c.retained_mofs.empty()) ||
                (kind == "networkComponents" && c.inherited_xml.contains(kind) &&
                 (!c.network_protocols.empty() || !c.network_filters.empty() ||
                  c.retained_network_components)))
                continue;
            throw std::runtime_error("no live installer for CSI declaration: " + kind);
        }
        for (const auto &[name, _] : c.staged_clr_files) {
            // Projected into Microsoft.NET\assembly (GAC) by the file installer.
            auto f = c.files.find(name);
            // or linked there beside its own destination (NapCrypt 9278: System32
            // and GAC_Arm64).
            auto gac = [](const S &path) {
                return folded(path).starts_with("$(runtime.windows)\\microsoft.net\\assembly\\gac_");
            };
            if (f != c.files.end() &&
                (gac(f->second.destination) || std::any_of(f->second.links.begin(), f->second.links.end(), gac)))
                continue;
            throw std::runtime_error("no live installer for CLR member: " + name);
        }
    }
    const bool deferred = !install && (!c.staged_declarations.empty() || !c.staged_clr_files.empty());
    auto localized_modules = [&](const S &leaf, auto check, bool driver = false) {
        const CsiIdentity *request = nullptr;
        for (const auto &edge : c.dependencies) {
            if (!edge.localized_family ||
                folded(edge.localized_family->name) != folded(c.assembly.name) + ".resources")
                continue;
            need(!request, "ambiguous localized resource family");
            request = &*edge.localized_family;
        }
        need(request && (request->arch == "arm64" || request->arch == "amd64"),
             "missing declared native localized resource family");
        impl->select_control();
        char cs[24];
        std::snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
        auto &sys = impl->state("SYSTEM").edit;
        auto &sw = impl->state("SOFTWARE").edit;
        auto langs_key = S(cs) + "\\Control\\MUI\\UILanguages";
        auto langs = sys.children(langs_key);
        need(!langs.empty() && langs.size() <= 128,
             "invalid installed localized resource language list");
        auto version = parse_version(request->version, 4);
        const S branch = std::to_string(version[0]) + "." + std::to_string(version[1]),
                mui = leaf + ".mui";
        for (auto &language : langs) {
            auto lang = folded(language);
            need(!lang.empty() && lang.size() <= 85 &&
                     lang.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyz-") == S::npos,
                 "invalid localized resource culture");
            S stem;
            std::vector<S> scopes{request->scope};
            if (request->scope.empty())
                scopes.push_back("nonSxS");
            for (const auto &scope : scopes) {
                auto id = *request;
                id.language = lang;
                id.scope = scope;
                auto key = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" +
                           id.family_name() + "\\" + branch;
                auto selected = sw.read(key, "");
                if (!selected)
                    continue;
                id.version = ascii_sz(selected);
                auto rev = parse_version(id.version, 4);
                need(stem.empty() && std::equal(rev.begin(), rev.begin() + 3, version.begin()) &&
                         sw.read(key, id.version) == HiveValue{3, {1}},
                     "invalid localized resource winner");
                stem = id.store_name();
            }
            auto dir = (driver ? "/Windows/System32/drivers/" : "/Windows/System32/") + lang;
            need(!stem.empty() && impl->disk.member_projects_to(stem, mui, dir),
                 "missing registered localized module projection");
            verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); },
                                         {stem}, dictionary);
            auto raw = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
            if (raw.size() >= 4 && !memcmp(raw.data(), "DCM\1", 4))
                raw = decode_manifest(dictionary, raw);
            auto image = impl->disk.read(dir + "/" + mui, 128U << 20);
            need(manifest_projects_file(
                     raw, stem, mui,
                     (driver ? S("$(runtime.drivers)\\") : S("$(runtime.system32)\\")) + lang + "\\",
                     image, request->arch),
                 "localized message module differs from its registered manifest");
            check(image, number(sys.read(langs_key + "\\" + language, "LCID")));
        }
    };
    CsiIdentity native_peer;
    bool native_follows = false; // a newer native build registers the shared declarations
    Bytes native_manifest;
    if (!c.native_contracts.empty()) {
        need(c.assembly.arch == "arm64.x86" || c.assembly.arch == "arm64.arm" || c.assembly.arch == "x86" ||
                 c.assembly.arch == "arm" || c.assembly.arch == "wow64",
             "shared native declaration on unknown architecture");
        native_peer = c.assembly;
        native_peer.arch = impl->native_arch(c.assembly.arch);
        auto &sw = impl->state("SOFTWARE").edit;
        auto expected = parse_version(c.assembly.version, 4);
        auto branch = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" +
                      native_peer.family_name() + "\\" + std::to_string(expected[0]) + "." +
                      std::to_string(expected[1]);
        // The shared declarations must be exactly those of the WOW component's
        // own registered predecessor.
        auto same_as_wow_predecessor = [&]() {
            CsiIdentity prior = c.assembly;
            auto own = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" + prior.family_name() +
                       "\\" + std::to_string(expected[0]) + "." + std::to_string(expected[1]);
            // A WOW family new to this image and without a winner at all (a
            // staged ApplicationGuard CSP under 26100.1 arm64 Home, whose
            // native peer has none either) has no predecessor either.
            if (!sw.read(own, "") && !impl->previous_winners.contains(c.identity))
                return true;
            prior.version = ascii_sz(sw.read(own, ""));
            need(sw.read(own, prior.version) == HiveValue{3, {1}}, "WOW-only component has no winner");
            // This transaction may already have made the new version the
            // winner (its store record comes later): use the winner before it.
            if (auto before = impl->previous_winners.find(c.identity);
                prior.version == c.assembly.version && before != impl->previous_winners.end() &&
                before->second != c.assembly.version)
                prior.version = before->second;
            // A WOW family new to this image (PCRPF 9278) has no predecessor: its
            // shared declarations are the native component's to register.
            if (prior.version == c.assembly.version && !impl->previous_winners.contains(c.identity))
                return true;
            // The versionScope (part of the identity hash) may differ between
            // builds; take the scope under which the predecessor is registered.
            const auto &inventory = impl->state("COMPONENTS").edit;
            S prior_stem;
            for (const S scope : {prior.scope, S("nonSxS"), S()}) {
                auto probe = prior;
                probe.scope = scope;
                if (inventory.has_key("DerivedData\\Components\\" + probe.store_name())) {
                    prior = probe;
                    prior_stem = probe.store_name();
                    break;
                }
            }
            if (prior_stem.empty()) {
                // Match the registered store name without its identity hash.
                auto name = folded(prior.store_name());
                auto stem_prefix = name.substr(0, name.rfind('_') + 1);
                for (const auto &key : inventory.children("DerivedData\\Components"))
                    if (folded(key).starts_with(stem_prefix) && key.size() == name.size()) {
                        need(prior_stem.empty(), "ambiguous WOW-only predecessor");
                        prior_stem = folded(key);
                    }
            }
            if (prior_stem.empty())
                throw std::runtime_error("WOW-only component predecessor is not registered: " +
                                         prior.store_name() + " (winner '" + prior.version + "')");
            verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); },
                                         {prior_stem}, dictionary);
            auto prior_manifest =
                impl->disk.read("/Windows/WinSxS/Manifests/" + prior_stem + ".manifest", 32U << 20);
            if (prior_manifest.size() >= 4 && !memcmp(prior_manifest.data(), "DCM\1", 4))
                prior_manifest = decode_manifest(dictionary, prior_manifest);
            return same_native_contracts(prior_manifest, prior, c);
        };
        if (!sw.read(branch, "")) {
            // A WOW-only component (wsp-health: the Microsoft-serviced image has
            // no arm64 peer either).
            need(same_as_wow_predecessor(),
                 "WOW-only component changed a declaration shared with a missing native peer");
            native_peer = {};
        } else if (const S pending = [&] {
                       auto p = native_peer;
                       p.version = ascii_sz(sw.read(branch, ""));
                       return p.store_name();
                   }();
                   impl->previous_winners.contains(pending) &&
                   !impl->state("COMPONENTS").edit.has_key("DerivedData\\Components\\" + pending)) {
            // The native build this transaction installs (RemoteAssistance 9444):
            // its store record comes later, and its own install registers the
            // shared declarations.
            native_follows = true;
            native_peer = {};
        } else {
            // The native winner may have dropped a declaration the WOW build still
            // carries (wmp.mof: the 1742 native Media Player has no <mof>). Then
            // the WOW component keeps its predecessor's registration.
            native_peer.version = ascii_sz(sw.read(branch, ""));
            auto stem = native_peer.store_name();
            verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem},
                                         dictionary);
            auto manifest = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
            if (manifest.size() >= 4 && !memcmp(manifest.data(), "DCM\1", 4))
                manifest = decode_manifest(dictionary, manifest);
            if (!same_native_contracts(manifest, native_peer, c)) {
                // The native build may follow later in this update (WindowsUIImmersive
                // 9444 over a 1742 native winner): the shared declaration is its to register.
                if (!same_as_wow_predecessor()) {
                    need(parse_version(native_peer.version, 4) < parse_version(c.assembly.version, 4),
                         "WOW declaration does not match the installed native winner");
                    native_follows = true;
                }
                native_peer = {};
            } else
                native_peer.version.clear();
        }
    }
    if (!c.native_contracts.empty() && !native_peer.arch.empty()) {
        auto &sw = impl->state("SOFTWARE").edit;
        auto expected = parse_version(c.assembly.version, 4);
        auto branch = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" +
                      native_peer.family_name() + "\\" + std::to_string(expected[0]) + "." +
                      std::to_string(expected[1]);
        native_peer.version = ascii_sz(sw.read(branch, ""));
        auto chosen = parse_version(native_peer.version, 4);
        need(std::equal(chosen.begin(), chosen.begin() + 3, expected.begin()) &&
                 sw.read(branch, native_peer.version) == HiveValue{3, {1}},
             "missing corresponding native component winner");
        auto stem = native_peer.store_name();
        verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem},
                                     dictionary);
        native_manifest = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
        if (native_manifest.size() >= 4 && !memcmp(native_manifest.data(), "DCM\1", 4))
            native_manifest = decode_manifest(dictionary, native_manifest);
        need(same_native_contracts(native_manifest, native_peer, c),
             "WOW declaration does not match the installed native winner");
        if (c.native_contracts.contains("taskScheduler")) {
            for (const auto &task : c.tasks) {
                if (task.canonical_task || task.system_trigger == RegisteredTask::SystemTrigger::expired_time)
                    continue; // equal to the native declaration (same_native_contracts)
                const auto &leaf = task.callback_dll;
                need(!task.subscription.empty() && impl->disk.member_projects_to(stem, leaf, "/Windows/System32"),
                     "event task has no native callback projection");
                auto image = impl->disk.read("/Windows/System32/" + leaf, 128U << 20);
                need(manifest_projects_file(native_manifest, stem, leaf, "$(runtime.system32)\\", image,
                                            native_peer.arch),
                     "task callback differs from its native manifest");
                verify_setup_exports(image, {task.callback_export});
            }
        }
        // WINEVT has one publisher registration. Its System32 resource must
        // still belong to the native winner even when applying a SysWOW64 DLL.
        if (c.native_contracts.contains("instrumentation")) {
            std::set<S> modules;
            for (const auto &p : c.event_providers)
                modules.insert(folded(p.module.substr(p.module.rfind('\\') + 1)));
            for (const auto &leaf : modules) {
                auto member = c.files.find(leaf);
                // Another component's module (hvsievaluator.exe): the identical
                // native declaration binds and verifies it.
                if (member == c.files.end() && !manifest_owns_file(native_manifest, leaf))
                    continue;
                // The native winner's kernel driver (dam.sys) carries the
                // resources; the x86 build ships no driver of its own.
                if (member == c.files.end() && leaf.ends_with(".sys")) {
                    auto image = impl->disk.read("/Windows/System32/drivers/" + leaf, 128U << 20);
                    need(impl->disk.member_projects_to(stem, leaf, "/Windows/System32/drivers") &&
                             (manifest_projects_file(native_manifest, stem, leaf, "$(runtime.drivers)\\", image,
                                                     native_peer.arch) ||
                              manifest_projects_file(native_manifest, stem, leaf, "$(runtime.system32)\\drivers\\",
                                                     image, native_peer.arch)),
                         "shared event driver differs from its native manifest");
                    continue;
                }
                // A resource only the native winner ships (MapControl: the x86
                // build has ZTrace_Maps.dll but not Microsoft-Windows-MosHost.dll)
                // is checked like any native projection below.
                need((member == c.files.end() || folded(member->second.destination) == "$(runtime.system32)\\") &&
                         impl->disk.member_projects_to(stem, leaf, "/Windows/System32"),
                     "shared event resource does not belong to the native winner");
                auto image = impl->disk.read("/Windows/System32/" + leaf, 128U << 20);
                need(manifest_projects_file(native_manifest, stem, leaf, "$(runtime.system32)\\", image,
                                            native_peer.arch),
                     "shared event resource differs from its native manifest");
            }
        }
    }
    std::map<S, Bytes> external;
    std::map<S, std::pair<S, S>> publisher_changes;
    auto registered_module = [&](const S &name, const S &dest, bool wow) {
        const auto &inventory = impl->state("COMPONENTS").edit;
        need(!wow || ((c.assembly.arch == "arm64.x86" || c.assembly.arch == "arm64.arm" ||
                       c.assembly.arch == "wow64") && dest == "$(runtime.system32)\\"),
             "invalid WOW setup launcher destination");
        // On an x64 image the native owner is amd64 (appid-event 7309: srpapi.dll).
        const S arch = wow ? c.assembly.arch : impl->native_arch(c.assembly.arch);
        need(dest == "$(runtime.system32)\\" || dest == "$(runtime.system32)\\setup\\" ||
                 dest == "$(runtime.system32)\\oobe\\" || dest == "$(runtime.drivers)\\" ||
                 dest == "$(runtime.system32)\\drivers\\umdf\\",
             "unsupported registered module destination");
        const S dir = wow                                      ? (c.assembly.arch == "arm64.arm" ? "/Windows/SysArm32"
                                                                                                  : "/Windows/SysWOW64")
                      : dest == "$(runtime.system32)\\setup\\" ? "/Windows/System32/setup"
                      : dest == "$(runtime.system32)\\oobe\\"  ? "/Windows/System32/oobe"
                      : dest == "$(runtime.system32)\\drivers\\umdf\\" ? "/Windows/System32/drivers/UMDF"
                      : dest == "$(runtime.system32)\\"        ? "/Windows/System32"
                                                               : "/Windows/System32/drivers";
        auto owners = inventory.children("DerivedData\\Components", csi_file_reference(name));
        S owner;
        for (auto &stem : owners) {
            stem = folded(stem);
            // A WOW module may belong to a pure x86/arm component (x86_...spp-client's slc.dll).
            const S pure_wow = c.assembly.arch == "arm64.arm" ? "arm_" : "x86_";
            if (!(stem.starts_with(arch + "_") || (wow && stem.starts_with(pure_wow))) ||
                !impl->disk.member_projects_to(stem, name, dir))
                continue;
            need(owner.empty(), "ambiguous installed external resource projection");
            owner = stem;
        }
        if (owner.empty())
            throw std::runtime_error("external resource has no installed native projection: " + dir + "/" + name);
        verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {owner},
                                     dictionary);
        auto raw = impl->disk.read("/Windows/WinSxS/Manifests/" + owner + ".manifest", 32U << 20);
        if (raw.size() >= 4 && !memcmp(raw.data(), "DCM\1", 4))
            raw = decode_manifest(dictionary, raw);
        auto image = impl->disk.read(dir + "/" + name, 128U << 20);
        const S owner_arch = owner.substr(0, owner.find('_'));
        // A driver's manifest may spell its directory either way (dam.sys:
        // $(runtime.system32)\drivers\).
        if (!manifest_projects_file(raw, owner, name, dest, image, owner_arch) &&
            !(dest == "$(runtime.drivers)\\" &&
              manifest_projects_file(raw, owner, name, "$(runtime.system32)\\drivers\\", image, owner_arch)) &&
            !(dest == "$(runtime.system32)\\drivers\\umdf\\" &&
              manifest_projects_file(raw, owner, name, "$(runtime.drivers)\\umdf\\", image, owner_arch)))
            throw std::runtime_error("external module does not match its registered manifest: " + owner +
                                     "/" + name);
        return image;
    };
    std::set<S> native_fallback; // WOW sysprep modules found only natively
    std::set<S> later; // modules another component of this package writes (package_modules)
    for (const auto &[name, dest] : c.external_modules) {
        // A staged-only component (an optional feature such as UWF) may name
        // another component's module that this edition does not install.
        if (!install) {
            try {
                external.emplace(name, registered_module(name, dest, c.wow_setup_launchers.contains(name)));
            } catch (const std::runtime_error &) {
            }
            continue;
        }
        // A WOW sysprep module may exist only natively (IPv4IPv6CoexistenceMigration's
        // iphlpsvc.dll): the action file keeps $(runtime.system32) unexpanded, as in
        // the reference 1742 image, and the native sysprep loads the native module.
        const bool wow = c.wow_setup_launchers.contains(name);
        try {
            external.emplace(name, registered_module(name, dest, wow));
        } catch (const std::runtime_error &e) {
            if (!wow) {
                // The x86 build repeats a kernel service whose driver no native
                // component ships (RasBase-Core x86 4202: NdisTapi, ndistapi.sys,
                // absent from the base and the reference 1742 image). The same
                // service is already registered with that image path by the
                // installed predecessor; nothing binds or changes.
                if (S(e.what()).starts_with("external resource has no installed native projection") &&
                    (c.assembly.arch == "arm64.x86" || c.assembly.arch == "arm64.arm" ||
                     c.assembly.arch == "wow64") && dest == "$(runtime.drivers)\\" &&
                    impl->previous_winners.contains(c.identity) && [&] {
                        try {
                            (void)impl->disk.read("/Windows/System32/drivers/" + name, 128U << 20);
                            return false;
                        } catch (const std::runtime_error &) {
                            return true;
                        }
                    }()) {
                    impl->select_control();
                    char cs[20];
                    snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
                    const auto &sys = impl->state("SYSTEM").edit;
                    const bool registered = std::ranges::any_of(c.services, [&](const ServiceEntry &s) {
                        if (folded(s.command) != "system32\\drivers\\" + folded(name))
                            return false;
                        auto image = sys.read(S(cs) + "\\Services\\" + s.name, "ImagePath");
                        return image && (image->type == 1 || image->type == 2) &&
                               folded(reg_text(*image)) == folded(s.command);
                    });
                    if (registered)
                        continue;
                }
                // A WOW component may carry a channel-less event publisher whose
                // native System32 binary was never shipped (21H2 SNMP evntagnt
                // arm64.arm names %systemroot%\system32\evntagnt.exe while only
                // SysArm32\evntagnt.dll exists). If the unchanged publisher is
                // already registered in WINEVT and nothing else needs this binary,
                // keep verifying its registry entry without requiring a PE file.
                if (S(e.what()).starts_with("external resource has no installed native projection") &&
                    (c.assembly.arch == "arm64.x86" || c.assembly.arch == "arm64.arm" ||
                     c.assembly.arch == "wow64") &&
                    dest == "$(runtime.system32)\\" && impl->previous_winners.contains(c.identity) &&
                    c.inherited_xml.contains("instrumentation") && !c.external_setup_exports.contains(name) &&
                    !(c.winsock_application && folded(c.winsock_application->executable) == folded(name)) &&
                    std::ranges::none_of(c.performance, [&](const auto &pf) {
                        auto slash = pf.module.rfind('\\');
                        return folded(slash == S::npos ? pf.module : pf.module.substr(slash + 1)) == folded(name);
                    }) &&
                    std::ranges::none_of(c.tasks, [&](const auto &tk) { return folded(tk.module) == folded(name); }) &&
                    [&] {
                        try {
                            (void)impl->disk.read("/Windows/System32/" + name, 128U << 20);
                            return false;
                        } catch (const std::runtime_error &) {
                            return true;
                        }
                    }()) {
                    const auto &sw = impl->state("SOFTWARE").edit;
                    bool matched = false, valid = true;
                    for (const auto &p : c.event_providers) {
                        auto slash = p.module.rfind('\\');
                        if (folded(slash == S::npos ? p.module : p.module.substr(slash + 1)) != folded(name))
                            continue;
                        matched = true;
                        const S pub = "Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers\\" + p.guid;
                        auto res = sw.read(pub, "ResourceFileName"), msg = sw.read(pub, "MessageFileName");
                        if (!p.channels.empty() || !p.control_guid.empty() || !p.inherited_message_refs.empty() ||
                            p.check_template || !res || res->type != 2 ||
                            folded(reg_text(*res)) != folded(p.module) || !msg || msg->type != 2 ||
                            folded(reg_text(*msg)) != folded(p.message_module.empty() ? p.module : p.message_module)) {
                            valid = false;
                            break;
                        }
                    }
                    if (matched && valid)
                        continue;
                }
                // A new module another native component of this package writes
                // (MPTF-Events-Container 7309): checked once that file is restored.
                const auto owner = impl->package_modules.find(folded(name));
                if (S(e.what()).starts_with("external resource has no installed native projection") &&
                    dest == "$(runtime.system32)\\" && owner != impl->package_modules.end() &&
                    !owner->second.empty() && owner->second != c.identity &&
                    !c.external_setup_exports.contains(name)) {
                    later.insert(folded(name));
                    continue;
                }
                // A driver module only a device install projects (usbcciddrv 3323,
                // listed again by KB5143899's Package041020, names
                // drivers\UMDF\UsbccidDriver.dll; the image has no CCID reader, so
                // only the DriverStore holds it). This very version is installed
                // already, and DISM leaves the component as it is.
                if (S(e.what()).starts_with("external resource has no installed native projection") &&
                    (dest == "$(runtime.system32)\\drivers\\umdf\\" || dest == "$(runtime.drivers)\\umdf\\" ||
                     dest == "$(runtime.system32)\\drivers\\" || dest == "$(runtime.drivers)\\") &&
                    !c.external_setup_exports.contains(name) && [&] {
                        auto w = impl->previous_winners.find(c.identity);
                        return w != impl->previous_winners.end() && w->second == c.assembly.version;
                    }())
                    continue;
                throw;
            }
            external.emplace(name, registered_module(name, dest, false));
            native_fallback.insert(name);
        }
    }
    for (const auto &[name, exports] : c.external_setup_exports) {
        if (!install && !external.contains(name))
            continue;
        const auto &dest = c.external_modules.at(name);
        const bool wow_arch =
            c.assembly.arch == "arm64.x86" || c.assembly.arch == "arm64.arm" || c.assembly.arch == "wow64";
        need(((c.assembly.arch == "arm64" || c.assembly.arch == "amd64") &&
              (dest == "$(runtime.system32)\\setup\\" ||
               (dest == "$(runtime.system32)\\" &&
                (c.inherited_xml.contains("unattendActions") || !c.sysprep_hooks.empty())))) ||
                 (wow_arch && dest == "$(runtime.system32)\\" &&
                  c.wow_setup_launchers.contains(name) &&
                  (!c.sysprep_hooks.empty() || c.inherited_xml.contains("unattendActions"))),
             "external Setup callback has the wrong resource location");
        verify_setup_exports(external.at(name), exports, wow_arch && !native_fallback.contains(name));
    }
    // A new family's migration rules (migXml) are read by Setup from the stored
    // manifest when it upgrades the OS; offline servicing registers nothing for
    // them (pcrpf 9278, the endpoint security policy 9457).
    // A new component whose only inherited declaration is its category
    // membership (Content-Filter-genpix, absent from the base): a membership has
    // no store binding of its own (see the category checks below), so there is
    // nothing to inherit or to install beyond the component itself.
    const bool new_membership_only = [&] {
        if (c.inherited_xml.size() != 1 || !c.inherited_xml.contains("memberships") || c.os_loader_group ||
            c.inherited_directories || c.language_pack || !c.tasks.empty() ||
            !c.resource_aliases.empty() || !c.classic_counter_inis.empty() ||
            !c.retained_counter_inis.empty() || !c.profile_actions.empty() || !c.retained_profile_keys.empty() ||
            !c.firewall.rules.empty() || !c.firewall.authenticated_execute_url.empty() || deferred ||
            c.self_category)
            return false;
        const auto &inventory = impl->state("COMPONENTS").edit;
        const auto index = active_component_families(inventory);
        if (inventory.has_key(index + "\\" + c.assembly.family_name()))
            return false;
        // A versioned category membership (NTLM-ADM in Computer Management,
        // a keyboard layout in NLS-Core-Keyboards) is a grouping with no store
        // binding of its own, checked as for an existing family.
        for (const auto &[name, arch] : c.category_groups) {
            CsiIdentity category{name, "neutral", c.assembly.version, c.assembly.token, arch, {}, {}, {}};
            need(!inventory.has_key(index + "\\" + category.family_name()) &&
                     !inventory.has_key("CanonicalData\\Deployments\\" + category.deployment_name()) &&
                     !inventory.has_key("DerivedData\\Components\\" + category.store_name()),
                 "category needs a separate store binding");
        }
        // A language's resources in a category (NDIS-TDI-BindingEngine.Resources
        // ja-JP: netcfgx.dll.mui, cached): the loose .mui installs while the
        // composite MUI cache is empty, as for a resource component alone.
        if (c.mui_cache)
            require_clean_mui_cache(c.assembly.arch);
        return true;
    }();
    // A new component (OOBE-SetupHelper's OOBEFodSetup, absent from the base)
    // whose only registration is its scheduled tasks: offline CBS registers
    // them in TaskCache, which the Microsoft-serviced image shows.
    const bool new_tasks_only = [&] {
        // Activation-context settings (AccountHealth 9457: dpiAware) install nothing.
        if (c.tasks.empty() ||
            std::any_of(c.inherited_xml.begin(), c.inherited_xml.end(),
                        [](const auto &x) { return x.first != "application"; }) ||
            c.os_loader_group ||
            c.inherited_directories || c.language_pack || !c.resource_aliases.empty() || c.mui_cache ||
            !c.classic_counter_inis.empty() || !c.retained_counter_inis.empty() || !c.profile_actions.empty() ||
            !c.retained_profile_keys.empty() || !c.firewall.rules.empty() ||
            !c.firewall.authenticated_execute_url.empty() || deferred)
            return false;
        const auto &inventory = impl->state("COMPONENTS").edit;
        if (inventory.has_key(active_component_families(inventory) + "\\" + c.assembly.family_name()))
            return false;
        const auto &software = impl->state("SOFTWARE").edit;
        return std::ranges::all_of(c.tasks, [&](const auto &t) {
            return t.cache.has_value() &&
                   !software.has_key("Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree" + t.uri);
        });
    }();
    // A new service component (User-Choice-Protection 8737: the UCPD filter
    // driver) with its service keys, its scheduled task and Setup's upgrade
    // migration rules: the service installer, the registry projection and the
    // task registration each write their part from the declaration.
    // Its own directories are created from the declaration as well (Devices-Midi2
    // 9457: midisrv and its ProgramData/Microsoft/MIDI folder).
    // A service descriptor with the "((A;" slip (McmSvc-ServerCfg 9278) retains
    // the trust definitions; the service installer reads it as a single ACE.
    const bool new_service_component = [&] {
        const bool legacy_acl = std::ranges::any_of(c.services, [](const auto &s) { return s.verify_legacy_acl; }) &&
                                std::ranges::none_of(c.registry, [](const auto &k) {
                                    return k.retain_offline_dacl || k.retain_local_admin_acl;
                                });
        if (!install || c.services.empty() ||
            !std::ranges::all_of(c.inherited_xml,
                                 [&](const auto &x) {
                                     return x.first == "memberships" || x.first == "registryKeys" ||
                                            (legacy_acl && x.first == "trustInfo");
                                 }) ||
            c.os_loader_group || c.language_pack || !c.resource_aliases.empty() ||
            c.mui_cache || !c.classic_counter_inis.empty() || !c.retained_counter_inis.empty() ||
            !c.profile_actions.empty() || !c.retained_profile_keys.empty() ||
            (!c.firewall.rules.empty() && !impl->feature) ||
            !c.firewall.authenticated_execute_url.empty() || deferred || c.self_category)
            return false;
        const auto &inventory = impl->state("COMPONENTS").edit;
        if (inventory.has_key(active_component_families(inventory) + "\\" + c.assembly.family_name()))
            return false;
        const auto &software = impl->state("SOFTWARE").edit;
        return std::ranges::all_of(c.tasks, [&](const auto &t) {
            return t.cache.has_value() &&
                   !software.has_key("Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree" + t.uri);
        });
    }();
    if (new_service_component) {
        auto &software = impl->state("SOFTWARE").edit;
        for (const auto &t : c.tasks)
            (void)write_task_registration(software, t);
        // image add-package: the service's own rules (OpenSSH-Server-In-TCP for sshd).
        if (!c.firewall.rules.empty()) {
            impl->select_control();
            char cs[20];
            snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
            register_declared_firewall_rules(impl->state("SYSTEM").edit, cs, c.firewall);
            verify_firewall_registration(impl->state("SYSTEM").edit, cs, c.firewall);
        }
    }
    if (new_tasks_only && install) {
        auto &software = impl->state("SOFTWARE").edit;
        for (const auto &t : c.tasks)
            (void)write_task_registration(software, t);
    }
    // A staged component of a family new to this image (the RSAT payloads behind
    // ServerManager-Tools, staged by default) projects nothing: there is no
    // registered declaration to inherit and nothing to verify yet.
    // A new language-pack deployment's selection policy (DriverVerifier-Tools
    // zh-CN 3624) projects no registry either; its install edges carry it.
    const bool nothing_to_inherit = [&] {
        const auto &inventory = impl->state("COMPONENTS").edit;
        // A family whose version keys all lack flags has no registered member
        // either (x64 26200.8037: microsoft.hostcompute.powershell.cmdlets
        // v!10.0.26100.1 is bare; 8972 brings a directory to create).
        if (const S family = active_component_families(inventory) + "\\" + c.assembly.family_name();
            inventory.has_key(family) && std::ranges::any_of(inventory.children(family), [&](const S &k) {
                return !k.starts_with("v!") || inventory.read(family + "\\" + k, "").has_value();
            }))
            return false;
        // Whether nothing but the given kinds would have to be inherited.
        auto only = [&](bool language_pack, bool aliases, bool directories = false, bool firewall = false) {
            return (language_pack || !c.language_pack) && (aliases || c.resource_aliases.empty()) &&
                   !c.os_loader_group && (directories || !c.inherited_directories) &&
                   c.inherited_xml.empty() && c.tasks.empty() && !c.mui_cache && c.classic_counter_inis.empty() &&
                   c.retained_counter_inis.empty() && c.profile_actions.empty() && c.retained_profile_keys.empty() &&
                   (firewall || (c.firewall.rules.empty() && c.firewall.authenticated_execute_url.empty())) && !deferred;
        };
        const bool policy_only = c.language_pack && only(true, false);
        // A new component's localized resource aliases (hidi3c.inf, mptfcore.inf,
        // GroupPolicy.Interop) are checked against the installed satellites per UI
        // language: drivers below, others in apply().
        const bool aliases_only = !c.resource_aliases.empty() && only(false, true);
        // A new component's implicit directories are created from its declaration
        // (AudioDiagnostic 7019: the Audio diagnostics folder).
        const bool directories_only = c.inherited_directories && only(false, false, true);
        const bool migration_only = c.inherited_migration && only(false, false);
        // A new component that takes over firewall rules already registered
        // exactly as it declares them (WininitExt-FirewallRules 3323: wininit's
        // shutdown rules) registers nothing new.
        const bool firewall_only =
            install && (!c.firewall.rules.empty() || !c.firewall.authenticated_execute_url.empty()) &&
            only(false, false, false, true) && [&] {
                impl->select_control();
                char cs[20];
                snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
                if (impl->feature)
                    register_declared_firewall_rules(impl->state("SYSTEM").edit, cs, c.firewall);
                verify_firewall_registration(impl->state("SYSTEM").edit, cs, c.firewall);
                return true;
            }();
        // A new WOW component whose declarations are all shared with the native
        // build (PCRPF 9278: its task, beside Setup's migration rules) registers
        // nothing itself; the native component does.
        const bool wow_shared_only =
            (c.assembly.arch == "arm64.x86" || c.assembly.arch == "arm64.arm" ||
             c.assembly.arch == "wow64" || c.assembly.arch == "x86" || c.assembly.arch == "arm") &&
            !c.native_contracts.empty() &&
            std::all_of(c.inherited_xml.begin(), c.inherited_xml.end(),
                        [&](const auto &x) { return c.native_contracts.contains(x.first); }) &&
            (c.tasks.empty() || c.native_contracts.contains("taskScheduler")) && !c.os_loader_group &&
            !c.inherited_directories && !c.language_pack && c.resource_aliases.empty() && !c.mui_cache &&
            c.classic_counter_inis.empty() && c.retained_counter_inis.empty() && c.profile_actions.empty() &&
            c.retained_profile_keys.empty() && c.firewall.rules.empty() &&
            c.firewall.authenticated_execute_url.empty() && !deferred;
        // A new component whose only installer is its WCM configuration (and
        // Setup's upgrade migration rules): its schema family is compiled below.
        const bool wcm_only =
            install && (c.wcm || c.opaque_wcm) && (c.wcm || !c.inherited_xml.empty()) &&
            std::ranges::all_of(c.inherited_xml, [](const auto &x) { return x.first == "configuration"; }) &&
            c.event_providers.empty() && !c.language_pack && c.resource_aliases.empty() && !c.os_loader_group &&
            !c.inherited_directories && c.tasks.empty() && !c.mui_cache && c.classic_counter_inis.empty() &&
            c.retained_counter_inis.empty() && c.profile_actions.empty() && c.retained_profile_keys.empty() &&
            c.firewall.rules.empty() && c.firewall.authenticated_execute_url.empty() && !deferred;
        if (wcm_only)
            impl->new_wcm_families.insert(c.identity);
        // A new component whose only installer is its MOF (a language resource of
        // a WMI provider: its MFL): the MOF projection compiles and registers it.
        // Its implicit directories are created from the declaration, as for a
        // directories-only component (Embedded-LockdownWmi.Resources ja-JP: the
        // AssignedAccess module's ja-JP folder).
        const bool mof_only =
            install && !c.inherited_xml.empty() &&
            std::ranges::all_of(c.inherited_xml,
                                [&](const auto &x) {
                                    return x.first == "mof" || (x.first == "memberships" && !c.category_groups.empty() &&
                                                                !c.self_category && c.services.empty());
                                }) &&
            c.event_providers.empty() && !c.language_pack && c.resource_aliases.empty() && !c.os_loader_group &&
            c.tasks.empty() && c.classic_counter_inis.empty() &&
            c.retained_counter_inis.empty() && c.profile_actions.empty() && c.retained_profile_keys.empty() &&
            c.firewall.rules.empty() && c.firewall.authenticated_execute_url.empty() && !deferred;
        // Its MUI resources (SecurityCenter-Core.Resources ja-JP: wscenter.mfl beside
        // its .mui) are as for a MUI-cache-only component on a clean image.
        if (mof_only && c.mui_cache)
            require_clean_mui_cache(c.assembly.arch);
        // Its versioned category memberships (DNS-Server-WMIv2Provider.Resources in
        // Computer Management) are groupings with no store binding of their own.
        if (mof_only)
            for (const auto &[name, arch] : c.category_groups) {
                CsiIdentity category{name, "neutral", c.assembly.version, c.assembly.token, arch, {}, {}, {}};
                need(!inventory.has_key(active_component_families(inventory) + "\\" + category.family_name()) &&
                         !inventory.has_key("CanonicalData\\Deployments\\" + category.deployment_name()) &&
                         !inventory.has_key("DerivedData\\Components\\" + category.store_name()),
                     "category needs a separate store binding");
            }
        // Its native sources are compiled whole once projected, namespaces
        // included, and registered for autorecovery (the ja-JP MFLs of a
        // language pack). CSI compiles no WOW source.
        if (mof_only && (c.assembly.arch == "amd64" || c.assembly.arch == "arm64") && !c.retained_mofs.empty()) {
            auto incoming = c.stored_manifest;
            if (incoming.size() >= 4 && !memcmp(incoming.data(), "DCM\1", 4))
                incoming = decode_manifest(dictionary, incoming);
            for (const auto &[dir, leaf] : c.retained_mofs) {
                auto digest = manifest_wbem_digest(incoming, leaf, dir);
                if (!digest)
                    throw std::runtime_error("MOF source is not a single signed member: " + leaf);
                Impl::PendingMof p{impl->disk.destination(dir, c.assembly.arch) + "/" + leaf, *digest,
                                   c.identity + "/" + leaf, {}, {}, autorecover_name(dir, leaf), {}};
                for (const auto &[name, _] : c.files)
                    if (name != leaf)
                        if (auto d = manifest_wbem_digest(incoming, name, dir))
                            p.includes.emplace(name, *d);
                impl->pending_mofs.push_back(std::move(p));
            }
        }
        // A new component whose only installer is its event publisher (MPTF-Events
        // 5074): the publisher is registered from its declaration below and checked
        // against the compiled template of its module, as a changed one is. Its
        // localized resource aliases (McmSvc-Etw 9818 names McmSvc.Resources) are
        // checked as a new component's aliases alone are.
        const bool events_only =
            install && !c.event_providers.empty() && !c.inherited_xml.empty() &&
            std::ranges::all_of(c.inherited_xml, [](const auto &x) { return x.first == "instrumentation"; }) &&
            !c.language_pack && !c.os_loader_group && !c.inherited_directories &&
            c.tasks.empty() && !c.mui_cache && c.classic_counter_inis.empty() && c.retained_counter_inis.empty() &&
            c.profile_actions.empty() && c.retained_profile_keys.empty() && c.firewall.rules.empty() &&
            c.firewall.authenticated_execute_url.empty() && !deferred;
        // A new resource component whose only installer is the MUI cache (a
        // language pack's umpnpmgr.dll.mui): on a clean image the ordinary
        // projection installs the loose .mui, and CMF stays as it was (ja-JP
        // DISM reference), as for a changed one.
        const bool mui_cache_only =
            install && c.mui_cache && c.inherited_xml.empty() && c.tasks.empty() && !c.os_loader_group &&
            !c.inherited_directories && !c.language_pack && c.resource_aliases.empty() &&
            c.classic_counter_inis.empty() && c.retained_counter_inis.empty() && c.profile_actions.empty() &&
            c.retained_profile_keys.empty() && c.firewall.rules.empty() &&
            c.firewall.authenticated_execute_url.empty() && !deferred;
        if (mui_cache_only)
            require_clean_mui_cache(c.assembly.arch);
        // A new localized counter text INI (TerminalServices-SessionManager ja-JP:
        // INF\LSM\0411\lagcounterdef.ini). Offline, lodctr loads no text; the DISM
        // reference only has the language's empty Perflib\<primary id> key (011),
        // and MUI resources beside it are as for a resource component. Its INI
        // directory (INF\LSM\0411) is created from the declaration, as a
        // directories-only component's.
        const bool counter_text_only =
            install && !c.retained_counter_inis.empty() && c.inherited_xml.empty() && c.tasks.empty() &&
            !c.os_loader_group && !c.language_pack && c.resource_aliases.empty() &&
            c.classic_counter_inis.empty() && c.profile_actions.empty() && c.retained_profile_keys.empty() &&
            c.firewall.rules.empty() && c.firewall.authenticated_execute_url.empty() && !deferred;
        if (counter_text_only) {
            if (c.mui_cache)
                require_clean_mui_cache(c.assembly.arch);
            auto &software = impl->state("SOFTWARE").edit;
            const S perflib = "Microsoft\\Windows NT\\CurrentVersion\\Perflib";
            need(software.has_key(perflib), "missing Perflib key");
            for (const auto &[dir, leaf] : c.retained_counter_inis) {
                // ...\<lcid>\ : four hex digits.
                need(dir.size() >= 6 && dir.back() == '\\', "invalid localized counter directory");
                const auto hex = dir.substr(dir.size() - 5, 4);
                uint32_t lcid = 0;
                auto [end, ec] = std::from_chars(hex.data(), hex.data() + hex.size(), lcid, 16);
                need(ec == std::errc{} && end == hex.data() + hex.size() && (lcid & 0x3ff),
                     "invalid localized counter language");
                char id[8];
                std::snprintf(id, sizeof id, "%03x", unsigned(lcid & 0x3ff));
                software.ensure(perflib + "\\" + id);
            }
        }
        // A new deployment whose only inherited declaration is an empty
        // <feature/> marker (Camera-CCX-Deployment 9549 in KB5127648): the
        // marker installs nothing itself; CBS records the optional feature
        // from the package MUM.
        const bool feature_only =
            install && c.empty_feature && c.inherited_xml.size() == 1 &&
            c.inherited_xml.contains("feature") && !c.language_pack && c.resource_aliases.empty() &&
            !c.os_loader_group && !c.inherited_directories && c.tasks.empty() && !c.mui_cache &&
            c.classic_counter_inis.empty() && c.retained_counter_inis.empty() &&
            c.profile_actions.empty() && c.retained_profile_keys.empty() &&
            c.firewall.rules.empty() && c.firewall.authenticated_execute_url.empty() && !deferred;
        // A new component whose only installer is a Sysprep registry-action
        // provider (IntegratedServicesPolicy-DeviceRegion 5983, new in 23H2):
        // append its entry to ActionFiles\<Stage>.xml directly.
        const bool sysprep_registry_only =
            install && c.sysprep_registry && !c.sysprep_registry->rows.empty() &&
            c.sysprep_registry->groups.empty() && !c.sysprep_registry->files && c.sysprep_hooks.empty() &&
            c.inherited_xml.size() == 1 && c.inherited_xml.contains("imaging") && !c.language_pack &&
            c.resource_aliases.empty() && !c.os_loader_group && !c.inherited_directories && c.tasks.empty() &&
            !c.mui_cache && c.classic_counter_inis.empty() && c.retained_counter_inis.empty() &&
            c.profile_actions.empty() && c.retained_profile_keys.empty() && c.firewall.rules.empty() &&
            c.firewall.authenticated_execute_url.empty() && !deferred;
        if (sysprep_registry_only) {
            const auto &stage = c.sysprep_registry->stage;
            auto before = impl->disk.read("/Windows/System32/Sysprep/ActionFiles/" + stage + ".xml", 4U << 20);
            auto updated = add_sysprep_registry(before, c.assembly, *c.sysprep_registry);
            impl->disk.replace_sysprep(stage, before, updated);
        }
        const bool upgrade_ai_only =
            install && c.inherited_xml.size() == 1 &&
            (c.inherited_xml.contains("UpgradeAI") || c.inherited_xml.contains("UpgradeAINi")) &&
            !c.language_pack && c.resource_aliases.empty() && !c.os_loader_group &&
            !c.inherited_directories && c.tasks.empty() && !c.mui_cache &&
            c.classic_counter_inis.empty() && c.retained_counter_inis.empty() &&
            c.profile_actions.empty() && c.retained_profile_keys.empty() &&
            c.firewall.rules.empty() && c.firewall.authenticated_execute_url.empty() && !deferred;
        return !install || policy_only || aliases_only || directories_only || migration_only || firewall_only ||
               wow_shared_only || events_only || wcm_only || mof_only || mui_cache_only || counter_text_only ||
               feature_only || sysprep_registry_only || upgrade_ai_only;
    }();
    // A new component whose only inherited declaration is its OS Loader category
    // membership (BootEnvironment-DVD-EFISys 7019, new in KB5129195): the category
    // is metadata without a store binding, so there is nothing to inherit. The
    // DISM reference projects its four efisys images under Boot\DVD and Boot\DVD_EX.
    const bool new_loader_member_only = [&] {
        if (!install || !c.os_loader_group || c.self_category || c.inherited_migration || c.inherited_directories ||
            c.language_pack || !c.inherited_xml.empty() || !c.tasks.empty() || !c.resource_aliases.empty() ||
            c.mui_cache || !c.classic_counter_inis.empty() || !c.retained_counter_inis.empty() ||
            !c.profile_actions.empty() || !c.retained_profile_keys.empty() || !c.firewall.rules.empty() ||
            !c.firewall.authenticated_execute_url.empty() || deferred)
            return false;
        const auto &inventory = impl->state("COMPONENTS").edit;
        const auto index = active_component_families(inventory);
        if (inventory.has_key(index + "\\" + c.assembly.family_name()))
            return false;
        CsiIdentity category{"Microsoft-Windows-Base Technologies-OS Loader", "neutral", c.assembly.version,
                             c.assembly.token, c.assembly.arch, {}, {}, {}};
        need(!inventory.has_key(index + "\\" + category.family_name()) &&
                 !inventory.has_key("CanonicalData\\Deployments\\" + category.deployment_name()) &&
                 !inventory.has_key("DerivedData\\Components\\" + category.store_name()),
             "category needs a separate store binding");
        return true;
    }();
    if (!new_membership_only && !new_tasks_only && !new_service_component && !nothing_to_inherit && !new_loader_member_only &&
        (c.os_loader_group || c.inherited_migration || c.inherited_directories || c.language_pack ||
        !c.inherited_xml.empty() || !c.tasks.empty() || !c.resource_aliases.empty() ||
        c.mui_cache || !c.classic_counter_inis.empty() || !c.retained_counter_inis.empty() ||
        !c.profile_actions.empty() || !c.retained_profile_keys.empty() || !c.firewall.rules.empty() ||
        !c.firewall.authenticated_execute_url.empty() || deferred)) {
        // Inherit only from a registered, hash-verified manifest in the same family.
        const auto &inventory = impl->state("COMPONENTS").edit;
        const auto index = active_component_families(inventory);
        const S family = index + "\\" + c.assembly.family_name();
        // Name what would have to be inherited, to tell the new-family cases apart.
        auto inherited_what = [&] {
            S what;
            auto add = [&](bool on, const char *name) {
                if (on)
                    what += what.empty() ? name : S(", ") + name;
            };
            add(bool(c.os_loader_group), "os loader group");
            add(c.inherited_migration.has_value(), "migration");
            add(c.inherited_directories.has_value(), "directories");
            add(c.language_pack.has_value(), "language pack");
            if (!c.inherited_xml.empty()) {
                S sections;
                for (const auto &[name, _] : c.inherited_xml)
                    sections += (sections.empty() ? "" : " ") + name;
                add(true, ("xml: " + sections).c_str());
            }
            add(!c.tasks.empty(), "tasks");
            add(!c.resource_aliases.empty(), "resource aliases");
            add(bool(c.mui_cache), "mui cache");
            add(!c.classic_counter_inis.empty() || !c.retained_counter_inis.empty(), "counters");
            add(!c.profile_actions.empty() || !c.retained_profile_keys.empty(), "profiles");
            add(!c.firewall.rules.empty() || !c.firewall.authenticated_execute_url.empty(), "firewall");
            add(deferred, "deferred");
            return what;
        };
        if (!inventory.has_key(family))
            throw std::runtime_error("inherited declaration has no registered family (" + inherited_what() + ")");
        const auto wanted = parse_version(c.assembly.version, 4);
        auto old = c.assembly;
        old.version.clear();
        auto winner = impl->previous_winners.find(c.identity);
        if (winner != impl->previous_winners.end())
            old.version = winner->second;
        else
            // Staged components need not have a SOFTWARE winner. Select the
            // highest already-staged revision of this build from COMPONENTS.
            old.version = staged_family_version(inventory, family, wanted);
        if (old.version.empty())
            throw std::runtime_error("inherited declaration needs an existing member (" + inherited_what() + ")");
        auto previous = parse_version(old.version, 4);
        // A winner may be of another build of the branch (unchanged_declarations).
        need(std::equal(previous.begin(), previous.begin() + 2, wanted.begin()) && previous <= wanted &&
                 (number(inventory.read(family + "\\v!" + old.version, "")) & 0xc0) == 0x40,
             "declaration predecessor is not staged in this build");
        auto categories = c.category_groups;
        if (c.os_loader_group || c.self_category) {
            need(!(c.os_loader_group && c.self_category), "ambiguous inherited category");
            categories.emplace(c.self_category ? c.assembly.name
                                               : "Microsoft-Windows-Base Technologies-OS Loader",
                               c.assembly.arch);
        }
        for (const auto &[name, arch] : categories) {
            CsiIdentity category{name, "neutral", old.version, old.token, arch, {}, {}, {}};
            need(!inventory.has_key(index + "\\" + category.family_name()),
                 "category has a separate store registration");
            for (const auto &version : {old.version, c.assembly.version}) {
                category.version = version;
                need(!inventory.has_key("CanonicalData\\Deployments\\" + category.deployment_name()) &&
                         !inventory.has_key("DerivedData\\Components\\" + category.store_name()),
                     "category needs a separate store binding");
            }
        }
        const auto stem = old.store_name();
        verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem},
                                     dictionary);
        auto xml = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
        if (xml.size() >= 4 && !memcmp(xml.data(), "DCM\1", 4))
            xml = decode_manifest(dictionary, xml);
        if (!c.retained_counter_inis.empty()) {
            // lodctr loads localized counter text; the registered predecessor
            // already loaded byte-identical sources.
            auto incoming = c.stored_manifest;
            if (incoming.size() >= 4 && !memcmp(incoming.data(), "DCM\1", 4))
                incoming = decode_manifest(dictionary, incoming);
            for (const auto &[dir, leaf] : c.retained_counter_inis) {
                auto before = manifest_wbem_digest(xml, leaf, dir), after = manifest_wbem_digest(incoming, leaf, dir);
                if (!before || !after || *before != *after)
                    throw std::runtime_error("changed localized counter text needs lodctr: " + leaf);
            }
        }
        if (!c.retained_mofs.empty()) {
            // The registered predecessor's MOF compilation is current only for
            // byte-identical sources (equal signed digests in both manifests).
            auto incoming = c.stored_manifest;
            if (incoming.size() >= 4 && !memcmp(incoming.data(), "DCM\1", 4))
                incoming = decode_manifest(dictionary, incoming);
            for (const auto &[dir, leaf] : c.retained_mofs) {
                auto before = manifest_wbem_digest(xml, leaf, dir), after = manifest_wbem_digest(incoming, leaf, dir);
                if (!before || !after)
                    throw std::runtime_error("MOF source is not a single signed WBEM member: " + leaf);
                if (*before == *after || !install)
                    continue; // a staged-only source is not compiled
                // The live file is the predecessor's signed source; its classes
                // are recompiled from the new source at commit, its instances
                // must stay exactly the same.
                auto path = impl->disk.destination(dir, c.assembly.arch) + "/" + leaf;
                auto live = impl->disk.read(path, 16U << 20);
                if (base64_sha256(live) != *before)
                    throw std::runtime_error("live MOF differs from its signed predecessor: " + leaf);
                // A changed WOW source (e.g. arm64.arm wmic cli.mof): CSI compiles
                // only native System32 sources unless the WOW path is explicitly
                // listed in Autorecover MOFs.
                if (c.assembly.arch == "arm64.x86" || c.assembly.arch == "arm64.arm" ||
                    c.assembly.arch == "wow64") {
                    const auto &sw = impl->state("SOFTWARE").edit;
                    const S cim = "Microsoft\\WBEM\\CIMOM";
                    const S wow_dir = c.assembly.arch == "arm64.arm" ? "sysarm32\\wbem\\" : "syswow64\\wbem\\";
                    auto names_wow = [&](const std::optional<HiveValue> &l) {
                        if (!l)
                            return false;
                        S text;
                        for (size_t i = 0; i + 1 < l->bytes.size(); i += 2)
                            text += char(l->bytes[i] >= 'A' && l->bytes[i] <= 'Z' ? l->bytes[i] + 32 : l->bytes[i]);
                        return text.find(wow_dir + folded(leaf)) != S::npos;
                    };
                    if (!names_wow(sw.read(cim, "Autorecover MOFs")) &&
                        !names_wow(sw.read("Wow6432Node\\" + cim, "Autorecover MOFs")) &&
                        !names_wow(sw.read("WowAA32Node\\" + cim, "Autorecover MOFs")))
                        continue;
                }
                // Its DeleteInstance pragmas are part of that contract too (PolicMan.mof
                // 8457 only gains a final newline; it keeps eleven).
                auto prior = wmi::parse_mof(live);
                impl->pending_mofs.push_back({path, *after, c.identity + "/" + leaf, std::move(prior.instances),
                                              std::move(prior.deleted_instances)});
            }
        }
        if (!c.profile_actions.empty()) {
            // A plain per-user value whose data changes with each build (UEVAgent's
            // HKCU\Software\Microsoft\UEV\Agent UserConsoleVersion, 7920 -> 10248 in
            // KB5143899) is rewritten in the default user template: offline DISM
            // changes exactly that value of Users\Default\NTUSER.DAT.
            std::vector<std::vector<RegistryEntry>> prior(c.profile_actions.size());
            if (!same_profile_declarations(xml, old, c)) {
                auto changed = changed_profile_values(xml, old, c);
                need(changed.has_value(), "user or logon template declaration changed from predecessor");
                prior = std::move(*changed);
            }
            if (install) {
                std::map<S, std::unique_ptr<HiveEdit>> profiles;
                for (size_t index = 0; index < c.profile_actions.size(); ++index) {
                    const auto &a = c.profile_actions[index];
                    auto t = user_template_key(a.name);
                    need(t.has_value(), "unrecognized registry profile");
                    if (!prior[index].empty()) {
                        // The template must still hold the predecessor's values.
                        need(t->hive == "USER_TEMPLATE", "changed HKU\\.DEFAULT declaration from predecessor");
                        auto &edit = impl->state("NTUSER").edit;
                        if (!edit.has_key(t->key))
                            throw std::runtime_error("missing existing profile template binding: " + a.name);
                        for (size_t i = 0; i < a.entries.size(); ++i) {
                            if (edit.read(t->key, prior[index][i].name) != registry_data(prior[index][i], impl->runtime))
                                throw std::runtime_error("profile template value differs from its predecessor: " +
                                                         a.name + "/" + a.entries[i].name);
                            edit.set(t->key, a.entries[i].name, registry_data(a.entries[i], impl->runtime));
                        }
                        continue;
                    }
                    auto &p = profiles[t->hive];
                    if (!p) {
                        auto raw = t->hive == "DEFAULT"
                                       ? impl->disk.read("/Windows/System32/config/DEFAULT", 128U << 20)
                                       : impl->disk.default_user_hive();
                        p = std::make_unique<HiveEdit>(raw);
                    }
                    if (!p->has_key(t->key)) {
                        if (!a.entries.empty() && a.security.empty() &&
                            std::all_of(a.entries.begin(), a.entries.end(),
                                        [](const auto &v) { return v.mutable_default; }))
                            continue;
                        // A bare key declaration (no values, no security) is not
                        // materialized in the template (CTF\TIP language profiles
                        // are absent from the base default user hive).
                        if (a.entries.empty() && a.security.empty())
                            continue;
                        throw std::runtime_error("missing existing profile template binding: " + a.name);
                    }
                    // Paths in a profile string were expanded with the setup
                    // drive ("@X:\Windows\System32\..."); compare drive-agnostic.
                    auto driveless = [](const std::optional<HiveValue> &v) {
                        if (!v || (v->type != 1 && v->type != 2))
                            return v;
                        auto text = reg_text(*v);
                        for (size_t i = 0; i + 2 < text.size(); ++i)
                            if (text[i + 1] == ':' && text[i + 2] == '\\' &&
                                ((text[i] >= 'A' && text[i] <= 'Z') || (text[i] >= 'a' && text[i] <= 'z')) &&
                                (i == 0 || !isalnum(static_cast<unsigned char>(text[i - 1]))))
                                text[i] = '?';
                        return std::optional<HiveValue>(HiveValue{v->type, reg_utf16(text)});
                    };
                    for (const auto &e : a.entries) {
                        if (e.value.find("$(") != S::npos)
                            impl->read_runtime(c.assembly.arch);
                        auto installed = p->read(t->key, e.name),
                             declared = std::optional<HiveValue>(registry_data(e, impl->runtime));
                        if (e.value.find("$(") != S::npos && !e.mutable_default) {
                            if (driveless(installed) != driveless(declared))
                                throw std::runtime_error("profile template value differs: " + a.name + "/" +
                                                         e.name);
                            continue;
                        }
                        if (e.mutable_default ? installed && installed->type != declared->type
                                              : installed != declared)
                            throw std::runtime_error("profile template value differs: " + a.name + "/" +
                                                     e.name);
                    }
                    if (!a.security.empty()) {
                        auto sd = c.file_sddl.find(a.security);
                        need(sd != c.file_sddl.end(), "unresolved profile key security");
                        // A protected DACL-only descriptor is compared exactly.
                        // Other forms (owner/group, auto-inherited) were applied by
                        // the factory install of the identical predecessor
                        // declaration (same_profile_declarations); nothing here
                        // rewrites the template's security.
                        if (sd->second.starts_with("D:P(") && sd->second.find(':', 2) == S::npos)
                            need(matches_protected_registry_dacl(sd->second, p->security(t->key)),
                                 "profile key DACL differs from signed declaration");
                    }
                }
            }
        }
        if (!c.retained_profile_keys.empty()) {
            need(same_profile_keys(xml, old, c.retained_profile_keys),
                 "per-user key declaration differs from signed predecessor");
            if (install) {
                // HKCU in the offline template is NTUSER.DAT, not HKU/.DEFAULT.
                // An unchanged empty-key declaration does not reset values or
                // change permissions in the template or in existing profiles.
                HiveEdit profile(impl->disk.default_user_hive());
                std::unique_ptr<HiveEdit> system_default;
                constexpr std::string_view dot_default = ".default\\";
                for (const auto &key : c.retained_profile_keys) {
                    if (key.starts_with(dot_default)) {
                        if (!system_default)
                            system_default = std::make_unique<HiveEdit>(
                                impl->disk.read("/Windows/System32/config/DEFAULT", 128U << 20));
                        if (!system_default->has_key(key.substr(dot_default.size())))
                            throw std::runtime_error("missing registered key in the DEFAULT hive: " + key);
                    } else if (!profile.has_key(key))
                        throw std::runtime_error("missing registered key in the default user profile: " + key);
                }
            }
        }
        if (install && !c.retained_security_provider.empty()) {
            impl->select_control();
            char cs[20];
            snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
            auto order = impl->state("SYSTEM").edit.read(S(cs) + "\\Control\\SecurityProviders",
                                                         "SecurityProviders");
            need(order && order->type == 1, "missing installed security provider order");
            S list = reg_text(*order);
            unsigned matches = 0;
            for (size_t pos = 0;;) {
                auto end = list.find(',', pos);
                auto item = folded(list.substr(pos, end - pos));
                auto first = item.find_first_not_of(' ');
                if (first != S::npos && item.substr(first, item.find_last_not_of(' ') - first + 1) ==
                                            c.retained_security_provider)
                    ++matches;
                if (end == S::npos)
                    break;
                pos = end + 1;
            }
            const auto &mod = c.retained_security_provider;
            need(matches == 1 && impl->disk.member_projects_to(stem, mod, "/Windows/System32") &&
                     manifest_projects_file(xml, stem, mod, "$(runtime.system32)\\",
                                            impl->disk.read("/Windows/System32/" + mod, 128U << 20)),
                 "installed security provider membership or module differs from signed predecessor");
        }
        for (const auto &[ini, classic_counter_declaration] : c.classic_counter_inis) {
            need(same_registered_file(xml, old, ini, classic_counter_declaration),
                 "classic counter installation declaration changed");
            // Installed at this very version, its counters are registered: the
            // .NET Framework rollup carries its nine such components again, whose
            // INI only names another ("file=netmemorycache.ini").
            if (install && old.version != c.assembly.version) {
                auto incoming = c.stored_manifest;
                if (incoming.size() >= 4 && !memcmp(incoming.data(), "DCM\1", 4))
                    incoming = decode_manifest(dictionary, incoming);
                auto member = [&](const S &leaf) {
                    auto f = c.files.find(leaf);
                    need(f != c.files.end(), "missing owned counter file");
                    auto dest = impl->disk.destination(f->second.destination, c.assembly.arch);
                    auto data = impl->disk.read(dest + "/" + leaf, 1U << 20);
                    S macro = folded(f->second.destination);
                    need(impl->disk.member_projects_to(stem, leaf, dest) &&
                             manifest_projects_file(xml, stem, leaf, macro, data) &&
                             manifest_projects_file(incoming, c.identity, leaf, macro, data),
                         "counter INI or header no longer matches signed predecessor");
                    return data;
                };
                // The symbol header need not share the INI's name (rasctrs.ini
                // uses rasctrnm.h; ESENT uses esentprf.hxx): take the one header owned next to the INI
                // directory; the parser checks it is the INI's symbolfile.
                S hdr;
                if (auto f = c.files.find(ini); f != c.files.end()) {
                    auto dir = folded(f->second.destination);
                    need(dir.ends_with("\\0000\\"), "counter INI has wrong destination");
                    dir.resize(dir.size() - 5);
                    for (const auto &[leaf, file] : c.files)
                        if ((leaf.ends_with(".h") || leaf.ends_with(".hxx")) && folded(file.destination) == dir) {
                            need(hdr.empty(), "ambiguous owned counter header");
                            hdr = leaf;
                        }
                }
                need(!hdr.empty(), "missing owned counter file");
                auto def = parse_classic_counters(member(ini), member(hdr));
                const auto inf = "$(runtime.inf)\\" + folded(def.service) + "\\";
                need(folded(def.header) == hdr && folded(c.files.at(hdr).destination) == inf &&
                         folded(c.files.at(ini).destination) == inf + "0000\\",
                     "counter INI or header has wrong destination");
                impl->select_control();
                impl->read_runtime(c.assembly.arch);
                char cs[20];
                snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
                auto &sys = impl->state("SYSTEM").edit;
                auto key = S(cs) + "\\Services\\" + def.service + "\\Performance";
                S lib;
                std::set<S> exports;
                unsigned matches = 0;
                for (const auto &k : c.registry) {
                    if (folded(k.name) != "hkey_local_machine\\system\\currentcontrolset\\services\\" +
                                              folded(def.service) + "\\performance")
                        continue;
                    ++matches;
                    for (const auto &e : k.entries) {
                        auto name = folded(e.name);
                        auto expected = registry_data(e, impl->runtime);
                        need(sys.read(key, e.name) == expected, "counter service binding differs");
                        if (name == "open" || name == "collect" || name == "close")
                            exports.insert(reg_text(expected));
                        else if (name == "library") {
                            auto macro = folded(e.value);
                            // CSI macro, or the expanded spelling Windows Search uses.
                            std::string_view prefix = "$(runtime.system32)\\";
                            if (macro.starts_with("%systemroot%\\system32\\"))
                                prefix = "%systemroot%\\system32\\";
                            need(macro.starts_with(prefix) && macro.ends_with(".dll"),
                                 "unsupported counter module");
                            lib = macro.substr(prefix.size());
                            need(!lib.empty() && lib.size() <= 255 &&
                                     lib.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-_.") ==
                                         S::npos,
                                 "invalid counter DLL");
                        }
                    }
                }
                bool kernel_wmi_counter = false;
                if (!matches) {
                    // Another component registers the counter service (TAPI's
                    // TAPISRV\Performance comes from the service, the INI from
                    // tapicore): take its entry points as installed, then verify
                    // the module and its exports below. A kernel-mode driver
                    // (e.g. rdyboost in 28000) registers classic counters via
                    // lodctr without a user-mode PerfDLL (no Library/Open/
                    // Collect/Close): verify_classic_registration below still
                    // checks its assigned range and Perflib text tables.
                    auto library = sys.read(key, "Library");
                    auto svc_type = sys.read(S(cs) + "\\Services\\" + def.service, "Type");
                    uint32_t svc_type_val = 0;
                    if (svc_type && svc_type->type == 4 && svc_type->bytes.size() == 4) {
                        const auto &b = svc_type->bytes;
                        svc_type_val = uint32_t(b[0]) | uint32_t(b[1]) << 8 | uint32_t(b[2]) << 16 |
                                       uint32_t(b[3]) << 24;
                    }
                    if (!library && !sys.read(key, "Open") && !sys.read(key, "Collect") &&
                        !sys.read(key, "Close") && (svc_type_val == 1 || svc_type_val == 2)) {
                        kernel_wmi_counter = true;
                        matches = 1;
                    } else {
                        need(library && (library->type == 1 || library->type == 2), "missing counter library");
                        auto path = folded(reg_text(*library));
                        constexpr std::string_view prefix = "%systemroot%\\system32\\";
                        need(path.starts_with(prefix) && path.ends_with(".dll"), "unsupported counter module");
                        lib = path.substr(prefix.size());
                        need(lib.size() <= 255 &&
                                 lib.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-_.") == S::npos,
                             "invalid counter DLL");
                        for (const char *entry : {"Open", "Collect", "Close"}) {
                            auto v = sys.read(key, entry);
                            need(v && v->type == 1, "missing counter entry point");
                            exports.insert(reg_text(*v));
                        }
                        matches = 1;
                    }
                }
                if (!kernel_wmi_counter) {
                    need(matches == 1 && !lib.empty() && exports.size() == 3,
                         "incomplete counter service entry points");
                    verify_setup_exports(registered_module(lib, "$(runtime.system32)\\", false), exports);
                }
                verify_classic_registration(
                    def, ini, sys, impl->state("SOFTWARE").edit, cs, [&](const S &leaf) {
                        return impl->disk.read("/Windows/System32/" + leaf, 32U << 20);
                    });
            }
        }
        if (install && !c.registered_mofs.empty()) {
            const auto &sw = impl->state("SOFTWARE").edit;
            const S cim = "Microsoft\\WBEM\\CIMOM";
            auto list = sw.read(cim, "Autorecover MOFs"), dir = sw.read(cim, "Repository Directory"),
                 driver = sw.read(cim, "Default Repository Driver");
            need(list && dir && dir->type == 2 &&
                     folded(reg_text(*dir)) == "%systemroot%\\system32\\wbem\\repository" && driver &&
                     driver->type == 1 &&
                     folded(reg_text(*driver)) == "{7998dc37-d3fe-487c-a60a-7701fcc70cc6}",
                 "unsupported active WMI repository configuration");
            const S macro = "$(runtime.wbem)\\";
            const S dir_path = impl->disk.destination(macro, c.assembly.arch);
            auto incoming = c.stored_manifest;
            if (incoming.size() >= 4 && !memcmp(incoming.data(), "DCM\1", 4))
                incoming = decode_manifest(dictionary, incoming);
            auto maps = impl->disk.wmi_mappings();
            std::vector<std::tuple<size_t, S, Bytes>> retained; // retained sources, by autorecover position
            auto autorecover_position = [&](const S &mof) {
                // The list may hold empty items; split the UTF-16 text on NULs.
                size_t index = 0;
                S item;
                for (size_t i = 0; i + 1 < list->bytes.size(); i += 2) {
                    const char ch = char(list->bytes[i]);
                    if (ch || list->bytes[i + 1]) {
                        item += ch >= 'A' && ch <= 'Z' ? char(ch + 32) : ch;
                        continue;
                    }
                    if (item.ends_with("\\" + folded(mof)))
                        return index;
                    if (!item.empty())
                        ++index;
                    item.clear();
                }
                return index + 1;
            };
            for (const auto &mof : c.registered_mofs) {
                // Only native sources are autorecovered: the WOW wmp.mof is
                // absent from the list in the base and the reference.
                if (c.assembly.arch == "arm64" || c.assembly.arch == "amd64")
                    verify_registered_mof_path(*list, mof);
                // A WOW MOF named by neither autorecover list was never
                // compiled (wmp.mof in the base and the reference): there are
                // no classes to retain.
                bool never_compiled = false;
                if (c.assembly.arch != "arm64" && c.assembly.arch != "amd64") {
                    auto listed = [&](const HiveValue &l) {
                        try {
                            verify_inactive_mofs(l, {mof});
                            return false;
                        } catch (const std::runtime_error &) {
                            return true;
                        }
                    };
                    auto wow_list = sw.read("Wow6432Node\\" + cim, "Autorecover MOFs");
                    never_compiled = !listed(*list) && !(wow_list && listed(*wow_list));
                }
                auto bytes = impl->disk.read(dir_path + "/" + mof, 4U << 20);
                const bool registered = impl->disk.member_projects_to(stem, mof, dir_path) &&
                                        manifest_projects_file(xml, stem, mof, macro, bytes, c.assembly.arch);
                if (registered && (c.assembly.arch == "arm64" || c.assembly.arch == "amd64") &&
                    c.native_contracts.empty() &&
                    !manifest_projects_file(incoming, c.identity, mof, macro, bytes, c.assembly.arch)) {
                    // A changed source (smbwmiv2.mof): its classes are
                    // recompiled from the new source at commit, the predecessor's
                    // instances must stay exactly the same.
                    auto after = manifest_wbem_digest(incoming, mof, macro);
                    if (!after)
                        throw std::runtime_error("MOF source is not a single signed WBEM member: " + mof);
                    auto parsed = wmi::parse_mof(bytes);
                    impl->pending_mofs.push_back({dir_path + "/" + mof, *after, c.identity + "/" + mof,
                                                  std::move(parsed.instances), std::move(parsed.deleted_instances)});
                    continue;
                }
                // A changed WOW source (nlmcim.mof x86 3912). CSI compiles only
                // native sources: the autorecover lists name System32 paths alone
                // (the WOW list is empty in the base). With no SysWOW64 entry the
                // WOW copy was never compiled, so it needs no recompilation.
                if (registered && (c.assembly.arch == "arm64.x86" || c.assembly.arch == "arm64.arm" ||
                                   c.assembly.arch == "wow64") &&
                    !manifest_projects_file(incoming, c.identity, mof, macro, bytes, c.assembly.arch) &&
                    manifest_wbem_digest(incoming, mof, macro)) {
                    auto names_wow = [&](const std::optional<HiveValue> &l) {
                        if (!l)
                            return false;
                        S text;
                        for (size_t i = 0; i + 1 < l->bytes.size(); i += 2)
                            text += char(l->bytes[i] >= 'A' && l->bytes[i] <= 'Z' ? l->bytes[i] + 32 : l->bytes[i]);
                        const S wow_dir = c.assembly.arch == "arm64.arm" ? "sysarm32\\wbem\\" : "syswow64\\wbem\\";
                        return text.find(wow_dir + folded(mof)) != S::npos;
                    };
                    if (!names_wow(list) && !names_wow(sw.read("Wow6432Node\\" + cim, "Autorecover MOFs")))
                        continue;
                }
                need(registered &&
                         manifest_projects_file(incoming, c.identity, mof, macro, bytes, c.assembly.arch),
                     "MOF requires recompilation or is not registered by its signed predecessor");
                if (c.native_contracts.contains("mof") && !native_peer.arch.empty()) {
                    // The active autorecover entry names the native file. A WOW
                    // projection can share its class only when both inputs agree.
                    const S wow_cim = "Wow6432Node\\" + cim;
                    auto wow_list = sw.read(wow_cim, "Autorecover MOFs");
                    need(wow_list && sw.read(wow_cim, "Repository Directory") == dir &&
                             sw.read(wow_cim, "Default Repository Driver") == driver,
                         "WOW WMI uses a different repository");
                    verify_inactive_mofs(*wow_list, {mof});
                    const auto native = native_peer.store_name();
                    const auto native_dir = impl->disk.destination(macro, native_peer.arch);
                    need(impl->disk.member_projects_to(native, mof, native_dir) &&
                             impl->disk.read(native_dir + "/" + mof, 4U << 20) == bytes &&
                             manifest_projects_file(native_manifest, native, mof, macro, bytes),
                         "WOW and registered native WMI inputs differ");
                }
                auto read_page = [&](WmiFile file, uint32_t page, uint32_t floor) {
                    return impl->disk.wmi_page(file, page, floor);
                };
                if (mof == "win32_tpm.mof" &&
                    folded(c.assembly.name) == "microsoft-windows-tpm-driver-wmi" &&
                    (c.assembly.arch == "arm64" || c.assembly.arch == "amd64")) {
                    // This is a provider, not an ETW event class. Verify its methods,
                    // namespace and registrations, then prove that we are retaining
                    // the complete canonical repository (including namespace ACLs).
                    auto clsid = verify_tpm_provider(bytes, maps, read_page);
                    constexpr auto module = "win32_tpm.dll";
                    auto member = c.files.find(module);
                    need(member != c.files.end() && folded(member->second.destination) == macro,
                         "TPM provider DLL does not belong to the signed MOF component");
                    const S path = "Classes\\CLSID\\" + clsid + "\\InprocServer32";
                    auto dll = sw.read(path, "");
                    need(dll && dll->type == 1 && sw.read(path, "ThreadingModel") == reg_string("Both"),
                         "TPM provider COM registration unavailable");
                    S target = folded(reg_text(*dll)), expected = folded(dir_path) + "/" + module;
                    std::replace(target.begin(), target.end(), '\\', '/');
                    // OEM canonical hives can contain a setup-volume drive letter.
                    // Verify the resource inside the offline Windows volume; the
                    // ordinary CSI registry update binds the final runtime letter.
                    need(target.size() > 2 && target[0] >= 'a' && target[0] <= 'z' && target[1] == ':' &&
                             target.substr(2) == expected,
                         "TPM class resolves to a different provider");
                    auto prior_dll = impl->disk.read(dir_path + "/" + module, 128U << 20);
                    need(
                        impl->disk.member_projects_to(stem, module, dir_path) &&
                            manifest_projects_file(xml, stem, module, macro, prior_dll, c.assembly.arch),
                        "TPM provider predecessor hardlink or signed digest differs");
                    verify_setup_exports(prior_dll, {"DllGetClassObject"});
                    need(impl->setup_exports
                             .emplace(std::make_pair(c.identity, S(module)),
                                      std::set<S>{"DllGetClassObject"})
                             .second,
                         "duplicate TPM provider module verification");
                    try {
                        impl->disk.prove_wmi_retention(mof, bytes);
                    } catch (const std::runtime_error &) {
                        // Earlier MOF compilations in this transaction or a prior
                        // update changed the repository (887 after KB5043080):
                        // byte identity with the canonical image no longer holds,
                        // so the full compiler proves retention semantically.
                        retained.emplace_back(autorecover_position(mof), mof, bytes);
                    }
                } else if (!never_compiled)
                    try {
                        verify_etw_mof(bytes, maps, read_page);
                    } catch (const std::runtime_error &) {
                        // The narrow ETW checker rejects some valid syntax; the
                        // full compiler proves the same retention semantically.
                        retained.emplace_back(autorecover_position(mof), mof, bytes);
                    }
            }
            // Verified together, in the order Windows compiled them.
            std::ranges::sort(retained, {}, [](const auto &r) { return std::get<0>(r); });
            std::vector<std::span<const uint8_t>> sources;
            for (const auto &[_, __, b] : retained)
                sources.push_back(b);
            if (!sources.empty()) {
                try {
                    auto batch = parse_retained_mof_batch(sources);
                    if (!batch.empty())
                        impl->retained_mof_batches.push_back(std::move(batch));
                } catch (const std::runtime_error &) {
                    // Unchanged MOFs using syntax outside the ETW/class compiler
                    // (e.g. WMIC cli.mof / cliegaliases.mof embedded instances)
                    // are proven retained when their signed bytes and the WMI
                    // repository both still match the canonical image.
                    for (const auto &[_, leaf, b] : retained)
                        impl->disk.prove_wmi_retention(leaf, b);
                }
            }
        }
        // Staging runs no firewall installer: changed rules of a staged
        // component (Networking-MpsSvc-Rules-RemoteDesktop 7705 under a Core
        // image's staged EnterpriseEdition rules package) write nothing.
        if (install && (!c.firewall.rules.empty() || !c.firewall.authenticated_execute_url.empty())) {
            auto prior = registered_firewall(xml, old);
            need(prior.has_value(), "firewall rules or HTTP reservation changed from their signed predecessor");
            impl->select_control();
            char cs[20];
            snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
            if (*prior == c.firewall)
                verify_firewall_registration(impl->state("SYSTEM").edit, cs, c.firewall);
            else
                update_disabled_firewall_rules(impl->state("SYSTEM").edit, cs, *prior, c.firewall);
        }
        if (c.inherited_xml.contains("mvid")) {
            // One System32 DLL, or a lone executable (ddodiag.exe 9278).
            auto module = [&](const char *ext) {
                return std::find_if(c.files.begin(), c.files.end(), [&](const auto &e) {
                    return e.first.ends_with(ext) && folded(e.second.destination) == "$(runtime.system32)\\";
                });
            };
            auto dll = module(".dll");
            if (dll == c.files.end())
                dll = module(".exe");
            need(dll != c.files.end(), "native MVID placeholder has no System32 DLL");
            const auto &leaf = dll->first;
            auto bytes = impl->disk.read("/Windows/WinSxS/" + stem + "/" + leaf, 128U << 20);
            const bool wow = c.assembly.arch == "arm64.x86" || c.assembly.arch == "arm64.arm" ||
                             c.assembly.arch == "wow64";
            const char *sysdir = c.assembly.arch == "arm64.arm"
                                     ? "/Windows/SysArm32"
                                     : (wow ? "/Windows/SysWOW64" : "/Windows/System32");
            need((!install || impl->disk.member_projects_to(stem, leaf, sysdir)) &&
                     manifest_projects_file(xml, stem, leaf, "$(runtime.system32)\\", bytes, c.assembly.arch),
                 "native MVID placeholder has no signed predecessor DLL");
            if (!wow)
                leaf.ends_with(".exe") ? verify_native_arm64_executable(bytes) : verify_native_arm64_dll(bytes);
        }
        for(const auto&svc:c.services)if(install && !svc.protected_executable.empty()){
            auto &leaf=svc.protected_executable;
            need(impl->disk.member_projects_to(stem,leaf,"/Windows/System32") &&
                 manifest_projects_file(xml,stem,leaf,"$(runtime.system32)\\",impl->disk.read("/Windows/System32/"+leaf,128U<<20)),
                 "existing protected service no longer uses its signed executable");
            }
        // A staged component (UnifiedWriteFilter-UX) registers its tasks when it is
        // enabled; offline servicing leaves them alone.
        if (!c.tasks.empty() && install) {
            need(impl->previous_winners.contains(c.identity),
                 "scheduled task has no installed predecessor");
            auto previous_tasks = predecessor_tasks(xml, old);
            const bool unchanged = previous_tasks.size() == c.tasks.size() &&
                                   std::ranges::all_of(c.tasks, [&](const auto &next) {
                                       return std::ranges::any_of(previous_tasks, [&](const auto &p) {
                                           return p.uri == next.uri && p.digest == next.digest;
                                       });
                                   });
            const auto &sw = impl->state("SOFTWARE").edit;
            const bool feature_tasks =
                folded(c.assembly.name) == "microsoft-windows-flighting-featureconfiguration-tasks";
            const bool rewritable =
                !feature_tasks &&
                std::ranges::all_of(c.tasks, [](const auto &t) { return t.cache.has_value(); });
            if (!unchanged && rewritable) {
                // A changed (or added) task is registered again under a new
                // GUID, exactly as offline CBS does (TaskCache only); an
                // unchanged one keeps its canonical registration.
                auto &software = impl->state("SOFTWARE").edit;
                for (const auto &t : c.tasks) {
                    const bool same = std::ranges::any_of(previous_tasks, [&](const auto &p) {
                        return folded(p.uri) == folded(t.uri) && p.digest == t.digest;
                    });
                    if (same)
                        (void)impl->disk.prove_task_retention(software, t);
                    else {
                        (void)write_task_registration(software, t);
                        impl->disk.task_rewritten(t.uri);
                    }
                }
                // A task the update no longer declares (PerformanceTraceHandler
                // 9278: RequestTrace) is unregistered once its canonical
                // registration is proven.
                for (const auto &p : previous_tasks)
                    if (std::ranges::none_of(c.tasks, [&](const auto &n) { return folded(n.uri) == folded(p.uri); })) {
                        (void)impl->disk.prove_task_retention(software, p);
                        remove_task_registration(software, p.uri);
                        impl->disk.task_rewritten(p.uri);
                    }
            } else if (!unchanged) {
                need(feature_predecessor && (c.assembly.arch == "arm64" || c.assembly.arch == "amd64") &&
                         c.assembly.language == "neutral" && c.assembly.token == "31bf3856ad364e35" &&
                         c.assembly.scope == "nonSxS" &&
                         folded(c.assembly.name) ==
                             "microsoft-windows-flighting-featureconfiguration-tasks" &&
                         !c.registry.empty(),
                     "scheduled task requires a new or changed registration");
                for (const auto &next : c.tasks) {
                    if (next.feature != RegisteredTask::FeatureSchedule::bootstrap_time)
                        continue;
                    const S clsid = "Classes\\CLSID\\" + next.com_class;
                    // Already registered by the predecessor (1742 added the
                    // bootstrap task; 8521 carries it): its class must still be
                    // the fcon.dll provider.
                    if (std::ranges::any_of(previous_tasks, [&](const auto &p) { return folded(p.uri) == folded(next.uri); })) {
                        auto path = clsid + "\\InprocServer32";
                        auto dll = sw.read(path, "");
                        need(dll && (dll->type == 1 || dll->type == 2) &&
                                 folded(reg_text(*dll)).ends_with("\\system32\\fcon.dll"),
                             "registered bootstrap task handler is not fcon.dll");
                        continue;
                    }
                    if (sw.has_key(clsid))
                        throw std::runtime_error("new FeatureConfig class already registered: " + next.com_class + " (" +
                                                 next.uri + ")");
                    const auto server =
                        folded("HKEY_CLASSES_ROOT\\CLSID\\" + next.com_class + "\\InProcServer32");
                    need(std::ranges::any_of(
                             c.registry,
                             [&](const auto &k) {
                                 if (folded(k.name) != server)
                                     return false;
                                 return std::ranges::any_of(k.entries, [](const auto &v) {
                                     return v.name.empty() && v.type == "REG_SZ" && v.hint.empty() &&
                                            folded(v.value) == "$(runtime.system32)\\fcon.dll";
                                 });
                             }),
                         "signed component does not install the new task handler");
                }
                verify_setup_exports(registered_module("fcon.dll", "$(runtime.system32)\\", false),
                                     {"DllGetClassObject"});
                *feature_predecessor = std::move(previous_tasks);
            } else
                for (const auto &t : c.tasks) {
                    if (!t.canonical_task) {
                        verify_registered_task(sw, t);
                        continue;
                    }
                    // A WOW build may declare its native peer's task differently
                    // (SetupCleanupTask: the arm64 declaration spells out every default
                    // setting, the arm64.x86 one does not). The registration follows the
                    // native one: base and 1742 hold its hash d1a235..., never the WOW
                    // declaration's. Once the peer proved or rewrote it in this chain, an
                    // unchanged WOW declaration is not checked against it.
                    if (c.assembly.arch != "arm64" && c.assembly.arch != "amd64" && impl->disk.task_owned_elsewhere(t))
                        continue;
                    // A COM handler in a System32 subdirectory (SetupCleanupTask: oobe\)
                    // comes back with it; split it into the module and its folder.
                    auto module = impl->disk.prove_task_retention(sw, t);
                    S module_dir = t.module_dir;
                    if (auto slash = module.rfind('\\'); slash != S::npos && !t.com_class.empty()) {
                        module_dir = "$(runtime.system32)\\" + module.substr(0, slash) + "\\";
                        module = module.substr(slash + 1);
                    }
                    if (module.empty() && !t.com_class.empty())
                        continue; // a service-hosted (AppID) handler, retained unchanged
                    // A WOW copy's task runs the native program; the native winner's
                    // declaration (same_native_contracts) owns and verifies it.
                    if ((c.assembly.arch == "arm64.x86" || c.assembly.arch == "arm64.arm" ||
                         c.assembly.arch == "wow64") && c.native_contracts.contains("taskScheduler"))
                        continue;
                    auto owned = c.files.find(module);
                    auto check_module = [&](const Bytes &image) {
                        if (t.com_class.empty())
                            verify_native_arm64_executable(image);
                        else
                            verify_setup_exports(image, {"DllGetClassObject"});
                    };
                    const S guest_dir = impl->disk.destination(module_dir, c.assembly.arch);
                    if (owned == c.files.end()) {
                        // Another component's program. In System32 it is bound to
                        // its registered owner; in a System32 subdirectory
                        // (Wat\WatAdminSvc.exe) the canonical TaskCache match
                        // above is the whole proof of retention.
                        need(folded(module_dir).starts_with("$(runtime.system32)\\"),
                             "retained task program is not owned by its component");
                        if (folded(module_dir) == "$(runtime.system32)\\") {
                            // A retained task may run a program no component
                            // ships any more (Application Experience\AitAgent:
                            // aitagent.exe, kept in the base and the reference).
                            // With no owner and no file, the canonical TaskCache
                            // match above is the proof.
                            const bool unowned = impl->state("COMPONENTS")
                                                     .edit.children("DerivedData\\Components",
                                                                    csi_file_reference(module))
                                                     .empty();
                            if (unowned) {
                                for (const auto &leaf : impl->disk.list_files("/Windows/System32"))
                                    need(folded(leaf) != folded(module), "unowned task program exists");
                            } else
                                check_module(registered_module(module, "$(runtime.system32)\\", false));
                        }
                    } else {
                        need(folded(owned->second.destination) == folded(module_dir),
                             "misplaced retained task server");
                        auto image = impl->disk.read(guest_dir + "/" + module, 128U << 20);
                        // AMD64 too: containers-client-manager-cleanup 8115 keeps
                        // CmCleanup, whose cmcleanup.dll is 7309's until the commit.
                        need(impl->disk.member_projects_to(stem, module, guest_dir) &&
                                 manifest_projects_file(xml, stem, module, folded(owned->second.destination),
                                                        image, c.assembly.arch),
                             "retained task program differs from its signed predecessor");
                        check_module(image);
                        if (!t.com_class.empty())
                            impl->setup_exports[{c.identity, module}].insert("DllGetClassObject");
                    }
                }
        }
        if (c.os_loader_group)
            need(manifest_declares_os_loader(xml, old), "new or changed OS Loader category declaration");
        if (!c.efi_transports.empty()) {
            const auto before = efi_transport_files(xml, old);
            if (!same_efi_transport_action(xml, old, c.efi_transports)) {
                // An update may add a transport (debuggertransport-network 7309:
                // kd_02_1d0f.dll). The reference has it in System32 and Boot\EFI
                // but not on the ESP; a removed one is not supported.
                S removed;
                for (const auto &f : before)
                    if (!c.efi_transports.contains(f))
                        removed += " -" + f;
                if (!removed.empty())
                    throw std::runtime_error("unsupported change in EFI transport deployment:" + removed);
                if (install)
                    for (const auto &f : c.efi_transports)
                        if (!before.contains(f))
                            impl->added_transports.emplace(c.identity, f);
            }
            if (install) {
                size_t total = 0;
                for (const auto &name : before) {
                    auto source = impl->disk.read("/Windows/WinSxS/" + stem + "/" + name, 16U << 20);
                    total += source.size();
                    need(total <= 128U << 20 &&
                             manifest_projects_file(xml, stem, name, "$(runtime.system32)\\", source),
                         "previous EFI transport differs from its registered manifest");
                    need(impl->previous_transports
                             .emplace(std::make_pair(c.identity, name), std::move(source))
                             .second,
                         "duplicate EFI transport action");
                }
            }
        }
        if (c.time_zone_update && install) {
            impl->select_control();
            char key[96];
            std::snprintf(key, sizeof key, "ControlSet%03u\\Control\\TimeZoneInformation",
                          impl->control);
            auto &sys = impl->state("SYSTEM").edit;
            auto value = sys.read(key, "TimeZoneKeyName");
            need(value && value->type == 1 && value->bytes.size() <= 258 && value->bytes.size() % 2 == 0,
                 "missing active time zone");
            // TimeZoneKeyName is commonly stored as a padded fixed-size array.
            auto &buf = value->bytes;
            while (buf.size() >= 4 && !buf.back() && !buf[buf.size() - 2] && !buf[buf.size() - 3] &&
                   !buf[buf.size() - 4])
                buf.resize(buf.size() - 2);
            S name = reg_text(*value);
            auto current = c.stored_manifest;
            if (current.size() >= 4 && !memcmp(current.data(), "DCM\1", 4))
                current = decode_manifest(dictionary, current);
            if (!c.native_contracts.contains("timezoneAI"))
                need(same_active_time_zone(xml, current, old, c.assembly, name),
                     "active time zone rules changed; current transitions need recomputation");
            const S zone = "Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\" + name;
            auto &sw = impl->state("SOFTWARE").edit;
            auto tzi = sw.read(zone, "TZI");
            need(tzi && tzi->type == 3 && tzi->bytes.size() == 44,
                 "missing active time zone definition");
            std::set<S> confirmed;
            // Setup writes the active settings from the zone's newest
            // Dynamic DST rule (26100.1 arm64 en-US: Pacific Standard Time is
            // the 2007 rule, March/November, while TZI keeps the 2006 rule
            // April/October), as TIME_FIELDS.
            const S dynamic = zone + "\\Dynamic DST";
            std::optional<HiveValue> latest;
            S latest_name;
            if (auto last = sw.read(dynamic, "LastEntry")) {
                need(last->type == 4 && last->bytes.size() == 4, "invalid dynamic DST range");
                uint32_t year = 0;
                std::memcpy(&year, last->bytes.data(), 4);
                latest_name = std::to_string(year);
                latest = sw.read(dynamic, latest_name);
                need(latest && latest->type == 3 && latest->bytes.size() == 44,
                     "missing newest dynamic DST rule");
            }
            bool latest_confirmed = false;
            for (const auto &k : c.registry) {
                auto path = folded(k.name);
                if (path.ends_with('\\'))
                    path.pop_back();
                if (latest && path == folded("HKEY_LOCAL_MACHINE\\SOFTWARE\\" + dynamic)) {
                    for (const auto &v : k.entries)
                        if (folded(v.name) == folded(latest_name)) {
                            need(latest == registry_data(v, {}),
                                 "active time zone dynamic rule differs from manifest");
                            latest_confirmed = true;
                        }
                    continue;
                }
                if (path != folded("HKEY_LOCAL_MACHINE\\SOFTWARE\\" + zone))
                    continue;
                for (const auto &v : k.entries) {
                    auto n = folded(v.name);
                    if (n == "tzi" || n == "mui_std" || n == "mui_dlt") {
                        need(sw.read(zone, v.name) == registry_data(v, {}),
                             "active time zone catalog differs from manifest");
                        confirmed.insert(n);
                    }
                }
            }
            if (c.native_contracts.contains("timezoneAI")) {
                // The WOW component supplies its 32-bit date/time settings;
                // the active zone is machine-wide and belongs to the native
                // winner. Never re-author that driver's transition rules here.
                for (const auto &k : c.registry)
                    need(!folded(k.name).starts_with("hkey_local_machine\\software\\microsoft\\windows "
                                                     "nt\\currentversion\\time zones"),
                         "WOW64 package also declares native time zone rules");
                for (const auto &[n, v] :
                     registered_time_zone_values(native_manifest, native_peer, name, latest_name)) {
                    if (n == "dynamic") {
                        need(latest == v, "shared native dynamic DST rule differs from its signed manifest");
                        latest_confirmed = true;
                        continue;
                    }
                    need(sw.read(zone, n) == v,
                         "shared native time zone differs from its signed manifest");
                    confirmed.insert(n);
                }
            }
            need(confirmed.size() == 3, "incomplete active time zone catalog");
            auto matches = [&](const std::vector<uint8_t> &b) {
                auto field = [&](const char *n, uint32_t type, size_t off, size_t len) {
                    return sys.read(key, n) == HiveValue{type, {b.begin() + off, b.begin() + off + len}};
                };
                return field("Bias", 4, 0, 4) && field("StandardBias", 4, 4, 4) &&
                       field("DaylightBias", 4, 8, 4) &&
                       sys.read(key, "StandardStart") == time_fields(b, 12) &&
                       sys.read(key, "DaylightStart") == time_fields(b, 28);
            };
            const bool rules = matches(tzi->bytes) || (latest_confirmed && matches(latest->bytes));
            const bool names = sys.read(key, "StandardName") == sw.read(zone, "MUI_Std") &&
                               sys.read(key, "DaylightName") == sw.read(zone, "MUI_Dlt");
            if (!rules || !names)
                throw std::runtime_error("active time zone settings differ from the registered rules (" +
                                         name + (rules ? "" : ", rules") + (names ? "" : ", names") + ")");
        }
        if (c.language_pack) {
            const auto &policy = *c.language_pack;
            need(same_language_pack(xml, old, policy), "new or changed language-pack selection policy");
            impl->select_control();
            char cs[20];
            snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
            const auto &system = impl->state("SYSTEM").edit;
            auto key = S(cs) + "\\Control\\MUI\\UILanguages\\" + policy.language;
            auto fallback = system.read(key, "DefaultFallback");
            auto lcid = number(system.read(key, "LCID"));
            need(fallback && fallback->type == 1 && folded(reg_text(*fallback)) == policy.fallback &&
                     lcid > 0 && lcid <= 65535,
                 "registered UI language does not match the language-pack sequence");
        }
        // A monthly update of the same offline OS does not run a setup
        // upgrade/data migration, changed or not. The signed manifest keeps
        // the declaration for a future Setup upgrade.
        // A driver's aliases are proven below against the satellite installed for
        // every UI language (c_generic.inf 8521 adds c_generic.inf.Resources).
        if (!c.resource_aliases.empty() && c.driver_inf.empty())
            need(same_resource_aliases(xml, old, c), "new or changed localized resource family alias");
        if (c.mui_cache) {
            if (install)
                require_clean_mui_cache(c.assembly.arch);
            else
                need(same_cached_mui_resources(xml, old, *c.mui_cache),
                     "changed MUI cache policy");
        }
        // A changed directory declaration needs no inherited contract: the
        // projection amends each existing directory with its new descriptor and
        // creates a missing one only from a complete descriptor (CodeIntegrity
        // 9444 adds CIPolicies\Reserved). A staged component's directories are
        // created when it is enabled (IIS WebEngine 9457 secures inetpub\temp).
        // A component that gains its first structured WCM configuration
        // (Devices-Lights-WinRT in 23H2 adding DefaultLightingProvider) has no
        // inherited_xml["configuration"] entry; detect the absent predecessor
        // configuration here so its schema family is compiled from scratch.
        if (install && c.wcm && !manifest_has_configuration(xml))
            impl->new_wcm_families.insert(c.identity);
        bool new_sysprep = false;
        std::optional<SysprepRegistryActions> prior_sysprep; // a changed registry-action provider
        std::map<S, SysprepHook> prior_sysprep_hooks;
        if (!c.inherited_xml.empty() && !same_inherited_xml(xml, old, c)) {
            auto current = c.stored_manifest;
            if (current.size() >= 4 && !memcmp(current.data(), "DCM\1", 4))
                current = decode_manifest(dictionary, current);
            auto differences = inherited_xml_differences(xml, old, c);
            // A Sysprep provider the predecessor did not declare (registry rows
            // only) is appended to its action file below.
            if (auto it = std::find(differences.begin(), differences.end(), "imaging (absent)");
                install && it != differences.end() &&
                ((!c.sysprep_hooks.empty() && !c.sysprep_registry) ||
                 (c.sysprep_registry && !c.sysprep_registry->rows.empty() &&
                  c.sysprep_registry->groups.empty() && !c.sysprep_registry->files && c.sysprep_hooks.empty()))) {
                differences.erase(it);
                new_sysprep = true;
            }
            // Changed registry rows of a provider (SecureBoot-FirmwareUpdate 9457):
            // the action file entry is checked against the predecessor's rows and
            // takes the new ones below.
            if (auto it = std::find(differences.begin(), differences.end(), "imaging");
                install && it != differences.end() && c.sysprep_registry &&
                (!c.sysprep_registry->rows.empty() || !c.sysprep_registry->groups.empty()) &&
                !c.sysprep_registry->files && c.sysprep_hooks.empty()) {
                prior_sysprep = declared_sysprep_registry(xml);
                // Rows only, or several groups (Management Service WinRT 9278), on both sides.
                if (prior_sysprep && !prior_sysprep->files && prior_sysprep->stage == c.sysprep_registry->stage &&
                    prior_sysprep->order == c.sysprep_registry->order &&
                    prior_sysprep->rows.empty() == c.sysprep_registry->rows.empty() &&
                    prior_sysprep->groups.size() == c.sysprep_registry->groups.size() &&
                    (!prior_sysprep->rows.empty() || !prior_sysprep->groups.empty()))
                    differences.erase(it);
                else
                    prior_sysprep.reset();
            }
            // A Sysprep module provider whose hosting DLL moved while keeping
            // stage, order, and entry points (WindowsUpdateClient-Core 6060:
            // wuauserv.dll -> wuaueng.dll).
            if (auto it = std::find(differences.begin(), differences.end(), "imaging");
                install && it != differences.end() && !c.sysprep_hooks.empty() && !c.sysprep_registry) {
                auto hooks = declared_sysprep_hooks(xml);
                bool compat = hooks.size() == c.sysprep_hooks.size();
                for (const auto &[stage, h] : c.sysprep_hooks) {
                    auto p = hooks.find(stage);
                    compat = compat && p != hooks.end() && p->second.order == h.order &&
                             p->second.modules.size() == h.modules.size();
                    for (size_t i = 0; compat && i < h.modules.size(); ++i)
                        compat = p->second.modules[i].validate == h.modules[i].validate &&
                                 p->second.modules[i].method == h.modules[i].method &&
                                 p->second.modules[i].mode == h.modules[i].mode;
                }
                if (compat) {
                    prior_sysprep_hooks = std::move(hooks);
                    differences.erase(it);
                }
            }
            // URL reservations the update drops (RemoteConnectionManager 9444:
            // http://+:3387/rdp/, with its RemoteDesktop-In-TCP-WS rule). Each must
            // be registered exactly like a kept row of the same SDDL; it goes,
            // and every kept row stays as registered.
            if (auto it = std::find(differences.begin(), differences.end(), "HTTPAI");
                install && it != differences.end() && (c.assembly.arch == "arm64" || c.assembly.arch == "amd64")) {
                auto before = http_reservations(xml), after = http_reservations(current);
                if (before && after && !after->empty() && after->size() < before->size() &&
                    std::ranges::all_of(*after, [&](const auto &r) {
                        return std::ranges::find(*before, r) != before->end();
                    })) {
                    impl->select_control();
                    char cs[20];
                    snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
                    const S key = S(cs) + "\\Services\\HTTP\\Parameters\\UrlAclInfo";
                    auto &sys = impl->state("SYSTEM").edit;
                    for (const auto &[url, sddl] : *before) {
                        if (std::ranges::find(*after, std::pair{url, sddl}) != after->end())
                            continue;
                        auto kept = std::ranges::find_if(*after, [&](const auto &r) { return r.second == sddl; });
                        need(kept != after->end(), "dropped URL reservation has no kept row of its descriptor");
                        auto value = sys.read(key, url);
                        need(value && value->type == 3 && value == sys.read(key, kept->first),
                             "dropped URL reservation differs from its signed registration");
                        need(sys.retire_value(key, url, true), "dropped URL reservation is not registered");
                    }
                    for (const auto &[url, _] : *after)
                        need(sys.read(key, url).has_value(), "kept URL reservation is not registered");
                    differences.erase(it);
                }
            }
            // A service moved to another svchost group: the service installer writes
            // the new group and its image path, and the old group loses the name (an
            // online x64 26100 store at 9974 lists WinHttpAutoProxySvc only under
            // LocalServiceHttp and PrintScanBrokerService only under its own group).
            // A component that gains its first WCM configuration (Setup-Unattend 9278:
            // Verification) gets a new schema family, compiled below.
            if (install && (c.wcm || c.opaque_wcm) && std::ranges::find(differences, S("configuration (absent)")) != differences.end()) {
                impl->new_wcm_families.insert(c.identity);
                std::erase(differences, S("configuration (absent)"));
            }
            // Every branch below that accepts a changed service leaves writing it to
            // the service projection, which only knows the services the parser
            // understood. Stop instead of keeping the old registration: WinHTTP 9457
            // kept its old image path while its svchost group moved, the service
            // could not start and no AppContainer (Start menu, search) either. A WOW
            // build's shared declaration is registered by its native component.
            if (install && std::ranges::find(differences, S("memberships")) != differences.end() &&
                !((!native_peer.arch.empty() || native_follows) && c.native_contracts.contains("memberships"))) {
                S names;
                for (const auto &name : unmodelled_service_changes(xml, old, current, c))
                    names += (names.empty() ? "" : ", ") + name;
                if (!names.empty())
                    throw std::runtime_error("changed service declaration is not understood: " + names);
            }
            if (install && std::ranges::find(differences, S("memberships")) != differences.end())
                if (auto links = memberships_shortcut_changes(xml, old, current, c.assembly); !links.empty()) {
                    for (const auto &ch : links)
                        update_start_menu_shortcut(impl->disk, ch);
                    std::erase(differences, S("memberships"));
                }
            if (install && std::ranges::find(differences, S("memberships")) != differences.end())
                if (auto moves = memberships_move_service_groups(xml, old, current, c.assembly); !moves.empty()) {
                    impl->service_group_moves[c.identity] = std::move(moves);
                    std::erase(differences, S("memberships"));
                }
            // A WOW build's declaration shared with its native winner was checked
            // against that winner above (WinSrvExt 3624 adds its x86 publisher with
            // the native one); the native component registers it.
            if (!native_peer.arch.empty() || native_follows)
                std::erase_if(differences, [&](const S &n) {
                    return c.native_contracts.contains(n.ends_with(" (absent)") ? n.substr(0, n.size() - 9) : n);
                });
            // Renamed shortcuts replace the old links: an online x64 26100 at
            // 9974 has only "Windows PowerShell ISE 5.1.lnk" and "Windows
            // PowerShell 5.1.lnk" in the Start menu and the default profile.
            if (install && std::ranges::find(differences, S("memberships")) != differences.end() &&
                memberships_only_rename_shortcuts(xml, old, current, c.assembly))
                for (const auto &[dir, name] : renamed_shortcut_links(xml, current))
                    impl->disk.remove_projection(stem, name, impl->disk.destination(dir, c.assembly.arch), name,
                                                 earlier_templates(c, name));
            // With its registry: migration rules, changed service settings (or
            // added services) the service installer writes, and descriptor
            // definitions for its keys (checked in registry_declaration_update).
            auto alongside = [&](const S &n) {
                return n == "registryKeys" || n == "registryKeys (absent)" || n == "migration" || n == "trustInfo" ||
                       (n == "configuration" && c.opaque_wcm) || // recompiled with it (TwinUI 9444)
                       (n == "memberships" && (memberships_only_change_service_settings(xml, old, current, c.assembly) ||
                                               memberships_only_rename_shortcuts(xml, old, current, c.assembly) ||
                                               memberships_only_add_services(xml, old, current, c.assembly) ||
                                               memberships_only_add_services(xml, old, current, c.assembly, true)));
            };
            const bool registry_changed =
                install && c.inherited_xml.contains("registryKeys") &&
                (std::find(differences.begin(), differences.end(), "registryKeys") != differences.end() ||
                 std::find(differences.begin(), differences.end(), "registryKeys (absent)") != differences.end());
            // The registry projection writes the new declaration; dropped values
            // are retired with it.
            auto update_registry = [&] {
                auto update = registry_declaration_update(xml, current, old, c, &impl->new_registry_defaults[c.identity]);
                for (const auto &key : update.added_keys) {
                    if (key.starts_with("hkey_local_machine\\system\\currentcontrolset"))
                        impl->select_control();
                    auto target = machine_key_view(key, impl->control, c.assembly.arch);
                    auto pos = target.key.rfind('\\');
                    // A new key may sit under another new key of the same
                    // declaration, possibly through an undeclared intermediate
                    // (power setting GUIDs with DefaultPowerSchemeValues\<scheme>).
                    bool declared_ancestor = false;
                    for (auto at = key.rfind('\\'); at != S::npos && !declared_ancestor; at = key.rfind('\\', at - 1)) {
                        declared_ancestor = update.added_keys.contains(key.substr(0, at));
                        if (!at)
                            break;
                    }
                    need((target.hive == "SOFTWARE" || target.hive == "SYSTEM") && pos != S::npos &&
                             (impl->state(target.hive).edit.has_key(target.key.substr(0, pos)) || declared_ancestor),
                         "new machine key has no registered parent");
                }
                impl->retired_registry_values[c.identity] = std::move(update.removed_values);
                impl->previous_registry_values[c.identity] = std::move(update.previous_values);
            };
            // A trustInfo change restricted to a legacy-form service ACL
            // (LpaSvc-ServerCfg 9711) and/or modelled registry key security
            // descriptors (DNS-Client-MinWin 28000.2206/.3779 adding D:P on
            // ZTDNS, possibly alongside a service setting change in
            // memberships) is applied directly by the service/registry
            // projections.
            if (install && !registry_changed &&
                std::ranges::find(differences, S("trustInfo")) != differences.end()) {
                std::set<S> legacy, reg_sds;
                for (const auto &svc : c.services)
                    if (svc.verify_legacy_acl)
                        legacy.insert(folded(svc.descriptor));
                for (const auto &a : c.registry)
                    if (!a.security.empty() && !a.retain_offline_dacl && !a.retain_local_admin_acl)
                        reg_sds.insert(folded(a.security));
                if (!legacy.empty() && trust_only_changes_definitions(xml, old, current, c.assembly, legacy)) {
                    impl->legacy_acl_updates.insert(c.identity);
                    std::erase(differences, S("trustInfo"));
                } else if (!reg_sds.empty() &&
                           trust_only_changes_definitions(xml, old, current, c.assembly, reg_sds)) {
                    std::erase(differences, S("trustInfo"));
                } else if (!legacy.empty() && !reg_sds.empty()) {
                    std::set<S> combined = legacy;
                    combined.insert(reg_sds.begin(), reg_sds.end());
                    if (trust_only_changes_definitions(xml, old, current, c.assembly, combined)) {
                        impl->legacy_acl_updates.insert(c.identity);
                        std::erase(differences, S("trustInfo"));
                    }
                }
            }
            if (differences.empty()) {
                // Only a new Sysprep provider (registered below) or shared native
                // declarations.
            } else if (registry_changed && std::all_of(differences.begin(), differences.end(), alongside)) {
                // Upgrade migration rules (migXml) are read by Setup when it
                // upgrades the OS, never by offline servicing (win32k-settings
                // 7309 adds a pattern).
                update_registry();
                if (std::find(differences.begin(), differences.end(), "configuration") != differences.end())
                    impl->recompiled_wcm.insert(c.identity);
            } else if (std::any_of(c.event_providers.begin(), c.event_providers.end(),
                            [](const auto &p) { return !p.control_guid.empty(); })) {
                publisher_changes = changed_controlled_publishers(xml, current, old, c);
            } else if (!install && differences == std::vector<S>{"memberships"}) {
                // A staged-only component (e.g. IIS-ManagementConsole on client
                // editions) is not projected to the live OS; its updated signed
                // manifest is simply staged in WinSxS.
            } else if (install && differences == std::vector<S>{"memberships"} &&
                       (memberships_only_add_services(xml, old, current, c.assembly) ||
                        memberships_only_change_service_settings(xml, old, current, c.assembly) ||
                        memberships_only_add_services(xml, old, current, c.assembly, true) ||
                        memberships_only_drop_duplicate_services(xml, old, current, c.assembly) ||
                        memberships_only_drop_boot_critical(xml, old, current, c.assembly) ||
                        memberships_only_rename_shortcuts(xml, old, current, c.assembly))) {
                // Only new services or service groups were added, or only a
                // service's type or triggers changed (StorSvc, WPDBusEnum); the
                // service installer creates them from the signed declaration.
            } else if (install && c.opaque_wcm &&
                       std::find(differences.begin(), differences.end(), "configuration") != differences.end() &&
                       std::all_of(differences.begin(), differences.end(),
                                   [](const S &n) { return n == "configuration" || n == "migration"; })) {
                // A changed WCM schema without a flat model is recompiled below,
                // after its predecessor's compilation is checked against the same
                // model (Shell-Setup 9278 drops WindowsSpotlightDefaultContent).
                impl->recompiled_wcm.insert(c.identity);
            } else if (install && !c.event_providers.empty() &&
                       (!c.event_message_table || same_event_message_table(xml, current, old, c)) &&
                       std::find(differences.begin(), differences.end(), "instrumentation") != differences.end() &&
                       std::all_of(differences.begin(), differences.end(),
                                   [](const S &n) { return n == "instrumentation" || n == "localization"; }) &&
                       std::none_of(c.event_providers.begin(), c.event_providers.end(),
                                    [](const auto &p) { return !p.control_guid.empty(); })) {
                // A changed publisher declaration (ReFS dedup resizes its
                // Operational channel; WebAuthN adds passkey channels) is
                // registered anew below and checked against the compiled
                // template of its module (write_event_publisher).
            } else if (differences == std::vector<S>{"localization"} &&
                       only_unreferenced_strings_added(xml, current, old, c)) {
                // Only localized strings that nothing references were added
                // (SPP-Event's grace timer texts): nothing to register.
            } else {
                if (!(install && c.event_message_table && !c.event_providers.empty())) {
                    S which;
                    for (const auto &n : differences)
                        which += (which.empty() ? "" : ", ") + n;
                    throw std::runtime_error("changed inherited declaration: " + which);
                }
                // Added event messages with values added to a key the component
                // owns (directory-services-sam 9974 adds "Agent Users" under
                // SAM\ComponentUpdates\BuiltIn): the registry change is checked
                // and projected as above, the rest by its message table.
                if (registry_changed)
                    update_registry();
                std::map<uint32_t, S> messages;
                try {
                    messages = added_event_messages(xml, current, old, c, registry_changed);
                } catch (const std::runtime_error &e) {
                    S which;
                    for (const auto &n : differences)
                        which += (which.empty() ? "" : ", ") + n;
                    throw std::runtime_error(S(e.what()) + " (" + which + ")");
                }
                S module = folded(c.event_providers.front().module);
                auto leaf = module.substr(module.rfind('\\') + 1);
                need(c.files.contains(leaf) &&
                         std::all_of(c.event_providers.begin(), c.event_providers.end(),
                                     [&](const auto &p) {
                                         auto path = folded(p.module);
                                         return path.substr(path.rfind('\\') + 1) == leaf;
                                     }),
                     "added message table requires a single owned resource module");
                // The declared texts are English; another UI language's satellite
                // carries its translation (SAM 9278's zh-CN "管理员实用工具账户(%1)"),
                // so only the message ids are checked there.
                std::set<uint32_t> ids;
                for (const auto &[id, _] : messages)
                    ids.insert(id);
                localized_modules(leaf, [&](const Bytes &image, uint32_t lcid) {
                    try {
                        if (lcid == 1033)
                            verify_event_texts(image, lcid, messages);
                        else
                            verify_event_ids(image, lcid, ids);
                    } catch (const std::runtime_error &e) {
                        // Another UI language's satellite may be serviced later by its own
                        // language package (wusa.exe zh-CN lacks the new 9278 ids here);
                        // Windows does not check message tables when it installs.
                        if (lcid == 1033)
                            throw std::runtime_error(S(e.what()) + " in " + leaf + " for LCID " + std::to_string(lcid));
                    }
                });
            }
        }
        // Active components already resolve every alias through the language
        // winner and its fallback chain in apply(). A staged component can
        // instead refer to a staged resource with no SOFTWARE winner.
        if (!c.sysprep_hooks.empty() && install)
            new_sysprep ? add_sysprep_hooks(impl->disk, c.assembly, c.sysprep_hooks)
            : !prior_sysprep_hooks.empty()
                ? update_sysprep_hooks(impl->disk, old, c.assembly, prior_sysprep_hooks, c.sysprep_hooks)
                : rebind_sysprep_hooks(impl->disk, old, c.assembly, c.sysprep_hooks);
        if (c.sysprep_registry && install) {
            const auto &stage = c.sysprep_registry->stage;
            auto before = impl->disk.read("/Windows/System32/Sysprep/ActionFiles/" + stage + ".xml", 4U << 20);
            auto updated = new_sysprep     ? add_sysprep_registry(before, c.assembly, *c.sysprep_registry)
                           : prior_sysprep ? update_sysprep_registry(before, old, c.assembly, *prior_sysprep,
                                                                     *c.sysprep_registry)
                                           : rebind_sysprep_registry(before, old, c.assembly, *c.sysprep_registry);
            // A reinstalled version is verified in place; libxml would only
            // re-serialize the unchanged document.
            if (old.version != c.assembly.version)
                impl->disk.replace_sysprep(stage, before, updated);
        }
        for (const auto &[module, exports] : c.setup_exports) {
            auto &needed=impl->setup_exports[{c.identity,module}];
            needed.insert(exports.begin(),exports.end());
        }
        std::map<S, std::set<uint32_t>> expected_satellites;
        for (const auto &p : c.event_providers) {
            if (install && p.check_shared_import) {
                auto leaf = folded(p.module.substr(p.module.rfind('\\') + 1));
                auto member = c.files.find(leaf);
                need(member != c.files.end() &&
                         folded(member->second.destination) == "$(runtime.system32)\\" &&
                         impl->disk.member_projects_to(stem, leaf, "/Windows/System32"),
                     "shared importing publisher has no installed native module");
                auto image = impl->disk.read("/Windows/System32/" + leaf, 128U << 20);
                need(manifest_projects_file(xml, stem, leaf, "$(runtime.system32)\\", image),
                     "shared importing publisher module differs from signed predecessor");
                auto templ = event_template_index(image);
                auto contains = [&](const S &g) {
                    return std::any_of(templ.begin(), templ.end(),
                                       [&](const auto &e) { return e.second.contains(g); });
                };
                if (!contains(p.guid)) {
                    need(std::any_of(c.event_providers.begin(), c.event_providers.end(),
                                     [&](const auto &peer) {
                                         return folded(p.module) == folded(peer.module) &&
                                                contains(peer.guid) &&
                                                std::any_of(peer.channels.begin(), peer.channels.end(),
                                                            [](const auto &ch) { return !ch.imported; });
                                     }),
                         "no compiled local publisher shares the importing module");
                    need(impl->retained_shared_imports
                             .emplace(std::make_pair(c.identity, p.guid), std::move(templ))
                             .second,
                         "duplicate shared import-only publisher");
                }
            }
            if (p.inherited_message_refs.empty())
                continue;
            auto leaf = folded(p.module.substr(p.module.rfind('\\') + 1));
            auto member = c.files.find(leaf);
            need(member != c.files.end() &&
                     folded(member->second.destination) == "$(runtime.system32)\\" &&
                     (!install || impl->disk.member_projects_to(
                                      stem, leaf,
                                      c.assembly.arch == "arm64.arm"
                                          ? "/Windows/SysArm32"
                                          : (c.assembly.arch == "arm64.x86" || c.assembly.arch == "wow64"
                                                 ? "/Windows/SysWOW64"
                                                 : "/Windows/System32"))),
                 "inherited event message needs the previous native resource projection");
            auto image = impl->disk.read("/Windows/WinSxS/" + stem + "/" + leaf, 128U << 20);
            need(manifest_projects_file(xml, stem, leaf, "$(runtime.system32)\\",image,c.assembly.arch),
                 "predecessor event module does not match its registered manifest");
            auto binding = pe_event_message_bindings(image, p.guid, p.inherited_message_refs);
            if (leaf.ends_with(".exe") && binding.embedded.empty()) {
                auto &ids = expected_satellites[leaf];
                for (const auto &[lang, sites] : binding.sites)
                    for (const auto &[site, id] : sites)
                        ids.insert(id);
            }
            need(impl->prior_event_messages
                     .emplace(std::make_pair(c.identity, p.guid),
                              Impl::PriorEventMessages{p.inherited_message_refs, std::move(binding)})
                     .second,
                 "duplicate inherited event resource binding");
        }
        for (const auto &[module, ids] : expected_satellites)
            localized_modules(
                module, [&](const Bytes &image, uint32_t lcid) { verify_event_ids(image, lcid, ids); });
        if ((!install || c.stack_member || !c.driver_inf.empty()) && !c.resource_aliases.empty()) {
            impl->select_control();
            char cs[20];
            snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
            const S mui = S(cs) + "\\Control\\MUI\\UILanguages";
            const auto &system = impl->state("SYSTEM").edit;
            const auto &software = impl->state("SOFTWARE").edit;
            auto langs = system.children(mui);
            need(!langs.empty() && langs.size() <= 128, "invalid staged UI language set");
            std::set<S> resources;
            for (const auto &edge : c.dependencies) {
                if (!edge.localized_family ||
                    !c.resource_aliases.contains(folded(edge.localized_family->name)))
                    continue;
                for (const auto &lang : langs) {
                    try {
                        resources.insert(staged_localized_resource(inventory, index, system, mui, software,
                                                                   *edge.localized_family, lang, wanted,
                                                                   install && !c.driver_inf.empty()));
                    } catch (const std::runtime_error &e) {
                        // An update can localize a driver for the first time: amd64
                        // pluton-heci.inf 9278 has a .Resources family, its 26100.1
                        // predecessor none. The rollup installs the driver before
                        // the language pack that brings the resource, so the
                        // same check is made once all its packages are in.
                        if (install && !c.driver_inf.empty() && deferred_driver_resources &&
                            S(e.what()).starts_with("staged localization dependency missing")) {
                            deferred_driver_resources->push_back({*edge.localized_family, lang, wanted});
                            continue;
                        }
                        // A staged x86 component may have no satellite at all:
                        // the base stages x86 msmq-runtime without any x86
                        // msmq.Resources. Neither may a staged non-driver alias
                        // whose declaration is its predecessor's (checked above):
                        // 26100.1 arm64 en-US has no en-US TerminalServices-
                        // RemoteApplications family for RemoteApplications-
                        // ClientSku, only its .Resources. Only a missing family
                        // is tolerated.
                        if (install ||
                            (c.assembly.arch != "x86" && c.assembly.arch != "arm64.x86" &&
                             c.assembly.arch != "arm64.arm" && c.assembly.arch != "arm" &&
                             c.assembly.arch != "wow64" && !c.driver_inf.empty()) ||
                            !S(e.what()).starts_with("staged localization dependency missing"))
                            throw;
                    }
                }
            }
            verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); },
                                         resources, dictionary);
        }
        if (install && (!c.network_protocols.empty() || !c.network_filters.empty())) {
            impl->select_control();
            char cs[24];
            std::snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
            if (!c.network_protocols.empty())
                verify_network_protocols(impl->state("SYSTEM").edit, impl->state("DRIVERS").edit, cs,
                                         c.network_protocols);
            if (!c.retained_network_provider.empty())
                verify_network_provider_order(impl->state("SYSTEM").edit,cs,c.retained_network_provider);
            if (!c.network_filters.empty()) {
                // A CSI-owned filter INF can be installed directly in INF
                // without a DriverStore package. Verify its live hardlink and
                // the signed predecessor bytes, as well as the kernel driver.
                std::set<S> verified;
                for (const auto &f : c.network_filters) {
                    for (const auto &[leaf, dir, macro] :
                         {std::tuple{folded(f.inf), "/Windows/INF", "$(runtime.inf)\\"},
                          std::tuple{folded(f.module), "/Windows/System32/drivers", "$(runtime.drivers)\\"}}) {
                        if (!verified.insert(leaf).second)
                            continue;
                        // Another component's INF (netpacer.inf for ms_pacer):
                        // the filter records only its name.
                        if (S(macro) == "$(runtime.inf)\\" && !c.files.contains(leaf))
                            continue;
                        need(impl->disk.member_projects_to(stem, leaf, dir) &&
                                 manifest_projects_file(xml, stem, leaf, macro,
                                     impl->disk.read(S(dir) + "/" + leaf, 128U << 20)),
                             "network filter module or INF differs from its signed predecessor");
                    }
                }
                verify_network_filters(impl->state("SYSTEM").edit, impl->state("DRIVERS").edit, cs,
                                       c.network_filters);
            }
        }
        if (deferred) {
            auto &sw = impl->state("SOFTWARE").edit;
            auto branch = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" +
                          c.assembly.family_name() + "\\" + std::to_string(wanted[0]) + "." +
                          std::to_string(wanted[1]);
            // An installed package may keep this family active (DataCenterBridging-opt
            // stages LLDP, which the base installs): this package then only stages it.
            if (!sw.read(branch, "")) {
                need(same_staged_declarations(xml, old, c), "changed staged installer declarations");
                if (c.staged_declarations.contains("configuration")) {
                    const S prefix = "wcm://" + folded(c.assembly.name) + "?";
                    for (const auto &k : impl->state("SCHEMA").edit.children(""))
                        need(!folded(k).starts_with(prefix), "staged service has a compiled WCM schema");
                    for (const auto &g : c.service_groups) {
                        // Either way the service was read, it is checked to be absent below.
                        need(c.staged_services.contains(folded(g.service)) ||
                                 std::ranges::any_of(c.services, [&](const ServiceEntry &s) {
                                     return folded(s.name) == folded(g.service);
                                 }),
                             "shared service group is not owned by the staged service");
                        auto members = sw.read("Microsoft\\Windows NT\\CurrentVersion\\Svchost", g.group);
                        if (!members)
                            continue;
                        for (const auto &member : registry_multi_items(*members))
                            need(folded(reg_text({1, member})) != folded(g.service),
                                 "staged service is active in a shared service group");
                    }
                }
                if (!c.staged_sysprep.empty())
                    verify_staged_sysprep(impl->disk, c.assembly.name, c.staged_sysprep);
                if (!c.staged_mofs.empty()) {
                    auto current = sw.read("Microsoft\\WBEM\\CIMOM", "Autorecover MOFs");
                    need(current.has_value(), "missing WMI autorecovery inventory");
                    verify_inactive_mofs(*current, c.staged_mofs);
                }
                const S events = "Microsoft\\Windows\\CurrentVersion\\WINEVT\\";
                for (const auto &guid : c.staged_publishers)
                    need(!sw.has_key(events + "Publishers\\" + guid),
                         "staged event publisher already active");
                for (const auto &name : c.staged_channels)
                    need(!sw.has_key(events + "Channels\\" + name), "staged event channel already active");
                if (!c.staged_services.empty() || !c.services.empty()) {
                    impl->select_control();
                    char cs[32];
                    snprintf(cs, sizeof cs, "ControlSet%03u\\Services\\", impl->control);
                    const auto &sys = impl->state("SYSTEM").edit;
                    for (const auto &name : c.staged_services)
                        need(!sys.has_key(cs + name), "staged network service already active");
                    for (const auto &svc : c.services)
                        need(!sys.has_key(cs + svc.name), "staged network service already active");
                }
            }
        }
    }
    if (c.secure_boot && install) {
        // The offline branch of securebootai.dll BasicInstaller::Install writes
        // 0x402 whatever the UpdateType (SecureBoot-FirmwareUpdate 9457 and
        // DriverRevocationList 8875 both leave 0x402 in the DISM reference).
        impl->select_control();
        char key[64];
        std::snprintf(key, sizeof key, "ControlSet%03u\\Control\\SecureBoot", impl->control);
        auto &sys = impl->state("SYSTEM").edit;
        need(sys.has_key(key), "missing Secure Boot control key");
        sys.set(key, "AvailableUpdates", reg_dword(0x402));
    }
    // A staged component whose family the image never projected has no
    // winner: nothing reads its overrides until it installs (TerminalServices-
    // Publishing-WmiProvider 9278 under a Core image's staged edition).
    const bool staged_new_family = [&] {
        if (install || c.inherited_policies.empty() || impl->previous_winners.contains(c.identity))
            return false;
        auto id = c.assembly;
        const auto pos = id.version.find('.', id.version.find('.') + 1);
        if (pos == S::npos)
            return false;
        return !impl->state("SOFTWARE").edit.has_key("Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" +
                                                     id.family_name());
    }();
    if (!c.inherited_policies.empty() && !staged_new_family) {
        auto id = c.assembly;
        bool fresh = false;
        auto known = impl->previous_winners.find(c.identity);
        if (known != impl->previous_winners.end())
            id.version = known->second;
        else {
            const auto pos = id.version.find('.', id.version.find('.') + 1);
            need(pos != S::npos, "invalid policy branch");
            const S root = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" +
                           id.family_name() + "\\" + id.version.substr(0, pos);
            auto &sw = impl->state("SOFTWARE").edit;
            auto ver = sw.read(root, "");
            need(ver.has_value(), "policy declaration has no registered predecessor");
            id.version = ascii_sz(ver);
            need(sw.read(root, id.version) == HiveValue{3, {1}}, "unregistered policy winner");
            // A component new to this image (OpenSSH-Server-Components by image
            // add-package): this transaction selected it, so it has no predecessor
            // declaration; each override is new and writes nothing.
            fresh = id.version == c.assembly.version &&
                    !impl->state("COMPONENTS").edit.has_key("DerivedData\\Components\\" + id.store_name());
        }
        std::vector<uint8_t> manifest;
        if (!fresh) {
            const auto stem = id.store_name();
            verify_registered_components(
                impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); },
                {stem}, dictionary);
            manifest = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
            if (manifest.size() >= 4 && !memcmp(manifest.data(), "DCM\1", 4))
                manifest = decode_manifest(dictionary, manifest);
        }
        for (const auto &policy : c.inherited_policies) {
            // A new override (UpdateOrchestratorCore-RegKeys 7019: Start) writes
            // nothing; one the predecessor declared with another type is a change.
            bool declared_otherwise = false;
            for (const char *type : {"REG_DWORD", "REG_QWORD", "REG_SZ", "REG_EXPAND_SZ", "REG_MULTI_SZ", "REG_BINARY"}) {
                auto other = policy;
                other.type = type;
                declared_otherwise =
                    declared_otherwise ||
                    (!fresh && other.type != policy.type && manifest_declares_override(manifest, other));
            }
            need(fresh || manifest_declares_override(manifest, policy) || !declared_otherwise,
                 "new or changed installer override declaration");
            if (folded(policy.key).starts_with("hkey_local_machine\\system\\currentcontrolset"))
                impl->select_control();
            auto target = machine_key_view(policy.key, impl->control, c.assembly.arch);
            auto value = impl->state(target.hive).edit.read(target.key, policy.name);
            need(!value || value->type == registry_override_type(policy.type).value(),
                 "wrong type of configured override");
        }
    }
    if (!c.performance.empty()) {
        auto &sw = impl->state("SOFTWARE").edit;
        if (install) {
            auto it = impl->previous_winners.find(c.identity);
            auto register_strings = [&](const PerfProvider &p) {
                const S leaf = folded(p.module.substr(p.module.rfind('\\') + 1));
                // A provider may name another component's module (vidperf: vid.dll;
                // HvHostSvcStats: HvHostSvc.dll). Its English strings are checked when a
                // native package of this transaction writes it, else in the installed copy.
                const bool owned = c.files.contains(leaf);
                need(!leaf.empty() && (owned || leaf.find_first_of("\\/") == S::npos), "invalid Perflib resource module");
                auto &texts = impl->pending_perf_texts[{owned ? c.identity : S("*"), leaf}];
                for (const auto &[id, text] : p.resource_texts) {
                    auto [i, added] = texts.emplace(id, text);
                    need(added || i->second == text, "contradictory performance string ID");
                }
                if (owned)
                    localized_modules(
                        leaf,
                        [&](const Bytes &image, uint32_t lcid) {
                            verify_perf_strings(image, lcid, p.resource_texts, lcid == 1033);
                        },
                        leaf.ends_with(".sys"));
            };
            if (it == impl->previous_winners.end()) {
                // A new component's providers (MPTF-Events 5074): each set gets a
                // range after Last Counter, as for a changed provider.
                for (const auto &p : c.performance) {
                    register_strings(p);
                    impl->perf_expansions.push_back({PerfProvider{}, p});
                }
            } else {
            auto old = c.assembly;
            old.version = it->second;
            auto stem = old.store_name();
            verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); },
                                         {stem}, dictionary);
            auto manifest =
                impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
            if (manifest.size() >= 4 && !memcmp(manifest.data(), "DCM\1", 4))
                manifest = decode_manifest(dictionary, manifest);
            auto existing = registered_perf_declarations(manifest);
            for (const auto &old_p : existing)
                need(std::any_of(c.performance.begin(), c.performance.end(),
                                 [&](const auto &v) { return v.guid == old_p.guid; }),
                     "changed performance provider set");
            for (const auto &p : c.performance) {
                auto prior = std::find_if(existing.begin(), existing.end(),
                                          [&](const auto &v) { return v.guid == p.guid; });
                if (prior == existing.end()) {
                    // An updated component gaining a new performance counter provider
                    // (21H2 LDAP-Client 3147 adding LdapPerformanceCounters): register
                    // it with a fresh range after Last Counter, as for a new component.
                    register_strings(p);
                    impl->perf_expansions.push_back({PerfProvider{}, p});
                    continue;
                }
                if (prior->declaration == p.declaration) {
                    verify_perf_provider(sw, p, true);
                    continue;
                }
                check_perf_expansion(*prior, p);
                verify_perf_provider(sw, *prior, true);
                const S leaf = folded(p.module.substr(p.module.rfind('\\') + 1));
                // A provider may name another component's module (vidperf: vid.dll;
                // HvHostSvcStats: HvHostSvc.dll). Its English strings are checked when a
                // native package of this transaction writes it, else in the installed copy.
                const bool owned = c.files.contains(leaf);
                need(!leaf.empty() && (owned || leaf.find_first_of("\\/") == S::npos), "invalid Perflib resource module");
                auto &texts = impl->pending_perf_texts[{owned ? c.identity : S("*"), leaf}];
                for (const auto &[id, text] : p.resource_texts) {
                    auto [i, added] = texts.emplace(id, text);
                    need(added || i->second == text, "contradictory performance string ID");
                }
                if (owned)
                    localized_modules(
                        leaf,
                        [&](const Bytes &image, uint32_t lcid) {
                            verify_perf_strings(image, lcid, p.resource_texts, lcid == 1033);
                        },
                        leaf.ends_with(".sys"));
                impl->perf_expansions.push_back({*prior, p});
            }
            }
        } else
            for (const auto &p : c.performance)
                verify_perf_provider(sw, p, false);
    }
    if (!c.transports.empty() || !c.namespace_services.empty() || c.winsock_application) {
        impl->select_control();
        char cs[24];
        std::snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
        const auto &h = impl->state("SYSTEM").edit;
        for (auto &t : c.transports)
            verify_winsock(h, cs, t, install);
        for (const auto &ns : c.namespace_services)
            verify_namespace(h, cs, ns, install);
        if (c.winsock_application) {
            impl->read_runtime(c.native_contracts.contains("WinsockAppPermittedLspCategories")
                                   ? "arm64"
                                   : c.assembly.arch);
            verify_app_categories(h, cs, impl->runtime.at("runtime.system32"), *c.winsock_application,
                                  install);
        }
    }
    if (c.event_providers.empty())
        return;
    auto &edit = impl->state("SOFTWARE").edit;
    const S base = "Microsoft\\Windows\\CurrentVersion\\WINEVT\\";
    auto text = [&](const S &k, const S &n, unsigned type, const S &expected) {
        auto v = edit.read(k, n);
        return v && v->type == type && folded(reg_text(*v)) == folded(expected);
    };
    for (const auto &p : c.event_providers) {
        auto pub = base + "Publishers\\" + p.guid, refs = pub + "\\ChannelReferences";
        if (auto change = publisher_changes.find(p.guid); change != publisher_changes.end()) {
            const auto &[old_guid, old_name] = change->second;
            auto old_key = base + "Publishers\\" + old_guid;
            need(!p.control_guid.empty() && p.channels.empty() && p.parameters.empty() &&
                     !edit.has_key(pub),
                 "controlled event publisher target already exists or has channels");
            if (install) {
                need(edit.has_key(old_key), "old generated event publisher is missing");
                for (const auto &channel : edit.children(base + "Channels")) {
                    auto owner = edit.read(base + "Channels\\" + channel, "OwningPublisher");
                    need(!owner || (owner->type == 1 && folded(reg_text(*owner)) != old_guid),
                         "previous generated event publisher owns a registered channel");
                }
                auto prior_sd = edit.security(old_key);
                const HiveValue module{2, reg_utf16(p.module)};
                std::map<S, HiveValue> fields{{"", reg_string(old_name)},
                                              {"ResourceFileName", module},
                                              {"MessageFileName", module}};
                edit.retire_publisher_leaf(old_guid, fields);
                edit.ensure(pub);
                edit.set_security(pub, prior_sd);
                edit.set(pub, "", reg_string(p.provider));
                edit.set(pub, "ResourceFileName", module);
                edit.set(pub, "MessageFileName", module);
            } else
                need(!edit.has_key(old_key),
                     "staged publisher change conflicts with a live registration");
        }
        // A provider that keeps its name but gets another GUID (win32kbase 9974:
        // Microsoft-Windows-Kernel-Clipboard {af0a42a1-...} becomes {fa8b6373-...},
        // and DISM leaves the channel with the new one). Only a provider that this
        // component's own signed predecessor declared, and that it no longer
        // declares, hands its channels over; any other owner is refused below.
        if (install && std::any_of(p.channels.begin(), p.channels.end(), [&](const auto &ch) {
                auto owner = ch.imported ? std::nullopt : edit.read(base + "Channels\\" + ch.name, "OwningPublisher");
                return owner && owner->type == 1 && folded(reg_text(*owner)) != folded(p.guid);
            }))
            if (auto winner = impl->previous_winners.find(c.identity);
                winner != impl->previous_winners.end() && winner->second != c.assembly.version) {
                auto old = c.assembly;
                old.version = winner->second;
                const auto stem = old.store_name();
                verify_registered_components(impl->state("COMPONENTS").edit,
                                             [&](const S &f) { return impl->disk.read(f, 256U << 20); }, {stem},
                                             dictionary);
                auto xml = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
                if (xml.size() >= 4 && !memcmp(xml.data(), "DCM\1", 4))
                    xml = decode_manifest(dictionary, xml);
                for (const auto &before : manifest_event_publishers(xml))
                    if (folded(before.provider) == folded(p.provider) &&
                        edit.has_key(base + "Publishers\\" + before.guid) &&
                        std::none_of(c.event_providers.begin(), c.event_providers.end(),
                                     [&](const auto &q) { return folded(q.guid) == folded(before.guid); })) {
                        impl->select_control();
                        const auto loggers = event_loggers(impl->control);
                        replace_event_publisher(edit, impl->state(loggers.hive).edit, loggers.key, before, p);
                        break;
                    }
            }
        const bool deferred = std::any_of(p.channels.begin(), p.channels.end(),
                                          [](const auto &ch) { return ch.id == UINT32_MAX; });
        const auto leaf = folded(p.module.substr(p.module.rfind('\\') + 1));
        Impl::Channels *expected = nullptr;
        // Another component's module without a compiled WEVT_TEMPLATE
        // (wscui.cpl: only a message table): Windows registered the publisher
        // from the unchanged manifest (inherited_xml), so only the registry
        // entries below can be verified.
        const bool templateless_external = !c.files.contains(leaf) && external.contains(leaf) && !later.contains(leaf) &&
                                           c.inherited_xml.contains("instrumentation") &&
                                           !has_event_template(external.at(leaf));
        // A WOW copy of the native publisher (SmartScreen: smartscreen.exe) is bound
        // to the native winner's identical declaration (native contract).
        const bool native_bound = c.native_contracts.contains("instrumentation") && !c.files.contains(leaf) &&
                                  !external.contains(leaf) && !later.contains(leaf);
        if (!templateless_external && !native_bound &&
            (deferred || p.check_template || external.contains(leaf) || later.contains(leaf))) {
            auto file = folded(p.module.substr(p.module.rfind('\\') + 1));
            need(c.files.contains(file) || external.contains(file) || later.contains(file),
                 "custom channel import needs a verified compiled event module");
            auto &pending = impl->pending_templates[{c.identity, file}];
            if (p.compiled_message)
                need(impl->pending_messages.emplace(c.identity, p.guid).second,
                     "duplicate event message binding");
            auto [pos, added] = pending.try_emplace(p.guid);
            need(added, "duplicate compiled event template request");
            expected = &pos->second;
            for (const auto &ch : p.channels)
                expected->emplace(ch.name, CompiledChannel{ch.id, ch.imported});
        }
        if (!install && !edit.has_key(pub)) {
            for (const auto &ch : p.channels)
                if (!ch.imported && edit.has_key(base + "Channels\\" + ch.name))
                    throw std::runtime_error("missing or different installed event channel: " + ch.name);
            continue;
        }
        bool ok = text(pub, "", 1, p.provider) &&
                  text(pub, "MessageFileName", 2, p.message_module.empty() ? p.module : p.message_module) &&
                  text(pub, "ResourceFileName", 2, p.module) &&
                  (p.parameters.empty() ? !edit.read(pub, "ParameterFileName")
                                        : text(pub, "ParameterFileName", 2, p.parameters));
        if (p.channels.empty())
            ok = ok && !edit.has_key(refs);
        else
            ok = ok && edit.read(refs, "Count") == reg_dword(p.channels.size()) &&
                 edit.children(refs).size() == p.channels.size();
        for (unsigned i = 0; i < p.channels.size(); i++) {
            const auto &ch = p.channels[i];
            auto ref = refs + "\\" + std::to_string(i);
            auto id = ch.id;
            if (id == UINT32_MAX) {
                auto stored = edit.read(ref, "Id");
                if (!stored) {
                    ok = false;
                    break;
                }
                id = number(stored);
                need(id >= 16 && id <= 255, "invalid custom event channel id");
                if (expected)
                    expected->at(ch.name).id = id;
                // An imported channel whose owner is not part of this edition has
                // no Channels key at all; Windows keeps the dangling reference
                // (checked below). An existing channel must have a real owner.
                if (ch.imported && edit.has_key(base + "Channels\\" + ch.name)) {
                    auto owner = edit.read(base + "Channels\\" + ch.name, "OwningPublisher");
                    need(owner && owner->type == 1, "missing imported event channel owner");
                    S g = folded(reg_text(*owner));
                    need(g != p.guid && g.size() == 38 && g.front() == '{' && g.back() == '}' &&
                             g.find_first_not_of("{}-0123456789abcdef") == S::npos,
                         "invalid imported channel owner");
                    const auto owner_refs = base + "Publishers\\" + g + "\\ChannelReferences";
                    auto n = number(edit.read(owner_refs, "Count"));
                    need(n && n <= 256, "invalid imported channel owner table");
                    bool owned = false;
                    for (unsigned j = 0; j < n; j++) {
                        S slot = owner_refs + "\\" + std::to_string(j);
                        if (text(slot, "", 1, ch.name) && edit.read(slot, "Flags") == reg_dword(0)) {
                            if (impl->retained_shared_imports.contains({c.identity, p.guid})) {
                                auto module = edit.read(base + "Publishers\\" + g, "ResourceFileName");
                                need(module && module->type == 2, "missing owning publisher resource");
                                auto path = folded(reg_text(*module));
                                constexpr std::string_view prefix = "%systemroot%\\system32\\";
                                need(path.starts_with(prefix) && path.ends_with(".dll"),
                                     "unsupported owning publisher resource path");
                                auto leaf = path.substr(prefix.size());
                                need(!leaf.empty() && leaf.size() <= 255 &&
                                         leaf.find_first_not_of(
                                             "abcdefghijklmnopqrstuvwxyz0123456789-_.") == S::npos,
                                     "invalid owning publisher module name");
                                auto bytes = registered_module(leaf, "$(runtime.system32)\\", false);
                                auto declared = pe_event_channels(bytes, g);
                                auto ci = declared.find(ch.name);
                                need(ci != declared.end() && !ci->second.imported &&
                                         edit.read(slot, "Id") == reg_dword(ci->second.id),
                                     "imported channel has no matching compiled owner");
                            }
                            owned = true;
                            break;
                        }
                    }
                    need(owned, "unbound imported event channel");
                }
            }
            ok = ok && text(ref, "", 1, ch.name) && edit.read(ref, "Id") == reg_dword(id) &&
                 edit.read(ref, "Flags") == reg_dword(ch.imported ? 1 : 0);
            if (ch.imported)
                continue;
            auto key = base + "Channels\\" + ch.name;
            auto acl = edit.read(key, "ChannelAccess"), enabled = edit.read(key, "Enabled");
            ok = ok && text(key, "OwningPublisher", 1, p.guid) &&
                 edit.read(key, "Type") == reg_dword(ch.type) &&
                 edit.read(key, "Isolation") == reg_dword(ch.isolation) &&
                 (enabled == reg_dword(0) || enabled == reg_dword(1)) &&
                 (!ch.enabled || enabled == reg_dword(*ch.enabled)) && acl && acl->type == 1 &&
                 !reg_text(*acl).empty() && (ch.access.empty() || reg_text(*acl) == ch.access);
            for (const auto &[name, setting] : ch.settings)
                ok = ok && edit.read(key, name) == reg_dword(setting);
            for (const auto &[name, setting] : ch.text_settings)
                ok = ok && text(key, name, 1, setting);
        }
        if (!ok) {
            // A changed declaration is registered anew on install (see
            // write_event_publisher); deferred ids wait for the compiled template.
            if (!install)
                throw std::runtime_error("missing or different installed event channel: " + p.provider);
            const bool deferred_ids = std::any_of(p.channels.begin(), p.channels.end(),
                                                  [](const auto &ch) { return ch.id == UINT32_MAX; });
            if (deferred_ids) {
                if (!expected)
                    throw std::runtime_error("changed event publisher has no compiled template: " + p.provider);
                // The old table's ids no longer bind the renamed or added channels.
                for (const auto &ch : p.channels)
                    if (ch.id == UINT32_MAX)
                        expected->at(ch.name).id = UINT32_MAX;
                impl->pending_publishers[{c.identity, p.guid}] = p;
            } else
                write_event_publisher(edit, p, {});
            impl->written_publishers.insert(p.guid);
        }
    }
    // Another component's module may gain channels in this transaction
    // (webauthn.dll for WebAuthN-Eventing 7705, locationframework.dll): when the
    // installed copy does not carry the declared channels yet, the check waits
    // for the module this transaction writes, or reads it again at commit.
    auto compiled_later = [&](const S &file, const Bytes &image) {
        auto it = impl->pending_templates.find({c.identity, folded(file)});
        if (!install || it == impl->pending_templates.end())
            return false;
        for (const auto &[guid, refs] : it->second) {
            if (impl->retained_shared_imports.contains({c.identity, guid}))
                continue;
            try {
                auto channels =
                    pe_event_channels(image, guid, impl->pending_messages.contains({c.identity, guid}), refs.empty());
                if (channels.size() != refs.size())
                    return true;
                for (const auto &[name, _] : refs)
                    if (!channels.contains(name))
                        return true;
            } catch (const std::runtime_error &) {
                return true;
            }
        }
        return false;
    };
    for (const auto &file : later)
        need(impl->deferred_external_modules.emplace(file, c.identity).second,
             "two components wait for one event module");
    for (const auto &[file, image] : external)
        try {
            if (compiled_later(file, image)) {
                need(impl->deferred_external_modules.emplace(folded(file), c.identity).second,
                     "two components wait for one event module");
                continue;
            }
            verify_event_module(c.identity, file, image, true);
        } catch (const std::runtime_error &e) {
            throw std::runtime_error("external event module " + file + ": " + e.what());
        }
}
bool RegistryTransaction::unchanged_declarations(const CbsComponent &c, std::span<const uint8_t> dictionary, S *why) {
    auto no = [&](const S &reason) {
        if (why)
            *why = reason;
        return false;
    };
    // The winner before this transaction, recorded once it selects a new one.
    S before;
    if (auto winner = impl->previous_winners.find(c.identity); winner != impl->previous_winners.end())
        before = winner->second;
    else {
        const auto wanted = parse_version(c.assembly.version, 4);
        const S group = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" + c.assembly.family_name() +
                        "\\" + std::to_string(wanted[0]) + "." + std::to_string(wanted[1]);
        if (auto selected = impl->state("SOFTWARE").edit.read(group, ""))
            before = ascii_sz(selected);
    }
    if (before.empty())
        return no("no installed predecessor");
    auto old = c.assembly;
    old.version = before;
    if (before == c.assembly.version) {
        // The same component is the installed winner already (appid-event 7309,
        // carried again by KB5143899's wintrust package): its registered
        // manifest must declare exactly the same, and its actions stay.
        const auto &inv = impl->state("COMPONENTS").edit;
        verify_registered_components(inv, [&](const S &p) { return impl->disk.read(p, 256U << 20); },
                                     {old.store_name()}, dictionary);
        auto xml = impl->disk.read("/Windows/WinSxS/Manifests/" + old.store_name() + ".manifest", 32U << 20);
        if (xml.size() >= 4 && !memcmp(xml.data(), "DCM\1", 4))
            xml = decode_manifest(dictionary, xml);
        auto incoming = c.stored_manifest;
        if (incoming.size() >= 4 && !memcmp(incoming.data(), "DCM\1", 4))
            incoming = decode_manifest(dictionary, incoming);
        if (declarations_hash(xml, old) != declarations_hash(incoming, c.assembly))
            return no("same version installed with other declarations");
        impl->retained_actions.insert(c.identity);
        return true;
    }
    const auto wanted = parse_version(c.assembly.version, 4), previous = parse_version(old.version, 4);
    // Another build of the same branch as well (every .NET Framework update has
    // its own: caspol 4.0.15912.0, then 4.0.15928.121): what it declares decides.
    if (!std::equal(previous.begin(), previous.begin() + 2, wanted.begin()) || previous > wanted)
        return no("predecessor " + old.version + " is from another branch");
    const auto &inv = impl->state("COMPONENTS").edit;
    const auto stem = old.store_name();
    verify_registered_components(inv, [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem},
                                 dictionary);
    auto xml = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
    if (xml.size() >= 4 && !memcmp(xml.data(), "DCM\1", 4))
        xml = decode_manifest(dictionary, xml);
    auto incoming = c.stored_manifest;
    if (incoming.size() >= 4 && !memcmp(incoming.data(), "DCM\1", 4))
        incoming = decode_manifest(dictionary, incoming);
    // Localized strings are text for the module's message table; a change to
    // them alone registers nothing new (wmi-core-instrumentation 7920 adds
    // PollingQuery_V0; the WMI publishers and the WmiprvSe counter provider
    // are unchanged in the DISM reference).
    // Registry keys are applied by this transaction like any component's, so a
    // change confined to them leaves the unmodelled actions as they were
    // (DirectComposition 10248 adds a LimitedAccessFeatures key beside its
    // unchanged ETW publisher).
    if (declarations_hash(xml, old) != declarations_hash(incoming, c.assembly) &&
        declarations_hash(xml, old, true) != declarations_hash(incoming, c.assembly, true) &&
        declarations_hash(xml, old, true, true) != declarations_hash(incoming, c.assembly, true, true)) {
        // Only an event channel's publishing settings changed (Remotefs-Rdbss
        // 9974): the publisher stays registered and its channel key takes the
        // new DWORDs, as DISM writes them.
        auto settings = changed_channel_settings(xml, old, incoming, c.assembly);
        if (!settings)
            return no("declarations differ from " + old.version);
        auto &edit = impl->state("SOFTWARE").edit;
        for (const auto &[channel, values] : *settings) {
            const S key = "Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\" + channel;
            if (!edit.has_key(key) || !edit.read(key, "OwningPublisher"))
                return no("event channel " + channel + " is not registered");
            for (const auto &[name, value] : values)
                edit.set(key, name, reg_dword(value));
        }
    }
    impl->retained_actions.insert(c.identity);
    return true;
}
bool RegistryTransaction::new_mutable_template(const CbsComponent &c, const ComponentFile &file,
                                               std::span<const uint8_t> dictionary) {
    const auto &inv = impl->state("COMPONENTS").edit;
    auto old = c.assembly;
    auto winner = impl->previous_winners.find(c.identity);
    if (winner != impl->previous_winners.end())
        old.version = winner->second;
    else
        old.version =
            staged_family_version(inv, active_component_families(inv) + "\\" + old.family_name(),
                                  parse_version(c.assembly.version, 4));
    // A new family (a language pack's INF\PERFLIB\0411 counter templates): every
    // template is new.
    if (old.version.empty())
        return !inv.has_key(active_component_families(inv) + "\\" + c.assembly.family_name());
    if (old.version == c.assembly.version)
        return false;
    const auto stem = old.store_name();
    verify_registered_components(inv, [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem},
                                 dictionary);
    auto xml = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
    if (xml.size() >= 4 && !memcmp(xml.data(), "DCM\1", 4))
        xml = decode_manifest(dictionary, xml);
    return !manifest_declares_file(xml, file.name);
}
std::vector<ServiceGroup> RegistryTransaction::earlier_service_groups(const CbsComponent &c,
                                                                      std::span<const uint8_t> dictionary) const {
    const auto &inv = impl->state("COMPONENTS").edit;
    const auto family = active_component_families(inv) + "\\" + c.assembly.family_name();
    std::vector<ServiceGroup> result;
    if (!inv.has_key(family))
        return result;
    const auto wanted = parse_version(c.assembly.version, 4);
    std::vector<S> paths;
    auto old = c.assembly;
    for (const auto &key : inv.children(family))
        if (key.starts_with("v!") && parse_version(key.substr(2), 4) < wanted) {
            old.version = key.substr(2);
            paths.push_back("/Windows/WinSxS/Manifests/" + old.store_name() + ".manifest");
        }
    impl->disk.read_files(paths, 32U << 20, [&](size_t, std::span<const uint8_t> bytes, int error) {
        if (error || bytes.empty()) // a version whose manifest was cleaned up
            return;
        std::vector<uint8_t> xml(bytes.begin(), bytes.end());
        if (xml.size() >= 4 && !memcmp(xml.data(), "DCM\1", 4))
            xml = decode_manifest(dictionary, xml);
        std::ranges::move(declared_service_groups(xml), std::back_inserter(result));
    });
    return result;
}
std::vector<std::vector<uint8_t>> RegistryTransaction::earlier_templates(const CbsComponent &c, const S &file) const {
    const auto &inv = impl->state("COMPONENTS").edit;
    const auto family = active_component_families(inv) + "\\" + c.assembly.family_name();
    std::vector<std::vector<uint8_t>> result;
    if (!inv.has_key(family))
        return result;
    const auto wanted = parse_version(c.assembly.version, 4);
    auto member = file;
    std::ranges::replace(member, '\\', '/');
    std::vector<S> paths;
    auto old = c.assembly;
    for (const auto &key : inv.children(family))
        if (key.starts_with("v!") && parse_version(key.substr(2), 4) < wanted) {
            old.version = key.substr(2);
            paths.push_back("/Windows/WinSxS/" + old.store_name() + "/" + member);
        }
    impl->disk.read_files(paths, 64U << 20, [&](size_t, std::span<const uint8_t> bytes, int error) {
        if (error || bytes.empty()) // a version without this file, or without its payload
            return;
        std::vector<uint8_t> data(bytes.begin(), bytes.end());
        if (psfx::is_dcs(data))
            data = psfx::unpack_dcs(data);
        result.push_back(std::move(data));
    });
    return result;
}
std::vector<uint8_t>
RegistryTransaction::mutable_template_security(const CbsComponent &c, const ComponentFile &file,
                                               std::span<const uint8_t> bytes,
                                               std::span<const uint8_t> dictionary, bool changed) {
    const auto &inv = impl->state("COMPONENTS").edit;
    auto old = c.assembly;
    auto winner = impl->previous_winners.find(c.identity);
    if (winner != impl->previous_winners.end())
        old.version = winner->second;
    else
        old.version =
            staged_family_version(inv, active_component_families(inv) + "\\" + old.family_name(),
                                  parse_version(c.assembly.version, 4));
    if (old.version.empty() || parse_version(old.version, 4) > parse_version(c.assembly.version, 4))
        throw std::runtime_error("mutable template requires a previous registered version: " +
                                 c.identity + "/" + file.name + " (found '" + old.version + "')");
    // The same version, already installed by an earlier package of this
    // update (lmhosts.sam in several packages): its store copy must be these
    // exact bytes.
    if (old.version == c.assembly.version)
        changed = false;
    auto stem = old.store_name(), name = folded(file.name);
    verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem},
                                 dictionary);
    auto xml = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
    if (xml.size() >= 4 && !memcmp(xml.data(), "DCM\1", 4))
        xml = decode_manifest(dictionary, xml);
    auto member = name;
    std::ranges::replace(member, '\\', '/');
    auto before = impl->disk.read("/Windows/WinSxS/" + stem + "/" + member, 16U << 20);
    if (psfx::is_dcs(before))
        before = psfx::unpack_dcs(before);
    // The working copy may be the machine's own by now (refresh_working_copy
    // decides); the predecessor's store copy must be intact.
    auto require = [&](bool ok, const char *what) {
        if (!ok)
            throw std::runtime_error("mutable system template or policy differs from signed predecessor " +
                                     stem + "/" + name + ": " + what);
    };
    // A same-version predecessor was staged earlier in this update and may
    // carry recovery data (0x101, 0x201). A serviced one is plain (1), or keeps
    // its reverse/null delta (0x101/0x201; PSReadLine 1591 and SmartCardPlugins
    // 1150 record 0x121, SmartCardPlugins 8037 on 25H2 records 0x221): the
    // store copy itself is checked below (expanded if DCS-compressed).
    const auto reference = inv.read("DerivedData\\Components\\" + stem, csi_file_reference(file.name));
    require(reference == reg_dword(1) || reference == reg_dword(0x21) || reference == reg_dword(0x101) ||
                reference == reg_dword(0x121) || reference == reg_dword(0x201) ||
                reference == reg_dword(0x221),
            "no store file reference");
    require(same_mutable_file(xml, old, file, changed), "declaration differs");
    require(changed || std::ranges::equal(before, bytes), "store copy differs");
    require(manifest_projects_file(xml, stem, name, folded(file.destination),
                                   changed ? std::span<const uint8_t>(before) : bytes, old.arch),
            "store copy does not match the predecessor hash");
    // The writable descriptor belongs to the working copy, never the store.
    // The new store template takes the security CSI gave the registered
    // predecessor's template (which has one link and its own working copy).
    need(c.file_sddl.contains(file.descriptor), "unresolved mutable template descriptor");
    auto sd = impl->disk.store_file_security(stem, name);
    impl->disk.check_mutable_template(stem, name, sd, impl->disk.destination(file.destination, c.assembly.arch),
                                      file.live_name);
    return sd;
}
void RegistryTransaction::verify_carried_recovery_file(const CbsComponent &c, const ComponentFile &file,
                                                       std::span<const uint8_t> bytes,
                                                       std::span<const uint8_t> dictionary) {
    const auto &inventory = impl->state("COMPONENTS").edit;
    auto family = active_component_families(inventory) + "\\" + c.assembly.family_name();
    auto wanted = parse_version(c.assembly.version, 4);
    auto old = c.assembly;
    auto win = impl->previous_winners.find(c.identity);
    old.version = win != impl->previous_winners.end() ? win->second
                                                      : staged_family_version(inventory, family, wanted);
    need(!old.version.empty(), "unchanged boot file has no registered predecessor");
    auto prior = parse_version(old.version, 4);
    auto stem = old.store_name();
    need(std::equal(prior.begin(), prior.begin() + 3, wanted.begin()) && prior <= wanted,
         "unchanged boot file predecessor is not an earlier revision of this build");
    // Plain (1), or plain with 0x40 (w32topl.dll in wow64 ntdsapi 26100.1 on x64
    // 26200.8037: 0x41, a full store copy hardlinked to SysWOW64; 677 such
    // records in that image). The store copy is compared byte for byte below.
    if (auto record = inventory.read("DerivedData\\Components\\" + stem, csi_file_reference(file.name));
        record != reg_dword(1) && record != reg_dword(0x41)) {
        char detail[64] = "absent";
        if (record && record->type == 4 && record->bytes.size() == 4)
            snprintf(detail, sizeof detail, "0x%x", number(record));
        throw std::runtime_error("unchanged boot file has no plain predecessor file record: " + stem + "/" +
                                 file.name + " (" + detail + ")");
    }
    verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem},
                                 dictionary);
    auto raw = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
    if (raw.size() >= 4 && !memcmp(raw.data(), "DCM\1", 4))
        raw = decode_manifest(dictionary, raw);
    auto before = impl->disk.read("/Windows/WinSxS/" + stem + "/" + file.name, 128U << 20);
    if (!std::ranges::equal(before, bytes))
        throw std::runtime_error("boot recovery member is not byte-identical to its predecessor: " +
                                 stem + "/" + file.name);
    if (!manifest_projects_file(raw, stem, folded(file.name), folded(file.destination), bytes,
                                c.assembly.arch))
        throw std::runtime_error("boot recovery member does not match its signed predecessor manifest: " +
                                 stem + "/" + file.name);
    impl->disk.check_recovery_stream(stem, file.name, before.size());
}
void RegistryTransaction::project_efi_transport(const S &component, const S &name,
                                                std::span<const uint8_t> image) {
    if (impl->added_transports.erase({component, name}))
        return; // a transport the update adds is not copied to the ESP
    auto it = impl->previous_transports.find({component, name});
    need(it != impl->previous_transports.end(), "unregistered BFsvc file projection");
    impl->disk.project_efi_transport(component, name, it->second, image);
    impl->previous_transports.erase(it);
}
void RegistryTransaction::refresh_timezone_names(std::span<const uint8_t> mui) {
    impl->select_control();
    char cs[24];
    std::snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
    const auto &sys = impl->state("SYSTEM").edit;
    auto language = sys.read(S(cs) + "\\Control\\Nls\\Language", "Default");
    need(language && language->type == 1, "missing default UI language");
    const auto hex = reg_text(*language);
    uint32_t lcid = 0;
    auto [end, ec] = std::from_chars(hex.data(), hex.data() + hex.size(), lcid, 16);
    need(!hex.empty() && ec == std::errc{} && end == hex.data() + hex.size() && lcid && lcid <= 0xffff,
         "invalid default UI language");
    auto names = pe_string_table(mui, lcid);
    if (names.empty())
        return; // another language than the one the cached names are in
    auto &sw = impl->state("SOFTWARE").edit;
    const S root = "Microsoft\\Windows NT\\CurrentVersion\\Time Zones";
    for (const auto &zone : sw.children(root)) {
        const S key = root + "\\" + zone;
        for (auto [source, cached] : {std::pair{"MUI_Display", "Display"}, std::pair{"MUI_Std", "Std"},
                                      std::pair{"MUI_Dlt", "Dlt"}}) {
            auto ref = sw.read(key, source);
            if (!ref || (ref->type != 1 && ref->type != 2))
                continue;
            auto text = folded(reg_text(*ref));
            constexpr std::string_view prefix = "@tzres.dll,-";
            if (!text.starts_with(prefix))
                continue;
            uint32_t id = 0;
            auto digits = text.substr(prefix.size());
            auto [last, err] = std::from_chars(digits.data(), digits.data() + digits.size(), id);
            need(!digits.empty() && err == std::errc{} && last == digits.data() + digits.size(),
                 "invalid time zone name reference");
            auto name = names.find(id);
            if (name == names.end())
                throw std::runtime_error("time zone name missing from tzres.dll.mui: " + zone);
            if (sw.read(key, cached) != reg_string(name->second))
                sw.set(key, cached, reg_string(name->second));
        }
    }
}
bool RegistryTransaction::needs_event_module(const S &component, const S &filename) const {
    const auto leaf = folded(filename);
    if ((component.starts_with("arm64_") || component.starts_with("amd64_")) &&
        (impl->deferred_external_modules.contains(leaf) || impl->pending_perf_texts.contains({"*", leaf})))
        return true;
    return impl->pending_perf_texts.contains({component, leaf}) ||
           impl->setup_exports.contains({component, leaf}) ||
           impl->pending_templates.contains({component, leaf});
}
void RegistryTransaction::verify_event_module(const S &component, const S &filename,
                                              std::span<const uint8_t> file, bool external_check) {
    if (!external_check && (component.starts_with("arm64_") || component.starts_with("amd64_")))
        if (auto d = impl->deferred_external_modules.find(folded(filename)); d != impl->deferred_external_modules.end()) {
            const auto owner = d->second;
            impl->deferred_external_modules.erase(d);
            try {
                verify_event_module(owner, filename, file, true);
            } catch (const std::runtime_error &e) {
                // Same rule as commit-time deferred external modules: when
                // another component names this module for a provider whose GUID
                // does not appear in its WEVT_TEMPLATE and no channel ID or
                // message binding waits on the template, Windows registers the
                // signed declaration without reading a template from the module.
                auto pending = impl->pending_templates.find({owner, folded(filename)});
                bool absent = pending != impl->pending_templates.end();
                if (absent) {
                    EventTemplateIndex templ;
                    try {
                        templ = event_template_index(file);
                    } catch (const std::runtime_error &) {
                    }
                    for (const auto &[guid, _] : pending->second)
                        absent = absent && !impl->pending_publishers.contains({owner, guid}) &&
                                 !impl->prior_event_messages.contains({owner, guid}) &&
                                 std::none_of(templ.begin(), templ.end(),
                                              [&](const auto &t) { return t.second.contains(guid); });
                }
                if (!absent)
                    throw std::runtime_error("external event module " + filename + " (" + owner + "): " + e.what());
                for (const auto &[guid, _] : pending->second)
                    impl->pending_messages.erase({owner, guid});
                impl->pending_templates.erase(pending);
            }
        }
    auto perf = impl->pending_perf_texts.find({component, folded(filename)});
    if (perf != impl->pending_perf_texts.end()) {
        // A MUI-only module (bthserv.dll) keeps its strings in the localized
        // satellites, which were checked when the provider was staged.
        if (has_string_table(file))
            verify_perf_strings(file, 1033, perf->second, true);
        impl->pending_perf_texts.erase(perf);
    }
    // A provider of another component names this native module.
    if (!external_check && (component.starts_with("arm64_") || component.starts_with("amd64_")))
        if (auto foreign = impl->pending_perf_texts.find({"*", folded(filename)});
            foreign != impl->pending_perf_texts.end()) {
            if (has_string_table(file))
                verify_perf_strings(file, 1033, foreign->second, true);
            impl->pending_perf_texts.erase(foreign);
        }
    auto setup = impl->setup_exports.find({component, folded(filename)});
    if (setup != impl->setup_exports.end()) {
        verify_setup_exports(file, setup->second,
                             component.starts_with("arm64.x86_") || component.starts_with("arm64.arm_") ||
                                 component.starts_with("wow64_"));
        impl->setup_exports.erase(setup);
    }
    auto it = impl->pending_templates.find({component, folded(filename)});
    if (it == impl->pending_templates.end())
        return;
    for (const auto &[guid, refs] : it->second) {
        if (auto shared = impl->retained_shared_imports.find({component, guid});
            shared != impl->retained_shared_imports.end()) {
            need(refs.size() == 1 && refs.begin()->second.imported && refs.begin()->second.id >= 16 &&
                     refs.begin()->second.id <= 255 &&
                     !impl->pending_messages.contains({component, guid}) &&
                     event_template_index(file) == shared->second,
                 "shared importing publisher template directory differs");
            impl->retained_shared_imports.erase(shared);
            continue;
        }
        auto before = impl->prior_event_messages.find({component, guid});
        if (before != impl->prior_event_messages.end()) {
            need(pe_event_message_bindings(file, guid, before->second.sites) == before->second.bindings,
                 "declared ETW message references differ from the installed module");
            impl->prior_event_messages.erase(before);
        }
        auto channels = pe_event_channels(
            file, guid, impl->pending_messages.erase({component, guid}) != 0, refs.empty());
        // The 28000 pcaevts.dll also compiles an import of the predefined System
        // channel its CBS manifest omits; registration follows the manifest.
        for (auto c = channels.begin(); c != channels.end();)
            if (!refs.contains(c->first) && c->second.imported && c->second.id < 16 &&
                (c->first == "System" || c->first == "Application" || c->first == "Security"))
                c = channels.erase(c);
            else
                ++c;
        need(channels.size() == refs.size(), "compiled event channel count mismatch");
        for (const auto &[name, want] : refs) {
            auto n = channels.find(name);
            need(n != channels.end() && n->second.imported == want.imported &&
                     (want.id == UINT32_MAX ? n->second.id >= 16 : n->second.id == want.id),
                 "manifest and PE event channel disagree");
        }
        if (auto write = impl->pending_publishers.find({component, guid}); write != impl->pending_publishers.end()) {
            std::map<S, uint32_t> ids;
            for (const auto &[name, compiled] : channels)
                ids.emplace(name, compiled.id);
            write_event_publisher(impl->state("SOFTWARE").edit, write->second, ids);
            impl->pending_publishers.erase(write);
        }
    }
    impl->pending_templates.erase(it);
}
std::set<S> RegistryTransaction::foreign_driver_keys(const CbsComponent &c,
                                                     std::span<const uint8_t> dictionary) {
    std::set<S> keep;
    if (c.driver_inf.empty())
        return keep;
    constexpr std::string_view resources =
        "hkey_local_"
        "machine\\software\\microsoft\\windows\\currentversion\\setup\\pnpresources\\registry\\hklm\\";
    std::map<S, const RegistryKeyAction *> declarations;
    for (const auto &a : c.registry)
        declarations.emplace(folded(a.name), &a);
    auto &sw = impl->state("SOFTWARE").edit;
    for (const auto &a : c.registry) {
        auto path = folded(a.name);
        if (!path.starts_with(resources))
            continue;
        auto owner = std::find_if(a.entries.begin(), a.entries.end(),
                                  [](const auto &v) { return folded(v.name) == "owners"; });
        if (owner == a.entries.end())
            continue;
        auto claim = registry_multi_items(driver_registry_data(*owner, {}));
        need(claim.size() == 1 && folded(reg_text({1, claim[0]})) == c.driver_inf,
             "unrelated PnP resource owner claim");
        auto target = machine_key_view(a.name, impl->control, c.assembly.arch);
        need(target.hive == "SOFTWARE", "unexpected PnP resource store");
        auto plan = impl->included_media_claims.find(c.identity);
        if (plan != impl->included_media_claims.end() && plan->second.contains(folded(target.key)))
            continue;
        auto before = sw.read(target.key, "Owners");
        if (!before)
            continue;
        auto owners = registry_multi_items(*before);
        if (owners.empty() || std::any_of(owners.begin(), owners.end(), [&](const auto &bytes) {
                return folded(reg_text({1, bytes})) == c.driver_inf;
            }))
            continue;
        // An INF may repeat a device setting that PnP actually assigned to
        // another INF. Preserve that existing data, ACL and owner list as a
        // unit, but only for an unchanged, independently registered contract.
        auto live = "hkey_local_machine\\" + path.substr(resources.size());
        auto pos = live.rfind('\\');
        auto key = live.substr(0, pos), name = live.substr(pos + 1);
        auto it = declarations.find(key);
        if (a.entries.size() != 1 || it == declarations.end() || it->second->entries.empty())
            throw std::runtime_error("competing PnP claim has no matching live declaration: " + live);
        if (key.starts_with("hkey_local_machine\\system\\currentcontrolset"))
            impl->select_control();
        auto actual = machine_key_view(it->second->name, impl->control, c.assembly.arch);
        // PnP keeps one owner list per value. A media-category key may
        // declare both Display and Name, each with a separate claim. Only
        // retain the whole key when all values already match and every one
        // has a corresponding signed owner declaration.
        std::set<S> value_names;
        for (const auto &val : it->second->entries) {
            auto leaf = val.name.empty() ? S(" ") : folded(val.name);
            if (!value_names.insert(leaf).second)
                throw std::runtime_error("ambiguous PnP value: " + key + "\\" + leaf);
            auto sibling_path = path.substr(0, path.rfind('\\') + 1) + leaf;
            auto sibling = declarations.find(sibling_path);
            if (sibling == declarations.end() || sibling->second->entries.size() != 1 ||
                folded(sibling->second->entries[0].name) != "owners" ||
                driver_registry_data(sibling->second->entries[0], {}) != driver_registry_data(*owner, {}))
                throw std::runtime_error("unverified sibling PnP claim: " + sibling_path);
            if (val.value.find("$(") != S::npos)
                impl->read_runtime(c.assembly.arch);
            // PnP materializes the value only when a matching device installs
            // (usbccid's WINEVT publisher is absent in the base and in the
            // Microsoft-serviced image); an absent value is not a conflict.
            // The owner list names another INF, so the live value is that
            // owner's (WUDFUsbccidDriver.inf wrote the smart card publisher
            // that UsbccidDriver.inf also declares). It is kept as a unit.
            (void)actual;
        }
        need(value_names.contains(name), "PnP owner does not name a declared value");
        keep.insert(key);
        keep.insert(path);
    }
    if (!keep.empty()) {
        auto old = c.assembly;
        auto i = impl->previous_winners.find(c.identity);
        if (i != impl->previous_winners.end())
            old.version = i->second;
        else {
            auto &h = impl->state("COMPONENTS").edit;
            old.version =
                staged_family_version(h, active_component_families(h) + "\\" + old.family_name(),
                                      parse_version(c.assembly.version, 4), true);
        }
        need(!old.version.empty(), "competing PnP resource has no registered predecessor");
        auto stem = old.store_name();
        verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem},
                                     dictionary);
        auto previous = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
        auto decoded = [&](const Bytes &b) {
            return b.size() >= 4 && !memcmp(b.data(), "DCM\1", 4) ? decode_manifest(dictionary, b) : b;
        };
        need(same_driver_resource_keys(decoded(previous), decoded(c.stored_manifest), old, c.assembly,
                                       keep),
             "changed PnP declaration for an externally owned resource");
    }
    return keep;
}
// A driver manifest describes all the model configurations the INF offers.
// On an already provisioned disk only selected models have compiled settings;
// their inherited services are not all present in the declarative registry XML.
bool RegistryTransaction::prepare_media_consumer(const CbsComponent &c,
                                                 std::span<const uint8_t> dictionary) {
    if (c.assembly.arch != "arm64" || c.driver_inf.empty() || c.driver_inf == "ks.inf")
        return false;
    auto offered = "hkey_local_machine\\system\\driverdatabase\\driverpackages\\" + c.driver_repository +
                   "\\configurations\\";
    std::set<S> includes;
    for (const auto &k : c.registry) {
        const auto name = folded(k.name);
        if (!name.starts_with(offered))
            continue;
        auto model = name.substr(offered.size());
        if (model.find('\\') != S::npos)
            continue;
        bool inf = false, section = false;
        for (const auto &v : k.entries) {
            const auto tag = folded(v.name);
            if (tag != "includedinfs" && tag != "includedconfigs")
                continue;
            auto entries = registry_multi_items(driver_registry_data(v, {}));
            for (const auto &item : entries) {
                auto label = folded(reg_text({1, item}));
                if (tag == "includedinfs" && label == "ks.inf")
                    inf = true;
                if (tag == "includedconfigs" && label == "*:ks.registration.driver")
                    section = true;
            }
        }
        if (inf && section)
            includes.insert(model);
    }
    if (includes.empty())
        return false;
    auto &drv = impl->state(impl->driver_hive(c.driver_inf)).edit;
    const S pkg = "DriverDatabase\\DriverPackages\\",
            infkey = "DriverDatabase\\DriverInfFiles\\" + c.driver_inf;
    auto prev = folded(ascii_sz(drv.read(infkey, "Active"))), pref = c.driver_inf + "_arm64_";
    need(prev.starts_with(pref) && prev.size() == pref.size() + 16 &&
             prev.find_first_not_of("0123456789abcdef", pref.size()) == S::npos &&
             folded(ascii_sz(drv.read(pkg + prev, ""))) == c.driver_inf,
         "unsupported predecessor for selected media consumer");
    const auto old_enabled = drv.read(infkey, "Configurations");
    std::set<S> wanted;
    if (old_enabled)
        for (const auto &name : registry_multi_items(*old_enabled)) {
            auto k = folded(reg_text({1, name}));
            need(includes.contains(k) && wanted.insert(k).second,
                 "selected model needs a different installer");
        }
    // No enabled model: the package lists every model its INF offers
    // (modemcsa: FULLDUPLEX.NT and HALFDUPLEX.NT in the base, 1742 and an x64
    // 9457 install, with no DriverInfFiles Configurations). Nothing compiled
    // needs rebinding; the ordinary inbox update carries those configurations.
    // The same for a package without strings: a package a device uses has them
    // (all 29 INFs with the value in the reference), and earlier versions of
    // this program added the value to modemcsa.inf when they updated it.
    if (wanted.empty() || !drv.has_key(pkg + prev + "\\Strings") || drv.values(pkg + prev + "\\Strings").empty())
        return false;
    const S old_root = pkg + prev + "\\Configurations",
            new_root = pkg + c.driver_repository + "\\Configurations";
    if (drv.has_key(old_root)) {
        auto names = drv.children(old_root);
        std::set<S> folded_names;
        for (const auto &name : names)
            folded_names.insert(folded(name));
        need(wanted == folded_names, "incoming configuration does not match selected driver models");
    } else
        need(wanted.empty(), "missing registered model configuration");
    if (drv.has_key(new_root)) {
        for (const auto &name : drv.children(new_root))
            need(wanted.contains(folded(name)),
                 "another configuration already exists in the replacement repository");
    }
    auto [record, unique] = impl->selected_driver_models.try_emplace(c.identity);
    need(unique, "driver model selection already processed");
    auto &selected = record->second;
    const S descriptor_prefix = "hkey_local_machine\\system\\driverdatabase\\driverpackages\\" +
                                c.driver_repository + "\\descriptors\\";
    for (const auto &k : c.registry) {
        auto path = folded(k.name);
        if (!path.starts_with(descriptor_prefix))
            continue;
        const auto hw = path.substr(descriptor_prefix.size());
        auto cfg = std::find_if(k.entries.begin(), k.entries.end(),
                                [](const auto &e) { return folded(e.name) == "configuration"; });
        if (cfg == k.entries.end() || cfg->type != "REG_SZ" || !wanted.contains(folded(cfg->value)))
            continue;
        need(!hw.empty() && selected.hardware.insert(hw).second,
             "ambiguous selected hardware descriptor");
        auto old_key = pkg + prev + "\\Descriptors\\" + hw;
        need(drv.has_key(old_key), "new hardware descriptor needs independent model selection");
        for (const auto &e : k.entries) {
            need(drv.read(old_key, e.name) == driver_registry_data(e, {}),
                 "changed compiled hardware descriptor");
            auto field = folded(e.name);
            if (field != "description" && field != "manufacturer")
                continue;
            auto v = e.value;
            need(e.type == "REG_SZ" && v.size() > 2 && v.front() == '%' && v.back() == '%' &&
                     v.find('%', 1) == v.size() - 1,
                 "unsupported device descriptor string reference");
            selected.strings.insert(folded(v.substr(1, v.size() - 2)));
        }
    }
    need(wanted.empty() || !selected.hardware.empty(),
         "selected INF model has no verified hardware descriptors");
    const auto strings = "hkey_local_machine\\system\\driverdatabase\\driverpackages\\" +
                         c.driver_repository + "\\strings";
    std::set<S> matched_strings;
    for (const auto &k : c.registry) {
        if (folded(k.name) != strings)
            continue;
        for (const auto &v : k.entries) {
            auto name = folded(v.name);
            if (!selected.strings.contains(name))
                continue;
            need(v.type == "REG_SZ" && matched_strings.insert(name).second &&
                     drv.read(pkg + prev + "\\Strings", v.name) == driver_registry_data(v, {}),
                 "localized descriptor string needs a verified update");
        }
    }
    need(matched_strings == selected.strings, "missing string for a selected driver descriptor");
    if (!wanted.empty()) {
        auto known = impl->previous_winners.find(c.identity);
        need(known != impl->previous_winners.end(), "no signed predecessor for compiled media settings");
        auto old = c.assembly;
        old.version = known->second;
        const auto stem = old.store_name();
        verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &path) { return impl->disk.read(path, 256U << 20); },
                                     {stem}, dictionary);
        auto xml = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
        auto unpack = [&](const Bytes &b) {
            return b.size() >= 4 && !memcmp(b.data(), "DCM\1", 4) ? decode_manifest(dictionary, b) : b;
        };
        need(same_selected_driver_configurations(unpack(xml), unpack(c.stored_manifest), old, c.assembly,
                                                 prev, c.driver_repository, wanted, &selected.refreshed,
                                                 &selected.dropped),
             "selected consumer model configuration changed beyond a repository rebind");
        for (const auto &name : drv.children(old_root)) {
            const auto key = old_root + "\\" + name;
            auto dep = drv.read(key, "IncludedInfs"), scope = drv.read(key, "IncludeScope");
            auto contains = [](const auto &v, const S &name) {
                auto list = registry_multi_items(v);
                return std::any_of(list.begin(), list.end(),
                                   [&](const auto &x) { return folded(reg_text({1, x})) == name; });
            };
            need(dep && scope && contains(*dep, "ks.inf") && contains(*scope, "services"),
                 "compiled model lacks its KS service dependency");
            auto active = folded(ascii_sz(drv.read("DriverDatabase\\DriverInfFiles\\ks.inf", "Active")));
            constexpr std::string_view ksprefix = "ks.inf_arm64_";
            need(active.starts_with(ksprefix) && active.size() == ksprefix.size() + 16 &&
                     active.find_first_not_of("0123456789abcdef", ksprefix.size()) == S::npos,
                 "invalid registered KS library");
            auto ks = impl->disk.read(
                "/Windows/System32/DriverStore/FileRepository/" + active + "/ks.inf", 1U << 20);
            auto contract = media_inf_declarations(ks);
            for (const auto &[event, _] : contract.device_notifications)
                need(drv.read(key + "\\Services\\swenum\\Notify", event) == reg_string("ks.inf"),
                     "selected model is missing an inherited device notification");
            std::set<S> rewritten;
            const auto model_prefix = folded(name) + "\\";
            for (const auto &key : selected.refreshed)
                if (key.starts_with(model_prefix))
                    rewritten.insert(key.substr(model_prefix.size()));
            std::set<S> skipped;
            for (const auto &key : selected.dropped)
                if (key.starts_with(model_prefix))
                    skipped.insert(key.substr(model_prefix.size()));
            drv.carry_driver_config(prev, c.driver_repository, name, rewritten, skipped);
        }
    }
    return true;
}
void RegistryTransaction::prepare_included_media(const CbsComponent &c,
                                                 std::span<const uint8_t> dictionary) {
    auto &drivers = impl->state(impl->driver_hive(c.driver_inf)).edit;
    const S inf_registration = "driverdatabase\\driverinffiles\\" + c.driver_inf;
    auto active = folded(ascii_sz(drivers.read(inf_registration, "Active")));
    const auto prefix = c.driver_inf + "_arm64_";
    need(active.starts_with(prefix) && active.size() == prefix.size() + 16 &&
             active.find_first_not_of("0123456789abcdef", prefix.size()) == S::npos &&
             !drivers.read(inf_registration, "Configurations") &&
             !drivers.has_key("DriverDatabase\\DriverPackages\\" + active + "\\Configurations"),
         "KS is not exclusively installed through including drivers");
    auto prior = impl->previous_winners.find(c.identity);
    need(prior != impl->previous_winners.end(), "missing included media INF predecessor");
    auto id = c.assembly;
    id.version = prior->second;
    const auto stem = id.store_name();
    verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem},
                                 dictionary);
    auto xml = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
    if (xml.size() >= 4 && !memcmp(xml.data(), "DCM\1", 4))
        xml = decode_manifest(dictionary, xml);
    const S folder = "/Windows/System32/DriverStore/FileRepository/" + active + "/";
    auto bytes = impl->disk.read(folder + c.driver_inf, 1U << 20);
    need(impl->disk.member_projects_to(stem, c.driver_inf, "/Windows/INF") &&
             manifest_projects_file(xml, stem, c.driver_inf,
                                    "$(runtime.system32)\\driverstore\\filerepository\\" + active + "\\",
                                    bytes),
         "included media INF predecessor differs from the signed store");
    need(impl->included_media_predecessors.emplace(c.identity, media_inf_declarations(bytes)).second,
         "duplicate included media INF in transaction");
    // The INF's own manifest advertises the resource schema. The
    // current PnP store identifies which configurations actually use
    // it. Cross-check every predecessor anchor; guessing from unrelated
    // installed audio device names would also admit non-consumers.
    const auto &prior_media = impl->included_media_predecessors.at(c.identity);
    const auto &sw = impl->state("SOFTWARE").edit;
    constexpr std::string_view resource_root =
        "Microsoft\\Windows\\CurrentVersion\\Setup\\PnpResources\\Registry\\HKLM\\";
    std::set<S> checked;
    std::vector<S> consumers;
    for (const auto &[address, value] : prior_media.values) {
        const auto &[key, name] = address;
        if (!key.starts_with("system\\currentcontrolset\\control\\mediainterfaces\\"))
            continue;
        const auto owner_key = S(resource_root) + key + "\\" + (name.empty() ? " " : name);
        auto claim = sw.read(owner_key, "Owners");
        need(claim.has_value(), "missing registered KS interface owners");
        auto entries = media_inf_consumers(drivers, *claim, c.driver_inf, prior_media);
        std::set<S> names;
        for (const auto &n : entries)
            names.insert(folded(n));
        if (consumers.empty()) {
            consumers = entries;
            checked = names;
        } else
            need(checked == names, "different device configurations own the media interfaces");
    }
    need(!consumers.empty(), "no independently registered media interface consumers");
    HiveValue owners{7, {}};
    for (const auto &n : consumers) {
        auto item = reg_utf16(n);
        owners.bytes.insert(owners.bytes.end(), item.begin(), item.end());
    }
    // PnP preserves the pre-existing machine registration separately
    // from the named INF consumers. The sentinel is not itself an INF.
    auto star = reg_utf16("*");
    owners.bytes.insert(owners.bytes.end(), star.begin(), star.end());
    owners.bytes.resize(owners.bytes.size() + 2);
    constexpr std::string_view machine = "hkey_local_machine\\",
                               categories = "system\\currentcontrolset\\control\\mediacategories\\";
    std::set<std::pair<S, S>> requested;
    std::set<S> claim_paths;
    const S owner_prefix = folded(S(resource_root));
    for (const auto &a : c.registry) {
        auto k = folded(a.name);
        if (!k.starts_with(machine))
            continue;
        k.erase(0, machine.size());
        if (k.starts_with(categories)) {
            std::array<uint8_t, 16> guid{};
            need(parse_windows_guid(k.substr(categories.size()), guid) && a.entries.size() == 2,
                 "invalid included media category");
            for (const auto &v : a.entries) {
                auto n = folded(v.name);
                need((n == "display" || n == "name") && requested.emplace(k, n).second,
                     "invalid KS category field");
            }
        } else if (k.starts_with("software\\" + owner_prefix + S(categories))) {
            need(a.entries.size() == 1 && folded(a.entries[0].name) == "owners",
                 "unexpected KS owner metadata");
            auto item = registry_multi_items(driver_registry_data(a.entries[0], {}));
            need(item.size() == 1 && folded(reg_text({1, item[0]})) == c.driver_inf,
                 "incorrect KS declared owner");
            claim_paths.insert(k.substr(9)); // SOFTWARE root is not part of a HiveEdit path.
        }
    }
    if (!requested.empty()) {
        impl->select_control();
        char cs[20];
        snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
        auto &system = impl->state("SYSTEM").edit;
        const S ui = S(cs) + "\\Control\\MUI\\UILanguages";
        auto languages = system.children(ui);
        need(!languages.empty() && languages.size() <= 128, "unexpected installed UI languages");
        MediaInfValues localized;
        auto index = active_component_families(impl->state("COMPONENTS").edit);
        auto wanted = parse_version(c.assembly.version, 4);
        for (auto lang : languages) {
            lang = folded(lang);
            need(!lang.empty() && lang.size() <= 85 &&
                     lang.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") == S::npos,
                 "invalid resource culture");
            CsiIdentity id{"Microsoft-Windows-KernelStreaming.Resources",
                           lang,
                           c.assembly.version,
                           c.assembly.token,
                           c.assembly.arch,
                           "nonSxS",
                           {},
                           {}};
            S group = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" + id.family_name() +
                      "\\" + std::to_string(wanted[0]) + "." + std::to_string(wanted[1]);
            auto win = sw.read(group, "");
            if (!win)
                continue;
            id.version = ascii_sz(win);
            auto v = parse_version(id.version, 4);
            need(std::equal(v.begin(), v.begin() + 3, wanted.begin()) &&
                     sw.read(group, id.version) == HiveValue{3, {1}} &&
                     impl->state("COMPONENTS")
                         .edit.has_key(index + "\\" + id.family_name() + "\\v!" + id.version),
                 "missing registered localized media winner");
            auto source = id.store_name();
            verify_registered_components(impl->state("COMPONENTS").edit,
                [&](const S &path) { return impl->disk.read(path, 256U << 20); }, {source}, dictionary);
            auto manifest =
                impl->disk.read("/Windows/WinSxS/Manifests/" + source + ".manifest", 32U << 20);
            if (manifest.size() >= 4 && !memcmp(manifest.data(), "DCM\1", 4))
                manifest = decode_manifest(dictionary, manifest);
            auto fields = localized_media_values(manifest, id, requested);
            for (auto &[loc, data] : fields) {
                auto [it, added] = localized.emplace(loc, data);
                need(added || it->second == data, "conflicting localized media owners");
            }
        }
        need(claim_paths.size() == requested.size(), "incomplete per-value media resource ownership");
        for (const auto &[key, name] : requested) {
            const auto live = machine_key_view(S(machine) + key, impl->control, c.assembly.arch);
            auto actual = system.read(live.key, name);
            auto l = localized.find({key, name});
            // If no installed localized component declares the value,
            // it must not already exist: never erase an unexplained
            // machine value or overwrite a translated name with English.
            need(l == localized.end() ? !actual : (actual && *actual == l->second),
                 "live media value does not match its localized owner");
            impl->included_media_live_keys[c.identity].insert(S(machine) + key);
            auto owner_key = owner_prefix + key + "\\" + name;
            need(claim_paths.contains(owner_key), "missing media value owner declaration");
            auto before = sw.read(owner_key, "Owners");
            if (before) {
                auto items = registry_multi_items(*before);
                std::set<S> registered;
                for (auto &b : items)
                    need(registered.insert(folded(reg_text({1, b}))).second,
                         "duplicate media resource owner");
                auto required = checked;
                required.insert("*");
                need(registered == required, "changed existing included media owners");
            } else {
                // Admit a new shared claim only when this is the signed
                // transition that introduced the category in ks.inf.
                need(!prior_media.values.contains({key, name}) && !sw.has_key(owner_key),
                     "missing media claim from predecessor or conflicting owner key");
            }
            impl->included_media_claims[c.identity].emplace(owner_key, before.value_or(owners));
        }
    }
}

namespace {
// A store name without its version and identity hash:
// arm64_dual_ntprint.inf_31bf3856ad364e35_10.0.26100.1591_none_80dd... ->
// arm64_dual_ntprint.inf_31bf3856ad364e35_none.
S store_family(const S &stem) {
    auto hash = stem.rfind('_');
    auto lang = hash == S::npos ? S::npos : stem.rfind('_', hash - 1);
    auto version = lang == S::npos ? S::npos : stem.rfind('_', lang - 1);
    if (version == S::npos)
        return folded(stem);
    return folded(stem.substr(0, version) + stem.substr(lang, hash - lang));
}
} // namespace
// Compact index of HKLM/HKCR registry keys declared by store manifests.
// Uses 128-bit SHA-256 key digests + interned family IDs (~14 MiB total) and
// spills per-manifest key lists to an unlinked SpillFile instead of keeping
// hundreds of MiB of std::map<string, set/vector<string>> in RAM.
struct DeclaredKeysIndex {
    struct KeyDigest {
        uint64_t a = 0, b = 0;
        bool operator==(const KeyDigest &o) const noexcept { return a == o.a && b == o.b; }
        bool operator<(const KeyDigest &o) const noexcept {
            return a < o.a || (a == o.a && b < o.b);
        }
    };
    struct KeyDigestHash {
        size_t operator()(const KeyDigest &d) const noexcept {
            return size_t(d.a ^ (d.b * 11400714819323198485ULL));
        }
    };
    struct FamilySet {
        static constexpr uint32_t kEmpty = UINT32_MAX;
        uint32_t first = kEmpty;
        uint32_t second = kEmpty;
        std::unique_ptr<std::vector<uint32_t>> extra;

        void insert(uint32_t id) {
            if (first == kEmpty || first == id) {
                first = id;
                return;
            }
            if (second == kEmpty || second == id) {
                second = id;
                return;
            }
            if (!extra)
                extra = std::make_unique<std::vector<uint32_t>>();
            if (std::find(extra->begin(), extra->end(), id) == extra->end())
                extra->push_back(id);
        }
        bool has_other_than(uint32_t id) const noexcept {
            if (first != kEmpty && first != id)
                return true;
            if (second != kEmpty && second != id)
                return true;
            if (extra)
                for (uint32_t v : *extra)
                    if (v != id)
                        return true;
            return false;
        }
        bool has_outside(const std::set<uint32_t> &excluded) const {
            if (first != kEmpty && !excluded.contains(first))
                return true;
            if (second != kEmpty && !excluded.contains(second))
                return true;
            if (extra)
                for (uint32_t v : *extra)
                    if (!excluded.contains(v))
                        return true;
            return false;
        }
    };
    struct FlatEntry {
        KeyDigest key;
        uint32_t first = FamilySet::kEmpty;
        uint32_t second = FamilySet::kEmpty;
        int32_t extra_idx = -1;
    };
    struct RawPair {
        KeyDigest key;
        uint32_t family = 0;
        bool operator<(const RawPair &o) const noexcept {
            return key < o.key || (key == o.key && family < o.family);
        }
        bool operator==(const RawPair &o) const noexcept {
            return key == o.key && family == o.family;
        }
    };
    struct ManifestSpan {
        KeyDigest stem;
        uint64_t off = 0;
        uint32_t len = 0;
        bool operator<(const ManifestSpan &o) const noexcept { return stem < o.stem; }
    };

    std::unordered_map<std::string, uint32_t> family_ids;
    std::vector<RawPair> build_buf;
    std::vector<FlatEntry> flat_keys;
    std::vector<std::vector<uint32_t>> flat_extras;
    std::unordered_map<KeyDigest, FamilySet, KeyDigestHash> delta_keys;
    bool finalized = false;
    wt_spill::SpillFile manifest_spill{"wt-mkeys"};
    std::vector<ManifestSpan> manifest_spans;

    static uint64_t fmix64(uint64_t k) noexcept {
        k ^= k >> 33;
        k *= 0xff51afd7ed558ccdULL;
        k ^= k >> 33;
        k *= 0xc4ceb9fe1a85ec53ULL;
        k ^= k >> 33;
        return k;
    }
    static uint64_t rotl64(uint64_t x, int r) noexcept {
        return (x << r) | (x >> (64 - r));
    }
    // MurmurHash3 x64 128-bit: fast (~50x faster than OpenSSL SHA-256) with
    // full 128-bit collision resistance across ~1M registry keys.
    static KeyDigest digest_key(std::string_view key) noexcept {
        const auto *data = reinterpret_cast<const uint8_t *>(key.data());
        const size_t len = key.size();
        const size_t nblocks = len / 16;
        uint64_t h1 = 0x9e3779b97f4a7c15ULL;
        uint64_t h2 = 0xbf58476d1ce4e5b9ULL;
        constexpr uint64_t c1 = 0x87c37b91114253d5ULL;
        constexpr uint64_t c2 = 0x4cf5ad432745937fULL;
        for (size_t i = 0; i < nblocks; ++i) {
            uint64_t k1, k2;
            memcpy(&k1, data + i * 16, 8);
            memcpy(&k2, data + i * 16 + 8, 8);
            k1 *= c1; k1 = rotl64(k1, 31); k1 *= c2; h1 ^= k1;
            h1 = rotl64(h1, 27); h1 += h2; h1 = h1 * 5 + 0x52dce729ULL;
            k2 *= c2; k2 = rotl64(k2, 33); k2 *= c1; h2 ^= k2;
            h2 = rotl64(h2, 31); h2 += h1; h2 = h2 * 5 + 0x38495ab5ULL;
        }
        const uint8_t *tail = data + nblocks * 16;
        uint64_t k1 = 0, k2 = 0;
        switch (len & 15) {
            case 15: k2 ^= uint64_t(tail[14]) << 48; [[fallthrough]];
            case 14: k2 ^= uint64_t(tail[13]) << 40; [[fallthrough]];
            case 13: k2 ^= uint64_t(tail[12]) << 32; [[fallthrough]];
            case 12: k2 ^= uint64_t(tail[11]) << 24; [[fallthrough]];
            case 11: k2 ^= uint64_t(tail[10]) << 16; [[fallthrough]];
            case 10: k2 ^= uint64_t(tail[9]) << 8; [[fallthrough]];
            case 9:  k2 ^= uint64_t(tail[8]);
                     k2 *= c2; k2 = rotl64(k2, 33); k2 *= c1; h2 ^= k2; [[fallthrough]];
            case 8:  k1 ^= uint64_t(tail[7]) << 56; [[fallthrough]];
            case 7:  k1 ^= uint64_t(tail[6]) << 48; [[fallthrough]];
            case 6:  k1 ^= uint64_t(tail[5]) << 40; [[fallthrough]];
            case 5:  k1 ^= uint64_t(tail[4]) << 32; [[fallthrough]];
            case 4:  k1 ^= uint64_t(tail[3]) << 24; [[fallthrough]];
            case 3:  k1 ^= uint64_t(tail[2]) << 16; [[fallthrough]];
            case 2:  k1 ^= uint64_t(tail[1]) << 8; [[fallthrough]];
            case 1:  k1 ^= uint64_t(tail[0]);
                     k1 *= c1; k1 = rotl64(k1, 31); k1 *= c2; h1 ^= k1; [[fallthrough]];
            default: break;
        }
        h1 ^= len; h2 ^= len;
        h1 += h2; h2 += h1;
        h1 = fmix64(h1); h2 = fmix64(h2);
        h1 += h2; h2 += h1;
        return {h1, h2};
    }

    uint32_t intern_family(const std::string &family) {
        auto [it, fresh] = family_ids.emplace(family, uint32_t(family_ids.size()));
        return it->second;
    }

    void merge_build_buf() {
        if (build_buf.empty())
            return;
        std::sort(build_buf.begin(), build_buf.end());
        build_buf.erase(std::unique(build_buf.begin(), build_buf.end()), build_buf.end());
        auto insert_flat = [&](FlatEntry &e, uint32_t fid) {
            if (e.first == FamilySet::kEmpty || e.first == fid) {
                e.first = fid;
                return;
            }
            if (e.second == FamilySet::kEmpty || e.second == fid) {
                e.second = fid;
                return;
            }
            if (e.extra_idx < 0) {
                e.extra_idx = int32_t(flat_extras.size());
                flat_extras.emplace_back();
            }
            auto &ex = flat_extras[size_t(e.extra_idx)];
            if (std::find(ex.begin(), ex.end(), fid) == ex.end())
                ex.push_back(fid);
        };
        if (flat_keys.empty()) {
            flat_keys.reserve(build_buf.size());
            for (const auto &p : build_buf) {
                if (flat_keys.empty() || !(flat_keys.back().key == p.key)) {
                    FlatEntry e;
                    e.key = p.key;
                    e.first = p.family;
                    flat_keys.push_back(e);
                } else {
                    insert_flat(flat_keys.back(), p.family);
                }
            }
        } else {
            std::vector<FlatEntry> merged;
            merged.reserve(flat_keys.size() + build_buf.size() / 2);
            size_t fi = 0, bi = 0;
            while (fi < flat_keys.size() || bi < build_buf.size()) {
                if (bi == build_buf.size() || (fi < flat_keys.size() && flat_keys[fi].key < build_buf[bi].key)) {
                    merged.push_back(flat_keys[fi++]);
                } else if (fi == flat_keys.size() || build_buf[bi].key < flat_keys[fi].key) {
                    const KeyDigest k = build_buf[bi].key;
                    FlatEntry e;
                    e.key = k;
                    while (bi < build_buf.size() && build_buf[bi].key == k)
                        insert_flat(e, build_buf[bi++].family);
                    merged.push_back(e);
                } else {
                    FlatEntry e = flat_keys[fi++];
                    const KeyDigest k = e.key;
                    while (bi < build_buf.size() && build_buf[bi].key == k)
                        insert_flat(e, build_buf[bi++].family);
                    merged.push_back(e);
                }
            }
            flat_keys.swap(merged);
        }
        build_buf.clear();
    }

    void add_digest(KeyDigest d, uint32_t fid) {
        if (finalized) {
            delta_keys[d].insert(fid);
            return;
        }
        build_buf.push_back({d, fid});
        if (build_buf.size() >= 250000)
            merge_build_buf();
    }

    void add(std::string_view key, const std::string &family) {
        add_digest(digest_key(key), intern_family(family));
    }

    void finalize() {
        merge_build_buf();
        build_buf.shrink_to_fit();
        flat_keys.shrink_to_fit();
        flat_extras.shrink_to_fit();
        std::sort(manifest_spans.begin(), manifest_spans.end());
        manifest_spans.shrink_to_fit();
        finalized = true;
    }

    const FlatEntry *find_flat(KeyDigest d) const noexcept {
        auto it = std::lower_bound(flat_keys.begin(), flat_keys.end(), d,
                                   [](const FlatEntry &e, const KeyDigest &k) { return e.key < k; });
        if (it == flat_keys.end() || !(it->key == d))
            return nullptr;
        return &*it;
    }

    bool flat_has_other_than(const FlatEntry &e, uint32_t id) const noexcept {
        if (e.first != FamilySet::kEmpty && e.first != id)
            return true;
        if (e.second != FamilySet::kEmpty && e.second != id)
            return true;
        if (e.extra_idx >= 0)
            for (uint32_t v : flat_extras[size_t(e.extra_idx)])
                if (v != id)
                    return true;
        return false;
    }

    bool flat_has_outside(const FlatEntry &e, const std::set<uint32_t> &excluded) const {
        if (e.first != FamilySet::kEmpty && !excluded.contains(e.first))
            return true;
        if (e.second != FamilySet::kEmpty && !excluded.contains(e.second))
            return true;
        if (e.extra_idx >= 0)
            for (uint32_t v : flat_extras[size_t(e.extra_idx)])
                if (!excluded.contains(v))
                    return true;
        return false;
    }

    bool has_other_family(std::string_view key, const std::string &own_family) const {
        const auto d = digest_key(key);
        const auto fid = family_ids.find(own_family);
        const bool known = fid != family_ids.end();
        if (const auto *e = find_flat(d)) {
            if (!known ? e->first != FamilySet::kEmpty : flat_has_other_than(*e, fid->second))
                return true;
        }
        if (auto it = delta_keys.find(d); it != delta_keys.end()) {
            if (!known ? it->second.first != FamilySet::kEmpty : it->second.has_other_than(fid->second))
                return true;
        }
        return false;
    }

    std::set<uint32_t> lookup_family_ids(const std::set<std::string> &families) const {
        std::set<uint32_t> out;
        for (const auto &f : families)
            if (auto it = family_ids.find(f); it != family_ids.end())
                out.insert(it->second);
        return out;
    }

    bool has_family_outside(std::string_view key, const std::set<uint32_t> &excluded) const {
        const auto d = digest_key(key);
        if (const auto *e = find_flat(d)) {
            if (flat_has_outside(*e, excluded))
                return true;
        }
        if (auto it = delta_keys.find(d); it != delta_keys.end()) {
            if (it->second.has_outside(excluded))
                return true;
        }
        return false;
    }

    // Adds the families that declare the key, but for the excluded ones.
    void families_outside(std::string_view key, const std::set<uint32_t> &excluded, std::set<uint32_t> &out) const {
        const auto d = digest_key(key);
        auto add_one = [&](uint32_t id) {
            if (id != FamilySet::kEmpty && !excluded.contains(id))
                out.insert(id);
        };
        if (const auto *e = find_flat(d)) {
            add_one(e->first);
            add_one(e->second);
            if (e->extra_idx >= 0)
                for (uint32_t v : flat_extras[size_t(e->extra_idx)])
                    add_one(v);
        }
        if (auto it = delta_keys.find(d); it != delta_keys.end()) {
            add_one(it->second.first);
            add_one(it->second.second);
            if (it->second.extra)
                for (uint32_t v : *it->second.extra)
                    add_one(v);
        }
    }

    void store_manifest_keys(const std::string &stem, const std::vector<std::string> &own) {
        if (own.empty())
            return;
        std::vector<uint8_t> buf;
        size_t bytes = 4;
        for (const auto &k : own)
            bytes += 4 + k.size();
        buf.reserve(bytes);
        auto put32 = [&](uint32_t v) {
            uint8_t b[4] = {uint8_t(v), uint8_t(v >> 8), uint8_t(v >> 16), uint8_t(v >> 24)};
            buf.insert(buf.end(), b, b + 4);
        };
        put32(uint32_t(own.size()));
        for (const auto &k : own) {
            put32(uint32_t(k.size()));
            buf.insert(buf.end(), k.begin(), k.end());
        }
        uint64_t off = manifest_spill.append(buf);
        manifest_spans.push_back({digest_key(stem), off, uint32_t(buf.size())});
    }

    std::vector<std::string> load_manifest_keys(const std::string &stem) const {
        const auto key = digest_key(stem);
        auto it = std::lower_bound(manifest_spans.begin(), manifest_spans.end(), key,
                                   [](const ManifestSpan &s, const KeyDigest &k) { return s.stem < k; });
        if (it == manifest_spans.end() || !(it->stem == key))
            return {};
        auto buf = manifest_spill.read_vec(it->off, it->len);
        std::vector<std::string> out;
        if (buf.size() < 4)
            return out;
        auto get32 = [&](size_t pos) -> uint32_t {
            return uint32_t(buf[pos]) | (uint32_t(buf[pos + 1]) << 8) | (uint32_t(buf[pos + 2]) << 16) |
                   (uint32_t(buf[pos + 3]) << 24);
        };
        uint32_t count = get32(0);
        out.reserve(count);
        size_t pos = 4;
        for (uint32_t i = 0; i < count && pos + 4 <= buf.size(); ++i) {
            uint32_t len = get32(pos);
            pos += 4;
            if (pos + len > buf.size())
                break;
            out.emplace_back(reinterpret_cast<const char *>(buf.data() + pos), len);
            pos += len;
        }
        return out;
    }
};

namespace {
// The HKLM keys every store manifest declares, by component family.
void index_declared_keys(ServicingDisk &disk, std::span<const uint8_t> dictionary, DeclaredKeysIndex &index) {
    const auto t0 = std::chrono::steady_clock::now();
    const S dir = "/Windows/WinSxS/Manifests";
    const unsigned threads = std::clamp(std::thread::hardware_concurrency(), 1U, 3U);
    constexpr size_t kBatch = 64;
    size_t batches_done = 0;
    struct RawItem {
        S name;
        Bytes raw;
    };
    struct ParsedEntry {
        S stem;
        S family;
        std::vector<S> hklm;
        std::vector<S> hkcr;
    };
    std::vector<RawItem> batch;
    batch.reserve(kBatch);
    size_t total_files = 0;

    auto find_keyname_ci = [](std::string_view sv, size_t pos) -> size_t {
        const size_t n = sv.size();
        const char *p = sv.data();
        while (pos + 9 <= n) {
            // Fast scan for '=' at offset +7 (length of "keyname")
            const void *eq = memchr(p + pos + 7, '=', n - (pos + 7));
            if (!eq)
                return S::npos;
            size_t idx = size_t(static_cast<const char *>(eq) - p);
            if (idx + 1 < n && p[idx + 1] == '"') {
                size_t start = idx - 7;
                if ((p[start] | 32) == 'k' && (p[start + 1] | 32) == 'e' && (p[start + 2] | 32) == 'y' &&
                    (p[start + 3] | 32) == 'n' && (p[start + 4] | 32) == 'a' && (p[start + 5] | 32) == 'm' &&
                    (p[start + 6] | 32) == 'e')
                    return start + 9;
            }
            pos = idx - 6;
        }
        return S::npos;
    };

    auto process_batch = [&] {
        const size_t n = batch.size();
        if (!n)
            return;
        std::vector<ParsedEntry> parsed(n);
        std::atomic<size_t> next{0};
        auto worker = [&] {
            for (size_t i; (i = next.fetch_add(1)) < n;) {
                if (batch[i].raw.empty())
                    continue;
                Bytes m = std::move(batch[i].raw);
                try {
                    if (m.size() >= 4 && !memcmp(m.data(), "DCM\1", 4))
                        m = decode_manifest(dictionary, m);
                } catch (const std::runtime_error &) {
                    continue; // not decodable with this dictionary: declares nothing here
                }
                const auto &name = batch[i].name;
                auto stem = folded(name.substr(0, name.size() - 9));
                auto family = store_family(stem);
                std::string_view text(reinterpret_cast<const char *>(m.data()), m.size());
                auto &out = parsed[i];
                out.stem = std::move(stem);
                out.family = std::move(family);
                for (size_t p = find_keyname_ci(text, 0); p != S::npos; p = find_keyname_ci(text, p)) {
                    auto end = text.find('"', p);
                    if (end == S::npos)
                        break;
                    S key = folded(S(text.substr(p, end - p)));
                    if (key.find('&') != S::npos) {
                        for (auto [entity, ch] : {std::pair{"&amp;", "&"}, {"&quot;", "\""}, {"&apos;", "'"},
                                                  {"&lt;", "<"}, {"&gt;", ">"}})
                            for (size_t q; (q = key.find(entity)) != S::npos;)
                                key.replace(q, strlen(entity), ch);
                    }
                    if (key.starts_with("hkey_local_machine\\")) {
                        out.hklm.push_back(std::move(key));
                    } else if (key.starts_with("hkey_classes_root\\")) {
                        out.hkcr.push_back(std::move(key));
                    }
                    p = end + 1;
                }
            }
        };
        std::vector<std::thread> pool;
        for (unsigned t = 1; t < threads && t < n; ++t)
            pool.emplace_back(worker);
        worker();
        for (auto &t : pool)
            t.join();
        for (auto &e : parsed) {
            if (e.stem.empty())
                continue;
            const uint32_t fid = index.intern_family(e.family);
            for (const auto &k : e.hklm)
                index.add_digest(DeclaredKeysIndex::digest_key(k), fid);
            for (const auto &k : e.hkcr)
                index.add_digest(DeclaredKeysIndex::digest_key(k), fid);
            if (!e.hklm.empty())
                index.store_manifest_keys(e.stem, e.hklm);
        }
        batch.clear();
        if ((++batches_done & 15U) == 0)
            wt_spill::trim_heap();
    };

    disk.read_dir_files(dir, ".manifest", 32U << 20, [&](std::string_view name, std::span<const uint8_t> data) {
        ++total_files;
        if (data.empty())
            return;
        RawItem item;
        item.name.assign(name.data(), name.size());
        item.raw.assign(data.begin(), data.end());
        batch.push_back(std::move(item));
        if (batch.size() >= kBatch)
            process_batch();
    });
    process_batch();
    index.finalize();
    index.manifest_spill.finalize_chunks();
    wt_spill::trim_heap();
    if (const char *p = getenv("WINTOOL_PROFILE"); p && *p) {
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::steady_clock::now() - t0)
                      .count();
        fprintf(stderr, "[prof] index_declared_keys=%lldms files=%zu\n", (long long)ms, total_files);
    }
}
} // namespace
void RegistryTransaction::apply(const CbsComponent &c, std::span<const uint8_t> dictionary) {
    std::set<S> localized;
    for (const auto &edge : c.dependencies) {
        if (!edge.localized_family || c.stack_member || !c.driver_inf.empty())
            continue;
        impl->select_control();
        char set[16];
        snprintf(set, sizeof set, "ControlSet%03u", impl->control);
        const S mui = S(set) + "\\Control\\MUI\\UILanguages";
        auto &system = impl->state("SYSTEM").edit;
        auto langs = system.children(mui);
        need(!langs.empty() && langs.size() <= 128, "invalid installed UI language list");
        const auto &software = impl->state("SOFTWARE").edit;
        for (const auto &language : langs) {
            const auto &request = *edge.localized_family;
            auto second = request.version.find('.', request.version.find('.') + 1);
            need(second != S::npos, "invalid resource version branch");
            const auto branch = request.version.substr(0, second);
            std::set<S> visited;
            S culture = folded(language);
            for (;;) {
                need(!culture.empty() && culture.size() <= 85 &&
                         culture.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") == S::npos &&
                         visited.size() < 8 && visited.insert(culture).second,
                     "invalid UI language fallback chain");
                std::optional<S> winner;
                // versionScope is an optional manifest predicate. A missing
                // scope can resolve to the installed nonSxS family, but must
                // not conflate two distinct registered winners.
                std::vector<S> scopes{request.scope};
                if (request.scope.empty())
                    scopes.push_back("nonSxS");
                // A resource dependency may name the neutral component; its
                // satellite family is then "<name>.Resources" (TerminalServices-
                // RemoteApplications).
                std::vector<S> names{request.name};
                if (!folded(request.name).ends_with(".resources"))
                    names.push_back(request.name + ".Resources");
                // A WOW component's satellites are stored as arm64.x86 or as
                // pure x86 (JScript9.Resources is x86_ in the base image).
                std::vector<S> arches{request.arch};
                if (request.arch == "arm64.x86" || request.arch == "wow64")
                    arches.push_back("x86");
                else if (request.arch == "arm64.arm")
                    arches.push_back("arm");
                for (const auto &arch : arches)
                for (const auto &name : names)
                for (const auto &scope : scopes) {
                    auto id = request;
                    id.arch = arch;
                    id.name = name;
                    id.language = culture;
                    id.scope = scope;
                    S group = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" +
                              id.family_name() + "\\" + branch;
                    auto selected = software.read(group, "");
                    if (!selected)
                        continue;
                    id.version = ascii_sz(selected);
                    need(id.version.starts_with(branch + ".") && id.version.size() <= 32 &&
                             id.version.find_first_not_of("0123456789.") == S::npos &&
                             std::count(id.version.begin(), id.version.end(), '.') == 3 &&
                             software.read(group, id.version) == HiveValue{3, {1}},
                         "unregistered localized resource winner");
                    need(!winner, "ambiguous localized resource scope");
                    winner = id.store_name();
                }
                if (winner) {
                    // A satellite this transaction just selected (MCCS-APHostRes zh-CN 8457 in
                    // the same package) is verified by its own install; its store record
                    // comes later.
                    if (!impl->previous_winners.contains(*winner))
                        localized.insert(*winner);
                    break;
                }
                auto fallback = system.read(mui + "\\" + culture, "DefaultFallback");
                // A resource family new to this image (Deployment 9278 starts to
                // depend on Deployment.Resources) has no winner in any language:
                // its satellites also come from a later language package.
                auto unregistered_family = [&] {
                    const S root = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners";
                    const auto keys = software.children(root);
                    for (const auto &arch : arches)
                        for (const auto &name : names) {
                            auto id = request;
                            id.arch = arch;
                            id.name = name;
                            id.language = "en-us";
                            auto prefix = folded(id.family_name());
                            prefix = prefix.substr(0, prefix.rfind('_'));
                            prefix = prefix.substr(0, prefix.rfind('_') + 1);
                            // Disable-Feature leaves a family's keys without a
                            // selected version: that family is not registered.
                            for (const auto &k : keys)
                                if (folded(k).starts_with(prefix))
                                    for (const auto &g : software.children(root + "\\" + k))
                                        if (software.read(root + "\\" + k + "\\" + g, ""))
                                            return false;
                        }
                    return true;
                };
                if (!fallback || fallback->type != 1) {
                    // A component new to this image (WHESvc, AccountHealth 9457) gets its
                    // satellites from a later language package: none is registered yet.
                    if (!impl->previous_winners.contains(c.identity) || unregistered_family())
                        break;
                    throw std::runtime_error("resource winner missing for " + request.name + " / " +
                                             culture);
                }
                culture = folded(reg_text(*fallback));
            }
        }
    }
    if (!localized.empty())
        verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &path) { return impl->disk.read(path, 256U << 20); },
                                     localized, dictionary);
    if (!c.transform_versions.empty()) {
        auto prior = impl->previous_winners.find(c.identity);
        need(prior != impl->previous_winners.end(),
             "new transform declaration has no installed predecessor");
        auto old = c.assembly;
        old.version = prior->second;
        auto stem = old.store_name();
        verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem},
                                     dictionary);
        auto manifest = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
        if (manifest.size() >= 4 && !memcmp(manifest.data(), "DCM\1", 4))
            manifest = decode_manifest(dictionary, manifest);
        need(installed_transform_markers(manifest) == c.transform_versions,
             "changed CSI transform needs execution");
        const auto &h = impl->state("COMPONENTS").edit;
        for (const auto &[id, version] : c.transform_versions) {
            auto key = "DerivedData\\TransformSettingsVersion\\" + id;
            if (h.has_key(key))
                need(h.read(key, "SettingsVersion") == reg_dword(version),
                     "existing CSI transform state differs");
        }
    }
    std::vector<RegisteredTask> feature_predecessor;
    verify_bindings(c, true, dictionary, &feature_predecessor);
    if (!c.services.empty() || !c.service_groups.empty()) {
        impl->select_control();
        char control[24];
        snprintf(control, sizeof control, "ControlSet%03u", impl->control);
        auto &sys = impl->state("SYSTEM").edit;
        auto &sw = impl->state("SOFTWARE").edit;
        std::set<S> previous_services;
        for (const auto &svc : c.services)
            if (sys.has_key(S(control) + "\\Services\\" + svc.name))
                previous_services.insert(folded(svc.name));
        for (const auto &svc : c.services) {
            S key = S(control) + "\\Services\\" + svc.name;
            const bool existed = sys.has_key(key);
            const auto previous_type = sys.read(key, "Type");
            if (svc.type & 0x40) {
                if (existed) {
                    const auto account = sys.read(key, "ObjectName");
                    need(previous_type == reg_dword(svc.type) &&
                             (svc.account.empty() ? !account : account == reg_string(svc.account)) &&
                             // UdkUserSvc carries UserServiceFlags=3 in the base and the
                             // reference; the manifest does not declare it, so it stays.
                             (!sys.read(key, "UserServiceFlags") || sys.read(key, "UserServiceFlags")->type == 4),
                         "unsupported existing per-user service template");
                }
                auto prefix = folded(svc.name) + "_";
                for (const auto &name : sys.children(S(control)+"\\Services"))
                    need(!folded(name).starts_with(prefix), "per-user service instance needs rebinding");
            }
            if(!svc.protected_executable.empty()){
                auto path=sys.read(key,"ImagePath");
                need(existed && c.inherited_xml.contains("memberships") && previous_type==reg_dword(svc.type) &&
                     // sppsvc is protected as Windows (1), others as Windows light (2).
                     sys.read(key,"LaunchProtected")==reg_dword(*svc.launch_protected) && path && path->type==2 &&
                     folded(reg_text(*path))==folded(svc.command) && sys.read(key,"ObjectName")==reg_string(svc.account),
                     "installed service protection or executable differs");
            }
            if (!svc.alias.empty())
                need(existed && sys.read(key, "Alias") == reg_string(svc.alias) &&
                         !sys.has_key(S(control) + "\\Services\\" + svc.alias),
                     "ambiguous or changed SCM alias");
            // A new service without a declared descriptor gets no Security subkey:
            // SCM then applies its default (122 of 251 Win32 services in the
            // reference 1742 image have none; AdpSvc, HotPatch monitor 9278).
            bool driver = svc.type == 1 || svc.type == 2 || svc.type == 8;
            if (svc.paired_display_driver) {
                auto first = S(control) + "\\Services\\" + svc.group_sibling;
                need(existed && c.inherited_xml.contains("memberships") && svc.tag &&
                         previous_services.contains(folded(svc.group_sibling)) &&
                         sys.read(first, "Type") == reg_dword(1) &&
                         sys.read(first, "Start") == reg_dword(0) &&
                         sys.read(first, "Group") == reg_string(svc.group) &&
                         sys.read(first, "Tag") == reg_dword(*svc.tag) &&
                         sys.read(key, "Type") == reg_dword(1) &&
                         sys.read(key, "Start") == reg_dword(3) &&
                         sys.read(key, "ImagePath") == HiveValue{2, reg_utf16(svc.command)},
                     "display miniport and kernel service no longer share the registered boot group");
                auto order = sys.read(S(control) + "\\Control\\GroupOrderList", svc.group);
                need(order && order->type == 3 && order->bytes.size() >= 8 &&
                         order->bytes.size() % 4 == 0,
                     "missing Video Init driver tag order");
                auto count = number(HiveValue{4, {order->bytes.begin(), order->bytes.begin() + 4}});
                need(count > 0 && count <= 65535 && order->bytes.size() == 4 + size_t(count) * 4,
                     "invalid Video Init tag count");
                std::set<uint32_t> tags;
                for (size_t i = 4; i < order->bytes.size(); i += 4) {
                    auto n =
                        number(HiveValue{4, {order->bytes.begin() + i, order->bytes.begin() + i + 4}});
                    need(n && tags.insert(n).second, "invalid duplicate Video Init tag");
                }
                need(tags.contains(*svc.tag), "missing shared display-driver tag");
            }
            if (svc.tag && svc.group.empty()) {
                // SCM retains the tag on its demand-start alias even though
                // there is no load-order group. Never allocate a new tag here.
                need(existed && svc.type == 1 && svc.start == 3 && svc.dependencies.size() == 1 &&
                         c.inherited_xml.contains("memberships") && !sys.read(key, "Group") &&
                         sys.read(key, "Tag") == reg_dword(*svc.tag) &&
                         sys.read(key, "Type") == reg_dword(1) &&
                         sys.read(key, "Start") == reg_dword(3) &&
                         sys.read(key, "ImagePath") == HiveValue{2, reg_utf16(svc.command)},
                     "unregistered group-less driver tag");
                auto peer = S(control) + "\\Services\\" + svc.dependencies.front();
                need(previous_services.contains(folded(svc.dependencies.front())) &&
                         sys.read(peer, "Type") == reg_dword(1) &&
                         sys.read(peer, "Tag") == reg_dword(*svc.tag) &&
                         sys.read(peer, "ImagePath") == HiveValue{2, reg_utf16(svc.command)},
                     "group-less service tag has no installed driver dependency");
            }
            if (svc.default_driver_path) {
                need(existed && sys.read(key, "Type") == reg_dword(svc.type) &&
                         sys.read(key, "Start") == reg_dword(svc.start) &&
                         sys.read(key, "ErrorControl") == reg_dword(svc.error) &&
                         sys.read(key, "Group") == reg_string(svc.group) &&
                         !sys.read(key, "ImagePath") &&
                         (svc.display.empty()
                              ? !sys.read(key, "DisplayName")
                              : sys.read(key, "DisplayName") == reg_string(svc.display)) &&
                         !sys.read(key, "ObjectName") && c.inherited_xml.contains("memberships"),
                     "default filesystem driver registration differs from predecessor");
                if (!svc.dependencies.empty()) {
                    Bytes deps;
                    for (const auto &dependency : svc.dependencies) {
                        auto text = reg_utf16(dependency);
                        deps.insert(deps.end(), text.begin(), text.end());
                    }
                    deps.resize(deps.size() + 2);
                    need(sys.read(key, "DependOnService") == HiveValue{7, deps} && !sys.read(key, "Tag"),
                         "default filesystem filter dependencies or tag differ");
                }
                continue;
            }
            if (svc.retained_unnamed_driver) {
                // The signed service entry has only five SCM values. In
                // particular Windows does not allocate a tag or display name.
                need(existed && c.inherited_xml.contains("memberships") &&
                         previous_type == reg_dword(svc.type) &&
                         sys.read(key, "Start") == reg_dword(svc.start) &&
                         sys.read(key, "Group") == reg_string(svc.group) &&
                         sys.read(key, "ErrorControl") == reg_dword(svc.error) &&
                         sys.read(key, "ImagePath") == HiveValue{2, reg_utf16(svc.command)} &&
                         !sys.read(key, "Tag") && !sys.read(key, "DisplayName") &&
                         !sys.read(key, "ObjectName"),
                     "retained filesystem driver differs from signed registration");
                continue;
            }
            if (svc.verify_existing_service) {
                Bytes deps;
                for (const auto &dep : svc.dependencies) {
                    auto item = reg_utf16(dep);
                    deps.insert(deps.end(), item.begin(), item.end());
                }
                if (!deps.empty())
                    deps.resize(deps.size() + 2);
                need(existed && sys.read(key, "Type") == reg_dword(svc.type) &&
                         sys.read(key, "Start") == reg_dword(svc.start) &&
                         sys.read(key, "ErrorControl") == reg_dword(svc.error) &&
                         sys.read(key, "ImagePath") == HiveValue{2, reg_utf16(svc.command)} &&
                         sys.read(key, "ObjectName") == reg_string(svc.account) &&
                         sys.read(key, "DisplayName") == reg_string(svc.display) &&
                         (svc.description.empty() ||
                          sys.read(key, "Description") == reg_string(svc.description)) &&
                         (svc.group.empty() || sys.read(key, "Group") == reg_string(svc.group)) &&
                         (deps.empty() || sys.read(key, "DependOnService") == HiveValue{7, deps}),
                     "legacy service does not match existing SCM registration");
                continue;
            }
            if (svc.inherited_driver) {
                auto group = sys.read(key, "Group"), path = sys.read(key, "ImagePath");
                need(driver && sys.read(key, "Type") == reg_dword(svc.type) &&
                         sys.read(key, "Start") == reg_dword(svc.start) && group && group->type == 1 &&
                         folded(reg_text(*group)) == folded(svc.group) && path && path->type == 2 &&
                         folded(reg_text(*path)) == folded(svc.command),
                     "legacy driver membership does not match existing SCM registration");
            }
            // startAfterInstall (async_start) concerns a running system. Offline
            // DISM registers such a service, or a driver new to the image, and
            // no more (KB5143899: wesp and wespelam, Start 0): its start type
            // applies at the next boot.
            if (!svc.group.empty()) {
                auto order = sys.read(S(control) + "\\Control\\ServiceGroupOrder", "List");
                need(order.has_value(), "missing service load order");
                auto groups = registry_multi_items(*order);
                bool ordered = std::any_of(groups.begin(), groups.end(), [&](const auto &b) {
                    return folded(reg_text({1, b})) == folded(svc.group);
                });
                auto prior_group = sys.read(key, "Group");
                bool unchanged = prior_group && prior_group->type == 1 &&
                                 folded(reg_text(*prior_group)) == folded(svc.group);
                auto tag_order = sys.read(S(control) + "\\Control\\GroupOrderList", svc.group);
                // The existing Core boot group has neither a global ordinal
                // nor a tag-order vector on a clean image. Keep its assigned
                // tag only when the signed predecessor and live boot binding
                // agree; a new driver cannot use this path.
                const bool retained_boot =
                    !ordered && !tag_order && unchanged && existed && svc.type == 1 && svc.start == 0 &&
                    svc.tag && c.inherited_xml.contains("memberships") &&
                    sys.read(key, "Tag") == reg_dword(*svc.tag) &&
                    sys.read(key, "Type") == reg_dword(svc.type) &&
                    sys.read(key, "Start") == reg_dword(0) &&
                    sys.read(key, "ImagePath") == HiveValue{2, reg_utf16(svc.command)};
                // Only drivers (Type 1/2) use tags; a Win32 service whose group
                // is not in ServiceGroupOrder just starts after the ordered ones.
                const bool win32_untagged = (svc.type & 0x30) && !svc.tag;
                // An existing driver in an unordered group without tags keeps none
                // (WdBoot in Early-Launch: no Tag, no GroupOrderList entry).
                // DISM writes a new one just the same (wespelam 10068 on x64 26200.8037).
                const bool kept_untagged = !svc.tag && !tag_order &&
                                           (existed ? unchanged && !sys.read(key, "Tag")
                                                    : folded(svc.group) == "early-launch");
                if ((!ordered || svc.tag) && !retained_boot && !win32_untagged && !kept_untagged) {
                    // Some existing SCM groups have per-driver tag order but
                    // are not in the global service group ordering list.
                    const auto &order = tag_order;
                    bool shared = false;
                    if (!existed && previous_services.contains(folded(svc.group_sibling)) &&
                        svc.type == 1 && svc.start == 3 && !svc.tag) {
                        auto sibling = S(control) + "\\Services\\" + svc.group_sibling;
                        shared = sys.read(sibling, "Group") == reg_string(svc.group) &&
                                 sys.read(sibling, "Type") == reg_dword(1) &&
                                 sys.read(sibling, "Start") == reg_dword(3) && !sys.read(sibling, "Tag");
                    }
                    if ((!unchanged && !shared) || !order || order->type != 3 ||
                        order->bytes.size() < 4 || order->bytes.size() % 4)
                        throw std::runtime_error("unknown driver service group: " + svc.name + " / " +
                                                 svc.group);
                    const auto &b = order->bytes;
                    auto word = [&](size_t pos) {
                        return b[pos] | uint32_t(b[pos + 1]) << 8 | uint32_t(b[pos + 2]) << 16 |
                               uint32_t(b[pos + 3]) << 24;
                    };
                    auto n = word(0);
                    need(n <= 65535 && b.size() == 4 + size_t(n) * 4, "invalid driver tag count");
                    std::set<uint32_t> sorted_tags;
                    for (size_t i = 1; i <= n; i++) {
                        auto v = word(4 * i);
                        need(v && sorted_tags.insert(v).second, "invalid driver tag order");
                    }
                }
                if (svc.tag)
                    need(sys.read(key, "Tag") == reg_dword(*svc.tag) && unchanged,
                         "driver requires a new load-order tag assignment");
                sys.set(key, "Group", reg_string(svc.group));
            }

            sys.set(key, "Type", reg_dword(svc.type));
            sys.set(key, "ErrorControl", reg_dword(svc.error));
            bool policy =
                std::any_of(c.registry_policies.begin(), c.registry_policies.end(), [&](const auto &p) {
                    return folded(p.key) == "hkey_local_machine\\system\\currentcontrolset\\services\\" +
                                                folded(svc.name) &&
                           folded(p.name) == "start";
                });
            bool retain_start = false;
            if (policy && existed) {
                auto configured = sys.read(key, "Start");
                if (configured && *configured != reg_dword(svc.start)) {
                    // The edition can override an unchanged service default.
                    // Keep its target-specific setting only when both the
                    // prior service and its explicit override contract match.
                    auto winner = impl->previous_winners.find(c.identity);
                    // A demand-start driver may be overridden too (MMCSS: auto); boot and
                    // system starts stay out of range.
                    need(svc.start >= 2 && svc.start <= 4 && number(configured) >= 2 && number(configured) <= 4,
                         "service has a configured WCM start override outside the service range");
                    // The predecessor must have declared Start overridable
                    // (checked below) for the same service binding.
                    need(winner != impl->previous_winners.end(),
                         "service has a configured WCM start override but no previous winner");
                    need(previous_type == reg_dword(svc.type) &&
                             sys.read(key, "ImagePath") == HiveValue{2, reg_utf16(svc.command)},
                         "service has a configured WCM start override and a different binding");
                    auto prior = c.assembly;
                    prior.version = winner->second;
                    auto stem = prior.store_name();
                    verify_registered_components(impl->state("COMPONENTS").edit,
                        [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem}, dictionary);
                    auto old =
                        impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
                    if (old.size() >= 4 && !memcmp(old.data(), "DCM\1", 4))
                        old = decode_manifest(dictionary, old);
                    need(
                        manifest_declares_override(
                            old, {"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\" + svc.name,
                                  "Start", "REG_DWORD"}),
                        "service start was not overridable in its predecessor");
                    retain_start = true;
                }
            } else if (existed && !driver) {
                // CSI applies a service's declared start type as a default.
                // An update keeps the configured start type unless the
                // configured value is the predecessor's default and the
                // default itself changed (the factory image keeps
                // TrustedInstaller at automatic over its "demand" default).
                auto configured = sys.read(key, "Start");
                auto winner = impl->previous_winners.find(c.identity);
                if (configured && *configured != reg_dword(svc.start) && winner != impl->previous_winners.end()) {
                    need(number(configured) <= 4 && previous_type == reg_dword(svc.type) &&
                             sys.read(key, "ImagePath") == HiveValue{2, reg_utf16(svc.command)},
                         "configured service changed identity");
                    auto prior = c.assembly;
                    prior.version = winner->second;
                    auto stem = prior.store_name();
                    verify_registered_components(impl->state("COMPONENTS").edit,
                        [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem}, dictionary);
                    auto old = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
                    if (old.size() >= 4 && !memcmp(old.data(), "DCM\1", 4))
                        old = decode_manifest(dictionary, old);
                    auto incoming = c.stored_manifest;
                    if (incoming.size() >= 4 && !memcmp(incoming.data(), "DCM\1", 4))
                        incoming = decode_manifest(dictionary, incoming);
                    auto before = declared_service_attribute(old, svc.name, "start"),
                         after = declared_service_attribute(incoming, svc.name, "start");
                    need(before && after, "service start default is not declared once");
                    retain_start = *before == *after;
                }
            }
            if (!retain_start) {
                sys.set(key, "Start", reg_dword(svc.start));
                // DelayedAutoStart belongs to the default start type: it follows
                // only when that default changed, as Start itself does.
                const auto delayed = sys.read(key, "DelayedAutoStart");
                if (!driver && svc.delayed_start != (delayed == reg_dword(1))) {
                    std::optional<S> before;
                    if (auto winner = impl->previous_winners.find(c.identity);
                        existed && winner != impl->previous_winners.end()) {
                        auto prior = c.assembly;
                        prior.version = winner->second;
                        auto old = impl->disk.read("/Windows/WinSxS/Manifests/" + prior.store_name() + ".manifest",
                                                   32U << 20);
                        if (old.size() >= 4 && !memcmp(old.data(), "DCM\1", 4))
                            old = decode_manifest(dictionary, old);
                        before = declared_service_attribute(old, svc.name, "start");
                    }
                    if (svc.delayed_start && before != "delayedauto")
                        sys.set(key, "DelayedAutoStart", reg_dword(1));
                    else if (!svc.delayed_start && before == "delayedauto")
                        (void)sys.retire_value(key, "DelayedAutoStart", true);
                }
            }
            if (svc.launch_protected)
                sys.set(key, "LaunchProtected", reg_dword(*svc.launch_protected));
            if (svc.no_image_path)
                need(driver && !sys.read(key, "ImagePath"), "unexpected image path on driver");
            else
                sys.set(key, "ImagePath", {2, reg_utf16(svc.command)});
            if (!svc.account.empty())
                sys.set(key, "ObjectName", reg_string(svc.account));
            else {
                auto obj = sys.read(key, "ObjectName");
                const bool driver_object =
                    driver && obj && obj->type == 1 &&
                    (folded(reg_text(*obj)) == "\\driver\\" + folded(svc.name) ||
                     folded(reg_text(*obj)) == "\\filesystem\\" + folded(svc.name));
                need((driver || (svc.type & 0x40)) && (!obj || driver_object),
                     "unexpected account on driver or per-user service template");
            }
            if (!svc.display.empty())
                sys.set(key, "DisplayName", reg_string(svc.display));
            else
                need(driver && !sys.read(key, "DisplayName"), "unexpected display name on driver");
            if (!svc.description.empty())
                sys.set(key, "Description", reg_string(svc.description));
            if (svc.sid)
                sys.set(key, "ServiceSidType", reg_dword(*svc.sid));
            if (!svc.dependencies.empty()) {
                Bytes names;
                for (const auto &dep : svc.dependencies) {
                    auto n = reg_utf16(dep);
                    names.insert(names.end(), n.begin(), n.end());
                }
                // Other components add to the list: Windows-StateRepository 10248 its
                // service to TermService's, and LanmanWorkstation depends on Bowser in
                // the media. DISM keeps what the component's own predecessor did not
                // declare, after the component's names.
                auto installed = sys.read(key, "DependOnService");
                if (auto winner = impl->previous_winners.find(c.identity);
                    existed && installed && installed->type == 7 && winner != impl->previous_winners.end()) {
                    auto prior = c.assembly;
                    prior.version = winner->second;
                    auto old = impl->disk.read("/Windows/WinSxS/Manifests/" + prior.store_name() + ".manifest",
                                               32U << 20);
                    if (old.size() >= 4 && !memcmp(old.data(), "DCM\1", 4))
                        old = decode_manifest(dictionary, old);
                    if (auto before = declared_service_attribute(old, svc.name, "dependOnService")) {
                        std::erase(*before, ' ');
                        const S own = "," + *before + ",";
                        for (const auto &item : registry_multi_items(*installed)) {
                            const auto name = folded(reg_text({1, item}));
                            if (own.find("," + name + ",") == S::npos &&
                                std::ranges::none_of(svc.dependencies,
                                                     [&](const auto &dep) { return folded(dep) == name; }))
                                names.insert(names.end(), item.begin(), item.end());
                        }
                    }
                }
                names.resize(names.size() + 2);
                sys.set(key, "DependOnService", {7, std::move(names)});
            }
            if (!svc.group_dependencies.empty()) {
                Bytes names;
                for (const auto &dep : svc.group_dependencies) {
                    auto n = reg_utf16(dep);
                    names.insert(names.end(), n.begin(), n.end());
                }
                names.resize(names.size() + 2);
                sys.set(key, "DependOnGroup", {7, std::move(names)});
            }
            if (!svc.failure_command.empty())
                sys.set(key, "FailureCommand", reg_string(svc.failure_command));
            if (!svc.reboot_message.empty())
                sys.set(key, "RebootMessage", reg_string(svc.reboot_message));
            if (svc.recovery_on_non_crash)
                sys.set(key, "FailureActionsOnNonCrashFailures", reg_dword(*svc.recovery_on_non_crash));
            if (!svc.privileges.empty()) {
                Bytes encoded;
                for (auto &p : svc.privileges) {
                    auto raw = reg_utf16(p);
                    encoded.insert(encoded.end(), raw.begin(), raw.end());
                }
                encoded.resize(encoded.size() + 2);
                sys.set(key, "RequiredPrivileges", {7, std::move(encoded)});
            }
            if (!svc.triggers.empty()) {
                S root = key + "\\TriggerInfo";
                auto existing = sys.children(root);
                auto same_shape = [&](size_t i) {
                    const auto &tr = svc.triggers[i];
                    const auto loc = root + "\\" + std::to_string(i);
                    std::set<S> names, expected{"action", "guid", "type"};
                    for (const auto &n : sys.values(loc))
                        names.insert(folded(n));
                    if (tr.data_type)
                        for (size_t n = 0; n <= tr.more.size(); n++) {
                            expected.insert("data" + std::to_string(n));
                            expected.insert("datatype" + std::to_string(n));
                        }
                    return sys.has_key(loc) && sys.children(loc).empty() && names == expected;
                };
                bool replaced = !existing.empty() && existing.size() != svc.triggers.size();
                for (size_t i = 0; i < svc.triggers.size() && !existing.empty() && !replaced; i++)
                    replaced = !same_shape(i);
                if (replaced) {
                    // A changed trigger list (PrintConfigurationService 9278, the
                    // Program Compatibility Assistant 9444) replaces the table.
                    need(svc.alias.empty(), "additional existing service triggers");
                    sys.retire_service_triggers(root);
                    existing.clear();
                }
                for (size_t i = 0; i < svc.triggers.size(); i++) {
                    auto loc = root + "\\" + std::to_string(i);
                    auto &tr = svc.triggers[i];
                    if (!svc.alias.empty()) {
                        need(!existing.empty() && sys.read(loc, "Type") == reg_dword(tr.type) &&
                                 sys.read(loc, "Action") == reg_dword(tr.action) &&
                                 sys.read(loc, "GUID") == HiveValue{3, tr.subtype} &&
                                 (!tr.data_type ||
                                  (sys.read(loc, "DataType0") == reg_dword(tr.data_type) &&
                                   sys.read(loc, "Data0") == HiveValue{3, tr.data})) &&
                                 tr.more.empty(),
                             "registered alias service trigger differs from signed predecessor");
                    }
                    sys.set(loc, "Type", reg_dword(tr.type));
                    sys.set(loc, "Action", reg_dword(tr.action));
                    if (tr.data_type) {
                        sys.set(loc, "DataType0", reg_dword(tr.data_type));
                        sys.set(loc, "Data0", {3, tr.data});
                    }
                    for (size_t n = 1; n <= tr.more.size(); n++) {
                        sys.set(loc, "DataType" + std::to_string(n), reg_dword(tr.data_type));
                        sys.set(loc, "Data" + std::to_string(n), {3, tr.more[n - 1]});
                    }
                    sys.set(loc, "GUID", {3, tr.subtype});
                }
            }
            if (svc.reset) {
                Bytes data;
                auto dw = [&](uint32_t v) {
                    for (unsigned i = 0; i < 4; i++)
                        data.push_back(v >> (8 * i));
                };
                // SCM stores whether a reboot message and a command are set.
                dw(*svc.reset);
                dw(!svc.reboot_message.empty());
                dw(!svc.failure_command.empty());
                dw(svc.recovery.size());
                dw(20);
                for (auto [type, delay] : svc.recovery) {
                    dw(type);
                    dw(delay);
                }
                if (svc.inherited_recovery_defaults)
                    need(existed && sys.read(key, "FailureActions") == HiveValue{3, data},
                         "installed no-action recovery policy differs from the signed default");
                else
                    sys.set(key, "FailureActions", {3, std::move(data)});
            }
            if (!svc.descriptor.empty()) {
                auto def = c.file_sddl.find(svc.descriptor);
                need(def != c.file_sddl.end(), "missing service security descriptor definition");
                auto path = key + "\\Security";
                auto old = sys.read(path, "Security");
                if (old)
                    need(old->type == 3, "wrong service security value type");
                S policy = def->second;
                if (svc.verify_legacy_acl) {
                    auto pos = policy.find("((A;");
                    need(pos != S::npos && policy.find("((", pos + 1) == S::npos,
                         "unresolved legacy service ACL");
                    policy.erase(pos, 1);
                }
                // A service without a stored descriptor gets the declared one as
                // any new service does: McmSvc's "((A;;GR;;;IU)" is a single ACE
                // in the image Setup installs (arm64 26300.9457).
                if (svc.verify_legacy_acl && old) {
                    auto sd = service_security_descriptor(policy, old->bytes);
                    if (impl->legacy_acl_updates.contains(c.identity)) {
                        if (!same_file_security(old->bytes, sd))
                            sys.set(path, "Security", {3, std::move(sd)});
                    } else
                        need(same_file_security(old->bytes, sd),
                             "installed service ACL differs from its legacy declaration");
                    continue;
                }
                // SCM, running as LocalSystem, creates a new service's descriptor
                // with owner and group SY and only the declared access lists: a
                // kernel or file system driver (UCPD 8737: O:SYG:SY on an online
                // x64 26100 store; the boot drivers wesp and wespelam 10068 with
                // DISM on x64 26200.8037), and a Win32 service declaring a DACL alone
                // (icssvc in an arm64 26100 image: O:SYG:SY, the DACL, no SACL),
                // as the new PlutonQcService 9818 does. A Win32 service that has no
                // stored descriptor yet (shpamsvc, first given one by 9818) starts
                // from that same default. Never borrow another service's ACL.
                const bool scm_driver = (svc.type == 1 || svc.type == 2) && svc.start <= 3 && !svc.tag;
                if (!old && policy.starts_with("D:") && policy.find("O:") == S::npos &&
                    policy.find("G:") == S::npos &&
                    (scm_driver ? !existed && policy.find("S:") != S::npos : !(svc.type & 3)))
                    policy = "O:SYG:SY" + policy;
                auto sd = service_security_descriptor(policy, old ? std::span<const uint8_t>(old->bytes)
                                                                  : std::span<const uint8_t>{});
                if (!old || old->type != 3 || !same_file_security(old->bytes, sd))
                    sys.set(path, "Security", {3, std::move(sd)});
            }
        }
        for (const auto &g : c.service_groups)
            append_svchost_members(sw, g.group, {g.service}, g.first);
        if (auto moved = impl->service_group_moves.find(c.identity); moved != impl->service_group_moves.end())
            for (const auto &m : moved->second)
                // svchost.exe -k GROUP does not start a service its group does not list.
                need(std::ranges::any_of(c.service_groups,
                                         [&](const auto &g) {
                                             return folded(g.group) == folded(m.to) &&
                                                    folded(g.service) == folded(m.service);
                                         }),
                     ("service " + m.service + " leaves its svchost group without joining " + m.to).c_str());
        // A service leaves the groups that only earlier versions of the component
        // put it in: after KB5143899 on x64 26200.8037 DISM lists SessionEnv,
        // SSDPSRV, upnphost and the vmic* services only in their new groups. All
        // versions in the store count, so an image that kept both gets well.
        if (!c.service_groups.empty())
            for (const auto &g : earlier_service_groups(c, dictionary)) {
                bool declared = false, joined = false;
                for (const auto &now : c.service_groups)
                    if (folded(now.service) == folded(g.service)) {
                        declared = true;
                        joined |= folded(now.group) == folded(g.group);
                    }
                if (declared && !joined)
                    remove_svchost_member(sw, g.group, g.service);
            }
    }
    // Re-key a compiled WCM schema family to this version, recompiling it from
    // wcm_compiled_metadata when asked (an opaque schema's changed declaration,
    // or a change the contract path below does not model). False when the
    // family already carries this version.
    auto rekey_schema = [&](bool recompile) -> bool {
        // The signed configuration equals the registered predecessor's
        // (inherited_xml), so its compiled schema is current. CSI keys the
        // compiled family by version: move it to this version.
        auto &schema = impl->state("SCHEMA").edit;
        const auto &id = c.assembly;
        need(id.type.empty() && id.type_name.empty() && !id.language.empty() && !id.scope.empty(),
             "unsupported WCM assembly identity");
        const S wcm_arch = id.arch == "arm64.x86" ? "x86" : id.arch == "arm64.arm" ? "arm" : id.arch;
        const S pre = "wcm://" + id.name + "?version=",
                post = "&language=" + id.language + "&processorArchitecture=" + wcm_arch +
                       "&publicKeyToken=" + id.token + "&versionScope=" + id.scope + "&scope=allUsers";
        S before, version;
        for (const auto &k : schema.children("")) {
            if (k.size() <= pre.size() + post.size() || !folded(k).starts_with(folded(pre)) ||
                !folded(k).ends_with(folded(post)))
                continue;
            need(before.empty(), "ambiguous registered WCM family");
            before = k;
            version = k.substr(pre.size(), k.size() - pre.size() - post.size());
        }
        need(!before.empty() && version.size() <= 32 &&
                 std::count(version.begin(), version.end(), '.') == 3 &&
                 version.find_first_not_of("0123456789.") == S::npos,
             "no matching compiled WCM predecessor");
        constexpr uint32_t string_type = 0x1000000c;
        const S meta = before + "\\metadata";
        need(schema.read(meta, "@version") == HiveValue{string_type, reg_utf16(version)},
             "inconsistent compiled WCM identity");
        if (version == id.version)
            return false;
        {
            auto prior = impl->previous_winners.find(c.identity);
            need(prior != impl->previous_winners.end() && prior->second == version,
                 "compiled WCM schema does not belong to the verified predecessor");
            // A recompiled schema: the registered compilation must be exactly the
            // model of the predecessor's declaration before the model of the new
            // one replaces it (security definitions and identity values aside).
            std::optional<WcmMetadata> was, now;
            if (recompile) {
                auto old = id;
                old.version = version;
                const auto stem = old.store_name();
                verify_registered_components(impl->state("COMPONENTS").edit,
                                             [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem},
                                             dictionary);
                auto raw = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
                if (raw.size() >= 4 && !memcmp(raw.data(), "DCM\1", 4))
                    raw = decode_manifest(dictionary, raw);
                auto incoming = c.stored_manifest;
                if (incoming.size() >= 4 && !memcmp(incoming.data(), "DCM\1", 4))
                    incoming = decode_manifest(dictionary, incoming);
                was = wcm_compiled_metadata(raw);
                now = wcm_compiled_metadata(incoming);
                need(was && now, "changed WCM schema is outside the compiler model");
                std::map<S, std::map<S, HiveValue>> got;
                std::function<void(const S &, const S &)> walk = [&](const S &path, const S &rel) {
                    if (rel == "securityDefinitions" || rel.starts_with("securityDefinitions\\"))
                        return;
                    auto &values = got[rel];
                    for (const auto &n : schema.values(path)) {
                        if (rel.empty() && (n == "@version" || n == "@language" || n == "@processorArchitecture" ||
                                            n == "@publicKeyToken" || n == "@versionScope"))
                            continue;
                        if (rel == "simpleTypes\\wcm:multiString" && n == "@description")
                            continue; // the engine's own text
                        values[n] = *schema.read(path, n);
                    }
                    for (const auto &k : schema.children(path))
                        walk(path + "\\" + k, rel.empty() ? k : rel + "\\" + k);
                };
                walk(meta, "");
                need(got == was->keys, "registered WCM schema differs from its predecessor's compiled model");
                need(!now->keys.contains("simpleTypes\\wcm:multiString") ||
                         was->keys.contains("simpleTypes\\wcm:multiString"),
                     "a new built-in multiString type needs the engine's description");
                for (const auto &name : now->access)
                    need(now->security.contains(name), "WCM setting names an undefined security definition");
            }
            auto after = before.substr(0, pre.size()) + id.version + before.substr(pre.size() + version.size());
            schema.move_wcm_schema(before, after);
            schema.set(after + "\\metadata", "@version", {string_type, reg_utf16(id.version)});
            if (was) {
                const S m = after + "\\metadata";
                auto full = [&](const S &rel) { return rel.empty() ? m : m + "\\" + rel; };
                std::vector<S> gone;
                for (const auto &[rel, _] : was->keys)
                    if (!now->keys.contains(rel))
                        gone.push_back(rel);
                std::sort(gone.begin(), gone.end(), [](const S &a, const S &b) {
                    return std::count(a.begin(), a.end(), '\\') > std::count(b.begin(), b.end(), '\\');
                });
                for (const auto &rel : gone)
                    schema.retire_schema_key(full(rel));
                for (const auto &[rel, values] : now->keys) { // parents sort before their subkeys
                    const auto path = full(rel);
                    if (!schema.has_key(path))
                        schema.ensure(path);
                    auto prior = was->keys.find(rel);
                    if (prior != was->keys.end())
                        for (const auto &[n, _] : prior->second)
                            if (!values.contains(n))
                                (void)schema.retire_value(path, n, true);
                    for (const auto &[n, v] : values)
                        if (prior == was->keys.end() || !prior->second.contains(n) || prior->second.at(n) != v)
                            schema.set(path, n, v);
                }
                // Compiled security definitions follow their declaration; one a
                // new setting names is added.
                const S defs = m + "\\securityDefinitions";
                for (const auto &[name, sddl] : now->security) {
                    const S key = defs + "\\securityDefinition[@name=\"" + name + "\"]";
                    const HiveValue text{string_type, reg_utf16(sddl)};
                    if (schema.has_key(key)) {
                        if (schema.read(key, "") != text)
                            schema.set(key, "", text);
                    } else if (now->access.contains(name)) {
                        schema.ensure(key);
                        schema.set(key, "", text);
                    }
                }
            }
            need(schema.read(after + "\\metadata", "@version") == HiveValue{string_type, reg_utf16(id.version)} &&
                     !schema.has_key(before),
                 "WCM schema re-key readback failed");
        }
        return true;
    };
    // A WCM schema family new to the image (Gaming-Configuration 7019, Devices-
    // Lights-Configuration 9278, Setup-Unattend 9278 gaining a configuration) is
    // compiled from its declaration: the family key, its metadata as the compiler
    // model gives it, the identity values, and every trustInfo security
    // definition (none without trustInfo). An online x64 26100 store holds
    // exactly this for all three families.
    bool new_wcm = (c.wcm || c.opaque_wcm) && impl->new_wcm_families.contains(c.identity);
    if (!new_wcm && c.wcm) {
        // A component with a structured WCM configuration (not opaque_wcm) has
        // no inherited_xml["configuration"] entry, so verify_bindings may not
        // inspect its predecessor. When no schema family is registered yet,
        // compile it from scratch if it is new or its verified predecessor had
        // no <configuration> (e.g. 23H2 Devices-Lights-WinRT adding Dynamic
        // Lighting).
        auto &schema = impl->state("SCHEMA").edit;
        const auto &id = c.assembly;
        if (id.type.empty() && id.type_name.empty() && !id.language.empty() && !id.scope.empty()) {
            const S wcm_arch = id.arch == "arm64.x86" ? "x86" : id.arch == "arm64.arm" ? "arm" : id.arch;
            const S pre = "wcm://" + id.name + "?version=",
                    post = "&language=" + id.language + "&processorArchitecture=" + wcm_arch +
                           "&publicKeyToken=" + id.token + "&versionScope=" + id.scope + "&scope=allUsers";
            const bool registered = std::ranges::any_of(schema.children(""), [&](const S &k) {
                return k.size() > pre.size() + post.size() && folded(k).starts_with(folded(pre)) &&
                       folded(k).ends_with(folded(post));
            });
            if (!registered) {
                auto prior = impl->previous_winners.find(c.identity);
                if (prior == impl->previous_winners.end())
                    new_wcm = true;
                else {
                    auto old = id;
                    old.version = prior->second;
                    const auto stem = old.store_name();
                    verify_registered_components(impl->state("COMPONENTS").edit,
                                                 [&](const S &p) { return impl->disk.read(p, 256U << 20); },
                                                 {stem}, dictionary);
                    auto raw = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
                    if (raw.size() >= 4 && !memcmp(raw.data(), "DCM\1", 4))
                        raw = decode_manifest(dictionary, raw);
                    if (!manifest_has_configuration(raw))
                        new_wcm = true;
                }
            }
        }
    }
    if (new_wcm) {
        auto &schema = impl->state("SCHEMA").edit;
        const auto &id = c.assembly;
        need(id.type.empty() && id.type_name.empty() && !id.language.empty() && !id.scope.empty(),
             "unsupported WCM assembly identity");
        const S wcm_arch = id.arch == "arm64.x86" ? "x86" : id.arch == "arm64.arm" ? "arm" : id.arch;
        const S pre = "wcm://" + id.name + "?version=",
                post = "&language=" + id.language + "&processorArchitecture=" + wcm_arch +
                       "&publicKeyToken=" + id.token + "&versionScope=" + id.scope + "&scope=allUsers";
        for (const auto &k : schema.children(""))
            need(!(k.size() > pre.size() + post.size() && folded(k).starts_with(folded(pre)) &&
                   folded(k).ends_with(folded(post))),
                 "new WCM schema family is already registered");
        auto incoming = c.stored_manifest;
        if (incoming.size() >= 4 && !memcmp(incoming.data(), "DCM\1", 4))
            incoming = decode_manifest(dictionary, incoming);
        auto model = wcm_compiled_metadata(incoming);
        need(model.has_value(), "new WCM schema is outside the compiler model");
        for (const auto &name : model->access)
            need(model->security.contains(name), "WCM setting names an undefined security definition");
        constexpr uint32_t string_type = 0x1000000c;
        const S family = pre + id.version + post, m = family + "\\metadata";
        schema.ensure(family);
        for (const auto &[rel, values] : model->keys) { // parents sort before their subkeys
            const auto path = rel.empty() ? m : m + "\\" + rel;
            schema.ensure(path);
            for (const auto &[n, v] : values)
                schema.set(path, n, v);
        }
        for (const auto &[n, v] : {std::pair<const char *, S>{"@version", id.version}, {"@language", id.language},
                                   {"@processorArchitecture", wcm_arch}, {"@publicKeyToken", id.token},
                                   {"@versionScope", id.scope}})
            schema.set(m, n, {string_type, reg_utf16(v)});
        for (const auto &[name, sddl] : model->security) {
            const S key = m + "\\securityDefinitions\\securityDefinition[@name=\"" + name + "\"]";
            schema.ensure(key);
            schema.set(key, "", {string_type, reg_utf16(sddl)});
        }
    }
    if (c.wcm) try {
        auto &schema = impl->state("SCHEMA").edit;
        const auto &id = c.assembly;
        need(id.type.empty() && id.type_name.empty() && !id.language.empty() && !id.scope.empty(),
             "unsupported WCM assembly identity");
        const S wcm_arch = id.arch == "arm64.x86" ? "x86" : id.arch == "arm64.arm" ? "arm" : id.arch;
        const S pre = "wcm://" + id.name + "?version=",
                post = "&language=" + id.language + "&processorArchitecture=" + wcm_arch +
                       "&publicKeyToken=" + id.token + "&versionScope=" + id.scope + "&scope=allUsers";
        S before, version;
        for (const auto &k : schema.children("")) {
            if (k.size() <= pre.size() + post.size() || !folded(k).starts_with(folded(pre)) ||
                !folded(k).ends_with(folded(post)))
                continue;
            need(before.empty(), "ambiguous registered WCM family");
            before = k;
            version = k.substr(pre.size(), k.size() - pre.size() - post.size());
        }
        need(!before.empty() && version.size() <= 32 &&
                 std::count(version.begin(), version.end(), '.') == 3 &&
                 version.find_first_not_of("0123456789.") == S::npos,
             "no matching compiled WCM predecessor");
        S meta = before + "\\metadata";
        constexpr uint32_t string_type = 0x1000000c;
        auto value = [&](const S &key, const S &name, const S &expected) {
            return schema.read(key, name) == HiveValue{string_type, reg_utf16(expected)};
        };
        need(value(meta, "@version", version) && value(meta, "@_targetNamespace", c.wcm->name_space) &&
                 value(meta, "@publicKeyToken", id.token) && value(meta, "@language", id.language) &&
                 value(meta, "@processorArchitecture", wcm_arch),
             "inconsistent compiled WCM identity");
        std::optional<WcmContract> contract;
        bool recompiled_flat = false;
        std::set<S> added;
        auto elements_list = [](const WcmContract &def) {
            Bytes list;
            for (const auto &b : def.bindings) {
                auto text = reg_utf16(b.name);
                list.insert(list.end(), text.begin(), text.end());
            }
            list.resize(list.size() + 2);
            return HiveValue{0x1000800c, std::move(list)};
        };
        auto string_fields = [&](const WcmBinding &b, const S &def) {
            const uint32_t str = 0x1000000c;
            return std::map<S, HiveValue>{{"@xsd:type", {str, reg_utf16(b.xsd_type)}},
                                          {"@_type", {0x10000005, {12, 0, 0, 0}}},
                                          {"@default", {str, reg_utf16(def)}},
                                          {"@legacyType", {str, reg_utf16(b.legacy_type)}},
                                          {"@handler", {str, reg_utf16(b.handler)}},
                                          {"@scope", {str, reg_utf16(b.scope)}},
                                          {"@subScope", {str, reg_utf16(b.sub_scope)}}};
        };
        std::map<S, Bytes> sibling_security;
        if (version != id.version) {
            auto old = id;
            old.version = version;
            auto stem = old.store_name();
            verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); },
                                         {stem}, dictionary);
            auto raw = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
            if (raw.size() >= 4 && !memcmp(raw.data(), "DCM\1", 4))
                raw = decode_manifest(dictionary, raw);
            contract = installed_wcm_contract(raw);
            need(contract.has_value(), "unsupported registered WCM predecessor");
            // A changed flat schema is compiled from its declaration: the same
            // model that every unchanged flat schema is verified against
            // (commandprompt 9278 adds HKLMLockBatchFilesWhenInUse).
            if ((!c.wcm->flat_settings.empty() || !contract->flat_settings.empty()) &&
                !(contract->digest == c.wcm->digest && contract->flat_settings == c.wcm->flat_settings &&
                  contract->integer_enumerations == c.wcm->integer_enumerations)) {
                need(!c.wcm->flat_settings.empty() && !contract->flat_settings.empty() &&
                         contract->integer_enumerations == c.wcm->integer_enumerations &&
                         std::ranges::all_of(contract->flat_settings,
                                             [&](const auto &e) { return c.wcm->flat_settings.contains(e.first); }),
                     "a flat WCM registry schema changed and requires compilation");
                recompiled_flat = true;
            }
            if (!recompiled_flat && contract->structural_digest != c.wcm->structural_digest) {
                auto incoming = c.stored_manifest;
                if (incoming.size() >= 4 && !memcmp(incoming.data(), "DCM\1", 4))
                    incoming = decode_manifest(dictionary, incoming);
                added = added_wcm_strings(incoming, id, *contract);
                auto children = schema.children(meta + "\\elements");
                std::set<S> present;
                for (const auto &name : children)
                    present.insert(folded(name));
                std::set<S> declared;
                for (const auto &b : contract->bindings)
                    declared.insert(folded(b.name));
                need(present == declared &&
                         schema.read(meta, "@_elementsList") == elements_list(*contract),
                     "registered WCM element inventory differs from signed predecessor");
            }
        }
        if (c.wcm->bindings.empty())
            need(schema.has_key(meta + "\\elements") && schema.children(meta + "\\elements").empty(),
                 "an empty WCM declaration has registered elements");
        if (!c.wcm->integer_enumerations.empty()) {
            const auto &enums = c.wcm->integer_enumerations;
            auto types = meta + "\\simpleTypes";
            need(enums.size() == 1 && schema.children(types).size() == 1,
                 "unexpected compiled WCM integer types");
            auto &[name, members] = *enums.begin();
            auto list = reg_utf16(name);
            list.resize(list.size() + 2);
            auto type = types + "\\" + name, restriction = type + "\\restriction",
                 rows = restriction + "\\enumeration";
            need(schema.read(meta, "@_simpleTypesList") == HiveValue{0x1000800c, list} &&
                     schema.values(type).size() == 3 && schema.children(type).size() == 1 &&
                     schema.read(type, "@_type") == HiveValue{0x10000005, reg_dword(0x2006).bytes} &&
                     schema.read(type, "@_hint") == HiveValue{0x10000006, reg_dword(2).bytes} &&
                     value(type, "@xsd:type", "xsd:integer") && schema.values(restriction).empty() &&
                     schema.children(restriction).size() == 1 && schema.children(rows).empty() &&
                     schema.values(rows).size() == 1 && schema.read(rows, "") == members,
                 "compiled WCM integer enumeration differs from signed declaration");
        }
        if (!c.wcm->flat_settings.empty()) {
            auto els = meta + "\\elements";
            // Recompiled: the registered schema must still be the predecessor's.
            const auto &installed = recompiled_flat ? *contract : *c.wcm;
            need(schema.children(els).size() == installed.flat_settings.size() &&
                     schema.read(meta, "@_elementsList") == elements_list(installed),
                 "flat WCM element list differs");
            for (const auto &[name, fields] : installed.flat_settings) {
                auto path = els + "\\" + name;
                need(schema.has_key(path) && schema.children(path).empty() &&
                         schema.values(path).size() == fields.size(),
                     "flat WCM field inventory differs");
                for (const auto &[key, expected] : fields) {
                    if (schema.read(path, key) != expected)
                        throw std::runtime_error("flat WCM value differs: " + name + "/" + key);
                    if (key == "@accessControl")
                        need(c.file_sddl.contains(reg_text({1, expected.bytes})),
                             "unresolved flat WCM access control");
                }
            }
        }
        for (const auto &b : c.wcm->bindings) {
            auto path = meta + "\\elements\\" + b.name;
            // A recompiled element's new fields are written after the rename.
            if (recompiled_flat && c.wcm->flat_settings.contains(b.name) &&
                (!contract->flat_settings.contains(b.name) ||
                 contract->flat_settings.at(b.name) != c.wcm->flat_settings.at(b.name)))
                continue;
            if (added.contains(b.name)) {
                need(!schema.has_key(path), "new WCM string already has an unrelated registration");
                const auto &def = c.wcm->plain_strings.at(b.name);
                need(!def.empty(), "new WCM string is not a literal");
                // The previous compiled schema must contain the same binding
                // shape and handler. Verify each field before reusing the
                // sibling's security, independently of allocated hive cells.
                auto sibling = std::find_if(
                    contract->bindings.begin(), contract->bindings.end(), [&](const auto &v) {
                        return contract->plain_strings.contains(v.name) && v.handler == b.handler;
                    });
                need(sibling != contract->bindings.end(), "no compiled prototype for WCM string");
                auto from = meta + "\\elements\\" + sibling->name;
                auto fields = string_fields(*sibling, contract->plain_strings.at(sibling->name));
                need(schema.children(from).empty() && schema.values(from).size() == fields.size(),
                     "unexpected WCM string metadata");
                for (const auto &[field, value] : fields)
                    need(schema.read(from, field) == value, "WCM string prototype differs");
                sibling_security.emplace(b.name, schema.security(from));
                continue;
            }
            for (const auto &[field, expected] :
                 std::initializer_list<std::pair<std::string_view, const S &>>{
                     {"@handler", b.handler},
                     {"@scope", b.scope},
                     {"@xsd:type", b.xsd_type},
                     {"@legacyName", b.legacy_name},
                     {"@legacyType", b.legacy_type},
                     {"@subScope", b.sub_scope},
                     {"@passes", b.passes}}) {
                auto registered = schema.read(path, S(field));
                // A present, empty legacyName binds the unnamed registry
                // value; omitting it instead uses the WCM element's name.
                bool present = !expected.empty() || (field == "@legacyName" && b.legacy_name_present);
                if (present ? registered != HiveValue{string_type, reg_utf16(expected)}
                            : registered.has_value())
                    throw std::runtime_error("compiled WCM binding differs: " + id.name + "/" + b.name +
                                             "/" + S(field));
            }
            if (auto i = c.wcm->binary_defaults.find(b.name); i != c.wcm->binary_defaults.end()) {
                const auto &[descriptor, bytes] = i->second;
                need(c.file_sddl.contains(descriptor) && value(path, "@accessControl", descriptor) &&
                         schema.read(path, "@_type") == HiveValue{0x10000005, {1, 0x81, 0, 0}} &&
                         schema.read(path, "@default") == HiveValue{0x10008101, bytes},
                     "compiled WCM binary default or policy descriptor differs");
            }
            if (b.visible_machine_setting) {
                auto type = reg_dword(b.xsd_type == "wcm:multiString" ? 0xa00c
                                      : b.xsd_type == "xsd:boolean"   ? 11
                                      : b.xsd_type == "xsd:string"    ? 12
                                                                      : 5);
                type.type = 0x10000005;
                need(schema.read(path, "@_type") == type &&
                         schema.read(path, "@visible") ==
                             HiveValue{0x1000000b, {static_cast<uint8_t>(b.setting_visible)}} &&
                         schema.read(path, "@dataOnly") == HiveValue{0x1000000b, {1}} &&
                         (b.data_default.has_value() || !schema.read(path, "@default")),
                     "compiled machine setting type, visibility or default differs");
                const auto &prior = contract ? contract->deprecations : c.wcm->deprecations;
                auto it = prior.find(b.name);
                need(it == prior.end() ? !schema.read(path, "@deprecated")
                                       : value(path, "@deprecated", it->second),
                     "compiled WCM deprecation differs from its registered manifest");
            }
            if (b.hidden_user_tree)
                need(schema.read(path, "@visible") == HiveValue{0x1000000b, {0}} &&
                         schema.read(path, "@_type") == HiveValue{0x10000005, {12, 0, 0, 0}} &&
                         !schema.read(path, "@dataOnly") && !schema.read(path, "@default"),
                     "compiled per-user tree differs from its signed definition");
            if (b.string_default)
                need(schema.read(path, "@dataOnly") == HiveValue{0x1000000b, {1}} &&
                         value(path, "@default", *b.string_default),
                     "compiled WCM string default differs");
            if (b.data_default) {
                auto encoded = reg_dword(*b.data_default);
                encoded.type = 0x10000005;
                need(schema.read(path, "@dataOnly") == HiveValue{0x1000000b, {1}} &&
                         schema.read(path, "@default") == encoded,
                     "compiled WCM data-only default differs");
            }
        }
        if (version != id.version) {
            std::map<std::pair<S, S>, S> revised;
            if (contract->digest != c.wcm->digest && !recompiled_flat) {
                auto compare = [&](const S &field, const auto &prior, const auto &next) {
                    need(prior.size() == next.size(), "changed WCM literal field set needs compilation");
                    for (const auto &[name, literal] : next) {
                        auto it = prior.find(name);
                        need(it != prior.end(), "missing predecessor WCM literal");
                        if (it->second == literal)
                            continue;
                        need(value(meta + "\\elements\\" + name, field, it->second),
                             "compiled WCM text differs from predecessor");
                        revised.emplace(std::make_pair(name, field), literal);
                    }
                };
                compare("@description", contract->descriptions, c.wcm->descriptions);
                compare("@displayName", contract->display_names, c.wcm->display_names);
                // Deprecating a setting changes its schema annotation only;
                // the configured machine value remains intact.
                for (const auto &[name, _] : contract->deprecations)
                    need(c.wcm->deprecations.contains(name), "removed WCM deprecation");
                for (const auto &[name, reason] : c.wcm->deprecations) {
                    auto old = contract->deprecations.find(name);
                    if (old == contract->deprecations.end() || old->second != reason)
                        revised[{name, "@deprecated"}] = reason;
                }
                need(!revised.empty() || !added.empty(), "unexplained WCM compiler input change");
            }
            auto after =
                before.substr(0, pre.size()) + id.version + before.substr(pre.size() + version.size());
            std::optional<S> builtin;
            if (std::any_of(c.wcm->bindings.begin(), c.wcm->bindings.end(),
                            [](const auto &b) { return b.xsd_type == "wcm:multiString"; })) {
                auto &inventory = impl->state("COMPONENTS").edit;
                auto version =
                    ascii_sz(inventory.read("ServicingStackVersions", "LastWCPVersionToAccessStore"));
                version = version.substr(0, version.find(' '));
                need(version.size() <= 32 && version.find_first_not_of("0123456789.") == S::npos,
                     "invalid WCM engine version");
                const S branch =
                    "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Version";
                const auto location =
                    folded(ascii_sz(impl->state("SOFTWARE").edit.read(branch, version)));
                const S prefix = "%systemroot%\\winsxs\\";
                need(location.starts_with(prefix), "invalid registered WCM engine path");
                auto native = location.substr(prefix.size());
                need(native.starts_with("arm64_microsoft-windows-servicingstack_31bf3856ad364e35_" +
                                        version + "_none_") &&
                         native.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.-_") == S::npos,
                     "wrong WCM engine identity");
                verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &k) { return impl->disk.read(k, 256U << 20); },
                                             {native}, dictionary);
                auto man =
                    impl->disk.read("/Windows/WinSxS/Manifests/" + native + ".manifest", 32U << 20);
                if (man.size() >= 4 && !memcmp(man.data(), "DCM\1", 4))
                    man = decode_manifest(dictionary, man);
                builtin = wcm_multistring_description(
                    man, impl->disk.read("/Windows/WinSxS/" + native + "/WcmTypes.xsd", 2U << 20));
                auto key = meta + "\\simpleTypes\\wcm:multiString";
                need(value(key, "@xsd:type", "xsd:string") &&
                         schema.read(key, "@_type") == HiveValue{0x10000005, {0x0c, 0xa0, 0, 0}},
                     "incompatible compiled WCM multiString");
            }
            schema.move_wcm_schema(before, after);
            schema.set(after + "\\metadata", "@version", {string_type, reg_utf16(id.version)});
            if (recompiled_flat) {
                // New elements take the security their compiled siblings share;
                // changed ones are rewritten field by field.
                const auto els = after + "\\metadata\\elements";
                std::optional<Bytes> shared;
                for (const auto &[name, _] : contract->flat_settings) {
                    auto sd = schema.security(els + "\\" + name);
                    need(!shared || *shared == sd, "compiled WCM elements differ in security");
                    shared = sd;
                }
                need(shared.has_value(), "no compiled WCM element to take security from");
                for (const auto &[name, fields] : c.wcm->flat_settings) {
                    const auto path = els + "\\" + name;
                    auto old = contract->flat_settings.find(name);
                    if (old != contract->flat_settings.end() && old->second == fields)
                        continue;
                    if (old == contract->flat_settings.end()) {
                        need(!schema.has_key(path), "new WCM element already registered");
                        // Its access control must name a definition the schema already holds.
                        if (auto ac = fields.find("@accessControl"); ac != fields.end())
                            need(schema.has_key(after + "\\metadata\\securityDefinitions\\securityDefinition[@name=\"" +
                                                reg_text({1, ac->second.bytes}) + "\"]"),
                                 "new WCM element needs a new security definition");
                        schema.ensure(path);
                        schema.set_security(path, *shared);
                    } else
                        for (const auto &[key, _] : old->second)
                            if (!fields.contains(key))
                                (void)schema.retire_value(path, key, true);
                    for (const auto &[key, value] : fields)
                        schema.set(path, key, value);
                }
                schema.set(after + "\\metadata", "@_elementsList", elements_list(*c.wcm));
            }
            if (!added.empty()) {
                for (const auto &b : c.wcm->bindings)
                    if (added.contains(b.name)) {
                        auto path = after + "\\metadata\\elements\\" + b.name;
                        schema.ensure(path);
                        schema.set_security(path, sibling_security.at(b.name));
                        for (const auto &[key, value] :
                             string_fields(b, c.wcm->plain_strings.at(b.name)))
                            schema.set(path, key, value);
                    }
                schema.set(after + "\\metadata", "@_elementsList", elements_list(*c.wcm));
            }
            for (const auto &[key, literal] : revised) {
                auto path = after + "\\metadata\\elements\\" + key.first;
                schema.set(path, key.second, {string_type, reg_utf16(literal)});
                need(value(path, key.second, literal), "WCM text readback failed");
            }
            if (builtin)
                schema.set(after + "\\metadata\\simpleTypes\\wcm:multiString", "@description",
                           {string_type, reg_utf16(*builtin)});
        }
    } catch (const std::runtime_error &) {
        // A change the contract model does not cover (NTFS 9444, SMB server,
        // time zones) is recompiled from the full model, before anything was
        // written; the registered schema must still be its predecessor's model.
        if (!rekey_schema(true))
            throw;
    }
    if (c.opaque_wcm)
        rekey_schema(impl->recompiled_wcm.contains(c.identity));
    if (c.registry.empty())
        return;
    const bool included_media = c.assembly.arch == "arm64" && c.driver_inf == "ks.inf";
    const S driver_configs =
                "driverdatabase\\driverpackages\\" + c.driver_repository + "\\configurations",
            inf_registration = "driverdatabase\\driverinffiles\\" + c.driver_inf;
    if (included_media)
        prepare_included_media(c, dictionary);
    const bool retained_configuration = included_media || prepare_media_consumer(c, dictionary);
    const S driver_db = impl->driver_hive(c.driver_inf);
    const S descriptor_root = "driverdatabase\\driverpackages\\" + c.driver_repository + "\\descriptors",
            strings_key = "driverdatabase\\driverpackages\\" + c.driver_repository + "\\strings";
    const auto model_it = impl->selected_driver_models.find(c.identity);
    const auto *model = model_it == impl->selected_driver_models.end() ? nullptr : &model_it->second;
    // An updated inbox driver package keeps the models and strings of the
    // package it replaces, not every model its manifest declares (monitor.inf:
    // 2 of 1657 configurations in the base and the reference; the same for
    // wnetvsc, bth and wdmaudio).
    struct CarriedSelection {
        S package;
        std::set<S> configurations, strings, descriptors; // kept hardware ids (folded)
        std::set<S> absent; // full subkey names the replaced package does not have
        // A device uses the INF: DriverInfFiles names its configurations and
        // the package has their strings. DISM keeps it that way over an update
        // (LCU 10253: 84 inbox INFs updated, 72 without the value stay without).
        bool enabled = false;
        bool keeps(const S &hw) const {
            if (descriptors.contains(hw))
                return true;
            auto it = descriptors.lower_bound(hw + "\\");
            return it != descriptors.end() && it->starts_with(hw + "\\");
        }
    };
    std::optional<CarriedSelection> carried;
    if (!c.driver_inf.empty() && !c.driver_repository.empty() && !retained_configuration &&
        (c.assembly.arch == "arm64" || c.assembly.arch == "amd64" || c.assembly.arch == "x86" ||
         c.assembly.arch == "arm")) {
        auto &drv = impl->state(driver_db).edit;
        const S inf_key = "DriverDatabase\\DriverInfFiles\\" + c.driver_inf,
                prefix = c.driver_inf + "_" + c.assembly.arch + "_";
        S old;
        auto consider = [&](const S &name) {
            auto f = folded(name);
            if (f.starts_with(prefix) && f != c.driver_repository && old.empty())
                old = f;
        };
        if (auto active = drv.read(inf_key, "Active"); active && (active->type == 1 || active->type == 2))
            consider(ascii_sz(active));
        if (auto list = drv.read(inf_key, ""); list && list->type == 7)
            for (const auto &item : registry_multi_items(*list))
                consider(reg_text({1, item}));
        const S old_key = "DriverDatabase\\DriverPackages\\" + old;
        if (!old.empty() && drv.has_key(old_key)) {
            carried = CarriedSelection{"driverdatabase\\driverpackages\\" + c.driver_repository, {}, {}};
            if (drv.has_key(old_key + "\\Configurations"))
                for (const auto &name : drv.children(old_key + "\\Configurations"))
                    carried->configurations.insert(folded(name));
            if (drv.has_key(old_key + "\\Strings"))
                for (const auto &name : drv.values(old_key + "\\Strings"))
                    carried->strings.insert(folded(name));
            if (carried->configurations.empty())
                carried->absent.insert(carried->package + "\\configurations");
            if (!drv.has_key(old_key + "\\Descriptors") || drv.children(old_key + "\\Descriptors").empty())
                carried->absent.insert(carried->package + "\\descriptors");
            if (carried->strings.empty())
                carried->absent.insert(carried->package + "\\strings");
            carried->enabled = !carried->strings.empty() && drv.read(inf_key, "Configurations").has_value();
            // An earlier version of this program added the value (modemcsa.inf).
            if (!carried->enabled)
                drv.retire_value(inf_key, "Configurations", true);
            // Hardware ids whose descriptor selects a kept model; DeviceIds
            // entries of this INF follow them.
            const S desc = carried->package + "\\descriptors\\";
            for (const auto &a : c.registry) {
                if (folded(a.name).find("\\driverdatabase\\") == S::npos)
                    continue;
                auto t = machine_key_view(a.name, impl->control, c.assembly.arch);
                if (t.hive == "DRIVERS")
                    t.hive = driver_db;
                auto key = folded(t.key);
                if (t.hive != driver_db || !key.starts_with(desc))
                    continue;
                for (const auto &v : a.entries)
                    if (folded(v.name) == "configuration" && carried->configurations.contains(folded(v.value)))
                        carried->descriptors.insert(key.substr(desc.size()));
            }
        }
    }
    // How the INF installs each service it names (AddService flags). SetupAPI
    // changes an existing service only through an associated install
    // (SPSVCINST_ASSOCSERVICE 0x2, which also makes the INF one of its Owners)
    // and keeps the values its NOCLOBBER flags (0x8..0x100) name: wpdmtp.inf
    // adds WinUsb with 0x1f8 and hidbthle.inf mshidumdf with 0x1fa, and the
    // base and the reference keep winusb.inf's and mshidumdf.sys's values.
    // An associated install without NOCLOBBER replaces the service's values
    // and clears an undeclared Description and Group (tsusbhub.inf, 0x2: the
    // reference has no Description; mshidkmdf.inf neither, nor a Group). The
    // new INF is not read before its registry; the installed predecessor's
    // INF gives the flags.
    struct InfService {
        bool assoc = false;
        uint32_t noclobber = 0;
    };
    std::optional<std::map<S, InfService>> inf_services;
    S inf_services_source = "no driver repository";
    if (!c.driver_inf.empty() && !c.driver_repository.empty()) {
        auto &drv = impl->state(driver_db).edit;
        auto active = drv.read("DriverDatabase\\DriverInfFiles\\" + c.driver_inf, "Active");
        const S repo = active && (active->type == 1 || active->type == 2) ? folded(ascii_sz(*active)) : S{};
        const S folder = "/Windows/System32/DriverStore/FileRepository/" + repo;
        inf_services_source = driver_db + " active '" + repo + "', new '" + c.driver_repository + "'";
        // The store already names the new package as Active when the
        // repository is staged first (input.inf, pci.inf, hidbthle.inf in the
        // 26200 rollup); the installed copy in \Windows\INF is still the
        // predecessor's, since files are projected after the registry.
        std::vector<uint8_t> bytes;
        if (!repo.empty() && repo != c.driver_repository && repo.starts_with(c.driver_inf + "_") &&
            repo.find_first_of("/\\:") == S::npos && impl->disk.has_directory(folder))
            bytes = impl->disk.read(folder + "/" + c.driver_inf, 16U << 20);
        else
            try {
                bytes = impl->disk.read("/Windows/INF/" + c.driver_inf, 16U << 20);
                inf_services_source += ", \\Windows\\INF copy";
            } catch (const std::runtime_error &) {
                bytes.clear();
            }
        if (!bytes.empty()) {
            const Inf inf(bytes);
            std::map<S, std::vector<uint32_t>> lines;
            for (const auto &section : inf.section_names())
                for (const auto &line : *inf.section(section)) {
                    if (!line.has_key || folded(line.key) != "addservice" || line.fields.empty() ||
                        line.fields[0].empty())
                        continue;
                    S text = line.fields.size() > 1 ? line.fields[1] : S{};
                    // SetupAPI's own name, when [Strings] does not define it.
                    if (folded(text) == "%spsvcinst_assocservice%" && !inf.has_string("SPSVCINST_ASSOCSERVICE"))
                        text = "2";
                    else
                        text = inf.expand(text);
                    uint32_t flags = 0;
                    if (!text.empty()) {
                        size_t used = 0;
                        unsigned long n = std::stoul(text, &used, 0);
                        if (used != text.size() || n > 0xffffffffUL)
                            throw std::runtime_error("invalid AddService flags in " + c.driver_inf + ": " + text);
                        flags = uint32_t(n);
                    }
                    // The name may be a [Strings] key (netwmbclass.inf: %ServiceName%).
                    lines[folded(inf.expand(line.fields[0]))].push_back(flags);
                }
            inf_services.emplace();
            for (const auto &[name, all] : lines) {
                // The associated install defines the service; NOCLOBBER holds
                // only where every such install asks for it.
                InfService s;
                s.assoc = std::any_of(all.begin(), all.end(), [](uint32_t f) { return f & 2; });
                s.noclobber = 0x1f8;
                for (auto f : all)
                    if (!s.assoc || (f & 2))
                        s.noclobber &= f;
                (*inf_services)[name] = s;
            }
        }
    }
    // The service a driver manifest key configures (ControlSetNNN\Services\NAME), or "".
    auto driver_service = [&](const S &hive, const S &key) -> S {
        if (c.driver_inf.empty() || hive != "SYSTEM")
            return {};
        auto k = folded(key);
        auto at = k.find("\\services\\");
        if (!k.starts_with("controlset") || at == S::npos || k.find('\\') != at)
            return {};
        auto name = k.substr(at + 10);
        return name.empty() || name.find('\\') != S::npos ? S{} : name;
    };
    // A service value that names the INF ("@AcpiDev.inf,%...%;text") and an
    // Owners entry keep the spelling the machine already has for this INF
    // (@acpidev.inf, @ChargeArbitration.inf in the base; 291 such values in
    // the reference, none respelled), and a new one is lowercase (174 in the
    // reference: @acpiaudiocompositor.inf where the manifest has
    // @AcpiAudioCompositor.inf).
    auto inf_spelling = [&](const std::optional<HiveValue> &installed) -> S {
        if (installed && (installed->type == 1 || installed->type == 2)) {
            auto text = reg_text(*installed);
            if (text.size() > c.driver_inf.size() + 1 && text[0] == '@' &&
                text[c.driver_inf.size() + 1] == ',' && folded(text.substr(1, c.driver_inf.size())) == c.driver_inf)
                return text.substr(1, c.driver_inf.size());
        }
        if (installed && installed->type == 7)
            for (const auto &item : registry_multi_items(*installed)) {
                auto owner = reg_text({1, item});
                if (folded(owner) == c.driver_inf)
                    return owner;
            }
        return c.driver_inf;
    };
    auto installed_inf_name = [&](HiveValue value, const S &spelling) {
        if (value.type != 1 && value.type != 2)
            return value;
        auto text = reg_text(value);
        const S prefix = "@" + c.driver_inf + ",";
        if (text.size() <= prefix.size() || folded(text.substr(0, prefix.size())) != prefix)
            return value;
        const S spelled = "@" + spelling + ",";
        if (text.substr(0, prefix.size()) == spelled)
            return value;
        return HiveValue{value.type, reg_utf16(spelled + text.substr(prefix.size()))};
    };
    // A driver package declares some of its registry as PnP resources: a
    // Setup\PnpResources owner key naming its INF next to the live value. PnP
    // writes such a value when it installs a device with the INF. If no device
    // owns the value yet (no owner list), an offline update writes neither the
    // value nor its owner list and drops the predecessor's live value
    // (kscaptur.inf: MediaCategories and CLSID instances in the reference).
    std::set<S> unowned_owner_keys;           // folded manifest key names
    std::set<std::pair<S, S>> unowned_values; // folded live manifest key, folded value name
    if (!c.driver_inf.empty()) {
        constexpr std::string_view resources =
            "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\setup\\pnpresources\\registry\\";
        auto &sw = impl->state("SOFTWARE").edit;
        auto plan = impl->included_media_claims.find(c.identity);
        for (const auto &a : c.registry) {
            auto k = folded(a.name);
            // PnpLockdownFiles: PnP adds a file's owner list when it installs a
            // device with the INF; the reference has no new lockdown entries.
            constexpr std::string_view lockdown =
                "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\setup\\pnplockdownfiles\\";
            if (k.starts_with(lockdown)) {
                auto owner = machine_key_view(a.name, impl->control, c.assembly.arch);
                auto names = std::find_if(a.entries.begin(), a.entries.end(),
                                          [](const auto &v) { return folded(v.name) == "owners"; });
                if (names == a.entries.end())
                    continue;
                auto claim = registry_multi_items(driver_registry_data(*names, {}));
                if (claim.size() == 1 && folded(reg_text({1, claim[0]})) == c.driver_inf &&
                    owner.hive == "SOFTWARE" && !sw.read(owner.key, "Owners"))
                    unowned_owner_keys.insert(k);
                continue;
            }
            if (!k.starts_with(resources) || a.entries.size() != 1 || folded(a.entries[0].name) != "owners")
                continue;
            auto items = registry_multi_items(driver_registry_data(a.entries[0], {}));
            if (items.size() != 1 || folded(reg_text({1, items[0]})) != c.driver_inf)
                continue;
            auto owner = machine_key_view(a.name, impl->control, c.assembly.arch);
            if (owner.hive != "SOFTWARE" || sw.read(owner.key, "Owners") ||
                (plan != impl->included_media_claims.end() && plan->second.contains(folded(owner.key))))
                continue;
            auto rel = k.substr(resources.size());
            auto pos = rel.rfind('\\');
            if (pos == S::npos)
                continue;
            S live = rel.substr(0, pos), value = rel.substr(pos + 1);
            if (live.starts_with("hklm\\"))
                live = "hkey_local_machine\\" + live.substr(5);
            else if (live.starts_with("hkcr\\"))
                live = "hkey_classes_root\\" + live.substr(5);
            else
                continue;
            if (value == " ")
                value.clear();
            unowned_owner_keys.insert(k);
            unowned_values.emplace(live, value);
        }
    }
    // CSI uninstalls the predecessor's registry when a component is upgraded:
    // a key the old manifest declared and the new one does not is removed
    // (FeatureConfiguration-External moved 69 feature overrides from priority
    // 15 to 0; nettrace-scenario-vpn and -tcpip dropped NetDiagFx providers;
    // the reference has none of those keys). A key can move to another
    // component instead (coreos: removing such keys broke Select\Current in
    // run 52), so a key stays while any other component family in the store,
    // or one applied in this session, declares it. Only a leaf key whose values
    // all come from the old declaration is removed. The family index needs a
    // hive cache; the SSU path (no dictionary) never removes anything.
    DeclaredKeysIndex *declared = nullptr;
    if (auto *cache = impl->disk.hive_cache(); cache && !dictionary.empty()) {
        if (!cache->declared_index) {
            cache->declared_index = std::make_shared<DeclaredKeysIndex>();
            index_declared_keys(impl->disk, dictionary, *cache->declared_index);
        }
        declared = cache->declared_index.get();
        const auto family = store_family(c.identity);
        for (const auto &a : c.registry)
            if (auto key = folded(a.name); key.starts_with("hkey_local_machine\\"))
                declared->add(key, family);
    }
    if (declared && c.driver_inf.empty())
        if (auto prev = impl->previous_winners.find(c.identity);
            prev != impl->previous_winners.end() && prev->second != c.assembly.version) {
            CsiIdentity prior = c.assembly;
            prior.version = prev->second;
            const auto &inventory = impl->state("COMPONENTS").edit;
            S stem;
            for (const S scope : {prior.scope, S("nonSxS"), S()}) {
                auto probe = prior;
                probe.scope = scope;
                if (inventory.has_key("DerivedData\\Components\\" + probe.store_name())) {
                    stem = probe.store_name();
                    break;
                }
            }
            std::set<S> current;
            for (const auto &a : c.registry)
                current.insert(folded(a.name));
            for (const auto &a : c.profile_actions)
                current.insert(folded(a.name));
            const auto own = store_family(stem);
            auto dropped = [&](const S &key) {
                if (current.contains(key) || !key.starts_with("hkey_local_machine\\") ||
                    key.find("$(") != S::npos || key.find("\\setup\\pnpresources\\") != S::npos ||
                    // Retired by the inbox application successor check.
                    key.find("\\appx\\appxalluserstore\\inboxapplications\\") != S::npos)
                    return false;
                return !declared->has_other_family(key, own);
            };
            // The store index lists the predecessor's keys; decode it only
            // when one of them was dropped (for its value names).
            auto listed = stem.empty() ? std::vector<S>{} : declared->load_manifest_keys(folded(stem));
            if (!listed.empty() && std::any_of(listed.begin(), listed.end(), dropped)) {
                auto old_manifest = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
                if (old_manifest.size() >= 4 && !memcmp(old_manifest.data(), "DCM\1", 4))
                    old_manifest = decode_manifest(dictionary, old_manifest);
                for (const auto &[key, declared_names] : manifest_registry(old_manifest)) {
                    if (!dropped(key))
                        continue;
                    if (key.starts_with("hkey_local_machine\\system\\currentcontrolset"))
                        impl->select_control();
                    const auto names = impl->value_names(declared_names, c.assembly.arch);
                    auto t = machine_key_view(key, impl->control, c.assembly.arch);
                    auto &e = impl->state(t.hive).edit;
                    if (!e.has_key(t.key) || !e.children(t.key).empty())
                        continue;
                    auto present = e.values(t.key);
                    if (present.empty() || !std::all_of(present.begin(), present.end(), [&](const S &n) {
                            return names.contains(folded(n));
                        }))
                        continue;
                    for (const auto &n : present)
                        e.retire_value(t.key, n);
                }
            }
        }
    const auto foreign = foreign_driver_keys(c, dictionary);
    need(c.assembly.arch == "arm64" || c.assembly.arch == "amd64" || c.assembly.arch == "x86" ||
             c.assembly.arch == "arm64.x86" || c.assembly.arch == "arm64.arm" || c.assembly.arch == "arm" ||
             c.assembly.arch == "wow64" || c.assembly.arch == "neutral" || c.assembly.arch == "msil",
         "registry view needs WOW64 redirection");
    // Values this version no longer declares in a kept key go. A key another
    // family also declares keeps them: CSI removes a value only with its last
    // owner (win32k-settings 7309 drops remote_app_windowing_apis' values,
    // which another family declares).
    // The key itself stays declared.
    if (auto retired = impl->retired_registry_values.find(c.identity); retired != impl->retired_registry_values.end()) {
        const auto own = store_family(c.identity);
        for (const auto &[key, names] : retired->second) {
            if (declared && declared->has_other_family(key, own))
                continue; // another owner may declare the values (LimitedAccessFeatures)
            if (key.starts_with("hkey_local_machine\\system\\currentcontrolset"))
                impl->select_control();
            auto t = machine_key_view(key, impl->control, c.assembly.arch);
            auto &e = impl->state(t.hive).edit;
            for (const auto &n : names)
                e.retire_value(t.key, impl->value_name(n, c.assembly.arch), true);
        }
    }
    // The registered predecessor's manifest (decoded once), for values whose
    // declaration did not change: CSI applies the declaration's changes, and a
    // value declared exactly as before keeps the machine's data
    // (reg-folder-settings 9278 and its predecessor both declare an empty
    // Autorecover MOFs list; the DISM reference keeps the MOFs registered since).
    // Any type outside driver packages: SKU-Enterprise-Default 26100.1591 -> 7705 rewrites ProductPolicy
    // (its blob changed) but Microsoft's Pro 26200.8037 media keep Pro's
    // OSProductPfn and OSProductContentId, which both versions declare as
    // Enterprise's.
    // Parse the registered predecessor's manifest ONCE into a flat hash map
    // (avoiding re-parsing multi-MB manifests like OneCoreUapCommonProxyStub or
    // shell32 thousands of times and fragmenting the heap).
    std::optional<std::unordered_map<S, std::optional<RegistryEntry>>> predecessor_values;
    bool predecessor_read = false;
    auto lookup_predecessor_value = [&](const S &key, const S &name) -> std::optional<RegistryEntry> {
        if (!predecessor_read) {
            predecessor_read = true;
            auto prior = impl->previous_winners.find(c.identity);
            // The same version, listed again by a newer package, declared them
            // too: reg-folder-settings 9278 under KB5132061 must not empty the
            // list of a 9457 image, which has this very version installed.
            if (prior != impl->previous_winners.end()) {
                auto id = c.assembly;
                id.version = prior->second;
                const auto stem = id.store_name();
                try {
                    verify_registered_components(impl->state("COMPONENTS").edit,
                                                 [&](const S &p) { return impl->disk.read(p, 256U << 20); },
                                                 {stem}, dictionary);
                    auto m = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
                    if (m.size() >= 4 && !memcmp(m.data(), "DCM\1", 4))
                        m = decode_manifest(dictionary, m);
                    predecessor_values = all_declared_registry_values(m);
                    m.clear();
                    m.shrink_to_fit();
                    wt_spill::trim_heap();
                } catch (const std::runtime_error &) {
                }
            }
        }
        if (!predecessor_values)
            return std::nullopt;
        S full = folded(key);
        full.push_back('\0');
        full += folded(name);
        auto it = predecessor_values->find(full);
        if (it == predecessor_values->end())
            return std::nullopt;
        need(it->second.has_value(), "ambiguous declared registry value");
        return *it->second;
    };
    auto declared_before = [&](const S &key, const RegistryEntry &v) {
        auto was = lookup_predecessor_value(key, v.name);
        if (!was || folded(was->type) != folded(v.type) || was->hint != v.hint)
            return false;
        // The same declaration text needs no evaluation (a value with a
        // $(runtime.system32) macro this check cannot expand).
        if (was->value == v.value)
            return true;
        try {
            return registry_data(*was, impl->runtime) == registry_data(v, impl->runtime);
        } catch (const std::runtime_error &) {
            return false;
        }
    };
    for (const auto &a : c.registry) {
        if (foreign.contains(folded(a.name)))
            continue;
        if (unowned_owner_keys.contains(folded(a.name)))
            continue;
        // ks.inf's shared media values: the consumers' owner lists (with the
        // "*" sentinel) are written, and the live values go until PnP
        // re-applies them (137 MediaCategories in the reference).
        if (included_media && impl->included_media_live_keys[c.identity].contains(folded(a.name))) {
            impl->select_control();
            auto t = machine_key_view(a.name, impl->control, c.assembly.arch);
            for (const auto &v : a.entries)
                impl->state(t.hive).edit.retire_value(t.key, v.name);
            continue;
        }
        std::string path = a.name;
        for (auto &c : path)
            if (c >= 'A' && c <= 'Z')
                c += 32;
        if (path.starts_with("hkey_local_machine\\system\\currentcontrolset"))
            impl->select_control();
        auto target = machine_key_view(a.name, impl->control, c.assembly.arch);
        if (target.hive == "DRIVERS")
            target.hive = driver_db;
        if (carried && target.hive == driver_db) {
            auto key = folded(target.key);
            if (carried->absent.contains(key))
                continue;
            const S configs = carried->package + "\\configurations\\";
            if (key.starts_with(configs)) {
                auto name = key.substr(configs.size());
                if (!carried->configurations.contains(name.substr(0, name.find('\\'))))
                    continue;
            }
            const S descriptors = carried->package + "\\descriptors\\", ids = "driverdatabase\\deviceids\\";
            if (key.starts_with(descriptors) && !carried->keeps(key.substr(descriptors.size())))
                continue;
            // A DeviceIds key that only names this INF for a dropped model.
            if (key.starts_with(ids) && !carried->keeps(key.substr(ids.size())) && !a.entries.empty() &&
                std::all_of(a.entries.begin(), a.entries.end(),
                            [&](const auto &v) { return folded(v.name) == c.driver_inf; }))
                continue;
        }
        if (retained_configuration && target.hive == driver_db &&
            (folded(target.key) == driver_configs || folded(target.key).starts_with(driver_configs + "\\"))) {
            // The including devices own these sections, not the library INF;
            // only a recompiled property of a selected model is rewritten.
            const auto key = folded(target.key);
            if (!(model && key.size() > driver_configs.size() &&
                  model->refreshed.contains(key.substr(driver_configs.size() + 1))))
                continue;
        }
        if (retained_configuration && target.hive == driver_db) {
            auto path = folded(target.key);
            if (path == descriptor_root || path.starts_with(descriptor_root + "\\")) {
                if (!model || model->hardware.empty())
                    continue;
                if (path != descriptor_root &&
                    !model->hardware.contains(path.substr(descriptor_root.size() + 1)))
                    continue;
            }
            if (path == strings_key && (!model || model->strings.empty()))
                continue;
        }
        auto &edit = impl->state(target.hive).edit;
        if (!c.driver_inf.empty() && target.hive == "SYSTEM") {
            const auto key = folded(target.key);
            // Which values of the new registrations hold driver store paths: a note
            // for the installation itself, gone from an image DISM has updated.
            if (key == "setup\\resolvefilepaths")
                continue;
            // An offline update registers no service for a driver: PnP does, when it
            // installs a device with the INF. Microsoft's 26200.8037 media have 179
            // INFs' services left out (tape.inf, usbvideo.inf, the Wi-Fi drivers),
            // and after DISM added KB5143899, which updates 85 of them and brings
            // hidgamepad.inf, none is there. Nor are their keys below, or their
            // event sources.
            constexpr std::string_view services = "\\services\\", sources = "eventlog\\system\\";
            if (auto at = key.find(services); key.starts_with("controlset") && at != S::npos &&
                                              key.find('\\') == at) {
                const S root = key.substr(0, at + services.size());
                S name = key.substr(root.size());
                if (name.starts_with(sources))
                    name.erase(0, sources.size());
                name.erase(std::min(name.find('\\'), name.size()));
                if (!name.empty() && !edit.has_key(target.key) &&
                    (!edit.has_key(root + name) || !edit.read(root + name, "Type")))
                    continue;
            }
        }
        const S service = driver_service(target.hive, target.key);
        const bool service_existed =
            !service.empty() && edit.has_key(target.key) && edit.read(target.key, "Type").has_value();
        const InfService *install = nullptr;
        if (service_existed && inf_services) {
            auto it = inf_services->find(service);
            if (it != inf_services->end())
                install = &it->second;
        }
        // An update changes an existing service only through an INF among its
        // Owners: one that adds it without associating it (wpdmtp.inf's WinUsb)
        // or that a device never installed it with (mdmbtmdm.inf's BTHMODEM,
        // microsoft_bluetooth_a2dp.inf's BthA2dp: the reference lists neither;
        // TsUsbFlt has no owners and keeps system32\drivers\tsusbflt.sys)
        // leaves it as it is.
        if (service_existed) {
            bool owned = false;
            if (auto owners = edit.read(target.key, "Owners"); owners && owners->type == 7)
                for (const auto &item : registry_multi_items(*owners))
                    owned |= folded(reg_text({1, item})) == c.driver_inf;
            if (!owned || (install && !install->assoc)) {
                // Its image still moves with the package: the update replaces
                // the driver store directory it runs from. DISM changes only
                // this value (KB5143899 on 26200.8037: uiomap, thermalfilter,
                // networkprivacypolicy; no service there names a removed
                // directory afterwards).
                for (const auto &v : a.entries)
                    if (folded(v.name) == "imagepath" &&
                        in_driver_package(edit.read(target.key, "ImagePath"), c.driver_inf)) {
                        auto value = driver_registry_data(v, impl->runtime);
                        if (!in_driver_package(value, c.driver_inf))
                            throw std::runtime_error("driver service leaves its driver store package: " + service);
                        edit.set(target.key, "ImagePath", value);
                    }
                continue;
            }
            if (!install)
                fprintf(stderr, "wintool: %s: no AddService flags for owned service %s (predecessor INF %s: %s)\n",
                        c.identity.c_str(), service.c_str(), inf_services ? "read" : "not read",
                        inf_services_source.c_str());
        }
        if (!unowned_values.empty()) {
            size_t unowned = 0;
            for (const auto &v : a.entries)
                if (unowned_values.contains({folded(a.name), folded(v.name)})) {
                    ++unowned;
                    edit.retire_value(target.key, v.name);
                }
            if (unowned && unowned == a.entries.size())
                continue;
        }
        need(++impl->keys <= 200000, "excessive registry keys");
        // CSI writes a declared key with its recursive no-virtualization policy
        // (webauthn 9444: HKLM\Software\Microsoft\FIDO already exists without it).
        if (a.disable_recurse)
            edit.apply_disable_recurse(target.key);
        if (a.disable_virtualization)
            edit.require_disable_virtualization(target.key);
        if (a.require_existing_owner || a.retain_local_admin_acl || a.retain_offline_dacl)
            need(edit.has_key(target.key), "missing previously owned CSI registry key");
        if (!edit.has_key(target.key) && a.security.empty() && !a.entries.empty() &&
            std::all_of(a.entries.begin(), a.entries.end(),
                        [](const auto &v) { return v.mutable_default; }))
            continue;
        const bool new_key = !edit.has_key(target.key);
        edit.ensure(target.key);
        if (!a.security.empty()) {
            auto def = c.file_sddl.find(a.security);
            need(def != c.file_sddl.end() && !def->second.empty(),
                 "unresolved registry security descriptor");
            if (a.retain_offline_dacl && def->second.find("D:P(") == S::npos)
                need(matches_unprotected_registry_dacl(def->second, edit.security(target.key)),
                     "unprotected offline registry DACL differs from its signed declaration");
            else if (a.retain_offline_dacl)
                need(matches_protected_registry_dacl(def->second.substr(def->second.find("D:P(")),
                                                     edit.security(target.key)),
                     "protected offline registry DACL differs from its signed declaration");
            else if (a.retain_local_admin_acl) {
                if (!matches_existing_local_admin_dacl(def->second, edit.security(target.key))) {
                    S hex;
                    for (auto b : edit.security(target.key)) {
                        char h[3];
                        snprintf(h, sizeof h, "%02x", b);
                        hex += h;
                    }
                    throw std::runtime_error(
                        "existing machine-relative Administrator DACL differs from the signed predecessor: " +
                        target.hive + "\\" + target.key + " " + hex + " declared " + def->second);
                }
            } else if (def->second != "(inherit)") {
                // A new key's cell is borrowed from its parent; inherit from the
                // parent itself (a new top-level key keeps the borrowed root cell).
                const auto cut = target.key.rfind('\\');
                const auto parent = new_key && cut != S::npos ? edit.security(target.key.substr(0, cut))
                                                              : std::vector<uint8_t>();
                edit.set_security(target.key,
                                  registry_security_descriptor(def->second, edit.security(target.key), parent,
                                                               !impl->whole_generic_registry_aces()));
            }
        }
        if (install) {
            auto declares = [&](const char *name) {
                return std::any_of(a.entries.begin(), a.entries.end(),
                                   [&](const auto &v) { return folded(v.name) == name; });
            };
            if (!(install->noclobber & 0x100) && !declares("description"))
                edit.retire_value(target.key, "Description", true);
            if (!(install->noclobber & 0x40) && !declares("group"))
                edit.retire_value(target.key, "Group", true);
        }
        for (const auto &v : a.entries) {
            if (unowned_values.contains({folded(a.name), folded(v.name)}))
                continue;
            if (carried && target.hive == driver_db && folded(target.key) == carried->package + "\\strings" &&
                !carried->strings.contains(folded(v.name)))
                continue;
            if (carried && !carried->enabled && target.hive == driver_db &&
                folded(target.key) == inf_registration && folded(v.name) == "configurations")
                continue;
            if (retained_configuration && target.hive == driver_db && folded(target.key) == inf_registration &&
                folded(v.name) == "configurations")
                continue;
            if (model && target.hive == driver_db && folded(target.key) == strings_key &&
                !model->strings.contains(folded(v.name)))
                continue;
            const S stored = impl->value_name(v.name, c.assembly.arch); // in the hive
            // A driver package's service and class values follow its INF's
            // install, not this rule (tsusbhub 26100.1 -> 9974 declares the
            // same DisplayName, and DISM still writes it over the base's).
            if ((v.type == "REG_MULTI_SZ" || c.driver_inf.empty()) && service.empty() && v.hint.empty() &&
                edit.read(target.key, stored) && declared_before(a.name, v))
                continue;
            need(++impl->entries <= 1000000, "excessive registry values");
            if (a.shared_provider_order) {
                need(target.hive == "SYSTEM" && c.inherited_xml.contains("registryKeys"),
                     "missing signed shared provider order");
                if (folded(v.name) == "providerorder" && v.type == "REG_MULTI_SZ" &&
                    v.hint == "append") {
                    auto literal = v;
                    literal.hint.clear();
                    auto members = registry_multi_items(registry_data(literal, {}));
                    std::vector<S> add;
                    std::set<S> unique;
                    for (const auto &m : members) {
                        S n = reg_text({1, m});
                        need(unique.insert(folded(n)).second &&
                                 std::any_of(c.services.begin(), c.services.end(),
                                             [&](const auto &svc) {
                                                 return svc.type == 1 && folded(svc.name) == folded(n);
                                             }),
                             "network provider order append is not a declared driver");
                        add.push_back(std::move(n));
                    }
                    need(!add.empty() && edit.read(target.key, stored).has_value(),
                         "missing provider order");
                    append_service_names(edit, target.key, v.name, add);
                    continue;
                }
                need(folded(v.name) == "excludedproviders" && v.type == "REG_SZ" && v.value.empty() &&
                         v.hint.empty(),
                     "unsupported shared service-provider order declaration");
                auto old = edit.read(target.key, stored);
                if (old) {
                    need(old->type == 1, "invalid configured provider exclusion list");
                    continue;
                }
            }
            if (v.value.find("$(") != std::string::npos)
                impl->read_runtime(c.assembly.arch);
            if (v.mutable_default) {
                need(c.inherited_xml.contains("registryKeys") && c.driver_inf.empty(),
                     "mutable registry default has no matching predecessor");
                // An unchanged mutable default can be overridden or removed
                // by the machine. Never restore it on an in-place update.
                auto installed = edit.read(target.key, stored);
                auto declared = registry_data(v, impl->runtime);
                need(!installed || installed->type == declared.type,
                     "incompatible configured registry value type");
                // A default this version adds to a kept key is written when
                // absent (Device Metadata\PreventNetworkSearch in the reference),
                // or over the predecessor's fixed value while the machine still
                // holds that one (UCPD FeatureV2).
                auto norm_key = [](S k) {
                    if (k.size() > 1 && k.back() == '\\')
                        k.pop_back();
                    return k;
                };
                const S path = norm_key(folded(a.name)) + "\\" + folded(v.name);
                if (auto fresh = impl->new_registry_defaults.find(c.identity);
                    fresh != impl->new_registry_defaults.end() && fresh->second.contains(path)) {
                    bool unconfigured = !installed;
                    if (!unconfigured)
                        if (auto prev = impl->previous_registry_values.find(c.identity);
                            prev != impl->previous_registry_values.end())
                            if (auto was = prev->second.find(path); was != prev->second.end())
                                unconfigured = *installed == registry_data(was->second, impl->runtime);
                    if (unconfigured)
                        edit.set(target.key, stored, declared);
                }
                continue;
            }
            if (!c.driver_inf.empty()) {
                auto value = driver_registry_data(v, impl->runtime);
                auto path = folded(target.key);
                if (!service.empty()) {
                    const auto installed = edit.read(target.key, stored);
                    // The value itself, else the service's owner list, spells the INF.
                    S spelling = inf_spelling(installed);
                    if (spelling == c.driver_inf)
                        spelling = inf_spelling(edit.read(target.key, "Owners"));
                    value = installed_inf_name(std::move(value), spelling);
                    const auto name = folded(v.name);
                    if (name == "owners" && value.type == 7) {
                        // The INF joins the service's owners, last (usbstor.inf
                        // after v_mscdsc.inf in the reference); the others stay.
                        // If every declared owner is already present (e.g.
                        // pl050kbd.inf + pl050mou.inf sharing pl050prt in the
                        // same transaction), preserve the existing order.
                        std::vector<S> declared;
                        for (const auto &item : registry_multi_items(value)) {
                            auto owner = reg_text({1, item});
                            declared.push_back(folded(owner) == c.driver_inf ? spelling : owner);
                        }
                        if (service_existed)
                            if (auto old = edit.read(target.key, stored); old && old->type == 7) {
                                auto existing = registry_multi_items(*old);
                                bool all_present = std::all_of(declared.begin(), declared.end(), [&](const S &d) {
                                    return std::any_of(existing.begin(), existing.end(), [&](const auto &item) {
                                        return folded(reg_text({1, item})) == folded(d);
                                    });
                                });
                                if (all_present)
                                    continue;
                            }
                        HiveValue merged{7, {}};
                        auto add = [&](const S &owner) {
                            auto text = reg_utf16(owner);
                            merged.bytes.insert(merged.bytes.end(), text.begin(), text.end());
                        };
                        if (service_existed)
                            if (auto old = edit.read(target.key, stored); old && old->type == 7)
                                for (const auto &item : registry_multi_items(*old)) {
                                    auto owner = reg_text({1, item});
                                    if (std::none_of(declared.begin(), declared.end(),
                                                     [&](const S &d) { return folded(d) == folded(owner); }))
                                        add(owner);
                                }
                        for (const auto &owner : declared)
                            add(owner);
                        if (merged.bytes.empty())
                            merged.bytes.resize(2);
                        merged.bytes.resize(merged.bytes.size() + 2);
                        edit.set(target.key, stored, merged);
                        continue;
                    }
                    // A multi-owner driver service (pl050kbd.inf + pl050mou.inf
                    // sharing pl050prt) may already carry @<other_owner>.inf,...
                    // in DisplayName/Description; keep the existing co-owner's
                    // string when the suffix matches.
                    if (service_existed && (name == "displayname" || name == "description") &&
                        installed && installed->type == 1 && value.type == 1) {
                        const S cur = reg_text(*installed), next = reg_text(value);
                        auto c1 = cur.find(','), c2 = next.find(',');
                        if (cur.starts_with("@") && next.starts_with("@") && c1 != S::npos && c2 != S::npos &&
                            cur.substr(c1) == next.substr(c2)) {
                            const S cur_inf = folded(cur.substr(1, c1 - 1));
                            if (cur_inf != c.driver_inf)
                                if (auto owners = edit.read(target.key, "Owners"); owners && owners->type == 7) {
                                    auto items = registry_multi_items(*owners);
                                    if (std::any_of(items.begin(), items.end(), [&](const auto &item) {
                                            return folded(reg_text({1, item})) == cur_inf;
                                        }))
                                        continue;
                                }
                        }
                    }
                    static const std::map<S, uint32_t> noclobber = {
                        {"displayname", 0x8},  {"start", 0x10},           {"errorcontrol", 0x20},
                        {"group", 0x40},       {"dependonservice", 0x80}, {"dependongroup", 0x80},
                        {"description", 0x100}};
                    auto bit = noclobber.find(name);
                    if (install && bit != noclobber.end() && (install->noclobber & bit->second) &&
                        edit.read(target.key, stored))
                        continue;
                }
                // The INF's Configurations list names the same carried models
                // (monitor.inf: NonPnPMonitor.Install, PnPMonitor.Install).
                if (carried && target.hive == driver_db && value.type == 7 &&
                    path == "driverdatabase\\driverinffiles\\" + c.driver_inf &&
                    folded(v.name) == "configurations") {
                    HiveValue kept{7, {}};
                    for (const auto &item : registry_multi_items(value))
                        if (carried->configurations.contains(folded(reg_text({1, item}))))
                            kept.bytes.insert(kept.bytes.end(), item.begin(), item.end());
                    if (kept.bytes.empty())
                        kept.bytes.resize(2);
                    kept.bytes.resize(kept.bytes.size() + 2);
                    value = std::move(kept);
                }
                if (target.hive == "SOFTWARE" && folded(v.name) == "owners" &&
                    path.starts_with(
                        "microsoft\\windows\\currentversion\\setup\\pnpresources\\registry\\hklm\\")) {
                    auto owners = registry_multi_items(value);
                    need(owners.size() == 1 && folded(reg_text({1, owners.front()})) == c.driver_inf,
                         "driver claimed a PnP registry resource on behalf of another INF");
                    auto plan = impl->included_media_claims.find(c.identity);
                    if (plan != impl->included_media_claims.end()) {
                        auto inherited = plan->second.find(path);
                        if (inherited != plan->second.end()) {
                            edit.set(target.key, stored, inherited->second);
                            continue;
                        }
                    }
                    auto &claims = impl->pnp_resource_claims[path];
                    if (std::find(claims.begin(), claims.end(), c.driver_inf) == claims.end())
                        claims.push_back(c.driver_inf);
                    continue;
                }
                // An x86/arm print driver staged for WOW clients joins the INF's
                // package list; the INF stays active as the native driver and
                // keeps no Configurations of its own (ntprint.inf in the base
                // and the reference).
                if ((c.assembly.arch == "x86" || c.assembly.arch == "arm") && target.hive == driver_db &&
                    folded(target.key) == "driverdatabase\\driverinffiles\\" + c.driver_inf &&
                    (folded(v.name) == "active" || folded(v.name) == "configurations"))
                    if (auto active = edit.read(target.key, "Active");
                        active && native_driver_package(folded(ascii_sz(*active)), c.driver_inf))
                        continue;
                // An existing owner list (PnP lockdown, HKCR resource) is PnP's:
                // an offline update leaves it as it is.
                if (target.hive == "SOFTWARE" && folded(v.name) == "owners" &&
                    (path.starts_with("microsoft\\windows\\currentversion\\setup\\pnplockdownfiles\\") ||
                     path.starts_with("microsoft\\windows\\currentversion\\setup\\pnpresources\\registry\\hkcr\\"))) {
                    continue;
                }
                // A multi-owner PnpLockdownFiles entry (pl050kbd.inf + pl050mou.inf
                // sharing pl050prt.sys) keeps its existing Source when that Source
                // belongs to another co-owner INF in Owners.
                if (target.hive == "SOFTWARE" && folded(v.name) == "source" &&
                    path.starts_with("microsoft\\windows\\currentversion\\setup\\pnplockdownfiles\\")) {
                    if (auto cur_src = edit.read(target.key, stored);
                        cur_src && (cur_src->type == 1 || cur_src->type == 2)) {
                        const S src_low = folded(reg_text(*cur_src));
                        if (auto owners = edit.read(target.key, "Owners"); owners && owners->type == 7) {
                            bool other_owner_src = false;
                            for (const auto &item : registry_multi_items(*owners)) {
                                const S own = folded(reg_text({1, item}));
                                if (own != c.driver_inf &&
                                    src_low.find("\\filerepository\\" + own + "_") != S::npos) {
                                    other_owner_src = true;
                                    break;
                                }
                            }
                            if (other_owner_src)
                                continue;
                        }
                    }
                }
                const auto declared_value = value; // before merging the installed list
                if (value.type == 7 &&
                    ((target.hive == driver_db && v.name.empty() &&
                      path == "driverdatabase\\driverinffiles\\" + c.driver_inf) ||
                     (target.hive == "SOFTWARE" &&
                      path.starts_with(
                          "microsoft\\windows\\currentversion\\setup\\pnplockdownfiles\\") &&
                      folded(v.name) == "owners")))
                    value = merge_multi(std::move(value), edit.read(target.key, stored));
                // A new package of an INF replaces its predecessor of the same
                // architecture in the INF's list (ntprint.inf_arm64_1726... ->
                // ntprint.inf_arm64_5083... in the reference).
                if (target.hive == driver_db && v.name.empty() &&
                    path == "driverdatabase\\driverinffiles\\" + c.driver_inf) {
                    auto incoming = registry_multi_items(declared_value);
                    std::set<S> families, fresh;
                    for (const auto &item : incoming) {
                        auto name = folded(reg_text({1, item}));
                        fresh.insert(name);
                        if (name.size() > 17 && name[name.size() - 17] == '_')
                            families.insert(name.substr(0, name.size() - 16));
                    }
                    HiveValue pruned{7, {}};
                    std::vector<S> retired;
                    for (const auto &item : registry_multi_items(value)) {
                        auto name = folded(reg_text({1, item}));
                        bool superseded = !fresh.contains(name) &&
                                          std::any_of(families.begin(), families.end(),
                                                      [&](const S &f) { return name.starts_with(f); });
                        if (superseded && name != c.driver_repository &&
                            edit.has_key("DriverDatabase\\DriverPackages\\" + name))
                            retired.push_back(name);
                        if (!superseded)
                            pruned.bytes.insert(pruned.bytes.end(), item.begin(), item.end());
                    }
                    if (pruned.bytes.empty())
                        pruned.bytes.resize(2);
                    pruned.bytes.resize(pruned.bytes.size() + 2);
                    value = std::move(pruned);
                    // The reference drops the replaced package's registration and folder.
                    for (const auto &name : retired)
                    {
                        edit.retire_driver_package(name);
                        // Its FileRepository folder goes as well: the reference keeps
                        // only ntprint.inf_arm64_3f3acf80221b4fbb, none of its predecessors.
                        if (impl->disk.has_directory("/Windows/System32/DriverStore/FileRepository/" + name))
                            impl->disk.remove_driver_repository(name);
                    }
                }
                edit.set(target.key, stored, value);
                continue;
            }
            if (v.hint == "append" && v.type == "REG_MULTI_SZ" && target.hive == "SOFTWARE" &&
                folded(target.key) == "microsoft\\windows nt\\currentversion\\svchost") {
                auto literal = v;
                literal.hint.clear();
                auto encoded = registry_data(literal, impl->runtime);
                std::vector<S> names;
                for (const auto &item : registry_multi_items(encoded)) {
                    auto name = reg_text({1, item});
                    auto command = "%systemroot%\\system32\\svchost.exe -k " + folded(v.name);
                    auto hosted = [&](const S &image) { return image == command || image == command + " -p"; };
                    bool declared = std::any_of(c.services.begin(), c.services.end(), [&](const auto &svc) {
                        return folded(svc.name) == folded(name) && hosted(folded(svc.command));
                    });
                    if (!declared) {
                        // A retained (unchanged) service membership is not parsed
                        // again. Append is idempotent: accept only a member that
                        // is already listed and whose live service uses this group.
                        need(c.inherited_xml.contains("memberships"),
                             "Svchost append has no matching declared service command");
                        auto current = edit.read(target.key, stored);
                        bool listed = current && current->type == 7 &&
                                      std::ranges::any_of(registry_multi_items(*current), [&](const auto &x) {
                                          return folded(reg_text({1, x})) == folded(name);
                                      });
                        impl->select_control();
                        char cs[20];
                        snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
                        auto image = impl->state("SYSTEM").edit.read(S(cs) + "\\Services\\" + name, "ImagePath");
                        need(listed && image && (image->type == 1 || image->type == 2) &&
                                 hosted(folded(reg_text(*image))),
                             "Svchost append has no matching declared or live service");
                    }
                    names.push_back(std::move(name));
                }
                need(!names.empty(), "empty Svchost append");
                append_svchost_members(edit, v.name, names);
                continue;
            }
            // Each print provider declares its own membership in this shared
            // ordered list. Reinstalling one provider must preserve the others.
            if (path == "hkey_local_machine\\system\\currentcontrolset\\control\\print\\providers" &&
                folded(v.name) == "order" && v.type == "REG_MULTI_SZ") {
                // Internet Print Provider (no hint), LanMan Print Services
                // (prepend): each names one provider that must already be listed.
                // The x86 build repeats it (SYSTEM has no WOW view; Spooler-NetworkClient x86),
                // on arm64 and amd64 (KB5143899's Package02 10248) alike.
                need((c.assembly.arch == "arm64" || c.assembly.arch == "arm64.x86" ||
                      c.assembly.arch == "arm64.arm" || c.assembly.arch == "arm" || c.assembly.arch == "amd64" ||
                      c.assembly.arch == "wow64" || c.assembly.arch == "x86") &&
                         (v.hint.empty() || v.hint == "prepend") &&
                         !v.value.empty() && v.value.find('"') == S::npos &&
                         registry_multi_items(registry_data(
                             RegistryEntry{v.name, v.type, v.value, {}, false}, impl->runtime))
                                 .size() == 1,
                     "unsupported print provider order declaration");
                const auto existing = edit.read(target.key, stored);
                need(existing.has_value() && edit.has_key(target.key + "\\" + v.value),
                     "print provider is not already registered");
                const auto members = registry_multi_items(*existing);
                need(std::ranges::count_if(members,
                                           [&](const auto &item) {
                                               return folded(reg_text({1, item})) == folded(v.value);
                                           }) == 1,
                     "print provider is missing or duplicated in the configured order");
                continue;
            }
            // operationHint="append" on a REG_MULTI_SZ keeps the existing items
            // and adds the missing ones at the end (Terminal Server
            // RCDependentServices becomes SessionEnv, CertPropSvc). So does a
            // component that names a dependency of another one's service
            // (Windows-StateRepository 10248: TermService then depends on RPCSS
            // and StateRepository in DISM's result).
            const bool dependency = v.hint.empty() && c.driver_inf.empty() && target.hive == "SYSTEM" &&
                                    folded(v.name) == "dependonservice" &&
                                    folded(target.key).find("\\services\\") != S::npos;
            if ((v.hint == "append" || dependency) && v.type == "REG_MULTI_SZ") {
                auto literal = v;
                literal.hint.clear();
                auto added = registry_multi_items(registry_data(literal, impl->runtime));
                auto existing = edit.read(target.key, stored);
                need(!existing || existing->type == 7, "append to a value that is not REG_MULTI_SZ");
                auto items = existing ? registry_multi_items(*existing) : decltype(added){};
                for (auto &item : added)
                    if (std::none_of(items.begin(), items.end(), [&](const auto &x) {
                            return folded(reg_text({1, x})) == folded(reg_text({1, item}));
                        }))
                        items.push_back(std::move(item));
                HiveValue merged{7, {}};
                for (const auto &item : items)
                    merged.bytes.insert(merged.bytes.end(), item.begin(), item.end());
                if (merged.bytes.empty())
                    merged.bytes.resize(2);
                merged.bytes.resize(merged.bytes.size() + 2);
                edit.set(target.key, stored, merged);
                continue;
            }
            auto value = registry_data(v, impl->runtime);
            // A REG_MULTI_SZ list shared by several components, each declaring
            // its own single item (CryptsvcDllCtrl\DEFAULT\Dll holds crypttpmeksvc,
            // cryptcatsvc and webauthn): the stored list is their union. Keep it
            // when it already lists this component's item.
            if (value.type == 7 && v.hint.empty()) {
                auto mine = registry_multi_items(value);
                auto existing = edit.read(target.key, stored);
                if (mine.size() == 1 && existing && existing->type == 7) {
                    auto items = registry_multi_items(*existing);
                    auto same = [&](const auto &x) {
                        return folded(reg_text({1, x})) == folded(reg_text({1, mine.front()}));
                    };
                    if (items.size() > 1 && std::any_of(items.begin(), items.end(), same))
                        continue;
                }
            }
            if (path == "hkey_local_machine\\system\\currentcontrolset\\control\\lsa" &&
                folded(v.name) == "authentication packages" && value.type == 7) {
                // This same-build registration is inherited. Keep the target's
                // authentication providers and their configured load order.
                need(c.inherited_xml.contains("registryKeys"),
                     "changed LSA authentication registration");
                auto existing = edit.read(target.key, stored);
                need(existing && *existing == value,
                     "configured LSA authentication packages differ from the manifest");
                continue;
            }
            for (const auto &policy : c.registry_policies)
                if (folded(policy.key) == folded(a.name) && folded(policy.name) == folded(v.name)) {
                    auto old = edit.read(target.key, stored);
                    // A changed default replaces the predecessor's default when the
                    // machine still holds that one (capability lists 7705): it was
                    // never configured.
                    bool unconfigured = !old || *old == value;
                    if (!unconfigured)
                        if (auto prev = impl->previous_registry_values.find(c.identity);
                            prev != impl->previous_registry_values.end()) {
                            S norm_a = folded(a.name);
                            if (norm_a.size() > 1 && norm_a.back() == '\\')
                                norm_a.pop_back();
                            if (auto was = prev->second.find(norm_a + "\\" + folded(v.name));
                                was != prev->second.end())
                                unconfigured = *old == registry_data(was->second, impl->runtime);
                        }
                    if (!unconfigured)
                        if (auto was = lookup_predecessor_value(a.name, v.name))
                            unconfigured = *old == registry_data(*was, impl->runtime);
                    need(value.type == registry_override_type(policy.type).value() && unconfigured,
                         "configured override differs from signed registry default");
                }
            if (target.hive == "SOFTWARE" && stored.empty() && value.type == 1 &&
                folded(target.key) ==
                    "microsoft\\windows\\currentversion\\setup\\windowsfeatures\\windowsmediaversion") {
                // Native and WOW mediaplayer-core share this key and may carry
                // different servicing revisions (21H2 3260: arm64 .3079 vs x86 .2600).
                // Keep the higher 4-part version regardless of apply order.
                if (auto existing = edit.read(target.key, stored); existing && existing->type == 1) {
                    auto try_ver = [](const S &s) -> std::optional<std::array<unsigned, 4>> {
                        try {
                            return parse_version(s, 4);
                        } catch (const std::runtime_error &) {
                            return {};
                        }
                    };
                    auto cur_v = try_ver(reg_text(*existing)), new_v = try_ver(reg_text(value));
                    if (cur_v && new_v && std::equal(cur_v->begin(), cur_v->begin() + 3, new_v->begin())) {
                        if (*cur_v >= *new_v)
                            continue;
                        edit.replace(target.key, stored, value);
                        continue;
                    }
                }
            }
            edit.set(target.key, stored, value);
        }
    }
    if (!feature_predecessor.empty()) {
        // A FeatureConfig task the predecessor did not have and that is not the
        // bootstrap one (8521: ReconcileConfigs, GovernedFeatureUsageProcessing,
        // SafeguardsReconciliation, all WNF-triggered COM tasks) is registered
        // like any modelled task; the five known ones keep their dedicated update.
        // Such a task an image already carries (x64 26100.8521 -> 10253) is
        // registered again, like any changed modelled task, when its XML changed.
        auto &software = impl->state("SOFTWARE").edit;
        std::vector<RegisteredTask> known, prior;
        std::set<S> rewritten;
        for (const auto &t : c.tasks) {
            const auto old = std::ranges::find_if(
                feature_predecessor, [&](const auto &p) { return folded(p.uri) == folded(t.uri); });
            const bool existed = old != feature_predecessor.end();
            if (existed && t.feature == RegisteredTask::FeatureSchedule::none &&
                old->feature == RegisteredTask::FeatureSchedule::none && old->digest != t.digest && t.cache) {
                (void)write_task_registration(software, t);
                impl->disk.task_rewritten(t.uri);
                rewritten.insert(folded(t.uri));
                continue;
            }
            if (existed || t.feature == RegisteredTask::FeatureSchedule::bootstrap_time) {
                known.push_back(t);
                continue;
            }
            if (!t.cache)
                throw std::runtime_error("new FeatureConfig task is not modelled: " + t.uri);
            (void)write_task_registration(software, t);
            impl->disk.task_rewritten(t.uri);
        }
        for (const auto &p : feature_predecessor)
            if (!rewritten.contains(folded(p.uri)))
                prior.push_back(p);
        impl->disk.update_feature_tasks(software, prior, known);
    }
    if (c.appx_inbox) {
        // Replace the predecessor's versioned InboxApplications entry with ours.
        auto prior = impl->previous_winners.find(c.identity);
        if (prior == impl->previous_winners.end()) {
            // A new system app (the LKG services in 1742): its entries were
            // just written by the registry actions; no other version of the
            // same package family may be registered.
            auto incoming = c.stored_manifest;
            if (incoming.size() >= 4 && !memcmp(incoming.data(), "DCM\1", 4))
                incoming = decode_manifest(dictionary, incoming);
            auto &sw = impl->state("SOFTWARE").edit;
            const S root = "Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\InboxApplications";
            auto existing = sw.children(root);
            auto after = inbox_app_keys(incoming);
            need(!after.empty(), "unexpected inbox application registrations");
            for (const auto &[leaf, values] : after) {
                auto family = inbox_package_family(leaf, c.assembly.version, true);
                if (!family.has_value() || !sw.has_key(root + "\\" + leaf))
                    throw std::runtime_error("new inbox application entry missing: " + leaf +
                                             (family ? " (not written)" : " (unparsed family)"));
                std::optional<S> new_manifest_path;
                if (auto pv = sw.read(root + "\\" + leaf, "Path"); pv && (pv->type == 1 || pv->type == 2))
                    new_manifest_path = folded(reg_text(*pv));
                bool conflict = false;
                for (const auto &other : existing) {
                    if (folded(other) == folded(leaf))
                        continue;
                    // If an existing InboxApplications entry points to the exact same
                    // AppxManifest.xml path (e.g. Microsoft.WindowsAppRuntime.CBS_5001...
                    // superseded on disk by Microsoft.WindowsAppRuntime.CBS.1.6_6000...),
                    // retire the stale registration so AppX deployment does not fail with
                    // 0x80073CF3 on the overwritten manifest.
                    if (new_manifest_path && sw.has_key(root + "\\" + other) &&
                        sw.children(root + "\\" + other).empty()) {
                        if (auto opv = sw.read(root + "\\" + other, "Path");
                            opv && (opv->type == 1 || opv->type == 2) &&
                            folded(reg_text(*opv)) == *new_manifest_path) {
                            std::set<S> old_names;
                            for (const auto &vn : sw.values(root + "\\" + other))
                                old_names.insert(folded(vn));
                            sw.retire_versioned_key(root + "\\" + other, old_names);
                            continue;
                        }
                    }
                    if (inbox_package_family(other, c.assembly.version, true) == family) {
                        conflict = true;
                        break;
                    }
                }
                if (conflict) {
                    if (deferred_inbox_checks.has_value())
                        deferred_inbox_checks->push_back({leaf, c.assembly.version, *family});
                    else
                        throw std::runtime_error("another version of a new inbox application is registered");
                }
            }
            return;
        }
        auto old = c.assembly;
        old.version = prior->second;
        if (old.version != c.assembly.version) {
            const auto stem = old.store_name();
            verify_registered_components(impl->state("COMPONENTS").edit, [&](const S &p) { return impl->disk.read(p, 256U << 20); }, {stem},
                                         dictionary);
            auto xml = impl->disk.read("/Windows/WinSxS/Manifests/" + stem + ".manifest", 32U << 20);
            if (xml.size() >= 4 && !memcmp(xml.data(), "DCM\1", 4))
                xml = decode_manifest(dictionary, xml);
            auto incoming = c.stored_manifest;
            if (incoming.size() >= 4 && !memcmp(incoming.data(), "DCM\1", 4))
                incoming = decode_manifest(dictionary, incoming);
            auto before = inbox_app_keys(xml), after = inbox_app_keys(incoming);
            auto is_velocity_sxs = [](const S &leaf) {
                constexpr std::string_view pfx = "MicrosoftWindows.";
                if (!leaf.starts_with(pfx))
                    return false;
                size_t i = pfx.size();
                while (i < leaf.size() && leaf[i] >= '0' && leaf[i] <= '9')
                    ++i;
                auto us = leaf.find('_', i);
                return i > pfx.size() && i < leaf.size() && leaf[i] == '.' && us != S::npos && us > i + 1;
            };
            if (!before.empty() && !after.empty() &&
                std::ranges::all_of(before, [&](const auto &kv) {
                    return is_velocity_sxs(kv.first) &&
                           inbox_package_family(kv.first, old.version).has_value();
                }) &&
                std::ranges::all_of(after, [&](const auto &kv) {
                    return is_velocity_sxs(kv.first) &&
                           inbox_package_family(kv.first, c.assembly.version).has_value();
                })) {
                if (before == after)
                    return;
                auto &sw = impl->state("SOFTWARE").edit;
                const S root = "Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\InboxApplications\\";
                for (const auto &[leaf, values] : after) {
                    need(!values.empty(), "unexpected inbox application registrations");
                    need(sw.has_key(root + leaf), "new inbox application entry missing");
                }
                for (const auto &[old_leaf, old_values] : before)
                    if (!after.contains(old_leaf))
                        sw.retire_versioned_key(root + old_leaf, old_values);
                return;
            }
            need(!before.empty() && before.size() == after.size(),
                 "unexpected inbox application registrations");
            // An app with its own version kept unchanged (FilePicker 9278 keeps
            // 1527c705-..._10.0.19640.1000): its registration is retained as is.
            if (before == after)
                return;
            // Pair each package by its family (full name without the version);
            // each version must belong to its component version.
            std::map<S, std::pair<S, std::set<S>>> successors;
            for (const auto &[leaf, values] : after) {
                auto family = inbox_package_family(leaf, c.assembly.version);
                // A single app with its own version scheme (WindowsAppRuntime.CBS).
                if (!family && after.size() == 1 && before.size() == 1)
                    if (auto own = inbox_own_family(leaf))
                        family = own->first;
                need(family && successors.emplace(*family, std::make_pair(leaf, values)).second,
                     "inbox application registration is not a version successor");
            }
            auto &sw = impl->state("SOFTWARE").edit;
            const S root = "Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\InboxApplications\\";
            for (const auto &[old_leaf, old_values] : before) {
                auto family = inbox_package_family(old_leaf, old.version);
                if (!family && before.size() == 1 && after.size() == 1) {
                    auto own = inbox_own_family(old_leaf), next_own = inbox_own_family(after.begin()->first);
                    if (own && next_own) {
                        if (own->first == next_own->first && own->second < next_own->second)
                            family = own->first;
                        else if (own->second < next_own->second) {
                            // Bundle-to-package inbox app migration (22H2/23H2
                            // MicrosoftWindows.Client.Core/CBS: _neutral_neutral_<pub>
                            // -> _arm64__<pub> or _x64__<pub>) keeps the same package
                            // family (<name>_<publisherId>) and advances the version.
                            auto pfn = [](const S &fam) -> std::optional<std::pair<S, S>> {
                                auto mid = fam.find("_*_");
                                auto pub = fam.rfind('_');
                                if (mid == S::npos || pub == S::npos || pub <= mid + 3)
                                    return {};
                                return std::pair{fam.substr(0, mid) + "_" + fam.substr(pub + 1),
                                                 fam.substr(mid + 3, pub - (mid + 3))};
                            };
                            auto old_pfn = pfn(own->first), next_pfn = pfn(next_own->first);
                            if (old_pfn && next_pfn && old_pfn->first == next_pfn->first &&
                                old_pfn->second == "neutral_neutral" &&
                                (next_pfn->second == "arm64_" || next_pfn->second == "x64_"))
                                family = next_own->first;
                        }
                        if (!family &&
                            (own->first.starts_with("Microsoft.WindowsAppRuntime.CBS.") ||
                             own->first.starts_with("Microsoft.WindowsAppRuntime.CBS_")) &&
                            (next_own->first.starts_with("Microsoft.WindowsAppRuntime.CBS.") ||
                             next_own->first.starts_with("Microsoft.WindowsAppRuntime.CBS_")) &&
                            own->first.substr(own->first.find("_*_")) ==
                                next_own->first.substr(next_own->first.find("_*_")))
                            family = next_own->first;
                    }
                }
                auto next = family ? successors.find(*family) : successors.end();
                need(next != successors.end() && next->second.second == old_values && next->second.first != old_leaf,
                     "inbox application registration is not a version successor");
                need(sw.has_key(root + next->second.first), "new inbox application entry missing");
                sw.retire_versioned_key(root + old_leaf, old_values);
            }
        }
    }
}
bool RegistryTransaction::stored_component(const CbsComponent &c) {
    const auto &edit = impl->state("COMPONENTS").edit;
    const auto key = "DerivedData\\Components\\" + c.identity;
    return edit.has_key(key) &&
           edit.read(key, "S256H") == registry_data({"", "REG_BINARY", c.manifest_sha256, ""}, {});
}
bool RegistryTransaction::keep_stored_file(const CbsComponent &c, const S &relative, bool live) {
    if (impl->expand_store)
        return false;
    // A live one only when this very version already won (the pack's en-US
    // ese.resources .1, installed with the image): it is projected already.
    if (live) {
        auto w = impl->previous_winners.find(c.identity);
        if (w == impl->previous_winners.end() || w->second != c.assembly.version)
            return false;
    }
    const auto &edit = impl->state("COMPONENTS").edit;
    const auto key = "DerivedData\\Components\\" + c.identity;
    auto file = c.files.find(relative);
    if (file == c.files.end() || !stored_component(c))
        return false;
    auto prior = edit.read(key, csi_file_reference(file->second.name));
    if (!prior || prior->type != 4 || !(number(prior) & 1))
        return false;
    impl->kept_files.insert(c.identity + "/" + relative);
    return true;
}
void RegistryTransaction::stage_content(const CbsComponent &c, const std::map<S, uint32_t> &file_flags,
                                        bool winning) {
    auto &edit = impl->state("COMPONENTS").edit;
    const S parent = "DerivedData\\Components";
    need(edit.has_key(parent), "missing installed component index");
    auto key = parent + "\\" + c.identity;
    auto binary = [](const std::string &s) { return HiveValue{3, {s.begin(), s.end()}}; };
    auto exact = [&](const S &name, const HiveValue &v) {
        auto old = edit.read(key, name);
        // Never overwrite a conflicting immutable version, or remove its
        // existing catalog/deployment owners.
        if (old && *old != v) {
            auto hex = [](const HiveValue &x) {
                S s = std::to_string(x.type) + ":";
                for (size_t i = 0; i < x.bytes.size() && i < 16; ++i) {
                    char b[3];
                    snprintf(b, sizeof b, "%02x", x.bytes[i]);
                    s += b;
                }
                return s;
            };
            throw std::runtime_error("conflicting immutable CSI component record (" + name + " " + hex(*old) +
                                     " -> " + hex(v) + ")");
        }
        edit.set(key, name, v);
    };
    bool fresh = !edit.read(key, "identity");
    // A new version of a family takes the Backup flag (0x40) off every file
    // record of the family's other versions: DISM's KB5143899 install on x64
    // 26200.8037 clears it on all 1193 such records (w32topl.dll 0x41 -> 1 in
    // wow64 ntdsapi 26100.1) and on no other; StartComponentCleanup sets it on
    // the new winner later. What happens to the WinSxS\Backup files at this
    // point is not observed; they are left alone.
    if (fresh) {
        // arch_name_token_version_lang_hash -> arch_name_token_lang
        auto family_of = [](const S &store) -> S {
            auto h = store.rfind('_');
            auto l = h == S::npos ? S::npos : store.rfind('_', h - 1);
            auto v = l == S::npos ? S::npos : store.rfind('_', l - 1);
            if (v == S::npos)
                return {};
            return store.substr(0, v) + store.substr(l, h - l);
        };
        auto &backup_cache =
            impl->disk.hive_cache() ? impl->disk.hive_cache()->backup_flagged : impl->backup_flagged;
        if (!backup_cache) {
            backup_cache.emplace();
            for (const auto &child : edit.children_with_dword_mask(parent, "f!", 0x40))
                (*backup_cache)[family_of(child)].push_back(child);
        }
        // The same identity apart from its version (the store name's family part
        // can be shared by truncated names).
        auto unversioned = [](S id) {
            if (auto at = id.find(", Version="); at != S::npos)
                id.erase(at, id.find(", ", at + 2) == S::npos ? S::npos : id.find(", ", at + 2) - at);
            return id;
        };
        const auto wanted_id = unversioned(c.assembly.app_id());
        if (auto group = backup_cache->find(family_of(c.identity)); group != backup_cache->end()) {
            std::vector<S> rest;
            for (const auto &other : group->second) {
                auto id = edit.read(parent + "\\" + other, "identity");
                if (other == c.identity || !id || id->type != 3 ||
                    unversioned(S(id->bytes.begin(), id->bytes.end())) != wanted_id) {
                    rest.push_back(other);
                    continue;
                }
                for (const auto &name : edit.values(parent + "\\" + other))
                    if (name.starts_with("f!"))
                        if (auto v = edit.read(parent + "\\" + other, name);
                            v && v->type == 4 && v->bytes.size() == 4 && (number(v) & 0x40))
                            edit.set(parent + "\\" + other, name, reg_dword(number(v) & ~0x40U));
            }
            group->second = std::move(rest);
        }
    }
    if (impl->superseded_components) {
        if (fresh)
            language_pack_records.insert(c.identity);
        else
            fresh = language_pack_records.contains(c.identity);
    }
    exact("identity", binary(c.assembly.app_id()));
    exact("S256H", registry_data({"", "REG_BINARY", c.manifest_sha256, ""}, {}));
    // A language pack's new record of an installed component carries its kind:
    // 0x100 for a BootRecovery member (LSA.Resources), 0x80 with mutable system
    // data (PowerShell module resources, the Perflib 0411 templates), as in
    // DISM's; a staged (IIS) or superseded (BootManager-EFI) one has neither.
    // So does a .NET Framework rollup's (NetFx4-ServiceModel_mof_files 0x80).
    if (fresh && winning && (impl->superseded_components || c.component_update)) {
        // A fileless member too (wow64 AppID.Resources ja-JP).
        uint32_t kind = c.boot_recovery_member ? 0x100 : 0;
        if (std::any_of(c.files.begin(), c.files.end(), [](const auto &f) { return f.second.mutable_system_data; }))
            kind |= 0x80;
        if (kind)
            edit.set(key, "CF", reg_dword(kind));
    }
    bool expanded = false;
    for (const auto &[relative, file] : c.files) {
        // A nested store member of a non-driver component (a system app's
        // package tree, "LKG.AccountsService\x.dll") is referenced by its
        // full name, as in the Microsoft-serviced image
        // (f!lkg.accountsservice_accou_<hash>).
        need((relative.size() <= 255 && relative.find('/') == S::npos) ||
                 ((file.nested_print_file || c.inf_staged_driver) && !c.driver_inf.empty() && !c.boot_recovery) ||
                 (c.driver_inf.empty() && !c.boot_recovery && file.name.size() <= 1024),
             "unsupported CSI file reference form");
        auto flags = file_flags.at(relative);
        need(flags == 1 || flags == 0x101 || flags == 0x201, "unverified CSI file flags");
        const auto ref = csi_file_reference(file.name);
        // The recovery deltas the store already keeps for it (r/: 0x100,
        // n/: 0x200) stay, as DISM leaves them (telnet.exe: 0x121 to 0x101).
        auto prior = edit.read(key, ref);
        if (impl->expand_store && prior && prior->type == 4 && (number(prior) & 0x20) &&
            (number(prior) & ~0x320U) == flags) {
            edit.set(key, ref, reg_dword(number(prior) & ~0x20U));
            expanded = true;
        } else if (impl->expand_store && prior && prior->type == 4 && !(number(prior) & 0x20) &&
                   (number(prior) & ~0x300U) == flags) {
            // Expanded by an earlier install (enabled, disabled, enabled again).
        } else if (!impl->expand_store && prior && prior->type == 4 &&
                   impl->kept_files.contains(c.identity + "/" + relative)) {
            // Registered again by another package (a language pack's en-US
            // vfpext.resources 0x21, ese.resources 0x41): DISM keeps the record.
        } else if (!impl->expand_store && !fresh && prior && prior->type == 4 && (number(prior) & 1)) {
            // A record of the same manifest already holds the file: DISM only
            // adds the new deployment's c! owner (wordbreaker-chinesesimplified
            // 5074 under KB5143899's languagefeatures 10248: f!noise.chs stays 1).
        } else
            exact(ref, reg_dword(flags));
        ++impl->file_refs;
    }
    // So does a language pack installing an existing record (DISM ja-JP: en-US
    // mdmmot64.inf.resources and PrintDialogs appxmain.resources; the staged
    // Hyper-V and MSMQ en-US resources keep it).
    if ((expanded || (impl->superseded_components && !fresh && winning)) &&
        edit.read(key, "CF") == reg_dword(0x200))
        edit.retire_value(key, "CF", true);
    if (edit.has_key("DerivedData\\VersionedIndex")) {
        auto parent = active_component_families(edit);
        auto key = parent + "\\" + c.assembly.family_name() + "\\v!" + c.assembly.version;
        auto flags = edit.read(key, "");
        auto existing = flags ? number(flags) : 0;
        // Non-staging bits accumulate (e.g. catalog verification). Replace
        // the file-presence mask only after checking every staged stream.
        auto updated = (existing & ~0xc0U) | c.version_index_flags;
        need((updated & 0xc0) == 0x40, "incomplete versioned CSI file set");
        edit.set(key, "", reg_dword(updated));
    }
    ++impl->assemblies;
}
namespace {
S sha256(std::span<const uint8_t> bytes) {
    std::array<uint8_t, 32> hash;
    unsigned length = 0;
    need(EVP_Digest(bytes.data(), bytes.size(), hash.data(), &length, EVP_sha256(), nullptr) &&
             length == 32,
         "cannot hash CSI catalog");
    constexpr char digits[] = "0123456789abcdef";
    S result;
    for (auto v : hash) {
        result += digits[v >> 4];
        result += digits[v & 15];
    }
    return result;
}
void immutable(HiveEdit &edit, const S &key, const S &name, const HiveValue &value) {
    auto old = edit.read(key, name);
    if (old && *old != value)
        throw std::runtime_error("conflicting versioned CSI record: " + key + " / " + name);
    edit.set(key, name, value);
}
bool marker(const HiveValue &v) {
    // A reference with private, identity-dependent data must never be copied
    // onto a different object. Only a simple presence marker is reusable.
    return ((v.type == 0 || v.type == 3) && v.bytes.empty()) || v == reg_dword(0) || v == reg_dword(1);
}
} // namespace
bool RegistryTransaction::installed_family(const CsiIdentity &id) {
    const auto &inventory = impl->state("COMPONENTS").edit;
    const auto index = active_component_families(inventory);
    // A dependency may omit versionScope; nonSxS components hash it in.
    for (const S scope : {id.scope, S("nonSxS")}) {
        auto probe = id;
        probe.scope = scope;
        const S family = index + "\\" + probe.family_name();
        if (!inventory.has_key(family))
            continue;
        // Any version of the same major.minor line: NETFX4CLIENTCoreComp
        // 10.0.15928.129 requires NetFx4-ServiceModelReg_exe 4.0.15928.129,
        // while its own rollup ships 4.0.15928.121 and the image has 4.0.15912.0.
        const auto wanted = parse_version(id.version, 4);
        for (const auto &key : inventory.children(family)) {
            if (!key.starts_with("v!"))
                continue;
            auto flags = inventory.read(family + "\\" + key, "");
            const auto v = parse_version(key.substr(2), 4);
            if (flags && (number(flags) & 0xc0) == 0x40 && v[0] == wanted[0] && v[1] == wanted[1])
                return true;
        }
    }
    return false;
}
// Whether select_winner would keep a newer installed version (read only);
// `or_same`: or the very version is the winner already.
bool RegistryTransaction::newer_winner_installed(const CsiIdentity &id, bool or_same) {
    auto wanted = parse_version(id.version, 4);
    S branch = std::to_string(wanted[0]) + "." + std::to_string(wanted[1]);
    auto &edit = impl->state("SOFTWARE").edit;
    S family = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" + id.family_name();
    auto selected = edit.read(family + "\\" + branch, ""), current = edit.read(family, "");
    S scope = id.scope;
    for (auto &ch : scope)
        if (ch >= 'A' && ch <= 'Z')
            ch += 32;
    if (current && scope == "nonsxs") {
        auto active = parse_version(ascii_sz(current), 2);
        if (active[0] > wanted[0] || (active[0] == wanted[0] && active[1] > wanted[1]))
            return true;
    }
    if (selected) {
        auto prior = parse_version(ascii_sz(selected), 4);
        if (prior[0] == wanted[0] && prior[1] == wanted[1] && (prior > wanted || (or_same && prior == wanted)))
            return true;
    }
    return false;
}
bool RegistryTransaction::newer_branch_active(const CsiIdentity &id) {
    S scope = id.scope;
    for (auto &ch : scope)
        if (ch >= 'A' && ch <= 'Z')
            ch += 32;
    auto current = impl->state("SOFTWARE").edit.read(
        "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" + id.family_name(), "");
    if (scope != "nonsxs" || !current)
        return false;
    auto wanted = parse_version(id.version, 4);
    auto active = parse_version(ascii_sz(current), 2);
    return active[0] > wanted[0] || (active[0] == wanted[0] && active[1] > wanted[1]);
}
void RegistryTransaction::keep_installed_actions(const S &identity) { impl->retained_actions.insert(identity); }
void RegistryTransaction::flag_ngen_tickler(bool on) { ngen_tickler = on; }
void RegistryTransaction::defer_new_mofs(bool on) {
    if (on)
        deferred_new_mofs.emplace();
    else
        deferred_new_mofs.reset();
    language_pack_records.clear();
}
void RegistryTransaction::compile_deferred_mofs() {
    need(deferred_new_mofs.has_value(), "no deferred MOF compilation");
    for (auto &p : *deferred_new_mofs)
        impl->pending_mofs.push_back(std::move(p));
    deferred_new_mofs.reset();
}
void RegistryTransaction::defer_new_inbox_checks(bool on) {
    if (on)
        deferred_inbox_checks.emplace();
    else
        deferred_inbox_checks.reset();
}
void RegistryTransaction::verify_deferred_inbox_apps() {
    if (!deferred_inbox_checks.has_value())
        return;
    auto checks = std::move(*deferred_inbox_checks);
    deferred_inbox_checks.reset();
    if (checks.empty())
        return;
    auto &sw = impl->state("SOFTWARE").edit;
    const S root = "Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\InboxApplications";
    auto existing = sw.children(root);
    for (const auto &chk : checks) {
        if (!sw.has_key(root + "\\" + chk.leaf))
            throw std::runtime_error("new inbox application entry missing: " + chk.leaf);
        for (const auto &other : existing)
            need(folded(other) == folded(chk.leaf) ||
                     inbox_package_family(other, chk.version, true) != chk.family,
                 "another version of a new inbox application is registered");
    }
}
void RegistryTransaction::defer_new_driver_resources(bool on) {
    if (on)
        deferred_driver_resources.emplace();
    else
        deferred_driver_resources.reset();
}
void RegistryTransaction::verify_deferred_driver_resources(std::span<const uint8_t> dictionary) {
    if (!deferred_driver_resources.has_value())
        return;
    auto checks = std::move(*deferred_driver_resources);
    deferred_driver_resources.reset();
    if (checks.empty())
        return;
    impl->select_control();
    char cs[20];
    snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
    const S mui = S(cs) + "\\Control\\MUI\\UILanguages";
    const auto &inventory = impl->state("COMPONENTS").edit;
    const S index = active_component_families(inventory);
    std::set<S> resources;
    for (const auto &chk : checks)
        resources.insert(staged_localized_resource(inventory, index, impl->state("SYSTEM").edit, mui,
                                                   impl->state("SOFTWARE").edit, chk.request, chk.language,
                                                   chk.version, true));
    verify_registered_components(inventory, [&](const S &p) { return impl->disk.read(p, 256U << 20); }, resources,
                                 dictionary);
}
bool RegistryTransaction::select_winner(const CsiIdentity &id, const S &native_arch) {
    need(native_arch == "arm64" || native_arch == "amd64", "unsupported native winner view");
    auto wanted = parse_version(id.version, 4);
    S branch = std::to_string(wanted[0]) + "." + std::to_string(wanted[1]);
    // The native servicing engine owns one install map for all component
    // architectures. The architecture already participates in the family key.
    auto &edit = impl->state("SOFTWARE").edit;
    S family = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" + id.family_name();
    S group = family + "\\" + branch;
    auto selected = edit.read(group, ""), current = edit.read(family, "");
    S scope = id.scope;
    for (auto &ch : scope)
        if (ch >= 'A' && ch <= 'Z')
            ch += 32;
    bool nonsxs = scope == "nonsxs";
    if (selected)
        impl->previous_winners.try_emplace(id.store_name(), ascii_sz(selected));
    else if (current && nonsxs) {
        if (auto prev = edit.read(family + "\\" + ascii_sz(current), ""))
            impl->previous_winners.try_emplace(id.store_name(), ascii_sz(prev));
    }
    immutable(edit, group, id.version, {3, {1}});
    if (current && nonsxs) {
        auto active = parse_version(ascii_sz(current), 2);
        if (active[0] > wanted[0] || (active[0] == wanted[0] && active[1] > wanted[1])) {
            ++impl->newer_winners;
            ++impl->older_branches;
            return false;
        }
    }
    if (selected) {
        auto prior = parse_version(ascii_sz(selected), 4);
        need(prior[0] == wanted[0] && prior[1] == wanted[1], "winner belongs to another version branch");
        if (prior > wanted) {
            ++impl->newer_winners;
            return false;
        }
    }
    if (nonsxs)
        edit.set(family, "", reg_string(branch));
    edit.set(group, "", reg_string(id.version));
    ++impl->winners;
    return true;
}
namespace {
std::vector<S> installed_members(ServicingDisk &disk, std::span<const uint8_t> dictionary, const S &component) {
    auto *cache = disk.hive_cache();
    if (cache)
        if (auto it = cache->install_members.find(component); it != cache->install_members.end())
            return it->second;
    auto manifest = disk.read("/Windows/WinSxS/Manifests/" + component + ".manifest", 32U << 20);
    if (manifest.size() > 4 && !memcmp(manifest.data(), "DCM\1", 4))
        manifest = decode_manifest(dictionary, manifest);
    auto members = install_dependencies(manifest);
    if (cache)
        cache->install_members.emplace(component, members);
    return members;
}
} // namespace
std::vector<SupersededContent::Owner>
RegistryTransaction::missing_deployment_owners(std::span<const uint8_t> dictionary) {
    // Microsoft's 26200.8037 store: the c! marks of its 3951 deployments are exactly the
    // transitive install dependencies, 46647 with 4989 of nested deployments' members.
    const auto &edit = impl->state("COMPONENTS").edit;
    const S components = "DerivedData\\Components", deployments = "CanonicalData\\Deployments";
    std::map<S, std::vector<S>> members; // of the components that install others
    {
        std::vector<std::pair<S, Bytes>> batch;
        size_t batches_done = 0;
        auto parse = [&] {
            if (batch.empty())
                return;
            std::vector<std::vector<S>> found(batch.size());
            std::vector<std::exception_ptr> failed(batch.size());
            wt_spill::parallel_for(batch.size(), std::clamp(std::thread::hardware_concurrency(), 1U, 3U),
                                   [&](size_t i) {
                                       try {
                                           Bytes raw = std::move(batch[i].second);
                                           if (raw.size() > 4 && !memcmp(raw.data(), "DCM\1", 4))
                                               raw = decode_manifest(dictionary, raw);
                                           found[i] = install_dependencies(raw);
                                       } catch (...) {
                                           failed[i] = std::current_exception();
                                       }
                                   });
            for (size_t i = 0; i < batch.size(); ++i) {
                if (failed[i])
                    std::rethrow_exception(failed[i]);
                if (!found[i].empty())
                    members.emplace(std::move(batch[i].first), std::move(found[i]));
            }
            batch.clear();
            if ((++batches_done & 15U) == 0)
                wt_spill::trim_heap();
        };
        impl->disk.read_dir_files("/Windows/WinSxS/Manifests", ".manifest", 32U << 20,
                                  [&](std::string_view name, std::span<const uint8_t> data) {
                                      batch.emplace_back(folded(S(name.substr(0, name.size() - 9))),
                                                         Bytes(data.begin(), data.end()));
                                      if (batch.size() >= 64)
                                          parse();
                                  });
        parse();
    }
    wt_spill::trim_heap_deep();
    std::map<S, S> stored;             // folded component -> its key
    std::map<S, std::set<S>> holdings; // folded deployment -> folded components
    for (const auto &[name, owners] : edit.child_values(components, "c!")) {
        stored.emplace(folded(name), name);
        for (const auto &owner : owners)
            holdings[folded(owner.substr(2))].insert(folded(name));
    }
    wt_spill::trim_heap();
    std::vector<SupersededContent::Owner> missing;
    for (const auto &deployment : edit.children(deployments)) {
        auto appid = edit.read(deployments + "\\" + deployment, "appid");
        auto held = holdings.find(folded(deployment));
        if (!appid || appid->type != 3 || held == holdings.end())
            continue;
        const auto root = folded(CsiIdentity::from_app_id(S(appid->bytes.begin(), appid->bytes.end())).store_name());
        if (!held->second.contains(root)) // its own manifest is not in the store
            continue;
        const S binding = "c!" + deployment;
        const auto mark = edit.read(components + "\\" + stored.at(root), binding);
        need(bool(mark), "deployment does not own its component");
        std::vector<S> pending{root};
        std::set<S> seen;
        while (!pending.empty()) {
            const auto component = std::move(pending.back());
            pending.pop_back();
            if (!seen.insert(component).second)
                continue;
            if (!held->second.contains(component)) {
                // Windows scavenges components of an image that has booted: nothing to own.
                auto key = stored.find(component);
                if (key == stored.end())
                    continue;
                missing.push_back({key->second, binding, *mark});
            }
            if (auto next = members.find(component); next != members.end())
                for (const auto &name : next->second)
                    pending.push_back(folded(name));
        }
    }
    return missing;
}
void RegistryTransaction::stage_deployments(const CbsPayload &payload, const std::map<S, S> &external,
                                            bool install, std::span<const uint8_t> dictionary) {
    auto &edit = impl->state("COMPONENTS").edit;
    const S components = "DerivedData\\Components", deployments = "CanonicalData\\Deployments",
            catalogs = "CanonicalData\\Catalogs";
    // A 28000 (26H1) store keeps no component catalogs: no WinSxS\Catalogs, no
    // CanonicalData\Catalogs, no CatalogThumbprint on a deployment and no CT in
    // its versioned index entry; the package catalog in servicing\Packages signs
    // the deployment. The Microsoft-serviced 28000.2269 store, all 3429 deployments.
    const bool catalogless = !edit.has_key(catalogs);
    need(edit.has_key(components) && edit.has_key(deployments), "missing canonical CSI indexes");
    // Identify the reference representation on the target, using a real
    // component -> deployment -> catalog path with an intact catalog file.
    std::optional<HiveValue> forward, reverse;
    std::optional<S> separator;
    const int schema_key = (catalogless ? 2 : 0) | (install ? 1 : 0);
    auto *hcache = impl->disk.hive_cache();
    if (hcache) {
        if (auto it = hcache->deployment_schema.find(schema_key); it != hcache->deployment_schema.end()) {
            forward = HiveValue{it->second.forward_type, it->second.forward_bytes};
            if (it->second.has_reverse)
                reverse = HiveValue{it->second.reverse_type, it->second.reverse_bytes};
            separator = it->second.separator;
        }
    }
    if (!separator) {
        std::set<S> checked;
        size_t examined = 0;
        auto probe = [&](const S &component) {
            const auto key = components + "\\" + component;
            for (const auto &name : edit.values(key)) {
                if (!name.starts_with("c!") || !checked.insert(name).second)
                    continue;
                auto owner = deployments + "\\" + name.substr(2);
                if (!edit.has_key(owner))
                    continue;
                auto f = edit.read(key, name), t = edit.read(owner, "CatalogThumbprint");
                if (!f || !marker(*f) || bool(t) == catalogless)
                    continue;
                if (!catalogless) {
                    auto thumb = ascii_sz(t);
                    if (thumb.size() != 64 || thumb.find_first_not_of("0123456789abcdef") != thumb.npos)
                        continue;
                    auto r = edit.read(catalogs + "\\" + thumb, name);
                    if (!r || !marker(*r))
                        continue;
                    if (sha256(impl->disk.catalog(thumb)) != thumb)
                        throw std::runtime_error("catalog file differs from registered thumbprint");
                    reverse = *r;
                }
                forward = *f;
                for (auto &k : edit.values(owner)) {
                    if (!k.starts_with("s!CBS_"))
                        continue;
                    auto value = edit.read(owner, k);
                    if (!value)
                        continue;
                    auto mark = CbsSourceMark::parse(k, *value);
                    if (!mark)
                        continue;
                    // The cheap install pairing check comes before the bounded MUM reads,
                    // so staged-only deployments do not exhaust the budget.
                    if (install) {
                        auto paired = k;
                        paired[0] = 'i';
                        if (edit.read(owner, paired) != value)
                            continue;
                    }
                    if (++examined > 96)
                        return false;
                    std::vector<uint8_t> mum;
                    try {
                        mum = impl->disk.package_mum(mark->package);
                    } catch (const std::runtime_error &) {
                        continue;
                    }
                    if (!mum_names_deployment(mum, mark->package, mark->update, name.substr(2)))
                        continue;
                    separator = mark->separator;
                    return true;
                }
            }
            return false;
        };
        for (const auto &[_, component] : external)
            if (probe(component))
                break;
        if (!separator) {
            size_t count = 0;
            for (const auto &node : edit.children(components)) {
                if (probe(node))
                    break;
                if (++count == 4096) // registry reads only; MUM reads stay bounded by probe()
                    break;
            }
        }
        need(forward && (reverse || catalogless), "unsupported CSI reference/catalog representation");
        need(separator.has_value(),
             "no MUM-confirmed CBS installer source-reference schema in target store");
        if (hcache) {
            HiveCache::DeploymentSchema ds;
            ds.forward_type = forward->type;
            ds.forward_bytes = forward->bytes;
            if (reverse) {
                ds.has_reverse = true;
                ds.reverse_type = reverse->type;
                ds.reverse_bytes = reverse->bytes;
            }
            ds.separator = *separator;
            hcache->deployment_schema.emplace(schema_key, std::move(ds));
        }
    }
    const auto thumb = sha256(payload.catalog);
    std::map<S, const CbsComponent *> bundled;
    for (const auto &c : payload.components)
        bundled.emplace(c.identity, &c);
    if (!catalogless &&
        std::any_of(payload.deployment_roots.begin(), payload.deployment_roots.end(),
                    [&](const auto &r) { return bundled.contains(r.identity); }))
        impl->disk.catalog_link(payload.package_identity, thumb);
    for (const auto &[root, update, live, declared, by_component] : payload.deployment_roots) {
        auto entry = bundled.find(root);
        auto &id = entry == bundled.end() ? declared : entry->second->assembly;
        auto owner = id.deployment_name();
        auto binding = "c!" + owner;
        auto key = deployments + "\\" + owner;
        auto text = id.app_id();
        auto registered = edit.read(key, "CatalogThumbprint");
        const bool shared = entry != bundled.end() && registered && ascii_sz(registered) != thumb;
        const bool external_catalogless = !catalogless && entry == bundled.end() && !registered;
        auto same_appid = [](const std::optional<HiveValue> &v, const S &want) {
            if (!v || v->type != 3 || v->bytes.size() != want.size())
                return false;
            for (size_t i = 0; i < want.size(); ++i) {
                auto a = v->bytes[i], b = uint8_t(want[i]);
                if (a >= 'A' && a <= 'Z') a = uint8_t(a + 32);
                if (b >= 'A' && b <= 'Z') b = uint8_t(b + 32);
                if (a != b)
                    return false;
            }
            return true;
        };
        if (catalogless || external_catalogless) {
            need(!registered, "catalog thumbprint in a catalogless CSI store");
            if (entry == bundled.end()) {
                auto present = external.find(root);
                need(present != external.end() && declared.store_name() == root &&
                         same_appid(edit.read(key, "appid"), text) &&
                         edit.read(components + "\\" + present->second, binding) == forward,
                     "referenced deployment identity does not match the existing store");
                std::array<uint8_t, 32> member{};
                bool have_member = false;
                if (external_catalogless) {
                    auto digest = edit.read(components + "\\" + present->second, "S256H");
                    need(digest && digest->type == 3 && digest->bytes.size() == 32,
                         "missing manifest hash for catalogless external deployment");
                    std::copy(digest->bytes.begin(), digest->bytes.end(), member.begin());
                    have_member = true;
                }
                bool witnessed = false;
                unsigned checked = 0;
                for (auto &source : edit.values(key)) {
                    if (!source.starts_with("s!CBS_"))
                        continue;
                    auto data = edit.read(key, source);
                    auto mark = data ? CbsSourceMark::parse(source, *data) : std::nullopt;
                    if (!mark || ++checked > 256)
                        continue;
                    try {
                        auto mum = impl->disk.package_mum(mark->package);
                        if (!mum_names_deployment(mum, mark->package, mark->update, owner))
                            continue;
                        auto cat = impl->disk.read("/Windows/servicing/Packages/" + mark->package + ".cat",
                                                   64U << 20);
                        (void)verify_cbs_package_metadata(mark->package, mum, cat);
                        if (have_member && !catalog_contains_subject(cat, member))
                            continue;
                        witnessed = true;
                        break;
                    } catch (const std::runtime_error &) {
                        continue;
                    }
                }
                if (!witnessed)
                    throw std::runtime_error("no catalog-backed prior source for external deployment " + owner);
            } else
                immutable(edit, key, "appid", {3, {text.begin(), text.end()}});
        } else if (entry == bundled.end() || shared) {
            // The MUM can reference a deployment already supplied by Windows.
            // A bundled, identical driver can also have multiple catalog
            // owners. Verify the original binding before extending it.
            auto present = external.find(root);
            need((present != external.end() || shared) && declared.store_name() == root &&
                     same_appid(edit.read(key, "appid"), text),
                 "referenced deployment identity does not match the existing store");
            if (shared) {
                const auto &driver = *entry->second;
                // A non-driver deployment bundled by several packages (the IIS
                // *-commands deployments) gains one more catalog owner; its
                // components are verified like any other bundled component.
                if (install && live && !driver.driver_inf.empty()) {
                    // Several installed packages can name one identical driver.
                    // Prove it is already the actual active INF and WinSxS
                    // winner before adding another installed ownership edge.
                    auto revision = parse_version(id.version, 4);
                    const S branch = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" +
                                     id.family_name() + "\\" + std::to_string(revision[0]) + "." +
                                     std::to_string(revision[1]);
                    auto &sw = impl->state("SOFTWARE").edit;
                    auto inf = driver.files.find(driver.driver_inf);
                    const bool wow_driver = driver.assembly.arch == "x86" || driver.assembly.arch == "arm";
                    need(inf != driver.files.end() && inf->second.inf_file &&
                             sw.read(branch, "") == reg_string(id.version) &&
                             sw.read(branch, id.version) == HiveValue{3, {1}} &&
                             (wow_driver || impl->disk.member_projects_to(root, driver.driver_inf, "/Windows/INF")),
                         "shared active driver has no matching winner or INF projection");
                    verify_driver(driver);
                }
            }
            auto old_thumb = ascii_sz(registered);
            need(old_thumb.size() == 64 && old_thumb.find_first_not_of("0123456789abcdef") == S::npos,
                 "invalid original catalog thumbprint");
            auto original = impl->disk.catalog(old_thumb);
            need(sha256(original) == old_thumb, "referenced deployment catalog changed");
            auto node = components + "\\" + (shared ? root : present->second);
            auto f = edit.read(node, binding), r = edit.read(catalogs + "\\" + old_thumb, binding),
                 digest = edit.read(node, "S256H");
            need(f && r && marker(*f) && marker(*r) && digest && digest->type == 3 &&
                     digest->bytes.size() == 32,
                 "missing original deployment ownership or manifest hash");
            std::array<uint8_t, 32> member{};
            std::copy(digest->bytes.begin(), digest->bytes.end(), member.begin());
            need(catalog_contains_subject(original, member),
                 "original deployment catalog omits its manifest");
            bool witnessed = false;
            S witness_package, rejected, fallback_witness;
            unsigned checked = 0;
            for (auto &source : edit.values(key)) {
                if (!source.starts_with("s!CBS_"))
                    continue;
                auto data = edit.read(key, source);
                if (!data)
                    continue;
                auto mark = CbsSourceMark::parse(source, *data);
                if (!mark || ++checked > 256)
                    continue;
                // A staged-only source (s! without i!) proves the original catalog
                // as well: the 9457 reference installs the IUM-Events language
                // deployment through client-features-package00 while the IUM
                // package that first supplied it stays staged. The MUM and the
                // catalog are verified below either way.
                try {
                    auto mum = impl->disk.package_mum(mark->package);
                    if (!mum_names_deployment(mum, mark->package, mark->update, owner)) {
                        rejected += " [" + mark->package + ": not named]";
                        continue;
                    }
                    try {
                        (void)verify_cbs_package_metadata(mark->package, mum, original);
                    } catch (const std::runtime_error &e) {
                        // The primary catalog may belong to a package no longer
                        // in the store: hyperv-storage-vsp's 26100.1 deployment
                        // keeps 65ad6f67... while its sources are the staged
                        // 1150 and 7920 packages, whose MUMs are only in their
                        // own catalogs. The deployment manifest is in the primary
                        // catalog (checked above); a source signed by its own
                        // catalog witnesses it, and DISM adds KB5143899's 10248
                        // package beside them, leaving the thumbprint as it is.
                        auto cat =
                            impl->disk.read("/Windows/servicing/Packages/" + mark->package + ".cat", 64U << 20);
                        (void)verify_cbs_package_metadata(mark->package, mum, cat);
                        if (fallback_witness.empty())
                            fallback_witness = mark->package;
                        rejected += " [" + mark->package + ": " + e.what() + "]";
                        continue;
                    }
                    witnessed = true;
                    witness_package = mark->package;
                    break;
                } catch (const std::runtime_error &e) {
                    rejected += " [" + mark->package + ": " + e.what() + "]";
                    continue;
                }
            }
            if (!witnessed && !fallback_witness.empty()) {
                witnessed = true;
                witness_package = fallback_witness;
            }
            if (!witnessed)
                throw std::runtime_error("no catalog-backed prior source for external deployment " +
                                         owner + rejected.substr(0, 800));
            if (shared) {
                need(catalog_contains_subject(payload.catalog, member) &&
                         mum_names_deployment(payload.mum, payload.package_identity, update, owner),
                     "additional driver catalog or MUM omits its deployment");
                immutable(edit, catalogs + "\\" + thumb, binding, *reverse);
                // All supplying catalogs own this deployment, but it has
                // only one primary thumbprint. Preserve the choice of the
                // previous version, independent of package processing order.
                auto old = id;
                old.version = staged_family_version(
                    edit, active_component_families(edit) + "\\" + id.family_name(),
                    parse_version(id.version, 4), true);
                if (by_component) {
                    // The newest .NET Framework rollup's catalog (DISM KB5137282 on
                    // x64 26200.8037: all 484 deployments it shares with KB5066128).
                    edit.set(key, "CatalogThumbprint", reg_string(thumb));
                } else if (old.version.empty()) {
                    // New in this update: the catalog that first installed it
                    // stays primary, as for the base's multi-package deployments.
                    // A new driver too: on an online x64 26100 store, hidi3c.inf
                    // 9549 came with Package0412 and Package0419 of one update and
                    // kept 0412, the first to install it, as primary.
                    // A language pack's shared deployment takes the last
                    // package's catalog instead (DISM ja-JP: 16 of them, IIS
                    // WebServer-Package after AddOn, HypervisorPlatform after
                    // its prerequisite Vpci-VSP).
                    if (impl->superseded_components)
                        edit.set(key, "CatalogThumbprint", reg_string(thumb));
                } else {
                // Settles the primary from the sources of OLD: empty when done,
                // else why OLD names no primary family.
                auto settle = [&](const std::remove_cvref_t<decltype(id)> &old) -> S {
                auto parent = deployments + "\\" + old.deployment_name();
                auto old_binding = "c!" + old.deployment_name();
                auto old_component = components + "\\" + old.store_name();
                auto parent_thumb = ascii_sz(edit.read(parent, "CatalogThumbprint"));
                need(parent_thumb.size() == 64 &&
                         parent_thumb.find_first_not_of("0123456789abcdef") == S::npos,
                     "invalid shared driver predecessor thumbprint");
                auto primary = impl->disk.catalog(parent_thumb);
                auto hash = edit.read(old_component, "S256H");
                auto app = old.app_id();
                need(sha256(primary) == parent_thumb && hash && hash->type == 3 &&
                         hash->bytes.size() == 32 &&
                         edit.read(parent, "appid") == HiveValue{3, {app.begin(), app.end()}} &&
                         edit.read(old_component, old_binding) == f &&
                         edit.read(catalogs + "\\" + parent_thumb, old_binding) == r,
                     "unverified shared driver predecessor binding");
                std::copy(hash->bytes.begin(), hash->bytes.end(), member.begin());
                need(catalog_contains_subject(primary, member),
                     "shared driver predecessor manifest not signed");
                auto family = [](const S &package) {
                    return folded(package.substr(0, package.rfind('~')));
                };
                S primary_family, skipped;
                std::set<S> unpaired_families;
                for (const auto &name : edit.values(parent)) {
                    if (!name.starts_with("s!CBS_"))
                        continue;
                    auto value = edit.read(parent, name);
                    auto mark = value ? CbsSourceMark::parse(name, *value) : std::nullopt;
                    if (!mark) {
                        skipped += " [" + name + ": unparsed]";
                        continue;
                    }
                    if (install && live) {
                        auto installed = name;
                        installed[0] = 'i';
                        if (edit.read(parent, installed) != value) {
                            skipped += " [" + mark->package + ": unpaired]";
                            unpaired_families.insert(family(mark->package));
                            continue;
                        }
                    }
                    try {
                        auto mum = impl->disk.package_mum(mark->package);
                        if (!mum_names_deployment(mum, mark->package, mark->update,
                                                  old.deployment_name())) {
                            skipped += " [" + mark->package + ": not named]";
                            continue;
                        }
                        (void)verify_cbs_package_metadata(mark->package, mum, primary);
                    } catch (const std::runtime_error &e) {
                        skipped += " [" + mark->package + ": " + e.what() + "]";
                        continue;
                    }
                    auto role = family(mark->package);
                    need(primary_family.empty() || primary_family == role,
                         "ambiguous shared driver primary family");
                    primary_family = std::move(role);
                }
                // A predecessor whose only source is a staged package of one
                // family (hyperv-vid-deployment 1301, s! of HyperV-VID-Package
                // 1591 without i!) still names that family: KB5143899's
                // HyperV-VID-Package 10248 brings deployment 5074 again, and
                // DISM makes its catalog primary (d4dfb62b... in place of the
                // 7920 package's b2cb9fd2...).
                if (primary_family.empty() && unpaired_families.size() == 1)
                    primary_family = *unpaired_families.begin();
                // The previous primary may no longer own the deployment: its
                // package was renamed in this update (Package0312 became
                // Package0412 for vdrvroot). The reference then takes the
                // greater package name of the new owners, as the base did
                // (0312 over 0010).
                const bool renamed = !primary_family.empty() && primary_family != family(witness_package) &&
                                     primary_family != family(payload.package_identity);
                if (primary_family == family(payload.package_identity) ||
                    (renamed && family(payload.package_identity) > family(witness_package)))
                    edit.set(key, "CatalogThumbprint", reg_string(thumb));
                else if (renamed)
                    ; // the witness's catalog stays primary
                // Staged sources of several families and no installed one
                // (dual_c_firmware.inf 26100.1: s! of DriverClasses-Core-Package
                // 1 and Client-Desktop-Required-Package0010 1742, neither i!)
                // name no primary: KB5143899's DriverClasses-Core 9818 brings
                // the deployment again and DISM keeps its catalog (8e1cf369...).
                else if (primary_family.empty() && unpaired_families.size() > 1 &&
                         unpaired_families.contains(family(payload.package_identity)))
                    ;
                else if (primary_family.empty() || primary_family != family(witness_package))
                    return "shared driver primary family is not among the verified catalogs: " + old.deployment_name() +
                           " primary '" + primary_family + "' payload '" + family(payload.package_identity) +
                           "' witness '" + family(witness_package) + "'" + skipped.substr(0, 700);
                return S{};
                };
                auto error = settle(old);
                // The deployment itself may already be installed with a primary
                // of its own while the previous version's staged sources name
                // none: dual_halextintclpiodma.inf 4202 is installed by
                // Client-Desktop-Required-Package011120 8037 and BootableSKU-
                // Drivers-merged 7920 (whose catalog is primary); 1150 has only
                // staged sources of Package001020 and BootableSKU. KB5143899's
                // renamed Package001120 10248 brings 4202 again and DISM keeps
                // BootableSKU's catalog (its 10248 one, 4b634316..., once that
                // package comes).
                if (!error.empty())
                    try {
                        if (settle(id).empty())
                            error.clear();
                    } catch (const std::runtime_error &) {
                    }
                if (!error.empty())
                    throw std::runtime_error(error);
                }
            }
        } else {
            immutable(edit, key, "appid", {3, {text.begin(), text.end()}});
            immutable(edit, key, "CatalogThumbprint", reg_string(thumb));
            immutable(edit, catalogs + "\\" + thumb, binding, *reverse);
        }
        CbsSourceMark mark{payload.package_identity, update, *separator, {}};
        if (by_component) {
            // DISM's marks of KB5066128 and KB5137282 (1242 updates on x64) carry
            // "8" for a deployment of one component and "9" for one of two (native
            // and WOW64). Every arm64 deployment has one.
            need(entry != bundled.end(), "a component update's deployment is not in its package");
            const auto members = std::ranges::count_if(entry->second->dependencies,
                                                       [](const CbsDependency &d) { return d.install; });
            need(members == 1 || members == 2, "unsupported size of a component update's deployment");
            mark.detail = members == 1 ? "8" : "9";
        }
        immutable(edit, key, mark.key(), mark.data());
        // Every s! mark has an identical p! mark: in the 26200.8037 media (5895),
        // after DISM added KB5143899 to them (8348), in the Microsoft-serviced
        // 28000.2269 store (4503). Without it, and without i!, the scavenger of the
        // first boot deletes the deployment: enabling TelnetClient failed then.
        auto paired = mark.key();
        paired[0] = 'p';
        immutable(edit, key, paired, mark.data());
        ++impl->source_marks;
        if (install && live) {
            auto installed = mark.key();
            installed[0] = 'i';
            immutable(edit, key, installed, mark.data());
            ++impl->installed_marks;
        }
        // DISM /Enable-Feature and /Add-Package record an installed
        // deployment's catalog on its version index (CT, UTF-16 without
        // terminator) when it has none (Telnet-Client-Opt-Deployment-
        // LanguagePack zh-CN, OpenSSH-ServerOnly-Deployment 26100.1). A
        // language pack records it on its staged deployments too and keeps it
        // equal to the primary thumbprint (ja-JP: acpi.inf-languagepack and its
        // 733 peers, Containers-ApplicationGuard staged, c_usbfn shared). So does a
        // .NET Framework rollup (all 613 deployments of KB5137282).
        const bool language_pack = impl->superseded_components || by_component;
        if (!catalogless && !external_catalogless &&
            ((install && live && (impl->expand_store || impl->feature)) || language_pack) &&
            edit.has_key("DerivedData\\VersionedIndex")) {
            const auto version = active_component_families(edit) + "\\" + id.family_name() + "\\v!" + id.version;
            const auto primary = ascii_sz(edit.read(key, "CatalogThumbprint"));
            need(primary.size() == 64 && edit.has_key(version), "deployment has no version index");
            std::vector<uint8_t> wide;
            for (char ch : primary)
                wide.insert(wide.end(), {uint8_t(ch), 0});
            if (!edit.read(version, "CT") || language_pack)
                edit.set(version, "CT", HiveValue{3, std::move(wide)});
        }
        ++impl->deployments;
        if (entry == bundled.end())
            continue;
        std::vector<S> pending{root};
        std::set<S> seen, nested; // nested: members of the deployments the image already has
        while (!pending.empty()) {
            auto dep = std::move(pending.back());
            pending.pop_back();
            if (!seen.insert(dep).second)
                continue;
            auto here = bundled.find(dep);
            S target;
            if (here == bundled.end()) {
                auto found = external.find(dep);
                need(found != external.end() || nested.contains(dep), "CSI external dependency is not verified");
                target = found != external.end() ? found->second : folded(dep);
                // Windows may have scavenged a member of an image that has booted.
                if (found == external.end() && !edit.has_key(components + "\\" + target))
                    continue;
                // A deployment the update refers to without bringing it (UIRibbon-
                // Deployment, WHEA-Feature 26100.1 in Package04111 9457): its members
                // are this deployment's too.
                for (const auto &member : installed_members(impl->disk, dictionary, target)) {
                    nested.insert(member);
                    pending.push_back(member);
                }
            } else {
                target = here->second->identity;
                for (const auto &next : here->second->dependencies) {
                    // Language satellites are discovered independently of the
                    // neutral deployment. No concrete identity can be owned via '*'.
                    if (next.resource_satellite)
                        continue;
                    // A prerequisite must be present (checked when the component
                    // was resolved); it is not owned through this deployment.
                    if (next.payload_prerequisite)
                        continue;
                    if (!next.install)
                        throw std::runtime_error("conditional CSI dependency: " + target + " -> " + next.identity);
                    pending.push_back(next.identity);
                }
            }
            need(edit.has_key(components + "\\" + target), "missing CSI content record");
            immutable(edit, components + "\\" + target, binding, *forward);
            if ((impl->feature || impl->superseded_components || by_component) && dep == root) {
                // A deployment's own component carries CF 0xc (0x4c for a driver)
                // in the Microsoft-serviced store; DISM wrote 0xc for 26100's
                // OpenSSH-ServerOnly-Deployment, and for a language pack's 734
                // deployments (acpi.inf-languagepack, *-Deployment-LanguagePack) and
                // a .NET Framework rollup's (129 new ones of KB5137282).
                need(here != bundled.end() && here->second->driver_inf.empty(),
                     "Feature on Demand deployment is not a bundled non-driver component");
                immutable(edit, components + "\\" + target, "CF", reg_dword(0xc));
            }
            ++impl->ownership_edges;
        }
    }
}
void RegistryTransaction::register_staged_package(const CbsPayload &payload) {
    need(!payload.deployment_roots.empty() && impl->source_marks == payload.deployment_roots.size() &&
             impl->deployments == impl->source_marks && impl->assemblies == payload.components.size(),
         "cannot register a package before all deployments are staged");
    record_package_state(payload.package_identity, payload.self_update, 64);
}
void RegistryTransaction::register_staged_container(const S &id, bool self_update,
                                                    const std::vector<S> &children, bool top_level,
                                                    unsigned relation, bool self_owned) {
    need(!children.empty(), "empty CBS container");
    need(relation == 3 || relation == 4, "unsupported staged CBS owner relation");
    const uint32_t flags = uint32_t(relation) << 16;
    auto &edit = impl->state("SOFTWARE").edit;
    const S packages = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages\\";
    auto state = record_package_state(id, self_update, 64, top_level);
    for (auto &child : children) {
        need(child != id && child.find_first_of("/\\:") == child.npos, "invalid CBS child identity");
        auto current = number(edit.read(packages + child, "CurrentState"));
        need(current == 64 || current == 112 || current == 128,
             "cannot stage container before its contents");
        auto owners = packages + child + "\\Owners";
        const S &owner = self_owned ? child : id;
        auto mark = edit.read(owners, owner);
        // The high word records hidden package ownership. The low word
        // records the parent's state, independently of the child's state.
        if (!mark) {
            need(state == 64, "installed container is missing a child owner record");
            edit.set(owners, owner, reg_dword(flags | state));
        } else
            need(*mark == reg_dword(flags | state), "conflicting hidden CBS package owner");
        // A liberated payload is visible even while staged (a Home image's
        // ProfessionalEdition 8037 and SmbDirect-FOD-Package 8036: 0x40,
        // Visibility 1, owner mark 0x40040).
        if (relation == 4)
            edit.set(packages + child, "Visibility", reg_dword(1));
    }
}
void RegistryTransaction::register_installed_container(const S &id, bool self_update,
                                                       const std::vector<S> &children, unsigned relation,
                                                       bool visible, bool staged_children, bool self_owned) {
    need(relation >= 2 && relation <= 4, "unsupported CBS owner relation");
    auto flags = uint32_t(relation) << 16;
    need(!children.empty(), "empty installed CBS container");
    auto &edit = impl->state("SOFTWARE").edit;
    const S packages = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages\\";
    auto prior = edit.read(packages + id, "CurrentState");
    auto previous = prior ? number(prior) : 0;
    // Check the entire closure before recording its parent's install state.
    for (const auto &child : children) {
        need(child != id && child.find_first_of("/\\:") == child.npos, "invalid CBS child identity");
        auto state = number(edit.read(packages + child, "CurrentState"));
        if (state != 112 && state != 128 && !(staged_children && state == 64))
            throw std::runtime_error("CBS dependency has not been installed: " + child);
        auto mark = edit.read(packages + child + "\\Owners", self_owned ? child : id);
        if (previous == 112 || previous == 128)
            need(mark == reg_dword(flags | previous), "installed container has no matching owner edge");
        else if (mark)
            need(previous == 64 && mark == reg_dword(flags | 64),
                 "conflicting owner on promoted package");
    }
    auto current = record_package_state(id, self_update, 112, visible);
    if (visible) {
        auto key = packages + id + "\\Owners";
        auto own = edit.read(key, id);
        if (own)
            need(own == reg_dword(0x20070) || own == reg_dword(0x20080) ||
                     (previous == 64 && own == reg_dword(0x20040)),
                 "conflicting top-level CBS owner");
        if (!own || own == reg_dword(0x20040))
            edit.set(key, id, reg_dword(0x20000 | current));
    }
    for (const auto &child : children) {
        edit.set(packages + child + "\\Owners", self_owned ? child : id, reg_dword(flags | current));
        // A liberated payload is independently visible after the wrapper is
        // installed. Other hidden owners remain intact.
        if (relation == 4)
            edit.set(packages + child, "Visibility", reg_dword(1));
    }
}
void RegistryTransaction::register_mumx_container(const S &package) {
    need(std::count(package.begin(), package.end(), '~') == 4 && package.size() <= 200 &&
             package.find_first_of("/\\:*?\"<>|") == package.npos,
         "invalid MumX container name");
    auto &edit = impl->state("SOFTWARE").edit;
    const S key = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\MumXContainers\\" + package;
    edit.set(key, "ContainerName", reg_string(package));
    edit.set(key, "VerifySignature", reg_dword(1));
}
// The OptionalFeatures notification time, local time as DISM writes it
// ("2026/12/08/10:21:01").
static S feature_stamp() {
    char stamp[32];
    const auto now = std::time(nullptr);
    std::tm local{};
    need(localtime_r(&now, &local) && std::strftime(stamp, sizeof stamp, "%Y/%m/%d/%H:%M:%S", &local),
         "cannot format the feature change time");
    return stamp;
}
void RegistryTransaction::accept_superseded_components() {
    impl->superseded_components = true;
}
void RegistryTransaction::require_clean_mui_cache(const S &arch) {
    impl->select_control();
    impl->read_runtime(arch);
    char cmf[64];
    std::snprintf(cmf, sizeof cmf, "ControlSet%03u\\Control\\CMF", impl->control);
    auto &sys = impl->state("SYSTEM").edit;
    S key = cmf;
    auto base = sys.read(key + "\\BaseFolder", "SYSTEM");
    need(base && base->type == 1 &&
             folded(reg_text(*base)) == folded(impl->runtime.at("runtime.windows") + "\\rescache") &&
             sys.read(key + "\\Config", "SYSTEM") == reg_dword(0) && sys.has_key(key + "\\LatestIndex") &&
             sys.values(key + "\\LatestIndex").empty() && sys.children(key + "\\LatestIndex").empty() &&
             impl->disk.empty_system_mui_cache(),
         "active composite MUI cache needs regeneration");
}
void RegistryTransaction::expand_staged_store() {
    impl->expand_store = true;
}
void RegistryTransaction::select_feature(const S &package, const S &feature,
                                         const std::vector<std::pair<S, S>> &content) {
    need(!feature.empty() && feature.size() <= 256 && feature.find_first_of("/\\:") == S::npos,
         "invalid feature name");
    auto &edit = impl->state("SOFTWARE").edit;
    const S root = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\";
    const S pk = root + "Packages\\";
    auto state = number(edit.read(pk + package, "CurrentState"));
    need(state == 112 || state == 128, "feature package is not installed");
    const auto updates = pk + package + "\\Updates";
    // 255 (default), or 0 after a Disable-Feature.
    need(edit.read(updates, feature) == reg_dword(255) || edit.read(updates, feature) == reg_dword(0),
         "feature is not deselected");
    // A FOD owner staged by Disable-Feature (state 0x40, self edge 0x20040)
    // is installed again: the newest of its family that owns the content
    // becomes 0x70 (mark 0x30070), an older one superseded 0x50 (0x30050);
    // both own themselves with 0x20070.
    auto staged_owner = [&](const S &owner) {
        return number(edit.read(pk + owner, "CurrentState")) == 0x40 &&
               (edit.read(pk + owner + "\\Owners", owner) == reg_dword(0x20040) ||
                edit.read(pk + owner + "\\Owners", owner) == reg_dword(0x20070));
    };
    auto family = [](const S &package) { return folded(package.substr(0, package.rfind('~'))); };
    auto version = [](const S &package) { return parse_version(package.substr(package.rfind('~') + 1), 4); };
    std::map<std::pair<S, S>, S> newest; // (child, owner family) -> newest staged owner
    for (const auto &[owner, child] : content)
        if (staged_owner(owner)) {
            auto &n = newest[{folded(child), family(owner)}];
            if (n.empty() || version(owner) > version(n))
                n = owner;
        }
    std::map<S, uint32_t> owner_state;
    for (const auto &[owner, child] : content) {
        auto installed = number(edit.read(pk + child, "CurrentState"));
        need(installed == 112 || installed == 128, "feature content has not been installed");
        need(edit.read(pk + child + "\\Owners", owner) == reg_dword(0x30040),
             "unexpected feature content owner");
        uint32_t mark = 0x30070;
        if (auto it = newest.find({folded(child), family(owner)}); it != newest.end()) {
            const bool latest = folded(it->second) == folded(owner);
            mark = latest ? 0x30070 : 0x30050;
            auto &s = owner_state[owner];
            s = std::max<uint32_t>(s, latest ? 0x70 : 0x50);
        }
        edit.set(pk + child + "\\Owners", owner, reg_dword(mark));
    }
    for (const auto &[owner, state] : owner_state) {
        edit.set(pk + owner + "\\Owners", owner, reg_dword(0x20070));
        edit.set(pk + owner, "CurrentState", reg_dword(state));
        if (state == 0x70) {
            auto now = std::chrono::system_clock::now().time_since_epoch();
            using Ticks = std::chrono::duration<int64_t, std::ratio<1, 10000000>>;
            auto ticks = std::chrono::duration_cast<Ticks>(now).count() + 116444736000000000LL;
            edit.set(pk + owner, "InstallTimeLow", reg_dword(uint32_t(ticks)));
            edit.set(pk + owner, "InstallTimeHigh", reg_dword(uint32_t(uint64_t(ticks) >> 32)));
        }
    }
    edit.set(updates, feature, reg_dword(1));
    const auto note = root + "Notifications\\OptionalFeatures\\" + feature;
    edit.ensure(note);
    edit.set(note, "Selection", reg_dword(1));
    const auto stamp = feature_stamp();
    edit.set(note, "LastModified", reg_string(stamp));
    edit.set(root + "Notifications\\OptionalFeatures", "LastModified", reg_string(stamp));
}
void RegistryTransaction::deselect_feature(const S &package, const S &feature,
                                           const std::vector<std::pair<S, S>> &content) {
    need(!feature.empty() && feature.size() <= 256 && feature.find_first_of("/\\:") == S::npos,
         "invalid feature name");
    auto &edit = impl->state("SOFTWARE").edit;
    const S root = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\";
    const S pk = root + "Packages\\";
    auto state = number(edit.read(pk + package, "CurrentState"));
    need(state == 112 || state == 128, "feature package is not installed");
    const auto updates = pk + package + "\\Updates";
    need(edit.read(updates, feature) == reg_dword(1) || edit.read(updates, feature) == reg_dword(255),
         "feature is not selected");
    std::set<S> owners;
    for (const auto &[owner, child] : content) {
        need(number(edit.read(pk + child, "CurrentState")) == 0x70, "feature content is not installed");
        need(edit.read(pk + child + "\\Owners", owner) == reg_dword(0x30070),
             "unexpected feature content owner");
        edit.set(pk + child, "CurrentState", reg_dword(0x40));
        edit.set(pk + child + "\\Owners", owner, reg_dword(0x30040));
        owners.insert(owner);
    }
    std::set<S> wrappers;
    for (const auto &owner : owners) {
        const auto cut = owner.rfind('~');
        need(cut != S::npos, "invalid feature content owner");
        const auto family = folded(owner.substr(0, cut + 1));
        for (const auto &fod : edit.children(pk.substr(0, pk.size() - 1))) {
            if (!folded(fod).starts_with(family) || fod.find('~', family.size()) != S::npos)
                continue;
            const auto own = pk + fod + "\\Owners";
            bool wrapped = false;
            if (edit.read(own, fod) == reg_dword(0x20070)) {
                edit.set(own, fod, reg_dword(0x20040));
                wrapped = true;
            }
            for (const auto &name : edit.values(own)) {
                if ((number(edit.read(own, name)) >> 16) != 4)
                    continue;
                need(edit.has_key(pk + name + "\\Owners"), "missing FOD wrapper package");
                for (const auto &by : edit.values(pk + name + "\\Owners"))
                    need((number(edit.read(pk + name + "\\Owners", by)) >> 16) == 3,
                         "FOD wrapper has an unexpected owner");
                edit.retire_value(own, name, true);
                wrappers.insert(name);
                wrapped = true;
            }
            if (!wrapped)
                continue;
            edit.set(own, fod, reg_dword(0x20040));
            if (number(edit.read(pk + fod, "CurrentState")) == 0x70)
                edit.set(pk + fod, "CurrentState", reg_dword(0x40));
        }
    }
    for (const auto &wrapper : wrappers) {
        edit.delete_tree(pk + wrapper);
        const auto cut = wrapper.rfind('~');
        const auto index = root + "PackageIndex\\" + wrapper.substr(0, cut + 1) + "0.0.0.0";
        if (edit.has_key(index))
            (void)edit.retire_value(index, wrapper);
    }
    edit.set(updates, feature, reg_dword(0));
    const auto note = root + "Notifications\\OptionalFeatures\\" + feature;
    edit.ensure(note);
    edit.set(note, "Selection", reg_dword(0));
    const auto stamp = feature_stamp();
    edit.set(note, "LastModified", reg_string(stamp));
    edit.set(root + "Notifications\\OptionalFeatures", "LastModified", reg_string(stamp));
}
bool RegistryTransaction::retire_winner(const CsiIdentity &id) {
    return retire_winners(id.family_name(), {id.version}) != 0;
}
size_t RegistryTransaction::retire_winners(const S &family_name, const std::vector<S> &versions) {
    std::map<S, std::vector<S>> branches;
    for (const auto &version : versions) {
        const auto v = parse_version(version, 4);
        branches[std::to_string(v[0]) + "." + std::to_string(v[1])].push_back(version);
    }
    size_t retired = 0;
    for (const auto &[branch, gone] : branches)
        retired += retire_winner_branch(family_name, branch, gone);
    return retired;
}
size_t RegistryTransaction::retire_winner_branch(const S &family_name, const S &branch, const std::vector<S> &gone) {
    auto &edit = impl->state("SOFTWARE").edit;
    const S family = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners\\" + family_name;
    const S group = family + "\\" + branch;
    if (!edit.has_key(group))
        return 0;
    size_t retired = 0;
    for (const auto &version : gone)
        if (edit.read(group, version)) {
            (void)edit.retire_value(group, version, true);
            ++retired;
        }
    if (!retired)
        return 0;
    std::optional<decltype(parse_version(S(), 4))> best;
    S best_name;
    for (const auto &name : edit.values(group)) {
        if (name.empty())
            continue;
        auto v = parse_version(name, 4);
        if (!best || v > *best) {
            best = v;
            best_name = name;
        }
    }
    if (best) {
        // Mostly an older version goes and the newest stays the winner.
        if (const auto current = edit.read(group, ""); !current || ascii_sz(current) != best_name)
            edit.set(group, "", reg_string(best_name));
        return retired;
    }
    (void)edit.retire_value(group, "", true);
    if (auto current = edit.read(family, ""); current && ascii_sz(current) == branch)
        (void)edit.retire_value(family, "", true);
    ++impl->winners;
    return retired;
}
namespace {
const DeclaredKeysIndex &declared_keys(ServicingDisk &disk, std::span<const uint8_t> dictionary) {
    auto *cache = disk.hive_cache();
    need(cache && !dictionary.empty(), "registry uninstall needs the component store index");
    if (!cache->declared_index) {
        cache->declared_index = std::make_shared<DeclaredKeysIndex>();
        index_declared_keys(disk, dictionary, *cache->declared_index);
    }
    return *cache->declared_index;
}
// A declared machine key an uninstall can take back: below a hive's root (some manifests
// name HKLM\SOFTWARE itself), without a macro.
bool machine_subkey(const S &key) {
    const S lm = "hkey_local_machine\\";
    return ((key.starts_with(lm) && key.find('\\', lm.size()) != S::npos) || key.starts_with("hkey_classes_root\\")) &&
           key.find("$(") == S::npos;
}
// The native (amd64) parser leaves a component's publishers unmodelled; they are read
// back from its (decoded) manifest.
std::vector<EventProvider> component_publishers(const CbsComponent &c, std::span<const uint8_t> manifest) {
    if (c.event_providers.empty() && c.other_actions.contains("event provider registration"))
        return manifest_event_publishers(manifest);
    return c.event_providers;
}
} // namespace
size_t RegistryTransaction::uninstall_registry(const CbsComponent &c, std::span<const uint8_t> dictionary,
                                               const std::set<S> &leaving) {
    const auto &declared = declared_keys(impl->disk, dictionary);
    std::set<S> families;
    for (const auto &id : leaving)
        families.insert(store_family(id));
    const auto leaving_ids = declared.lookup_family_ids(families);
    auto manifest = impl->disk.read("/Windows/WinSxS/Manifests/" + c.identity + ".manifest", 32U << 20);
    if (manifest.size() >= 4 && !memcmp(manifest.data(), "DCM\1", 4))
        manifest = decode_manifest(dictionary, manifest);
    const auto registry = manifest_registry(manifest);
    std::vector<std::pair<S, std::set<S>>> keys(registry.begin(), registry.end());
    auto depth = [](const S &k) { // HKCR\X is HKLM\Software\Classes\X
        return std::count(k.begin(), k.end(), '\\') + (k.starts_with("hkey_classes_root\\") ? 2 : 0);
    };
    std::stable_sort(keys.begin(), keys.end(),
                     [&](const auto &a, const auto &b) { return depth(a.first) > depth(b.first); });
    size_t removed = 0;
    // HKCR\X and HKLM\Software\Classes\X name the same key.
    const S cr = "hkey_classes_root\\", classes = "hkey_local_machine\\software\\classes\\";
    auto shared = [&](const S &key) { return declared.has_family_outside(key, leaving_ids); };
    for (const auto &[key, declared_names] : keys) {
        if (!machine_subkey(key))
            continue;
        const auto names = impl->value_names(declared_names, c.assembly.arch);
        S alias;
        if (key.starts_with(cr))
            alias = classes + key.substr(cr.size());
        else if (key.starts_with(classes))
            alias = cr + key.substr(classes.size());
        const bool common = shared(key) || (!alias.empty() && shared(alias));
        if (key.starts_with("hkey_local_machine\\system\\currentcontrolset"))
            impl->select_control();
        auto t = machine_key_view(key, impl->control, c.assembly.arch);
        auto &e = impl->state(t.hive).edit;
        if (!e.has_key(t.key))
            continue;
        auto present = e.values(t.key);
        // A key other components also declare, or that holds their values,
        // stays; only the named values this component declared go
        // (ShellCompatibility\InboxApp "<hash>_Steps_Recorder_lnk_amd64.lnk":
        // DISM /Remove-Capability App.StepsRecorder, x64 26200.8037).
        if (common || !e.children(t.key).empty() ||
            !std::all_of(present.begin(), present.end(), [&](const S &n) { return names.contains(folded(n)); })) {
            const auto spared = impl->spared_values.find(folded(t.hive + "\\" + t.key));
            bool any = false;
            for (const auto &n : present)
                if (!n.empty() && names.contains(folded(n)) &&
                    (spared == impl->spared_values.end() || !spared->second.contains(folded(n)))) {
                    e.retire_value(t.key, n, true);
                    any = true;
                }
            removed += any;
            continue;
        }
        for (const auto &n : present)
            e.retire_value(t.key, n);
        if (present.empty())
            e.delete_empty_key(t.key);
        ++removed;
    }
    return removed;
}
size_t RegistryTransaction::uninstall_declarations(const CbsComponent &c, std::span<const uint8_t> dictionary) {
    auto &sw = impl->state("SOFTWARE").edit;
    size_t n = 0;
    const S tree = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree";
    for (const auto &t : c.tasks)
        if (sw.has_key(tree + t.uri) && !impl->spared.contains("task " + folded(t.uri))) {
            remove_task_registration(sw, t.uri);
            impl->disk.task_removed(t.uri);
            ++n;
        }
    const S winevt = "Microsoft\\Windows\\CurrentVersion\\WINEVT\\";
    // The native (amd64) parser leaves a component's publishers unmodelled;
    // read them back from its manifest.
    auto providers = c.event_providers;
    if (providers.empty() && c.other_actions.contains("event provider registration")) {
        auto manifest = impl->disk.read("/Windows/WinSxS/Manifests/" + c.identity + ".manifest", 32U << 20);
        if (manifest.size() >= 4 && !memcmp(manifest.data(), "DCM", 4))
            manifest = decode_manifest(dictionary, manifest);
        providers = component_publishers(c, manifest);
    }
    for (const auto &p : providers) {
        const S pub = winevt + "Publishers\\" + p.guid;
        if (!sw.has_key(pub) || impl->spared.contains("publisher " + folded(p.guid)))
            continue;
        need(sw.read(pub, "") == reg_string(p.provider), "WINEVT publisher belongs to another provider");
        for (const auto &ch : p.channels)
            if (!ch.imported && sw.has_key(winevt + "Channels\\" + ch.name))
                sw.retire_event_channel(ch.name, p.guid);
        impl->select_control();
        const auto loggers = event_loggers(impl->control);
        retire_event_loggers(impl->state(loggers.hive).edit, loggers.key, p.guid);
        sw.delete_tree(pub);
        ++n;
    }
    for (const auto &svc : c.services) {
        if (impl->spared.contains("service " + folded(svc.name)))
            continue;
        impl->select_control();
        auto key = machine_key_view("hkey_local_machine\\system\\currentcontrolset\\services\\" + folded(svc.name),
                                    impl->control, "amd64");
        auto &sys = impl->state(key.hive).edit;
        if (!sys.has_key(key.key))
            continue;
        sys.delete_tree(key.key);
        // svchost.exe -k GROUP [-p]: the group lists the service.
        const auto cmd = folded(svc.command);
        if (auto k = cmd.find("svchost.exe -k "); k != S::npos) {
            auto group = svc.command.substr(k + 15);
            group = group.substr(0, group.find(' '));
            remove_svchost_member(sw, group, svc.name);
        }
        ++n;
    }
    return n;
}
bool RegistryTransaction::installed_owner(const S &store_name) {
    auto &edit = impl->state("COMPONENTS").edit;
    const auto key = "DerivedData\\Components\\" + store_name;
    if (!edit.has_key(key))
        return true; // not stored here: leave its bookkeeping alone
    for (const auto &name : edit.values(key)) {
        if (!name.starts_with("c!"))
            continue;
        const auto deployment = "CanonicalData\\Deployments\\" + name.substr(2);
        if (!edit.has_key(deployment))
            continue;
        for (const auto &mark : edit.values(deployment))
            if (mark.starts_with("i!"))
                return true;
    }
    return false;
}
size_t RegistryTransaction::retire_installed_marks(const CbsPayload &payload, const S &package) {
    auto &edit = impl->state("COMPONENTS").edit;
    size_t n = 0;
    for (const auto &d : payload.deployment_roots) {
        if (!d.live)
            continue;
        const auto key = "CanonicalData\\Deployments\\" + d.assembly.deployment_name();
        size_t here = 0;
        for (const auto &name : edit.values(key)) {
            if (!name.starts_with("i!CBS_"))
                continue;
            auto value = edit.read(key, name);
            // An installed mark carries the name and data of its staged twin.
            auto mark = value ? CbsSourceMark::parse("s" + name.substr(1), *value) : std::nullopt;
            if (mark && folded(mark->package) == folded(package)) {
                (void)edit.retire_value(key, name, true);
                ++here;
            }
        }
        need(here == 1, "deployment has no installed mark of the package");
        n += here;
    }
    return n;
}
void RegistryTransaction::register_installed_leaf(const CbsPayload &payload) {
    auto expected = std::count_if(payload.deployment_roots.begin(), payload.deployment_roots.end(),
                                  [](const CbsDeployment &d) { return d.live; });
    need(!payload.deployment_roots.empty() && impl->installed_marks == size_t(expected) &&
             impl->source_marks == payload.deployment_roots.size() &&
             impl->assemblies == payload.components.size() &&
             impl->winners + (impl->superseded_components ? impl->newer_winners : impl->older_branches) ==
                 payload.live_components.size() &&
             (impl->superseded_components || impl->newer_winners == impl->older_branches),
         "incomplete deployment ownership or component winner set");
    // Advanced installers run only for live components; a staged component
    // (an IIS feature's genericCommands) only enters the store.
    for (const auto &component : payload.components)
        if (!component.other_actions.empty() && payload.live_components.contains(component.identity) &&
            !impl->retained_actions.contains(component.identity)) {
            S actions;
            for (const auto &a : component.other_actions)
                actions += (actions.empty() ? "" : ", ") + a;
            throw std::runtime_error("unfinished component actions in CBS installation: " + component.identity +
                                     ": " + actions);
        }
    record_package_state(payload.package_identity, payload.self_update, 112);
}
void RegistryTransaction::register_selected_package(const S &name, bool self_update,
                                                    const CbsPackageAction &action,
                                                    const CbsPayload *payload) {
    need(action.state == 64 || action.state == 112, "invalid selected package state");
    need(bool(payload) == !action.component_updates.empty(),
         "package component actions not accounted for");
    auto &edit = impl->state("SOFTWARE").edit;
    const S root = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\";
    const S pk = root + "Packages\\";
    for (const auto &[child, edge] : action.children) {
        need(edge.relation >= 2 && edge.relation <= 4 && (edge.request == 64 || edge.request == 112) &&
                 (edge.required == 64 || edge.required == 112) && child != name,
             "invalid selected ownership edge");
        auto actual = number(edit.read(pk + child, "CurrentState"));
        if (actual != edge.required && !(edge.required == 112 && actual == 128))
            throw std::runtime_error("selected child has not reached its required state: " + child);
        auto prior = edit.read(pk + child + "\\Owners", name);
        if (prior) {
            auto mark = number(prior);
            need(mark >> 16 == edge.relation &&
                     ((mark & 0xffff) == edge.request || ((mark & 0xffff) == 64 && edge.request == 112)),
                 "conflicting persisted package owner");
        }
    }
    if (payload) {
        if (action.state == 112)
            register_installed_leaf(*payload);
        else
            register_staged_package(*payload);
    } else
        record_package_state(name, self_update, action.state);
    for (const auto &[child, edge] : action.children) {
        edit.set(pk + child + "\\Owners", name, reg_dword((edge.relation << 16) | edge.request));
        // A liberated payload, or the child of a visible edge (a staged
        // Licenses-Professional: Visibility 1, owner mark 0x20040).
        if (edge.relation == 4 || edge.relation == 2)
            edit.set(pk + child, "Visibility", reg_dword(1));
    }
    register_package_indexes(name, action);
}
// DISM ja-JP: the pack has Baseline 1, and of its packages only
// Licenses-Professional ja-JP, whose neutral package the image shows, is
// visible (as zh-CN's is in the base).
void RegistryTransaction::register_language_pack(const S &root, const std::vector<S> &packages) {
    auto &edit = impl->state("SOFTWARE").edit;
    const S pk = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages\\";
    need(number(edit.read(pk + root, "CurrentState")) == 112, "language pack is not installed");
    edit.set(pk + root, "Baseline", reg_dword(1));
    std::set<S> visible;
    for (const auto &name : edit.children(pk.substr(0, pk.size() - 1))) {
        if (std::count(name.begin(), name.end(), '~') != 4 || edit.read(pk + name, "Visibility") != reg_dword(1))
            continue;
        auto state = number(edit.read(pk + name, "CurrentState"));
        auto f = folded(name);
        auto language = f.find('~', f.find('~', f.find('~') + 1) + 1);
        if ((state == 112 || state == 128) && f[language + 1] == '~')
            visible.insert(f.substr(0, language + 1)); // "<name>~<token>~<arch>~"
    }
    for (const auto &name : packages) {
        auto f = folded(name);
        auto language = f.find('~', f.find('~', f.find('~') + 1) + 1);
        need(language != S::npos, "invalid language pack package name");
        if (f != folded(root) && f[language + 1] != '~' && visible.contains(f.substr(0, language + 1)))
            edit.set(pk + name, "Visibility", reg_dword(1));
    }
}
// Each GAC assembly an installed component projects gets a change notification
// stamped with the install time, and the reference the .NET Framework setup
// holds on it (DISM ja-JP: 196 of each). A StoreContent
// member is listed as an isolated assembly by its identity (DISM ja-JP: the
// twelve License-*.Resources; the base image lists Editions-Professional).
void RegistryTransaction::register_fusion(const CbsComponent &c) {
    auto &edit = impl->state("SOFTWARE").edit;
    if (c.version_index_flags & 0x1000) {
        const auto text = c.assembly.app_id();
        edit.set("Microsoft\\Windows\\CurrentVersion\\SideBySide\\IsolatedSxSAssemblies", c.assembly.store_name(),
                 HiveValue{3, {text.begin(), text.end()}});
    }
    if (c.gac_assemblies.empty())
        return;
    // A component the image already has at this very version is not installed
    // again (KB5137282 carries 180 assemblies of the rollup before it unchanged:
    // DISM stamps and queues the 41 with a new version only).
    const auto before = impl->previous_winners.find(c.identity);
    const bool predecessor = before != impl->previous_winners.end();
    if (predecessor && before->second == c.assembly.version)
        return;
    gac_changed = true;
    // DISM ja-JP: a CLR 4 GAC install flags the ngen tickler of its side,
    // Installers\Ngen TicklerArchNative and (x86 GAC_32) TicklerArchWoW;
    // no language pack manifest declares <ngen>. So do KB5143899 and KB5137282.
    if (ngen_tickler && !impl->feature)
        for (const auto &[name, clr4] : c.gac_assemblies)
            if (clr4)
                impl->state("COMPONENTS").edit.set("Installers\\Ngen",
                                                   name.ends_with(",x86") ? "TicklerArchWoW" : "TicklerArchNative",
                                                   reg_dword(1));
    auto now = std::chrono::system_clock::now().time_since_epoch();
    using Ticks = std::chrono::duration<int64_t, std::ratio<1, 10000000>>;
    const auto ticks = uint64_t(std::chrono::duration_cast<Ticks>(now).count() + 116444736000000000LL);
    HiveValue stamp{3, {}};
    for (unsigned i = 0; i < 8; ++i)
        stamp.bytes.push_back(uint8_t(ticks >> (8 * i)));
    // CLR 4 references live under .NETFramework, CLR 2 ones (MMCEx.Resources
    // 3.0.0.0, Microsoft.Ink.Resources 6.1.0.0) under Microsoft\Fusion.
    const S references4 = "WOW6432Node\\Microsoft\\.NETFramework\\Fusion\\References",
            references2 = "WOW6432Node\\Microsoft\\Fusion\\References";
    // The assembly's own metadata spells the name (RegAsm.Resources for the
    // Regasm.resources manifest and file); the image's other satellites of it
    // (zh-HANS in the base) already carry that spelling, so it is taken from them.
    const S notifications = "Microsoft\\Fusion\\GACChangeNotification\\Default";
    std::map<S, S> spelled;
    if (edit.has_key(notifications))
        for (const auto &v : edit.values(notifications))
            if (auto comma = v.find(','); comma != S::npos)
                spelled.emplace(folded(v.substr(0, comma)), v.substr(0, comma));
    for (const auto &[declared, clr4] : c.gac_assemblies) {
        auto name = declared;
        if (auto it = spelled.find(folded(name.substr(0, name.find(',')))); it != spelled.end())
            name = it->second + name.substr(name.find(','));
        std::vector<S> f;
        for (size_t p = 0;;) {
            auto q = name.find(',', p);
            f.push_back(name.substr(p, q == S::npos ? S::npos : q - p));
            if (q == S::npos)
                break;
            p = q + 1;
        }
        need(f.size() == 5 && !f[0].empty() && f[0].size() <= 200 && f[0].find('\\') == S::npos &&
                 !f[1].empty() && f[3].size() == 16,
             "invalid GAC assembly name");
        edit.set("Microsoft\\Fusion\\GACChangeNotification\\Default", name, stamp);
        const auto &references = clr4 ? references4 : references2;
        if (edit.has_key(references))
            edit.set(references + "\\" + f[0] + ", Version=" + f[1] + ", Culture=" +
                         (f[2].empty() ? S("Neutral") : f[2]) + ", PublicKeyToken=" + f[3] +
                         ", processorArchitecture=" + f[4] + "\\{2EC93463-B0C3-45E1-8364-327E96AEA856}",
                     "{71F8EFBF-09AF-418D-91F1-52707CDFA274}", reg_string(".NET Framework Redist Setup"));
        // The native image of the replaced assembly goes and one of the new comes
        // (KB5143899 and KB5137282 with DISM: an msil assembly on both sides of an
        // x64 image). An arm64 image has WINARM64 and WIN64 queues; its WIN32 one is
        // empty, and stays so.
        const auto image = c.native_images.find(declared);
        if (image == c.native_images.end())
            continue;
        const auto &[parameter, only_64bit] = image->second;
        const S assembly = " \"" + f[0] + ", Version=" + f[1] + ", Culture=" + (f[2].empty() ? S("Neutral") : f[2]) +
                           ", PublicKeyToken=" + f[3] + ", processorArchitecture=" + f[4] + "\" ";
        std::vector<S> commands;
        if (predecessor)
            commands.push_back("uninstall" + assembly + parameter.substr(0, parameter.find("/queue")));
        commands.push_back("install" + assembly + parameter);
        for (const auto &[side, arch] : {std::pair<S, S>{"WIN32", "x86"}, {"WIN64", "amd64"}, {"WINARM64", "arm64"}}) {
            if (f[4] != arch && (f[4] != "msil" || (only_64bit && side == "WIN32")))
                continue;
            if (!edit.has_key(ngen_queue + side + "\\Default") ||
                edit.children(ngen_queue + side + "\\Default").empty())
                continue;
            queue_native_images(edit, side, commands);
            native_image_queues.insert(side);
        }
    }
}
// CSI skips a cleanup while LastScavengeCookie equals PublisherPolicyChangeTime
// ("Store coherency cookie matches last scavenge cookie"), as it does in every
// image Microsoft builds. DISM adding KB5143899 to 26200.8037 sets the latter to
// the current time, MaintenanceFlags to 0, and deletes both LastScavenge values.
void RegistryTransaction::store_changed() {
    const S sxs = "Microsoft\\Windows\\CurrentVersion\\SideBySide";
    auto &edit = impl->state("SOFTWARE").edit;
    if (!edit.has_key(sxs))
        return;
    using Ticks = std::chrono::duration<int64_t, std::ratio<1, 10000000>>;
    const auto now =
        uint64_t(std::chrono::duration_cast<Ticks>(std::chrono::system_clock::now().time_since_epoch()).count()) +
        116444736000000000ULL;
    HiveValue filetime{11, {}};
    for (unsigned i = 0; i < 8; ++i)
        filetime.bytes.push_back(uint8_t(now >> (8 * i)));
    edit.set(sxs, "PublisherPolicyChangeTime", filetime);
    edit.set(sxs, "MaintenanceFlags", reg_dword(0));
    edit.retire_value(sxs, "LastScavengeCookie", true);
    edit.retire_value(sxs, "LastScavengeFlags", true);
}
// DISM ends its queue entries with "update /queue" and the 29 assemblies the
// framework keeps in PersistedPriorities, in their order, on each side.
bool RegistryTransaction::finish_fusion() {
    if (!std::exchange(gac_changed, false))
        return false;
    auto &edit = impl->state("SOFTWARE").edit;
    const S notifications = "Microsoft\\Fusion\\GACChangeNotification\\Default";
    for (const S name : {"StoreChangeID", "StoreChangeIDFor32BitProcesses", "StoreChangeIDFor64BitProcesses"})
        if (auto count = edit.read(notifications, name))
            edit.set(notifications, name, reg_dword(number(count) + 1));
    for (const auto &side : std::exchange(native_image_queues, {})) {
        std::vector<S> commands{"update /queue"};
        const S priorities = ngen_queue + side + "\\PersistedPriorities";
        std::map<unsigned, S> ordered;
        if (edit.has_key(priorities))
            for (const auto &name : edit.values(priorities)) {
                unsigned n = 0;
                auto [end, error] = std::from_chars(name.data(), name.data() + name.size(), n);
                if (error == std::errc{} && end == name.data() + name.size())
                    ordered.emplace(n, ascii_sz(edit.read(priorities, name)));
            }
        for (auto &[_, command] : ordered)
            commands.push_back(std::move(command));
        queue_native_images(edit, side, commands);
    }
    return true;
}
void RegistryTransaction::register_package_indexes(const S &name, const CbsPackageAction &action) {
    auto &edit = impl->state("SOFTWARE").edit;
    const S root = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\";
    const S pk = root + "Packages\\";
    // These are discovery indexes, not the actual enabled/disabled state.
    for (const auto &[parent, mode] : action.detect_packages)
        immutable(edit, root + "PackageDetect\\" + parent + "~0.0.0.0", name, reg_dword(mode));
    for (const auto &update : action.detect_updates)
        immutable(edit, root + "UpdateDetect\\" + update, name, reg_dword(0));
    for (const auto &[family, updates] : action.detect_components)
        for (const auto &[update, version] : updates)
            immutable(edit, root + "ComponentDetect\\" + family, name + "." + update, reg_string(version));
    for (const auto &update : action.selectable)
        immutable(edit, pk + name + "\\Updates", update, reg_dword(255));
    for (const auto &[cap, identity] : action.capabilities)
        immutable(edit, root + "CapabilityIndex\\" + cap, name, reg_string(identity));
    for (const auto &[cap, identity] : action.capability_dependencies)
        immutable(edit, root + "CapabilityIndex\\" + cap + "\\Dependencies", name, reg_string(identity));
}
void RegistryTransaction::register_feature_install() {
    impl->feature = true;
}
void RegistryTransaction::register_feature_container(const S &id, bool self_update,
                                                     const std::vector<S> &children,
                                                     const std::vector<S> &superseded,
                                                     const CbsPackageAction &indexes, bool top_level,
                                                     bool baseline) {
    auto &edit = impl->state("SOFTWARE").edit;
    const S packages = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages\\";
    const bool fresh = !edit.has_key(packages + id);
    for (const auto &child : superseded) {
        need(child != id && child.find_first_of("/\\:") == child.npos, "invalid CBS child identity");
        auto state = number(edit.read(packages + child, "CurrentState"));
        if (state != 64 && state != 80)
            throw std::runtime_error("superseded CBS dependency is neither Staged nor Superseded: " + child);
        auto mark = edit.read(packages + child + "\\Owners", id);
        need(!mark || mark == reg_dword(0x30070), "conflicting owner on superseded package");
    }
    register_installed_container(id, self_update, children, 3, top_level);
    if (fresh && baseline)
        edit.set(packages + id, "Baseline", reg_dword(1));
    // A staged version the installed package now owns, beside its newer
    // installed version, becomes Superseded (DISM 26100 OpenSSH-Server: LibreSSL
    // and OpenSSH-Common 26100.1 go 0x40 -> 0x50 with 26100.7705 installed).
    for (const auto &child : superseded) {
        edit.set(packages + child + "\\Owners", id, reg_dword(0x30070));
        if (number(edit.read(packages + child, "CurrentState")) == 64)
            edit.set(packages + child, "CurrentState", reg_dword(0x50));
    }
    register_package_indexes(id, indexes);
}
uint32_t RegistryTransaction::record_package_state(const S &id, bool self_update, uint32_t desired,
                                                   bool visible) {
    need(!id.empty() && id.size() <= 250 && std::count(id.begin(), id.end(), '~') == 4 &&
             id.find_first_of("/\\:") == id.npos,
         "invalid CBS package key");
    auto &edit = impl->state("SOFTWARE").edit;
    const S root = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\";
    need(edit.has_key(root + "Packages") && edit.has_key(root + "PackageIndex"),
         "incomplete CBS package store");
    const auto key = root + "Packages\\" + id;
    const auto index = root + "PackageIndex\\" + id.substr(0, id.rfind('~') + 1) + "0.0.0.0";
    auto state = edit.read(key, "CurrentState");
    auto current = state ? number(state) : 0U;
    need(!edit.has_key(key) || state.has_value(), "existing CBS package is missing its state");
    // Never repair pending/superseded state by converting it into a staged package.
    need(current == 0 || current == 64 || current == 112 || current == 128,
         "unsupported existing CBS package state");
    if (!current) {
        edit.set(key, "InstallName", reg_string(id + ".mum"));
        edit.set(key, "InstallClient", reg_string("wintool"));
        edit.set(key, "SelfUpdate", reg_dword(self_update));
        // A top-level servicing package is visible; hidden wrappers and
        // shared payloads keep their subordinate visibility.
        edit.set(key, "Visibility", reg_dword(visible ? 1 : 2));
        current = 64;
    }
    if (desired == 112 && current == 64) {
        // CBS records installation time as a split Windows FILETIME. A
        // repeated install must retain the time and pre-existing package owner.
        auto now = std::chrono::system_clock::now().time_since_epoch();
        using Ticks = std::chrono::duration<int64_t, std::ratio<1, 10000000>>;
        auto ticks = std::chrono::duration_cast<Ticks>(now).count() + 116444736000000000LL;
        need(ticks >= 0, "invalid package installation time");
        edit.set(key, "InstallTimeLow", reg_dword(uint32_t(ticks)));
        edit.set(key, "InstallTimeHigh", reg_dword(uint32_t(uint64_t(ticks) >> 32)));
        current = 112;
    }
    immutable(edit, index, id, reg_dword(0));
    edit.set(key, "CurrentState", reg_dword(current));
    impl->package_state = current;
    impl->staged_identity = id;
    return current;
}
unsigned RegistryTransaction::supersede_installed_packages() {
    auto &edit = impl->state("SOFTWARE").edit;
    const S packages = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages\\";
    // An installed newer version of a package supersedes the older ones of the
    // same family (name, token, architecture and language): CBS records them
    // as Superseded (0x50) until component cleanup removes them.
    std::map<S, std::vector<std::pair<std::array<unsigned, 4>, S>>> families;
    for (const auto &name : edit.children(packages.substr(0, packages.size() - 1))) {
        auto pos = name.rfind('~');
        if (pos == S::npos || std::count(name.begin(), name.end(), '~') != 4)
            continue;
        auto state = edit.read(packages + name, "CurrentState");
        if (!state || number(state) != 112)
            continue;
        families[folded(name.substr(0, pos))].emplace_back(parse_version(name.substr(pos + 1), 4), name);
    }
    unsigned superseded = 0;
    for (auto &[family, versions] : families) {
        if (versions.size() < 2)
            continue;
        std::sort(versions.begin(), versions.end());
        for (size_t i = 0; i + 1 < versions.size(); ++i)
            if (versions[i].first < versions.back().first) {
                edit.set(packages + versions[i].second, "CurrentState", reg_dword(0x50));
                ++superseded;
            }
    }
    // A package is also superseded with the last of its installed owners (a package can
    // own itself). KB5143899 on x64 26200.8037 has 28 such packages, client-desktop-
    // required-package05~...~8037 and those below it: their new parent no longer names
    // them, and none has a newer version.
    struct Record {
        S name;
        uint32_t state = 0;
        std::vector<std::pair<S, uint32_t>> owners;
    };
    std::map<S, Record> records;
    for (const auto &name : edit.children(packages.substr(0, packages.size() - 1))) {
        auto state = edit.read(packages + name, "CurrentState");
        if (!state)
            continue;
        Record r{name, number(state), {}};
        const auto key = packages + name + "\\Owners";
        if (edit.has_key(key))
            for (const auto &owner : edit.values(key))
                if (auto mark = edit.read(key, owner); mark && mark->type == 4 && mark->bytes.size() == 4)
                    r.owners.emplace_back(owner, number(mark));
        records.emplace(folded(name), std::move(r));
    }
    auto gone = [&](const S &owner) { // an owner without a record is left alone
        auto it = records.find(folded(owner));
        return it != records.end() && (it->second.state == 0x50 || it->second.state == 0x40);
    };
    for (bool again = true; again;) {
        again = false;
        for (auto &[key, r] : records)
            if (r.state == 0x70 && !r.owners.empty() &&
                std::all_of(r.owners.begin(), r.owners.end(),
                            [&](const auto &o) { return folded(o.first) != key && gone(o.first); })) {
                edit.set(packages + r.name, "CurrentState", reg_dword(0x50));
                r.state = 0x50;
                ++superseded;
                again = true;
            }
    }
    // The mark a superseded owner holds on a package says so too, whatever the state of
    // the package; those for staged content (0x30040, 0x4007x) stay.
    for (const auto &[key, r] : records)
        for (const auto &[owner, mark] : r.owners) {
            auto it = records.find(folded(owner));
            if (it != records.end() && it->first != key && it->second.state == 0x50 &&
                (mark == 0x30070 || mark == 0x20070))
                edit.set(packages + r.name + "\\Owners", owner, reg_dword(mark - 0x20));
        }
    return superseded;
}
// In a store DISM serviced (x64 26200.8037, then KB5143899), a superseded package holds no
// i! mark, and the Winners are exactly the versions of the components that a deployment
// with an i! mark holds: 16691 families before, 16750 after. The 61 families that lost
// their last holder lost their winner, files and registrations with it.
SupersededContent RegistryTransaction::superseded_content(
    std::span<const uint8_t> dictionary, const std::function<S(const SupersededContent::Component &)> &blocker) {
    const auto &sw = impl->state("SOFTWARE").edit;
    const auto &edit = impl->state("COMPONENTS").edit;
    const S packages = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages",
            deployments = "CanonicalData\\Deployments", components = "DerivedData\\Components";
    std::set<S> superseded;
    for (const auto &name : sw.children(packages))
        if (sw.read(packages + "\\" + name, "CurrentState") == reg_dword(0x50))
            superseded.insert(folded(name));
    SupersededContent out;
    // Without these a component an installed deployment needs could look unused.
    out.owners = missing_deployment_owners(dictionary);
    wt_spill::trim_heap_deep();
    std::map<S, std::vector<S>> unmarked; // component -> the c! marks it lacks
    for (const auto &o : out.owners)
        unmarked[o.component].push_back(o.binding);
    std::set<S> staying;       // deployments with an installed mark left
    std::map<S, S> leaving;    // the others, lowercase to their spelling
    for (auto &[deployment, names] : edit.child_values(deployments, "i!")) {
        if (names.empty())
            continue;
        std::vector<S> old;
        for (const auto &name : names) {
            auto value = edit.read(deployments + "\\" + deployment, name);
            // An installed mark carries the name and data of its staged twin.
            auto mark = value ? CbsSourceMark::parse("s" + name.substr(1), *value) : std::nullopt;
            if (mark && superseded.contains(folded(mark->package)))
                old.push_back(name);
        }
        if (old.size() == names.size())
            leaving.emplace(folded(deployment), deployment);
        else
            staying.insert(folded(deployment));
        if (!old.empty())
            out.marks.emplace(deployment, std::move(old));
    }
    struct Stored {
        S name;
        bool held; // by a deployment that stays
        std::vector<S> holders; // deployments that leave
        std::array<unsigned, 4> version{};
        CsiIdentity assembly;
    };
    std::vector<Stored> stored;
    std::set<S> affected; // families (without the hash) with a version to look at
    for (auto &[name, owners] : edit.child_values(components, "c!")) {
        if (auto more = unmarked.find(name); more != unmarked.end())
            owners.insert(owners.end(), more->second.begin(), more->second.end());
        Stored s{name, false, {}, {}, {}};
        for (const auto &owner : owners) {
            const auto deployment = folded(owner.substr(2));
            if (staying.contains(deployment))
                s.held = true;
            else if (leaving.contains(deployment))
                s.holders.push_back(deployment);
        }
        if (s.held)
            out.live.emplace(folded(name), name);
        else if (s.holders.empty())
            continue;
        else
            affected.insert(store_family(name));
        stored.push_back(std::move(s));
    }
    unmarked.clear();
    wt_spill::trim_heap();
    std::map<S, std::vector<Stored *>> families;
    for (auto &s : stored) {
        if (!affected.contains(store_family(s.name)))
            continue;
        auto identity = edit.read(components + "\\" + s.name, "identity");
        need(identity && identity->type == 3, "component without identity");
        s.assembly = CsiIdentity::from_app_id(S(identity->bytes.begin(), identity->bytes.end()));
        need(folded(s.assembly.store_name()) == folded(s.name), "component identity does not name its key");
        s.version = parse_version(s.assembly.version, 4);
        families[s.assembly.family_name()].push_back(&s);
    }
    for (auto &[_, versions] : families)
        std::sort(versions.begin(), versions.end(), [](const auto *a, const auto *b) { return a->version > b->version; });
    std::set<S> keep; // leaving deployments that stay after all
    auto held = [&](const Stored &s) {
        return s.held || std::any_of(s.holders.begin(), s.holders.end(), [&](const S &d) { return keep.contains(d); });
    };
    for (bool again = true; again;) {
        again = false;
        for (const auto &[_, versions] : families) {
            const auto &top = *versions.front();
            if (held(top))
                continue;
            // CSI would go back to an older version still held; that is not modelled.
            const bool older = std::any_of(versions.begin(), versions.end(), [&](const auto *s) { return held(*s); });
            const auto why = older ? S("an older version stays installed") : blocker({top.name, top.assembly});
            if (why.empty())
                continue;
            keep.insert(top.holders.begin(), top.holders.end());
            out.kept.emplace_back(top.name, why);
            again = true;
        }
    }
    for (const auto &d : keep)
        out.marks.erase(leaving.at(d));
    for (const auto &[_, versions] : families) {
        bool any = false;
        for (const auto *s : versions) {
            if (held(*s)) {
                any = true;
                out.live.emplace(folded(s->name), s->name);
            } else
                out.retired.push_back({s->name, s->assembly});
        }
        if (!any)
            out.uninstalled.push_back({versions.front()->name, versions.front()->assembly});
    }
    // A family with every version held but through kept deployments only is live as well.
    for (const auto &s : stored)
        if (held(s))
            out.live.emplace(folded(s.name), s.name);
    return out;
}
size_t RegistryTransaction::retire_superseded_content(const SupersededContent &content) {
    auto &edit = impl->state("COMPONENTS").edit;
    for (const auto &o : content.owners)
        edit.set("DerivedData\\Components\\" + o.component, o.binding, o.mark);
    for (const auto &[deployment, names] : content.marks)
        for (const auto &name : names)
            (void)edit.retire_value("CanonicalData\\Deployments\\" + deployment, name, true);
    std::map<S, std::vector<S>> families;
    for (const auto &c : content.retired)
        families[c.assembly.family_name()].push_back(c.assembly.version);
    size_t winners = 0;
    for (const auto &[family, versions] : families)
        winners += retire_winners(family, versions);
    return winners;
}
std::map<S, std::vector<S>> RegistryTransaction::live_file_owners(const SupersededContent &content,
                                                                  const std::set<S> &references) {
    std::map<S, std::vector<S>> out;
    if (references.empty())
        return out;
    for (const auto &[name, files] : impl->state("COMPONENTS").edit.child_values("DerivedData\\Components", "f!"))
        if (content.live.contains(folded(name)))
            for (const auto &file : files)
                if (references.contains(file))
                    out[file].push_back(name);
    return out;
}
void RegistryTransaction::spare_live_declarations(const std::vector<CbsComponent> &leaving,
                                                  std::span<const uint8_t> dictionary,
                                                  const SupersededContent &content) {
    impl->select_control();
    const S dir = "/Windows/WinSxS/Manifests";
    auto decoded = [&](Bytes manifest) {
        if (manifest.size() >= 4 && !memcmp(manifest.data(), "DCM\1", 4))
            manifest = decode_manifest(dictionary, manifest);
        return manifest;
    };
    auto view = [&](const S &key, const S &arch) {
        auto t = machine_key_view(key, impl->control, arch);
        return folded(t.hive + "\\" + t.key);
    };
    // 1. Values: the live versions of the other families that declare one of the keys.
    const auto &declared = declared_keys(impl->disk, dictionary);
    std::set<S> families;
    for (const auto &c : leaving)
        families.insert(store_family(c.identity));
    const auto own = declared.lookup_family_ids(families);
    std::set<uint32_t> others;
    std::set<S> views;
    const S cr = "hkey_classes_root\\", classes = "hkey_local_machine\\software\\classes\\";
    std::vector<std::pair<S, S>> needles; // what a live manifest may name, and its text
    for (const auto &c : leaving) {
        const auto manifest = decoded(impl->disk.read(dir + "/" + c.identity + ".manifest", 32U << 20));
        for (const auto &[key, _] : manifest_registry(manifest)) {
            if (!machine_subkey(key))
                continue;
            views.insert(view(key, c.assembly.arch));
            declared.families_outside(key, own, others);
            if (key.starts_with(cr))
                declared.families_outside(classes + key.substr(cr.size()), own, others);
            else if (key.starts_with(classes))
                declared.families_outside(cr + key.substr(classes.size()), own, others);
        }
        for (const auto &t : c.tasks)
            needles.emplace_back("task " + folded(t.uri), folded(t.uri));
        for (const auto &s : c.services)
            needles.emplace_back("service " + folded(s.name), "\"" + folded(s.name) + "\"");
        for (const auto &p : component_publishers(c, manifest))
            needles.emplace_back("publisher " + folded(p.guid), folded(p.guid));
    }
    std::set<S> other_families;
    for (const auto &[family, id] : declared.family_ids)
        if (others.contains(id))
            other_families.insert(family);
    for (const auto &[_, name] : content.live) {
        if (!other_families.contains(store_family(name)))
            continue;
        const auto arch = name.substr(0, name.find('_'));
        for (const auto &[key, names] :
             manifest_registry(decoded(impl->disk.read(dir + "/" + name + ".manifest", 32U << 20)))) {
            if (!machine_subkey(key))
                continue;
            const auto at = view(key, arch);
            if (views.contains(at))
                impl->spared_values[at].merge(impl->value_names(names, arch));
        }
    }
    // 2. Tasks, services and publishers: any live manifest that names one.
    std::sort(needles.begin(), needles.end());
    needles.erase(std::unique(needles.begin(), needles.end()), needles.end());
    if (needles.empty())
        return;
    std::vector<Bytes> batch;
    std::mutex found;
    size_t batches_done = 0;
    auto search = [&] {
        if (batch.empty())
            return;
        wt_spill::parallel_for(batch.size(), std::clamp(std::thread::hardware_concurrency(), 1U, 3U), [&](size_t i) {
            const auto manifest = decoded(std::move(batch[i]));
            const auto text = folded(S(manifest.begin(), manifest.end()));
            const bool services = text.find("servicedata") != S::npos;
            for (const auto &[what, needle] : needles)
                if ((services || !what.starts_with("service ")) && text.find(needle) != S::npos) {
                    std::lock_guard lock(found);
                    impl->spared.insert(what);
                }
        });
        batch.clear();
        if ((++batches_done & 15U) == 0)
            wt_spill::trim_heap();
    };
    impl->disk.read_dir_files(dir, ".manifest", 32U << 20,
                              [&](std::string_view name, std::span<const uint8_t> data) {
                                  if (!content.live.contains(folded(S(name.substr(0, name.size() - 9)))))
                                      return;
                                  batch.emplace_back(data.begin(), data.end());
                                  if (batch.size() >= 64)
                                      search();
                              });
    search();
    wt_spill::trim_heap_deep();
}
Json::Value RegistryTransaction::commit() {
    need(impl->previous_transports.empty(), "unverified EFI transport projection");
    // A merged CBS package can supply several INFs for a single registry
    // resource. Combine only the signed ownership claims, then submit one
    // write to HiveEdit. Other contradictory writes remain errors.
    if (!impl->pnp_resource_claims.empty()) {
        auto &sw = impl->state("SOFTWARE").edit;
        for (const auto &[path, claims] : impl->pnp_resource_claims)
            sw.set(path, "Owners", pnp_resource_owner_list(sw.read(path, "Owners"), claims));
    }
    // A deferred event module no package of this transaction wrote: the
    // installed copy must carry the declared channels after all.
    while (!impl->deferred_external_modules.empty()) {
        auto d = impl->deferred_external_modules.begin();
        const auto leaf = d->first, owner = d->second;
        impl->deferred_external_modules.erase(d);
        const S path = (folded(leaf).ends_with(".sys") ? "/Windows/System32/drivers/" : "/Windows/System32/") + leaf;
        try {
            verify_event_module(owner, leaf, impl->disk.read(path, 128U << 20), true);
        } catch (const std::runtime_error &e) {
            // The installed module may not carry this publisher at all: its own
            // component (wwansvc for wwanprotdim.dll) is serviced elsewhere, and
            // WwanSvcEtw-Events 8737 names it first. Windows registers the signed
            // declaration without reading the module; so do we, when no channel id
            // waits for the template. A template that exists must still match.
            const auto image = impl->disk.read(path, 128U << 20);
            auto pending = impl->pending_templates.find({owner, folded(leaf)});
            bool absent = pending != impl->pending_templates.end();
            if (absent) {
                EventTemplateIndex templ;
                try {
                    templ = event_template_index(image);
                } catch (const std::runtime_error &) {
                }
                for (const auto &[guid, _] : pending->second)
                    absent = absent && !impl->pending_publishers.contains({owner, guid}) &&
                             !impl->prior_event_messages.contains({owner, guid}) &&
                             std::none_of(templ.begin(), templ.end(),
                                          [&](const auto &t) { return t.second.contains(guid); });
            }
            if (!absent)
                throw std::runtime_error("external event module " + leaf + " (" + owner + "): " + e.what());
            for (const auto &[guid, _] : pending->second)
                impl->pending_messages.erase({owner, guid});
            impl->pending_templates.erase(pending);
        }
    }
    need(impl->pending_templates.empty() && impl->pending_messages.empty() && impl->pending_publishers.empty() &&
             impl->prior_event_messages.empty() && impl->setup_exports.empty() && impl->retained_shared_imports.empty(),
         "unverified compiled event bindings");
    // Another component's module that no package of this transaction wrote:
    // the installed copy carries the strings.
    for (auto it = impl->pending_perf_texts.begin(); it != impl->pending_perf_texts.end();) {
        if (it->first.first != "*") {
            ++it;
            continue;
        }
        const auto &leaf = it->first.second;
        auto image = impl->disk.read((leaf.ends_with(".sys") ? "/Windows/System32/drivers/" : "/Windows/System32/") + leaf,
                                     128U << 20);
        if (has_string_table(image))
            verify_perf_strings(image, 1033, it->second, true);
        it = impl->pending_perf_texts.erase(it);
    }
    need(impl->pending_perf_texts.empty(), "unverified Perflib string resources");
    if (!impl->perf_expansions.empty()) {
        impl->select_control();
        char cs[24];
        std::snprintf(cs, sizeof cs, "ControlSet%03u", impl->control);
        register_perf_expansions(impl->state("SOFTWARE").edit, impl->state("SYSTEM").edit, cs,
                                 impl->perf_expansions);
    }
    if (!impl->written_publishers.empty()) {
        impl->select_control();
        const auto loggers = event_loggers(impl->control);
        for (const auto &guid : impl->written_publishers)
            sync_event_loggers(impl->state("SOFTWARE").edit, impl->state(loggers.hive).edit, loggers.key, guid);
    }
    Json::Value r;
    r["component_winners"] = Json::UInt64(impl->winners);
    r["newer_winners_preserved"] = Json::UInt64(impl->newer_winners);
    r["installed_source_marks"] = Json::UInt64(impl->installed_marks);
    r["staged_source_marks"] = Json::UInt64(impl->source_marks);
    if (impl->package_state) {
        r["package_state"] = Json::UInt(*impl->package_state);
        r["indexed_package"] = impl->staged_identity;
    }
    r["canonical_deployments"] = Json::UInt64(impl->deployments);
    r["component_owner_edges"] = Json::UInt64(impl->ownership_edges);
    r["keys"] = Json::UInt64(impl->keys);
    r["values"] = Json::UInt64(impl->entries);
    r["versioned_component_records"] = Json::UInt64(impl->assemblies);
    r["file_references"] = Json::UInt64(impl->file_refs);
    if (deferred_new_mofs) {
        // A language pack's new sources wait for its last transaction: one
        // package's MFL may derive from a class another package's declares
        // (filetrace.mfl's MSNT_FileBaseTrace_Set1 from wmi.mfl's EventTrace).
        std::vector<Impl::PendingMof> kept;
        for (auto &p : impl->pending_mofs)
            (p.autorecover.empty() ? kept : *deferred_new_mofs).push_back(std::move(p));
        impl->pending_mofs = std::move(kept);
    }
    if (!impl->retained_mof_batches.empty()) {
        if (impl->disk.fast_build()) {
            for (auto &batch : impl->retained_mof_batches)
                impl->disk.defer_retained_mof_batch(std::move(batch));
            impl->retained_mof_batches.clear();
            impl->retained_mof_batches.shrink_to_fit();
        } else {
            if (wt_spill::current_rss_mib() >= 320) {
                wt_spill::reclaim_caches();
                wt_spill::trim_heap_deep();
            }
            if (wt_spill::current_rss_mib() >= 340) {
                suspend_live_hives();
                impl->disk.flush_hives_and_clear(false);
                wt_spill::trim_heap_deep();
            }
            {
                const S root = "/Windows/System32/wbem/Repository/";
                auto file = [&](const char *leaf) { return impl->disk.read(root + leaf, 256U << 20); };
                wmi::Repository repo({file("MAPPING1.MAP"), file("MAPPING2.MAP"), file("MAPPING3.MAP")},
                                     file("INDEX.BTR"), file("OBJECTS.DATA"));
                for (const auto &batch : impl->retained_mof_batches)
                    verify_retained_mof_batch(repo, batch);
            }
            impl->retained_mof_batches.clear();
            impl->retained_mof_batches.shrink_to_fit();
            wt_spill::trim_heap();
        }
    }
    if (!impl->pending_mofs.empty()) {
        // Streaming-verified WMI compile drops the 60 MiB `before` copy right after
        // constructing `repo`, so peak transient RAM is ~120 MiB (repo + commit).
        // Trim cold hives first; full hive flush only when still >= 355 MiB.
        if (wt_spill::current_rss_mib() >= 325) {
            wt_spill::reclaim_caches();
            impl->disk.trim_live_hives(120U << 20);
            wt_spill::trim_heap_deep();
        }
        if (wt_spill::current_rss_mib() >= 355) {
            suspend_live_hives();
            impl->disk.flush_hives_and_clear(false);
            wt_spill::trim_heap_deep();
        }
        // The mof installer's work: compile the projected sources' classes, in
        // order, into one new generation of the native repository.
        const S root = "/Windows/System32/wbem/Repository/";
        std::map<S, Bytes> before;
        std::map<S, std::pair<size_t, std::array<uint8_t, 32>>> before_meta;
        for (const char *leaf : {"INDEX.BTR", "OBJECTS.DATA", "MAPPING1.MAP", "MAPPING2.MAP", "MAPPING3.MAP"}) {
            auto b = impl->disk.read(root + leaf, 256U << 20);
            std::array<uint8_t, 32> sha{};
            unsigned dn = 0;
            need(EVP_Digest(b.data(), b.size(), sha.data(), &dn, EVP_sha256(), nullptr) && dn == 32,
                 "cannot hash WMI repository file");
            before_meta.emplace(leaf, std::make_pair(b.size(), sha));
            before.emplace(leaf, std::move(b));
        }
        if (impl->disk.has_deferred_retained_mofs())
            impl->disk.flush_retained_mofs(&before);
        wmi::Repository repo({before.at("MAPPING1.MAP"), before.at("MAPPING2.MAP"), before.at("MAPPING3.MAP")},
                             before.at("INDEX.BTR"), before.at("OBJECTS.DATA"));
        before.clear();
        wt_spill::trim_heap();
        // New sources are compiled, and registered, by their autorecover path, as
        // the mof installer does with each package's (the ja-JP DISM reference:
        // eleven runs of sorted entries; cimwin32.mfl before scrcons.mfl).
        {
            std::vector<size_t> slots;
            std::vector<Impl::PendingMof> news;
            for (size_t i = 0; i < impl->pending_mofs.size(); i++)
                if (!impl->pending_mofs[i].autorecover.empty()) {
                    slots.push_back(i);
                    news.push_back(std::move(impl->pending_mofs[i]));
                }
            std::stable_sort(news.begin(), news.end(),
                             [](const auto &a, const auto &b) { return folded(a.autorecover) < folded(b.autorecover); });
            for (size_t k = 0; k < slots.size(); k++)
                impl->pending_mofs[slots[k]] = std::move(news[k]);
        }
        std::vector<wmi::MofSource> sources;
        std::vector<const wmi::MofSource *> fresh; // new sources: their namespaces are put too
        sources.reserve(impl->pending_mofs.size());
        for (const auto &p : impl->pending_mofs) {
            auto bytes = impl->disk.read(p.path, 16U << 20);
            if (base64_sha256(bytes) != p.digest)
                throw std::runtime_error("projected MOF differs from its signed source: " + p.label);
            if (!p.autorecover.empty()) {
                // Includes name signed files of the same component beside it, in any case.
                const S dir = p.path.substr(0, p.path.rfind('/'));
                auto include = [&](const wmi::U16 &name) {
                    const auto want = folded(wmi::narrow(name));
                    auto signed_digest = p.includes.find(want);
                    if (signed_digest == p.includes.end())
                        throw std::runtime_error("MOF includes a file outside its component: " + p.label);
                    for (const auto &f : impl->disk.list_files(dir))
                        if (folded(f) == want) {
                            auto b = impl->disk.read(dir + "/" + f, 16U << 20);
                            if (base64_sha256(b) != signed_digest->second)
                                throw std::runtime_error("included MOF differs from its signed source: " + f);
                            return b;
                        }
                    throw std::runtime_error("included MOF is not projected: " + wmi::narrow(name));
                };
                auto source = wmi::parse_mof(bytes, include);
                // A NOFAIL DeleteInstance of an instance the repository does not
                // hold is a no-op (ncprov.mfl ja-JP: the Standard Non-COM Event
                // Provider in root\cimv2\ms_411, an amendment namespace of classes).
                for (const auto &[ns, object] : source.deleted_instances) {
                    const auto dot = object.find(u'.');
                    if (dot == wmi::U16::npos || dot == 0 ||
                        !repo.keys("NS_" + wmi::name_hash(ns) + "/CI_" + wmi::name_hash(object.substr(0, dot)) + "/")
                             .empty())
                        throw std::runtime_error("new MOF deletes instances: " + p.label);
                }
                sources.push_back(std::move(source));
                fresh.push_back(&sources.back());
                continue;
            }
            auto source = wmi::parse_mof(bytes);
            // Instances are not compiled; they must stay the predecessor's. The one
            // exception is a __namespace instance whose namespace the repository
            // already holds (nlmcim.mfl zh-CN 8457 replaces the base stub's MS_409
            // with MS_804): creating it is a no-op, and mofcomp never deletes one.
            auto lower16 = [](wmi::U16 s) {
                for (auto &ch : s)
                    if (ch >= 'A' && ch <= 'Z')
                        ch += 32;
                return s;
            };
            auto existing_namespace = [&](const wmi::MofInstance &i, bool must_exist) {
                if (lower16(i.class_name) != u"__namespace" || !i.alias.empty() || !i.qualifiers.empty() ||
                    i.properties.size() != 1 || lower16(i.properties[0].first) != u"name" ||
                    i.properties[0].second.kind != wmi::Value::text || i.properties[0].second.s.empty())
                    return false;
                return !must_exist ||
                       !repo.keys("NS_" + wmi::name_hash(i.name_space + u"\\" + i.properties[0].second.s) + "/")
                            .empty();
            };
            auto only_in = [](const auto &a, const auto &b) {
                std::vector<wmi::MofInstance> out;
                for (const auto &i : a)
                    if (std::find(b.begin(), b.end(), i) == b.end())
                        out.push_back(i);
                return out;
            };
            const auto added = only_in(source.instances, p.instances), dropped = only_in(p.instances, source.instances);
            if (source.deleted_instances != p.deleted_instances ||
                !std::ranges::all_of(added, [&](const auto &i) { return existing_namespace(i, true); }) ||
                !std::ranges::all_of(dropped, [&](const auto &i) { return existing_namespace(i, false); }))
                throw std::runtime_error("changed MOF instances need instance compilation: " + p.label);
            sources.push_back(std::move(source));
        }
        // New sources go in path order, except that one waits until the
        // superclasses it derives from are in the repository or declared by a
        // source before it (restartmanager.mfl after the EventTrace of wmi.mfl).
        std::vector<size_t> perm(sources.size());
        for (size_t i = 0; i < perm.size(); i++)
            perm[i] = i;
        {
            auto key = [](const wmi::U16 &ns, const wmi::U16 &name) {
                return folded(wmi::narrow(ns)) + ":" + folded(wmi::narrow(name));
            };
            std::vector<size_t> slots, waiting;
            for (size_t i = 0; i < sources.size(); i++)
                if (!impl->pending_mofs[i].autorecover.empty())
                    slots.push_back(i), waiting.push_back(i);
            std::set<S> declared;
            auto ready = [&](size_t i) {
                std::set<S> own;
                for (const auto &c : sources[i].classes) {
                    if (!c.superclass.empty() && !c.superclass.starts_with(u"__") &&
                        !own.contains(key(c.name_space, c.superclass)) &&
                        !declared.contains(key(c.name_space, c.superclass)) &&
                        !repo.class_definition(c.name_space, c.superclass))
                        return false;
                    own.insert(key(c.name_space, c.name));
                }
                return true;
            };
            for (size_t k = 0; k < slots.size(); k++) {
                auto it = std::find_if(waiting.begin(), waiting.end(), ready);
                if (it == waiting.end())
                    it = waiting.begin(); // its compilation names what is missing
                for (const auto &c : sources[*it].classes)
                    declared.insert(key(c.name_space, c.name));
                perm[slots[k]] = *it;
                waiting.erase(it);
            }
        }
        fresh.clear();
        for (size_t i : perm)
            if (!impl->pending_mofs[i].autorecover.empty())
                fresh.push_back(&sources[i]);
        std::vector<const wmi::MofSource *> order;
        for (size_t i : perm)
            order.push_back(&sources[i]);
        auto now = std::chrono::duration_cast<std::chrono::microseconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                       .count();
        const uint64_t timestamp = 116444736000000000ULL + uint64_t(now) * 10;
        Json::Value w;
        if (!fresh.empty()) {
            wmi::MofNamespaceReport ns;
            try {
                ns = wmi::put_mof_namespaces(repo, fresh, timestamp);
            } catch (const std::runtime_error &e) {
                // Name the sources whose namespace instances have no parent yet.
                S labels;
                for (size_t i : perm)
                    for (const auto &inst : sources[i].instances)
                        if (repo.keys("NS_" + wmi::name_hash(inst.name_space) + "/").empty()) {
                            labels += (labels.empty() ? "" : ", ") + impl->pending_mofs[i].label;
                            break;
                        }
                throw std::runtime_error(S(e.what()) + " [" + labels + "]");
            }
            w["new_namespaces"] = Json::UInt64(ns.created);
            w["renewed_namespaces"] = Json::UInt64(ns.renewed);
            // Registered for autorecovery in compilation order, the list's
            // timestamp renewed with the repository.
            auto &software = impl->state("SOFTWARE").edit;
            const S cim = "Microsoft\\WBEM\\CIMOM";
            auto list = software.read(cim, "Autorecover MOFs");
            need(list && list->type == 7 && list->bytes.size() % 2 == 0 &&
                     (list->bytes.size() == 2 || (list->bytes.size() >= 4 &&
                                                  std::all_of(list->bytes.end() - 4, list->bytes.end(),
                                                              [](uint8_t b) { return b == 0; }))),
                 "unsupported autorecover MOF list");
            S text;
            for (size_t i = 0; i < list->bytes.size(); i += 2)
                text += list->bytes[i] || list->bytes[i + 1] ? char(std::tolower(list->bytes[i])) : '\n';
            Bytes bytes(list->bytes.begin(), list->bytes.end() - 2); // without the list's terminator
            size_t added = 0;
            for (size_t i : perm) {
                const auto &p = impl->pending_mofs[i];
                if (p.autorecover.empty() || text.find("\n" + folded(p.autorecover) + "\n") != S::npos ||
                    text.starts_with(folded(p.autorecover) + "\n"))
                    continue;
                text += folded(p.autorecover) + "\n";
                for (char ch : p.autorecover)
                    bytes.push_back(uint8_t(ch)), bytes.push_back(0);
                bytes.push_back(0), bytes.push_back(0);
                added++;
            }
            bytes.push_back(0), bytes.push_back(0);
            software.set(cim, "Autorecover MOFs", HiveValue{7, std::move(bytes)});
            software.set(cim, "Autorecover MOFs timestamp", reg_string(std::to_string(timestamp)));
            w["autorecover_added"] = Json::UInt64(added);
        }
        auto report = wmi::compile_mof_classes(repo, order, timestamp);
        w["sources"] = Json::UInt64(sources.size());
        w["new_classes"] = Json::UInt64(report.added);
        w["changed_classes"] = Json::UInt64(report.changed);
        w["unchanged_classes"] = Json::UInt64(report.unchanged);
        if (repo.changed()) {
            auto files = repo.commit();
            w["generation"] = Json::UInt(repo.generation());
            std::map<S, const Bytes *> after{{"INDEX.BTR", &files.index}, {"OBJECTS.DATA", &files.objects}};
            for (size_t i = 0; i < files.mappings.size(); i++)
                after.emplace("MAPPING" + std::to_string(i + 1) + ".MAP", &*files.mappings[i]);
            // Data pages first, the mapping that makes them current last.
            for (const char *leaf : {"OBJECTS.DATA", "INDEX.BTR", "MAPPING1.MAP", "MAPPING2.MAP", "MAPPING3.MAP"}) {
                const auto &aft = *after.at(leaf);
                const auto &[old_sz, old_sha] = before_meta.at(leaf);
                bool changed = (aft.size() != old_sz);
                if (!changed) {
                    std::array<uint8_t, 32> aft_sha{};
                    unsigned dn = 0;
                    need(EVP_Digest(aft.data(), aft.size(), aft_sha.data(), &dn, EVP_sha256(), nullptr) && dn == 32,
                         "cannot hash updated WMI repository file");
                    changed = (aft_sha != old_sha);
                }
                if (changed)
                    impl->disk.replace_wmi_file_checked(leaf, old_sz, old_sha, aft);
            }
        }
        r["wmi_repository"] = std::move(w);
        impl->pending_mofs.clear();
    }
    r["changed_hives"] = Json::Value(Json::arrayValue);
    // Verify every serialized buffer before the first write. The outer
    // unpublished disk transaction also covers failures during NTFS readback.
    std::map<S, std::shared_ptr<const wt_spill::SpillBlob>> edits;
    std::vector<S> live;
    for (auto &[name, state] : impl->states)
        if (state->edit.changed()) {
            if (state->live) {
                // Checked on the open hive; serialized when read or flushed.
                if (!impl->disk.fast_build())
                    state->edit.verify_open();
                live.push_back(name);
            } else
                edits.emplace(name, state->edit.finish_to_blob());
        }
    // Release non-live hivex handles BEFORE writing back to NTFS so we never
    // hold hivex buffers + NTFS write/readback buffers simultaneously.
    std::map<S, std::shared_ptr<const wt_spill::SpillBlob>> originals;
    if (!edits.empty()) {
        for (const auto &[name, _] : edits)
            originals.emplace(name, std::move(impl->states.at(name)->original));
        for (auto it = impl->states.begin(); it != impl->states.end();) {
            if (!it->second->live)
                it = impl->states.erase(it);
            else
                ++it;
        }
        wt_spill::trim_heap();
    }
    for (auto &[name, image] : edits) {
        impl->disk.replace_hive_blob(name, *originals.at(name), *image);
        r["changed_hives"].append(name);
    }
    for (const auto &name : live) {
        impl->disk.live_hive_committed(name);
        impl->suspended_changed.insert(name);
    }
    for (const auto &name : impl->suspended_changed)
        r["changed_hives"].append(name);
    impl->committed = true;
    return r;
}
void RegistryTransaction::suspend_live_hives() {
    for (auto it = impl->states.begin(); it != impl->states.end();) {
        auto &name = it->first;
        auto &state = it->second;
        if (state && state->live) {
            if (state->edit.changed()) {
                if (!impl->disk.fast_build())
                    state->edit.verify_open();
                impl->disk.live_hive_committed(name);
                impl->suspended_changed.insert(name);
            }
            it = impl->states.erase(it);
        } else {
            ++it;
        }
    }
    impl->disk.release_live_hives();
    wt_spill::trim_heap();
}
void RegistryTransaction::package_modules(const std::vector<CbsComponent> &components) {
    impl->package_modules.clear();
    for (const auto &c : components) {
        if (c.assembly.arch != "arm64" && c.assembly.arch != "amd64")
            continue;
        for (const auto &[name, file] : c.files)
            if (folded(file.destination) == "$(runtime.system32)\\" && name.find('/') == S::npos)
                // A name two components write is left out: no single owner.
                if (!impl->package_modules.emplace(folded(name), c.identity).second)
                    impl->package_modules[folded(name)].clear();
    }
}

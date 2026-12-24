#include <utility>
#include "task_registration.hpp"
#include "file_security.hpp"
#include "crc32.hpp"
#include "windows_guid.hpp"
#include <libxml/xmlsave.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <algorithm>
#include <charconv>
#include <chrono>
#include <iterator>
#include <memory>
#include <set>
#include <unordered_set>
#include <stdexcept>

namespace {
using S = std::string;
using B = std::vector<uint8_t>;
constexpr const char *ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
void need(bool ok, const char *what) {
    if (!ok)
        throw std::runtime_error(what);
}
bool is(xmlNode *n, const char *name) {
    return n && n->type == XML_ELEMENT_NODE && n->ns && xmlStrEqual(n->ns->href, BAD_CAST ns) &&
           xmlStrEqual(n->name, BAD_CAST name);
}
S string(xmlChar *p) {
    if (!p)
        return {};
    S s(reinterpret_cast<const char *>(p));
    xmlFree(p);
    return s;
}
S attr(xmlNode *n, const char *name) {
    return string(xmlGetNoNsProp(n, BAD_CAST name));
}
xmlNode *one(xmlNode *parent, const char *name, bool required = true) {
    xmlNode *found = nullptr;
    for (auto n = xmlFirstElementChild(parent); n; n = xmlNextElementSibling(n))
        if (is(n, name)) {
            need(!found, "duplicate task field");
            found = n;
        }
    need(found || !required, "missing task field");
    return found;
}
S value(xmlNode *parent, const char *name) {
    auto n = one(parent, name);
    need(!n->properties && !xmlFirstElementChild(n), "invalid task scalar");
    return string(xmlNodeGetContent(n));
}
void plain(xmlNode *n, unsigned count) {
    need(n && !n->properties && xmlChildElementCount(n) == count, "unexpected task structure");
}
bool name(const S &s, bool spaces = false) {
    return !s.empty() && s.size() <= 200 && s != "." && s != ".." && s.front() != ' ' &&
           s.back() != ' ' && s.back() != '.' && std::all_of(s.begin(), s.end(), [&](unsigned char c) {
               return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                      c == '-' || c == '_' || c == '.' ||
                      (spaces && (c == ' ' || c == '(' || c == ')')); // task path segments
           });
}
bool guid(const S &s) {
    if (s.size() != 38 || s.front() != '{' || s.back() != '}')
        return false;
    for (size_t i = 1; i < 37; ++i) {
        if (i == 9 || i == 14 || i == 19 || i == 24) {
            if (s[i] != '-')
                return false;
        } else if (S("0123456789abcdefABCDEF").find(s[i]) == S::npos)
            return false;
    }
    return true;
}
void remove_layout(xmlNode *n, unsigned depth, size_t &remaining) {
    need(depth < 48 && remaining > 0, "excessive task definition");
    --remaining;
    bool parent = xmlFirstElementChild(n);
    for (auto c = n->children; c;) {
        auto next = c->next;
        if (c->type == XML_ELEMENT_NODE)
            remove_layout(c, depth + 1, remaining);
        else if (parent && xmlIsBlankNode(c)) {
            xmlUnlinkNode(c);
            xmlFreeNode(c);
        } else
            need(!parent && (c->type == XML_TEXT_NODE || c->type == XML_CDATA_SECTION_NODE),
                 "unexpected task XML content");
        c = next;
    }
}
std::array<uint8_t, 32> task_hash(xmlNode *task, uint32_t &trigger_crc) {
    // TaskCache hashes a standalone indented XML document in UTF-16LE, with a
    // final LF, but no BOM, XML declaration or terminating NUL.
    std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(xmlNewDoc(BAD_CAST "1.0"), xmlFreeDoc);
    need(bool(doc), "cannot allocate task document");
    auto root = xmlDocCopyNode(task, doc.get(), 1);
    need(root, "cannot copy task definition");
    xmlDocSetRootElement(doc.get(), root);
    need(xmlReconciliateNs(doc.get(), root) >= 0, "invalid task namespace");
    size_t remaining = 4096;
    remove_layout(root, 0, remaining);
    // Every event trigger (ClipRenew's EnableLicenseAcquisition has two).
    for (auto trigger = xmlFirstElementChild(one(root, "Triggers", false)); trigger;
         trigger = xmlNextElementSibling(trigger)) {
        if (!is(trigger, "EventTrigger"))
            continue;
        // Task Scheduler escapes quotes in the subscription's XML text as
        // well as angle brackets. libxml normally leaves text quotes literal.
        auto node = one(trigger, "Subscription");
        auto query = value(trigger, "Subscription");
        xmlNodeSetContent(node, nullptr);
        for (size_t pos = 0; pos < query.size();) {
            auto next = query.find_first_of("\"'", pos);
            auto len = (next == S::npos ? query.size() : next) - pos;
            if (len) {
                auto data = xmlNewTextLen(BAD_CAST(query.data() + pos), static_cast<int>(len));
                need(data && xmlAddChild(node, data), "cannot serialize subscription text");
            }
            if (next == S::npos)
                break;
            auto ref =
                xmlNewReference(doc.get(), query[next] == '"' ? BAD_CAST "quot" : BAD_CAST "apos");
            need(ref && xmlAddChild(node, ref), "cannot serialize subscription quote");
            pos = next + 1;
        }
    }
    std::unique_ptr<xmlBuffer, decltype(&xmlBufferFree)> buf(xmlBufferCreate(), xmlBufferFree);
    need(bool(buf), "cannot allocate task serializer");
    auto save = xmlSaveToBuffer(buf.get(), "UTF-8", XML_SAVE_FORMAT | XML_SAVE_NO_DECL);
    need(save, "cannot serialize scheduled task");
    auto wrote = xmlSaveDoc(save, doc.get());
    auto closed = xmlSaveClose(save);
    need(wrote >= 0 && closed >= 0 && xmlBufferLength(buf.get()) <= 1U << 20,
         "invalid scheduled task serialization");
    auto bytes = reg_utf16({reinterpret_cast<const char *>(xmlBufferContent(buf.get())),
                            size_t(xmlBufferLength(buf.get()))});
    // JobBucket stores the uncomplemented CRC accumulator over the very
    // same UTF-16LE serialization (no BOM or terminating NUL) as TaskCache.Hash.
    trigger_crc = ~ieee_crc32(bytes.data(), bytes.size() - 2);
    std::array<uint8_t, 32> digest{};
    unsigned length = 0;
    need(EVP_Digest(bytes.data(), bytes.size() - 2, digest.data(), &length, EVP_sha256(), nullptr) &&
             length == 32,
         "cannot hash task definition");
    return digest;
}
unsigned numeric(std::string_view s, unsigned max, int radix = 10) {
    unsigned v = 0;
    auto [p, err] = std::from_chars(s.data(), s.data() + s.size(), v, radix);
    need(!s.empty() && err == std::errc{} && p == s.data() + s.size() && v <= max,
         "invalid task number");
    return v;
}
uint64_t filetime(const S &s) {
    using namespace std::chrono;
    need(s.size() == 19 && s[4] == '-' && s[7] == '-' && s[10] == 'T' && s[13] == ':' && s[16] == ':',
         "unsupported task start boundary");
    auto part = [&](size_t i, unsigned n, unsigned max) {
        return numeric(std::string_view(s).substr(i, n), max);
    };
    auto y = part(0, 4, 9999);
    auto day = year(int(y)) / month(part(5, 2, 12)) / std::chrono::day(part(8, 2, 31));
    need(y >= 1601 && day.ok(), "invalid start date");
    uint64_t days_since = (sys_days(day) - sys_days(year(1601) / January / 1)).count();
    return (days_since * 86400 + part(11, 2, 23) * 3600 + part(14, 2, 59) * 60 + part(17, 2, 59)) *
           10000000ULL;
}
RegisteredTask parse(xmlNode *n) {
    need(is(n, "Task") && (xmlChildElementCount(n) == 4 || xmlChildElementCount(n) == 5),
         "unsupported task declaration");
    RegisteredTask t;
    auto reg = one(n, "RegistrationInfo"), principals = one(n, "Principals"),
         settings = one(n, "Settings"), triggers = one(n, "Triggers", false),
         actions = one(n, "Actions");
    auto principal = one(principals, "Principal");
    bool system_job = one(principal, "UserId", false) != nullptr;
    bool event_job = system_job && one(triggers, "EventTrigger", false);
    // BootEnvironment-Servicing owns one ordinary WNF-triggered task whose
    // command is the signed system bcdboot repair action. It is not a COM
    // task and does not use the generic wermgr scheduler profile.
    if (value(reg, "URI") == "\\Microsoft\\Windows\\Chkdsk\\SyspartRepair") {
        need(!n->properties && xmlChildElementCount(reg) == 2 && system_job &&
                 xmlChildElementCount(principal) == 1 && attr(principal, "id") == "LocalSystem" &&
                 value(principal, "UserId") == "S-1-5-18" && !triggers->properties &&
                 xmlChildElementCount(triggers) == 1 && !settings->properties &&
                 xmlChildElementCount(settings) == 10 && !actions->properties &&
                 attr(actions, "Context") == "LocalSystem" && xmlChildElementCount(actions) == 1,
             "invalid SyspartRepair task shape");
        t.uri = value(reg, "URI");
        t.registration["URI"] = t.uri;
        t.sddl = value(reg, "SecurityDescriptor");
        t.registration["SecurityDescriptor"] = t.sddl;
        auto exec = one(actions, "Exec");
        plain(exec, 2);
        t.command = value(exec, "Command");
        t.arguments = value(exec, "Arguments");
        need(t.command == "%windir%\\system32\\bcdboot.exe" &&
                 t.arguments == "%windir% /sysrepair",
             "unrecognized SyspartRepair command");
        t.module = "bcdboot.exe";
        auto state = value(one(triggers, "WnfStateChangeTrigger"), "StateName");
        need(state == "7508bca32c0d8e0a", "unrecognized SyspartRepair WNF state");
        t.states.push_back({0x75, 0x08, 0xbc, 0xa3, 0x2c, 0x0d, 0x8e, 0x0a});
        t.boot_repair = true;
        t.flags = 0x02c22108;
        t.flag_mask = UINT32_MAX;
        t.digest = task_hash(n, t.trigger_crc);
        return t;
    }
    if (auto handler = one(actions, "ComHandler", false)) {
        need(!n->properties, "unexpected system COM task attributes");
        plain(reg, 6);
        plain(principals, 1);
        for (auto k : {"URI", "Date", "Author", "Source", "Description", "SecurityDescriptor"})
            t.registration.emplace(k, value(reg, k));
        const auto &uri = t.registration.at("URI");
        constexpr std::string_view prefix = "Microsoft\\Windows\\TPM\\";
        t.monthly_maintenance = uri == "Microsoft\\Windows\\PI\\Sqm-Tasks";
        const bool timed = uri == "Microsoft\\Windows\\PI\\Secure-Boot-Update";
        need(t.monthly_maintenance || timed ||
                 (uri.starts_with(prefix) && name(uri.substr(prefix.size()))),
             "unsupported system COM task URI");
        need(xmlChildElementCount(n) == (t.monthly_maintenance ? 4u : 5u) &&
                 bool(triggers) != t.monthly_maintenance,
             "system COM trigger group mismatch");
        t.uri = "\\" + uri;
        t.sddl = t.registration.at("SecurityDescriptor");
        t.principal = attr(principal, "id");
        need(t.sddl.starts_with((timed || t.monthly_maintenance) ? "O:BAG:BAD:P(" : "D:P("),
             "system COM task requires its declared protected DACL");
        auto one_attr = [](xmlNode *p, const char *k) {
            return p->properties && !p->properties->next && !p->properties->ns &&
                   xmlStrEqual(p->properties->name, BAD_CAST k);
        };
        need(one_attr(principal, "id") && t.principal == "LocalSystem" &&
                 xmlChildElementCount(principal) == 2 && value(principal, "UserId") == "S-1-5-18" &&
                 value(principal, "RunLevel") == "LeastPrivilege" && one_attr(actions, "Context") &&
                 attr(actions, "Context") == t.principal && xmlChildElementCount(actions) == 1,
             "unsupported system COM task principal");
        std::map<S, S> expected{
            {"MultipleInstancesPolicy", (timed || t.monthly_maintenance) ? "IgnoreNew" : "Queue"},
            {"DisallowStartIfOnBatteries", t.monthly_maintenance ? "true" : "false"},
            {"StopIfGoingOnBatteries", "false"},
            {"AllowStartOnDemand", "true"},
            {"Enabled", "true"},
            {"Hidden", "false"},
            {"UseUnifiedSchedulingEngine", "true"}};
        if (timed || t.monthly_maintenance) {
            expected.emplace("StartWhenAvailable", "true");
            expected.emplace("RunOnlyIfIdle", "false");
        }
        if (timed)
            expected.emplace("ExecutionTimeLimit", "PT1H");
        plain(settings, expected.size() + (t.monthly_maintenance ? 1 : 0));
        for (const auto &[k, v] : expected)
            need(value(settings, k.c_str()) == v, "unsupported system COM task settings");
        if (t.monthly_maintenance) {
            auto ms = one(settings, "MaintenanceSettings");
            plain(ms, 1);
            need(value(ms, "Period") == "P1M", "unsupported task maintenance period");
        }
        plain(handler, 2);
        t.com_class = value(handler, "ClassId");
        t.com_data = value(handler, "Data");
        need(t.com_class == "{5014B7C8-934E-4262-9816-887FA745A6C4}" && name(t.com_data),
             "unrecognized system COM task handler");
        t.module = "tpmtasks.dll";
        need(!triggers || (!triggers->properties && xmlChildElementCount(triggers) > 0 &&
                           xmlChildElementCount(triggers) <= 32),
             "unsupported system COM task triggers");
        for (auto tr = xmlFirstElementChild(triggers); tr; tr = xmlNextElementSibling(tr)) {
            if (timed && is(tr, "TimeTrigger")) {
                plain(tr, 4);
                auto repeat = one(tr, "Repetition");
                plain(repeat, 2);
                need(t.states.size() == 1 && !t.start && !xmlNextElementSibling(tr) &&
                         value(repeat, "Interval") == "PT12H" &&
                         value(repeat, "StopAtDurationEnd") == "false" && value(tr, "Enabled") == "true",
                     "unsupported COM task repetition");
                t.interval = 12 * 3600;
                t.start = filetime(value(tr, "StartBoundary"));
                t.end = filetime(value(tr, "EndBoundary"));
                need(t.end > t.start, "invalid COM task interval");
                continue;
            }
            need(is(tr, "WnfStateChangeTrigger"), "unsupported system COM trigger");
            plain(tr, 1);
            auto state = value(tr, "StateName");
            need(state.size() == 16, "invalid WNF state");
            std::array<uint8_t, 8> bytes;
            for (size_t i = 0; i < 8; ++i)
                bytes[i] = numeric(std::string_view(state).substr(i * 2, 2), 255, 16);
            t.states.push_back(bytes);
        }
        need(!timed || t.start, "missing COM task repetition");
        t.flags = t.monthly_maintenance ? 0x42422158 : timed ? 0x42422148 : 0x42421108;
        t.flag_mask = UINT32_MAX;
        t.digest = task_hash(n, t.trigger_crc);
        return t;
    }
    need(triggers && xmlChildElementCount(n) == 5, "missing task trigger group");
    // Minimal registrations consist of just a URI and, for system tasks,
    // an explicit DACL. These profiles have no scheduler-generated trigger ID.
    if (xmlChildElementCount(reg) <= 2) {
        using K = RegisteredTask::SystemTrigger;
        t.uri = value(reg, "URI");
        t.registration["URI"] = t.uri;
        t.system_trigger =
            t.uri == "\\Microsoft\\Windows\\DirectX\\DXGIAdapterCache"         ? K::boot_states
            : t.uri == "\\Microsoft\\Windows\\DirectX\\DirectXDatabaseUpdater" ? K::logon_state
            : t.uri == "\\Microsoft\\OneCore\\DirectX\\DirectXDatabaseUpdater" ? K::expired_time
                                                                               : K::none;
        // Any other minimal registration is accepted only in the retired form
        // checked below: a Users task running "cmd" once in the past and deleted
        // when it expires (e.g. \Microsoft\Windows\NetTrace\GatherNetworkInfo).
        if (t.system_trigger == K::none && t.uri.size() > 1 && t.uri[0] == '\\') {
            bool valid = true;
            for (size_t at = 1; valid && at <= t.uri.size();) {
                auto end = std::min(t.uri.find('\\', at), t.uri.size());
                valid = name(t.uri.substr(at, end - at));
                at = end + 1;
            }
            if (valid)
                t.system_trigger = K::expired_time;
        }
        need(t.system_trigger != K::none, "unknown minimal task registration");
        bool retired = t.system_trigger == K::expired_time, boot = t.system_trigger == K::boot_states;
        plain(reg, retired ? 1 : 2);
        plain(principals, 1);
        if (!retired)
            t.sddl = t.registration["SecurityDescriptor"] = value(reg, "SecurityDescriptor");
        t.principal = attr(principal, "id");
        // A retired task may spell out the default RunLevel (LeastPrivilege).
        const bool least = retired && xmlChildElementCount(principal) == 2 &&
                           one(principal, "RunLevel", false) && value(principal, "RunLevel") == "LeastPrivilege";
        need(t.principal == (retired ? "Users" : "LocalSystem") &&
                 (xmlChildElementCount(principal) == (retired ? 1U : 2U) || least) &&
                 (retired ? value(principal, "GroupId") == "S-1-5-4"
                          : value(principal, "UserId") == "S-1-5-18" &&
                                value(principal, "RunLevel") == "HighestAvailable"),
             "unexpected minimal task principal");
        need(xmlChildElementCount(actions) == 1 && attr(actions, "Context") == t.principal,
             "unexpected minimal task action context");
        auto exec = one(actions, "Exec");
        plain(exec, 1);
        t.command = value(exec, "Command");
        t.module = boot ? "dxgiadaptercache.exe" : retired ? "cmd.exe" : "directxdatabaseupdater.exe";
        need(t.command == (retired ? "cmd" : "%windir%\\system32\\" + t.module),
             "unrecognized minimal task executable");
        if (retired) {
            plain(triggers, 1);
            auto tr = one(triggers, "TimeTrigger");
            plain(tr, 3);
            t.start = filetime(value(tr, "StartBoundary"));
            t.end = filetime(value(tr, "EndBoundary"));
            need(value(tr, "Enabled") == "true" && t.start < t.end && t.end <= filetime("2001-01-01T02:00:00"),
                 "unknown expired task interval");
            plain(settings, 2);
            need(value(settings, "DeleteExpiredTaskAfter") == "PT0S" &&
                     value(settings, "UseUnifiedSchedulingEngine") == "true",
                 "unknown expired task cleanup");
        } else {
            plain(triggers, boot ? 3 : 2);
            auto trigger = xmlFirstElementChild(triggers);
            need(is(trigger, boot ? "BootTrigger" : "LogonTrigger"), "wrong minimal task trigger");
            plain(trigger, 2);
            need(value(trigger, "Enabled") == (boot ? "true" : "false") &&
                     value(trigger, "Delay") == (boot ? "PT1M" : "PT10M"),
                 "wrong trigger delay or enable state");
            t.delay = boot ? 60 : 600;
            for (auto tr = xmlNextElementSibling(trigger); tr; tr = xmlNextElementSibling(tr)) {
                need(is(tr, "WnfStateChangeTrigger"), "unknown minimal WNF trigger");
                plain(tr, 1);
                auto state = value(tr, "StateName");
                need(state.size() == 16, "bad WNF state");
                std::array<uint8_t, 8> bytes{};
                for (unsigned i = 0; i < 8; i++)
                    bytes[i] = numeric(std::string_view(state).substr(i * 2, 2), 255, 16);
                t.states.push_back(bytes);
            }
            plain(settings, boot ? 11 : 12);
            for (auto field : {"DisallowStartIfOnBatteries", "StopIfGoingOnBatteries",
                               "RunOnlyIfNetworkAvailable", "AllowStartOnDemand", "RunOnlyIfIdle"})
                need(value(settings, field) == "false", "unknown minimal task scheduling restriction");
            for (auto field : {"AllowHardTerminate", "StartWhenAvailable", "Enabled", "Hidden",
                               "UseUnifiedSchedulingEngine"})
                need(value(settings, field) == "true", "unknown minimal task scheduling option");
            need(value(settings, "MultipleInstancesPolicy") == "Queue" &&
                     (boot || value(settings, "ExecutionTimeLimit") == "PT2H"),
                 "unknown minimal task execution policy");
        }
        t.digest = task_hash(n, t.trigger_crc);
        return t;
    }
    for (auto field : {"Author", "Description", "URI"})
        t.registration[field] = value(reg, field);
    if (event_job)
        plain(reg, 3);
    else {
        for (auto field : {"Source", "SecurityDescriptor", system_job ? "Version" : "Date"})
            t.registration[field] = value(reg, field);
        if (system_job)
            plain(reg, 6);
        t.sddl = t.registration.at("SecurityDescriptor");
    }
    t.uri = t.registration.at("URI");
    need(t.uri.size() <= 512 && t.uri.starts_with("\\Microsoft\\Windows\\") && t.uri.back() != '\\',
         "invalid system task URI");
    for (size_t i = 1; i < t.uri.size();) {
        auto j = t.uri.find('\\', i);
        need(name(t.uri.substr(i, j - i), true), "invalid task path");
        if (j == S::npos)
            break;
        i = j + 1;
    }
    plain(principals, 1);
    t.principal = attr(principal, "id");
    need(name(t.principal) &&
             (system_job ? value(principal, "UserId") == "S-1-5-18" && t.principal == "LocalSystem" &&
                               xmlChildElementCount(principal) == (event_job ? 1U : 2U)
                         : value(principal, "GroupId") == "S-1-5-32-545"),
         "unsupported task principal");
    auto level = event_job ? "LeastPrivilege" : value(principal, "RunLevel");
    need(level == "HighestAvailable" || level == "LeastPrivilege", "unknown run level");
    t.flag_mask = 1U << 24;
    t.flags = (level == "HighestAvailable") ? t.flag_mask : 0;
    need(xmlChildElementCount(actions) == 1 && attr(actions, "Context") == t.principal,
         "unsupported task actions");
    auto exec = one(actions, "Exec");
    plain(exec, system_job ? 2 : 1);
    if (system_job) {
        t.arguments = value(exec, "Arguments");
        if (!event_job)
            need(t.arguments == "-upload", "unsupported system task arguments");
    }
    t.command = value(exec, "Command");
    std::string_view sys = "%systemroot%\\system32\\";
    auto lower = t.command;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; });
    if (system_job && lower.starts_with("%windir%\\system32\\"))
        sys = "%windir%\\system32\\";
    need(lower.starts_with(sys) && lower.ends_with(".exe") && name(lower.substr(sys.size())),
         "unresolved task executable");
    t.module = lower.substr(sys.size());
    if (event_job) {
        plain(triggers, 1);
        auto trigger = one(triggers, "EventTrigger");
        t.event_id = attr(trigger, "id");
        need(guid("{" + t.event_id + "}") && trigger->properties && !trigger->properties->next &&
                 xmlChildElementCount(trigger) == 1,
             "invalid event task trigger ID");
        t.subscription = value(trigger, "Subscription");
        // Retain an existing SCM start-type notification. The offline builder
        // verifies its subscription and callback and never invokes the task.
        need(t.module == "rundll32.exe" && t.arguments == "bfe.dll,BfeOnServiceStartTypeChange" &&
                 t.subscription == "<QueryList><Query Id=\"0\" Path=\"System\"><Select Path=\"System\">"
                                   "*/System/Provider[@Name='Service Control Manager'] and */System/"
                                   "EventID='7040' and */EventData/Data[@Name='param4']='BFE'</Select>"
                                   "</Query></QueryList>",
             "unsupported service event task");
        t.callback_dll = "bfe.dll";
        t.callback_export = "BfeOnServiceStartTypeChange";
        plain(settings, 11);
    }
    for (auto [field, bit] : std::initializer_list<std::pair<const char *, unsigned>>{
             {"Enabled", 22},
             {"Hidden", 23},
             {"AllowHardTerminate", 30},
             {"DisallowStartIfOnBatteries", 4},
             {"StopIfGoingOnBatteries", 5},
             {"AllowStartOnDemand", 8},
             {"StartWhenAvailable", 6},
             {"RunOnlyIfNetworkAvailable", 7},
             {"WakeToRun", 9},
             {"RunOnlyIfIdle", 1},
             {"DisallowStartOnRemoteAppSession", 26}}) {
        std::string_view option(field);
        bool defaulted = event_job && (option == "Enabled" || option == "StartWhenAvailable" ||
                                       option == "DisallowStartOnRemoteAppSession");
        auto v = defaulted ? (option == "Enabled" ? "true" : "false") : value(settings, field);
        need(v == "true" || v == "false", "invalid task setting");
        t.flag_mask |= 1U << bit;
        if (v == "true")
            t.flags |= 1U << bit;
    }
    const std::map<S, unsigned> policies{
        {"Parallel", 10}, {"StopExisting", 11}, {"Queue", 12}, {"IgnoreNew", 13}};
    auto policy = policies.find(value(settings, "MultipleInstancesPolicy"));
    need(policy != policies.end(), "unknown task concurrency policy");
    t.flag_mask |= 15U << 10;
    t.flags |= 1U << policy->second;
    t.priority = numeric(value(settings, "Priority"), 10);
    need(value(settings, "UseUnifiedSchedulingEngine") == "true" &&
             (event_job || value(settings, "ExecutionTimeLimit") == "PT0S"),
         "unsupported scheduler profile");
    if (event_job) {
        t.digest = task_hash(n, t.trigger_crc);
        return t;
    }
    if (system_job) {
        auto duration = [](const S &s) {
            need(s.size() > 3 && s.starts_with("PT") && (s.back() == 'M' || s.back() == 'H'),
                 "unsupported trigger duration");
            return numeric(std::string_view(s).substr(2, s.size() - 3), 168) *
                   (s.back() == 'H' ? 3600u : 60u);
        };
        std::set<S> ids;
        need(!triggers->properties && xmlChildElementCount(triggers) >= 3 &&
                 xmlChildElementCount(triggers) <= 16 && t.module == "wermgr.exe",
             "unsupported boot task profile");
        for (auto tr = xmlFirstElementChild(triggers); tr; tr = xmlNextElementSibling(tr)) {
            RegisteredTask::BootJobTrigger item{};
            item.id = attr(tr, "id");
            need(tr->properties && !tr->properties->next && name(item.id) &&
                     ids.insert(item.id).second && value(tr, "Enabled") == "true",
                 "invalid named boot task trigger");
            if (t.boot_job.empty()) {
                need(is(tr, "BootTrigger") && xmlChildElementCount(tr) == 2,
                     "unsupported first boot job trigger");
                item.kind = RegisteredTask::BootJobTrigger::boot;
                item.delay = duration(value(tr, "Delay"));
            } else if (xmlNextElementSibling(tr)) {
                need(is(tr, "WnfStateChangeTrigger"), "unsupported boot job state trigger");
                item.kind = RegisteredTask::BootJobTrigger::state;
                auto state = value(tr, "StateName");
                need(state.size() == 16, "invalid WNF state");
                for (size_t i = 0; i < 8; i++)
                    item.wnf[i] = numeric(std::string_view(state).substr(2 * i, 2), 255, 16);
                bool data = one(tr, "Data", false), delay = one(tr, "Delay", false);
                need(xmlChildElementCount(tr) == 2u + data + delay, "unexpected WNF trigger field");
                if (data) {
                    auto s = value(tr, "Data");
                    need(!s.empty() && s.size() <= 128 && !(s.size() % 2), "invalid WNF data");
                    for (size_t i = 0; i < s.size(); i += 2)
                        item.data.push_back(numeric(std::string_view(s).substr(i, 2), 255, 16));
                }
                if (delay)
                    item.delay = duration(value(tr, "Delay"));
            } else {
                need(is(tr, "TimeTrigger") && xmlChildElementCount(tr) == 4,
                     "unsupported final boot job trigger");
                item.kind = RegisteredTask::BootJobTrigger::time;
                auto start = value(tr, "StartBoundary");
                need(start.ends_with('Z'), "expected UTC boot task time trigger");
                item.start = filetime(start.substr(0, start.size() - 1));
                item.delay = duration(value(tr, "RandomDelay"));
                auto rep = one(tr, "Repetition");
                plain(rep, 2);
                need(value(rep, "StopAtDurationEnd") == "false", "unsupported repetition mode");
                item.interval = duration(value(rep, "Interval"));
            }
            t.boot_job.push_back(std::move(item));
        }
        t.digest = task_hash(n, t.trigger_crc);
        return t;
    }
    plain(triggers, 3);
    auto logon = xmlFirstElementChild(triggers), calendar = xmlNextElementSibling(logon),
         wnf = xmlNextElementSibling(calendar);
    need(is(logon, "LogonTrigger") && is(calendar, "CalendarTrigger") &&
             is(wnf, "WnfStateChangeTrigger"),
         "unsupported task triggers");
    plain(logon, 1);
    plain(calendar, 4);
    plain(wnf, 2);
    for (auto item : {logon, calendar, wnf})
        need(value(item, "Enabled") == "true", "unsupported inactive task trigger");
    t.start = filetime(value(calendar, "StartBoundary"));
    auto schedule = one(calendar, "ScheduleByDay");
    plain(schedule, 1);
    t.interval = numeric(value(schedule, "DaysInterval"), 365);
    auto delay = value(calendar, "RandomDelay");
    need(t.interval && delay.starts_with("PT") && delay.ends_with('H') && delay.size() > 3,
         "unsupported task delay");
    t.delay = numeric(std::string_view(delay).substr(2, delay.size() - 3), 24) * 3600;
    auto state = value(wnf, "StateName");
    need(state.size() == 16, "invalid task state name");
    for (size_t i = 0; i < 8; i++)
        t.wnf[i] = numeric(std::string_view(state).substr(i * 2, 2), 255, 16);
    t.digest = task_hash(n, t.trigger_crc);
    return t;
}

void feature_schedule(xmlNode *n, RegisteredTask &t) {
    using F = RegisteredTask::FeatureSchedule;
    const S root = "\\Microsoft\\Windows\\Flighting\\FeatureConfig\\";
    if (!t.uri.starts_with(root))
        return;
    auto leaf = t.uri.substr(root.size());
    if (leaf != "ReconcileFeatures" && leaf != "UsageDataFlushing" &&
        leaf != "BootstrapUsageDataReporting")
        return;
    bool timed = leaf == "BootstrapUsageDataReporting", reconcile = leaf == "ReconcileFeatures";
    t.feature = timed ? F::bootstrap_time : reconcile ? F::append_state : F::prototype;
    need(t.schema_version == 0x10006 && t.principal == "LocalSystem" && t.com_data.empty() &&
             t.sddl == "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;AU)",
         "unexpected FeatureConfig registration");
    auto principal = one(one(n, "Principals"), "Principal"), actions = one(n, "Actions");
    auto one_attr = [](xmlNode *node, const char *key) {
        auto a = node->properties;
        return a && !a->ns && !a->next && xmlStrEqual(a->name, BAD_CAST key);
    };
    need(xmlChildElementCount(n) == 5 && one_attr(principal, "id") &&
             xmlChildElementCount(principal) == 2 && value(principal, "RunLevel") == "LeastPrivilege" &&
             one_attr(actions, "Context") && xmlChildElementCount(one(actions, "ComHandler")) == 1,
         "unexpected feature task principal or action");
    auto settings = one(n, "Settings");
    std::map<S, S> text{{"MultipleInstancesPolicy", "IgnoreNew"},
                        {"DisallowStartIfOnBatteries", "false"},
                        {"StopIfGoingOnBatteries", "false"},
                        {"AllowHardTerminate", "true"},
                        {"StartWhenAvailable", reconcile ? "false" : "true"},
                        {"RunOnlyIfNetworkAvailable", "false"},
                        {"AllowStartOnDemand", "true"},
                        {"Enabled", "true"},
                        {"Hidden", "false"},
                        {"RunOnlyIfIdle", "false"},
                        {"DisallowStartOnRemoteAppSession", "false"},
                        {"UseUnifiedSchedulingEngine", "true"},
                        {"WakeToRun", "false"},
                        {"ExecutionTimeLimit", timed ? "PT4H" : "PT5M"},
                        {"Priority", "7"}};
    plain(settings, text.size() + 1);
    for (auto &[k, v] : text)
        need(value(settings, k.c_str()) == v, "unsupported feature task settings");
    auto idle = one(settings, "IdleSettings");
    plain(idle, 2);
    need(value(idle, "StopOnIdleEnd") == "false" && value(idle, "RestartOnIdle") == "false",
         "unexpected feature idle settings");
    t.execution_seconds = timed ? 14400 : 300;
    t.flags = reconcile ? 0x42422100 : 0x42422140;
    auto list = one(n, "Triggers");
    if (timed) {
        plain(list, 1);
        auto time = one(list, "TimeTrigger");
        plain(time, 5);
        auto rep = one(time, "Repetition");
        plain(rep, 2);
        need(value(rep, "Interval") == "PT15M" && value(rep, "StopAtDurationEnd") == "false" &&
                 value(time, "Enabled") == "true" && value(time, "ExecutionTimeLimit") == "PT4H" &&
                 value(time, "RandomDelay") == "PT1M",
             "unsupported feature time trigger");
        auto start = value(time, "StartBoundary");
        need(start.size() == 25 && (start[19] == '-' || start[19] == '+') && start[22] == ':',
             "missing time zone in task boundary");
        int offset = 3600 * int(numeric(std::string_view(start).substr(20, 2), 14)) +
                     60 * int(numeric(std::string_view(start).substr(23, 2), 59));
        need(offset <= 14 * 3600, "task UTC offset too large");
        auto utc = int64_t(filetime(start.substr(0, 19))) +
                   (start[19] == '-' ? 1 : -1) * int64_t(offset) * 10000000;
        need(utc > 0, "invalid feature task UTC boundary");
        t.first_fire = uint64_t(utc);
        t.periodic_seconds = 900;
        t.random_delay = 60;
        return;
    }
    need(!list->properties && xmlChildElementCount(list) > 0 && xmlChildElementCount(list) <= 32,
         "invalid feature WNF trigger list");
    std::set<std::array<uint8_t, 8>> seen;
    for (auto tr = xmlFirstElementChild(list); tr; tr = xmlNextElementSibling(tr)) {
        auto delay = one(tr, "Delay", false), data = one(tr, "Data", false);
        need(is(tr, "WnfStateChangeTrigger") && value(tr, "Enabled") == "true",
             "unsupported feature trigger type");
        plain(tr, 2 + (delay ? 1u : 0u) + (data ? 1u : 0u));
        auto state = value(tr, "StateName");
        need(state.size() == 16, "invalid WNF state");
        RegisteredTask::FeatureTrigger f;
        for (size_t i = 0; i < 8; ++i)
            f.state[i] = numeric(std::string_view(state).substr(i * 2, 2), 255, 16);
        need(seen.insert(f.state).second, "duplicate feature WNF state");
        if (delay) {
            need(value(tr, "Delay") == "PT3M", "unsupported feature trigger delay");
            f.delay = 180;
        }
        if (data) {
            auto bytes = value(tr, "Data");
            need(!bytes.empty() && bytes.size() % 2 == 0 && bytes.size() <= 64,
                 "invalid feature trigger payload");
            for (size_t i = 0; i < bytes.size(); i += 2)
                f.data.push_back(numeric(std::string_view(bytes).substr(i, 2), 255, 16));
        }
        t.feature_states.push_back(std::move(f));
    }
    if (reconcile && t.feature_states.size() >= 2) {
        std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> copy(xmlNewDoc(BAD_CAST "1.0"), xmlFreeDoc);
        need(bool(copy), "cannot allocate task XML");
        auto root = xmlDocCopyNode(n, copy.get(), 1);
        need(root, "cannot copy task");
        xmlDocSetRootElement(copy.get(), root);
        need(xmlReconciliateNs(copy.get(), root) >= 0, "invalid task XML namespace");
        auto tr = xmlLastElementChild(one(root, "Triggers"));
        xmlUnlinkNode(tr);
        xmlFreeNode(tr);
        uint32_t crc = 0;
        t.without_last_trigger = task_hash(root, crc);
    }
}
RegisteredTask canonical_task(xmlNode *n) {
    RegisteredTask t;
    t.canonical_task = true;
    need(is(n, "Task"), "not a native task definition");
    if (n->properties) {
        need(!n->properties->ns && !n->properties->next &&
                 xmlStrEqual(n->properties->name, BAD_CAST "version"),
             "unknown task attribute");
        auto v = attr(n, "version");
        need(v.size() == 3 && v.starts_with("1.") && v[2] >= '0' && v[2] <= '6',
             "unsupported canonical task schema");
        t.schema_version = 0x10000 + unsigned(v[2] - '0');
    }
    auto reg = one(n, "RegistrationInfo"), principals = one(n, "Principals"),
         principal = one(principals, "Principal"), actions = one(n, "Actions"),
         handler = xmlFirstElementChild(actions);
    plain(principals, 1);
    // An Exec action may carry an id (RemoteAssistance); the action cache
    // stores it, so verify_actions compares it.
    const bool action_id = handler && is(handler, "Exec") && handler->properties && !handler->properties->ns &&
                           !handler->properties->next && xmlStrEqual(handler->properties->name, BAD_CAST "id");
    // Several actions are accepted only as Exec actions of one System32 program.
    const auto action_count = xmlChildElementCount(actions);
    need(!reg->properties && xmlChildElementCount(reg) <= 12 && action_count >= 1 && action_count <= 8 &&
             (action_count == 1 || (handler && is(handler, "Exec"))) &&
             handler && (!handler->properties || action_id) && xmlChildElementCount(handler) >= 1 &&
             xmlChildElementCount(handler) <= (is(handler, "Exec") ? 3U : 2U) &&
             (is(handler, "ComHandler") || is(handler, "Exec")),
         "unrecognized retained task action");
    if (action_id) {
        t.action_id = attr(handler, "id");
        need(!t.action_id.empty() && t.action_id.size() <= 256, "invalid task action id");
    }
    // A retained task may run as any principal: check_canonical_task() requires
    // the target's registration, including the persisted principal and action
    // context, to match the authenticated base image and the signed XML hash.
    t.principal = attr(principal, "id");
    // Principal ids may be Task Scheduler variables such as "$creator".
    const bool variable = t.principal.size() > 1 && t.principal[0] == '$' && name(t.principal.substr(1));
    // Or words separated by single spaces ("Interactive Users").
    auto spaced = t.principal;
    std::replace(spaced.begin(), spaced.end(), ' ', '_');
    const bool words = !t.principal.starts_with(' ') && !t.principal.ends_with(' ') &&
                       t.principal.find("  ") == S::npos && name(spaced);
    need((name(t.principal) || variable || words) && attr(actions, "Context") == t.principal &&
             (one(principal, "UserId", false) || one(principal, "GroupId", false)),
         "retained task is not bound to its declared principal");
    for (auto k = xmlFirstElementChild(reg); k; k = xmlNextElementSibling(k)) {
        S label(reinterpret_cast<const char *>(k->name));
        const std::set<S> allowed{"URI",  "Author",  "Source",       "Description", "SecurityDescriptor",
                                  "Date", "Version", "Documentation"};
        need(allowed.contains(label) && is(k, label.c_str()) && !k->properties &&
                 !xmlChildElementCount(k) &&
                 t.registration.emplace(label, value(reg, label.c_str())).second,
             "unknown task registration field");
    }
    auto uri = t.registration.find("URI");
    need(uri != t.registration.end(), "missing signed task URI");
    t.uri = uri->second;
    if (!t.uri.starts_with('\\'))
        t.uri = "\\" + t.uri;
    // Task paths are case-insensitive (one manifest writes \microsoft\windows\...).
    S folded_uri = t.uri;
    for (auto &ch : folded_uri)
        if (ch >= 'A' && ch <= 'Z')
            ch = char(ch + 32);
    // Inbox tasks also live under \Microsoft\ outside \Windows\
    // (\Microsoft\XblGameSave\XblGameSaveTask); each is retained only when it
    // matches the canonical registration exactly.
    need((folded_uri.starts_with("\\microsoft\\windows\\") ||
          folded_uri.starts_with("\\microsoft\\xblgamesave\\")) &&
             t.uri.size() <= 512,
         "not a Windows system task");
    for (size_t p = 1; p < t.uri.size();) {
        auto end = t.uri.find('\\', p);
        need(name(t.uri.substr(p, end == S::npos ? end : end - p), true), "invalid task path");
        if (end == S::npos)
            break;
        p = end + 1;
        need(p < t.uri.size(), "trailing task separator");
    }
    if (is(handler, "ComHandler")) {
        t.com_class = value(handler, "ClassId");
        if (t.com_class.size() == 36 && t.com_class.front() != '{') // WinSAT omits the braces
            t.com_class = "{" + t.com_class + "}";
        std::array<uint8_t, 16> g{};
        need(parse_windows_guid(t.com_class, g), "invalid task COM identity");
        if (auto data = one(handler, "Data", false))
            t.com_data = value(handler, "Data");
        else
            plain(handler, 1);
    } else {
        // A native System32 executable. Arguments and the working directory are
        // compared with the persisted action record by verify_actions().
        auto exec = [&](xmlNode *h) {
            RegisteredTask::ExecAction a;
            for (auto k = xmlFirstElementChild(h); k; k = xmlNextElementSibling(k)) {
                S label(reinterpret_cast<const char *>(k->name));
                need((label == "Command" || label == "Arguments" || label == "WorkingDirectory") &&
                         is(k, label.c_str()) && !k->properties && !xmlChildElementCount(k),
                     "unknown task executable field");
            }
            a.command = value(h, "Command");
            if (one(h, "Arguments", false))
                a.arguments = value(h, "Arguments");
            if (one(h, "WorkingDirectory", false))
                a.working_directory = value(h, "WorkingDirectory");
            auto path = a.command;
            for (auto &c : path)
                if (c >= 'A' && c <= 'Z')
                    c = char(c + 32);
            for (std::string_view prefix :
                 {"%windir%\\system32\\", "%systemroot%\\system32\\", "c:\\windows\\system32\\"})
                if (path.starts_with(prefix)) {
                    a.module = path.substr(prefix.size());
                    // One System32 subdirectory (Wat\WatAdminSvc.exe).
                    if (auto slash = a.module.find('\\'); slash != S::npos && name(a.module.substr(0, slash)) &&
                                                           a.module.find('\\', slash + 1) == S::npos) {
                        S sub = a.command.substr(prefix.size(), slash);
                        t.module_dir = "$(runtime.system32)\\" + sub + "\\";
                        a.module = a.module.substr(slash + 1);
                    }
                }
            // A bare program name ("cmd", "sc.exe") resolves through the
            // System32 search path.
            if (a.module.empty() && path.find_first_of("\\/%:") == S::npos)
                a.module = path.ends_with(".exe") ? path : path + ".exe";
            if (constexpr std::string_view defender = "%programfiles%\\windows defender\\";
                a.module.empty() && path.starts_with(defender)) {
                a.module = path.substr(defender.size());
                t.module_dir = "$(runtime.programFiles)\\Windows Defender\\";
            }
            // A program under ProgramData (Sense's InstallSenseClient task runs
            // ...\Windows Defender Advanced Threat Protection\Task\SenseTask.exe,
            // which Sense installs later): its folder is recorded, not resolved.
            if (constexpr std::string_view data = "%programdata%\\"; a.module.empty() && path.starts_with(data)) {
                auto rest = a.command.substr(data.size());
                auto slash = rest.rfind('\\');
                need(slash != S::npos && rest.size() <= 260, "invalid ProgramData task program");
                for (size_t p = 0; p < slash;) {
                    auto q = std::min(rest.find('\\', p), slash);
                    auto seg = rest.substr(p, q - p);
                    need(!seg.empty() && seg != "." && seg != ".." && seg.front() != ' ' && seg.back() != ' ' &&
                             seg.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_.") ==
                                 S::npos,
                         "invalid ProgramData task program");
                    p = q + 1;
                }
                a.module = path.substr(data.size() + slash + 1);
                t.module_dir = "$(runtime.programData)\\" + rest.substr(0, slash) + "\\";
            }
            need(name(a.module) && a.module.ends_with(".exe"),
                 "task command is not a direct System32 executable");
            return a;
        };
        auto first = exec(handler);
        t.command = first.command;
        t.arguments = first.arguments;
        t.working_directory = first.working_directory;
        t.module = first.module;
        for (auto more = xmlNextElementSibling(handler); more; more = xmlNextElementSibling(more)) {
            need(is(more, "Exec") && !more->properties && xmlChildElementCount(more) >= 1 &&
                     xmlChildElementCount(more) <= 3,
                 "unrecognized retained task action");
            auto a = exec(more);
            auto folder = [](S command) {
                for (auto &c : command)
                    if (c >= 'A' && c <= 'Z')
                        c = char(c + 32);
                if (command.starts_with("%systemroot%\\"))
                    command.replace(0, 12, "%windir%");
                else if (command.starts_with("c:\\windows\\"))
                    command.replace(0, 10, "%windir%");
                return command.substr(0, command.rfind('\\') + 1);
            };
            need(a.module == t.module && folder(a.command) == folder(t.command),
                 "multi-action task runs different executables");
            t.more_actions.push_back(std::move(a));
        }
    }
    if (auto it = t.registration.find("SecurityDescriptor"); it != t.registration.end())
        t.sddl = it->second;
    t.digest = task_hash(n, t.trigger_crc);
    feature_schedule(n, t);
    return t;
}
uint64_t read(std::span<const uint8_t> b, size_t off, unsigned width) {
    need(off <= b.size() && width <= b.size() - off, "truncated task cache");
    uint64_t v = 0;
    for (unsigned i = 0; i < width; i++)
        v |= uint64_t(b[off + i]) << (8 * i);
    return v;
}
B binary(const HiveEdit &h, const S &key, const char *name) {
    auto v = h.read(key, name);
    need(v && v->type == 3 && !v->bytes.empty() && v->bytes.size() <= 2U << 20,
         "missing task cache binary");
    return std::move(v->bytes);
}
void verify_actions(const B &b, const RegisteredTask &t) {
    size_t pos = 0;
    auto num = [&](unsigned n) {
        auto v = read(b, pos, n);
        pos += n;
        return v;
    };
    auto text = [&](const S &s) {
        auto encoded = reg_utf16(s);
        encoded.resize(encoded.size() - 2);
        need(num(4) == encoded.size() && encoded.size() <= b.size() - pos &&
                 std::equal(encoded.begin(), encoded.end(), b.begin() + pos),
             "task action string mismatch");
        pos += encoded.size();
    };
    need(num(2) == 3, "unsupported task action cache version");
    text(t.principal);
    if (!t.com_class.empty()) {
        std::array<uint8_t, 16> guid{};
        need(num(2) == 0x7777 && num(4) == 0 && parse_windows_guid(t.com_class, guid) &&
                 b.size() - pos >= guid.size() && std::equal(guid.begin(), guid.end(), b.begin() + pos),
             "registered task COM activation differs");
        pos += guid.size();
        text(t.com_data);
        need(pos == b.size(), "additional system COM task action");
        return;
    }
    // Each Exec record: type, id, command, arguments, directory, u16 flags (0).
    auto exec = [&](const S &id, const S &command, const S &arguments, const S &directory) {
        need(num(2) == 0x6666, "unexpected task action type");
        text(id); // empty unless the Exec element declares an id
        text(command);
        text(arguments);
        text(directory);
        need(num(2) == 0, "unexpected version 3 action flags");
    };
    exec(t.action_id, t.command, t.arguments, t.working_directory);
    for (const auto &a : t.more_actions)
        exec(a.id, a.command, a.arguments, a.working_directory);
    need(pos == b.size(), "additional task actions");
}
void verify_triggers(const B &b, const RegisteredTask &t) {
    // Version 23's JobBucket has 8-byte-aligned fields. Only compare semantic
    // bytes; the scheduler leaves machine-specific data in alignment padding.
    need(read(b, 0, 1) == 23 && (read(b, 40, 4) & t.flag_mask) == t.flags,
         "scheduled task flags do not match");
    auto id = reg_utf16(t.principal);
    need(read(b, 56, 4) == id.size() && 64 + id.size() <= b.size() &&
             std::equal(id.begin(), id.end(), b.begin() + 64),
         "scheduled task principal ID mismatch");
    size_t p = 64 + ((id.size() + 7) & ~size_t(7));
    using K = RegisteredTask::SystemTrigger;
    if (t.boot_repair) {
        need(b.size() == 264 && read(b, 40, 4) == t.flags &&
                 read(b, 48, 4) == t.trigger_crc && read(b, 160, 4) == 0x6666 &&
                 read(b, 168, 8) == read(b, 24, 8) &&
                 read(b, 184, 8) == UINT64_MAX && read(b, 200, 4) == UINT32_MAX &&
                 read(b, 224, 4) == 1 && read(b, 248, 8) == 0x0a8e0d2ca3bc0875ULL &&
                 read(b, 256, 8) == 0,
             "SyspartRepair trigger registration differs");
        return;
    }
    const bool minimal = t.system_trigger != K::none, retired = t.system_trigger == K::expired_time;
    const bool system =
        !t.com_class.empty() || !t.boot_job.empty() || !t.subscription.empty() || (minimal && !retired);
    const B trustee = retired  ? B{1, 1, 0, 0, 0, 0, 0, 5, 4, 0, 0, 0}
                      : system ? B{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}
                               : B{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0};
    need(read(b, p + 8, 1) == 0 && read(b, p + 16, 1) == 0 &&
             read(b, p + 24, 4) == (system || retired ? 5u : 4u) &&
             read(b, p + 32, 4) == trustee.size() && p + 40 + trustee.size() <= b.size() &&
             std::equal(trustee.begin(), trustee.end(), b.begin() + p + 40),
         "scheduled task group SID mismatch");
    if (!t.com_class.empty()) {
        if (t.monthly_maintenance) {
            // The 88-byte settings extension ends in the calendar period,
            // deadline and exclusivity. This profile specifies one month only.
            std::array<uint8_t, 32> calendar{};
            calendar[2] = 1;
            need(b.size() == p + 160 && read(b, p + 64, 4) == 88 && read(b, p + 80, 4) == 259200 &&
                     read(b, p + 88, 4) == 7 &&
                     std::equal(calendar.begin(), calendar.end(), b.begin() + p + 128),
                 "monthly maintenance schedule differs");
            return;
        }
        if (t.start) {
            need(read(b, p + 64, 4) == 44 && read(b, p + 80, 4) == 3600 && read(b, p + 88, 4) == 7,
                 "COM task execution time or priority differs");
            p += 120;
        } else {
            need(read(b, p + 64, 4) == 0, "unexpected system COM settings extension");
            p += 72;
        }
        for (const auto &state : t.states) {
            need(b.size() - p >= 104 && read(b, p, 4) == 0x6666 && !read(b, p + 8, 1) &&
                     !read(b, p + 24, 1) && !read(b, p + 40, 4) && !read(b, p + 48, 4) &&
                     read(b, p + 64, 1) == 1 && !read(b, p + 80, 4) &&
                     std::equal(state.begin(), state.end(), b.begin() + p + 88) && !read(b, p + 96, 4),
                 "registered COM task WNF trigger differs");
            p += 104;
        }
        if (t.start) {
            need(b.size() - p == 104 && read(b, p, 4) == 0xdddd && read(b, p + 8, 1) == 1 &&
                     read(b, p + 16, 8) == t.start && read(b, p + 24, 1) == 1 &&
                     read(b, p + 32, 8) == t.end && !read(b, p + 40, 8) && !read(b, p + 48, 8) &&
                     read(b, p + 56, 4) == t.interval && read(b, p + 64, 4) == UINT32_MAX &&
                     !read(b, p + 68, 4) && !read(b, p + 72, 8) && read(b, p + 80, 2) == 0x100 &&
                     read(b, p + 84, 4) == 1 && !read(b, p + 88, 4) && !read(b, p + 96, 4),
                 "COM task repetition or time boundaries differ");
            p += 104;
        }
        need(p == b.size(), "additional system COM task triggers");
        return;
    }
    if (minimal) {
        const bool boot = t.system_trigger == K::boot_states;
        // The boot profile uses scheduler defaults and has no settings
        // extension. The logon and expired profiles carry the 44-byte form.
        need(read(b, 40, 4) == (retired ? 0x4240a138u : 0x43c21048u) &&
                 read(b, p + 64, 4) == (boot ? 0 : 44) &&
                 (boot || (read(b, p + 80, 4) == (retired ? 259200 : 7200) && read(b, p + 88, 4) == 7)),
             "minimal task settings disagree with signed XML");
        p += boot ? 72 : 120;
        if (retired) {
            need(read(b, 8, 1) == 1 && read(b, 24, 1) == 1 && read(b, 16, 8) == t.start &&
                     read(b, 32, 8) == t.end && b.size() == p + 104 && read(b, p, 4) == 0xdddd &&
                     read(b, p + 8, 1) == 1 && read(b, p + 24, 1) == 1 &&
                     read(b, p + 16, 8) == t.start && read(b, p + 32, 8) == t.end &&
                     read(b, p + 56, 4) == 0 && read(b, p + 84, 1) == 1 && read(b, p + 96, 4) == 0,
                 "expired task interval or trigger activation differs");
            return;
        }
        auto common = [&](uint32_t kind, bool enabled, unsigned delay) {
            need(read(b, p, 4) == kind && read(b, p + 8, 1) == 0 && read(b, p + 24, 1) == 0 &&
                     read(b, p + 40, 4) == delay && read(b, p + 48, 4) == 0 &&
                     read(b, p + 64, 1) == enabled && !read(b, p + 80, 4),
                 "minimal task trigger configuration differs");
        };
        common(boot ? 0xffff : 0xaaaa, boot, t.delay);
        if (!boot)
            need(read(b, p + 88, 1) == 1, "logon trigger is tied to a different user");
        p += boot ? 88 : 96;
        for (const auto &state : t.states) {
            common(0x6666, true, 0);
            need(b.size() - p >= 104 && std::equal(state.begin(), state.end(), b.begin() + p + 88) &&
                     read(b, p + 96, 4) == 0,
                 "wrong scheduled WNF subscription");
            p += 104;
        }
        need(p == b.size(), "extra triggers in minimal task");
        return;
    }
    need(read(b, p + 64, 4) == 44 && read(b, p + 88, 4) == t.priority,
         "scheduled task settings mismatch");
    p += 120;
    if (!t.subscription.empty()) {
        // Compare the signed trigger ID and subscription. The scheduler's
        // alignment padding between those two fields is unspecified.
        need(read(b, p - 40, 4) == 259200 && read(b, p, 4) == 0xcccc && !read(b, p + 8, 1) &&
                 !read(b, p + 24, 1) && !read(b, p + 40, 4) && !read(b, p + 48, 4) &&
                 read(b, p + 64, 1) == 1 && read(b, p + 80, 4) == 72,
             "unexpected service event trigger settings");
        auto trigger_id = reg_utf16(t.event_id);
        auto query = reg_utf16(t.subscription);
        need(trigger_id.size() == 74 && p + 156 <= b.size() &&
                 std::equal(trigger_id.begin(), trigger_id.end() - 2, b.begin() + p + 84) &&
                 read(b, p + 160, 4) == query.size() / 2 - 1 && p + 168 + query.size() <= b.size() &&
                 std::equal(query.begin(), query.end(), b.begin() + p + 168),
             "compiled event subscription differs from the task");
        auto end = (p + 168 + query.size() + 7) & ~size_t(7);
        need(end + 24 == b.size() &&
                 std::all_of(b.begin() + end, b.end(), [](auto byte) { return byte == 0; }),
             "additional event task trigger or value queries");
        return;
    }
    if (system) {
        for (const auto &tr : t.boot_job) {
            using T = RegisteredTask::BootJobTrigger;
            bool time = tr.kind == T::time, state = tr.kind == T::state;
            need(read(b, p, 4) == (time    ? 0xdddd
                                   : state ? 0x6666
                                           : 0xffff),
                 "boot job trigger kind mismatch");
            if (time) {
                need(read(b, p + 16, 8) == tr.start && read(b, p + 56, 4) == tr.interval &&
                         read(b, p + 84, 1) == 1 && read(b, p + 88, 4) == tr.delay,
                     "boot job time trigger differs");
            } else
                need(read(b, p + 8, 1) == 0 && read(b, p + 24, 1) == 0 &&
                         read(b, p + 40, 4) == tr.delay && read(b, p + 48, 4) == 0 &&
                         read(b, p + 64, 1) == 1,
                     "boot/WNF settings differ");
            size_t slot = time ? 96 : 80;
            auto id = reg_utf16(tr.id);
            id.resize(id.size() - 2);
            need(read(b, p + slot, 4) == id.size() && p + slot + 4 + id.size() <= b.size() &&
                     std::equal(id.begin(), id.end(), b.begin() + p + slot + 4),
                 "boot task trigger identifier differs");
            p += slot + ((4 + id.size() + 7) & ~size_t(7));
            if (state) {
                need(p + 16 <= b.size() && std::equal(tr.wnf.begin(), tr.wnf.end(), b.begin() + p) &&
                         read(b, p + 8, 4) == tr.data.size() && p + 16 + tr.data.size() <= b.size() &&
                         std::equal(tr.data.begin(), tr.data.end(), b.begin() + p + 16),
                     "boot task WNF state or data differs");
                p += 16 + tr.data.size();
            }
        }
        need(p == b.size(), "additional boot task triggers");
        return;
    }
    need(b.size() == p + 304 && read(b, p, 2) == 0xaaaa && read(b, p + 64, 1) == 1 &&
             read(b, p + 88, 1) == 1,
         "scheduled task logon trigger mismatch");
    p += 96;
    need(read(b, p, 2) == 0xdddd && read(b, p + 8, 1) == 1 && read(b, p + 16, 8) == t.start &&
             read(b, p + 68, 4) == 1 && read(b, p + 72, 2) == t.interval &&
             read(b, p + 88, 4) == t.delay,
         "scheduled task daily trigger mismatch");
    p += 104;
    need(read(b, p, 2) == 0x6666 && read(b, p + 64, 1) == 1 &&
             std::equal(t.wnf.begin(), t.wnf.end(), b.begin() + p + 88),
         "scheduled task WNF trigger mismatch");
}
} // namespace
namespace {
// TaskCache JobBucket (Triggers, version 23) and action cache writer. Every
// rule below was checked against all 280 registered tasks of the modelled
// forms in the 26100.1 image, and against the 26100.1742 reference's new
// registrations (OOBEFodSetup, SustainabilityTelemetry, UnifiedConsentSyncTask).
// Fields are 8-byte aligned relative to their record; bytes the scheduler
// leaves uninitialized are written as zero.
struct JobBlob {
    B b;
    size_t base = 0;
    void zero(size_t n) { b.insert(b.end(), n, 0); }
    void bytes(const B &v) { b.insert(b.end(), v.begin(), v.end()); }
    void u8(unsigned v, size_t pad = 7) {
        b.push_back(uint8_t(v));
        zero(pad);
    }
    void u16(unsigned v) {
        b.push_back(uint8_t(v));
        b.push_back(uint8_t(v >> 8));
    }
    void u32(uint32_t v, size_t pad = 4) {
        for (int i = 0; i < 4; ++i)
            b.push_back(uint8_t(v >> (8 * i)));
        zero(pad);
    }
    void u64(uint64_t v) {
        for (int i = 0; i < 8; ++i)
            b.push_back(uint8_t(v >> (8 * i)));
    }
    void align() {
        while ((b.size() - base) % 8)
            b.push_back(0);
    }
    void tstime(std::pair<bool, uint64_t> t) {
        u8(t.first ? 1 : 0);
        u64(t.second);
    }
};
std::optional<S> optional_value(xmlNode *parent, const char *field) {
    if (!parent || !one(parent, field, false))
        return std::nullopt;
    auto v = value(parent, field);
    auto a = v.find_first_not_of(" \t\r\n"), z = v.find_last_not_of(" \t\r\n");
    return a == S::npos ? S{} : v.substr(a, z - a + 1);
}
bool flag(xmlNode *parent, const char *field, bool fallback) {
    auto v = optional_value(parent, field);
    if (!v)
        return fallback;
    need(*v == "true" || *v == "false", "invalid task boolean");
    return *v == "true";
}
// ISO 8601 duration parts: years, months, weeks, days, hours, minutes, seconds.
std::array<uint32_t, 7> duration_parts(const S &s) {
    std::array<uint32_t, 7> out{};
    need(s.size() >= 2 && s.size() <= 64 && s[0] == 'P', "invalid task duration");
    bool time = false;
    size_t pos = 1, digits = 1;
    while (pos < s.size()) {
        if (s[pos] == 'T') {
            need(!time, "invalid task duration");
            time = true;
            ++pos;
            continue;
        }
        auto end = s.find_first_not_of("0123456789", pos);
        need(end != S::npos && end > pos && end - pos <= 9, "invalid task duration");
        auto n = numeric(std::string_view(s).substr(pos, end - pos), 999999999);
        const char unit = s[end];
        int slot = time ? (unit == 'H' ? 4 : unit == 'M' ? 5 : unit == 'S' ? 6 : -1)
                        : (unit == 'Y' ? 0 : unit == 'M' ? 1 : unit == 'W' ? 2 : unit == 'D' ? 3 : -1);
        need(slot >= 0 && !out[slot], "invalid task duration");
        out[slot] = n;
        pos = end + 1;
        digits = 0;
    }
    need(!digits || s.size() > 1, "invalid task duration");
    return out;
}
uint32_t seconds(const S &s) {
    auto p = duration_parts(s);
    need(!p[0] && !p[1], "calendar duration in seconds field");
    uint64_t v = ((uint64_t(p[2]) * 7 + p[3]) * 24 + p[4]) * 3600 + uint64_t(p[5]) * 60 + p[6];
    need(v < UINT32_MAX, "task duration too long");
    return uint32_t(v);
}
uint32_t seconds_or(xmlNode *parent, const char *field, uint32_t fallback) {
    auto v = optional_value(parent, field);
    return v ? seconds(*v) : fallback;
}
std::pair<bool, uint64_t> boundary(const S &s) {
    // A time without Z is local: stored as written, flagged as localized.
    const bool utc = s.ends_with('Z');
    return {!utc, filetime(utc ? s.substr(0, s.size() - 1) : s)};
}
B sid_of(const S &s) {
    std::vector<S> parts;
    for (size_t p = 0;;) {
        auto e = s.find('-', p);
        parts.push_back(s.substr(p, e - p));
        if (e == S::npos)
            break;
        p = e + 1;
    }
    need(parts.size() >= 3 && parts.size() <= 18 && parts[0] == "S" && parts[1] == "1", "invalid task SID");
    B out{1, uint8_t(parts.size() - 3), 0, 0, 0, 0, 0, uint8_t(numeric(parts[2], 255))};
    for (size_t i = 3; i < parts.size(); ++i) {
        auto v = numeric(parts[i], UINT32_MAX);
        for (int k = 0; k < 4; ++k)
            out.push_back(uint8_t(v >> (8 * k)));
    }
    return out;
}
void trigger_id(xmlNode *x, JobBlob &o) {
    auto id = reg_utf16(attr(x, "id"));
    id.resize(id.size() - 2); // stored without its terminating NUL
    o.u32(uint32_t(id.size()), 0);
    o.bytes(id);
    o.align();
}
void encode_trigger(xmlNode *x, JobBlob &o) {
    const S k(reinterpret_cast<const char *>(x->name));
    const bool schedule = k == "TimeTrigger" || k == "CalendarTrigger";
    const uint32_t magic = k == "LogonTrigger"            ? 0xaaaa
                           : k == "BootTrigger"           ? 0xffff
                           : k == "IdleTrigger"           ? 0xeeee
                           : k == "WnfStateChangeTrigger" ? 0x6666
                           : k == "RegistrationTrigger"   ? 0x8888
                           : k == "EventTrigger"          ? 0xcccc
                           : k == "SessionStateChangeTrigger" ? 0x7777
                           : schedule                     ? 0xdddd
                                                          : 0;
    need(magic && is(x, k.c_str()), "unmodelled task trigger");
    o.u32(magic);
    auto start = optional_value(x, "StartBoundary"), end = optional_value(x, "EndBoundary");
    o.tstime(start ? boundary(*start) : std::pair<bool, uint64_t>{false, 0});
    const bool enabled = flag(x, "Enabled", true);
    auto rep = one(x, "Repetition", false);
    const uint32_t interval = seconds_or(rep, "Interval", 0), span = seconds_or(rep, "Duration", 0);
    const bool stop = flag(rep, "StopAtDurationEnd", false);
    if (schedule) {
        o.tstime(end ? boundary(*end) : std::pair<bool, uint64_t>{false, 0});
        o.zero(16);
        o.u32(interval, 0);
        o.u32(span, 0);
        o.u32(seconds_or(x, "ExecutionTimeLimit", UINT32_MAX), 0);
        if (k == "TimeTrigger") {
            o.u32(0, 0);
            o.u32(0, 0);
            o.u32(0, 0);
        } else if (auto month = one(x, "ScheduleByMonth", false)) {
            // By days of month: type 3, a day bitmask, a month bitmask.
            auto days = one(month, "DaysOfMonth", false), months = one(month, "Months", false);
            need(days && months && xmlChildElementCount(month) == 2, "unmodelled monthly schedule");
            uint32_t day_mask = 0;
            for (auto d = xmlFirstElementChild(days); d; d = xmlNextElementSibling(d)) {
                need(is(d, "Day"), "unmodelled monthly schedule day");
                day_mask |= 1u << (numeric(string(xmlNodeGetContent(d)), 31) - 1);
            }
            static const char *names[] = {"January", "February", "March",     "April",   "May",      "June",
                                          "July",    "August",   "September", "October", "November", "December"};
            unsigned month_mask = 0;
            for (auto m = xmlFirstElementChild(months); m; m = xmlNextElementSibling(m)) {
                auto it = std::find_if(std::begin(names), std::end(names), [&](const char *n) { return is(m, n); });
                need(it != std::end(names) && !xmlFirstElementChild(m), "unmodelled monthly schedule month");
                month_mask |= 1u << (it - std::begin(names));
            }
            o.u32(3, 0);
            o.u32(day_mask, 0);
            o.u16(month_mask);
            o.u16(0);
        } else {
            auto day = one(x, "ScheduleByDay", false);
            need(day && xmlChildElementCount(day) <= 1, "unmodelled calendar schedule");
            o.u32(1, 0);
            auto every = optional_value(day, "DaysInterval");
            o.u32(every ? numeric(*every, 365) : 1, 0);
            o.u32(0, 0);
        }
        o.b.push_back(stop ? 1 : 0);
        o.b.push_back(enabled ? 1 : 0);
        o.u16(0);
        o.u32(1, 0);
        o.u32(seconds_or(x, "RandomDelay", 0), 0);
        o.zero(4);
        trigger_id(x, o);
        return;
    }
    o.tstime(end ? boundary(*end) : std::pair<bool, uint64_t>{false, UINT64_MAX});
    o.u32(seconds_or(x, "Delay", 0), 0);
    o.u32(seconds_or(x, "ExecutionTimeLimit", UINT32_MAX), 0);
    o.u32(interval, 0);
    o.u32(span, 0);
    // The repetition duration again (every trigger kind in the reference
    // TaskCache; UserTask's event trigger: 14400, 14400).
    o.u32(span, 0);
    o.u8(stop ? 1 : 0, 3);
    o.u8(enabled ? 1 : 0, 15);
    trigger_id(x, o);
    if (k == "LogonTrigger") {
        need(!one(x, "UserId", false), "unmodelled logon trigger user");
        o.u8(1);
    } else if (k == "SessionStateChangeTrigger") {
        // TASK_SESSION_STATE_CHANGE_TYPE, then the any-user flag as for a logon
        // trigger (UserTask-Roam: SessionLock 7, SessionUnlock 8; NCSI: 3, 1).
        static const std::map<S, uint32_t> changes = {{"ConsoleConnect", 1}, {"ConsoleDisconnect", 2},
                                                      {"RemoteConnect", 3},  {"RemoteDisconnect", 4},
                                                      {"SessionLock", 7},    {"SessionUnlock", 8}};
        auto change = changes.find(optional_value(x, "StateChange").value_or(""));
        need(change != changes.end() && !one(x, "UserId", false), "unmodelled session state trigger");
        o.u32(change->second);
        o.u8(1);
    } else if (k == "EventTrigger") {
        // The query as written (one line): its length in UTF-16 units without the
        // terminating NUL, the text with it, then 24 zero bytes (no value
        // queries). The NUL shows where the text alone would end aligned
        // (ProcessMemoryDiagnosticEvents: 212 units, EnableLicenseAcquisition).
        need(!one(x, "ValueQueries", false) && !start && !end, // ConvertLogEntries: 8 bytes more
             "unmodelled event trigger value queries or boundaries");
        auto query = value(x, "Subscription");
        need(!query.empty() && query.size() <= 32768 && query.find_first_of("\r\n\t") == S::npos,
             "unmodelled event trigger subscription");
        auto text = reg_utf16(query);
        o.u32(uint32_t(text.size() / 2 - 1));
        o.bytes(text);
        o.align();
        o.zero(24);
    } else if (k == "WnfStateChangeTrigger") {
        auto state = optional_value(x, "StateName");
        need(state && state->size() == 16, "invalid WNF state name");
        for (size_t i = 0; i < 16; i += 2)
            o.b.push_back(uint8_t(numeric(std::string_view(*state).substr(i, 2), 255, 16)));
        auto data = optional_value(x, "Data").value_or("");
        need(data.size() % 2 == 0 && data.size() <= 512, "invalid WNF trigger data");
        o.u32(uint32_t(data.size() / 2), 4);
        for (size_t i = 0; i < data.size(); i += 2)
            o.b.push_back(uint8_t(numeric(std::string_view(data).substr(i, 2), 255, 16)));
    }
}
// A principal's required privileges: bit n stands for the privilege whose LUID
// is n (MemUsageTask: SeChangeNotifyPrivilege, 23, stored as 0x800000).
uint64_t privilege_mask(xmlNode *required) {
    static const char *const names[] = {
        "CreateToken", "AssignPrimaryToken", "LockMemory", "IncreaseQuota", "MachineAccount", "Tcb", "Security",
        "TakeOwnership", "LoadDriver", "SystemProfile", "Systemtime", "ProfileSingleProcess",
        "IncreaseBasePriority", "CreatePagefile", "CreatePermanent", "Backup", "Restore", "Shutdown", "Debug",
        "Audit", "SystemEnvironment", "ChangeNotify", "RemoteShutdown", "Undock", "SyncAgent",
        "EnableDelegation", "ManageVolume", "Impersonate", "CreateGlobal", "TrustedCredManAccess", "Relabel",
        "IncreaseWorkingSet", "TimeZone", "CreateSymbolicLink", "DelegateSessionUserImpersonate"};
    need(!required->properties && xmlFirstElementChild(required), "invalid task privileges");
    uint64_t mask = 0;
    for (auto k = xmlFirstElementChild(required); k; k = xmlNextElementSibling(k)) {
        need(is(k, "Privilege") && !k->properties && !xmlFirstElementChild(k), "invalid task privileges");
        const S text = string(xmlNodeGetContent(k));
        auto it = std::find_if(std::begin(names), std::end(names),
                               [&](const char *n) { return text == S("Se") + n + "Privilege"; });
        need(it != std::end(names), "unknown task privilege");
        mask |= uint64_t(1) << (2 + (it - std::begin(names)));
    }
    return mask;
}
RegisteredTask::Cache encode_task_cache(xmlNode *task, uint32_t crc) {
    RegisteredTask::Cache c;
    auto settings = one(task, "Settings", false), triggers = one(task, "Triggers", false),
         principal = one(one(task, "Principals"), "Principal"), idle = one(settings, "IdleSettings", false),
         maintenance = one(settings, "MaintenanceSettings", false);
    std::vector<xmlNode *> list;
    for (auto x = triggers ? xmlFirstElementChild(triggers) : nullptr; x; x = xmlNextElementSibling(x))
        list.push_back(x);
    need(list.size() <= 32, "too many task triggers");
    JobBlob o;
    o.u8(23);
    // The job spans its triggers: one without a start starts at 0, one
    // without an end never ends; no trigger leaves start at its maximum.
    std::pair<bool, uint64_t> first{false, UINT64_MAX}, last{false, list.empty() ? 0 : 0};
    bool any = false;
    for (auto x : list) {
        auto s = optional_value(x, "StartBoundary"), e = optional_value(x, "EndBoundary");
        auto sv = s ? boundary(*s) : std::pair<bool, uint64_t>{false, 0};
        auto ev = e ? boundary(*e) : std::pair<bool, uint64_t>{false, UINT64_MAX};
        if (!any || sv.second < first.second)
            first = sv;
        if (!any || ev.second > last.second)
            last = ev;
        any = true;
    }
    o.tstime(first);
    o.tstime(last);
    // Flags: Settings booleans, instance policy, principal kind, run level.
    auto uid = optional_value(principal, "UserId"), gid = optional_value(principal, "GroupId");
    need(uid.has_value() != gid.has_value(), "task principal needs one SID");
    S sid = uid ? *uid : *gid;
    if (sid == "NT AUTHORITY\\SYSTEM")
        sid = "S-1-5-18";
    else if (sid == "NT AUTHORITY\\LOCAL SERVICE")
        sid = "S-1-5-19";
    else if (sid == "NT AUTHORITY\\NETWORK SERVICE")
        sid = "S-1-5-20";
    const bool service = sid == "S-1-5-18" || sid == "S-1-5-19" || sid == "S-1-5-20";
    const bool group = gid && !service;
    const auto level = optional_value(principal, "RunLevel");
    need(!level || *level == "HighestAvailable" || *level == "LeastPrivilege", "invalid task run level");
    for (auto k = xmlFirstElementChild(principal); k; k = xmlNextElementSibling(k))
        need(is(k, "UserId") || is(k, "GroupId") || is(k, "RunLevel") || is(k, "RequiredPrivileges"),
             "unmodelled task principal");
    auto required = one(principal, "RequiredPrivileges", false);
    const uint64_t privileges = required ? privilege_mask(required) : 0;
    // The mask and the maintenance periods share the settings block; no
    // reference task has both.
    need(!required || !maintenance, "unmodelled maintenance task privileges");
    const auto policy = optional_value(settings, "MultipleInstancesPolicy").value_or("IgnoreNew");
    uint32_t flags = 0x2000000;
    flags |= flag(settings, "RunOnlyIfIdle", false) ? 0x2 : 0;
    flags |= flag(idle, "RestartOnIdle", false) ? 0x4 : 0;
    flags |= flag(idle, "StopOnIdleEnd", true) ? 0x8 : 0;
    flags |= flag(settings, "DisallowStartIfOnBatteries", true) ? 0x10 : 0;
    flags |= flag(settings, "StopIfGoingOnBatteries", true) ? 0x20 : 0;
    flags |= flag(settings, "StartWhenAvailable", false) ? 0x40 : 0;
    flags |= flag(settings, "RunOnlyIfNetworkAvailable", false) ? 0x80 : 0;
    flags |= flag(settings, "AllowStartOnDemand", true) ? 0x100 : 0;
    flags |= flag(settings, "WakeToRun", false) ? 0x200 : 0;
    flags |= policy == "Parallel"       ? 0x400
             : policy == "StopExisting" ? 0x800
             : policy == "Queue"        ? 0x1000
             : policy == "IgnoreNew"    ? 0x2000
                                        : throw std::runtime_error("invalid task instance policy");
    flags |= group ? 0x8000 : 0x20000;
    flags |= flag(settings, "Enabled", true) ? 0x400000 : 0;
    flags |= flag(settings, "Hidden", false) ? 0x800000 : 0;
    flags |= level == "HighestAvailable" ? 0x1000000 : 0;
    flags |= flag(settings, "DisallowStartOnRemoteAppSession", false) ? 0x4000000 : 0;
    flags |= flag(settings, "AllowHardTerminate", true) ? 0x40000000 : 0;
    // Settings this writer does not model change other bits or blocks.
    for (auto k = settings ? xmlFirstElementChild(settings) : nullptr; k; k = xmlNextElementSibling(k)) {
        static const std::set<S> known{"AllowStartOnDemand", "RestartOnIdle", "DisallowStartIfOnBatteries",
                                       "StopIfGoingOnBatteries", "AllowHardTerminate", "StartWhenAvailable",
                                       "RunOnlyIfNetworkAvailable", "Enabled", "Hidden", "RunOnlyIfIdle",
                                       "WakeToRun", "DisallowStartOnRemoteAppSession", "UseUnifiedSchedulingEngine",
                                       "MultipleInstancesPolicy", "IdleSettings", "MaintenanceSettings",
                                       "ExecutionTimeLimit", "Priority", "DeleteExpiredTaskAfter",
                                       "RestartOnFailure"};
        need(known.contains(reinterpret_cast<const char *>(k->name)) && is(k, reinterpret_cast<const char *>(k->name)),
             "unmodelled task setting");
    }
    o.u32(flags);
    o.u32(crc);
    auto id = reg_utf16(attr(principal, "id"));
    o.u32(attr(principal, "id").empty() ? 0 : uint32_t(id.size()));
    if (!attr(principal, "id").empty())
        o.bytes(id);
    o.align();
    o.u32(0);
    o.u8(0);
    o.u8(0);
    o.u32(sid.starts_with("S-1-5-32-") ? 4 : 5);
    auto sb = sid_of(sid);
    o.u32(uint32_t(sb.size()));
    o.bytes(sb);
    o.align();
    o.u32(0);
    // Optional settings: 0x2c when a numeric setting is declared (even at its
    // default), 0x38 with required privileges (MemUsageTask), 0x58 with
    // maintenance settings.
    auto rof = one(settings, "RestartOnFailure", false);
    const bool numbers = optional_value(settings, "ExecutionTimeLimit") || optional_value(settings, "Priority") ||
                         optional_value(settings, "DeleteExpiredTaskAfter") || optional_value(idle, "Duration") ||
                         optional_value(idle, "WaitTimeout") || rof;
    if (!maintenance && !numbers && !required) {
        o.u32(0);
    } else {
        o.u32(maintenance ? 0x58 : required ? 0x38 : 0x2c);
        o.u32(seconds_or(idle, "Duration", 0), 0);
        o.u32(seconds_or(idle, "WaitTimeout", UINT32_MAX), 0);
        o.u32(seconds_or(settings, "ExecutionTimeLimit", 259200), 0);
        o.u32(seconds_or(settings, "DeleteExpiredTaskAfter", UINT32_MAX), 0);
        auto priority = optional_value(settings, "Priority");
        o.u32(priority ? numeric(*priority, 10) : 7, 0);
        o.u32(rof ? seconds(value(rof, "Interval")) : 0, 0);
        o.u32(rof ? numeric(value(rof, "Count"), 999) : 0, 0);
        o.zero(16 + 4); // network profile GUID, padding
        if (required)
            o.u64(privileges);
        if (maintenance) {
            // u16 duration parts; the period uses the deadline's layout 14
            // bytes earlier. Block offsets 48..87.
            B area(40, 0);
            auto place = [&](size_t base, const std::optional<S> &v) {
                if (!v)
                    return;
                auto p = duration_parts(*v);
                for (size_t i = 0; i < p.size(); ++i) {
                    need(p[i] <= 0xffff, "maintenance duration too long");
                    area[base + 2 * i - 48] = uint8_t(p[i]);
                    area[base + 2 * i - 47] = uint8_t(p[i] >> 8);
                }
            };
            place(56, optional_value(maintenance, "Period"));
            place(70, optional_value(maintenance, "Deadline"));
            area[84 - 48] = flag(maintenance, "Exclusive", false) ? 1 : 0;
            o.bytes(area);
        }
    }
    for (auto x : list) {
        o.base = o.b.size(); // records are packed
        encode_trigger(x, o);
    }
    c.triggers = std::move(o.b);
    // Action cache: version 3, context, then Exec (0x6666) or COM (0x7777).
    auto actions = one(task, "Actions");
    B a{3, 0};
    auto text = [&](const S &s) {
        auto v = reg_utf16(s);
        v.resize(v.size() - 2);
        for (int i = 0; i < 4; ++i)
            a.push_back(uint8_t(v.size() >> (8 * i)));
        a.insert(a.end(), v.begin(), v.end());
    };
    auto context = attr(actions, "Context");
    while (!context.empty() && context.back() == ' ')
        context.pop_back();
    text(context);
    for (auto x = xmlFirstElementChild(actions); x; x = xmlNextElementSibling(x)) {
        if (is(x, "Exec")) {
            a.insert(a.end(), {0x66, 0x66});
            text(attr(x, "id"));
            text(optional_value(x, "Command").value_or(""));
            text(optional_value(x, "Arguments").value_or(""));
            text(optional_value(x, "WorkingDirectory").value_or(""));
            a.insert(a.end(), {0, 0});
        } else if (is(x, "ComHandler")) {
            a.insert(a.end(), {0x77, 0x77, 0, 0, 0, 0});
            std::array<uint8_t, 16> g{};
            need(parse_windows_guid(value(x, "ClassId"), g), "invalid COM task class");
            a.insert(a.end(), g.begin(), g.end());
            text(optional_value(x, "Data").value_or(""));
        } else
            throw std::runtime_error("unmodelled task action");
    }
    c.actions = std::move(a);
    // Index: Boot with any boot trigger, else Logon with any logon trigger,
    // else Plain; maintenance tasks are also linked under Maintenance.
    c.index = std::any_of(list.begin(), list.end(), [](auto x) { return is(x, "BootTrigger"); })    ? 1
              : std::any_of(list.begin(), list.end(), [](auto x) { return is(x, "LogonTrigger"); }) ? 2
                                                                                                     : 3;
    c.maintenance = maintenance != nullptr;
    if (auto v = attr(task, "version"); !v.empty()) {
        need(v.size() == 3 && v.starts_with("1.") && v[2] >= '0' && v[2] <= '6', "unmodelled task schema version");
        c.schema = 0x10000 + unsigned(v[2] - '0');
    }
    return c;
}
} // namespace
namespace {
// Self-relative SD piece at the offset stored in header field `field`.
B sd_sid(std::span<const uint8_t> sd, size_t field) {
    need(sd.size() >= 20 && sd[0] == 1, "invalid task folder security");
    uint32_t off = sd[field] | sd[field + 1] << 8 | sd[field + 2] << 16 | uint32_t(sd[field + 3]) << 24;
    need(off && off + 8 <= sd.size() && off + 8 + 4u * sd[off + 1] <= sd.size(), "invalid task folder SID");
    return B(sd.begin() + off, sd.begin() + off + 8 + 4 * sd[off + 1]);
}
S sid_text(const B &sid) {
    uint64_t auth = 0;
    for (int i = 2; i < 8; ++i)
        auth = auth << 8 | sid[i];
    S s = "S-1-" + std::to_string(auth);
    for (unsigned i = 0; i < sid[1]; ++i) {
        size_t p = 8 + 4 * i;
        s += "-" + std::to_string(sid[p] | sid[p + 1] << 8 | sid[p + 2] << 16 | uint32_t(sid[p + 3]) << 24);
    }
    return s;
}
// The Tree SD offline registration gives a task: owner Administrators, the
// folder's (machine) group, and either the task's protected DACL or the
// folder's object-inheritable ACEs (CREATOR OWNER/GROUP resolved), as
// matches_task_dacl() verifies.
B task_tree_security(const S &sddl, std::span<const uint8_t> folder) {
    // An explicit owner and group with a protected DACL are kept as written
    // (O:BAG:BA in tpm-tasks 9444; the 1742 image registers nine such tasks,
    // e.g. Diagnosis\Scheduled, with owner and group BA and control 0x9c04).
    if (sddl.starts_with("O:")) {
        const auto g = sddl.find("G:"), d = sddl.find("D:P(");
        if (!(g != S::npos && d != S::npos && g < d && sddl.find(':', d + 2) == S::npos))
            throw std::runtime_error("unmodelled task security descriptor: " + sddl.substr(0, 300));
        auto sd = file_security_descriptor(sddl);
        sd[2] = 0x04;
        sd[3] = 0x9c;
        return sd;
    }
    const B owner = sid_of("S-1-5-32-544"), group = sd_sid(folder, 8);
    if (sddl.starts_with("D:P(")) {
        auto sd = file_security_descriptor("O:BAG:" + sid_text(group) + sddl);
        sd[2] = 0x04;
        sd[3] = 0x9c;
        return sd;
    }
    need((folder[2] & 4) && (folder[3] & 0x80), "task folder has no DACL");
    uint32_t off = folder[16] | folder[17] << 8 | folder[18] << 16 | uint32_t(folder[19]) << 24;
    need(off && off + 8 <= folder.size(), "invalid task folder DACL");
    const unsigned n = folder[off + 4] | folder[off + 5] << 8;
    // An unprotected task DACL (Compatibility Appraiser 9278: D:(A;;GA;;;BA)...)
    // keeps its own entries first, then the folder's inheritable ones.
    B acl{2, 0, 0, 0, 0, 0, 0, 0};
    unsigned count = 0;
    if (!sddl.empty()) {
        if (!(sddl.starts_with("D:(") && sddl.find(':', 2) == S::npos))
            throw std::runtime_error("unmodelled task security descriptor: " + sddl.substr(0, 300));
        auto own = file_security_descriptor("O:BAG:" + sid_text(group) + sddl);
        uint32_t at = own[16] | own[17] << 8 | own[18] << 16 | uint32_t(own[19]) << 24;
        need(at && at + 8 <= own.size(), "invalid task DACL");
        const size_t size = own[at + 2] | own[at + 3] << 8;
        need(at + size <= own.size(), "invalid task DACL");
        acl.assign(own.begin() + at, own.begin() + at + size);
        count = own[at + 4] | own[at + 5] << 8;
        // A task is a leaf: its own entries keep no container or object
        // inheritance (PolicyConverter's CI and NGEN's OICI are stored as 0).
        for (size_t p = 8, i = 0; i < count; ++i) {
            need(p + 4 <= acl.size() && !(acl[p + 1] & 0x08), "unmodelled inherit-only task ACE");
            acl[p + 1] &= ~0x07;
            // Rights beyond FILE_ALL_ACCESS go (Maps tasks declare 0x111FFFFF, stored
            // as 0x1F01FF).
            for (size_t b = 0; b < 4; ++b)
                acl[p + 4 + b] &= uint8_t(0x001f01ffu >> (8 * b));
            p += acl[p + 2] | acl[p + 3] << 8;
        }
    }
    size_t pos = off + 8;
    const B co = sid_of("S-1-3-0"), cg = sid_of("S-1-3-1");
    for (unsigned i = 0; i < n; ++i) {
        need(pos + 8 <= folder.size(), "truncated task folder ACE");
        size_t len = folder[pos + 2] | folder[pos + 3] << 8;
        need(len >= 16 && pos + len <= folder.size() && folder[pos] <= 1, "unsupported task folder ACE");
        B trustee(folder.begin() + pos + 8, folder.begin() + pos + len);
        if (folder[pos + 1] & 1) {
            if (trustee == co)
                trustee = owner;
            else if (trustee == cg)
                trustee = group;
            acl.push_back(folder[pos]);
            acl.push_back(0x10);
            auto size = 8 + trustee.size();
            acl.push_back(uint8_t(size));
            acl.push_back(uint8_t(size >> 8));
            acl.insert(acl.end(), folder.begin() + pos + 4, folder.begin() + pos + 8);
            acl.insert(acl.end(), trustee.begin(), trustee.end());
            ++count;
        }
        pos += len;
    }
    acl[2] = uint8_t(acl.size());
    acl[3] = uint8_t(acl.size() >> 8);
    acl[4] = uint8_t(count);
    acl[5] = uint8_t(count >> 8);
    B sd{1, 0, 0x04, 0x8c};
    auto put32 = [&](uint32_t v) {
        for (int i = 0; i < 4; ++i)
            sd.push_back(uint8_t(v >> (8 * i)));
    };
    const uint32_t o = 20, g = o + uint32_t(owner.size()), d = g + uint32_t(group.size());
    put32(o);
    put32(g);
    put32(0);
    put32(d);
    sd.insert(sd.end(), owner.begin(), owner.end());
    sd.insert(sd.end(), group.begin(), group.end());
    sd.insert(sd.end(), acl.begin(), acl.end());
    return sd;
}
} // namespace
std::string write_task_registration(HiveEdit &h, const RegisteredTask &t) {
    need(t.cache.has_value(), "unmodelled task registration");
    const S root = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\", tree = root + "Tree" + t.uri;
    const S folder = tree.substr(0, tree.rfind('\\'));
    // A task in a new folder (HotPatch 9278): Task Scheduler creates the folder
    // key with an SD value only. Sibling folders share one descriptor, whose group
    // is machine-specific, so a new folder takes the one most of its siblings have.
    for (S missing = folder; !h.has_key(missing);) {
        S parent = missing.substr(0, missing.rfind('\\'));
        need(parent.size() > tree.size() - t.uri.size(), "task folder is not registered");
        // Outer folders first (WindowsAI 9278: \Microsoft\Windows\WindowsAI\Settings).
        if (!h.has_key(parent)) {
            missing = parent;
            continue;
        }
        std::map<std::vector<uint8_t>, unsigned> shared;
        unsigned folders = 0;
        for (const auto &sibling : h.children(parent)) {
            const S path = parent + "\\" + sibling;
            if (h.read(path, "Id"))
                continue;
            auto sd = h.read(path, "SD");
            ++folders;
            if (sd && sd->type == 3)
                ++shared[sd->bytes];
        }
        auto best = std::max_element(shared.begin(), shared.end(),
                                     [](const auto &a, const auto &b) { return a.second < b.second; });
        // A folder with no sibling folders (WindowsAI\Settings under the WindowsAI
        // folder created just before) takes its parent's descriptor.
        auto parent_sd = h.read(parent, "SD");
        if (!folders && parent_sd && parent_sd->type == 3) {
            h.ensure(missing);
            h.set(missing, "SD", *parent_sd);
            missing = folder;
            continue;
        }
        need(best != shared.end() && best->second * 2 > folders, "task folder has no common sibling descriptor");
        h.ensure(missing);
        h.set(missing, "SD", HiveValue{3, best->first});
        missing = folder;
    }
    // A reproducible GUID from the signed XML digest (Task Scheduler picks a
    // random one; nothing refers to it but TaskCache itself).
    char g[39];
    const auto &d = t.digest;
    snprintf(g, sizeof g, "{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}", d[0], d[1],
             d[2], d[3], d[4], d[5], (d[6] & 0x0f) | 0x40, d[7], (d[8] & 0x3f) | 0x80, d[9], d[10], d[11], d[12],
             d[13], d[14], d[15]);
    // The same signed XML registered already in this servicing run (a WOW package
    // repeats a task the native one rewrote; the GUID follows the digest): keep it.
    auto current = h.read(tree, "Id");
    if (current && current->type == 1 && current->bytes.size() == 80 && !current->bytes[78] && !current->bytes[79])
        current->bytes.resize(78);
    if (current && current->type == 1 && *current == reg_string(g)) {
        const S record = root + "Tasks\\" + g;
        need(h.read(record, "Path") == reg_string(t.uri) &&
                 h.read(record, "Hash") == HiveValue{3, B(t.digest.begin(), t.digest.end())},
             "registered task GUID belongs to another task");
        return g;
    }
    if (auto old = h.read(tree, "Id")) {
        // Re-registration: the previous record and its index links go.
        need(old->type == 1, "invalid registered task GUID");
        if (old->bytes.size() == 80 && !old->bytes[78] && !old->bytes[79])
            old->bytes.resize(78);
        auto previous = reg_text(*old);
        need(guid(previous), "invalid registered task GUID");
        for (const char *label : {"Boot", "Logon", "Plain", "Maintenance"})
            if (h.has_key(root + label + "\\" + previous))
                h.retire_versioned_key(root + label + "\\" + previous, {});
        const S record = root + "Tasks\\" + previous;
        need(h.read(record, "Path") == reg_string(t.uri), "registered task GUID belongs to another task");
        std::set<S> names;
        for (auto n : h.values(record)) {
            for (auto &c : n)
                if (c >= 'A' && c <= 'Z')
                    c += 32;
            names.insert(n);
        }
        h.retire_versioned_key(record, names);
    }
    h.ensure(tree);
    h.set(tree, "SD", HiveValue{3, task_tree_security(t.sddl, binary(h, folder, "SD"))});
    h.set(tree, "Id", reg_string(g));
    h.set(tree, "Index", reg_dword(t.cache->index));
    const S record = root + "Tasks\\" + g;
    need(!h.has_key(record), "task GUID already registered");
    h.ensure(record);
    h.set(record, "Path", reg_string(t.uri));
    h.set(record, "Hash", HiveValue{3, B(t.digest.begin(), t.digest.end())});
    for (const auto &[name, text] : t.registration)
        h.set(record, name, reg_string(text));
    h.set(record, "Triggers", HiveValue{3, t.cache->triggers});
    h.set(record, "Actions", HiveValue{3, t.cache->actions});
    // Only a task that declares its schema version has the value.
    if (t.cache->schema)
        h.set(record, "Schema", reg_dword(t.cache->schema));
    h.ensure(root + (t.cache->index == 1 ? "Boot\\" : t.cache->index == 2 ? "Logon\\" : "Plain\\") + g);
    if (t.cache->maintenance)
        h.ensure(root + "Maintenance\\" + g);
    return g;
}
// Exactly what write_task_registration wrote for this XML (an earlier update of
// the same image registered it): the digest GUID, index and links, the record
// and the tree descriptor.
void verify_cached_registration(const HiveEdit &h, const RegisteredTask &t) {
    need(t.cache.has_value(), "unmodelled task registration");
    const S root = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\", tree = root + "Tree" + t.uri;
    const S folder = tree.substr(0, tree.rfind('\\'));
    auto fail = [&](const char *what) {
        throw std::runtime_error(S("re-registered task ") + what + " differs from its compiled registration: " + t.uri);
    };
    // The GUID is the registration's own (Task Scheduler picks it; ours derive
    // from the digest): nothing but TaskCache refers to it.
    auto id = h.read(tree, "Id");
    if (!id || id->type != 1)
        fail("Id");
    if (id->bytes.size() == 80 && !id->bytes[78] && !id->bytes[79])
        id->bytes.resize(78);
    const S g = reg_text(*id);
    if (id->bytes.size() != 78 || !guid(g))
        fail("Id");
    const S record = root + "Tasks\\" + g;
    if (h.read(tree, "Index") != reg_dword(t.cache->index))
        fail("Index");
    if (h.read(tree, "SD") != HiveValue{3, task_tree_security(t.sddl, binary(h, folder, "SD"))})
        fail("SD");
    need(h.read(record, "Path") == reg_string(t.uri) &&
             h.read(record, "Hash") == HiveValue{3, B(t.digest.begin(), t.digest.end())} &&
             h.read(record, "Triggers") == HiveValue{3, t.cache->triggers} &&
             h.read(record, "Actions") == HiveValue{3, t.cache->actions} &&
             std::all_of(t.registration.begin(), t.registration.end(),
                         [&](const auto &r) { return h.read(record, r.first) == reg_string(r.second); }),
         ("re-registered task record differs from its compiled registration: " + t.uri).c_str());
    need(h.has_key(root + "Boot\\" + g) == (t.cache->index == 1) &&
             h.has_key(root + "Logon\\" + g) == (t.cache->index == 2) &&
             h.has_key(root + "Plain\\" + g) == (t.cache->index != 1 && t.cache->index != 2) &&
             h.has_key(root + "Maintenance\\" + g) == t.cache->maintenance,
         ("re-registered task links differ from its compiled registration: " + t.uri).c_str());
}
bool read_registered_tasks(xmlNode *group, std::vector<RegisteredTask> &out) {
    try {
        const auto count = xmlChildElementCount(group);
        if (group->properties || !count || count > 128 || out.size() > 128 - count)
            return false;
        std::vector<RegisteredTask> tasks;
        std::set<S> uris;
        auto key = [](S path) {
            for (auto &c : path)
                if (c >= 'A' && c <= 'Z')
                    c += 'a' - 'A';
            return path;
        };
        for (const auto &task : out)
            uris.insert(key(task.uri));
        for (auto t = xmlFirstElementChild(group); t; t = xmlNextElementSibling(t)) {
            RegisteredTask task;
            try {
                task = parse(t);
                try {
                    task.canonical_form = std::make_shared<RegisteredTask>(canonical_task(t));
                } catch (const std::runtime_error &) {
                }
            } catch (const std::runtime_error &) {
                task = canonical_task(t);
            }
            // Forms the TaskCache writer does not model keep cache empty.
            try {
                task.cache = encode_task_cache(t, task.trigger_crc);
            } catch (const std::runtime_error &) {
            }
            need(uris.insert(key(task.uri)).second, "duplicate task URI");
            tasks.push_back(std::move(task));
        }
        std::ranges::move(tasks, std::back_inserter(out));
        return true;
    } catch (const std::runtime_error &) {
        return false;
    }
}
void verify_registered_task(const HiveEdit &h, const RegisteredTask &t) {
    const S root = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\",
            tree = root + "Tree" + t.uri;
    auto id = h.read(tree, "Id");
    need(id && id->type == 1, "missing registered scheduled task");
    // The offline scheduler may store its 38-character GUID in a 40-WCHAR
    // buffer. Only this field permits a second, zero padding WCHAR.
    if (id->bytes.size() == 80 && id->bytes[78] == 0 && id->bytes[79] == 0)
        id->bytes.resize(78);
    need(id->bytes.size() == 78, "invalid scheduled task GUID extent");
    auto g = reg_text(*id);
    const bool boot =
                   !t.boot_job.empty() || t.system_trigger == RegisteredTask::SystemTrigger::boot_states,
               event = !t.com_class.empty() || !t.subscription.empty() ||
                       t.system_trigger == RegisteredTask::SystemTrigger::expired_time;
    need(guid(g) && h.read(tree, "Index") == reg_dword(boot    ? 1
                                                       : event ? 3
                                                               : 2),
         "invalid task cache index");
    auto key = root + "Tasks\\" + g;
    need(h.read(key, "Path") == reg_string(t.uri) &&
             h.has_key(root + "Logon\\" + g) == (!boot && !event) &&
             h.has_key(root + "Boot\\" + g) == boot && h.has_key(root + "Plain\\" + g) == event &&
             h.has_key(root + "Maintenance\\" + g) == t.monthly_maintenance,
         "task cache links disagree");
    for (auto &[name, expected] : t.registration)
        need(h.read(key, name) == reg_string(expected), "registered task metadata mismatch");
    need(binary(h, key, "Hash") == B(t.digest.begin(), t.digest.end()),
         "registered task XML digest mismatch");
    B parent;
    if (t.com_class.empty() &&
        (boot || event || t.system_trigger != RegisteredTask::SystemTrigger::none))
        parent = binary(h, tree.substr(0, tree.rfind('\\')), "SD");
    need(matches_task_dacl(event && t.com_class.empty() ? "D:" : t.sddl, binary(h, tree, "SD"), parent),
         "registered task DACL mismatch");
    if (!t.com_class.empty()) {
        const auto server = "Classes\\CLSID\\" + t.com_class + "\\InprocServer32";
        auto v = h.read(server, "");
        S target = v && v->type == 2 ? reg_text(*v) : "";
        for (auto &c : target)
            if (c >= 'A' && c <= 'Z')
                c += 'a' - 'A';
        need(target == "%systemroot%\\system32\\" + t.module &&
                 h.read(server, "ThreadingModel") == reg_string("Both"),
             "COM task class does not resolve to its registered native handler");
    }
    verify_actions(binary(h, key, "Actions"), t);
    verify_triggers(binary(h, key, "Triggers"), t);
}

namespace {
template <typename Base>
B binary_from(const Base &h, const S &k, const S &n) {
    auto v = h.read(k, n);
    need(v && v->type == 3, "missing binary task value");
    return v->bytes;
}
template <typename Base>
void same_task_subtree(const Base &base, const HiveEdit &installed, const S &root,
                       const std::set<S> &owned_values = {}) {
    std::vector<S> keys{root};
    size_t bytes = 0;
    for (size_t i = 0; i < keys.size(); ++i) {
        auto k = keys[i];
        need(base.has_key(k) && installed.has_key(k) &&
                 same_file_security(base.security(k), installed.security(k)),
             ("task key or key security differs from the canonical registration: " + k).c_str());
        auto a = base.values(k), b = installed.values(k), dirs = base.children(k);
        need(a.size() == b.size() && a.size() <= 256 && dirs.size() == installed.children(k).size() &&
                 dirs.size() + keys.size() <= 64,
             "unexpected values or children in canonical task registration");
        for (const auto &n : a) {
            auto value = base.read(k, n);
            if (k == root && owned_values.contains(n)) {
                need(installed.read(k, n).has_value(), "task AppID loses its COM security value");
                continue;
            }
            if (!value.has_value() || value != installed.read(k, n))
            {
                auto hex = [](const std::optional<HiveValue> &v) {
                    S out = v ? std::to_string(v->type) + ":" : S("none");
                    if (v)
                        for (auto c : v->bytes) {
                            char h[3];
                            std::snprintf(h, sizeof h, "%02x", c);
                            out += h;
                        }
                    return out;
                };
                throw std::runtime_error("compiled task field differs from canonical registration: " + k + " " + n +
                                         " canonical " + hex(value) + " installed " + hex(installed.read(k, n)));
            }
            bytes += value->bytes.size();
            need(bytes <= 8U << 20, "task cache comparison too large");
        }
        for (const auto &sub : dirs)
            keys.push_back(k + "\\" + sub);
    }
}
template <typename HiveT>
S task_server(const HiveT &h, const S &k) {
    auto value = h.read(k, "");
    need(value && (value->type == 1 || value->type == 2), "unsupported task server type");
    auto path = reg_text(*value);
    std::transform(path.begin(), path.end(), path.begin(),
                   [](unsigned char c) { return c >= 'A' && c <= 'Z' ? char(c + 32) : char(c); });
    if (path.size() > 3 && path[0] >= 'a' && path[0] <= 'z' && path[1] == ':' && path[2] == '\\')
        path = path.substr(2);
    else if (path.starts_with("%systemroot%\\"))
        path = "\\windows\\" + path.substr(13);
    else if (path.starts_with("%windir%\\"))
        path = "\\windows\\" + path.substr(9);
    constexpr std::string_view system = "\\windows\\system32\\";
    // One System32 subdirectory may hold it (SetupCleanupTask: oobe\SetupCleanupTask.dll).
    auto rel = path.substr(std::min(path.size(), system.size()));
    auto slash = rel.find('\\');
    need(path.starts_with(system) && path.ends_with(".dll") &&
             (slash == S::npos ? name(rel)
                               : name(rel.substr(0, slash)) && name(rel.substr(slash + 1)) &&
                                     rel.find('\\', slash + 1) == S::npos),
         "task handler is not a native System32 DLL");
    return rel;
}
// retained: the task XML equals its registered predecessor's, so CBS keeps
// the canonical registration (whose Hash may come from another build of the
// XML, as ValidationTaskDeadline's does in both 26100.1 and 26100.1742).
template <typename Base>
S check_canonical_task(const HiveEdit &h, const Base &base, const RegisteredTask &t,
                       bool retained = false) {
    const S root = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\",
            tree = root + "Tree" + t.uri;
    if (!t.canonical_task && t.canonical_form)
        return check_canonical_task(h, base, *t.canonical_form, retained);
    if (!t.canonical_task || !base.has_key(tree))
        throw std::runtime_error("task has no canonical system registration: " + t.uri +
                                 (t.canonical_task ? " (absent from the canonical image)" : " (not a canonical task)"));
    same_task_subtree(base, h, tree);
    const S parent = tree.substr(0, tree.rfind('\\'));
    need(h.read(parent, "SD") == base.read(parent, "SD"),
         "task folder ACL differs from canonical image");
    auto id = h.read(tree, "Id");
    need(id && id->type == 1, "invalid retained task ID");
    if (id->bytes.size() == 80 && !id->bytes[78] && !id->bytes[79])
        id->bytes.resize(78);
    auto g = reg_text(*id);
    need(guid(g), "invalid retained task GUID");
    auto task = root + "Tasks\\" + g;
    same_task_subtree(base, h, task);
    auto hash = binary(h, task, "Hash");
    need(h.read(task, "Path") == reg_string(t.uri) &&
             (hash == B(t.digest.begin(), t.digest.end()) ||
              (retained && hash.size() == 32 && binary_from(base, task, "Hash") == hash)),
         "signed task XML hash or URI differs from the installed task");
    if (t.schema_version)
        need(h.read(task, "Schema") == reg_dword(t.schema_version), "wrong canonical task schema");
    for (const auto &[key, text] : t.registration) {
        auto v = h.read(task, key);
        need(v && *v == reg_string(text), "task registration metadata differs");
    }
    auto index = h.read(tree, "Index");
    bool found = false;
    for (const auto &label : {"Boot", "Logon", "Plain", "Maintenance"}) {
        auto link = root + label + "\\" + g;
        bool exists = base.has_key(link);
        need(h.has_key(link) == exists, "task scheduler indexes differ");
        if (exists) {
            same_task_subtree(base, h, link);
            if (S(label) != "Maintenance") {
                auto n = S(label) == "Boot" ? 1u : S(label) == "Logon" ? 2u : 3u;
                need(!found && index == reg_dword(n), "wrong canonical task index");
                found = true;
            }
        }
    }
    auto triggers = binary(h, task, "Triggers");
    // A retained registration made from another build of the XML (its Hash
    // already differs, equal to the canonical image) keeps that build's
    // trigger checksum as well.
    const bool foreign = hash != B(t.digest.begin(), t.digest.end());
    need(found && read(triggers, 0, 1) == 23 && (foreign || read(triggers, 48, 4) == t.trigger_crc),
         "canonical task trigger checksum differs from signed XML");
    verify_actions(binary(h, task, "Actions"), t);
    if (t.com_class.empty())
        return t.module;
    const auto clsid = "Classes\\CLSID\\" + t.com_class;
    if (!base.has_key(clsid + "\\InprocServer32") && !h.has_key(clsid + "\\InprocServer32")) {
        // A handler hosted by a service through its AppID (no in-process
        // server). Retained only with the whole class and AppID registration
        // unchanged from the canonical image; there is no module to bind.
        // A class registered nowhere (SettingSync's {5F074BDF-...}, absent from
        // the base and from the Microsoft-serviced image) leaves a dangling
        // retained task; nothing binds to it either.
        if (!base.has_key(clsid) && !h.has_key(clsid))
            return {};
        // An out-of-process server (CloudExperienceHost's CreateObjectTask:
        // LocalServer32 CloudExperienceHostBroker.exe, the same in the
        // Microsoft-serviced image) is retained with its unchanged class.
        if (base.has_key(clsid + "\\LocalServer32") && !base.read(clsid, "AppID")) {
            same_task_subtree(base, h, clsid);
            return {};
        }
        auto app = base.read(clsid, "AppID");
        need(app && app->type == 1 && guid(reg_text(*app)) && h.read(clsid, "AppID") == app,
             "task handler has neither an in-process server nor an AppID");
        same_task_subtree(base, h, clsid);
        // The AppID's COM security is its owner's declaration (WaaSMedicSvc 9278
        // drops Everyone and Interactive from LaunchPermission, as in the DISM
        // reference); the service it binds the task to must stay the same.
        same_task_subtree(base, h, "Classes\\AppID\\" + reg_text(*app), {"LaunchPermission", "AccessPermission"});
        return {};
    }
    auto server = clsid + "\\InprocServer32";
    auto module = task_server(h, server);
    need(module == task_server(base, server) &&
             base.read(server, "ThreadingModel") == h.read(server, "ThreadingModel") &&
             h.read(server, "ThreadingModel").has_value(),
         "task handler mapping differs");
    return module;
}
} // namespace
struct TaskBaseline::Snapshot {
    struct KeyNode {
        std::vector<uint8_t> sd;
        std::vector<S> children;
        std::vector<S> value_names;
        std::map<S, HiveValue> values; // folded value name -> value
    };
    std::map<S, KeyNode> keys; // folded path -> KeyNode
    std::set<S> checked_clsids;
    std::unordered_set<S> existing_clsids;
    bool has_clsid_index = false;

    static S fold_str(const S &s) {
        S out = s;
        for (char &c : out)
            if (c >= 'A' && c <= 'Z')
                c += 32;
        return out;
    }
    bool has_key(const S &path) const {
        return keys.contains(fold_str(path));
    }
    std::vector<uint8_t> security(const S &path) const {
        auto it = keys.find(fold_str(path));
        need(it != keys.end(), "missing snapshot task key security");
        return it->second.sd;
    }
    std::vector<S> values(const S &path) const {
        auto it = keys.find(fold_str(path));
        if (it == keys.end())
            return {};
        return it->second.value_names;
    }
    std::vector<S> children(const S &path) const {
        auto it = keys.find(fold_str(path));
        if (it == keys.end())
            return {};
        return it->second.children;
    }
    std::optional<HiveValue> read(const S &path, const S &name) const {
        auto it = keys.find(fold_str(path));
        if (it == keys.end())
            return {};
        auto vit = it->second.values.find(fold_str(name));
        if (vit == it->second.values.end())
            return {};
        return vit->second;
    }
    void capture_subtree(const HiveEdit &h, const S &root) {
        if (!h.has_key(root))
            return;
        std::vector<S> q{root};
        for (size_t i = 0; i < q.size(); ++i) {
            const S k = q[i];
            const S fk = fold_str(k);
            if (keys.contains(fk))
                continue;
            KeyNode node;
            node.sd = h.security(k);
            node.children = h.children(k);
            node.value_names = h.values(k);
            for (const auto &vn : node.value_names)
                if (auto v = h.read(k, vn))
                    node.values.emplace(fold_str(vn), std::move(*v));
            for (const auto &sub : node.children)
                q.push_back(k + "\\" + sub);
            keys.emplace(fk, std::move(node));
        }
    }
    void capture_clsid(const HiveEdit &h, const S &clsid) {
        const S fc = fold_str(clsid);
        if (!checked_clsids.insert(fc).second)
            return;
        const S path = "Classes\\CLSID\\" + clsid;
        capture_subtree(h, path);
        if (auto app = read(path, "AppID"); app && app->type == 1) {
            try {
                auto ag = reg_text(*app);
                if (guid(ag))
                    capture_subtree(h, "Classes\\AppID\\" + ag);
            } catch (...) {
            }
        }
    }
    void populate_from(const HiveEdit &h) {
        const S root = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache";
        capture_subtree(h, root);
        // Extract all COM handler CLSIDs embedded in TaskCache\Tasks\*\Actions
        // (binary v3 format: u16 ver==3, u32 principal_len + bytes, u16 0x7777,
        // u32 id_len + bytes, 16-byte raw binary Windows GUID) so every canonical
        // COM handler CLSID + AppID is captured in this single flat-RAM pass.
        auto fmt_guid = [](const uint8_t *g) -> S {
            uint32_t d1 = uint32_t(g[0]) | (uint32_t(g[1]) << 8) | (uint32_t(g[2]) << 16) | (uint32_t(g[3]) << 24);
            uint16_t d2 = uint16_t(g[4]) | (uint16_t(g[5]) << 8);
            uint16_t d3 = uint16_t(g[6]) | (uint16_t(g[7]) << 8);
            char buf[40];
            snprintf(buf, sizeof buf, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                     d1, d2, d3, g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
            return S(buf);
        };
        auto u16_at = [](const B &b, size_t p) -> uint16_t {
            return uint16_t(b[p]) | (uint16_t(b[p + 1]) << 8);
        };
        auto u32_at = [](const B &b, size_t p) -> uint32_t {
            return uint32_t(b[p]) | (uint32_t(b[p + 1]) << 8) | (uint32_t(b[p + 2]) << 16) | (uint32_t(b[p + 3]) << 24);
        };
        std::vector<S> found_guids;
        const S tasks_prefix = fold_str(root + "\\Tasks\\");
        for (const auto &[fk, node] : keys) {
            if (!fk.starts_with(tasks_prefix))
                continue;
            auto vit = node.values.find("actions");
            if (vit == node.values.end())
                continue;
            const auto &b = vit->second.bytes;
            // Parse v3 binary Actions blob: u16 version (3), u32 principal_len + principal,
            // then sequence of action records (0x7777 COM handler or 0x6666 Exec).
            if (b.size() >= 6 && u16_at(b, 0) == 3) {
                size_t p = 2;
                uint32_t plen = u32_at(b, p);
                p += 4;
                if (plen <= b.size() - p) {
                    p += plen;
                    while (p + 2 <= b.size()) {
                        uint16_t kind = u16_at(b, p);
                        p += 2;
                        if (kind == 0x7777) {
                            if (p + 4 > b.size())
                                break;
                            uint32_t idlen = u32_at(b, p);
                            p += 4;
                            if (idlen > b.size() - p)
                                break;
                            p += idlen;
                            if (p + 16 > b.size())
                                break;
                            found_guids.push_back(fmt_guid(b.data() + p));
                            p += 16;
                            if (p + 4 > b.size())
                                break;
                            uint32_t dlen = u32_at(b, p);
                            p += 4;
                            if (dlen > b.size() - p)
                                break;
                            p += dlen;
                        } else if (kind == 0x6666) {
                            // 4 length-prefixed strings + u16 flags
                            bool ok = true;
                            for (int s = 0; s < 4; ++s) {
                                if (p + 4 > b.size()) { ok = false; break; }
                                uint32_t sl = u32_at(b, p);
                                p += 4;
                                if (sl > b.size() - p) { ok = false; break; }
                                p += sl;
                            }
                            if (!ok || p + 2 > b.size())
                                break;
                            p += 2;
                        } else {
                            break;
                        }
                    }
                }
            }
        }
        for (const auto &g : found_guids)
            capture_clsid(h, g);
        if (h.has_key("Classes\\CLSID")) {
            auto all = h.children("Classes\\CLSID");
            existing_clsids.reserve(all.size());
            for (const auto &g : all)
                existing_clsids.insert(fold_str(g));
            has_clsid_index = true;
        }
    }
};
TaskBaseline::TaskBaseline(std::function<std::vector<uint8_t>()> read) : source(std::move(read)) {}
TaskBaseline::TaskBaseline(std::shared_ptr<const wt_spill::SpillBlob> b) : blob(std::move(b)) {}
TaskBaseline::~TaskBaseline() = default;
void TaskBaseline::preload(std::span<const uint8_t> software_hive) {
    if (snapshot)
        return;
    HiveEdit orig(software_hive);
    snapshot = std::make_unique<Snapshot>();
    snapshot->populate_from(orig);
}
const wt_spill::SpillBlob &TaskBaseline::ensure_blob() {
    if (!blob) {
        need(bool(source), "canonical task hive unavailable");
        auto bytes = source();
        source = nullptr;
        blob = std::make_shared<const wt_spill::SpillBlob>(bytes, "wt-task-base");
        bytes.clear();
        bytes.shrink_to_fit();
        wt_spill::trim_heap();
    }
    return *blob;
}
TaskBaseline::Snapshot &TaskBaseline::ensure_snapshot(const std::string &need_clsid) {
    if (!snapshot) {
        HiveEdit orig(ensure_blob());
        snapshot = std::make_unique<Snapshot>();
        snapshot->populate_from(orig);
        if (!need_clsid.empty())
            snapshot->capture_clsid(orig, need_clsid);
        wt_spill::trim_heap();
        return *snapshot;
    }
    if (!need_clsid.empty()) {
        const S fc = Snapshot::fold_str(need_clsid);
        if (!snapshot->checked_clsids.contains(fc)) {
            if (snapshot->has_clsid_index && !snapshot->existing_clsids.contains(fc)) {
                snapshot->checked_clsids.insert(fc);
            } else {
                HiveEdit orig(ensure_blob());
                snapshot->capture_clsid(orig, need_clsid);
                wt_spill::trim_heap();
            }
        }
    }
    return *snapshot;
}
std::string TaskBaseline::verify_with(const HiveEdit &installed, const RegisteredTask &t,
                                      const Snapshot &orig) {
    if (auto prior = modified.find(t.uri); prior != modified.end()) {
        need(prior->second.task.digest == t.digest, "changed a task that was previously registered");
        return verify_update(installed, prior->second);
    }
    // Registered anew by an earlier update of this image from the same XML
    // (EcoScore 1591 runs its telemetry task for AllUsers; 9278 keeps that
    // declaration): its own registration is verified instead.
    {
        const S tree = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree" + t.uri;
        auto now = installed.read(tree, "Id");
        // Or new to this image and registered by an earlier component (AccountHealth 9457).
        if (now && (!orig.has_key(tree) || orig.read(tree, "Id") != now)) {
            t.cache ? verify_cached_registration(installed, t) : verify_registered_task(installed, t);
            auto [it, fresh] = retained.emplace(t.uri, t);
            if (!fresh && it->second.digest != t.digest)
                throw std::runtime_error("retained task changed within servicing chain: " + t.uri);
            return t.module;
        }
    }
    auto module = check_canonical_task(installed, orig, t, true);
    auto [it, fresh] = retained.emplace(t.uri, t);
    if (!fresh && it->second.digest != t.digest)
        throw std::runtime_error("retained task changed within servicing chain: " + t.uri);
    return module;
}
std::string TaskBaseline::verify(const HiveEdit &installed, const RegisteredTask &t) {
    if (auto prior = modified.find(t.uri); prior != modified.end()) {
        need(prior->second.task.digest == t.digest, "changed a task that was previously registered");
        return verify_update(installed, prior->second);
    }
    const auto &clsid = (!t.canonical_task && t.canonical_form) ? t.canonical_form->com_class : t.com_class;
    return verify_with(installed, t, ensure_snapshot(clsid));
}
void TaskBaseline::rewritten(const std::string &uri) {
    rewritten_uris.insert(uri);
    retained.erase(uri);
}
void TaskBaseline::removed(const std::string &uri) {
    const auto gone = Snapshot::fold_str(uri);
    auto same = [&](const auto &entry) { return Snapshot::fold_str(entry.first) == gone; };
    std::erase_if(retained, same);
    std::erase_if(modified, same);
    std::erase_if(rewritten_uris, [&](const S &u) { return Snapshot::fold_str(u) == gone; });
}
void TaskBaseline::verify_reopened(const HiveEdit &installed) {
    if (retained.empty() && modified.empty())
        return;
    for (const auto &[uri, t] : retained) {
        // Updated later in the chain: verified as modified.
        if (modified.contains(uri))
            continue;
        const auto &clsid = (!t.canonical_task && t.canonical_form) ? t.canonical_form->com_class : t.com_class;
        const auto &orig = ensure_snapshot(clsid);
        if (auto tree = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree" + uri;
            installed.read(tree, "Id") && (!orig.has_key(tree) ||
                                           orig.read(tree, "Id") != installed.read(tree, "Id")))
            t.cache ? verify_cached_registration(installed, t)
                    : verify_registered_task(installed, t); // registered anew earlier (see verify)
        else
            (void)check_canonical_task(installed, orig, t, true);
    }
    for (const auto &[uri, e] : modified)
        (void)verify_update(installed, e);
}

namespace {
constexpr char feature_folder[] = "\\Microsoft\\Windows\\Flighting\\FeatureConfig\\";
const S task_root = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\";
void store_number(B &b, size_t p, uint64_t n, unsigned width) {
    need(p <= b.size() && width <= 8 && width <= b.size() - p, "compiled task write outside record");
    for (unsigned j = 0; j < width; ++j)
        b[p + j] = uint8_t(n >> (8 * j));
}
S cache_guid(const HiveEdit &h, const S &path) {
    auto id = h.read(path, "Id");
    need(id && id->type == 1, "missing GUID on source task");
    if (id->bytes.size() == 80 && !id->bytes[78] && !id->bytes[79])
        id->bytes.resize(78);
    auto result = reg_text(*id);
    need(guid(result), "invalid task GUID");
    return result;
}
void header_matches(const B &b, const RegisteredTask &t) {
    need(b.size() >= 208 && read(b, 0, 1) == 23 && read(b, 8, 1) == 0 && read(b, 24, 1) == 0 &&
             read(b, 40, 4) == t.flags && read(b, 48, 4) == t.trigger_crc && read(b, 152, 4) == 44 &&
             read(b, 168, 4) == t.execution_seconds && read(b, 176, 4) == 7,
         "invalid feature task header");
    auto principal = reg_utf16(t.principal);
    need(read(b, 56, 4) == principal.size() &&
             std::equal(principal.begin(), principal.end(), b.begin() + 64),
         "feature task principal changed");
    const B sid{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
    need(read(b, 96, 1) == 0 && read(b, 104, 1) == 0 && read(b, 112, 4) == 5 &&
             read(b, 120, 4) == sid.size() && std::equal(sid.begin(), sid.end(), b.begin() + 128),
         "feature task principal SID changed");
}
std::vector<B> feature_packets(const B &b, const RegisteredTask &t) {
    header_matches(b, t);
    need(read(b, 16, 8) == 0 && read(b, 32, 8) == UINT64_MAX, "unexpected WNF task header dates");
    size_t p = 208;
    std::vector<B> records;
    for (auto &state : t.feature_states) {
        need(b.size() >= p + 104 + state.data.size() && read(b, p, 4) == 0x6666 && !read(b, p + 8, 1) &&
                 !read(b, p + 24, 1) && !read(b, p + 16, 8) && read(b, p + 32, 8) == UINT64_MAX &&
                 read(b, p + 40, 4) == state.delay && !read(b, p + 48, 4) && read(b, p + 64, 1) == 1 &&
                 !read(b, p + 80, 4) &&
                 std::equal(state.state.begin(), state.state.end(), b.begin() + p + 88) &&
                 read(b, p + 96, 4) == state.data.size() &&
                 std::equal(state.data.begin(), state.data.end(), b.begin() + p + 104),
             "compiled FeatureConfig WNF trigger differs from signed declaration");
        size_t end = p + 104 + state.data.size();
        records.emplace_back(b.begin() + p, b.begin() + end);
        p = end;
    }
    need(p == b.size(), "additional WNF task trigger");
    return records;
}
void time_packet_matches(const B &b, const RegisteredTask &t) {
    header_matches(b, t);
    size_t p = 208;
    need(b.size() == 312 && read(b, 16, 8) == t.first_fire && read(b, 32, 8) == UINT64_MAX &&
             read(b, p, 4) == 0xdddd && !read(b, p + 8, 1) && read(b, p + 16, 8) == t.first_fire &&
             !read(b, p + 24, 1) && !read(b, p + 32, 8) && !read(b, p + 40, 8) && !read(b, p + 48, 8) &&
             read(b, p + 56, 4) == t.periodic_seconds && read(b, p + 64, 4) == t.execution_seconds &&
             !read(b, p + 68, 4) && !read(b, p + 72, 8) && read(b, p + 80, 2) == 0x100 &&
             read(b, p + 84, 4) == 1 && read(b, p + 88, 4) == t.random_delay && !read(b, p + 96, 4),
         "feature bootstrap time trigger differs from signed declaration");
}
B feature_action(const RegisteredTask &t) {
    B b{3, 0};
    auto text = [&](const S &s) {
        auto data = reg_utf16(s);
        data.resize(data.size() - 2);
        size_t p = b.size();
        b.resize(p + 4);
        store_number(b, p, data.size(), 4);
        b.insert(b.end(), data.begin(), data.end());
    };
    text(t.principal);
    size_t pos = b.size();
    b.resize(pos + 6);
    store_number(b, pos, 0x7777, 2);
    std::array<uint8_t, 16> guid{};
    need(parse_windows_guid(t.com_class, guid), "invalid new task class");
    b.insert(b.end(), guid.begin(), guid.end());
    text(t.com_data);
    verify_actions(b, t);
    return b;
}
S fresh_task_id(const HiveEdit &h) {
    constexpr char hex[] = "0123456789ABCDEF";
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        std::array<uint8_t, 16> v;
        need(RAND_bytes(v.data(), v.size()) == 1, "cannot generate task ID");
        v[6] = (v[6] & 0x0f) | 0x40;
        v[8] = (v[8] & 0x3f) | 0x80;
        S id = "{";
        for (size_t i = 0; i < v.size(); ++i) {
            if (i == 4 || i == 6 || i == 8 || i == 10)
                id += '-';
            id += hex[v[i] >> 4];
            id += hex[v[i] & 15];
        }
        id += '}';
        bool free = true;
        for (auto k : {"Tasks", "Plain", "Logon", "Boot", "Maintenance"})
            free &= !h.has_key(task_root + k + "\\" + id);
        if (free)
            return id;
    }
    throw std::runtime_error("unable to allocate private task identifier");
}
} // namespace
S TaskBaseline::verify_update(const HiveEdit &h, const Update &e) {
    const auto &t = e.task;
    auto tree = task_root + "Tree" + t.uri, task = task_root + "Tasks\\" + e.id;
    const S index = task_root + "Plain\\" + e.id;
    need(same_file_security(h.security(tree), e.tree_security) &&
             same_file_security(h.security(task), e.record_security) &&
             same_file_security(h.security(index), e.index_security) && h.children(tree).empty() &&
             h.children(task).empty() && h.children(index).empty() && h.values(tree).size() == 3 &&
             h.values(task).size() == 5 + t.registration.size() && h.values(index).empty(),
         "feature task key security or field inventory changed");
    need(cache_guid(h, tree) == e.id && h.read(tree, "Index") == reg_dword(3) &&
             h.read(tree, "SD") == HiveValue{3, e.sd} && h.has_key(task_root + "Plain\\" + e.id) &&
             !h.has_key(task_root + "Boot\\" + e.id) && !h.has_key(task_root + "Maintenance\\" + e.id) &&
             !h.has_key(task_root + "Logon\\" + e.id) &&
             h.read(task, "Schema") == reg_dword(t.schema_version) &&
             h.read(task, "Path") == reg_string(t.uri) &&
             h.read(task, "Hash") == HiveValue{3, {t.digest.begin(), t.digest.end()}} &&
             binary(h, task, "Triggers") == e.triggers && binary(h, task, "Actions") == e.actions,
         "feature task registration did not survive reopening");
    for (const auto &[k, v] : t.registration)
        need(h.read(task, k) == reg_string(v), "reopened task metadata differs");
    need(matches_task_dacl(t.sddl, e.sd, {}), "reopened feature task DACL differs");
    verify_actions(e.actions, t);
    if (t.feature == RegisteredTask::FeatureSchedule::append_state)
        (void)feature_packets(e.triggers, t);
    else
        time_packet_matches(e.triggers, t);
    S key = "Classes\\CLSID\\" + t.com_class + "\\InprocServer32";
    need(task_server(h, key) == "fcon.dll" && h.read(key, "ThreadingModel") == reg_string("Both"),
         "wrong FeatureConfig COM server");
    return "fcon.dll";
}
void TaskBaseline::update_feature_tasks(HiveEdit &h, const std::vector<RegisteredTask> &previous,
                                        const std::vector<RegisteredTask> &incoming) {
    using Mode = RegisteredTask::FeatureSchedule;
    std::map<S, const RegisteredTask *> prior;
    for (const auto &t : previous)
        need(t.canonical_task && t.uri.starts_with(feature_folder) && prior.emplace(t.uri, &t).second,
             "unrecognized previous FeatureConfig task");
    // base -> 1742 adds the bootstrap task (4 -> 5); later updates keep every
    // task. Tasks a later update adds that are not the bootstrap one (8521:
    // ReconcileConfigs, GovernedFeatureUsageProcessing) are registered by the
    // caller, as is such a task an image already carries when it changes; an
    // unchanged one comes back here (x64 26100.8521 -> 10253). Only the
    // bootstrap task is ever new here (see below), and none goes away.
    if (!(incoming.size() == prior.size() || incoming.size() == prior.size() + 1)) {
        S names;
        for (const auto &[uri, _] : prior)
            names += " -" + uri.substr(std::string_view(feature_folder).size());
        for (const auto &t : incoming)
            names += " +" + t.uri.substr(std::min(t.uri.size(), std::string_view(feature_folder).size()));
        throw std::runtime_error("unexpected FeatureConfig update extent: " + std::to_string(prior.size()) + " -> " +
                                 std::to_string(incoming.size()) + names);
    }
    const S prototype_uri = S(feature_folder) + "UsageDataFlushing";
    auto pi = prior.find(prototype_uri);
    need(pi != prior.end() && pi->second->feature == Mode::prototype, "missing feature task prototype");
    const auto &proto = *pi->second;
    const auto &orig = ensure_snapshot(proto.com_class);
    need(check_canonical_task(h, orig, proto) == "fcon.dll", "invalid task prototype");
    auto tree0 = task_root + "Tree" + proto.uri, id0 = cache_guid(h, tree0),
         task0 = task_root + "Tasks\\" + id0;
    auto model = binary(h, task0, "Triggers");
    (void)feature_packets(model, proto);
    auto sd = binary(h, tree0, "SD");
    need(matches_task_dacl(proto.sddl, sd, {}), "task prototype has a different DACL");
    std::set<S> visited;
    for (const auto &t : incoming) {
        need(t.canonical_task && t.uri.starts_with(feature_folder) && visited.insert(t.uri).second,
             "unexpected incoming task");
        auto old = prior.find(t.uri);
        if (old != prior.end() && old->second->digest == t.digest) {
            need(verify(h, t) == "fcon.dll", "wrong retained feature provider");
            continue;
        }
        auto tree = task_root + "Tree" + t.uri;
        Update next;
        next.task = t;
        next.sd = sd;
        next.actions = feature_action(t);
        next.tree_security = orig.security(tree0);
        next.record_security = orig.security(task0);
        next.index_security = orig.security(task_root + "Plain\\" + id0);
        need(t.sddl == proto.sddl && t.principal == proto.principal &&
                 t.schema_version == proto.schema_version &&
                 task_server(h, "Classes\\CLSID\\" + t.com_class + "\\InprocServer32") == "fcon.dll",
             "conflicting FeatureConfig task identity or ACL");
        if (t.feature == Mode::append_state) {
            if (!(old != prior.end() && old->second->feature == Mode::append_state))
                throw std::runtime_error("changed signed task beyond its WNF subscriptions: " + t.uri);
            next.id = cache_guid(h, tree);
            auto task = task_root + "Tasks\\" + next.id;
            // The live registration is the predecessor's: either still the
            // canonical image's, or the one an earlier update wrote (1742 appended
            // a subscription to ReconcileFeatures before 8521 changes it again).
            bool canonical = false;
            try {
                canonical = check_canonical_task(h, orig, *old->second) == "fcon.dll";
            } catch (const std::runtime_error &) {
            }
            need(binary(h, tree, "SD") == sd &&
                     (canonical || (binary(h, task, "Hash") == B(old->second->digest.begin(), old->second->digest.end()) &&
                                    binary(h, task, "Actions") == feature_action(*old->second))),
                 "wrong existing FeatureConfig registration");
            const auto current = binary(h, task, "Triggers");
            auto records = feature_packets(current, *old->second);
            // Rebuild the subscriptions in the new order (8521 drops two of
            // ReconcileFeatures' seven; 1742 appended one): each record is a
            // compiled one of the same delay and data, with the new WNF state.
            next.triggers.assign(current.begin(), current.begin() + 208);
            for (const auto &add : t.feature_states) {
                B record;
                for (size_t i = 0; i < records.size() && record.empty(); i++) {
                    const auto &s = old->second->feature_states[i];
                    if (s.delay == add.delay && s.data == add.data)
                        record = records[i];
                }
                if (record.empty())
                    throw std::runtime_error("missing compatible WNF record prototype: " + t.uri);
                std::copy(add.state.begin(), add.state.end(), record.begin() + 88);
                next.triggers.insert(next.triggers.end(), record.begin(), record.end());
            }
            store_number(next.triggers, 48, t.trigger_crc, 4);
            (void)feature_packets(next.triggers, t);
            need(binary(h, task, "Actions") == next.actions, "WNF update changed its action");
            h.set(task, "Triggers", {3, next.triggers});
            h.set(task, "Hash", {3, {t.digest.begin(), t.digest.end()}});
        } else {
            need(t.feature == Mode::bootstrap_time && old == prior.end() && !orig.has_key(tree) &&
                     !h.has_key(tree),
                 "unexpected existing bootstrap registration");
            next.id = fresh_task_id(h);
            auto task = task_root + "Tasks\\" + next.id, index = task_root + "Plain\\" + next.id;
            next.triggers.assign(model.begin(), model.begin() + 208);
            next.triggers.resize(312);
            store_number(next.triggers, 16, t.first_fire, 8);
            store_number(next.triggers, 40, t.flags, 4);
            store_number(next.triggers, 48, t.trigger_crc, 4);
            store_number(next.triggers, 168, t.execution_seconds, 4);
            store_number(next.triggers, 208, 0xdddd, 4);
            store_number(next.triggers, 224, t.first_fire, 8);
            store_number(next.triggers, 264, t.periodic_seconds, 4);
            store_number(next.triggers, 272, t.execution_seconds, 4);
            store_number(next.triggers, 288, 0x100, 2);
            store_number(next.triggers, 292, 1, 4);
            store_number(next.triggers, 296, t.random_delay, 4);
            time_packet_matches(next.triggers, t);
            for (auto &[dst, src] :
                 std::map<S, S>{{tree, tree0}, {task, task0}, {index, task_root + "Plain\\" + id0}}) {
                need(h.has_key(src) && h.children(src).empty(), "unexpected prototype task subtree");
                if (dst == index)
                    need(h.values(src).empty(), "unknown plain task index values");
                h.ensure(dst);
                h.set_security(dst, h.security(src));
            }
            auto id = reg_string(next.id);
            auto old_id = h.read(tree0, "Id");
            if (old_id && old_id->bytes.size() == 80)
                id.bytes.resize(80);
            h.set(tree, "Id", id);
            h.set(tree, "SD", {3, sd});
            h.set(tree, "Index", reg_dword(3));
            h.set(task, "Path", reg_string(t.uri));
            h.set(task, "Hash", {3, {t.digest.begin(), t.digest.end()}});
            h.set(task, "Schema", reg_dword(t.schema_version));
            for (const auto &[k, v] : t.registration)
                h.set(task, k, reg_string(v));
            h.set(task, "Actions", {3, next.actions});
            h.set(task, "Triggers", {3, next.triggers});
        }
        (void)verify_update(h, next);
        // A later update in the same chain (1742 then 8521 for ReconcileFeatures)
        // continues the earlier one: it must start from what that one wrote.
        if (auto it = modified.find(t.uri); it != modified.end()) {
            need(old != prior.end() && it->second.task.digest == old->second->digest,
                 "duplicate FeatureConfig task update");
            it->second = std::move(next);
        } else
            modified.emplace(t.uri, std::move(next));
        retained.erase(t.uri);
    }
    for (const auto &[uri, _] : prior)
        need(visited.contains(uri), "removed FeatureConfig task needs explicit retirement");
}
void remove_task_registration(HiveEdit &h, const std::string &uri) {
    // A task its component no longer declares (PerformanceTraceHandler 9278:
    // RequestTrace): its TaskCache tree entry, record and index links go. An
    // offline image keeps no System32\Tasks file for it.
    const S root = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\", tree = root + "Tree" + uri;
    auto id = h.read(tree, "Id");
    need(id && id->type == 1 && h.children(tree).empty(), "removed task is not registered");
    if (id->bytes.size() == 80 && !id->bytes[78] && !id->bytes[79])
        id->bytes.resize(78);
    const auto previous = reg_text(*id);
    need(guid(previous), "invalid registered task GUID");
    for (const char *label : {"Boot", "Logon", "Plain", "Maintenance"})
        if (h.has_key(root + label + "\\" + previous))
            h.retire_versioned_key(root + label + "\\" + previous, {});
    const S record = root + "Tasks\\" + previous;
    need(h.read(record, "Path") == reg_string(uri), "registered task GUID belongs to another task");
    auto lower_names = [&](const S &key) {
        std::set<S> names;
        for (auto n : h.values(key)) {
            for (auto &c : n)
                if (c >= 'A' && c <= 'Z')
                    c += 32;
            names.insert(n);
        }
        return names;
    };
    h.retire_versioned_key(record, lower_names(record));
    h.retire_versioned_key(tree, lower_names(tree));
}

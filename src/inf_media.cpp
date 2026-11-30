#include "inf_media.hpp"
#include "registry_action.hpp"
#include "windows_guid.hpp"
#include <algorithm>
#include <charconv>
#include <set>
#include <stdexcept>
#include <vector>

namespace {
using S = std::string;
using Rows = std::vector<S>;
void need(bool ok, const char *msg) {
    if (!ok)
        throw std::runtime_error(S("media INF: ") + msg);
}
S fold(S v) {
    for (char &c : v)
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
    return v;
}
S trim(const S &v) {
    auto i = v.find_first_not_of(" \t\r");
    return i == S::npos ? S{} : v.substr(i, v.find_last_not_of(" \t\r") - i + 1);
}
bool token(const S &v) {
    return !v.empty() && v.size() <= 192 &&
           v.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") ==
               S::npos;
}
S uncomment(const S &v) {
    bool quoted = false;
    for (size_t i = 0; i < v.size(); ++i) {
        if (v[i] == '"')
            quoted = !quoted;
        else if (v[i] == ';' && !quoted)
            return trim(v.substr(0, i));
    }
    need(!quoted, "unterminated quote");
    return trim(v);
}
Rows fields(const S &line) {
    bool quoted = false;
    Rows out;
    S field;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (c == '"') {
            if (quoted && i + 1 < line.size() && line[i + 1] == '"') {
                field += '"';
                ++i;
            } else
                quoted = !quoted;
        } else if (c == ',' && !quoted) {
            out.push_back(trim(field));
            field.clear();
        } else
            field += c;
        need(out.size() <= 128, "too many fields");
    }
    need(!quoted, "unterminated field");
    out.push_back(trim(field));
    return out;
}

std::pair<S, S> assignment(const S &line) {
    auto eq = line.find('=');
    need(eq != S::npos, "missing assignment");
    return {fold(trim(line.substr(0, eq))), trim(line.substr(eq + 1))};
}
} // namespace
MediaInfContract media_inf_declarations(std::span<const uint8_t> bytes) {
    need(bytes.size() >= 4 && bytes.size() <= 1U << 20 && !(bytes.size() % 2) && bytes[0] == 0xff &&
             bytes[1] == 0xfe,
         "unsupported media INF encoding");
    HiveValue text{1, {bytes.begin() + 2, bytes.end()}};
    text.bytes.resize(text.bytes.size() + 2);
    // REG_SZ conversion is intentionally size-limited; long INFs consist of
    // independent, bounded lines. Decode each one without changing its text.
    std::map<S, Rows> sections;
    S current;
    for (size_t pos = 0; pos + 2 < text.bytes.size();) {
        size_t end = pos;
        while (end + 2 < text.bytes.size() && !(text.bytes[end] == 10 && !text.bytes[end + 1]))
            end += 2;
        need(end - pos <= 16384, "oversized INF line");
        HiveValue row{1, {text.bytes.begin() + pos, text.bytes.begin() + end}};
        row.bytes.resize(row.bytes.size() + 2);
        auto line = uncomment(reg_text(row));
        pos = end + 2;
        if (line.empty())
            continue;
        need(!line.ends_with('\\'), "unsupported line continuation");
        if (line[0] == '[') {
            need(line.ends_with(']'), "invalid section");
            current = fold(line.substr(1, line.size() - 2));
            need(token(current) && sections.size() < 2048 && sections.emplace(current, Rows{}).second,
                 "duplicate or invalid section");
        } else {
            need(!current.empty() && sections.at(current).size() < 8192, "invalid section data");
            sections.at(current).push_back(line);
        }
    }
    auto section = [&](const S &name) -> const Rows & {
        auto i = sections.find(name);
        need(i != sections.end(), "missing declared section");
        return i->second;
    };
    std::map<S, S> strings;
    for (const auto &row : section("strings")) {
        auto [k, v] = assignment(row);
        auto parsed = fields(v);
        need(token(k) && parsed.size() == 1 && strings.emplace(k, parsed.front()).second,
             "invalid string definition");
    }
    auto expand = [&](const S &raw, bool directory_id = false) {
        S out;
        for (size_t pos = 0; pos < raw.size();) {
            auto open = raw.find('%', pos);
            out += raw.substr(pos, open == S::npos ? S::npos : open - pos);
            if (open == S::npos)
                break;
            auto end = raw.find('%', open + 1);
            need(end != S::npos, "incomplete string reference");
            auto key = fold(raw.substr(open + 1, end - open - 1));
            if (directory_id && key == "17") {
                out += "%17%"; // INF directory ID; never resolve a guest path on the host.
                pos = end + 1;
                continue;
            }
            auto it = strings.find(key);
            need(it != strings.end() && it->second.find('%') == S::npos, "unsupported string reference");
            out += it->second;
            need(out.size() <= 8192, "expanded string too long");
            pos = end + 1;
        }
        return out;
    };
    const auto &manufacturer = section("manufacturer");
    need(manufacturer.size() == 1, "ambiguous manufacturer");
    auto [vendor, model] = assignment(manufacturer.front());
    need(!expand(vendor).empty() && fields(fold(model)) == Rows{"microsoft", "ntarm64"},
         "unsupported manufacturer model decoration");
    const auto &control = section("controlflags");
    need(control.size() == 1 && assignment(control.front()) == std::pair<S, S>{"excludefromselect", "*"},
         "selectable media INF");
    for (const auto &[name, _] : sections)
        need(!name.starts_with("defaultinstall") &&
                 (!name.starts_with("microsoft.") || name == "microsoft.ntarm64"),
             "additional model or default installation path");
    // With no device IDs on either model row the section is selected by an
    // including driver, never by matching ks.inf directly to a device.
    std::set<S> models;
    for (const auto &row : section("microsoft.ntarm64")) {
        auto [label, target] = assignment(row);
        auto f = fields(target);
        need(f.size() == 1 && !expand(label).empty() && models.insert(fold(f.front())).second,
             "unexpected model or hardware ID");
    }
    need(models == std::set<S>{"ks.registration", "stream.registration"} &&
             section("stream.registration").empty(),
         "unsupported models in included media INF");
    const auto &install = section("ks.registration");
    need(install.size() == 1, "unsupported install section");
    auto [op, body] = assignment(install.front());
    need(op == "addreg", "unsupported install operation");
    std::set<S> seen;
    MediaInfContract out;
    for (auto group : fields(body)) {
        group = fold(group);
        need(token(group) && seen.insert(group).second, "invalid AddReg section");
        for (const auto &row : section(group)) {
            auto f = fields(row);
            need(f.size() >= 5 && fold(f[0]) == "hklm", "unsupported AddReg form");
            auto path = fold(expand(f[1]));
            auto leaf = fold(expand(f[2]));
            if (path == "software\\microsoft\\windows\\currentversion\\runonce") {
                // These are existing device setup callbacks from a different
                // AddReg subsection. They are not media metadata or an
                // instruction to enqueue commands on the offline OS.
                constexpr std::string_view callback = "rundll32.exe streamci,StreamingDeviceSetup ";
                need(group == "deviceregistration" && token(leaf) && f.size() == 5 && f[3].empty() &&
                         f[4].starts_with(callback) &&
                         out.device_notifications.emplace(leaf, expand(f[4], true)).second,
                     "unexpected or duplicate media device callback");
                continue;
            }
            auto sep = path.rfind('\\');
            std::array<uint8_t, 16> id{};
            need(sep != S::npos && parse_windows_guid(path.substr(sep + 1), id),
                 "invalid media resource GUID");
            auto parent = path.substr(0, sep);
            bool category = parent == "system\\currentcontrolset\\control\\mediacategories",
                 iface = parent == "system\\currentcontrolset\\control\\mediainterfaces";
            need((category && (leaf == "display" || leaf == "name")) ||
                     (iface && (leaf.empty() || leaf == "iid")),
                 "unexpected media registry resource");
            HiveValue value;
            if (f[3].empty()) {
                need(f.size() == 5, "invalid string data");
                value = reg_string(expand(f[4]));
            } else {
                need(f[3] == "1", "unsupported registry data type");
                value.type = 3;
                for (size_t j = 4; j < f.size(); ++j) {
                    unsigned n;
                    auto &v = f[j];
                    auto [e, ec] = std::from_chars(v.data(), v.data() + v.size(), n, 16);
                    need(v.size() == 2 && ec == std::errc{} && e == v.data() + 2 && n <= 255,
                         "invalid binary data");
                    value.bytes.push_back(uint8_t(n));
                }
            }
            need(out.values.emplace(std::pair{path, leaf}, std::move(value)).second,
                 "duplicate registry declaration");
        }
    }
    need(!out.values.empty(), "missing media registrations");
    return out;
}

std::vector<std::string> media_inf_consumers(const HiveEdit &drivers, const HiveValue &owners,
                                             const std::string &library,
                                             const MediaInfContract &contract) {
    std::vector<S> result;
    std::set<S> seen;
    for (const auto &raw : registry_multi_items(owners)) {
        auto name = reg_text({1, raw}), low = fold(name);
        need(token(low) && low.ends_with(".inf") && low != library && seen.insert(low).second &&
                 seen.size() <= 128,
             "invalid or duplicate PnP consumer");
        auto active = drivers.read("DriverDatabase\\DriverInfFiles\\" + low, "Active");
        need(active && active->type == 1, "unregistered PnP consumer INF");
        auto repo = fold(reg_text(*active)), prefix = low + "_arm64_";
        need(repo.starts_with(prefix) && repo.size() == prefix.size() + 16 &&
                 repo.find_first_not_of("0123456789abcdef", prefix.size()) == S::npos,
             "invalid consumer repository");
        S root = "DriverDatabase\\DriverPackages\\" + repo;
        auto inf = drivers.read(root, "");
        need(inf && inf->type == 1 && fold(reg_text(*inf)) == low, "wrong consumer repository INF");
        auto configs = drivers.children(root + "\\Configurations");
        need(!configs.empty() && configs.size() <= 2048, "missing consumer configurations");
        bool included = false;
        for (const auto &config : configs) {
            auto key = root + "\\Configurations\\" + config;
            auto deps = drivers.read(key, "IncludedInfs");
            if (!deps)
                continue;
            const auto names = registry_multi_items(*deps);
            if (std::none_of(names.begin(), names.end(),
                             [&](const auto &n) { return fold(reg_text({1, n})) == library; }))
                continue;
            auto scope = drivers.read(key, "IncludeScope");
            if (!scope)
                continue;
            const auto scopes = registry_multi_items(*scope);
            const bool uses_services = std::any_of(scopes.begin(), scopes.end(), [&](const auto &n) {
                return fold(reg_text({1, n})) == "services";
            });
            if (!uses_services)
                continue;
            auto notify = key + "\\Services\\swenum\\Notify";
            for (const auto &[callback, command] : contract.device_notifications) {
                auto target = drivers.read(notify, callback);
                need(target && target->type == 1 && fold(reg_text(*target)) == library,
                     "shared driver notification is not registered on its consumer");
            }
            included = true;
        }
        need(included, "consumer has no configured dependency on the shared driver");
        result.push_back(std::move(name));
    }
    need(!result.empty(), "missing shared PnP consumers");
    return result;
}

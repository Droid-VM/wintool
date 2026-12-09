#include "update_metadata.hpp"
#include "cabinet.hpp"
#include <stdexcept>

namespace {
void need(bool ok, const std::string &why) {
    if (!ok)
        throw std::runtime_error(why);
}
std::string slashed(std::string s) {
    for (auto &c : s)
        if (c == '\\')
            c = '/';
    return s;
}
std::string key_name(std::string s) {
    s = slashed(std::move(s));
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c = char(c - 'A' + 'a');
    return s;
}
} // namespace
PackageCabinet::PackageCabinet(int fd) {
    Cabinet cab(fd);
    need(cab.count() && cab.count() <= 65536, "unsupported number of package cabinet members");
    uint64_t total = 0;
    for (size_t i = 0; i < cab.count(); ++i) {
        const std::string name = cab.name(i);
        const auto size = cab.length(i);
        total += size;
        need(!name.empty() && total <= (1ULL << 30), "package cabinet exceeds 1 GiB");
        std::vector<uint8_t> data;
        data.reserve(size);
        cab.stream(i, [&](std::span<const uint8_t> s) {
            need(data.size() + s.size() <= size, "package cabinet member overruns its length");
            data.insert(data.end(), s.begin(), s.end());
        });
        need(data.size() == size, "short package cabinet member: " + name);
        auto key = key_name(name);
        need(files.emplace(key, std::move(data)).second, "duplicate package cabinet member: " + name);
        spelled.emplace(key, slashed(name));
    }
}
PackageCabinet::PackageCabinet(std::map<std::string, std::vector<uint8_t>> members) {
    need(!members.empty() && members.size() <= 262144, "unsupported number of package members");
    uint64_t total = 0;
    for (auto &[name, data] : members) {
        total += data.size();
        need(!name.empty() && total <= (1ULL << 30), "package exceeds 1 GiB");
        auto key = key_name(name);
        need(files.emplace(key, std::move(data)).second, "duplicate package member: " + name);
        spelled.emplace(key, slashed(name));
    }
}
bool PackageCabinet::contains(const std::string &name) const {
    return files.contains(key_name(name));
}
std::vector<uint8_t> PackageCabinet::read(const std::string &name, size_t limit) const {
    auto it = files.find(key_name(name));
    need(it != files.end() && it->second.size() <= limit, "missing or oversized package cabinet member: " + name);
    return it->second;
}
std::string PackageCabinet::exact_manifest(const std::string &prefix) const {
    auto key = key_name(prefix);
    std::string match;
    for (auto it = files.lower_bound(key); it != files.end() && it->first.starts_with(key); ++it) {
        if (it->first.size() != key.size() + 16 + 9 || !it->first.ends_with(".manifest"))
            continue;
        need(match.empty(), "ambiguous package cabinet assembly identity");
        const auto &name = spelled.at(it->first);
        match = name.substr(0, name.size() - 9);
    }
    return match;
}
std::vector<std::string> PackageCabinet::names(const std::string &suffix) const {
    auto wanted = key_name(suffix);
    std::vector<std::string> out;
    for (const auto &[key, _] : files)
        if (key.ends_with(wanted))
            out.push_back(spelled.at(key));
    return out;
}
std::string PackageCabinet::root_package() const {
    auto update = files.find("update.mum");
    need(update != files.end(), "package cabinet has no update.mum");
    std::string found;
    for (const auto &[key, data] : files) {
        if (key == "update.mum" || !key.ends_with(".mum") || key.find('/') != std::string::npos ||
            data != update->second)
            continue;
        need(found.empty(), "package cabinet has more than one update.mum twin");
        const auto &name = spelled.at(key);
        found = name.substr(0, name.size() - 4);
    }
    need(!found.empty(), "package cabinet has no <identity>.mum equal to update.mum");
    return found;
}

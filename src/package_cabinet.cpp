#include "update_metadata.hpp"
#include "cabinet.hpp"
#include <libxml/parser.h>
#include <memory>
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
std::string xml_attr(xmlNode *n, const char *name) {
    std::string out;
    if (auto *v = xmlGetProp(n, BAD_CAST name)) {
        out = reinterpret_cast<const char *>(v);
        xmlFree(v);
    }
    return out;
}
void ensure_update_identity_aliases(std::map<std::string, std::vector<uint8_t>> &files,
                                    std::map<std::string, std::string> &spelled) {
    auto update = files.find("update.mum");
    if (update == files.end())
        return;
    for (const auto &[key, data] : files)
        if (key != "update.mum" && key.ends_with(".mum") && key.find('/') == std::string::npos &&
            data == update->second)
            return;
    std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
        xmlReadMemory(reinterpret_cast<const char *>(update->second.data()), int(update->second.size()),
                      nullptr, nullptr, XML_PARSE_NONET | XML_PARSE_NOBLANKS),
        xmlFreeDoc);
    if (!doc)
        return;
    auto *root = xmlDocGetRootElement(doc.get());
    if (!root)
        return;
    xmlNode *aid = nullptr;
    for (auto *c = xmlFirstElementChild(root); c; c = xmlNextElementSibling(c))
        if (xmlStrEqual(c->name, BAD_CAST "assemblyIdentity")) {
            aid = c;
            break;
        }
    if (!aid)
        return;
    auto name = xml_attr(aid, "name"), token = xml_attr(aid, "publicKeyToken"),
         arch = xml_attr(aid, "processorArchitecture"), lang = xml_attr(aid, "language"),
         ver = xml_attr(aid, "version");
    if (name.empty() || token.empty() || arch.empty() || ver.empty())
        return;
    if (key_name(lang) == "neutral")
        lang.clear();
    std::string id = name + "~" + token + "~" + arch + "~" + lang + "~" + ver;
    std::string mum_name = id + ".mum";
    std::string mum_key = key_name(mum_name);
    if (!files.contains(mum_key)) {
        files.emplace(mum_key, update->second);
        spelled.emplace(mum_key, mum_name);
    }
    if (auto cat = files.find("update.cat"); cat != files.end()) {
        std::string cat_name = id + ".cat";
        std::string cat_key = key_name(cat_name);
        if (!files.contains(cat_key)) {
            files.emplace(cat_key, cat->second);
            spelled.emplace(cat_key, cat_name);
        }
    }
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
    held.add(total);
    ensure_update_identity_aliases(files, spelled);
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
    held.add(total);
    ensure_update_identity_aliases(files, spelled);
}
bool PackageCabinet::contains(const std::string &name) const {
    return files.contains(key_name(name));
}
std::optional<uint64_t> PackageCabinet::member_size(const std::string &name) const {
    auto it = files.find(key_name(name));
    if (it == files.end())
        return std::nullopt;
    return uint64_t(it->second.size());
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

struct CabinetMetadata::Impl {
    struct MemberEntry {
        uint32_t name_off = 0;
        uint16_t name_len = 0;
        uint64_t offset = 0;
        uint32_t length = 0;
    };
    wt_spill::SpillFile spill;
    std::string name_arena;
    std::vector<MemberEntry> members;

    std::string_view entry_name(const MemberEntry &e) const noexcept {
        return std::string_view(name_arena.data() + e.name_off, e.name_len);
    }
    const MemberEntry *find_member(std::string_view key) const noexcept {
        auto it = std::lower_bound(members.begin(), members.end(), key,
                                   [&](const MemberEntry &e, std::string_view k) { return entry_name(e) < k; });
        if (it == members.end() || entry_name(*it) != key)
            return nullptr;
        return &*it;
    }

    Impl(int fd, std::shared_ptr<wt_spill::SpillFile> *express_cix_out) {
        Cabinet cab(fd);
        need(cab.count() && cab.count() <= 65536, "unsupported number of CBS metadata cabinet members");
        members.reserve(cab.count());
        uint64_t total = 0;
        constexpr uint64_t kMaxTotal = 2ULL << 30;
        constexpr uint32_t kMaxCix = 256U << 20;
        constexpr uint32_t kMaxMember = 64U << 20;
        bool seen_cix = false;
        for (size_t i = 0; i < cab.count(); ++i) {
            std::string name = key_name(cab.name(i));
            const uint32_t size = cab.length(i);
            need(!name.empty() && name.size() <= 512 && name.find('/') == std::string::npos &&
                     name != "." && name != "..",
                 "invalid CBS metadata cabinet member name");
            total += size;
            need(total <= kMaxTotal, "CBS metadata cabinet exceeds 2 GiB");
            if (name == "express.psf.cix.xml") {
                need(!seen_cix && size > 0 && size <= kMaxCix, "invalid express.psf.cix.xml in LCU cabinet");
                seen_cix = true;
                if (express_cix_out) {
                    need(!*express_cix_out, "duplicate express.psf.cix.xml in LCU cabinet");
                    auto cix = std::make_shared<wt_spill::SpillFile>();
                    uint64_t got = 0;
                    cab.stream(i, [&](std::span<const uint8_t> s) {
                        need(got + s.size() <= size, "LCU cabinet CIX overruns its length");
                        (void)cix->append(s);
                        got += s.size();
                    });
                    need(got == size, "short LCU cabinet CIX member");
                    cix->finalize_chunks();
                    *express_cix_out = std::move(cix);
                }
                continue;
            }
            need(size <= kMaxMember && name_arena.size() <= UINT32_MAX - name.size(),
                 "oversized CBS metadata cabinet member: " + name);
            const uint64_t off = spill.size();
            uint64_t got = 0;
            cab.stream(i, [&](std::span<const uint8_t> s) {
                need(got + s.size() <= size, "CBS metadata cabinet member overruns its length");
                (void)spill.append(s);
                got += s.size();
            });
            need(got == size, "short CBS metadata cabinet member: " + name);
            MemberEntry ent;
            ent.name_off = uint32_t(name_arena.size());
            ent.name_len = uint16_t(name.size());
            ent.offset = off;
            ent.length = size;
            name_arena.append(name);
            members.push_back(ent);
        }
        spill.finalize_chunks();
        std::sort(members.begin(), members.end(),
                  [&](const MemberEntry &a, const MemberEntry &b) { return entry_name(a) < entry_name(b); });
        for (size_t i = 1; i < members.size(); ++i)
            need(entry_name(members[i - 1]) != entry_name(members[i]),
                 "duplicate CBS metadata cabinet member");
        members.shrink_to_fit();
        name_arena.shrink_to_fit();
        wt_spill::log_rss("after_meta_cab_load");
    }
};

CabinetMetadata::CabinetMetadata(int fd, std::shared_ptr<wt_spill::SpillFile> *express_cix_out)
    : impl(std::make_unique<Impl>(fd, express_cix_out)) {}
CabinetMetadata::~CabinetMetadata() = default;
void CabinetMetadata::release_all() const {
    PackageMetadata::release_all();
    impl->spill.reset();
    impl->members.clear();
    impl->members.shrink_to_fit();
    impl->name_arena.clear();
    impl->name_arena.shrink_to_fit();
}
bool CabinetMetadata::contains(const std::string &name) const {
    return impl->find_member(key_name(name)) != nullptr;
}
std::optional<uint64_t> CabinetMetadata::member_size(const std::string &name) const {
    const auto *b = impl->find_member(key_name(name));
    if (!b)
        return std::nullopt;
    return uint64_t(b->length);
}
std::vector<uint8_t> CabinetMetadata::read(const std::string &name, size_t limit) const {
    const auto *b = impl->find_member(key_name(name));
    need(b && b->length > 0 && b->length <= limit, "missing or oversized CBS metadata: " + name);
    std::vector<uint8_t> out(b->length);
    impl->spill.pread_exact(b->offset, out.data(), b->length);
    return out;
}
std::string CabinetMetadata::exact_manifest(const std::string &prefix) const {
    std::string key = key_name(prefix), match;
    auto it = std::lower_bound(impl->members.begin(), impl->members.end(), std::string_view(key),
                               [&](const Impl::MemberEntry &e, std::string_view k) {
                                   return impl->entry_name(e) < k;
                               });
    for (; it != impl->members.end(); ++it) {
        auto n = impl->entry_name(*it);
        if (!n.starts_with(key))
            break;
        if (!n.ends_with(".manifest") || n.size() != key.size() + 16 + 9)
            continue;
        need(match.empty(), "ambiguous WinSxS manifest identity");
        match.assign(n.data(), n.size() - 9);
    }
    return match;
}
std::vector<std::string> CabinetMetadata::names(const std::string &suffix) const {
    auto wanted = key_name(suffix);
    std::vector<std::string> out;
    for (const auto &e : impl->members) {
        auto n = impl->entry_name(e);
        if (n.ends_with(wanted))
            out.emplace_back(n);
    }
    return out;
}

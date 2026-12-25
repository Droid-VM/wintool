#include "update_metadata.hpp"
#include "cabinet.hpp"
#include "delta.hpp"
#include <libxml/parser.h>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <unistd.h>

namespace {
using S = std::string;
using Bytes = std::vector<uint8_t>;
void need(bool v, const S &s) {
    if (!v)
        throw std::runtime_error(s);
}
S hex(const unsigned char *p) {
    S h;
    for (unsigned i = 0; i < 32; ++i) {
        h += "0123456789abcdef"[p[i] >> 4];
        h += "0123456789abcdef"[p[i] & 15];
    }
    return h;
}
struct Hash {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};
    Hash() {
        need(ctx && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr), "initialize SSU hash");
    }
    void add(std::span<const uint8_t> b) {
        need(EVP_DigestUpdate(ctx.get(), b.data(), b.size()), "hash SSU member");
    }
    S finish() {
        std::array<uint8_t, 32> h;
        unsigned n = 0;
        need(EVP_DigestFinal_ex(ctx.get(), h.data(), &n) && n == 32, "finish SSU hash");
        return hex(h.data());
    }
};
bool is(xmlNode *n, const char *key) {
    return n && n->type == XML_ELEMENT_NODE && n->ns &&
           xmlStrEqual(n->ns->href, BAD_CAST "urn:ContainerIndex") && xmlStrEqual(n->name, BAD_CAST key);
}
xmlNode *one(xmlNode *parent, const char *key, bool required = true) {
    xmlNode *match = nullptr;
    for (auto n = parent ? parent->children : nullptr; n; n = n->next)
        if (is(n, key)) {
            need(!match, "duplicate SSU CIX field");
            match = n;
        }
    need(!required || match, "missing SSU CIX field");
    return match;
}
S attr(xmlNode *n, const char *name) {
    auto p = xmlGetProp(n, BAD_CAST name);
    if (!p)
        return {};
    S s(reinterpret_cast<char *>(p));
    xmlFree(p);
    return s;
}
S lower(S s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}
S hash(xmlNode *n) {
    auto h = one(n, "Hash");
    auto s = lower(attr(h, "value"));
    need(attr(h, "alg") == "SHA256" && s.size() == 64 &&
             s.find_first_not_of("0123456789abcdef") == s.npos,
         "invalid SSU digest");
    return s;
}
uint64_t number(const S &s) {
    uint64_t n;
    auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), n);
    need(!s.empty() && p == s.data() + s.size() && ec == std::errc{}, "invalid SSU number");
    return n;
}
struct Item {
    S name, source, source_hash, target_hash;
    uint64_t length;
    bool raw, visiting = false, verified = false;
    std::optional<uint64_t> basis;
    unsigned references = 0;
    Bytes content;
};
} // namespace
namespace {
using Files = std::map<S, Bytes>;
S key_name(S s) {
    s = lower(std::move(s));
    std::replace(s.begin(), s.end(), '\\', '/');
    return s;
}
size_t process_cix(Cabinet &cab, Files *outputs, uint64_t expanded_limit, size_t memory_limit, bool spelled);
size_t process_stack(int fd, UpdateRange range, const S &expected, Files *outputs) {
    need(range.length && range.length <= 256U << 20, "invalid SSU cabinet size");
    Hash sum;
    std::array<uint8_t, 65536> buffer;
    for (size_t i = 0; i < range.length;) {
        auto n = pread(fd, buffer.data(), std::min<uint64_t>(buffer.size(), range.length - i),
                       range.offset + i);
        if (n < 0 && errno == EINTR)
            continue;
        need(n > 0, "short SSU cabinet");
        sum.add({buffer.data(), size_t(n)});
        i += n;
    }
    need(sum.finish() == expected, "SSU cabinet differs from locked CompDB");
    Cabinet cab(fd, range.offset, range.length);
    return process_cix(cab, outputs, 512U << 20, 256U << 20, false);
}
// A cabinet whose members are whole files or deltas against each other, as its
// _manifest_.cix.xml lists them: the servicing stack's, and the one inside the
// .msu of a .NET Framework update. spelled: outputs keep the names' case.
size_t process_cix(Cabinet &cab, Files *outputs, uint64_t expanded_limit, size_t memory_limit, bool spelled) {
    auto output_name = [&](const S &name) {
        if (!spelled)
            return key_name(name);
        S s = name;
        std::replace(s.begin(), s.end(), '\\', '/');
        return s;
    };
    auto xml = cab.member("_manifest_.cix.xml", 16U << 20);
    constexpr std::string_view dtd = "<!DOCTYPE";
    need(std::search(xml.begin(), xml.end(), dtd.begin(), dtd.end()) == xml.end(), "DTD in SSU index");
    std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
        xmlReadMemory(reinterpret_cast<char *>(xml.data()), int(xml.size()), nullptr, "UTF-8",
                      XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING),
        xmlFreeDoc);
    need(doc && !doc->intSubset && !doc->extSubset, "invalid SSU CIX XML");
    auto root = xmlDocGetRootElement(doc.get());
    need(is(root, "Container") && attr(root, "type") == "CAB" && attr(root, "version") == "1",
         "unsupported SSU container");
    std::map<uint64_t, Item> items;
    std::map<S, uint64_t> sources;
    std::set<S> names;
    uint64_t expanded = 0;
    for (auto f = one(root, "Files")->children; f; f = f->next) {
        if (f->type != XML_ELEMENT_NODE)
            continue;
        need(is(f, "File") && items.size() < 65536, "invalid SSU file table");
        auto delta = one(f, "Delta"), source = one(delta, "Source"), basis = one(delta, "Basis", false);
        auto type = attr(source, "type");
        need(type == "RAW" || type == "PA30", "unsupported SSU transform");
        auto id = number(attr(f, "id"));
        Item i{attr(f, "name"), lower(attr(source, "name")), hash(source),
               hash(f),         number(attr(f, "length")),   type == "RAW"};
        need(!i.name.empty() && !i.source.empty() && i.name.size() <= 1024 && i.source.size() <= 1024 &&
                 i.length <= psfx::max_file && names.insert(lower(i.name)).second &&
                 sources.emplace(i.source, id).second,
             "duplicate or invalid SSU member");
        if (basis) {
            need(!i.raw, "RAW SSU member has basis");
            i.basis = number(attr(basis, "file"));
        }
        expanded += i.length;
        need(expanded <= expanded_limit && items.emplace(id, std::move(i)).second,
             "invalid SSU payload limits");
    }
    need(!items.empty(), "empty servicing stack");
    for (auto &[_, i] : items)
        if (i.basis) {
            auto it = items.find(*i.basis);
            need(it != items.end(), "missing SSU basis");
            ++it->second.references;
        }
    // Stream in CAB folder order; only retain deltas and referenced basis bytes.
    std::set<S> present;
    size_t memory = 0;
    for (size_t j = 0; j < cab.count(); ++j) {
        auto key = lower(cab.name(j));
        if (key == "_manifest_.cix.xml")
            continue;
        need(sources.contains(key) && present.insert(key).second,
             "unexpected or duplicate physical SSU member");
        auto &i = items.at(sources.at(key));
        Hash h;
        bool keep = outputs || !i.raw || i.references;
        if (keep) {
            memory += cab.length(j);
            need(memory <= memory_limit, "SSU sources exceed memory limit");
            i.content.reserve(cab.length(j));
        }
        cab.stream(j, [&](auto b) {
            h.add(b);
            if (keep)
                i.content.insert(i.content.end(), b.begin(), b.end());
        });
        need(h.finish() == i.source_hash, "damaged physical SSU member: " + i.name);
        if (i.raw) {
            need(cab.length(j) == i.length && i.source_hash == i.target_hash,
                 "RAW SSU identity mismatch");
            if (outputs) {
                auto key = output_name(i.name);
                bool copied = i.references > 0;
                auto [_, ok] =
                    outputs->emplace(std::move(key), copied ? i.content : std::move(i.content));
                need(ok, "duplicate normalized SSU filename");
                if (!copied)
                    memory -= cab.length(j);
            }
            i.verified = true;
        }
    }
    need(present.size() == sources.size(), "incomplete SSU cabinet");
    auto resolve = [&](auto &self, Item &i, unsigned depth) -> void {
        if (i.verified)
            return;
        need(depth < 256 && !i.visiting, "cyclic or deep SSU basis chain");
        i.visiting = true;
        Item *b = i.basis ? &items.at(*i.basis) : nullptr;
        if (b)
            self(self, *b, depth + 1);
        Bytes result;
        try {
            result = b ? psfx::unpack_cix(b->content, i.content) : psfx::unpack_cix(i.content);
        } catch (const std::exception &e) {
            throw std::runtime_error("SSU " + i.name + ": " + e.what());
        }
        Hash h;
        h.add(result);
        need(result.size() == i.length && h.finish() == i.target_hash,
             "SSU reconstructed digest mismatch: " + i.name);
        memory -= i.content.size();
        Bytes{}.swap(i.content);
        if (outputs) {
            auto [_, ok] = outputs->emplace(output_name(i.name), i.references ? result : std::move(result));
            need(ok, "duplicate normalized SSU filename");
        }
        if (i.references) {
            memory += result.size();
            need(memory <= memory_limit, "SSU bases exceed memory limit");
            i.content = std::move(result);
        }
        if (b && !--b->references) {
            memory -= b->content.size();
            Bytes{}.swap(b->content);
        }
        i.visiting = false;
        i.verified = true;
    };
    for (auto &[_, i] : items)
        resolve(resolve, i, 0);
    return items.size();
}

} // namespace
size_t verify_stack(int fd, UpdateRange range, const std::string &hash) {
    return process_stack(fd, range, hash, nullptr);
}
// The package of a .NET Framework update: every file checked against its SHA-256.
std::map<std::string, std::vector<uint8_t>> expand_cix_cabinet(Cabinet &cab) {
    Files files;
    process_cix(cab, &files, 1U << 30, 768U << 20, true);
    return files;
}
StackContents::StackContents(int fd, UpdateRange range, const std::string &hash) {
    process_stack(fd, range, hash, &files);
}
bool StackContents::contains(const std::string &name) const {
    return files.contains(key_name(name));
}
std::vector<uint8_t> StackContents::read(const std::string &name, size_t limit) const {
    auto it = files.find(key_name(name));
    need(it != files.end() && it->second.size() <= limit, "missing or oversized SSU file: " + name);
    return it->second;
}
std::string StackContents::exact_manifest(const std::string &prefix) const {
    auto key = key_name(prefix);
    S match;
    for (auto it = files.lower_bound(key); it != files.end() && it->first.starts_with(key); ++it) {
        if (it->first.size() != key.size() + 16 + 9 || !it->first.ends_with(".manifest"))
            continue;
        need(match.empty(), "ambiguous SSU assembly identity");
        match = it->first.substr(0, it->first.size() - 9);
    }
    return match;
}

std::vector<std::string> StackContents::names(const std::string &suffix) const {
    std::vector<std::string> names;
    for (const auto &[name, _] : files)
        if (name.ends_with(suffix))
            names.push_back(name);
    return names;
}

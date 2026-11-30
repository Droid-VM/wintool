#include "mof_schema.hpp"
#include <algorithm>
#include <charconv>
#include <set>
#include <stdexcept>
#include <string_view>
#include <variant>

namespace {
using S = std::string;
using View = std::span<const uint8_t>;
using Value = std::variant<bool, uint32_t, S, std::vector<S>>;
using Qualifiers = std::map<S, Value>;
struct Definition {
    S name, parent;
    Qualifiers qualifiers;
    std::map<S, Qualifiers> properties;
    std::set<S> to_subclass;
};
struct Schema {
    S ns;
    std::vector<Definition> classes;
};
void need(bool ok, const char *why) {
    if (!ok)
        throw std::runtime_error(S("retained ETW MOF: ") + why);
}
S lower(S s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}
bool ident(const S &s) {
    return !s.empty() && s.size() <= 255 &&
           s.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") ==
               S::npos;
}
class Parser {
    std::string_view src;
    size_t pos = 0;
    void space() {
        for (;;) {
            while (pos < src.size() && std::string_view(" \r\n\t").find(src[pos]) != src.npos)
                ++pos;
            if (!src.substr(pos).starts_with("//"))
                return;
            pos = src.find_first_of("\r\n", pos + 2);
            if (pos == src.npos) {
                pos = src.size();
                return;
            }
        }
    }
    bool at(char c) {
        space();
        return pos < src.size() && src[pos] == c;
    }
    void take(char c) {
        need(at(c), "unexpected punctuation");
        ++pos;
    }
    S word() {
        space();
        auto start = pos;
        while (pos < src.size() &&
               std::string_view("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
                       .find(src[pos]) != src.npos)
            ++pos;
        auto result = S(src.substr(start, pos - start));
        need(ident(result), "invalid identifier");
        return result;
    }
    void keyword(const char *s) {
        need(lower(word()) == s, "unexpected keyword");
    }
    S string() {
        take('"');
        S text;
        while (pos < src.size() && src[pos] != '"') {
            unsigned char c = src[pos++];
            need(c >= 32 && c < 127 && text.size() < 4096, "invalid string");
            if (c == '\\') {
                need(pos < src.size() && (src[pos] == '\\' || src[pos] == '"'), "unknown string escape");
                c = src[pos++];
            }
            text += char(c);
        }
        take('"');
        return text;
    }
    Qualifiers quals() {
        Qualifiers q;
        take('[');
        do {
            if (!q.empty())
                take(',');
            auto k = lower(word());
            Value v = true;
            if (at('(')) {
                take('(');
                if (at('"'))
                    v = string();
                else {
                    auto s = word();
                    uint32_t num;
                    auto [e, ec] = std::from_chars(s.data(), s.data() + s.size(), num);
                    need(ec == std::errc{} && e == s.data() + s.size(), "invalid numeric qualifier");
                    v = num;
                }
                take(')');
            } else if (at('{')) {
                std::vector<S> items;
                take('{');
                do {
                    if (!items.empty())
                        take(',');
                    need(items.size() < 256, "too many qualifier values");
                    items.push_back(string());
                } while (!at('}'));
                take('}');
                v = std::move(items);
            }
            if (at(':')) {
                take(':');
                need(k == "description", "unsupported qualifier flavor");
                keyword("amended");
            }
            need(q.size() < 64 && q.emplace(k, std::move(v)).second, "duplicate qualifier");
        } while (!at(']'));
        take(']');
        return q;
    }

  public:
    explicit Parser(View data) : src(reinterpret_cast<const char *>(data.data()), data.size()) {
        need(!data.empty() && data.size() <= 1U << 20, "source size");
    }
    Schema parse() {
        Schema s;
        take('#');
        keyword("pragma");
        auto first = lower(word());
        if (first == "autorecover") {
            take('#');
            keyword("pragma");
            first = lower(word());
        }
        need(first == "classflags", "expected ETW class flags");
        take('(');
        need(lower(string()) == "forceupdate", "unknown class flags");
        take(')');
        std::set<S> to_subclass;
        while (!at('#')) {
            keyword("qualifier");
            auto key = lower(word());
            need((key == "description" || key == "values") && to_subclass.insert(key).second,
                 "unsupported or duplicate qualifier declaration");
            take(':');
            keyword("tosubclass");
            keyword("amended");
            take(';');
        }
        take('#');
        keyword("pragma");
        keyword("namespace");
        take('(');
        S ns = lower(string());
        take(')');
        need(ns == "\\\\.\\root\\wmi", "unsupported namespace");
        s.ns = "root\\wmi";
        std::set<S> names;
        for (space(); pos < src.size(); space()) {
            Definition d;
            d.to_subclass = to_subclass;
            d.qualifiers = quals();
            keyword("class");
            d.name = word();
            if (at(':')) {
                take(':');
                d.parent = word();
            }
            need(names.insert(lower(d.name)).second && names.size() <= 32, "duplicate class");
            take('{');
            while (!at('}')) {
                auto q = quals();
                keyword("uint32");
                S prop = lower(word());
                take(';');
                need(d.properties.size() < 32 && d.properties.emplace(prop, std::move(q)).second,
                     "duplicate property");
            }
            take('}');
            take(';');
            s.classes.push_back(std::move(d));
        }
        need(!s.classes.empty(), "empty ETW schema");
        // WPP providers can derive from the shared root without redeclaring
        // it in every MOF. Still resolve and verify the actual EventTrace
        // class in this namespace before accepting any derived definition.
        if (lower(s.classes.front().name) != "eventtrace") {
            Definition shared;
            shared.name = "EventTrace";
            shared.qualifiers = {{"abstract", true},
                                 {"locale", uint32_t(1033)},
                                 {"description", S("This is ETW schema root class")}};
            s.classes.insert(s.classes.begin(), std::move(shared));
        }
        need(s.classes.size() >= 2 && lower(s.classes[0].name) == "eventtrace" &&
                 s.classes[0].parent.empty() && s.classes[0].properties.empty(),
             "unsupported shared superclass");
        for (size_t i = 1; i < s.classes.size(); ++i)
            need(lower(s.classes[i].parent) == "eventtrace" &&
                     s.classes[i].qualifiers.contains("guid") &&
                     s.classes[i].qualifiers.contains("dynamic"),
                 "unsupported ETW class");
        return s;
    }
};
uint32_t number(View b, size_t p, unsigned n = 4) {
    need(p <= b.size() && n <= b.size() - p, "truncated class");
    uint32_t v = 0;
    for (unsigned i = 0; i < n; i++)
        v |= uint32_t(b[p + i]) << (8 * i);
    return v;
}
View sub(View b, size_t pos, size_t n) {
    need(pos <= b.size() && n <= b.size() - pos, "class offset outside record");
    return b.subspan(pos, n);
}
S string_at(View b, size_t p) {
    need(number(b, p, 1) == 0, "unsupported repository string type");
    auto rest = b.subspan(p + 1);
    auto end = std::find(rest.begin(), rest.end(), 0);
    need(end != rest.end() && end - rest.begin() <= 4096 &&
             std::all_of(rest.begin(), end, [](auto c) { return c >= 32 && c < 127; }),
         "invalid repository string");
    return {rest.begin(), end};
}
Qualifiers decode_quals(View q, View data, const std::set<S> &to_subclass) {
    need(q.size() >= 4 && number(q, 0) == q.size(), "qualifier table length differs");
    Qualifiers out;
    for (size_t pos = 4; pos < q.size();) {
        auto ref = number(q, pos), flavor = number(q, pos + 4, 1), kind = number(q, pos + 5);
        pos += 9;
        S key;
        if (ref == 0x80000007)
            key = "dynamic";
        else if (ref == 0x8000000a)
            key = "type";
        else {
            need(!(ref >> 31), "unsupported built-in qualifier");
            key = lower(string_at(data, ref));
        }
        need(flavor == (key == "dynamic"            ? 1U
                        : key == "type"             ? 3U
                        : to_subclass.contains(key) ? 2U
                                                    : 0U),
             "unexpected compiled qualifier flags");
        Value value;
        if (kind == 11) {
            uint32_t v = number(q, pos, 2);
            need(v == 0 || v == 65535, "invalid CIM boolean");
            value = v != 0;
            pos += 2;
        } else {
            auto v = number(q, pos);
            pos += 4;
            if (kind == 8)
                value = string_at(data, v);
            else if (kind == 3)
                value = v;
            else if (kind == 0x2008) {
                auto count = number(data, v);
                need(count <= 256, "too many compiled strings");
                std::vector<S> values;
                for (uint32_t i = 0; i < count; i++)
                    values.push_back(string_at(data, number(data, size_t(v) + 4 + 4 * i)));
                value = std::move(values);
            } else
                need(false, "unsupported compiled qualifier type");
        }
        need(out.size() < 64 && out.emplace(key, std::move(value)).second,
             "duplicate compiled qualifier");
    }
    return out;
}
void verify_definition(View raw, const Definition &d) {
    auto nch = number(raw, 0);
    need(nch == d.parent.size(), "wrong compiled superclass length");
    for (size_t i = 0; i < nch; i++)
        need(number(raw, 4 + 2 * i, 2) == uint8_t(d.parent[i]), "wrong compiled superclass");
    size_t p = 4 + 2 * nch + 8, body = p + number(raw, p);
    need(body <= raw.size() && raw.size() - body == 12, "unsupported class or method extent");
    need(number(raw, body) == 12 && number(raw, body + 4, 2) == 0 && number(raw, body + 8) == 0x80000000,
         "unexpected compiled methods");
    need(number(raw, p + 4, 1) == 0, "unsupported class flags");
    auto name = number(raw, p + 5), defaults = number(raw, p + 9), super_len = number(raw, p + 13);
    need(super_len == (nch ? 10 + nch : 4), "unexpected duplicate superclass definition");
    if (nch)
        need(string_at(raw, p + 17) == d.parent && number(raw, p + super_len + 9) == nch + 2,
             "compiled superclass encodings differ");
    p += 13 + super_len;
    auto quals = sub(raw, p, number(raw, p));
    p += quals.size();
    auto n = number(raw, p);
    p += 4;
    need(n == d.properties.size(), "unexpected property count");
    auto refs = sub(raw, p, 8 * n);
    p += refs.size();
    need(defaults == ((n + 3) / 4 + 4 * n), "unsupported defaults layout");
    auto values = sub(raw, p, defaults);
    p += defaults;
    auto region = number(raw, p);
    p += 4;
    need((region >> 31) && body >= p && body - p == (region & 0x7fffffff),
         "unexpected class data extent");
    auto data = sub(raw, p, body - p);
    need(string_at(data, name) == d.name, "active record has a different class name");
    auto actual = decode_quals(quals, data, d.to_subclass), expected = d.qualifiers;
    if (d.parent.empty()) {
        // Shared EventTrace can be defined by multiple providers. A stock
        // image may omit the localized Description; never rewrite it here.
        if (!actual.contains("description"))
            expected.erase("description");
    }
    need(actual == expected, "compiled class qualifiers differ from signed MOF");
    std::set<S> props;
    std::set<uint32_t> ordinals;
    for (size_t i = 0; i < n; i++) {
        auto name_ref = number(refs, 8 * i), def = number(refs, 8 * i + 4);
        auto key = lower(string_at(data, name_ref));
        auto j = d.properties.find(key);
        need(j != d.properties.end() && props.insert(key).second && number(data, def) == 19,
             "compiled property is not the declared uint32");
        auto ord = number(data, def + 4, 2);
        need(ord < n && ordinals.insert(ord).second && number(data, def + 6) == 4 * ord &&
                 number(data, def + 10) == 1,
             "wrong property index, layout or level");
        need(((values[ord / 4] >> ((ord % 4) * 2)) & 3U) == 1,
             "property unexpectedly inherits or specifies a default");
        auto attrs = decode_quals(sub(data, def + 14, number(data, def + 14)), data, d.to_subclass);
        auto want = j->second;
        need(want.emplace("type", S("uint32")).second && attrs == want,
             "compiled property qualifiers differ from signed MOF");
    }
}
} // namespace
void verify_etw_mof(View source, const std::vector<WmiBytes> &maps, View index, View objects) {
    verify_etw_mof(source, maps, wmi_buffer_reader(index, objects));
}
void verify_etw_mof(View source, const std::vector<WmiBytes> &maps, const WmiPageReader &read) {
    auto schema = Parser(source).parse();
    std::vector<S> names;
    for (const auto &d : schema.classes)
        names.push_back(d.name);
    auto defs = read_wmi_classes(maps, read, schema.ns, names);
    for (const auto &d : schema.classes)
        verify_definition(defs.at(d.name), d);
}

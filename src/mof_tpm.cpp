#include "mof_tpm.hpp"
#include "windows_guid.hpp"
#include <algorithm>
#include <charconv>
#include <openssl/evp.h>
#include <map>
#include <set>
#include <stdexcept>
#include <string_view>

namespace {
using S = std::string;
using View = std::span<const uint8_t>;
constexpr std::string_view ns = "root\\cimv2\\security\\microsofttpm";
void need(bool ok, const char *message) {
    if (!ok)
        throw std::runtime_error(S("retained TPM MOF: ") + message);
}
S fold(S s) {
    for (char &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
    return s;
}
uint32_t number(View b, size_t p, unsigned n = 4) {
    need(p <= b.size() && n <= 4 && n <= b.size() - p, "truncated repository field");
    uint32_t v = 0;
    for (unsigned i = 0; i < n; i++)
        v |= uint32_t(b[p + i]) << (8 * i);
    return v;
}
View sub(View b, size_t p, size_t n) {
    need(p <= b.size() && n <= b.size() - p, "repository field out of range");
    return b.subspan(p, n);
}
S string_at(View b, size_t pos) {
    need(number(b, pos, 1) == 0, "unexpected repository string encoding");
    auto s = b.subspan(pos + 1);
    auto e = std::find(s.begin(), s.end(), 0);
    need(e != s.end() && e - s.begin() <= 4096 &&
             std::all_of(s.begin(), e, [](uint8_t c) { return c >= 32 && c < 127; }),
         "invalid repository string");
    return S(s.begin(), e);
}
struct Param {
    uint32_t type{};
    bool optional{};
    int id{-1};
    uint32_t ordinal{}, offset{};
    unsigned direction{};
};
using Fields = std::map<S, Param>;
struct Method {
    Fields in, out;
};
struct Class {
    S name, parent;
    Fields props;
    std::map<S, Method> methods;
};
struct Source {
    std::map<S, Class> classes;
    S clsid, provider;
    std::map<S, std::map<S, S>> instances;
};
class Lexer {
    enum Kind { word, quoted, punct, eof };
    struct Token {
        Kind kind;
        S value;
    };
    S data;
    size_t pos = 0;
    Token t{eof, {}};
    static bool idchar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
    }
    void advance() {
        for (;;) {
            while (pos < data.size() && std::string_view(" \t\n\r").find(data[pos]) != S::npos)
                ++pos;
            if (data.compare(pos, 2, "//") != 0)
                break;
            pos = data.find_first_of("\r\n", pos + 2);
            if (pos == S::npos)
                pos = data.size();
        }
        if (pos == data.size()) {
            t = {eof, {}};
            return;
        }
        char c = data[pos++];
        if (idchar(c)) {
            auto start = pos - 1;
            while (pos < data.size() && idchar(data[pos]))
                ++pos;
            need(pos - start <= 255, "oversized identifier");
            t = {word, fold(data.substr(start, pos - start))};
            return;
        }
        if (c == '"') {
            S v;
            while (pos < data.size() && data[pos] != '"') {
                c = data[pos++];
                need(c >= 32, "newline in string");
                if (c == '\\') {
                    need(pos < data.size() && (data[pos] == '\\' || data[pos] == '"'),
                         "unsupported string escape");
                    c = data[pos++];
                }
                v += c;
                need(v.size() <= 8192, "oversized string");
            }
            need(pos < data.size(), "unterminated string");
            ++pos;
            t = {quoted, std::move(v)};
            return;
        }
        need(std::string_view("#:[],();={$}").find(c) != S::npos, "unexpected token");
        t = {punct, S(1, c)};
    }
    bool pop(std::string_view x) {
        if (t.kind == quoted || t.value != x)
            return false;
        advance();
        return true;
    }
    void take(const char *x) {
        need(pop(x), "unexpected declaration token");
    }
    S ident() {
        need(t.kind == word, "missing identifier");
        auto s = t.value;
        advance();
        return s;
    }
    S literal() {
        need(t.kind == word || t.kind == quoted, "missing literal");
        auto s = t.value;
        advance();
        return s;
    }
    struct Q {
        S arg;
        std::set<S> flavors;
    };
    using Qual = std::map<S, Q>;
    Qual qualifiers() {
        Qual res;
        if (!pop("["))
            return res;
        do {
            auto name = ident();
            Q q;
            if (pop("(")) {
                q.arg = literal();
                take(")");
            }
            if (pop(":"))
                while (t.kind == word) {
                    auto f = ident();
                    need((f == "amended" || f == "disableoverride" || f == "toinstance" ||
                          f == "tosubclass") &&
                             q.flavors.insert(f).second,
                         "invalid qualifier flavor");
                }
            need(res.size() < 64 && res.emplace(name, std::move(q)).second, "duplicate qualifier");
        } while (pop(","));
        take("]");
        return res;
    }
    static uint32_t type(const S &n) {
        if (n == "uint32")
            return 19;
        if (n == "uint8")
            return 17;
        if (n == "boolean")
            return 11;
        if (n == "string")
            return 8;
        throw std::runtime_error("retained TPM MOF: unsupported CIM type " + n);
    }
    static void add(Fields &fields, const S &key, Param v) {
        need(fields.size() < 128 && fields.emplace(key, v).second, "duplicate declared field");
    }

  public:
    explicit Lexer(View b) {
        need(b.size() >= 2 && b.size() <= 1U << 20 && b.size() % 2 == 0 && b[0] == 0xff && b[1] == 0xfe,
             "expected UTF-16LE TPM source");
        data.reserve(b.size() / 2);
        for (size_t i = 2; i < b.size(); i += 2) {
            need(b[i] && b[i] < 128 && !b[i + 1], "unsupported source character");
            data += char(b[i]);
        }
        advance();
    }
    Source parse() {
        Source s;
        S space, alias;
        bool recover = false;
        std::set<S> registrations;
        while (t.kind != eof) {
            if (pop("#")) {
                take("pragma");
                if (pop("autorecover")) {
                    need(!recover && space.empty(), "duplicate autorecover");
                    recover = true;
                    continue;
                }
                take("namespace");
                take("(");
                need(t.kind == quoted, "namespace string expected");
                space = fold(literal());
                take(")");
                need(space.starts_with("\\\\.\\"), "nonlocal WMI namespace");
                space.erase(0, 4);
                need(space == "root\\cimv2" || space == "root\\cimv2\\security" || space == ns,
                     "unexpected namespace");
                continue;
            }
            auto q = qualifiers();
            if (pop("class")) {
                Class c;
                c.name = ident();
                need(space == ns && (c.name == "win32_tpm" || c.name == "win32_providerex"),
                     "unexpected class");
                if (pop(":"))
                    c.parent = ident();
                if (c.name == "win32_tpm")
                    need(c.parent.empty() && q.contains("singleton") && q.contains("dynamic") &&
                             q.contains("provider") && fold(q.at("provider").arg) == fold(s.provider),
                         "TPM class provider mismatch");
                else
                    need(c.parent == "__win32provider", "unexpected provider superclass");
                take("{");
                while (!pop("}")) {
                    auto attrs = qualifiers();
                    if (c.name == "win32_tpm") {
                        const std::set<S> propagated{"toinstance", "tosubclass"};
                        need(attrs.size() == 2 && attrs.contains("description") &&
                                 attrs.at("description").arg.empty() &&
                                 attrs.at("description").flavors == propagated &&
                                 attrs.contains("implemented") && attrs.at("implemented").arg.empty() &&
                                 attrs.at("implemented").flavors == propagated,
                             "unsupported TPM member qualifiers");
                    }
                    auto ty = type(ident());
                    auto member = ident();
                    if (!pop("(")) {
                        if (pop("="))
                            (void)literal();
                        take(";");
                        add(c.props, member, {ty});
                        continue;
                    }
                    need(c.name == "win32_tpm" && attrs.contains("implemented"), "unimplemented method");
                    Method method;
                    int index = 0;
                    if (!pop(")")) {
                        do {
                            auto flags = qualifiers();
                            bool input = flags.contains("in"), output = flags.contains("out");
                            need(input != output &&
                                     flags.size() == (flags.contains("optional") ? 2u : 1u),
                                 "invalid parameter direction");
                            auto pt = type(ident());
                            auto pname = ident();
                            if (pop("[")) {
                                take("]");
                                pt |= 0x2000;
                            }
                            add(input ? method.in : method.out, pname,
                                {pt, flags.contains("optional"), index++});
                        } while (pop(","));
                        take(")");
                    }
                    take(";");
                    add(method.out, "returnvalue", {ty});
                    need(c.methods.size() < 256 && c.methods.emplace(member, std::move(method)).second,
                         "duplicate method");
                }
                take(";");
                need(s.classes.emplace(c.name, std::move(c)).second, "duplicate class");
                continue;
            }
            take("instance");
            take("of");
            auto cl = ident();
            S this_alias;
            if (pop("as")) {
                take("$");
                this_alias = ident();
            }
            take("{");
            std::map<S, S> values;
            while (!pop("}")) {
                auto key = ident();
                take("=");
                bool ref = pop("$");
                auto v = literal();
                take(";");
                need(values.size() < 128 && values.emplace(key, (ref ? "$" : "") + v).second,
                     "duplicate instance field");
            }
            take(";");
            if (cl == "__namespace") {
                need(values.size() == 1 && values.contains("name") && this_alias.empty(),
                     "invalid namespace instance");
                auto child = fold(values.at("name"));
                need((space == "root\\cimv2" && child == "security") ||
                         (space == "root\\cimv2\\security" && child == "microsofttpm" &&
                          q.contains("namespacesecuritysddl")),
                     "invalid namespace link");
                cl += ":" + child;
            } else {
                need(space == ns, "instance outside TPM namespace");
                if (cl == "__systemsecurity")
                    need(values.empty() && q.contains("requiresencryption") &&
                             fold(q.at("requiresencryption").arg) == "true",
                         "missing encrypted namespace requirement");
                else if (cl == "win32_providerex") {
                    need(!this_alias.empty() && values.contains("name") && values.contains("clsid"),
                         "missing provider identity");
                    alias = this_alias;
                    s.provider = values.at("name");
                    s.clsid = values.at("clsid");
                    std::array<uint8_t, 16> guid;
                    need(fold(s.provider) == "win32_tpmprovider" && parse_windows_guid(s.clsid, guid),
                         "invalid TPM provider identity");
                } else {
                    need((cl == "__instanceproviderregistration" ||
                          cl == "__methodproviderregistration") &&
                             !alias.empty() && values["provider"] == "$" + alias,
                         "invalid provider binding");
                }
            }
            need(registrations.insert(cl).second && s.instances.emplace(cl, std::move(values)).second,
                 "duplicate registration");
        }
        need(recover && s.classes.size() == 2 &&
                 registrations == std::set<S>{"__namespace:security", "__namespace:microsofttpm",
                                              "__systemsecurity", "win32_providerex",
                                              "__instanceproviderregistration",
                                              "__methodproviderregistration"},
             "incomplete TPM provider definition");
        return s;
    }
};
struct Part {
    S name;
    Fields props;
    size_t end{};
    uint32_t defaults{};
};
Part class_part(View b, size_t p) {
    Part v;
    auto len = number(b, p);
    auto body = sub(b, p, len);
    v.end = p + len;
    need(number(body, 4, 1) == 0, "unrecognized WMI class flags");
    auto nam = number(body, 5), defaults = number(body, 9);
    v.defaults = defaults;
    size_t q = 13 + size_t(number(body, 13));
    auto qual = number(body, q);
    need(qual >= 4, "invalid class qualifiers");
    q += qual;
    size_t count = number(body, q);
    q += 4;
    need(count <= 256, "excessive class fields");
    auto refs = sub(body, q, count * 8);
    q += count * 8;
    q += defaults;
    auto size = number(body, q);
    need(size >> 31, "invalid class data region");
    auto heap = sub(body, q + 4, size & 0x7fffffff);
    v.name = fold(string_at(heap, nam));
    std::set<uint32_t> orders;
    for (size_t i = 0; i < count; i++) {
        auto ref = number(refs, i * 8);
        auto field = ref == 0x80000006 ? S("provider") : fold(string_at(heap, ref));
        auto pos = number(refs, i * 8 + 4);
        auto ty = number(heap, pos);
        auto order = number(heap, pos + 4, 2);
        need(orders.insert(order).second, "duplicate property ordinal");
        auto quals = sub(heap, size_t(pos) + 14, number(heap, size_t(pos) + 14));
        Param param{ty & ~0x4000u};
        param.ordinal = order;
        param.offset = number(heap, pos + 6);
        std::set<S> names;
        for (size_t j = 4; j < quals.size();) {
            auto key = number(quals, j);
            auto flavor = number(quals, j + 4, 1), qt = number(quals, j + 5);
            j += 9;
            S name = key == 0x8000000a   ? "type"
                     : key >= 0x80000000 ? "builtin:" + std::to_string(key)
                                         : fold(string_at(heap, key));
            need(names.insert(name).second, "duplicate property qualifier");
            auto val = number(quals, j, qt == 11 ? 2 : 4);
            if (name == "in" || name == "out") {
                need(flavor == 0 && qt == 11 && val == 65535 && !param.direction,
                     "invalid parameter direction qualifier");
                param.direction = (name == "in" ? 1 : 2);
            }
            if (name == "id") {
                need(flavor == 17 && qt == 3 && val <= 127, "invalid parameter ID");
                param.id = int(val);
            }
            if (name == "optional") {
                need(flavor == 0 && qt == 11 && val == 65535, "invalid optional parameter");
                param.optional = true;
            }
            j += qt == 11 ? 2 : 4;
        }
        need(v.props.emplace(field, param).second, "duplicate compiled field");
    }
    return v;
}
void fields_match(const Fields &actual, const Fields &expected, bool parameters) {
    need(actual.size() == expected.size(), "compiled property or parameter count differs");
    for (const auto &[key, want] : expected) {
        auto i = actual.find(key);
        need(i != actual.end() && i->second.type == want.type,
             "compiled property or parameter type differs");
        if (parameters)
            need(i->second.id == want.id && i->second.optional == want.optional,
                 "compiled parameter qualifiers differ");
    }
}
void signature(View heap, uint32_t at, const Fields &expected, unsigned direction) {
    auto n = number(heap, at);
    if (!n) {
        need(expected.empty(), "missing parameter block");
        return;
    }
    auto b = sub(heap, size_t(at) + 4, n);
    need(number(b, 0, 1) == 5, "invalid WBEM parameter object");
    size_t p = 1;
    auto server = string_at(b, p);
    p += server.size() + 2;
    auto space = string_at(b, p);
    p += space.size() + 2;
    need(!server.empty() && fold(space) == ns, "incorrect method namespace");
    auto base_size = number(b, p);
    need(base_size >= 17, "invalid parameter base class");
    p += base_size;
    auto base_methods = number(b, p);
    need(base_methods == 12 && !number(b, p + 4, 2), "unexpected parameter base methods");
    p += base_methods;
    auto part = class_part(b, p);
    need(part.name == "__parameters" && b.size() - part.end == 12 && number(b, part.end) == 12 &&
             !number(b, part.end + 4, 2),
         "invalid compiled parameter class");
    fields_match(part.props, expected, true);
    for (const auto &[name, prop] : part.props)
        need(prop.direction == direction, "compiled parameter direction differs");
}
void class_matches(View b, const Class &c) {
    auto len = number(b, 0);
    need(len == c.parent.size(), "incorrect parent class");
    S parent;
    for (unsigned i = 0; i < len; i++) {
        auto ch = number(b, 4 + 2 * i, 2);
        need(ch < 128, "unexpected superclass encoding");
        parent += char(ch);
    }
    need(fold(parent) == c.parent, "compiled superclass differs");
    auto part = class_part(b, 12 + 2 * len);
    need(part.name == c.name, "compiled class name differs");
    fields_match(part.props, c.props, false);
    auto m = b.subspan(part.end);
    auto count = number(m, 4);
    need(number(m, 0) == m.size() && count == c.methods.size(), "compiled method count differs");
    size_t pos = 8 + size_t(count) * 24;
    auto extent = number(m, pos);
    need((extent >> 31) && (extent & 0x7fffffff) == m.size() - pos - 4, "invalid method heap");
    auto heap = m.subspan(pos + 4);
    std::set<S> seen;
    for (uint32_t i = 0; i < count; i++) {
        size_t p = 8 + 24 * i;
        auto name = fold(string_at(heap, number(m, p)));
        auto it = c.methods.find(name);
        need(it != c.methods.end() && seen.insert(name).second && !number(m, p + 4, 1) &&
                 !number(m, p + 8),
             "unexpected registered method");
        auto qo = number(m, p + 12);
        auto q = sub(heap, qo, number(heap, qo));
        std::set<S> mk;
        for (size_t j = 4; j < q.size();) {
            auto key = fold(string_at(heap, number(q, j)));
            auto flavor = number(q, j + 4, 1), kind = number(q, j + 5);
            j += 9;
            need(flavor == 3 && mk.insert(key).second, "invalid compiled method qualifier");
            if (key == "description") {
                need(kind == 8 && string_at(heap, number(q, j)).empty(), "method description differs");
                j += 4;
            } else {
                need(key == "implemented" && kind == 11 && number(q, j, 2) == 65535,
                     "method is not implemented");
                j += 2;
            }
        }
        need(mk.size() == 2, "missing compiled TPM method qualifier");
        signature(heap, number(m, p + 16), it->second.in, 1);
        signature(heap, number(m, p + 20), it->second.out, 2);
    }
}

struct Layout {
    Fields props;
    uint32_t defaults{};
};
Layout layout_for(const S &name, const std::vector<WmiBytes> &maps, const WmiPageReader &read,
                  std::map<S, Layout> &cache, std::set<S> &chain) {
    auto low = fold(name);
    if (auto it = cache.find(low); it != cache.end())
        return it->second;
    need(chain.size() < 12 && chain.insert(low).second, "cyclic WMI class hierarchy");
    const bool system = name.starts_with("__");
    auto cl = read_wmi_classes(maps, read, system ? "__SystemClass" : S(ns), {name});
    const auto &b = cl.at(name);
    auto chars = number(b, 0);
    need(chars <= 128, "invalid parent name");
    S parent;
    for (unsigned i = 0; i < chars; ++i) {
        auto c = number(b, 4 + 2 * i, 2);
        need(c >= 32 && c < 127, "invalid parent character");
        parent += char(c);
    }
    auto p = class_part(b, 12 + 2 * chars);
    need(p.name == low, "wrong class layout");
    Layout layout;
    if (!parent.empty())
        layout = layout_for(parent, maps, read, cache, chain);
    for (auto &[k, v] : p.props) {
        if (auto it = layout.props.find(k); it != layout.props.end())
            need(v.type == it->second.type && v.ordinal == it->second.ordinal &&
                     v.offset == it->second.offset,
                 "invalid inherited property");
        layout.props[k] = v;
    }
    size_t end = 0;
    std::map<unsigned, Param> ordered;
    for (auto &[k, v] : layout.props)
        need(ordered.emplace(v.ordinal, v).second, "duplicate instance property ordinal");
    for (auto &[i, v] : ordered) {
        need(i < ordered.size() && v.offset == end, "invalid instance field layout");
        auto t = v.type;
        need(t == 8 || t == 102 || t == 101 || t == 3 || t == 19 || t == 11 || t == 2 || t == 18 ||
                 t == 17 || (t & 0x2000),
             "unknown system property width");
        end += (t == 11 || t == 2 || t == 18) ? 2 : t == 17 ? 1 : 4;
    }
    need(end + (ordered.size() + 3) / 4 == p.defaults, "inconsistent inherited defaults extent");
    layout.defaults = p.defaults;
    chain.erase(low);
    cache[low] = layout;
    return layout;
}
struct Instance {
    View flags, toc, heap, qualifiers;
};
Instance inspect_instance(View b, const S &class_name, const Layout &l) {
    // Win7+ instances start with the UTF-16 hex SHA256 of the UTF-16
    // uppercase class name, followed by two per-image FILETIME stamps.
    WmiBytes name;
    for (char c : class_name) {
        name.push_back(c >= 'a' && c <= 'z' ? c - 32 : c);
        name.push_back(0);
    }
    uint8_t hash[32];
    unsigned size = 0;
    need(EVP_Digest(name.data(), name.size(), hash, &size, EVP_sha256(), nullptr) && size == 32,
         "class hash");
    constexpr char hex[] = "0123456789ABCDEF";
    for (unsigned i = 0; i < 32; ++i)
        need(number(b, 4 * i, 2) == uint8_t(hex[hash[i] >> 4]) &&
                 number(b, 4 * i + 2, 2) == uint8_t(hex[hash[i] & 15]),
             "instance belongs to another class");
    need(number(b, 144) == b.size() - 144 && number(b, 152, 1) == 0, "invalid instance extent");
    size_t p = 153;
    Instance instance;
    size_t n = (l.props.size() + 3) / 4;
    instance.flags = sub(b, p, n);
    instance.toc = sub(b, p + n, l.defaults - n);
    p += l.defaults;
    auto q = number(b, p);
    need(q >= 4, "invalid instance qualifiers");
    instance.qualifiers = sub(b, p, q);
    p += q;
    need(number(b, p++, 1) == 1, "dynamic instance property list not supported");
    auto extent = number(b, p);
    p += 4;
    need((extent >> 31) && (extent & 0x7fffffff) == b.size() - p, "invalid instance heap");
    instance.heap = b.subspan(p);
    need(fold(string_at(instance.heap, number(b, 148))) == fold(class_name),
         "wrong instance class name");
    return instance;
}
unsigned state_of(const Instance &i, const Param &p) {
    return (number(i.flags, p.ordinal / 4, 1) >> (2 * (p.ordinal % 4))) & 3;
}
S string_field(const Instance &i, const Layout &l, const S &name) {
    auto f = l.props.find(name);
    need(f != l.props.end() && (f->second.type == 8 || f->second.type == 102) &&
             state_of(i, f->second) == 0,
         "missing explicit string field");
    return string_at(i.heap, number(i.toc, f->second.offset));
}
void instance_matches(const Source &source, const S &name, const Layout &layout, View b) {
    auto i = inspect_instance(b, name, layout);
    auto cl = fold(name);
    const auto &assigned = source.instances.at(cl);
    if (cl == "__systemsecurity") {
        auto q = i.qualifiers;
        need(q.size() == 15 && fold(string_at(i.heap, number(q, 4))) == "requiresencryption" &&
                 !number(q, 8, 1) && number(q, 9) == 11 && number(q, 13, 2) == 65535,
             "TPM namespace does not require encryption");
    } else
        need(i.qualifiers.size() == 4, "unexpected registered instance qualifier");
    for (auto &[n, v] : assigned) {
        auto f = layout.props.find(n);
        need(f != layout.props.end(), "source instance field absent from class");
        auto &p = f->second;
        auto state = state_of(i, p);
        if (v == "null") {
            need(state == 1, "unexpected non-null instance field");
            continue;
        }
        need(state == 0, "missing assigned instance value");
        if (p.type == 8)
            need(string_field(i, layout, n) == v, "provider instance text differs");
        else if (p.type == 102) {
            need(v == "$win32_tpmprovider" &&
                     fold(string_field(i, layout, n)) ==
                         "\\\\.\\" + S(ns) + ":win32_providerex.name=\"" + fold(source.provider) + "\"",
                 "registered provider object path differs");
        } else if (p.type == 11) {
            auto truth = fold(v);
            need((truth == "true" || truth == "false") &&
                     number(i.toc, p.offset, 2) == (truth == "true" ? 65535u : 0u),
                 "registered provider capability differs");
        } else if (p.type == 3 || p.type == 19) {
            uint32_t val = 0;
            auto [e, err] = std::from_chars(v.data(), v.data() + v.size(), val);
            need(err == std::errc{} && e == v.data() + v.size() && number(i.toc, p.offset) == val,
                 "registered provider integer differs");
        } else
            need(false, "unsupported explicit instance type");
    }
}
void bindings_match(const Source &s, const std::vector<WmiBytes> &maps, const WmiPageReader &read) {
    std::map<S, Layout> layouts;
    std::set<S> chain;
    auto nl = layout_for("__Namespace", maps, read, layouts, chain);
    for (auto &[space, child] :
         std::map<S, S>{{"root\\cimv2", "security"}, {"root\\cimv2\\security", "microsofttpm"}}) {
        auto children = read_wmi_instances(maps, read, space, "__Namespace");
        unsigned hits = 0;
        for (auto &[id, b] : children) {
            auto v = inspect_instance(b, "__Namespace", nl);
            if (fold(string_field(v, nl, "name")) == child)
                ++hits;
        }
        need(hits == 1, "missing or ambiguous TPM namespace registration");
    }
    for (S name : {"Win32_ProviderEx", "__InstanceProviderRegistration", "__MethodProviderRegistration",
                   "__SystemSecurity"}) {
        auto l = layout_for(name, maps, read, layouts, chain);
        auto entries = read_wmi_instances(maps, read, S(ns), name);
        need(entries.size() == 1, "missing or ambiguous TPM provider instance");
        instance_matches(s, name, l, entries.begin()->second);
    }
}
} // namespace
std::string verify_tpm_provider(std::span<const uint8_t> source, const std::vector<WmiBytes> &maps,
                                const WmiPageReader &pages) {
    auto definition = Lexer(source).parse();
    auto classes = read_wmi_classes(maps, pages, S(ns), {"Win32_Tpm", "Win32_ProviderEx"});
    for (const auto &[name, bytes] : classes)
        class_matches(bytes, definition.classes.at(fold(name)));
    bindings_match(definition, maps, pages);
    return definition.clsid;
}

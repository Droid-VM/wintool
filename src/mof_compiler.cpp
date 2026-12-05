#include "mof_compiler.hpp"
#include <algorithm>
#include <chrono>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>

namespace wmi {
namespace {
using S = std::string;
void need(bool ok, const S &what) {
    if (!ok)
        throw std::runtime_error("MOF compiler: " + what);
}
bool is_space(char16_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == 0xfeff; }
bool is_alpha(char16_t c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
bool is_digit(char16_t c) { return c >= '0' && c <= '9'; }
bool is_hex(char16_t c) { return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
int hex_value(char16_t c) { return is_digit(c) ? c - '0' : (c | 0x20) - 'a' + 10; }

// -- tokens -------------------------------------------------------------------------------------
struct Token {
    enum Kind { pragma, string, character, number, alias, ident, punct } kind;
    U16 text;
};
U16 unescape(const U16 &s) { // s includes its quotes
    U16 out;
    for (size_t i = 1; i + 1 < s.size(); i++) {
        char16_t c = s[i];
        if (c == '\\') {
            need(i + 2 < s.size(), "dangling escape");
            c = s[++i];
            switch (c) {
            case 'n': c = '\n'; break;
            case 't': c = '\t'; break;
            case 'r': c = '\r'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case '0': c = 0; break;
            case 'x':
            case 'X': {
                unsigned v = 0, n = 0;
                while (n < 4 && i + 1 < s.size() - 1 && is_hex(s[i + 1]))
                    v = v * 16 + hex_value(s[++i]), n++;
                need(n > 0, "empty hex escape");
                c = char16_t(v);
                break;
            }
            default: break; // \" \\ \' and others stand for themselves
            }
        }
        out += c;
    }
    return out;
}
std::vector<Token> tokenize(const U16 &t) {
    std::vector<Token> out;
    size_t p = 0;
    while (p < t.size()) {
        char16_t c = t[p];
        if (is_space(c)) {
            p++;
            continue;
        }
        if (c == '/' && p + 1 < t.size() && t[p + 1] == '/') {
            while (p < t.size() && t[p] != '\n')
                p++;
            continue;
        }
        if (c == '/' && p + 1 < t.size() && t[p + 1] == '*') {
            auto e = t.find(u"*/", p + 2);
            need(e != U16::npos, "unterminated comment");
            p = e + 2;
            continue;
        }
        size_t s = p;
        if (c == '#') {
            p++;
            while (p < t.size() && is_space(t[p]))
                p++;
            size_t d = p;
            while (p < t.size() && is_alpha(t[p]))
                p++;
            need(folded(t.substr(d, p - d)) == u"pragma", "unknown directive");
            while (p < t.size() && is_space(t[p]))
                p++;
            size_t w = p;
            while (p < t.size() && (is_alpha(t[p]) || is_digit(t[p])))
                p++;
            need(p > w, "pragma without a name");
            out.push_back({Token::pragma, folded(t.substr(w, p - w))});
            continue;
        }
        if (c == '"' || c == '\'') {
            p++;
            while (p < t.size() && t[p] != c) {
                if (t[p] == '\\')
                    p++;
                p++;
            }
            need(p < t.size(), "unterminated string");
            p++;
            out.push_back({c == '"' ? Token::string : Token::character, t.substr(s, p - s)});
            continue;
        }
        bool sign = (c == '-' || c == '+') && p + 1 < t.size() && is_digit(t[p + 1]);
        if (is_digit(c) || sign) {
            p += sign ? 1 : 0;
            if (t[p] == '0' && p + 1 < t.size() && (t[p + 1] | 0x20) == 'x') {
                p += 2;
                while (p < t.size() && is_hex(t[p]))
                    p++;
            } else {
                while (p < t.size() && is_digit(t[p]))
                    p++;
                if (p < t.size() && t[p] == '.') {
                    p++;
                    while (p < t.size() && is_digit(t[p]))
                        p++;
                    if (p < t.size() && (t[p] | 0x20) == 'e') {
                        p++;
                        if (p < t.size() && (t[p] == '-' || t[p] == '+'))
                            p++;
                        while (p < t.size() && is_digit(t[p]))
                            p++;
                    }
                }
            }
            out.push_back({Token::number, t.substr(s, p - s)});
            continue;
        }
        if (c == '$' || is_alpha(c)) {
            p++;
            while (p < t.size() && (is_alpha(t[p]) || is_digit(t[p])))
                p++;
            out.push_back({c == '$' ? Token::alias : Token::ident, t.substr(s, p - s)});
            continue;
        }
        need(U16(u"{}[]();:,=").find(c) != U16::npos, "unexpected character in MOF source");
        out.push_back({Token::punct, U16(1, c)});
        p++;
    }
    return out;
}

// -- parser -------------------------------------------------------------------------------------
class Parser {
    std::vector<Token> t;
    size_t i = 0;
    U16 ns;
    // Default flavors from this file's qualifier declarations, by folded name.
    std::map<U16, std::vector<S>> declared_flavors;
    // mofcomp compiles into root\default until a namespace pragma says otherwise.
    U16 current_ns() const { return ns.empty() ? U16(u"root\\default") : ns; }
    inline static const std::set<S> flavor_names{"amended",     "tosubclass",   "toinstance",
                                                 "disableoverride", "enableoverride", "restricted",
                                                 "translatable", "notoinstance", "notosubclass"};
    const Token &peek() const {
        need(i < t.size(), "unexpected end of MOF source");
        return t[i];
    }
    bool at(std::u16string_view v) const { return i < t.size() && folded(t[i].text) == folded(U16(v)); }
    const Token &take() {
        need(i < t.size(), "unexpected end of MOF source");
        return t[i++];
    }
    void take(std::u16string_view v) {
        need(at(v), "expected '" + narrow(U16(v)) + "'");
        i++;
    }
    U16 identifier() {
        auto &k = take();
        need(k.kind == Token::ident, "identifier expected");
        return k.text;
    }
    Value literal() {
        auto &k = take();
        Value v;
        switch (k.kind) {
        case Token::string:
            v.kind = Value::text;
            v.s = unescape(k.text);
            while (i < t.size() && t[i].kind == Token::string) // adjacent strings concatenate
                v.s += unescape(take().text);
            return v;
        case Token::character:
            v.kind = Value::text;
            v.s = unescape(k.text);
            return v;
        case Token::number: {
            auto s = narrow(k.text);
            if (s.find_first_of("xX") != S::npos) {
                bool neg = s[0] == '-';
                auto digits = s.substr(s.find_first_of("xX") + 1);
                need(!digits.empty() && digits.size() <= 16, "hex literal");
                uint64_t n = std::stoull(digits, nullptr, 16);
                v.kind = Value::integer;
                v.i = neg ? -int64_t(n) : int64_t(n);
            } else if (s.find('.') != S::npos) {
                v.kind = Value::real;
                v.d = std::stod(s);
            } else {
                need(s.size() <= 20, "integer literal");
                v.kind = Value::integer;
                v.i = s[0] == '-' ? std::stoll(s) : int64_t(std::stoull(s));
            }
            return v;
        }
        case Token::ident: {
            auto w = folded(k.text);
            if (w == u"true" || w == u"false") {
                v.kind = Value::boolean;
                v.b = w == u"true";
                return v;
            }
            need(w == u"null", "unexpected identifier as a value");
            return v;
        }
        case Token::punct:
            need(k.text == u"{", "unexpected punctuation as a value");
            v.kind = Value::list;
            while (!at(u"}")) {
                v.items.push_back(literal());
                need(v.items.size() <= 65536, "oversized array literal");
                if (at(u","))
                    take(u",");
            }
            take(u"}");
            return v;
        case Token::alias:
            v.kind = Value::alias;
            v.s = k.text;
            return v;
        default: need(false, "unexpected token as a value");
        }
        return v;
    }
    std::vector<MofQualifier> qualifiers() {
        std::vector<MofQualifier> out;
        if (!at(u"["))
            return out;
        take(u"[");
        for (;;) {
            MofQualifier q;
            q.name = take().text;
            q.value.kind = Value::boolean;
            q.value.b = true;
            if (at(u"(")) {
                take(u"(");
                q.value = literal();
                take(u")");
            } else if (at(u"{"))
                q.value = literal();
            if (at(u":")) {
                take(u":");
                static const std::vector<U16> known{u"amended",         u"tosubclass",     u"toinstance",
                                                    u"disableoverride", u"enableoverride", u"restricted",
                                                    u"translatable",    u"notoinstance",   u"notosubclass"};
                while (i < t.size() && t[i].kind == Token::ident &&
                       std::find(known.begin(), known.end(), folded(t[i].text)) != known.end())
                    q.flavors.push_back(narrow(folded(take().text)));
                need(!q.flavors.empty(), "qualifier flavor expected");
            }
            // The file's qualifier declaration supplies default flavors; explicit
            // ones add to them ("Description : amended" stays ToSubclass under
            // "Qualifier Description : ToSubClass Amended;"), and explicit
            // negations cancel the matching default.
            if (auto d = declared_flavors.find(folded(q.name)); d != declared_flavors.end()) {
                auto has = [&](const char *f) {
                    return std::find(q.flavors.begin(), q.flavors.end(), S(f)) != q.flavors.end();
                };
                for (const auto &f : d->second) {
                    const bool cancelled = (f == "tosubclass" && (has("restricted") || has("notosubclass"))) ||
                                           (f == "toinstance" && has("notoinstance")) ||
                                           (f == "disableoverride" && has("enableoverride"));
                    if (!cancelled && !has(f.c_str()))
                        q.flavors.push_back(f);
                }
            }
            out.push_back(std::move(q));
            need(out.size() <= 256, "too many qualifiers");
            if (at(u",")) {
                take(u",");
                continue;
            }
            take(u"]");
            return out;
        }
    }
    bool array_suffix() {
        if (!at(u"["))
            return false;
        take(u"[");
        if (!at(u"]"))
            take();
        take(u"]");
        return true;
    }
    MofFeature feature(std::vector<MofQualifier> quals) {
        MofFeature f;
        f.qualifiers = std::move(quals);
        f.type = identifier();
        if (at(u"ref")) {
            take(u"ref");
            f.ref = true;
        }
        f.name = identifier();
        if (at(u"(")) {
            f.method = true;
            take(u"(");
            while (!at(u")")) {
                MofFeature p;
                p.qualifiers = qualifiers();
                p.type = identifier();
                if (at(u"ref")) {
                    take(u"ref");
                    p.ref = true;
                }
                p.name = identifier();
                p.array = array_suffix();
                if (at(u"=")) {
                    take(u"=");
                    auto v = literal();
                    if (v.kind != Value::none)
                        p.initial = std::move(v);
                }
                f.params.push_back(std::move(p));
                need(f.params.size() <= 256, "too many parameters");
                if (at(u","))
                    take(u",");
            }
            take(u")");
            take(u";");
            return f;
        }
        f.array = array_suffix();
        if (at(u"=")) {
            take(u"=");
            auto v = literal();
            if (v.kind != Value::none)
                f.initial = std::move(v);
        }
        take(u";");
        return f;
    }

  public:
    explicit Parser(const U16 &text) : t(tokenize(text)) {}
    MofSource parse() {
        MofSource out;
        while (i < t.size()) {
            if (peek().kind == Token::pragma) {
                auto word = take().text;
                Value arg;
                std::vector<U16> rest; // the folded tokens after the first argument
                if (at(u"(")) {
                    take(u"(");
                    arg = literal();
                    while (!at(u")")) {
                        rest.push_back(folded(peek().text));
                        take();
                    }
                    take(u")");
                }
                if (word == u"namespace") {
                    need(arg.kind == Value::text, "namespace pragma needs a string");
                    auto f = folded(arg.s);
                    size_t at_root = U16::npos;
                    for (size_t p = f.find(u"root"); p != U16::npos; p = f.find(u"root", p + 1))
                        if ((p == 0 || f[p - 1] == '\\') && (p + 4 == f.size() || f[p + 4] == '\\')) {
                            at_root = p;
                            break;
                        }
                    if (at_root != U16::npos)
                        ns = arg.s.substr(at_root);
                    else {
                        // A relative namespace ("ms_804") nests in the current one.
                        auto rel = arg.s;
                        while (!rel.empty() && rel.front() == u'\\')
                            rel.erase(0, 1);
                        need(!rel.empty() && rel.find(u"..") == U16::npos, "unsupported relative namespace");
                        ns = current_ns() + u"\\" + rel;
                    }
                } else if (word == u"deleteinstance") {
                    need(arg.kind == Value::text && !arg.s.empty() &&
                             std::find(rest.begin(), rest.end(), U16(u"nofail")) != rest.end(),
                         "unsupported DeleteInstance pragma");
                    out.deleted_instances.emplace_back(current_ns(), arg.s);
                } else if (word == u"deleteclass") {
                    // DeleteClass(name, NOFAIL) removes a class if present (PolicMan.mfl,
                    // wmi-filter 8457). Only the no-op case is supported: the compiler
                    // requires the class to be absent.
                    need(arg.kind == Value::text && !arg.s.empty() &&
                             std::find(rest.begin(), rest.end(), U16(u"nofail")) != rest.end(),
                         "unsupported DeleteClass pragma");
                    out.deleted_classes.emplace_back(current_ns(), arg.s);
                } else
                    need(word == u"classflags" || word == u"autorecover" || word == u"locale",
                         "unsupported pragma " + narrow(word));
                continue;
            }
            auto quals = qualifiers();
            if (at(u"class")) {
                take(u"class");
                MofClass c;
                c.name = identifier();
                c.name_space = current_ns();
                c.qualifiers = std::move(quals);
                if (at(u":")) {
                    take(u":");
                    c.superclass = identifier();
                }
                if (at(u";")) { // forward declaration
                    take(u";");
                    continue;
                }
                take(u"{");
                while (!at(u"}")) {
                    c.features.push_back(feature(qualifiers()));
                    need(c.features.size() <= 4096, "too many class features");
                }
                take(u"}");
                take(u";");
                out.classes.push_back(std::move(c));
                continue;
            }
            if (at(u"instance")) {
                take(u"instance");
                take(u"of");
                MofInstance m;
                m.class_name = identifier();
                m.name_space = current_ns();
                m.qualifiers = std::move(quals);
                if (at(u"as")) {
                    take(u"as");
                    m.alias = take().text;
                }
                take(u"{");
                while (!at(u"}")) {
                    (void)qualifiers();
                    auto name = identifier();
                    if (at(u";")) { // "Name;" lists the property without a value (NULL)
                        take(u";");
                        m.properties.emplace_back(name, Value{});
                        continue;
                    }
                    take(u"=");
                    m.properties.emplace_back(name, literal());
                    take(u";");
                }
                take(u"}");
                take(u";");
                out.instances.push_back(std::move(m));
                continue;
            }
            if (at(u"qualifier")) {
                // A qualifier declaration stores no class data, but its flavors
                // ("Qualifier Description : ToSubClass Amended;", or the
                // Flavor(...) form) are the defaults of later uses in this file.
                take();
                auto name = folded(take().text);
                std::vector<S> flavors;
                while (!at(u";")) {
                    auto f = narrow(folded(take().text));
                    if (flavor_names.contains(f))
                        flavors.push_back(f);
                }
                take(u";");
                declared_flavors[name] = std::move(flavors);
                continue;
            }
            need(false, "unexpected '" + narrow(peek().text) + "'");
        }
        return out;
    }
};

// -- compiler model ------------------------------------------------------------------------------
const std::map<U16, uint32_t> cim_types{{u"sint16", 2},   {u"sint32", 3},   {u"real32", 4},   {u"real64", 5},
                                        {u"string", 8},   {u"boolean", 11}, {u"object", 13},  {u"sint8", 16},
                                        {u"uint8", 17},   {u"uint16", 18},  {u"uint32", 19},  {u"sint64", 20},
                                        {u"uint64", 21},  {u"datetime", 101}, {u"char16", 103}};
const std::map<S, uint8_t> flavor_bits{{"toinstance", flavor_to_instance},
                                       {"tosubclass", flavor_to_subclass},
                                       {"disableoverride", flavor_disable_override},
                                       {"amended", flavor_amended}};

struct MethodDef {
    U16 name;
    uint32_t origin = 0;
    std::vector<Qualifier> qualifiers;
    std::optional<std::vector<Property>> in, out;
    U16 server;
    uint32_t flags = 0; // as stored (0x20 on an amended class's inherited method)
    // The stored parameter objects: reused as they are while the parameters are
    // unchanged (their recorded namespace spelling and heap are not rebuilt).
    std::optional<EmbeddedObject> stored_in, stored_out;
};
struct Def {
    U16 name, superclass;
    std::vector<Qualifier> qualifiers;
    std::vector<Property> properties;
    std::optional<DefaultState> state;
    std::vector<MethodDef> methods;
    std::optional<ClassPart> stored; // to decode default values lazily
};

Qualifier qualifier(const MofQualifier &q) {
    Qualifier out;
    auto lower = folded(q.name);
    static const std::vector<U16> canonical{u"key", u"read", u"write", u"volatile", u"provider", u"dynamic"};
    out.name = std::find(canonical.begin(), canonical.end(), lower) != canonical.end() ? lower : q.name;
    // Implicit flavors: key and singleton are ToInstance|ToSubclass|DisableOverride
    // (43 of 43 base singletons), dynamic is ToInstance.
    out.flavor = lower == u"key" || lower == u"singleton" ? 0x13 : lower == u"dynamic" ? 0x01 : 0;
    for (const auto &f : q.flavors)
        if (auto it = flavor_bits.find(f); it != flavor_bits.end())
            out.flavor |= it->second;
    out.flavor &= uint8_t(~flavor_amended); // without -AMENDMENT, amended values are ordinary ones
    const auto &v = q.value;
    switch (v.kind) {
    case Value::boolean: out.type = 11; break;
    case Value::integer: out.type = 3; break;
    case Value::real: out.type = 5; break;
    case Value::text: out.type = 8; break;
    case Value::list: {
        auto all = [&](Value::Kind k) {
            return !v.items.empty() &&
                   std::all_of(v.items.begin(), v.items.end(), [&](const Value &x) { return x.kind == k; });
        };
        out.type = (all(Value::boolean) ? 11 : all(Value::integer) ? 3 : 8) | array_flag;
        if ((out.type & ~array_flag) == 8)
            for (const auto &x : v.items)
                need(x.kind == Value::text, "mixed qualifier array");
        break;
    }
    default: need(false, "NULL qualifier value");
    }
    if (out.type == 3)
        need(v.i >= INT32_MIN && v.i <= INT32_MAX, "qualifier integer out of range");
    out.value = v;
    return out;
}
U16 cimtype(const MofFeature &f) {
    auto t = folded(f.type);
    if (f.ref)
        return t == u"object" ? U16(u"ref") : u"ref:" + f.type;
    if (t == u"object") {
        for (const auto &q : f.qualifiers)
            if (folded(q.name) == u"embeddedinstance" && q.value.kind == Value::text)
                return u"object:" + q.value.s;
        return u"object";
    }
    if (cim_types.contains(t))
        return f.type; // mofcomp keeps the type keyword as spelled ("String", "STRING")
    return u"object:" + f.type;
}
uint32_t prop_type(const MofFeature &f) {
    uint32_t t = 102;
    if (!f.ref) {
        auto it = cim_types.find(folded(f.type));
        t = it == cim_types.end() ? 13 : it->second;
    }
    return t | (f.array ? array_flag : 0);
}
Value convert(const Value &v, uint32_t type) {
    auto base = type & ~(array_flag | override_flag);
    if (type & array_flag) {
        need(v.kind == Value::list, "array default expected");
        Value out;
        out.kind = Value::list;
        for (const auto &x : v.items)
            out.items.push_back(convert(x, base));
        return out;
    }
    Value out;
    switch (base) {
    case 11:
        need(v.kind == Value::boolean, "boolean default expected");
        return v;
    case 4:
    case 5:
        need(v.kind == Value::real || v.kind == Value::integer, "real default expected");
        out.kind = Value::real;
        out.d = v.kind == Value::real ? v.d : double(v.i);
        return out;
    case 8:
    case 101:
    case 102:
        need(v.kind == Value::text, "string default expected");
        return v;
    case 13: need(false, "embedded object defaults are not supported"); return out;
    }
    if (v.kind == Value::text) {
        // mofcomp converts a quoted number ("0", typical for uint64) to the integer type.
        auto s = narrow(v.s);
        bool negative = s.starts_with('-');
        std::string_view digits(s);
        if (negative)
            digits.remove_prefix(1);
        int base = 10;
        if (digits.starts_with("0x") || digits.starts_with("0X")) {
            digits.remove_prefix(2);
            base = 16;
        }
        uint64_t n = 0;
        auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), n, base);
        need(!digits.empty() && ec == std::errc{} && end == digits.data() + digits.size(),
             "integer default expected");
        out.kind = Value::integer;
        out.i = negative ? -int64_t(n) : int64_t(n);
        return out;
    }
    need(v.kind == Value::integer, "integer default expected");
    return v;
}
bool has_qualifier(const MofFeature &f, std::u16string_view name) {
    return std::any_of(f.qualifiers.begin(), f.qualifiers.end(),
                       [&](const auto &q) { return folded(q.name) == U16(name); });
}
void sort_by_name(std::vector<Property> &v) {
    std::stable_sort(v.begin(), v.end(), [](const auto &a, const auto &b) { return folded(a.name) < folded(b.name); });
}
void upsert(std::vector<Qualifier> &list, const Qualifier &q) {
    for (auto &x : list)
        if (same_name(x.name, q.name)) {
            x = q;
            return;
        }
    list.push_back(q);
}

class Compiler {
    Repository &repo;
    U16 ns;
    std::map<U16, Def> cache; // folded name -> overlay definition
    std::set<U16> preloaded;           // classes whose descendants are decoded
    std::map<U16, Slots> old_slots;    // layouts before this compilation changed them

  public:
    Compiler(Repository &r, U16 n) : repo(r), ns(std::move(n)) {}

    Def *find(const U16 &name) {
        auto key = folded(name);
        if (auto it = cache.find(key); it != cache.end())
            return &it->second;
        auto found = repo.class_definition(ns, name);
        // System classes (__ExtrinsicEvent, __Win32Provider, ...) are stored once,
        // in the __SystemClass namespace, and are visible in every namespace.
        if (!found && name.starts_with(u"__"))
            found = repo.class_definition(u"__SystemClass", name);
        if (!found)
            return nullptr;
        auto rec = decode_class(found->second);
        Def d;
        d.name = *rec.part.name;
        d.superclass = rec.superclass;
        d.qualifiers = rec.part.qualifiers;
        d.properties = rec.part.properties;
        for (auto &m : rec.methods) {
            MethodDef md{m.name, m.origin, m.qualifiers, std::nullopt, std::nullopt, {}, m.flags, m.in, m.out};
            for (auto [side, target] : {std::pair{&m.in, &md.in}, {&m.out, &md.out}})
                if (*side) {
                    need(!(*side)->parts.empty(), "parameter object without parts");
                    *target = (*side)->parts.back().first.properties;
                    md.server = (*side)->server;
                }
            d.methods.push_back(std::move(md));
        }
        d.stored = std::move(rec.part);
        return &cache.emplace(key, std::move(d)).first->second;
    }
    Def &record(const U16 &name) {
        auto *d = find(name);
        need(d != nullptr, "class not found: " + narrow(name) + " in " + narrow(ns));
        return *d;
    }
    std::vector<Def *> chain(U16 name) {
        std::vector<Def *> out;
        while (!name.empty()) {
            need(out.size() < 64, "class hierarchy too deep");
            auto &d = record(name);
            out.push_back(&d);
            name = d.superclass;
        }
        return out; // self first
    }
    Slots slots(const U16 &name) {
        Slots out;
        auto c = chain(name);
        for (auto it = c.rbegin(); it != c.rend(); ++it)
            for (const auto &p : (*it)->properties)
                out[p.index] = {p.type, p.offset};
        return out;
    }
    DefaultState &state(const U16 &name) {
        auto &d = record(name);
        if (!d.state) {
            need(d.stored.has_value(), "class without default values");
            d.state = decode_defaults(*d.stored, slots(name));
        }
        return *d.state;
    }
    void put(Def d) { cache[folded(d.name)] = std::move(d); }
    // Direct subclasses, by name (repository CR_<parent>/C_<child> keys).
    std::vector<U16> subclasses(const U16 &name) {
        std::vector<U16> out;
        const auto nsh = "NS_" + name_hash(ns);
        const auto cr = nsh + "/CR_" + name_hash(name) + "/C_";
        for (const auto &k : repo.keys(cr)) {
            const auto pre = nsh + "/CD_" + k.substr(cr.size()) + ".";
            auto cd = repo.keys(pre);
            need(cd.size() == 1, "subclass without one definition in " + narrow(ns));
            auto rec = decode_class(repo.record(cd[0].substr(pre.size())));
            need(same_name(rec.superclass, name), "subclass key names another parent");
            out.push_back(*rec.part.name);
        }
        return out;
    }
    // Every descendant, parents before children.
    std::vector<U16> descendants(const U16 &name) {
        std::vector<U16> out, level{name};
        while (!level.empty()) {
            std::vector<U16> next;
            for (const auto &n : level)
                for (auto &c : subclasses(n)) {
                    need(out.size() < 4096, "class hierarchy too large");
                    out.push_back(c);
                    next.push_back(std::move(c));
                }
            level = std::move(next);
        }
        return out;
    }
    // Before a class with subclasses is recompiled, decode its descendants and
    // keep their layouts: a changed parent invalidates how their stored defaults
    // decode (CIM_ManagedSystemElement MS_804 9278 gains five properties).
    void preload(const U16 &name) {
        if (preloaded.contains(folded(name)))
            return;
        old_slots.emplace(folded(name), slots(name));
        for (const auto &d : descendants(name)) {
            state(d);
            old_slots.emplace(folded(d), slots(d));
        }
        preloaded.insert(folded(name));
    }
    // Rebuild a stored subclass on its parent's new layout, as WMI does on a
    // class update: own slots move by the parent's growth, inherited defaults are
    // the parent's, and local qualifiers follow the new propagated order. The
    // MS_804 reference records of all 220 descendants match this shape.
    // The layout a class has once this compilation rewrote it (or its parent).
    void settled(const U16 &name) { old_slots[folded(name)] = slots(name); }
    Def rederive(const U16 &name) {
        Def d = record(name);
        need(d.state.has_value(), "subclass defaults were not preloaded: " + narrow(name));
        auto old_parent = old_slots.find(folded(d.superclass));
        need(old_parent != old_slots.end(), "subclass parent layout was not preloaded: " + narrow(name));
        auto extent = [](const Slots &s) {
            uint32_t index = 0, offset = 0;
            for (const auto &[i, v] : s) {
                index = std::max<uint32_t>(index, i + 1U);
                offset = std::max(offset, v.second + value_size(v.first & ~override_flag));
            }
            return std::pair{index, offset};
        };
        const auto [old_index, old_offset] = extent(old_parent->second);
        const auto [new_index, new_offset] = extent(slots(d.superclass));
        need(new_index >= old_index && new_offset >= old_offset, "parent layout shrinks under " + narrow(name));
        auto parents = chain(d.superclass);
        std::vector<Qualifier> propagated;
        for (auto it = parents.rbegin(); it != parents.rend(); ++it)
            for (const auto &q : (*it)->qualifiers)
                if (q.flavor & flavor_to_subclass)
                    upsert(propagated, q);
        d.qualifiers = local_qualifiers(d.qualifiers, propagated, true);
        DefaultState st;
        for (const auto &[i, sv] : state(d.superclass))
            st[i] = {uint8_t(sv.first | 2), sv.second};
        std::map<uint16_t, uint16_t> moved; // old index -> new index
        auto inherited = [&](const U16 &n) -> const Property * {
            for (auto it = parents.rbegin(); it != parents.rend(); ++it)
                for (const auto &x : (*it)->properties)
                    if (same_name(x.name, n))
                        return &x;
            return nullptr;
        };
        std::vector<Property *> own;
        for (auto &p : d.properties) {
            // An overridden property, or one the parent now declares too
            // (Win32_ClassicCOMClass.Name once CIM_ManagedSystemElement has Name),
            // takes the inherited slot.
            if (auto *base = inherited(p.name)) {
                need((base->type & ~override_flag) == (p.type & ~override_flag),
                     "inherited property changes its type: " + narrow(p.name));
                moved[p.index] = base->index;
                p.type |= override_flag;
                p.index = base->index;
                p.offset = base->offset;
                p.level = base->level;
                continue;
            }
            need(!(p.type & override_flag), "overridden property has no parent: " + narrow(p.name));
            need(p.index >= old_index && p.offset >= old_offset, "own slot inside the parent layout: " + narrow(p.name));
            own.push_back(&p);
        }
        // WMI lays the own slots out again in name order after the parent's.
        std::stable_sort(own.begin(), own.end(), [](auto *a, auto *b) { return folded(a->name) < folded(b->name); });
        uint32_t next = new_index, at = new_offset;
        for (auto *p : own) {
            need(next <= 0xffff, "too many properties");
            moved[p->index] = uint16_t(next);
            p->index = uint16_t(next++);
            p->offset = at;
            at += value_size(p->type);
        }
        for (const auto &[i, sv] : *d.state) {
            if (auto m = moved.find(i); m != moved.end()) {
                // An overridden inherited default keeps the subclass's own value.
                if (!(sv.first & 2) || i >= old_index)
                    st[m->second] = sv;
                continue;
            }
            need(i < old_index && (sv.first & 2), "subclass default outside its layout: " + narrow(name));
        }
        d.state = std::move(st);
        d.stored.reset();
        put(d);
        return d;
    }

    static std::vector<Qualifier> local_qualifiers(const std::vector<Qualifier> &local,
                                                   const std::vector<Qualifier> &propagated, bool update) {
        std::vector<Qualifier> first, rest;
        for (const auto &q : local) {
            auto p = std::find_if(propagated.begin(), propagated.end(),
                                  [&](const auto &x) { return same_name(x.name, q.name); });
            if (p != propagated.end() && (p->flavor & flavor_disable_override))
                continue; // the parent fixes it
            (p != propagated.end() ? first : rest).push_back(q);
        }
        auto rank = [&](const Qualifier &q) {
            return std::find_if(propagated.begin(), propagated.end(),
                                [&](const auto &x) { return same_name(x.name, q.name); }) -
                   propagated.begin();
        };
        std::stable_sort(first.begin(), first.end(), [&](auto &a, auto &b) { return rank(a) < rank(b); });
        (void)update; // updates keep MOF order too (byte-identical to repdrvfs records)
        first.insert(first.end(), rest.begin(), rest.end());
        return first;
    }

    static MethodDef method(const MofFeature &m, uint32_t depth) {
        MethodDef out;
        out.name = m.name;
        out.origin = depth;
        for (const auto &q : m.qualifiers)
            out.qualifiers.push_back(qualifier(q));
        for (int side = 0; side < 2; side++) {
            std::vector<Property> entries;
            uint32_t off = 0;
            for (size_t pos = 0; pos < m.params.size(); pos++) {
                const auto &p = m.params[pos];
                if (!has_qualifier(p, side ? u"out" : u"in"))
                    continue;
                Property e;
                e.name = p.name;
                e.type = prop_type(p);
                e.index = uint16_t(entries.size());
                e.offset = off;
                e.qualifiers.push_back({u"CIMTYPE", 3, 8, Value{Value::text, false, 0, 0, cimtype(p), {}, 0}});
                for (const auto &q : p.qualifiers)
                    e.qualifiers.push_back(qualifier(q));
                Value id{Value::integer};
                id.i = int64_t(pos);
                e.qualifiers.push_back({u"ID", 0x11, 3, id});
                off += value_size(e.type);
                entries.push_back(std::move(e));
            }
            if (side && folded(m.type) != u"void") {
                Property r;
                r.name = u"ReturnValue";
                auto it = cim_types.find(folded(m.type));
                r.type = it == cim_types.end() ? 13 : it->second;
                r.index = uint16_t(entries.size());
                r.offset = off;
                // An unknown return type is an embedded object, as for properties
                // (tscfgwmi.mof: "unint32 SetProgramList").
                const U16 rtype = it == cim_types.end() ? u"object:" + m.type : folded(m.type);
                r.qualifiers.push_back({u"CIMTYPE", 3, 8, Value{Value::text, false, 0, 0, rtype, {}, 0}});
                r.qualifiers.push_back({u"out", 0, 11, Value{Value::boolean, true}});
                entries.push_back(std::move(r));
            }
            sort_by_name(entries);
            if (!entries.empty())
                (side ? out.out : out.in) = std::move(entries);
        }
        return out;
    }

    Def compile(const MofClass &cls, bool update) {
        bool amendment = update && std::any_of(cls.qualifiers.begin(), cls.qualifiers.end(), [](const auto &q) {
                             return folded(q.name) == u"amendment";
                         });
        std::optional<Def> old;
        if (amendment) {
            state(cls.name);
            old = record(cls.name);
        }
        auto out = compile_class(cls, update);
        if (amendment) {
            // An amendment merges into the stored class: its qualifiers and
            // property qualifiers replace same-named ones; nothing is removed.
            Def merged = *old;
            // Whether the new compilation keeps every stored property's slot.
            const bool extends = std::all_of(old->properties.begin(), old->properties.end(), [&](const auto &x) {
                return std::any_of(out.properties.begin(), out.properties.end(), [&](const auto &p) {
                    return same_name(x.name, p.name) && x.index == p.index && x.offset == p.offset &&
                           x.type == p.type && x.level == p.level;
                });
            });
            // Class qualifiers take the amendment's order; ones only the stored
            // class has follow (CIM_LogicalElement MS_804 9278: Description,
            // DisplayName, AMENDMENT, LOCALE in the reference).
            {
                auto quals = out.qualifiers;
                for (const auto &q : merged.qualifiers)
                    if (std::none_of(quals.begin(), quals.end(), [&](const auto &x) { return same_name(x.name, q.name); }))
                        quals.push_back(q);
                merged.qualifiers = std::move(quals);
            }
            for (const auto &p : out.properties) {
                auto it = std::find_if(merged.properties.begin(), merged.properties.end(),
                                       [&](const auto &x) { return same_name(x.name, p.name); });
                if (it == merged.properties.end()) {
                    // A property the amended class gains (MSFT_NetConSecRule MS_804 9278:
                    // DisplayLocalAddress, which the neutral class gains too): mofcomp's
                    // update adds it. Only when the new compilation keeps every stored
                    // slot where it was; a class with subclasses is refused at commit.
                    need(extends,
                         "amendment adds a property: " + narrow(p.name) + " to " + narrow(cls.name));
                    merged.properties.push_back(p);
                    if (merged.state && out.state)
                        if (auto s = out.state->find(p.index); s != out.state->end())
                            (*merged.state)[p.index] = s->second;
                    continue;
                }
                // Property qualifiers take the amendment's order too; stored-only
                // ones follow (Win32_Account MS_804: CIMTYPE, key, Description).
                {
                    auto quals = p.qualifiers;
                    for (const auto &q : it->qualifiers)
                        if (std::none_of(quals.begin(), quals.end(), [&](const auto &x) { return same_name(x.name, q.name); }))
                            quals.push_back(q);
                    it->qualifiers = std::move(quals);
                }
            }
            sort_by_name(merged.properties); // as compile_class keeps them
            // Methods merge like properties: the stored method (its origin, flags
            // and parameter objects) takes the amendment's qualifiers.
            for (const auto &m : out.methods) {
                auto it = std::find_if(merged.methods.begin(), merged.methods.end(),
                                       [&](const auto &x) { return same_name(x.name, m.name); });
                if (it == merged.methods.end()) {
                    merged.methods.push_back(m);
                    continue;
                }
                // A parameter set the stored method lacks (CIM_EnabledLogicalElement
                // root\Hardware MS_804: Job) takes the amendment's method instead.
                bool covered = true;
                for (auto [src, dst] : {std::pair{&m.in, &it->in}, std::pair{&m.out, &it->out}})
                    if (*src)
                        for (const auto &p : **src)
                            covered = covered && dst->has_value() &&
                                      std::any_of((*dst)->begin(), (*dst)->end(),
                                                  [&](const auto &x) { return same_name(x.name, p.name); });
                if (!covered) {
                    *it = m;
                    continue;
                }
                for (const auto &q : m.qualifiers)
                    upsert(it->qualifiers, q);
                for (auto [src, dst] : {std::pair{&m.in, &it->in}, std::pair{&m.out, &it->out}}) {
                    if (!*src)
                        continue;
                    for (const auto &p : **src) {
                        auto pi = std::find_if((*dst)->begin(), (*dst)->end(),
                                               [&](const auto &x) { return same_name(x.name, p.name); });
                        for (const auto &q : p.qualifiers)
                            if (!same_name(q.name, u"CIMTYPE") && !same_name(q.name, u"ID"))
                                upsert(pi->qualifiers, q);
                    }
                }
            }
            out = std::move(merged);
        }
        put(out);
        return out;
    }

  private:
    Def compile_class(const MofClass &cls, bool update) {
        std::vector<Def *> parents;
        if (!cls.superclass.empty())
            parents = chain(cls.superclass);
        auto depth = uint32_t(parents.size());
        std::vector<Qualifier> propagated;
        for (auto it = parents.rbegin(); it != parents.rend(); ++it)
            for (const auto &q : (*it)->qualifiers)
                if (q.flavor & flavor_to_subclass)
                    upsert(propagated, q);
        std::vector<Qualifier> local;
        for (const auto &q : cls.qualifiers)
            local.push_back(qualifier(q));
        Def out;
        out.name = cls.name;
        out.superclass = cls.superclass;
        out.qualifiers = local_qualifiers(local, propagated, update);

        std::map<U16, Property> inherited;
        std::map<U16, std::vector<Qualifier>> chain_quals; // propagated, root to leaf
        uint32_t next_index = 0, next_offset = 0;
        auto grow = [&](const Property &p) {
            next_index = std::max<uint32_t>(next_index, p.index + 1U);
            next_offset = std::max(next_offset, p.offset + value_size(p.type));
        };
        for (auto it = parents.rbegin(); it != parents.rend(); ++it)
            for (const auto &p : (*it)->properties) {
                auto key = folded(p.name);
                inherited.emplace(key, p); // index, offset and level of the defining class
                auto &merged = chain_quals[key];
                for (const auto &q : p.qualifiers)
                    if ((q.flavor & flavor_to_subclass) && q.name != u"CIMTYPE")
                        upsert(merged, q);
                grow(p);
            }
        std::optional<std::map<U16, Property>> existing;
        if (update) {
            auto &old = record(cls.name);
            std::map<U16, uint32_t> before, declared;
            for (const auto &p : old.properties)
                if (!inherited.contains(folded(p.name)))
                    before[folded(p.name)] = p.type;
            for (const auto &f : cls.features)
                if (!f.method && !inherited.contains(folded(f.name)))
                    declared[folded(f.name)] = prop_type(f);
            if (before == declared) { // an unchanged property set keeps its slots
                existing.emplace();
                for (const auto &p : old.properties) {
                    existing->emplace(folded(p.name), p);
                    grow(p);
                }
            }
        }
        for (const auto &f : cls.features) {
            if (f.method)
                continue;
            Property p;
            p.name = f.name;
            p.type = prop_type(f);
            auto key = folded(f.name);
            auto base = inherited.find(key);
            std::vector<Qualifier> pq;
            for (const auto &q : f.qualifiers)
                pq.push_back(qualifier(q));
            if (base != inherited.end())
                pq = local_qualifiers(pq, chain_quals[key], update);
            p.qualifiers.push_back({u"CIMTYPE", 3, 8, Value{Value::text, false, 0, 0, cimtype(f), {}, 0}});
            p.qualifiers.insert(p.qualifiers.end(), pq.begin(), pq.end());
            const Property *prior = nullptr;
            if (existing)
                if (auto it = existing->find(key); it != existing->end())
                    prior = &it->second;
            if (base != inherited.end()) {
                p.type |= override_flag;
                p.index = base->second.index;
                p.offset = base->second.offset;
                p.level = base->second.level;
            } else if (prior && (prior->type & ~override_flag) == p.type) {
                p.index = prior->index;
                p.offset = prior->offset;
                p.level = prior->level;
            } else {
                need(next_index <= 0xffff, "too many properties");
                p.index = uint16_t(next_index++);
                p.offset = next_offset;
                p.level = depth;
                next_offset += value_size(p.type);
            }
            need(std::none_of(out.properties.begin(), out.properties.end(),
                              [&](const auto &x) { return same_name(x.name, p.name); }),
                 "duplicate property " + narrow(p.name));
            out.properties.push_back(std::move(p));
        }
        // Inherited defaults keep their value with bit1 set; local declarations
        // are 00 (MOF default) or 01 (no value).
        DefaultState st;
        if (!cls.superclass.empty())
            for (const auto &[i, sv] : state(cls.superclass))
                st[i] = {uint8_t(sv.first | 2), sv.second};
        for (const auto &p : out.properties) {
            auto f = std::find_if(cls.features.begin(), cls.features.end(),
                                  [&](const auto &x) { return !x.method && same_name(x.name, p.name); });
            st[p.index] = f->initial ? std::make_pair(uint8_t(0), convert(*f->initial, p.type))
                                     : std::make_pair(uint8_t(1), Value{});
        }
        out.state = std::move(st);
        sort_by_name(out.properties);
        for (const auto &f : cls.features)
            if (f.method)
                out.methods.push_back(method(f, depth));
        put(out); // later classes of this compilation see it (an overlay)
        return out;
    }
};

// Order-insensitive comparison (qualifier order carries no meaning to WMI).
std::vector<Qualifier> sorted_quals(std::vector<Qualifier> q) {
    for (auto &x : q)
        x.name = folded(x.name); // names compare case-insensitively
    std::stable_sort(q.begin(), q.end(), [](const auto &a, const auto &b) {
        auto fa = folded(a.name), fb = folded(b.name);
        return fa != fb ? fa < fb : a.flavor != b.flavor ? a.flavor < b.flavor : a.type < b.type;
    });
    return q;
}
std::optional<std::vector<Property>> sorted_side(const std::optional<std::vector<Property>> &s) {
    if (!s)
        return s;
    auto v = *s;
    for (auto &p : v) {
        p.qualifiers = sorted_quals(p.qualifiers);
        p.name = folded(p.name);
        p.level = 0;
    }
    sort_by_name(v);
    return v;
}
// Default values a class defines itself. An inherited slot's value is the
// parent's (repdrvfs may leave a stale copy in the subclass), so only its
// state flags are compared.
bool same_defaults(const std::optional<DefaultState> &a, const std::optional<DefaultState> &b) {
    if (a.has_value() != b.has_value())
        return false;
    if (!a)
        return true;
    if (a->size() != b->size())
        return false;
    for (auto x = a->begin(), y = b->begin(); x != a->end(); ++x, ++y)
        if (x->first != y->first || x->second.first != y->second.first ||
            (!(x->second.first & 2) && !(x->second.second == y->second.second)))
            return false;
    return true;
}
bool same_definition(const Def &a, const Def &b) {
    if (!same_name(a.name, b.name) || !same_name(a.superclass, b.superclass) ||
        sorted_quals(a.qualifiers) != sorted_quals(b.qualifiers) || !same_defaults(a.state, b.state) ||
        a.properties.size() != b.properties.size() || a.methods.size() != b.methods.size())
        return false;
    auto pa = a.properties, pb = b.properties;
    sort_by_name(pa);
    sort_by_name(pb);
    for (size_t i = 0; i < pa.size(); i++) {
        pa[i].qualifiers = sorted_quals(pa[i].qualifiers);
        pb[i].qualifiers = sorted_quals(pb[i].qualifiers);
        pa[i].name = folded(pa[i].name);
        pb[i].name = folded(pb[i].name);
        if (!(pa[i] == pb[i]))
            return false;
    }
    for (size_t i = 0; i < a.methods.size(); i++) {
        const auto &x = a.methods[i], &y = b.methods[i];
        if (x.name != y.name || x.origin != y.origin || sorted_quals(x.qualifiers) != sorted_quals(y.qualifiers) ||
            sorted_side(x.in) != sorted_side(y.in) || sorted_side(x.out) != sorted_side(y.out))
            return false;
    }
    return true;
}

Bytes derivation(const U16 &parent) {
    if (parent.empty())
        return {};
    Bytes b;
    bool latin = std::all_of(parent.begin(), parent.end(), [](char16_t c) { return c < 0x100; });
    b.push_back(latin ? 0 : 1);
    for (auto c : parent) {
        b.push_back(uint8_t(c));
        if (!latin)
            b.push_back(uint8_t(c >> 8));
    }
    b.push_back(0);
    if (!latin)
        b.push_back(0);
    auto n = uint32_t(b.size());
    for (int k = 0; k < 4; k++)
        b.push_back(uint8_t(n >> (8 * k)));
    return b;
}
std::optional<EmbeddedObject> params_object(const std::optional<std::vector<Property>> &entries,
                                            const U16 &server, const U16 &decorated) {
    if (!entries)
        return std::nullopt;
    ClassPart cls;
    cls.name = u"__PARAMETERS";
    cls.qualifiers.push_back({u"abstract", 0, 11, Value{Value::boolean, true}});
    for (auto e : *entries) {
        e.level = 0;
        cls.state[e.index] = {1, Value{}};
        cls.slots[e.index] = {e.type, e.offset};
        cls.properties.push_back(std::move(e));
    }
    EmbeddedObject o;
    o.flags = 0x05;
    o.server = server;
    o.name_space = decorated;
    o.parts.emplace_back(ClassPart{}, std::vector<Method>{});
    o.parts.emplace_back(std::move(cls), std::vector<Method>{});
    return o;
}
Bytes encode(Compiler &comp, const Def &d, const U16 &ns, uint64_t timestamp) {
    ClassRecord r;
    r.superclass = d.superclass;
    r.timestamp = timestamp;
    r.part.name = d.name;
    r.part.derivation = derivation(d.superclass);
    r.part.qualifiers = d.qualifiers;
    r.part.properties = d.properties;
    r.part.state = *d.state;
    r.part.slots = comp.slots(d.name);
    U16 decorated = u"ROOT" + ns.substr(4);
    for (const auto &m : d.methods) {
        auto server = m.server.empty() ? U16(u"WINTOOL") : m.server;
        auto side = [&](const std::optional<std::vector<Property>> &params,
                        const std::optional<EmbeddedObject> &stored) -> std::optional<EmbeddedObject> {
            if (stored && params && !stored->parts.empty() && stored->parts.back().first.properties == *params)
                return stored;
            return params_object(params, server, decorated);
        };
        r.methods.push_back({m.name, m.flags, m.origin, m.qualifiers, side(m.in, m.stored_in), side(m.out, m.stored_out)});
    }
    return encode_class(r);
}
// Reference targets of every property the class has, inherited ones included
// (the nearest definition of a property wins): repdrvfs keys CR_<target>/R_<class>
// for each of them.
std::set<U16> ref_targets(const Def &d, const std::vector<Def *> &parents) {
    std::map<U16, U16> type; // folded property -> CIMTYPE
    auto scan = [&](const Def &c) {
        for (const auto &p : c.properties)
            for (const auto &q : p.qualifiers)
                if (q.name == u"CIMTYPE" && q.value.kind == Value::text)
                    type.emplace(folded(p.name), q.value.s);
    };
    scan(d);
    for (const auto *p : parents)
        scan(*p);
    std::set<U16> out;
    for (const auto &[_, t] : type)
        if (t.starts_with(u"ref:"))
            out.insert(t.substr(4));
    return out;
}
std::string parent_hash(const U16 &parent) {
    // Root classes hang below the SHA-256 of the empty name.
    return parent.empty() ? "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855" : name_hash(parent);
}
} // namespace

MofSource parse_mof(View bytes) {
    need(bytes.size() <= 64U << 20, "MOF source too large");
    U16 text;
    if (bytes.size() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe) {
        need(bytes.size() % 2 == 0, "odd UTF-16 MOF source");
        for (size_t p = 2; p < bytes.size(); p += 2)
            text += char16_t(bytes[p] | bytes[p + 1] << 8);
    } else {
        std::string s(bytes.begin(), bytes.end());
        if (s.starts_with("\xef\xbb\xbf"))
            s.erase(0, 3);
        text = widen(s);
    }
    return Parser(text).parse();
}

MofCompileReport compile_mof_classes(Repository &repo, const std::vector<const MofSource *> &sources,
                                     uint64_t timestamp) {
    MofCompileReport report;
    std::map<U16, std::unique_ptr<Compiler>> compilers;
    std::map<std::pair<U16, U16>, std::pair<std::string, Def>> written;
    // A DeleteClass(…, NOFAIL) of a class this repository does not hold is a no-op.
    // One the same sources declare again (tscfgwmi.mfl deletes and redeclares every
    // localized TerminalServices class) is replaced by a fresh compilation.
    std::set<std::pair<U16, U16>> redefined;
    std::set<std::string> redefined_hashes; // per namespace hash: "NS/C"
    for (const auto *src : sources)
        for (const auto &[ns, name] : src->deleted_classes) {
            bool again = false;
            for (const auto *other : sources)
                for (const auto &cls : other->classes)
                    again = again || (same_name(cls.name_space, ns) && same_name(cls.name, name));
            if (again) {
                redefined.emplace(folded(ns), folded(name));
                redefined_hashes.insert(name_hash(ns) + "/" + name_hash(name));
                continue;
            }
            need(repo.keys("NS_" + name_hash(ns) + "/CD_" + name_hash(name) + ".").empty(),
                 "MOF DeleteClass of an existing class: " + narrow(ns) + " " + narrow(name));
        }
    for (const auto *src : sources)
        for (const auto &cls : src->classes) {
        try {
            const auto &ns = cls.name_space;
            auto &comp = compilers[folded(ns)];
            if (!comp)
                comp = std::make_unique<Compiler>(repo, ns);
            auto prefix = "NS_" + name_hash(ns) + "/CD_" + name_hash(cls.name) + ".";
            auto slot = std::make_pair(folded(ns), folded(cls.name));
            std::optional<std::string> old_key;
            std::optional<Def> before;
            if (auto w = written.find(slot); w != written.end()) {
                old_key = w->second.first;
                before = w->second.second;
            } else if (auto *d = comp->find(cls.name)) {
                auto keys = repo.keys(prefix);
                need(keys.size() == 1, "ambiguous active class " + narrow(cls.name));
                old_key = keys[0];
                comp->state(cls.name);
                before = *d;
            }
            // Decode the stored subclasses while the old layout still applies.
            if (before && !repo.keys("NS_" + name_hash(ns) + "/CR_" + name_hash(cls.name) + "/C_").empty())
                comp->preload(cls.name);
            std::vector<U16> rederived;
            const bool redefine = redefined.contains(slot) && !written.contains(slot);
            auto compiled = comp->compile(cls, before.has_value() && !redefine);
            if (before && same_definition(*before, compiled)) {
                report.unchanged++;
                comp->put(*before); // keep the stored definition
                continue;
            }
            auto cd = "NS_" + name_hash(ns) + "/CR_" + name_hash(cls.name) + "/C_";
            auto label = narrow(ns) + " " + narrow(cls.name);
            std::vector<Def *> parents;
            if (!compiled.superclass.empty())
                parents = comp->chain(compiled.superclass);
            if (before) {
                need(same_name(before->superclass, compiled.superclass), "class changes its superclass: " + label);
                need(ref_targets(*before, parents) == ref_targets(compiled, parents),
                     "class changes its references: " + label);
                // Subclass records copy inherited slots and default values.
                auto layout = [](const Def &d) {
                    Slots s;
                    for (const auto &p : d.properties)
                        s[p.index] = {p.type & ~override_flag, p.offset};
                    return s;
                };
                // Subclasses redeclared by the same sources are recompiled after it.
                auto subclasses_redefined = [&] {
                    for (const auto &k : repo.keys(cd))
                        if (!redefined_hashes.contains(name_hash(ns) + "/" + k.substr(cd.size())))
                            return false;
                    return true;
                };
                if (!(repo.keys(cd).empty() || (redefine && subclasses_redefined()))) {
                    const auto a = layout(*before), b = layout(compiled);
                    const bool defaults = same_defaults(before->state, compiled.state);
                    // A changed layout or default reaches every stored descendant:
                    // each is rebuilt on the new layout once this record is written.
                    if (!(a == b && defaults))
                        rederived = comp->descendants(cls.name);
                }
                for (auto &m : compiled.methods) // keep the recorded compiling server
                    for (const auto &b : before->methods)
                        if (m.server.empty() && same_name(m.name, b.name))
                            m.server = b.server;
            }
            auto record = encode(*comp, compiled, ns, timestamp);
            auto address = repo.add_object(record);
            if (old_key) {
                repo.remove_object(old_key->substr(prefix.size()));
                repo.replace_key(*old_key, prefix + address);
                report.changed++;
                report.lines.push_back("changed " + label);
            } else {
                repo.insert_key(prefix + address);
                repo.insert_key("NS_" + name_hash(ns) + "/CR_" + parent_hash(compiled.superclass) + "/C_" +
                                name_hash(cls.name));
                for (const auto &target : ref_targets(compiled, parents))
                    repo.insert_key("NS_" + name_hash(ns) + "/CR_" + name_hash(target) + "/R_" +
                                    name_hash(cls.name));
                report.added++;
                report.lines.push_back("new " + label);
            }
            written[slot] = {prefix + address, compiled};
            for (const auto &dn : rederived) {
                auto d = comp->rederive(dn);
                const auto dpre = "NS_" + name_hash(ns) + "/CD_" + name_hash(dn) + ".";
                auto keys = repo.keys(dpre);
                need(keys.size() == 1, "ambiguous subclass " + narrow(dn));
                auto at = repo.add_object(encode(*comp, d, ns, timestamp));
                repo.remove_object(keys[0].substr(dpre.size()));
                repo.replace_key(keys[0], dpre + at);
                if (auto w = written.find({folded(ns), folded(dn)}); w != written.end())
                    w->second = {dpre + at, d};
                report.changed++;
                report.lines.push_back("rederived " + narrow(ns) + " " + narrow(dn));
            }
            // Old layouts serve only the cascade above; later rewrites start here.
            for (const auto &dn : rederived)
                comp->settled(dn);
            if (!rederived.empty())
                comp->settled(cls.name);
        } catch (const std::runtime_error &e) {
            throw std::runtime_error(std::string(e.what()) + " [" + narrow(cls.name_space) + " " + narrow(cls.name) + "]");
        }
        }
    return report;
}

namespace {
Bytes read_file(const S &path) {
    std::ifstream f(path, std::ios::binary);
    need(bool(f), "cannot open " + path);
    return Bytes(std::istreambuf_iterator<char>(f), {});
}
void write_file(const S &path, const Bytes &b) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char *>(b.data()), std::streamsize(b.size()));
    need(bool(f.flush()), "cannot write " + path);
}
Repository open_repository(const S &dir) {
    std::vector<std::optional<Bytes>> maps;
    for (int i = 1; i <= 3; i++) {
        std::ifstream probe(dir + "/MAPPING" + std::to_string(i) + ".MAP", std::ios::binary);
        if (probe)
            maps.emplace_back(read_file(dir + "/MAPPING" + std::to_string(i) + ".MAP"));
        else
            maps.emplace_back();
    }
    return Repository(std::move(maps), read_file(dir + "/INDEX.BTR"), read_file(dir + "/OBJECTS.DATA"));
}
bool same_methods(const std::vector<Method> &a, const std::vector<Method> &b) {
    auto side = [](const std::optional<EmbeddedObject> &o) -> std::optional<std::vector<Property>> {
        if (!o)
            return std::nullopt;
        return o->parts.back().first.properties;
    };
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); i++)
        if (a[i].name != b[i].name || a[i].origin != b[i].origin || a[i].qualifiers != b[i].qualifiers ||
            side(a[i].in) != side(b[i].in) || side(a[i].out) != side(b[i].out) ||
            bool(a[i].in) != bool(b[i].in) || bool(a[i].out) != bool(b[i].out))
            return false;
    return true;
}
} // namespace

// wintool wmi keys DIR PREFIX | roundtrip DIR | compile DIR OUT MOF...
int wmi_command(int argc, char **argv) {
    if (argc >= 3 && S(argv[1]) == "keys") {
        auto repo = open_repository(argv[2]);
        for (const auto &k : repo.keys(argc > 3 ? argv[3] : "NS_"))
            std::cout << k << '\n';
        return 0;
    }
    if (argc == 3 && S(argv[1]) == "roundtrip") {
        // Decode every class record, encode it from the model, decode again and compare.
        auto repo = open_repository(argv[2]);
        size_t ok = 0, bad = 0, skipped = 0;
        for (const auto &k : repo.keys("NS_")) {
            auto cd = k.find("/CD_");
            if (cd == S::npos)
                continue;
            auto raw = repo.record(k.substr(k.find('.', cd) + 1));
            ClassRecord r;
            try {
                r = decode_class(raw);
            } catch (const std::exception &e) {
                if (++skipped <= 5)
                    std::cout << "UNDECODABLE " << k.substr(0, 100) << ": " << e.what() << '\n';
                continue;
            }
            // Re-encode the defaults verbatim: give every slot its stored state.
            Slots slots;
            for (const auto &p : r.part.properties)
                slots[p.index] = {p.type, p.offset};
            auto copy = r;
            copy.part.state.clear();
            copy.part.slots.clear();
            auto again = decode_class(encode_class(copy));
            bool same = again.superclass == r.superclass && again.part.name == r.part.name &&
                        again.part.qualifiers == r.part.qualifiers && again.part.properties == r.part.properties &&
                        again.part.derivation == r.part.derivation && same_methods(again.methods, r.methods);
            same ? ok++ : bad++;
            if (!same && bad <= 3)
                std::cout << "MISMATCH " << k.substr(0, 100) << '\n';
        }
        std::cout << "roundtrip ok " << ok << " bad " << bad << " undecodable " << skipped << '\n';
        return bad ? 1 : 0;
    }
    if (argc == 7 && S(argv[1]) == "rewrite") {
        // Re-store one existing class: raw bytes, or with its class part and/or
        // method part re-encoded from the decoded model (writer bisection).
        auto repo = open_repository(argv[2]);
        U16 ns = widen(argv[4]), name = widen(argv[5]);
        S mode = argv[6];
        auto found = repo.class_definition(ns, name);
        need(found.has_value(), "class not found");
        auto [key, raw] = *found;
        Bytes record = raw;
        if (mode != "raw") {
            auto r = decode_class(raw);
            need(r.superclass.empty(), "rewrite supports root classes only");
            for (const auto &p : r.part.properties)
                r.part.slots[p.index] = {p.type, p.offset};
            r.part.state = decode_defaults(r.part, r.part.slots);
            auto encoded = encode_class(r);
            // Split both records into head+class part and method part.
            auto split = [](const Bytes &b) {
                uint32_t n = b[0] | b[1] << 8 | b[2] << 16 | b[3] << 24;
                size_t p = 4 + 2 * size_t(n) + 8;
                uint32_t len = b[p] | b[p + 1] << 8 | b[p + 2] << 16 | b[p + 3] << 24;
                return p + len;
            };
            auto a = split(raw), e = split(encoded);
            if (mode == "class")
                record = Bytes(encoded.begin(), encoded.begin() + e), record.insert(record.end(), raw.begin() + a, raw.end());
            else if (mode == "methods")
                record = Bytes(raw.begin(), raw.begin() + a), record.insert(record.end(), encoded.begin() + e, encoded.end());
            else
                record = encoded;
        }
        auto dot = key.find('.', key.find("/CD_"));
        repo.remove_object(key.substr(dot + 1));
        auto address = repo.add_object(record);
        repo.replace_key(key, key.substr(0, dot + 1) + address);
        auto files = repo.commit();
        S out = argv[3];
        write_file(out + "/INDEX.BTR", files.index);
        write_file(out + "/OBJECTS.DATA", files.objects);
        for (size_t i = 0; i < files.mappings.size(); i++)
            if (files.mappings[i])
                write_file(out + "/MAPPING" + std::to_string(i + 1) + ".MAP", *files.mappings[i]);
        std::cout << mode << " " << raw.size() << " -> " << record.size() << '\n';
        return 0;
    }
    if (argc >= 5 && S(argv[1]) == "compile") {
        auto repo = open_repository(argv[2]);
        std::vector<MofSource> sources;
        for (int i = 4; i < argc; i++)
            sources.push_back(parse_mof(read_file(argv[i])));
        std::vector<const MofSource *> ptrs;
        for (const auto &s : sources)
            ptrs.push_back(&s);
        auto now = std::chrono::duration_cast<std::chrono::microseconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                       .count();
        auto report = compile_mof_classes(repo, ptrs, 116444736000000000ULL + uint64_t(now) * 10);
        for (const auto &l : report.lines)
            std::cout << l << '\n';
        std::cout << "new " << report.added << " changed " << report.changed << " unchanged " << report.unchanged
                  << " generation " << repo.generation() << '\n';
        if (repo.changed()) {
            auto files = repo.commit();
            S out = argv[3];
            write_file(out + "/INDEX.BTR", files.index);
            write_file(out + "/OBJECTS.DATA", files.objects);
            for (size_t i = 0; i < files.mappings.size(); i++)
                if (files.mappings[i])
                    write_file(out + "/MAPPING" + std::to_string(i + 1) + ".MAP", *files.mappings[i]);
        }
        return 0;
    }
    std::cerr << "usage: wintool wmi keys DIR [PREFIX] | roundtrip DIR | compile DIR OUT MOF... |\n"
                 "       rewrite DIR OUT NAMESPACE CLASS raw|class|methods\n";
    return 2;
}
} // namespace wmi

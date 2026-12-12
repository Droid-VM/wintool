#include "wmi_store.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <cstring>
#include <set>
#include <stdexcept>

namespace wmi {
namespace {
using S = std::string;
constexpr size_t block = 8192;
constexpr uint32_t unmapped = 0xffffffff;

void need(bool ok, const char *what) {
    if (!ok)
        throw std::runtime_error(S("WMI repository: ") + what);
}
uint32_t get(View b, size_t p, unsigned n) {
    need(p <= b.size() && n <= b.size() - p, "truncated structure");
    uint32_t v = 0;
    for (unsigned i = 0; i < n; i++)
        v |= uint32_t(b[p + i]) << (8 * i);
    return v;
}
uint32_t u32(View b, size_t p) { return get(b, p, 4); }
uint32_t u16(View b, size_t p) { return get(b, p, 2); }
uint64_t u64(View b, size_t p) { return u32(b, p) | uint64_t(u32(b, p + 4)) << 32; }
void put(Bytes &b, uint64_t v, unsigned n) {
    for (unsigned i = 0; i < n; i++)
        b.push_back(uint8_t(v >> (8 * i)));
}
void put32(Bytes &b, uint32_t v) { put(b, v, 4); }
void set32(Bytes &b, size_t p, uint32_t v) {
    for (unsigned i = 0; i < 4; i++)
        b[p + i] = uint8_t(v >> (8 * i));
}
View sub(View b, size_t p, size_t n) {
    need(p <= b.size() && n <= b.size() - p, "extent outside its structure");
    return b.subspan(p, n);
}

uint32_t crc_table(uint32_t i) {
    for (int k = 0; k < 8; k++)
        i = (i >> 1) ^ (i & 1 ? 0xedb88320 : 0);
    return i;
}
uint32_t page_checksum(View page) {
    static const auto table = [] {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; i++)
            t[i] = crc_table(i);
        return t;
    }();
    uint32_t c = 0xffffffff;
    for (size_t i = 0; i < block; i += 512)
        c = table[(page[i] ^ c) & 0xff] ^ (c >> 8);
    return c ^ 0xffffffff;
}

// -- heap strings and values --------------------------------------------------------------
U16 heap_string(View heap, size_t off, size_t *next = nullptr) {
    auto enc = get(heap, off, 1);
    U16 out;
    size_t p = off + 1;
    if (enc == 0) {
        for (;; p++) {
            auto c = get(heap, p, 1);
            if (!c)
                break;
            out += char16_t(c);
        }
        p += 1;
    } else {
        need(enc == 1, "unknown string encoding");
        for (;; p += 2) {
            auto c = u16(heap, p);
            if (!c)
                break;
            out += char16_t(c);
        }
        p += 2;
    }
    need(out.size() <= 1U << 20, "oversized string");
    if (next)
        *next = p;
    return out;
}
Bytes encoded_string(const U16 &s) {
    Bytes b;
    bool latin = std::all_of(s.begin(), s.end(), [](char16_t c) { return c < 0x100; });
    b.push_back(latin ? 0 : 1);
    for (auto c : s)
        put(b, c, latin ? 1 : 2);
    put(b, 0, latin ? 1 : 2);
    return b;
}
// repdrvfs heaps hold every referenced item once per reference, laid out in
// reference order with each block before the items it references (a property
// definition, then its qualifier strings; an array, then its elements).
// Windows rejects classes whose heaps are laid out otherwise, so the writer
// reproduces that layout: no string sharing, blocks reserved first.
struct Heap {
    Bytes b;
    uint32_t string(const U16 &s) {
        auto off = uint32_t(b.size());
        auto e = encoded_string(s);
        b.insert(b.end(), e.begin(), e.end());
        return off;
    }
    uint32_t blob(View data) {
        auto off = uint32_t(b.size());
        b.insert(b.end(), data.begin(), data.end());
        return off;
    }
    uint32_t reserve(size_t n) {
        auto off = uint32_t(b.size());
        b.resize(b.size() + n);
        return off;
    }
};

// The repository's known-string table (case-insensitive matches are stored by id).
const std::map<uint32_t, const char16_t *> builtin_names{{1, u"key"},      {3, u"read"},    {4, u"write"},
                                                         {5, u"volatile"}, {6, u"provider"}, {7, u"dynamic"},
                                                         {10, u"CIMTYPE"}};
U16 name_of(uint32_t ref, View heap) {
    if (!(ref & 0x80000000))
        return heap_string(heap, ref);
    auto it = builtin_names.find(ref & 0x7fffffff);
    if (it == builtin_names.end())
        throw std::runtime_error("WMI repository: unknown built-in name " + std::to_string(ref & 0x7fffffff));
    return it->second;
}
uint32_t name_ref(const U16 &name, Heap &heap) {
    for (const auto &[id, text] : builtin_names)
        if (same_name(name, text))
            return 0x80000000 | id;
    return heap.string(name);
}

Value read_value(uint32_t type, View b, size_t &p, View heap) {
    Value v;
    auto base = type & ~(array_flag | override_flag);
    if (type & array_flag) {
        auto ref = u32(b, p);
        p += 4;
        auto n = u32(heap, ref);
        need(n <= 65536, "oversized array");
        size_t q = ref + 4;
        v.kind = Value::list;
        for (uint32_t i = 0; i < n; i++)
            v.items.push_back(read_value(base, heap, q, heap));
        return v;
    }
    switch (base) {
    case 8:
    case 101:
    case 102:
        v.kind = Value::text;
        v.s = heap_string(heap, u32(b, p));
        p += 4;
        return v;
    case 13:
        v.kind = Value::object;
        v.object_ref = u32(b, p);
        p += 4;
        return v;
    case 11:
        v.kind = Value::boolean;
        v.b = u16(b, p) != 0;
        p += 2;
        return v;
    case 4: {
        uint32_t raw = u32(b, p);
        float f;
        memcpy(&f, &raw, 4);
        v.kind = Value::real;
        v.d = f;
        p += 4;
        return v;
    }
    case 5: {
        uint64_t raw = u64(b, p);
        memcpy(&v.d, &raw, 8);
        v.kind = Value::real;
        p += 8;
        return v;
    }
    }
    v.kind = Value::integer;
    switch (base) {
    case 16: v.i = int8_t(get(b, p, 1)); break;
    case 17: v.i = get(b, p, 1); break;
    case 2: v.i = int16_t(u16(b, p)); break;
    case 18:
    case 103: v.i = u16(b, p); break;
    case 3: v.i = int32_t(u32(b, p)); break;
    case 19: v.i = u32(b, p); break;
    case 20: v.i = int64_t(u64(b, p)); break;
    case 21: v.i = int64_t(u64(b, p)); break;
    default: need(false, "unsupported CIM type");
    }
    p += value_size(base);
    return v;
}
Bytes write_value(uint32_t type, const Value &v, Heap &heap) {
    Bytes out;
    auto base = type & ~(array_flag | override_flag);
    if (type & array_flag) {
        need(v.kind == Value::list, "array value expected");
        // The array block first, then what its elements reference.
        const size_t size = 4 + size_t(value_size(base)) * v.items.size();
        auto at = heap.reserve(size);
        Bytes items;
        put32(items, uint32_t(v.items.size()));
        for (const auto &x : v.items) {
            auto e = write_value(base, x, heap);
            items.insert(items.end(), e.begin(), e.end());
        }
        need(items.size() == size, "array layout");
        std::copy(items.begin(), items.end(), heap.b.begin() + at);
        put32(out, at);
        return out;
    }
    switch (base) {
    case 8:
    case 101:
    case 102:
        need(v.kind == Value::text, "string value expected");
        put32(out, heap.string(v.s));
        return out;
    case 13:
        need(v.kind == Value::object, "object value expected");
        put32(out, v.object_ref);
        return out;
    case 11:
        need(v.kind == Value::boolean, "boolean value expected");
        put(out, v.b ? 0xffff : 0, 2);
        return out;
    case 4: {
        need(v.kind == Value::real || v.kind == Value::integer, "real value expected");
        float f = v.kind == Value::real ? float(v.d) : float(v.i);
        uint32_t raw;
        memcpy(&raw, &f, 4);
        put32(out, raw);
        return out;
    }
    case 5: {
        need(v.kind == Value::real || v.kind == Value::integer, "real value expected");
        double d = v.kind == Value::real ? v.d : double(v.i);
        uint64_t raw;
        memcpy(&raw, &d, 8);
        put(out, raw, 8);
        return out;
    }
    }
    need(v.kind == Value::integer, "integer value expected");
    put(out, uint64_t(v.i), value_size(base));
    return out;
}

std::vector<Qualifier> read_qualifiers(View b, size_t p, size_t end, View heap) {
    std::vector<Qualifier> out;
    while (p < end) {
        Qualifier q;
        auto name = u32(b, p);
        q.flavor = uint8_t(get(b, p + 4, 1));
        q.type = u32(b, p + 5);
        p += 9;
        q.name = name_of(name, heap);
        q.value = read_value(q.type, b, p, heap);
        out.push_back(std::move(q));
        need(out.size() <= 4096, "too many qualifiers");
    }
    need(p == end, "qualifier overrun");
    return out;
}
Bytes write_qualifiers(const std::vector<Qualifier> &quals, Heap &heap) {
    Bytes out;
    for (const auto &q : quals) {
        put32(out, name_ref(q.name, heap));
        out.push_back(q.flavor);
        put32(out, q.type);
        auto v = write_value(q.type, q.value, heap);
        out.insert(out.end(), v.begin(), v.end());
    }
    return out;
}

ClassPart read_class_part(View b, size_t p, size_t &end) {
    ClassPart c;
    auto length = u32(b, p);
    need(length >= 29 && length <= b.size() - p, "class part length");
    end = p + length;
    c.flags = uint8_t(get(b, p + 4, 1));
    auto name = u32(b, p + 5), dv_size = u32(b, p + 9), der_len = u32(b, p + 13);
    need(der_len >= 4, "derivation length");
    auto der = sub(b, p + 17, der_len - 4);
    c.derivation.assign(der.begin(), der.end());
    size_t q = p + 13 + der_len;
    auto q_len = u32(b, q);
    need(q_len >= 4, "qualifier set length");
    size_t q_end = q + q_len, r = q_end;
    auto nprops = u32(b, r);
    need(nprops <= 4096, "too many properties");
    r += 4;
    std::vector<std::pair<uint32_t, uint32_t>> props;
    for (uint32_t i = 0; i < nprops; i++, r += 8)
        props.emplace_back(u32(b, r), u32(b, r + 4));
    auto dv = sub(b, r, dv_size);
    c.defaults.assign(dv.begin(), dv.end());
    r += dv_size;
    auto heap_len = u32(b, r);
    need(heap_len & 0x80000000, "heap length marker");
    auto heap = sub(b, r + 4, heap_len & 0x7fffffff);
    c.heap.assign(heap.begin(), heap.end());
    r += 4 + heap.size();
    // An embedded object's part may carry zero slack up to its allocated length.
    need(r <= end && std::all_of(b.begin() + r, b.begin() + end, [](uint8_t x) { return !x; }),
         "class part length mismatch");
    if (name != unmapped)
        c.name = heap_string(heap, name);
    c.qualifiers = read_qualifiers(b, q + 4, q_end, heap);
    for (auto [pn, def] : props) {
        Property pr;
        pr.name = name_of(pn, heap);
        pr.type = u32(heap, def);
        pr.index = uint16_t(u16(heap, def + 4));
        pr.offset = u32(heap, def + 6);
        pr.level = u32(heap, def + 10);
        auto ql = u32(heap, def + 14);
        need(ql >= 4, "property qualifier length");
        pr.qualifiers = read_qualifiers(heap, def + 18, def + 14 + ql, heap);
        c.properties.push_back(std::move(pr));
    }
    return c;
}

Bytes write_defaults(const DefaultState &state, const Slots &slots, Heap &heap) {
    size_t n = slots.empty() ? 0 : size_t(slots.rbegin()->first) + 1;
    Bytes bitmap((2 * n + 7) / 8, 0xff);
    size_t size = 0;
    for (const auto &[i, slot] : slots)
        size = std::max<size_t>(size, slot.second + value_size(slot.first));
    Bytes data(size, 0xff);
    for (size_t i = 0; i < n; i++) {
        auto it = state.find(uint16_t(i));
        uint8_t s = it == state.end() ? 1 : it->second.first;
        bitmap[i / 4] &= uint8_t(~(3 << (2 * (i % 4))));
        bitmap[i / 4] |= uint8_t((s & 3) << (2 * (i % 4)));
        if (!(s & 1)) {
            auto slot = slots.find(uint16_t(i));
            need(slot != slots.end(), "default value without a property slot");
            auto raw = write_value(slot->second.first & ~override_flag, it->second.second, heap);
            need(slot->second.second + raw.size() <= data.size(), "default value outside its slot");
            std::copy(raw.begin(), raw.end(), data.begin() + slot->second.second);
        }
    }
    bitmap.insert(bitmap.end(), data.begin(), data.end());
    return bitmap;
}

Bytes write_class_part(const ClassPart &c) {
    if (!c.name) {
        Bytes e;
        put32(e, 29);
        e.push_back(0);
        for (uint32_t v : {unmapped, 0U, 4U, 4U, 0U, 0x80000000U})
            put32(e, v);
        return e;
    }
    Heap heap;
    auto name = heap.string(*c.name);
    auto quals = write_qualifiers(c.qualifiers, heap);
    Bytes table;
    for (const auto &p : c.properties) {
        auto pn = name_ref(p.name, heap);
        // The definition block first, then the strings its qualifiers use.
        Heap sizing;
        const size_t size = 18 + write_qualifiers(p.qualifiers, sizing).size();
        auto at = heap.reserve(size);
        auto pq = write_qualifiers(p.qualifiers, heap);
        Bytes def;
        put32(def, p.type);
        put(def, p.index, 2);
        put32(def, p.offset);
        put32(def, p.level);
        put32(def, uint32_t(4 + pq.size()));
        def.insert(def.end(), pq.begin(), pq.end());
        need(def.size() == size, "property definition layout");
        std::copy(def.begin(), def.end(), heap.b.begin() + at);
        put32(table, pn);
        put32(table, at);
    }
    auto dv = write_defaults(c.state, c.slots, heap);
    Bytes body;
    body.push_back(c.flags);
    put32(body, name);
    put32(body, uint32_t(dv.size()));
    put32(body, uint32_t(4 + c.derivation.size()));
    body.insert(body.end(), c.derivation.begin(), c.derivation.end());
    put32(body, uint32_t(4 + quals.size()));
    body.insert(body.end(), quals.begin(), quals.end());
    put32(body, uint32_t(c.properties.size()));
    body.insert(body.end(), table.begin(), table.end());
    body.insert(body.end(), dv.begin(), dv.end());
    put32(body, 0x80000000 | uint32_t(heap.b.size()));
    body.insert(body.end(), heap.b.begin(), heap.b.end());
    Bytes out;
    put32(out, uint32_t(4 + body.size()));
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

std::vector<Method> read_method_part(View b, size_t p, size_t &end);
std::optional<EmbeddedObject> read_object(View b, size_t p) {
    auto total = u32(b, p);
    if (!total)
        return std::nullopt; // an empty parameter set
    EmbeddedObject o;
    o.flags = uint8_t(get(b, p + 4, 1));
    size_t q = p + 5;
    if (o.flags & 0x04) {
        o.server = heap_string(b, q, &q);
        o.name_space = heap_string(b, q, &q);
    }
    while (q < p + total) {
        size_t e;
        auto cls = read_class_part(b, q, e);
        auto methods = read_method_part(b, e, q);
        o.parts.emplace_back(std::move(cls), std::move(methods));
        need(o.parts.size() <= 64, "deep embedded object");
    }
    // The length leaves out the final method part's empty heap marker.
    need(q == p + total || (q == p + total + 4 && u32(b, q - 4) == 0x80000000), "embedded object length");
    o.raw.assign(b.begin() + p, b.begin() + q);
    return o;
}
std::vector<Method> read_method_part(View b, size_t p, size_t &end) {
    auto length = u32(b, p), count = u16(b, p + 4);
    need(length >= 12 && length <= b.size() - p, "method part length");
    end = p + length;
    size_t r = p + 8 + 24 * size_t(count);
    auto heap_len = u32(b, r);
    need(heap_len & 0x80000000, "method heap marker");
    auto heap = sub(b, r + 4, heap_len & 0x7fffffff);
    need(r + 4 + heap.size() == end, "method part extent");
    std::vector<Method> out;
    for (uint32_t i = 0; i < count; i++) {
        size_t e = p + 8 + 24 * size_t(i);
        Method m;
        m.name = heap_string(heap, u32(b, e));
        m.flags = u32(b, e + 4);
        m.origin = u32(b, e + 8);
        auto q = u32(b, e + 12), in = u32(b, e + 16), out_ref = u32(b, e + 20);
        auto ql = u32(heap, q);
        need(ql >= 4, "method qualifier length");
        m.qualifiers = read_qualifiers(heap, q + 4, q + ql, heap);
        if (in != unmapped)
            m.in = read_object(heap, in);
        if (out_ref != unmapped)
            m.out = read_object(heap, out_ref);
        out.push_back(std::move(m));
    }
    return out;
}

Bytes write_method_part(const std::vector<Method> &methods);
Bytes write_object(const EmbeddedObject &o) {
    if (!o.raw.empty())
        return o.raw;
    Bytes body{0x05};
    auto server = encoded_string(o.server), ns = encoded_string(o.name_space);
    body.insert(body.end(), server.begin(), server.end());
    body.insert(body.end(), ns.begin(), ns.end());
    for (const auto &[cls, methods] : o.parts) {
        // Microsoft's embedded parameter class parts carry spare heap space;
        // Windows reads exact-size parts too (boot-verified), so none is added.
        auto c = write_class_part(cls), m = write_method_part(methods);
        body.insert(body.end(), c.begin(), c.end());
        body.insert(body.end(), m.begin(), m.end());
    }
    Bytes out;
    put32(out, uint32_t(body.size())); // 4 + body - the final heap marker
    out.insert(out.end(), body.begin(), body.end());
    return out;
}
Bytes write_method_part(const std::vector<Method> &methods) {
    // repdrvfs lays each method out contiguously: its name, its qualifier set,
    // the strings that set references, then the in and out objects. Strings
    // are not shared between methods.
    Heap heap;
    Bytes table;
    for (const auto &m : methods) {
        auto name = heap.string(m.name);
        Heap sizing;
        const auto reserved = 4 + write_qualifiers(m.qualifiers, sizing).size();
        auto q = heap.reserve(reserved);
        auto quals = write_qualifiers(m.qualifiers, heap);
        Bytes qs;
        put32(qs, uint32_t(4 + quals.size()));
        qs.insert(qs.end(), quals.begin(), quals.end());
        need(qs.size() == reserved, "method qualifier layout");
        std::copy(qs.begin(), qs.end(), heap.b.begin() + q);
        // An absent parameter set is a zero-length object, never 0xffffffff
        // (repdrvfs-written records always reference an object).
        uint32_t refs[2]{};
        int k = 0;
        for (const auto *side : {&m.in, &m.out}) {
            refs[k++] = *side ? heap.blob(write_object(**side)) : heap.blob(Bytes(4, 0));
        }
        for (uint32_t v : {name, m.flags, m.origin, q, refs[0], refs[1]})
            put32(table, v);
    }
    Bytes body;
    put(body, methods.size(), 2);
    put(body, 0, 2);
    body.insert(body.end(), table.begin(), table.end());
    put32(body, 0x80000000 | uint32_t(heap.b.size()));
    body.insert(body.end(), heap.b.begin(), heap.b.end());
    Bytes out;
    put32(out, uint32_t(4 + body.size()));
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

bool is_address_part(const S &s) {
    return !s.empty() && s.size() <= 10 && s.find_first_not_of("0123456789") == S::npos;
}
std::array<uint32_t, 3> parse_address(const S &address) {
    std::array<uint32_t, 3> v{};
    size_t p = 0;
    for (int i = 0; i < 3; i++) {
        auto q = i < 2 ? address.find('.', p) : address.size();
        need(q != S::npos, "incomplete object address");
        auto part = address.substr(p, q - p);
        need(is_address_part(part), "invalid object address");
        auto n = std::stoull(part);
        need(n <= UINT32_MAX, "object address out of range");
        v[i] = uint32_t(n);
        p = q + 1;
    }
    need(v[1] && v[2] && v[2] <= 64U << 20, "invalid object address");
    return v;
}
} // namespace

uint32_t value_size(uint32_t type) {
    if (type & array_flag)
        return 4;
    switch (type & ~override_flag) {
    case 16:
    case 17: return 1;
    case 2:
    case 11:
    case 18:
    case 103: return 2;
    case 5:
    case 20:
    case 21: return 8;
    default: return 4;
    }
}

U16 widen(const std::string &s) {
    U16 out;
    for (size_t i = 0; i < s.size();) {
        uint32_t c = uint8_t(s[i]);
        int n = c < 0x80 ? 0 : c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
        need(n == 0 || c >= 0xc2, "invalid UTF-8");
        c &= n == 0 ? 0x7f : n == 1 ? 0x1f : n == 2 ? 0x0f : 0x07;
        need(i + n < s.size() + (n ? 0 : 1), "truncated UTF-8");
        for (int k = 1; k <= n; k++) {
            auto x = uint8_t(s[i + k]);
            need((x & 0xc0) == 0x80, "invalid UTF-8");
            c = c << 6 | (x & 0x3f);
        }
        i += n + 1;
        if (c >= 0x10000) {
            c -= 0x10000;
            out += char16_t(0xd800 | c >> 10);
            out += char16_t(0xdc00 | (c & 0x3ff));
        } else
            out += char16_t(c);
    }
    return out;
}
std::string narrow(const U16 &s) {
    std::string out;
    for (size_t i = 0; i < s.size(); i++) {
        uint32_t c = s[i];
        if (c >= 0xd800 && c < 0xdc00 && i + 1 < s.size() && s[i + 1] >= 0xdc00 && s[i + 1] < 0xe000)
            c = 0x10000 + ((c - 0xd800) << 10) + (s[++i] - 0xdc00);
        if (c < 0x80)
            out += char(c);
        else if (c < 0x800) {
            out += char(0xc0 | c >> 6);
            out += char(0x80 | (c & 0x3f));
        } else if (c < 0x10000) {
            out += char(0xe0 | c >> 12);
            out += char(0x80 | ((c >> 6) & 0x3f));
            out += char(0x80 | (c & 0x3f));
        } else {
            out += char(0xf0 | c >> 18);
            out += char(0x80 | ((c >> 12) & 0x3f));
            out += char(0x80 | ((c >> 6) & 0x3f));
            out += char(0x80 | (c & 0x3f));
        }
    }
    return out;
}
U16 folded(U16 s) {
    for (auto &c : s)
        if ((c >= 'A' && c <= 'Z') || (c >= 0xc0 && c <= 0xde && c != 0xd7))
            c += 32;
    return s;
}
bool same_name(const U16 &a, const U16 &b) { return folded(a) == folded(b); }

std::string name_hash(const U16 &name) {
    need(!name.empty() && name.size() <= 1024, "invalid name");
    Bytes utf;
    for (auto c : name) {
        need(c >= 32 && c < 127, "non-ASCII names are not supported");
        put(utf, c >= 'a' && c <= 'z' ? c - 32 : c, 2);
    }
    uint8_t h[32];
    unsigned n = 0;
    need(EVP_Digest(utf.data(), utf.size(), h, &n, EVP_sha256(), nullptr) && n == 32, "name hash");
    std::string out;
    for (auto x : h) {
        out += "0123456789ABCDEF"[x >> 4];
        out += "0123456789ABCDEF"[x & 15];
    }
    return out;
}

ClassRecord decode_class(View b) {
    ClassRecord r;
    auto n = u32(b, 0);
    need(n <= 1024, "superclass name length");
    for (uint32_t i = 0; i < n; i++)
        r.superclass += char16_t(u16(b, 4 + 2 * i));
    size_t p = 4 + 2 * size_t(n);
    r.timestamp = u64(b, p);
    size_t end;
    r.part = read_class_part(b, p + 8, end);
    need(r.part.name.has_value(), "class without a name");
    size_t stop;
    r.methods = read_method_part(b, end, stop);
    need(stop == b.size(), "trailing class record bytes");
    return r;
}

DefaultState decode_defaults(const ClassPart &part, const Slots &slots) {
    size_t n = slots.empty() ? 0 : size_t(slots.rbegin()->first) + 1;
    size_t bitmap = (2 * n + 7) / 8;
    View dv(part.defaults), heap(part.heap);
    DefaultState out;
    for (const auto &[i, slot] : slots) {
        uint8_t state = (get(dv, i / 4, 1) >> (2 * (i % 4))) & 3;
        Value v;
        if (!(state & 1)) {
            size_t p = bitmap + slot.second;
            if (state & 2) {
                // An inherited value comes from the parent; some subclass records
                // (e.g. of __EventConsumer) keep a stale heap reference here.
                try {
                    v = read_value(slot.first & ~override_flag, dv, p, heap);
                } catch (const std::runtime_error &) {
                    v = {};
                }
            } else
                v = read_value(slot.first & ~override_flag, dv, p, heap);
        }
        out.emplace(i, std::make_pair(state, std::move(v)));
    }
    return out;
}

Bytes encode_class(const ClassRecord &r) {
    Bytes out;
    put32(out, uint32_t(r.superclass.size()));
    for (auto c : r.superclass)
        put(out, c, 2);
    put(out, r.timestamp, 8);
    auto c = write_class_part(r.part), m = write_method_part(r.methods);
    out.insert(out.end(), c.begin(), c.end());
    out.insert(out.end(), m.begin(), m.end());
    return out;
}

// -- repository ----------------------------------------------------------------------------
Repository::Repository(std::vector<std::optional<Bytes>> mappings, Bytes idx, Bytes objects)
    : raw_maps(std::move(mappings)), index_bytes(std::move(idx)), object_bytes(std::move(objects)) {
    need(index_bytes.size() % block == 0 && object_bytes.size() % block == 0, "page file size");
    bool any = false;
    uint32_t max_id = 0, max_version = 0, min_id = UINT32_MAX;
    for (size_t f = 0; f < raw_maps.size(); f++) {
        if (!raw_maps[f]) {
            maps.emplace_back();
            continue;
        }
        View m(*raw_maps[f]);
        Mapping g;
        size_t pos = 0;
        for (auto *s : {&g.data, &g.index}) {
            need(u32(m, pos) == 0xabcd, "unsupported mapping header");
            s->version = u32(m, pos + 4);
            s->id = u32(m, pos + 8);
            s->prev = u32(m, pos + 12);
            s->pages = u32(m, pos + 16);
            auto n = u32(m, pos + 20);
            need(n <= 1U << 20 && s->pages <= 1U << 20, "oversized page map");
            pos += 24;
            for (uint32_t i = 0; i < n; i++, pos += 24) {
                std::array<uint32_t, 6> e;
                for (int k = 0; k < 6; k++)
                    e[k] = u32(m, pos + 4 * k);
                s->entries.push_back(e);
            }
            auto nfree = u32(m, pos);
            need(nfree <= 1U << 20, "oversized free list");
            pos += 4;
            for (uint32_t i = 0; i < nfree; i++, pos += 4)
                s->free.push_back(u32(m, pos));
            need(u32(m, pos) == 0xdcba, "bad mapping footer");
            pos += 4;
        }
        need(g.data.id == g.index.id && g.data.version == g.index.version, "mixed mapping generations");
        if (m.size() - pos == 4)
            g.trailer = u32(m, pos);
        else
            need(pos == m.size(), "unexpected mapping trailer");
        if (!any || g.data.id > max_id) {
            max_id = g.data.id;
            current = f;
        }
        if (!any || g.data.id < min_id) {
            min_id = g.data.id;
            target = f;
        }
        max_version = std::max(max_version, g.data.version);
        any = true;
        maps.push_back(std::move(g));
    }
    need(any, "no mapping generation");
    need(maps[current]->trailer.value_or(1) == 1, "newest mapping is not marked current");
    new_id = max_id + 1;
    for (auto [mine, theirs] : {std::pair{&data, &maps[current]->data}, {&index, &maps[current]->index}}) {
        *mine = *theirs;
        mine->version = max_version + 1;
        mine->id = new_id;
        mine->prev = theirs->id;
    }
    // A section may count free pages past its file end (DISM leaves INDEX.BTR
    // one page short of its map; the 26100.1 arm64 base is two short, both on
    // the free list). page() checks every page actually read, and write_page
    // appends past both.
    for (auto [s, bytes] : {std::pair{&data, &object_bytes}, {&index, &index_bytes}}) {
        const std::set<uint32_t> free(s->free.begin(), s->free.end());
        for (auto p = uint32_t(bytes->size() / block); p < s->pages; p++)
            need(free.contains(p), "mapping refers beyond the page files");
    }
    need(!index.entries.empty() && root() < index.entries.size(), "missing index root");
}

uint32_t Repository::root() const { return index.entries.at(0)[3]; }

Bytes Repository::page(bool is_index, uint32_t logical) const {
    const auto &s = is_index ? index : data;
    need(logical < s.entries.size(), "unmapped logical page");
    auto phys = s.entries[logical][0];
    need(phys != unmapped, "logical page has no physical page");
    phys &= 0x3fffffff;
    const auto &buf = is_index ? index_bytes : object_bytes;
    need(size_t(phys) * block + block <= buf.size(), "physical page outside its file");
    return Bytes(buf.begin() + size_t(phys) * block, buf.begin() + size_t(phys + 1) * block);
}

void Repository::write_page(bool is_index, uint32_t logical, View pg, uint32_t free_bytes) {
    need(pg.size() == block, "page size");
    auto &s = is_index ? index : data;
    auto &buf = is_index ? index_bytes : object_bytes;
    need(logical < s.entries.size(), "unmapped logical page");
    auto &written = is_index ? written_index : written_data;
    auto &e = s.entries[logical];
    // A page this generation already wrote is overwritten in place: no
    // committed mapping refers to it (a language pack's thousands of class
    // inserts otherwise copy each index page again and again).
    if (e[0] != unmapped && written.contains(e[0] & 0x3fffffff)) {
        const size_t at = size_t(e[0] & 0x3fffffff) * block;
        need(at + block <= buf.size(), "physical page outside its file");
        std::copy(pg.begin(), pg.end(), buf.begin() + at);
        e[1] = page_checksum(pg);
        e[2] = free_bytes;
        e[5] = new_id;
        dirty = true;
        return;
    }
    // Every other written page lands past the file end: nothing a previous
    // generation references is ever overwritten.
    auto phys = uint32_t(std::max<size_t>(s.pages, buf.size() / block));
    need(phys < 0x3fffffff, "page file too large");
    buf.resize(size_t(phys) * block);
    buf.insert(buf.end(), pg.begin(), pg.end());
    s.pages = phys + 1;
    written.insert(phys);
    if (e[0] != unmapped) {
        s.free.push_back(e[0] & 0x3fffffff);
        e[0] = phys | (e[0] & 0xc0000000);
    } else
        e[0] = phys;
    e[1] = page_checksum(pg);
    e[2] = free_bytes;
    e[5] = new_id;
    dirty = true;
}

Repository::IndexPage Repository::index_page(uint32_t logical) const {
    auto b = page(true, logical);
    View v(b);
    need(u32(v, 0) == 0xaccc && u32(v, 4) == logical, "wrong active index page");
    auto n = u32(v, 16);
    need(n <= block / 4, "invalid key count");
    IndexPage p;
    size_t q = 20 + 4 * size_t(n);
    for (uint32_t i = 0; i <= n; i++, q += 4)
        p.children.push_back(u32(v, q));
    auto refs = q;
    q += 2 * size_t(n);
    auto ndefs = u16(v, q);
    auto defs = q + 2;
    q += 2 + 2 * size_t(ndefs);
    auto nstr = u16(v, q);
    auto offs = q + 2;
    q += 2 + 2 * (size_t(nstr) + 1);
    auto strings = v.subspan(std::min(q, v.size()));
    for (uint32_t i = 0; i < n; i++) {
        auto def = u16(v, refs + 2 * i);
        need(def < ndefs, "bad index definition");
        auto parts = u16(v, defs + 2 * def);
        need(parts && parts <= 64 && def + 1 + parts <= ndefs, "bad index definition");
        S key;
        for (uint32_t j = 0; j < parts; j++) {
            auto part = u16(v, defs + 2 * (def + 1 + j));
            need(part < nstr, "invalid index string reference");
            auto off = u16(v, offs + 2 * part);
            need(off < strings.size(), "key outside string table");
            auto rest = strings.subspan(off);
            auto end = std::find(rest.begin(), rest.end(), 0);
            need(end != rest.end() && end != rest.begin(), "unterminated index key");
            if (j)
                key += '/';
            key.append(rest.begin(), end);
        }
        need(p.keys.empty() || p.keys.back() < key, "unsorted or duplicate index key");
        p.keys.push_back(std::move(key));
    }
    return p;
}

namespace {
std::optional<Bytes> serialize_index_page(uint32_t logical, const std::vector<S> &keys,
                                          const std::vector<uint32_t> &children) {
    need(children.size() == keys.size() + 1, "index page shape");
    std::vector<S> strings;
    std::map<S, uint16_t> ids;
    std::vector<uint16_t> defs, refs;
    for (const auto &k : keys) {
        refs.push_back(uint16_t(defs.size()));
        std::vector<S> parts;
        for (size_t p = 0;;) {
            auto q = k.find('/', p);
            parts.push_back(k.substr(p, q == S::npos ? S::npos : q - p));
            if (q == S::npos)
                break;
            p = q + 1;
        }
        defs.push_back(uint16_t(parts.size()));
        for (const auto &part : parts) {
            auto [it, fresh] = ids.emplace(part, uint16_t(strings.size()));
            if (fresh)
                strings.push_back(part);
            defs.push_back(it->second);
        }
    }
    Bytes text;
    std::vector<uint16_t> offs;
    for (const auto &s : strings) {
        offs.push_back(uint16_t(text.size()));
        text.insert(text.end(), s.begin(), s.end());
        text.push_back(0);
    }
    offs.push_back(uint16_t(text.size()));
    Bytes out;
    for (uint32_t v : {0xacccU, logical, 0U, 0U, uint32_t(keys.size())})
        put32(out, v);
    out.resize(out.size() + 4 * keys.size()); // per-key reserved u32, always 0
    for (auto c : children)
        put32(out, c);
    for (auto r : refs)
        put(out, r, 2);
    put(out, defs.size(), 2);
    for (auto d : defs)
        put(out, d, 2);
    put(out, strings.size(), 2);
    for (auto o : offs)
        put(out, o, 2);
    out.insert(out.end(), text.begin(), text.end());
    if (out.size() > block || text.size() > 0xffff)
        return std::nullopt;
    out.resize(block);
    return out;
}
} // namespace

void Repository::store_index_page(uint32_t logical, IndexPage p) {
    if (auto b = serialize_index_page(logical, p.keys, p.children)) {
        write_page(true, logical, *b, 0);
        return;
    }
    need(false, "index page overflow needs a split");
}

Repository::Path Repository::locate(const S &key) const {
    Path path;
    auto lp = root();
    std::set<uint32_t> seen;
    for (;;) {
        need(seen.insert(lp).second && seen.size() < 64, "index cycle or excessive depth");
        auto p = index_page(lp);
        auto it = std::lower_bound(p.keys.begin(), p.keys.end(), key);
        size_t i = size_t(it - p.keys.begin());
        path.nodes.emplace_back(lp, i);
        if (it != p.keys.end() && *it == key) {
            path.found = true;
            return path;
        }
        auto child = p.children[i];
        if (!child || child == unmapped)
            return path;
        lp = child;
    }
}

std::vector<S> Repository::keys(const S &prefix) const {
    std::vector<S> out;
    S upper = prefix + '\x7f';
    std::set<uint32_t> visited;
    auto visit = [&](auto &self, uint32_t lp, unsigned depth) -> void {
        need(depth < 64 && visited.insert(lp).second, "index cycle or excessive depth");
        auto p = index_page(lp);
        for (size_t i = 0; i <= p.keys.size(); i++) {
            auto child = p.children[i];
            if (child && child != unmapped && (!i || p.keys[i - 1] < upper) &&
                (i == p.keys.size() || p.keys[i] >= prefix))
                self(self, child, depth + 1);
            if (i < p.keys.size() && p.keys[i].starts_with(prefix))
                out.push_back(p.keys[i]);
        }
    };
    visit(visit, root(), 0);
    return out;
}

Bytes Repository::record(const S &address) const {
    auto [logical, id, size] = parse_address(address);
    auto pg = page(false, logical);
    View v(pg);
    size_t p = 0, off = 0;
    for (;; p += 16) {
        need(p + 16 <= block, "object table overrun");
        uint32_t rid = u32(v, p), at = u32(v, p + 4), n = u32(v, p + 8), crc = u32(v, p + 12);
        if (!(rid | at | n | crc))
            break;
        if (rid == id) {
            need(n == size && at >= 16 && at < block, "object length differs");
            off = at;
        }
    }
    need(off && off >= p + 16, "object missing from its page");
    Bytes out(pg.begin() + off, pg.begin() + std::min<size_t>(block, off + size));
    while (out.size() < size) {
        need(logical + 1 < data.entries.size(), "object continuation outside the map");
        auto next = page(false, ++logical);
        out.insert(out.end(), next.begin(), next.begin() + std::min<size_t>(block, size - out.size()));
    }
    return out;
}

std::optional<std::pair<S, Bytes>> Repository::class_definition(const U16 &ns, const U16 &name) const {
    auto prefix = "NS_" + name_hash(ns) + "/CD_" + name_hash(name) + ".";
    auto found = keys(prefix);
    need(found.size() <= 1, "ambiguous active class");
    if (found.empty())
        return std::nullopt;
    return std::make_pair(found[0], record(found[0].substr(prefix.size())));
}

void Repository::remove_object(const S &address) {
    auto [logical, id, size] = parse_address(address);
    auto pg = page(false, logical);
    View v(pg);
    std::vector<std::pair<std::array<uint32_t, 4>, Bytes>> keep;
    bool removed = false;
    for (size_t p = 0;; p += 16) {
        need(p + 16 <= block, "object table overrun");
        std::array<uint32_t, 4> row{u32(v, p), u32(v, p + 4), u32(v, p + 8), u32(v, p + 12)};
        if (!(row[0] | row[1] | row[2] | row[3]))
            break;
        if (row[0] == id) {
            need(row[2] == size && !removed, "object length differs");
            removed = true;
            if (size_t(row[1]) + size > block) // a spanned record: free its continuation pages
                for (size_t extra = 1; extra <= (row[1] + size - 1) / block; extra++) {
                    need(logical + extra < data.entries.size(), "object continuation outside the map");
                    auto &e = data.entries[logical + extra];
                    if (e[0] != unmapped)
                        data.free.push_back(e[0] & 0x3fffffff);
                    e = {unmapped, 0, 0, 0, new_id, new_id};
                }
            continue;
        }
        need(size_t(row[1]) + row[2] <= block, "a spanned record must be the last in its page");
        keep.emplace_back(row, Bytes(pg.begin() + row[1], pg.begin() + row[1] + row[2]));
    }
    need(removed, "object not found");
    Bytes out;
    size_t start = 16 * (keep.size() + 1), used = 0;
    for (auto &[row, blob] : keep) {
        row[1] = uint32_t(start + used);
        row[2] = uint32_t(blob.size());
        row[3] = 0;
        for (auto f : row)
            put32(out, f);
        used += blob.size();
    }
    out.resize(out.size() + 16);
    for (const auto &[row, blob] : keep)
        out.insert(out.end(), blob.begin(), blob.end());
    need(out.size() <= block, "object page overflow");
    auto free_bytes = uint32_t(block - out.size());
    out.resize(block);
    write_page(false, logical, out, free_bytes);
}

S Repository::add_object(View blob) {
    need(!blob.empty() && blob.size() <= 32U << 20, "object size");
    // A fresh record id, deterministic for reproducible output.
    uint32_t id = 0;
    {
        uint8_t h[32];
        unsigned n = 0;
        need(EVP_Digest(blob.data(), blob.size(), h, &n, EVP_sha256(), nullptr) && n == 32, "record hash");
        id = (uint32_t(h[0]) | uint32_t(h[1]) << 8 | uint32_t(h[2]) << 16 | uint32_t(h[3] & 0x7f) << 24) | 1;
        while (!used_ids.insert(id).second)
            id = ((id + 2) & 0x7fffffff) | 1;
    }
    constexpr size_t head = 32; // one table row and the terminator
    auto span = std::max<size_t>(1, (head + blob.size() + block - 1) / block);
    // A record that fits joins a page this generation created (first fit):
    // the page is rewritten in place with one more table row.
    if (span == 1)
        for (size_t k = 0; k < open_pages.size(); k++) {
            const auto logical = open_pages[k];
            if (data.entries[logical][2] < blob.size() + 16)
                continue;
            auto pg = page(false, logical);
            View v(pg);
            std::vector<std::pair<uint32_t, Bytes>> rows;
            for (size_t p = 0;; p += 16) {
                need(p + 16 <= block, "object table overrun");
                const uint32_t rid = u32(v, p), off = u32(v, p + 4), len = u32(v, p + 8);
                if (!(rid | off | len | u32(v, p + 12)))
                    break;
                need(size_t(off) + len <= block, "packed record outside its page");
                rows.emplace_back(rid, Bytes(pg.begin() + off, pg.begin() + off + len));
            }
            rows.emplace_back(id, Bytes(blob.begin(), blob.end()));
            Bytes out;
            size_t at = 16 * (rows.size() + 1);
            for (const auto &[rid, b] : rows) {
                for (uint32_t f : {rid, uint32_t(at), uint32_t(b.size()), 0U})
                    put32(out, f);
                at += b.size();
            }
            out.resize(out.size() + 16);
            for (const auto &[rid, b] : rows)
                out.insert(out.end(), b.begin(), b.end());
            need(out.size() <= block, "object page overflow");
            const auto free_bytes = uint32_t(block - out.size());
            out.resize(block);
            write_page(false, logical, out, free_bytes);
            // A page too full for another small record leaves the list.
            if (free_bytes < 64) {
                open_pages[k] = open_pages.back();
                open_pages.pop_back();
            }
            return std::to_string(logical) + "." + std::to_string(id) + "." + std::to_string(blob.size());
        }
    auto first = uint32_t(data.entries.size());
    for (size_t k = 0; k < span; k++)
        data.entries.push_back({unmapped, 0, 0, 0, new_id, new_id});
    Bytes image;
    for (uint32_t v : {id, uint32_t(head), uint32_t(blob.size()), 0U})
        put32(image, v);
    image.resize(head);
    image.insert(image.end(), blob.begin(), blob.end());
    image.resize(span * block);
    for (size_t k = 0; k < span; k++)
        write_page(false, uint32_t(first + k), View(image).subspan(k * block, block),
                   span == 1 ? uint32_t(block - head - blob.size()) : 0);
    if (span == 1)
        open_pages.push_back(first);
    return std::to_string(first) + "." + std::to_string(id) + "." + std::to_string(blob.size());
}

void Repository::replace_key(const S &old_key, const S &new_key) {
    auto path = locate(old_key);
    need(path.found, "missing index key");
    auto [lp, i] = path.nodes.back();
    auto p = index_page(lp);
    p.keys[i] = new_key;
    need((!i || p.keys[i - 1] < new_key) && (i + 1 == p.keys.size() || new_key < p.keys[i + 1]),
         "replacement changes the key order");
    store_index_page(lp, std::move(p));
}

void Repository::remove_key(const S &key) {
    auto path = locate(key);
    need(path.found, "missing index key");
    auto [lp, i] = path.nodes.back();
    auto p = index_page(lp);
    // A child slot is empty when it is 0 (the base root page) or unmapped (leaves).
    auto empty = [](uint32_t c) { return !c || c == unmapped; };
    // The key goes with an empty child beside it; a page keeps one key at least
    // (pages are not merged).
    auto drop = [&](IndexPage &page, size_t k) {
        need(page.keys.size() > 1, "index page would become empty");
        if (empty(page.children[k + 1]))
            page.children.erase(page.children.begin() + ptrdiff_t(k + 1));
        else {
            need(empty(page.children[k]), "index key between two subtrees");
            page.children.erase(page.children.begin() + ptrdiff_t(k));
        }
        page.keys.erase(page.keys.begin() + ptrdiff_t(k));
    };
    if (empty(p.children[i]) || empty(p.children[i + 1])) {
        drop(p, i);
        store_index_page(lp, std::move(p));
        return;
    }
    // Between two subtrees: the left subtree's last key takes its place.
    uint32_t at = p.children[i];
    auto q = index_page(at);
    for (size_t depth = 0; !empty(q.children.back()); depth++) {
        need(depth < 64, "index too deep");
        at = q.children.back();
        q = index_page(at);
    }
    p.keys[i] = q.keys.back();
    drop(q, q.keys.size() - 1);
    store_index_page(at, std::move(q));
    store_index_page(lp, std::move(p));
}

void Repository::insert_key(const S &key) {
    auto path = locate(key);
    need(!path.found, "duplicate index key");
    auto [lp, i] = path.nodes.back();
    auto p = index_page(lp);
    // A key goes where its descent ends: a leaf, or an internal page whose
    // child at that slot is empty (the base root page ends with a 0 child).
    if (p.children[i] && p.children[i] != unmapped) {
        S detail;
        for (size_t c = 0; c < p.children.size(); ++c)
            detail += (c == i ? " [" : " ") + std::to_string(int64_t(p.children[c] == unmapped ? -1 : p.children[c])) +
                      (c == i ? "]" : "");
        throw std::runtime_error("WMI repository: insertion below an existing child: page " + std::to_string(lp) +
                                 " children" + detail);
    }
    p.keys.insert(p.keys.begin() + i, key);
    const auto empty = p.children[i]; // 0 in the base root page, unmapped in leaves
    p.children.insert(p.children.begin() + i, empty);
    if (serialize_index_page(lp, p.keys, p.children)) {
        store_index_page(lp, std::move(p));
        return;
    }
    // Split upwards: the left half stays in place, the median moves to the
    // parent and the right half gets a new logical page.
    auto nodes = path.nodes;
    for (;;) {
        size_t mid = p.keys.size() / 2;
        IndexPage left, right;
        left.keys.assign(p.keys.begin(), p.keys.begin() + mid);
        left.children.assign(p.children.begin(), p.children.begin() + mid + 1);
        right.keys.assign(p.keys.begin() + mid + 1, p.keys.end());
        right.children.assign(p.children.begin() + mid + 1, p.children.end());
        auto median = p.keys[mid];
        auto right_lp = uint32_t(index.entries.size());
        index.entries.push_back({unmapped, 0, 0, 0, new_id, new_id});
        store_index_page(lp, std::move(left));
        store_index_page(right_lp, std::move(right));
        nodes.pop_back();
        if (nodes.empty()) {
            auto new_root = uint32_t(index.entries.size());
            index.entries.push_back({unmapped, 0, 0, 0, new_id, new_id});
            IndexPage r;
            r.keys = {median};
            r.children = {lp, right_lp};
            store_index_page(new_root, std::move(r));
            index.entries[0][3] = new_root;
            return;
        }
        auto [parent, slot] = nodes.back();
        p = index_page(parent);
        need(p.children[slot] == lp, "index path changed");
        p.keys.insert(p.keys.begin() + slot, median);
        p.children.insert(p.children.begin() + slot + 1, right_lp);
        lp = parent;
        if (serialize_index_page(lp, p.keys, p.children)) {
            store_index_page(lp, std::move(p));
            return;
        }
    }
}

Repository::Files Repository::commit() const {
    Files f;
    f.index = index_bytes;
    f.objects = object_bytes;
    auto build = [](const Section &d, const Section &x, std::optional<uint32_t> trailer) {
        Bytes out;
        for (const auto *s : {&d, &x}) {
            for (uint32_t v : {0xabcdU, s->version, s->id, s->prev, s->pages, uint32_t(s->entries.size())})
                put32(out, v);
            for (const auto &e : s->entries)
                for (auto v : e)
                    put32(out, v);
            put32(out, uint32_t(s->free.size()));
            for (auto v : s->free)
                put32(out, v);
            put32(out, 0xdcba);
        }
        if (trailer)
            put32(out, *trailer);
        return out;
    };
    // repdrvfs stamps every entry of a generation with its id (field 4) and
    // rejects a mapping whose entries carry another generation's id.
    auto stamped = [&](Section s) {
        for (auto &e : s.entries)
            e[4] = new_id;
        return s;
    };
    for (size_t i = 0; i < maps.size(); i++) {
        if (!maps[i])
            f.mappings.emplace_back();
        else if (i == target)
            f.mappings.push_back(build(stamped(data), stamped(index), 1));
        else if (i == current)
            f.mappings.push_back(build(maps[i]->data, maps[i]->index, 0));
        else
            f.mappings.push_back(raw_maps[i]);
    }
    return f;
}
} // namespace wmi

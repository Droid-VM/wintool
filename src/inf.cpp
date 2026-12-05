#include "inf.hpp"
#include <stdexcept>

std::string inf_fold(std::string s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c = char(c + 32);
    return s;
}
namespace {
void need(bool ok, const std::string &why) {
    if (!ok)
        throw std::runtime_error("INF: " + why);
}
void utf8(std::string &out, uint32_t c) {
    if (c < 0x80)
        out += char(c);
    else if (c < 0x800) {
        out += char(0xc0 | c >> 6);
        out += char(0x80 | (c & 0x3f));
    } else if (c < 0x10000) {
        out += char(0xe0 | c >> 12);
        out += char(0x80 | (c >> 6 & 0x3f));
        out += char(0x80 | (c & 0x3f));
    } else {
        out += char(0xf0 | c >> 18);
        out += char(0x80 | (c >> 12 & 0x3f));
        out += char(0x80 | (c >> 6 & 0x3f));
        out += char(0x80 | (c & 0x3f));
    }
}
// UTF-16LE (a BOM, or NUL high bytes in the first characters) or UTF-8.
std::string decode(std::span<const uint8_t> b) {
    need(b.size() <= (64U << 20), "file too large");
    const bool bom16 = b.size() >= 2 && b[0] == 0xff && b[1] == 0xfe;
    const bool guess16 = !bom16 && b.size() >= 4 && b[1] == 0 && b[3] == 0 && b[0] && b[2];
    std::string out;
    if (bom16 || guess16) {
        need(b.size() % 2 == 0, "odd UTF-16 length");
        for (size_t i = bom16 ? 2 : 0; i < b.size(); i += 2) {
            uint32_t c = b[i] | b[i + 1] << 8;
            if (c >= 0xd800 && c < 0xdc00 && i + 3 < b.size()) {
                uint32_t lo = b[i + 2] | b[i + 3] << 8;
                need(lo >= 0xdc00 && lo < 0xe000, "unpaired UTF-16 surrogate");
                c = 0x10000 + ((c - 0xd800) << 10) + (lo - 0xdc00);
                i += 2;
            }
            utf8(out, c);
        }
        return out;
    }
    size_t start = b.size() >= 3 && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf ? 3 : 0;
    return std::string(b.begin() + start, b.end());
}
std::string trim(const std::string &s) {
    size_t a = s.find_first_not_of(" \t\r\n"), z = s.find_last_not_of(" \t\r\n");
    return a == std::string::npos ? std::string() : s.substr(a, z - a + 1);
}
// Split one logical line into fields at commas outside quotes; strip quotes.
void split(const std::string &text, InfLine &line) {
    std::string field;
    bool in_quotes = false, was_quoted = false;
    auto flush = [&] {
        line.fields.push_back(was_quoted ? field : trim(field));
        line.quoted.push_back(was_quoted);
        field.clear();
        was_quoted = false;
    };
    for (size_t i = 0; i < text.size(); i++) {
        char c = text[i];
        if (c == '"') {
            if (in_quotes && i + 1 < text.size() && text[i + 1] == '"') {
                field += '"';
                i++;
            } else {
                if (!in_quotes && trim(field).empty())
                    field.clear();
                in_quotes = !in_quotes;
                was_quoted = true;
            }
            continue;
        }
        if (c == ',' && !in_quotes) {
            flush();
            continue;
        }
        if (!in_quotes && was_quoted && (c == ' ' || c == '\t'))
            continue; // blanks after a closing quote
        field += c;
    }
    // SetupAPI ends an unterminated quote at the end of the line (qcwlancol8480:
    // 11b = "02 - 11b).
    flush();
}
} // namespace

Inf::Inf(std::span<const uint8_t> bytes) {
    const auto text = decode(bytes);
    std::vector<InfLine> *current = nullptr;
    std::string logical;
    size_t pos = 0;
    while (pos <= text.size()) {
        auto end = text.find('\n', pos);
        std::string raw = text.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
        pos = end == std::string::npos ? text.size() + 1 : end + 1;
        // Drop a comment outside quotes.
        bool q = false;
        for (size_t i = 0; i < raw.size(); i++) {
            if (raw[i] == '"')
                q = !q;
            else if (raw[i] == ';' && !q) {
                raw.resize(i);
                break;
            }
        }
        auto t = trim(raw);
        // A trailing backslash continues the logical line.
        if (!t.empty() && t.back() == '\\' && !(t.size() >= 2 && t[t.size() - 2] == '\\')) {
            logical += t.substr(0, t.size() - 1);
            continue;
        }
        logical += t;
        auto l = trim(logical);
        logical.clear();
        if (l.empty())
            continue;
        if (l.front() == '[') {
            auto close = l.find(']');
            need(close != std::string::npos, "unterminated section name: " + l);
            auto name = trim(l.substr(1, close - 1));
            auto key = inf_fold(name);
            if (!sections.contains(key))
                order.push_back(name);
            current = &sections[key];
            continue;
        }
        if (!current)
            continue; // text before the first section
        InfLine line;
        // '=' outside quotes separates the key.
        size_t eq = std::string::npos;
        q = false;
        for (size_t i = 0; i < l.size(); i++) {
            if (l[i] == '"')
                q = !q;
            else if (l[i] == '=' && !q) {
                eq = i;
                break;
            }
        }
        if (eq != std::string::npos) {
            line.has_key = true;
            InfLine k;
            split(l.substr(0, eq), k);
            line.key = k.fields.empty() ? std::string() : k.fields[0];
            split(l.substr(eq + 1), line);
        } else
            split(l, line);
        current->push_back(std::move(line));
    }
    if (auto *s = section("Strings"))
        for (const auto &line : *s)
            if (line.has_key && !line.key.empty())
                strings[inf_fold(line.key)] = line.fields.empty() ? std::string() : line.fields[0];
}
const std::vector<InfLine> *Inf::section(const std::string &name) const {
    auto it = sections.find(inf_fold(name));
    return it == sections.end() ? nullptr : &it->second;
}
std::string Inf::value(const std::string &sec, const std::string &key) const {
    if (auto *s = section(sec))
        for (const auto &line : *s)
            if (line.has_key && inf_fold(line.key) == inf_fold(key))
                return line.fields.empty() ? std::string() : line.fields[0];
    return {};
}
bool Inf::has_string(const std::string &key) const {
    return strings.contains(inf_fold(key));
}
std::string Inf::string(const std::string &key) const {
    auto it = strings.find(inf_fold(key));
    need(it != strings.end(), "undefined string %" + key + "%");
    return it->second;
}
std::string Inf::expand(const std::string &text) const {
    std::string out;
    for (size_t i = 0; i < text.size(); i++) {
        if (text[i] != '%') {
            out += text[i];
            continue;
        }
        auto close = text.find('%', i + 1);
        need(close != std::string::npos, "unterminated %string% in: " + text);
        if (close == i + 1)
            out += '%';
        else
            out += string(text.substr(i + 1, close - i - 1));
        i = close;
    }
    return out;
}

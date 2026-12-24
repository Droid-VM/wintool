#include "csi_identity.hpp"
#include <array>
#include <stdexcept>

namespace {
constexpr uint64_t factor = 0x1fffffff7ULL;
char fold(char c) {
    if (static_cast<unsigned char>(c) >= 128 || static_cast<unsigned char>(c) < 32)
        throw std::runtime_error("unsupported non-ASCII CSI identifier");
    return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}
std::string field(std::string_view value, size_t limit) {
    std::string out;
    for (char c : value) {
        if (c == ' ' || c == '(' || c == ')')
            continue;
        if (c == '/' || c == '\\' || c == ':')
            throw std::runtime_error("invalid CSI key field");
        out += fold(c);
    }
    if (limit && out.size() > limit) {
        size_t side = limit / 2 - 1;
        out = out.substr(0, side) + ".." + out.substr(out.size() - side);
    }
    return out;
}
std::string suffix(uint64_t n) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string s(16, '0');
    for (size_t i = s.size(); i;) {
        s[--i] = digits[n & 15];
        n >>= 4;
    }
    return s;
}
} // namespace
uint64_t csi_string_hash(std::string_view text) {
    // RtlHashEncodedLBlob uses four independently wrapping 32-bit lanes.
    std::array<uint32_t, 4> lanes{};
    size_t pos = 0;
    for (char c : text) {
        auto &lane = lanes[pos++ & 3];
        lane = lane * 65599U + static_cast<unsigned char>(fold(c));
    }
    uint64_t h = 0;
    for (auto lane : lanes)
        h = h * factor + lane;
    return h;
}
uint64_t CsiIdentity::hash() const {
    uint64_t h = 0;
    auto add = [&](std::string_view key, const std::string &value) {
        if (!value.empty())
            h = (h + csi_string_hash(key)) * factor + csi_string_hash(value);
    };
    add("name", name);
    if (language != "neutral")
        add("culture", language);
    add("typeName", type_name);
    add("type", type);
    add("version", version);
    add("publicKeyToken", token);
    add("processorArchitecture", arch);
    add("versionScope", scope);
    return h;
}
std::string CsiIdentity::store_name() const {
    auto lang = language.empty() || language == "neutral" ? "none" : field(language, 8);
    return field(arch, 0) + "_" + field(name, 40) + "_" + field(token, 0) + "_" + field(version, 0) +
           "_" + lang + "_" + suffix(hash());
}
std::string CsiIdentity::family_name() const {
    CsiIdentity family = *this;
    family.version.clear();
    auto lang = language.empty() || language == "neutral" ? "none" : field(language, 8);
    return field(arch, 0) + "_" + field(name, 40) + "_" + field(token, 0) + "_" + lang + "_" +
           suffix(family.hash());
}
std::string CsiIdentity::deployment_name() const {
    return field(name, 24) + "_" + field(token, 0) + "_" + field(version, 0) + "_" + suffix(hash());
}
std::string CsiIdentity::app_id() const {
    std::string s = name;
    auto add = [&](const char *k, const std::string &v) {
        if (!v.empty())
            s += ", " + std::string(k) + "=" + v;
    };
    add("Culture", language.empty() ? "neutral" : language);
    add("Type", type);
    add("Version", version);
    add("PublicKeyToken", token);
    add("ProcessorArchitecture", arch);
    add("versionScope", field(scope, 0) == "nonsxs" ? "NonSxS" : scope);
    if (!type_name.empty())
        throw std::runtime_error("CSI typeName app-id serialization not supported");
    return s;
}
CsiIdentity CsiIdentity::from_app_id(const std::string &text) {
    CsiIdentity id;
    size_t at = text.find(", ");
    id.name = text.substr(0, at);
    while (at != std::string::npos) {
        const size_t from = at + 2;
        at = text.find(", ", from);
        const auto item = text.substr(from, at == std::string::npos ? at : at - from);
        const auto eq = item.find('=');
        if (eq == std::string::npos)
            throw std::runtime_error("unsupported component identity: " + text);
        const auto key = item.substr(0, eq), value = item.substr(eq + 1);
        if (key == "Culture")
            id.language = value;
        else if (key == "Type")
            id.type = value;
        else if (key == "Version")
            id.version = value;
        else if (key == "PublicKeyToken")
            id.token = value;
        else if (key == "ProcessorArchitecture")
            id.arch = value;
        else if (key == "versionScope")
            id.scope = value;
        else
            throw std::runtime_error("unsupported component identity attribute: " + text);
    }
    return id;
}
std::string csi_file_reference(std::string_view name) {
    if (name.empty() || name.size() > 1024)
        throw std::runtime_error("invalid CSI file reference");
    // The COMPONENTS hive stores short, simple names verbatim. For other
    // names it uses a readable prefix and the hash of the complete name.
    std::string prefix;
    bool hashed = name.size() > 25;
    bool separator = false;
    for (char raw : name) {
        const char c = fold(raw);
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
            if (prefix.size() < 25)
                prefix += c;
            separator = false;
        } else {
            if (std::string_view("_\\ @{}()$").find(c) == std::string_view::npos)
                throw std::runtime_error("unsupported CSI filename character");
            if (!separator && prefix.size() < 25)
                prefix += '_';
            separator = hashed = true;
        }
    }
    return "f!" + prefix + (hashed ? "_" + suffix(csi_string_hash(name)) : "");
}

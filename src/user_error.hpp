#pragma once
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

// An error somebody can act on: a stable code an interface translates, the
// values its text needs, and a complete English sentence. The codes and their
// details are agreed with the DroidVM and AuxOS apps; never rename one.
struct UserError : std::runtime_error {
    struct Value {
        std::string text;
        uint64_t number = 0;
        bool numeric = false;
        bool boolean = false;
        bool is_bool = false;
        Value(const char *s) : text(s) {}
        Value(std::string s) : text(std::move(s)) {}
        Value(bool b) : text(b ? "true" : "false"), boolean(b), is_bool(true) {}
        template <class T>
            requires(std::is_integral_v<T> && !std::is_same_v<T, bool>)
        Value(T n) : text(std::to_string(n)), number(uint64_t(n)), numeric(true) {}
    };
    using Details = std::vector<std::pair<std::string, Value>>;
    std::string code;
    Details details;
    UserError(std::string c, const std::string &message, Details d = {})
        : std::runtime_error(message), code(std::move(c)), details(std::move(d)) {}
};
// The disk image opened last, for errors found deeper in it ("" before any).
const std::string &opened_disk_path();
void note_opened_disk(int fd);
// An image wintool cannot use as it is: `part` names the damaged structure
// (gpt_primary, gpt_backup, gpt, mbr, qcow2_header, ...), `reason` what is wrong
// with it (signature, crc, range, overlap, mismatch, missing).
[[noreturn]] void disk_damaged(const std::string &part, const std::string &reason, const std::string &explain);

// A file that open() or stat() just refused, by errno.
[[noreturn]] inline void file_unreadable(const std::string &path, bool writing = false) {
    const std::string reason = std::strerror(errno);
    throw UserError("file_unreadable", "cannot open " + path + (writing ? " for writing: " : ": ") + reason,
                    {{"path", path}, {"reason", reason}});
}
inline void check_open(int fd, const std::string &path, bool writing = false) {
    if (fd < 0)
        file_unreadable(path, writing);
}

// Arguments, by the name the usage text gives them.
[[noreturn]] inline void argument_missing(const std::string &name) {
    throw UserError("argument_missing", "missing argument: " + name, {{"name", name}});
}
[[noreturn]] inline void argument_unknown(const std::string &name) {
    throw UserError("argument_unknown", "unknown argument for this command: " + name, {{"name", name}});
}
[[noreturn]] inline void argument_repeated(const std::string &name) {
    throw UserError("argument_repeated", "argument given twice: " + name, {{"name", name}});
}
[[noreturn]] inline void argument_invalid(const std::string &name, const std::string &value, const std::string &allowed) {
    throw UserError("argument_invalid", "invalid value for " + name + ": \"" + value.substr(0, 200) + "\"; expected " + allowed,
                    {{"name", name}, {"value", value.substr(0, 200)}, {"allowed", allowed}});
}
// A whole decimal number from min to max.
inline uint64_t argument_number(const std::string &name, std::string_view value, uint64_t min = 0, uint64_t max = UINT64_MAX) {
    uint64_t n = 0;
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), n);
    if (value.empty() || error != std::errc{} || end != value.data() + value.size() || n < min || n > max)
        throw UserError("argument_invalid",
                        "invalid value for " + name + ": \"" + std::string(value.substr(0, 200)) + "\"; expected a number from " +
                            std::to_string(min) + " to " + std::to_string(max),
                        {{"name", name}, {"value", std::string(value.substr(0, 200))}, {"min", min}, {"max", max}});
    return n;
}

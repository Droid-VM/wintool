#pragma once
#include "user_error.hpp"
#include <cstdlib>
#include <json/json.h>
#include <system_error>

// {"phase":"error","error_code":...,"error":...,"details":{...}}: how a worker
// (on stdout) and, with WINTOOL_JSON_ERRORS=1, any other command (as the last
// line on stderr) tells a program what went wrong. `os_code`: an errno that
// explains it better than the exception does, or 0.
inline Json::Value error_json(const std::exception &e, int os_code = 0) {
    Json::Value v;
    v["phase"] = "error";
    v["error"] = e.what();
    v["details"] = Json::Value(Json::objectValue);
    if (const auto *user = dynamic_cast<const UserError *>(&e)) {
        v["error_code"] = user->code;
        for (const auto &[name, value] : user->details)
            v["details"][name] = value.is_bool ? Json::Value(value.boolean)
                               : value.numeric ? Json::Value(Json::UInt64(value.number))
                                               : Json::Value(value.text);
        return v;
    }
    if (const auto *sys = dynamic_cast<const std::system_error *>(&e); sys && !os_code)
        os_code = sys->code().value();
    v["error_code"] = os_code == ENOSPC ? "disk_full" : os_code == EEXIST ? "output_exists" : "operation_failed";
    return v;
}
inline bool json_errors_wanted() {
    const char *wanted = std::getenv("WINTOOL_JSON_ERRORS");
    return wanted && std::string_view(wanted) == "1";
}

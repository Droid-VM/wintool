// SPDX-License-Identifier: GPL-3.0-or-later
// Regression test for #23A: verify BCD debugtype & hypervisordebugtype enum values.
#include "bcd.hpp"
#include <cstdlib>
#include <iostream>

// Stubs for main.cpp symbols referenced by bcd.cpp (not exercised by enum tests).
Bytes read_esp_file(const std::string &, const std::string &, BcdDiskIds *) { return {}; }
void write_esp_file(const std::string &, const std::string &, const Bytes &) {}
Json::Value rebuild_esp_bcd(const std::string &, const std::string &) { return {}; }

static void check(bool ok, const char *expr) {
    if (!ok) {
        std::cerr << "bcd_debugtype_regression FAILED: " << expr << '\n';
        std::exit(1);
    }
}
#define CHECK(expr) check((expr), #expr)

int main() {
    constexpr uint32_t kDebugType = 0x15000011;
    constexpr uint32_t kHypervisorDebugType = 0x250000f3;

    // debugtype: serial=0, 1394=1, usb=2, net=3, local=4 (bcdedit 10.0.28000)
    CHECK(bcd_enum_value(kDebugType, "serial") == 0);
    CHECK(bcd_enum_value(kDebugType, "1394") == 1);
    CHECK(bcd_enum_value(kDebugType, "usb") == 2);
    CHECK(bcd_enum_value(kDebugType, "net") == 3);
    CHECK(bcd_enum_value(kDebugType, "local") == 4);
    CHECK(bcd_enum_value(kDebugType, "net") != 2);

    CHECK(bcd_enum_name(kDebugType, 0) == "serial");
    CHECK(bcd_enum_name(kDebugType, 1) == "1394");
    CHECK(bcd_enum_name(kDebugType, 2) == "usb");
    CHECK(bcd_enum_name(kDebugType, 3) == "net");
    CHECK(bcd_enum_name(kDebugType, 4) == "local");

    // hypervisordebugtype: serial=0, 1394=1, net=3
    CHECK(bcd_enum_value(kHypervisorDebugType, "serial") == 0);
    CHECK(bcd_enum_value(kHypervisorDebugType, "1394") == 1);
    CHECK(bcd_enum_value(kHypervisorDebugType, "net") == 3);
    CHECK(bcd_enum_name(kHypervisorDebugType, 3) == "net");

    std::cout << "bcd_debugtype_regression: OK\n";
    return 0;
}

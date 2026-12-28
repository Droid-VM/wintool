// SPDX-License-Identifier: GPL-3.0-or-later
#include "uup_progress.hpp"
#include <cstdio>
#include <cstdlib>
#include <vector>

#define CHECK(x)                                                                                                       \
    do {                                                                                                               \
        if (!(x)) {                                                                                                    \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x);                                      \
            std::exit(1);                                                                                              \
        }                                                                                                              \
    } while (0)

int main() {
    using namespace std::chrono;
    using TP = PayloadProgressTracker::Clock::time_point;
    const TP t0{};

    // 1. Rollup with pre-estimated lower bound that grows when real expanded sizes arrive.
    {
        std::vector<Json::Value> events;
        PayloadProgressTracker tr(
            "install_rollup_payloads", 3, 1000,
            [&](const Json::Value &v) { events.push_back(v); }, milliseconds(200));

        tr.emit_start(t0);
        CHECK(events.size() == 1);
        CHECK(events[0]["phase"].asString() == "install_rollup_payloads");
        CHECK(events[0]["done"].asUInt64() == 0);
        CHECK(events[0]["total"].asUInt64() == 3);
        CHECK(events[0]["bytes_done"].asUInt64() == 0);
        CHECK(events[0]["bytes_total"].asUInt64() == 1000);
        CHECK(!events[0].isMember("file"));

        // Component 1: estimated 400, actual 1200 across two files.
        tr.begin_component("comp_a", 400, 400, t0 + milliseconds(50)); // throttled
        CHECK(events.size() == 1);
        tr.note_file_size(700, 200, t0 + milliseconds(250)); // emits
        CHECK(events.size() == 2);
        CHECK(events.back()["file"].asString() == "comp_a");
        CHECK(events.back()["file_done"].asUInt64() == 0);
        CHECK(events.back()["file_total"].asUInt64() == 900);
        CHECK(events.back()["bytes_total"].asUInt64() == 1500);

        tr.advance_file(700, 200, true, t0 + milliseconds(300)); // throttled
        CHECK(events.size() == 2);
        tr.advance_file(500, 200, false, t0 + milliseconds(500)); // emits
        CHECK(events.size() == 3);
        CHECK(events.back()["done"].asUInt64() == 0);
        CHECK(events.back()["bytes_done"].asUInt64() == 1200);
        CHECK(events.back()["bytes_total"].asUInt64() == 1800);
        CHECK(events.back()["file_done"].asUInt64() == 1200);
        CHECK(events.back()["file_total"].asUInt64() == 1200);

        tr.finish_item(1, "pkg_1", t0 + milliseconds(510)); // always emits
        CHECK(events.size() == 4);
        CHECK(events.back()["done"].asUInt64() == 1);
        CHECK(events.back()["total"].asUInt64() == 3);

        // Component 2: pre-estimated 600, actual only 300 (over-estimated!).
        // bytes_total MUST NOT decrease.
        tr.begin_component("comp_b", 600, 600, t0 + milliseconds(800));
        tr.advance_file(300, 600, false, t0 + milliseconds(1050));
        tr.finish_item(2, "pkg_2", t0 + milliseconds(1060));
        CHECK(events.back()["bytes_done"].asUInt64() == 1500);
        CHECK(events.back()["bytes_total"].asUInt64() == 1800);

        // Item 3: metadata-only container package with 0 bytes.
        tr.finish_item(3, "pkg_container", t0 + milliseconds(1070));
        CHECK(events.back()["done"].asUInt64() == 3);
        CHECK(events.back()["total"].asUInt64() == 3);
        CHECK(events.back()["bytes_done"].asUInt64() == 1500);
        CHECK(events.back()["bytes_total"].asUInt64() == 1800);

        // Verify global monotonicity invariants across all events.
        uint64_t prev_done = 0, prev_bd = 0, prev_bt = 0;
        for (const auto &e : events) {
            CHECK(e["phase"].asString() == "install_rollup_payloads");
            const uint64_t d = e["done"].asUInt64();
            const uint64_t t = e["total"].asUInt64();
            const uint64_t bd = e["bytes_done"].asUInt64();
            const uint64_t bt = e["bytes_total"].asUInt64();
            CHECK(d >= prev_done && d <= t);
            CHECK(bd >= prev_bd);
            CHECK(bt >= prev_bt);
            CHECK(bd <= bt);
            if (e.isMember("file")) {
                CHECK(e["file_done"].asUInt64() <= e["file_total"].asUInt64());
            }
            prev_done = d;
            prev_bd = bd;
            prev_bt = bt;
        }
    }

    // 2. Exact-size cabinet package (install_package_content / stage_package_content).
    {
        std::vector<Json::Value> events;
        PayloadProgressTracker tr(
            "install_package_content", 2, 1024 + 2048,
            [&](const Json::Value &v) { events.push_back(v); }, milliseconds(0));
        tr.emit_start(t0);
        tr.begin_component("comp_1", 1024, 1024, t0);
        tr.advance_file(1024, 1024, false, t0);
        tr.finish_item(1, "pkg_1", t0);
        tr.begin_component("comp_2", 2048, 2048, t0);
        tr.advance_file(1024, 1024, false, t0);
        CHECK(events.back()["file"].asString() == "comp_2");
        CHECK(events.back()["file_done"].asUInt64() == 1024);
        CHECK(events.back()["file_total"].asUInt64() == 2048);
        CHECK(events.back()["bytes_done"].asUInt64() == 2048);
        CHECK(events.back()["bytes_total"].asUInt64() == 3072);
        tr.advance_file(1024, 1024, false, t0);
        tr.finish_item(2, "pkg_2", t0);
        CHECK(events.back()["done"].asUInt64() == 2);
        CHECK(events.back()["total"].asUInt64() == 2);
        CHECK(events.back()["bytes_done"].asUInt64() == 3072);
        CHECK(events.back()["bytes_total"].asUInt64() == 3072);
    }

    // 3. Transient sub-activities inside a payload phase keep counts/bytes monotonic,
    // throttle duplicate activities, and clear on the next normal progress event.
    {
        std::vector<Json::Value> events;
        PayloadProgressTracker tr(
            "install_rollup_payloads", 4, 2000,
            [&](const Json::Value &v) { events.push_back(v); }, milliseconds(200));
        tr.emit_start(t0);
        tr.begin_component("comp_1", 500, 500, t0 + milliseconds(250));
        tr.advance_file(500, 500, false, t0 + milliseconds(500));
        const size_t before_act = events.size();

        // Transitioning into an activity emits immediately even within min_interval.
        tr.emit_activity("reclaim_memory", t0 + milliseconds(520));
        CHECK(events.size() == before_act + 1);
        CHECK(events.back()["phase"].asString() == "install_rollup_payloads");
        CHECK(events.back()["activity"].asString() == "reclaim_memory");
        CHECK(events.back()["done"].asUInt64() == 0);
        CHECK(events.back()["total"].asUInt64() == 4);
        CHECK(events.back()["bytes_done"].asUInt64() == 500);
        CHECK(events.back()["bytes_total"].asUInt64() == 2000);

        // Repeated identical activity within min_interval is throttled.
        tr.emit_activity("reclaim_memory", t0 + milliseconds(560));
        CHECK(events.size() == before_act + 1);

        // Switching to a different activity emits immediately.
        tr.emit_activity("flush_registry", t0 + milliseconds(570));
        CHECK(events.size() == before_act + 2);
        CHECK(events.back()["activity"].asString() == "flush_registry");
        CHECK(events.back()["bytes_done"].asUInt64() == 500);

        // Finishing the item clears the transient activity and advances done monotonically.
        tr.finish_item(1, "pkg_1", t0 + milliseconds(600));
        CHECK(events.size() == before_act + 3);
        CHECK(!events.back().isMember("activity"));
        CHECK(events.back()["done"].asUInt64() == 1);
        CHECK(events.back()["bytes_done"].asUInt64() == 500);
    }

    puts("uup_progress_test: OK");
    return 0;
}

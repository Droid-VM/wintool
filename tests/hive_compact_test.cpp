// SPDX-License-Identifier: GPL-3.0-or-later
// Regression test for compacted hives. Windows "recovers" a hive, losing data, when
// a value of more than 16344 bytes is not split into segments behind a "db" cell.
#include "file_security.hpp"
#include "hive_edit.hpp"
#include "mem_budget.hpp"
#include "spill_store.hpp"
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <optional>
#include <vector>

namespace {
using Bytes = std::vector<uint8_t>;
constexpr uint32_t kNone = 0xffffffffU;

void put(Bytes &b, size_t p, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i)
        b.at(p + i) = uint8_t(v >> (8 * i));
}
uint32_t get(const Bytes &b, size_t p) {
    return uint32_t(b.at(p)) | uint32_t(b.at(p + 1)) << 8 | uint32_t(b.at(p + 2)) << 16 | uint32_t(b.at(p + 3)) << 24;
}
void check(bool ok, const char *expr) {
    if (!ok) {
        std::cerr << "hive_compact FAILED: " << expr << '\n';
        std::exit(1);
    }
}
#define CHECK(expr) check((expr), #expr)

// A hive of one bin: the root key at 0x20, its security at 0x78 and, if asked for, one
// value "V" whose data is a single cell, as hivex writes it.
Bytes make_hive(uint32_t minor, std::optional<Bytes> value) {
    const uint32_t cell = value ? (uint32_t(value->size()) + 4 + 7) & ~7U : 0;
    const uint32_t size = (0x100 + cell + 4096) & ~4095U;
    Bytes h(4096 + size, 0);
    memcpy(h.data(), "regf", 4);
    put(h, 0x14, 1);
    put(h, 0x18, minor);
    put(h, 0x24, 0x20);
    put(h, 0x28, size);
    const size_t bin = 4096;
    memcpy(&h[bin], "hbin", 4);
    put(h, bin + 8, size);
    const size_t key = bin + 0x20 + 4;
    put(h, key - 4, uint32_t(-0x58));
    memcpy(&h[key], "nk\x2c", 3);
    put(h, key + 16, kNone);
    put(h, key + 28, 0x500); // the list of a deleted subkey
    put(h, key + 32, kNone);
    put(h, key + 36, value ? 1 : 0);
    put(h, key + 40, value ? 0xa8 : 0x600);
    put(h, key + 44, 0x78);
    put(h, key + 48, kNone);
    h[key + 72] = 4;
    memcpy(&h[key + 76], "ROOT", 4);
    const size_t sk = bin + 0x78 + 4;
    put(h, sk - 4, uint32_t(-0x30));
    memcpy(&h[sk], "sk", 2);
    put(h, sk + 4, 0x78);
    put(h, sk + 8, 0x78);
    put(h, sk + 12, 1);
    put(h, sk + 16, 20);
    uint32_t end = 0xa8;
    if (value) {
        put(h, bin + 0xa8, uint32_t(-8));
        put(h, bin + 0xac, 0xb0);
        const size_t vk = bin + 0xb0 + 4;
        put(h, vk - 4, uint32_t(-0x20));
        memcpy(&h[vk], "vk\x01", 3);
        put(h, vk + 4, uint32_t(value->size()));
        put(h, vk + 8, 0xd0);
        put(h, vk + 12, 3);
        h[vk + 16] = 1;
        h[vk + 20] = 'V';
        put(h, bin + 0xd0, 0U - cell);
        std::copy(value->begin(), value->end(), h.begin() + ptrdiff_t(bin + 0xd4));
        end = 0xd0 + cell;
    }
    put(h, bin + end, size - end);
    uint32_t sum = 0;
    for (size_t i = 0; i < 508; i += 4)
        sum ^= get(h, i);
    put(h, 508, sum);
    return h;
}
size_t at(const Bytes &h, uint32_t off) { return 4096 + size_t(off) + 4; }
size_t data_of_value(const Bytes &h) {
    const size_t root = at(h, get(h, 0x24)), list = at(h, get(h, root + 40)), vk = at(h, get(h, list));
    CHECK(!memcmp(&h.at(vk), "vk", 2));
    return at(h, get(h, vk + 8));
}
Bytes pattern(size_t n) {
    Bytes b(n);
    for (size_t i = 0; i < n; ++i)
        b[i] = uint8_t(i * 7 + i / 251);
    memcpy(b.data(), "db", 2); // data that looks like a "db" cell is still data
    return b;
}
} // namespace

int main() {
    // hivex keeps the list pointer of a key that lost its last subkey or value.
    auto out = compact_hive(make_hive(5, {}));
    const size_t root = at(out, get(out, 0x24));
    CHECK(!memcmp(&out.at(root), "nk", 2));
    CHECK(get(out, root + 20) == 0);
    CHECK(get(out, root + 28) == kNone);
    CHECK(get(out, root + 32) == kNone);
    CHECK(get(out, root + 36) == 0);
    CHECK(get(out, root + 40) == kNone);

    constexpr uint32_t segment = 16344;
    for (uint32_t n : {segment + 1, 21840U, 2 * segment, 2 * segment + 1, 92638U}) {
        const auto value = pattern(n);
        out = compact_hive(make_hive(5, value));
        const size_t db = data_of_value(out);
        const uint32_t count = get(out, db) >> 16;
        CHECK((get(out, db) & 0xffff) == 0x6264);
        CHECK(count == (n + segment - 1) / segment);
        const size_t list = at(out, get(out, db + 4));
        Bytes joined;
        for (uint32_t i = 0; i < count; ++i) {
            const size_t part = at(out, get(out, list + 4 * i));
            const uint32_t cell = 0U - get(out, part - 4), left = n - uint32_t(joined.size());
            CHECK(cell == segment + 8); // the last one too, or Windows drops the value
            joined.insert(joined.end(), out.begin() + ptrdiff_t(part),
                          out.begin() + ptrdiff_t(part + std::min(left, segment)));
        }
        CHECK(joined == value);
        CHECK(HiveEdit(std::span<const uint8_t>(out)).read("\\", "V")->bytes == value);
        CHECK(compact_hive(out).size() == out.size()); // split once only
        CHECK(HiveEdit(std::span<const uint8_t>(compact_hive(out))).read("\\", "V")->bytes == value);
    }
    // One cell is right for a value that fits a segment, and in a version 1.3 hive.
    for (auto [minor, n] : {std::pair{5U, segment}, std::pair{3U, 21840U}}) {
        const auto value = pattern(n);
        out = compact_hive(make_hive(minor, value));
        const size_t data = data_of_value(out);
        CHECK(Bytes(out.begin() + ptrdiff_t(data), out.begin() + ptrdiff_t(data + n)) == value);
    }
    // The check names what compact_hive() splits, and finds nothing afterwards.
    const auto old = make_hive(5, pattern(21840));
    const auto found = unsplit_big_values(old);
    CHECK(found.size() == 1 && found[0].key.empty() && found[0].name == "V" && found[0].size == 21840);
    CHECK(unsplit_big_values(compact_hive(old)).empty());
    CHECK(unsplit_big_values(make_hive(5, pattern(segment))).empty());

    // An edit writes segments itself, also for the other values of a key it touches.
    HiveEdit edit{std::span<const uint8_t>(old)};
    const std::vector<uint32_t> sizes{segment, segment + 1, 2 * segment + 1, 1200000};
    for (auto n : sizes)
        edit.set("Sub\\Key", std::to_string(n), {3, pattern(n)});
    edit.set("Sub\\Key", "small", {4, {1, 0, 0, 0}});
    edit.replace("Sub\\Key", std::to_string(sizes[1]), {3, pattern(sizes[1] + 5)});
    auto left = unsplit_big_values(edit.finish());
    CHECK(left.size() == 1 && left[0].name == "V"); // untouched so far
    edit.set(HiveEdit::root, "W", {4, {2, 0, 0, 0}});
    out = edit.finish();
    CHECK(unsplit_big_values(out).empty());
    for (const auto &image : {out, compact_hive(out)}) {
        const HiveEdit back{std::span<const uint8_t>(image)};
        CHECK(back.read(HiveEdit::root, "V")->bytes == pattern(21840));
        CHECK(back.read("Sub\\Key", "small")->bytes.size() == 4);
        for (auto n : sizes)
            CHECK(back.read("Sub\\Key", std::to_string(n))->bytes == pattern(n == sizes[1] ? n + 5 : n));
    }
    // A staged mark (s!) gets its payload twin (p!) once; other marks stay as they are.
    HiveEdit marks{std::span<const uint8_t>(make_hive(5, {}))};
    CHECK(add_payload_marks(marks) == 0); // not a COMPONENTS hive
    const std::string deployment = "CanonicalData\\Deployments\\telnet";
    const HiveValue one{3, {1, 2, 3}}, two{3, {4}};
    marks.set(deployment, "s!CBS_a_1", one);
    marks.set(deployment, "s!CBS_b_2", two);
    marks.set(deployment, "p!CBS_b_2", two);
    marks.set(deployment, "i!CBS_b_2", two);
    marks.set(deployment, "appid", one);
    CHECK(add_payload_marks(marks) == 1);
    CHECK(marks.read(deployment, "p!CBS_a_1") == one);
    CHECK(marks.values(deployment).size() == 6);
    CHECK(add_payload_marks(marks) == 0);
    // child_values(): every child, with the values of a prefix only.
    const auto children = marks.child_values("CanonicalData\\Deployments", "p!");
    CHECK(children.size() == 1 && children[0].first == "telnet" && children[0].second.size() == 2);
    CHECK(marks.child_values("CanonicalData\\None", "p!").empty());
    // A shared list that lost its last item goes, also one this edit shortened
    // first and under another case; its key and the other lists stay.
    HiveEdit lists{std::span<const uint8_t>(make_hive(5, {}))};
    const HiveValue pair{7, {'A', 0, 0, 0, 'B', 0, 0, 0, 0, 0}}, single{7, {'B', 0, 0, 0, 0, 0}};
    lists.set("Sub\\Svchost", "Group", pair);
    lists.set("Sub\\Svchost", "Other", pair);
    lists.replace("Sub\\Svchost", "Group", single);
    lists.retire_list("sub\\svchost", "GROUP");
    out = lists.finish();
    HiveEdit after{std::span<const uint8_t>(out)};
    CHECK(!after.read("Sub\\Svchost", "Group") && after.read("Sub\\Svchost", "Other") == pair);
    after.retire_list("Sub\\Svchost", "Other");
    out = after.finish();
    CHECK(HiveEdit(std::span<const uint8_t>(out)).has_key("Sub\\Svchost"));
    CHECK(HiveEdit(std::span<const uint8_t>(out)).values("Sub\\Svchost").empty());
    // So does a tree that this edit wrote itself, and not a key whose name only begins like it.
    HiveEdit trees{std::span<const uint8_t>(make_hive(5, {}))};
    trees.ensure("Sub\\Kept\\Below");
    trees.set("Sub\\Kept\\Below", "Value", pair);
    trees.set("Sub\\Kept", "Value", pair);
    trees.ensure("Sub\\Kept2");
    trees.set("Sub\\Kept2", "Value", pair);
    trees.retire_tree("sub\\KEPT");
    out = trees.finish();
    CHECK(!HiveEdit(std::span<const uint8_t>(out)).has_key("Sub\\Kept"));
    CHECK(HiveEdit(std::span<const uint8_t>(out)).read("Sub\\Kept2", "Value") == pair);
    // Streaming compaction to SpillBlob must be byte-for-byte identical to flat compact_hive().
    {
        const auto flat = compact_hive(old);
        const auto blob = compact_hive_to_blob(old);
        CHECK(blob->size() == flat.size());
        CHECK(blob->equals(flat));
        CHECK(blob->read_all() == flat);
        const auto from_blob = compact_hive_blob(*blob);
        CHECK(from_blob->equals(flat));
        const auto streamed = compact_hive_blob_streaming(*blob);
        CHECK(streamed->equals(flat));
        HiveEdit det{std::span<const uint8_t>(old)};
        const auto detached = det.commit_and_detach_to_blob();
        const auto twin_committed = HiveEdit(std::span<const uint8_t>(old)).finish();
        CHECK(detached->equals(twin_committed));
        const auto detached_compact = compact_hive_blob_streaming(*detached);
        CHECK(detached_compact->equals(compact_hive(twin_committed)));
        const HiveEdit reopened{*blob};
        CHECK(reopened.read(HiveEdit::root, "V")->bytes == pattern(21840));
        // SpillBlob::from_temp_or_mem round-trips incompressible/binary payloads cleanly.
        const auto payload = pattern(512 * 1024);
        const auto temp_blob = wt_spill::SpillBlob::from_temp_or_mem(payload, false);
        CHECK(temp_blob->size() == payload.size());
        CHECK(temp_blob->read_all() == payload);
        // Streaming detach extra estimate is strictly smaller than flat extra for 100+ MiB hives.
        CHECK(wt_mem::hive_compact_extra_mib(128U << 20, true, true) <
              wt_mem::hive_compact_extra_mib(128U << 20, true, false));
    }
    // Conflicting registry security in a transaction keeps the existing key's SD
    // when one declaration matches it after Windows RtlNewSecurityObject CREATOR OWNER
    // expansion (26H1 Microsoft\WBEM\Scripting), and rejects genuine mismatches.
    {
        HiveEdit init{std::span<const uint8_t>(make_hive(5, {}))};
        const auto seed = file_security_descriptor("O:SYG:SYD:P");
        const auto kept =
            registry_security_descriptor("O:SYG:SYD:P(A;OICI;KR;;;BU)(A;OICI;KA;;;BA)(A;OICI;KA;;;SY)"
                                         "(A;;KA;;;SY)(A;OICIIO;KA;;;CO)",
                                         seed);
        init.set_security("Microsoft\\WBEM\\Scripting", kept);
        const auto base = init.finish();

        HiveEdit ok_tx{std::span<const uint8_t>(base)};
        const auto dec1 = registry_security_descriptor(
            "D:P(A;CI;KA;;;BA)(A;CI;KA;;;SY)(A;CI;KA;;;CO)(A;CI;0x3003f;;;LS)(A;CI;KR;;;BU)", kept);
        const auto dec2 = registry_security_descriptor(
            "D:P(A;OICI;KR;;;BU)(A;OICI;KA;;;BA)(A;OICI;KA;;;SY)(A;OICI;KA;;;CO)", kept);
        CHECK(!same_file_security(dec2, kept));
        ok_tx.set_security("Microsoft\\WBEM\\Scripting", dec1);
        ok_tx.set_security("Microsoft\\WBEM\\Scripting", dec2);
        CHECK(same_file_security(ok_tx.security("Microsoft\\WBEM\\Scripting"), kept));

        HiveEdit bad_tx{std::span<const uint8_t>(base)};
        const auto dec_bad =
            registry_security_descriptor("D:P(A;OICI;KA;;;BA)(A;OICI;KA;;;SY)(A;OICI;KA;;;CO)", kept);
        bad_tx.set_security("Microsoft\\WBEM\\Scripting", dec1);
        bool threw = false;
        try {
            bad_tx.set_security("Microsoft\\WBEM\\Scripting", dec_bad);
        } catch (const std::runtime_error &e) {
            threw = std::string(e.what()).find("conflicting registry security in transaction") != std::string::npos;
        }
        CHECK(threw);
    }
    std::cout << "hive_compact: OK\n";
    return 0;
}

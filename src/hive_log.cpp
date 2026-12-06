#include "hive_log.hpp"

#include <algorithm>
#include <cstring>
#include <optional>
#include <stdexcept>

// Format: Maxim Suhanov, "Windows registry file format specification"
// (CC BY 4.0), sections "Transaction log files" (new format) and "Dirty state
// of a hive".
namespace hive_log {
namespace {
constexpr uint64_t log_seed = 0x82EF4D887A4E55C5ULL;
constexpr size_t base_size = 4096, log_base_size = 512, entry_header = 40;
constexpr uint32_t max_hbins = 1U << 30;

uint32_t le32(std::span<const uint8_t> b, size_t p) {
    return uint32_t(b[p]) | uint32_t(b[p + 1]) << 8 | uint32_t(b[p + 2]) << 16 | uint32_t(b[p + 3]) << 24;
}
uint64_t le64(std::span<const uint8_t> b, size_t p) {
    return le32(b, p) | uint64_t(le32(b, p + 4)) << 32;
}
void put32(std::vector<uint8_t> &b, size_t p, uint32_t v) {
    for (int i = 0; i < 4; i++)
        b[p + i] = uint8_t(v >> (8 * i));
}
// XOR of the first 127 dwords; zero and all-ones are reserved.
uint32_t checksum(std::span<const uint8_t> b) {
    uint32_t sum = 0;
    for (size_t i = 0; i < 508; i += 4)
        sum ^= le32(b, i);
    return sum == UINT32_MAX ? UINT32_MAX - 1 : sum == 0 ? 1 : sum;
}
bool base_valid(std::span<const uint8_t> b) {
    return b.size() >= log_base_size && !memcmp(b.data(), "regf", 4) && le32(b, 508) == checksum(b);
}

struct Page {
    uint32_t offset, size;
    size_t data; // offset of the page data in the log
};
struct Entry {
    uint32_t seq, flags, hbins;
    std::vector<Page> pages;
};
// The run of consecutive entries a log holds from its base block's sequence
// number on. A run ends at a bad signature, size or hash, at a hive bins size
// that is not a multiple of 4096, or at a sequence gap: what follows is older
// data the log was not truncated over.
struct Log {
    const char *name;
    std::span<const uint8_t> bytes;
    uint32_t base_seq;
    std::vector<Entry> run;
};
std::optional<Log> parse(const char *name, std::span<const uint8_t> b) {
    if (b.size() < log_base_size)
        return std::nullopt; // absent or empty: nothing logged
    if (!base_valid(b))
        return std::nullopt; // torn base block write: the log is not usable
    const uint32_t type = le32(b, 28);
    if (type == 1 || type == 2)
        throw std::runtime_error(std::string("hive ") + name +
                                 " is an old-format transaction log (before Windows 8.1); replay is not supported");
    if (type != 6)
        throw std::runtime_error(std::string("hive ") + name + " has an unknown transaction log type");
    Log log{name, b, le32(b, 4), {}};
    for (size_t pos = log_base_size; pos + entry_header <= b.size();) {
        auto e = b.subspan(pos);
        if (memcmp(e.data(), "HvLE", 4))
            break;
        const uint32_t size = le32(e, 4), count = le32(e, 20);
        if (size < entry_header || size % 512 || size > e.size() || count > (size - entry_header) / 8)
            break;
        e = e.first(size);
        if (marvin32(e.subspan(entry_header), log_seed) != le64(e, 24) || marvin32(e.first(32), log_seed) != le64(e, 32))
            break;
        Entry entry{le32(e, 12), le32(e, 8), le32(e, 16), {}};
        if (!entry.hbins || entry.hbins % 4096 || entry.hbins > max_hbins)
            break;
        if (log.run.empty() ? entry.seq != log.base_seq : entry.seq != log.run.back().seq + 1)
            break;
        size_t data = entry_header + size_t(count) * 8;
        bool ok = true;
        for (uint32_t i = 0; i < count && ok; i++) {
            Page page{le32(e, entry_header + 8 * i), le32(e, entry_header + 8 * i + 4), pos + data};
            ok = page.size && page.offset % 4096 == 0 && page.size % 4096 == 0 &&
                 uint64_t(page.offset) + page.size <= entry.hbins && data + page.size <= size;
            data += page.size;
            entry.pages.push_back(page);
        }
        if (!ok)
            break;
        log.run.push_back(std::move(entry));
        pos += size;
    }
    return log;
}
void check_bins(std::span<const uint8_t> hive, uint32_t hbins) {
    for (size_t pos = base_size; pos < base_size + hbins;) {
        const uint32_t size = pos + 12 <= hive.size() ? le32(hive, pos + 8) : 0;
        if (memcmp(hive.data() + pos, "hbin", 4) || le32(hive, pos + 4) != pos - base_size || !size ||
            size % 4096 || size > base_size + hbins - pos)
            throw std::runtime_error("hive bins are invalid after transaction log replay");
        pos += size;
    }
}
} // namespace

uint64_t marvin32(std::span<const uint8_t> data, uint64_t seed) {
    uint32_t p0 = uint32_t(seed), p1 = uint32_t(seed >> 32);
    auto rotl = [](uint32_t x, int n) { return x << n | x >> (32 - n); };
    auto mix = [&] {
        p1 ^= p0;
        p0 = rotl(p0, 20) + p1;
        p1 = rotl(p1, 9) ^ p0;
        p0 = rotl(p0, 27) + p1;
        p1 = rotl(p1, 19);
    };
    size_t i = 0;
    for (; data.size() - i >= 4; i += 4) {
        p0 += le32(data, i);
        mix();
    }
    uint32_t tail = 0x80;
    switch (data.size() - i) {
    case 1: tail = 0x8000 | data[i]; break;
    case 2: tail = 0x800000 | data[i] | data[i + 1] << 8; break;
    case 3: tail = 0x80000000U | data[i] | data[i + 1] << 8 | data[i + 2] << 16; break;
    }
    p0 += tail;
    mix();
    mix();
    return uint64_t(p1) << 32 | p0;
}

bool dirty(std::span<const uint8_t> primary) {
    return primary.size() >= base_size && !memcmp(primary.data(), "regf", 4) &&
           (le32(primary, 4) != le32(primary, 8) || le32(primary, 508) != checksum(primary));
}

Replay replay(std::span<const uint8_t> primary, std::span<const uint8_t> log1, std::span<const uint8_t> log2) {
    if (!dirty(primary))
        throw std::runtime_error("hive is not dirty: nothing to replay");
    std::vector<Log> logs;
    for (auto log : {parse("LOG1", log1), parse("LOG2", log2)})
        if (log && !log->run.empty())
            logs.push_back(std::move(*log));
    std::vector<uint8_t> out(primary.begin(), primary.end());
    std::vector<const Log *> order;
    if (base_valid(primary)) {
        // Both logs, the earlier run first; a run older than the primary's last
        // completed write is already in it.
        const uint32_t written = le32(primary, 8);
        for (auto &log : logs)
            if (log.run.front().seq >= written)
                order.push_back(&log);
        std::ranges::sort(order, {}, [](const Log *l) { return l->run.front().seq; });
    } else {
        // A torn base block: it comes from the log with the latest entries,
        // which alone is replayed.
        auto latest = std::ranges::max_element(logs, {}, [](const Log &l) { return l.run.back().seq; });
        if (latest != logs.end()) {
            std::copy_n(latest->bytes.begin(), log_base_size, out.begin());
            put32(out, 28, 0); // primary file type
            order.push_back(&*latest);
        }
    }
    if (order.empty())
        throw std::runtime_error("its transaction logs hold no entries to replay");
    Replay r;
    std::optional<uint32_t> next;
    uint32_t hbins = 0;
    for (const Log *log : order) {
        // The next log continues at N + 1; entries it repeats are skipped.
        auto it = log->run.begin();
        if (next) {
            while (it != log->run.end() && it->seq < *next)
                ++it;
            if (it == log->run.end() || it->seq != *next)
                break;
        }
        bool used = false;
        for (; it != log->run.end(); ++it) {
            const uint32_t size = uint32_t(base_size) + it->hbins;
            if (out.size() < size)
                out.resize(size); // grown to the logged hive bins size
            for (const auto &page : it->pages)
                std::copy_n(log->bytes.begin() + page.data, page.size, out.begin() + base_size + page.offset);
            hbins = it->hbins;
            put32(out, 144, (le32(out, 144) & ~1U) | (it->flags & 1));
            if (!r.entries)
                r.first = it->seq;
            r.last = it->seq;
            r.entries++;
            next = it->seq + 1;
            used = true;
        }
        if (used)
            r.logs += r.logs.empty() ? log->name : std::string("+") + log->name;
    }
    put32(out, 40, hbins);
    // As Windows leaves a reconciled hive: both sequence numbers one past the
    // last logged write, so no entry in either log is subsequent to it.
    put32(out, 4, r.last + 1);
    put32(out, 8, r.last + 1);
    put32(out, 508, checksum(out));
    check_bins(out, hbins);
    r.hive = std::move(out);
    return r;
}
} // namespace hive_log

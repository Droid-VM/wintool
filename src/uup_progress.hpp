// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <json/json.h>
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <string>

// Tracks monotonic item-count + byte-level progress for update component
// writing phases (install_rollup_payloads, install_package_content,
// stage_package_content). Keeps legacy `phase`, `done`, `total` (item counts)
// intact while adding overall `bytes_done`/`bytes_total` and per-component
// `file`/`file_done`/`file_total` fields.
class PayloadProgressTracker {
  public:
    using Clock = std::chrono::steady_clock;
    using EmitFn = std::function<void(const Json::Value &)>;

    PayloadProgressTracker(std::string phase_name, uint64_t items_total, uint64_t initial_bytes_total,
                           EmitFn emit, std::chrono::milliseconds min_interval = std::chrono::milliseconds(200))
        : phase_(std::move(phase_name)), items_total_(items_total),
          remaining_est_(initial_bytes_total), bytes_total_(initial_bytes_total),
          emit_(std::move(emit)), min_interval_(min_interval) {}

    void emit_start(Clock::time_point now = Clock::now()) {
        emit_now(now);
    }

    // Begin writing a component (or a container package with zero files).
    // `estimated_bytes` is the component's portion already included in
    // `initial_bytes_total` (0 if not pre-estimated).
    void begin_component(const std::string &name, uint64_t estimated_bytes,
                         uint64_t pre_counted_bytes, Clock::time_point now = Clock::now()) {
        finish_component_estimate();
        current_file_ = name;
        file_done_ = 0;
        file_total_ = estimated_bytes;
        comp_remaining_est_ = estimated_bytes;
        if (remaining_est_ > pre_counted_bytes)
            remaining_est_ -= pre_counted_bytes;
        else
            remaining_est_ = 0;
        recompute_totals();
        maybe_emit(now);
    }

    // Record exact bytes of one file inside the active component before it is
    // written (e.g. right after decompression), so `file_total` and
    // `bytes_total` reflect the expanded size immediately.
    void note_file_size(uint64_t actual_bytes, uint64_t file_estimated_bytes,
                        Clock::time_point now = Clock::now()) {
        if (comp_remaining_est_ > file_estimated_bytes)
            comp_remaining_est_ -= file_estimated_bytes;
        else
            comp_remaining_est_ = 0;
        comp_remaining_est_ += actual_bytes;
        recompute_totals();
        maybe_emit(now);
    }

    // Advance after one file of the active component has been written.
    void advance_file(uint64_t written_bytes, uint64_t file_estimated_bytes, bool size_already_noted,
                      Clock::time_point now = Clock::now()) {
        bytes_done_ += written_bytes;
        file_done_ += written_bytes;
        const uint64_t consume = size_already_noted ? written_bytes : file_estimated_bytes;
        if (comp_remaining_est_ > consume)
            comp_remaining_est_ -= consume;
        else
            comp_remaining_est_ = 0;
        recompute_totals();
        maybe_emit(now);
    }

    void finish_component(Clock::time_point now = Clock::now()) {
        finish_component_estimate();
        recompute_totals();
        maybe_emit(now);
    }

    // Always emits a progress event when a package/item completes.
    void finish_item(uint64_t items_done, const std::string &fallback_name = {},
                     Clock::time_point now = Clock::now()) {
        finish_component_estimate();
        if (items_done > items_done_)
            items_done_ = items_done;
        if (items_done_ > items_total_)
            items_total_ = items_done_;
        if (current_file_.empty() && !fallback_name.empty()) {
            current_file_ = fallback_name;
            file_done_ = 0;
            file_total_ = 0;
        }
        if (items_done_ >= items_total_)
            remaining_est_ = 0;
        recompute_totals();
        emit_now(now);
    }

    // Emit a transient sub-activity (e.g. "reclaim_memory", "flush_registry",
    // "flush_catalogs") while keeping the current phase, item counts, and byte
    // totals intact so progress bars never flicker or go backwards.
    void emit_activity(const std::string &activity, Clock::time_point now = Clock::now()) {
        if (activity.empty() || !emit_)
            return;
        if (active_activity_ == activity && has_emitted_ && min_interval_.count() > 0 &&
            now - last_emit_ < min_interval_)
            return;
        active_activity_ = activity;
        has_emitted_ = true;
        last_emit_ = now;
        auto ev = snapshot();
        ev["activity"] = activity;
        emit_(ev);
    }

    Json::Value snapshot() const {
        Json::Value ev(Json::objectValue);
        ev["phase"] = phase_;
        ev["done"] = Json::UInt64(items_done_);
        if (items_total_)
            ev["total"] = Json::UInt64(items_total_);
        ev["bytes_done"] = Json::UInt64(bytes_done_);
        ev["bytes_total"] = Json::UInt64(bytes_total_);
        if (!current_file_.empty()) {
            ev["file"] = current_file_;
            ev["file_done"] = Json::UInt64(file_done_);
            ev["file_total"] = Json::UInt64(file_total_);
        }
        return ev;
    }

    uint64_t bytes_done() const noexcept { return bytes_done_; }
    uint64_t bytes_total() const noexcept { return bytes_total_; }
    uint64_t items_done() const noexcept { return items_done_; }
    uint64_t items_total() const noexcept { return items_total_; }

  private:
    void finish_component_estimate() {
        comp_remaining_est_ = 0;
        if (file_done_ > file_total_)
            file_total_ = file_done_;
    }

    void recompute_totals() {
        const uint64_t comp_floor = file_done_ + comp_remaining_est_;
        if (comp_floor > file_total_)
            file_total_ = comp_floor;
        const uint64_t overall_floor = bytes_done_ + comp_remaining_est_ + remaining_est_;
        if (overall_floor > bytes_total_)
            bytes_total_ = overall_floor;
        if (bytes_done_ > bytes_total_)
            bytes_total_ = bytes_done_;
    }

    void maybe_emit(Clock::time_point now) {
        if (!has_emitted_ || min_interval_.count() <= 0 || now - last_emit_ >= min_interval_)
            emit_now(now);
    }

    void emit_now(Clock::time_point now) {
        active_activity_.clear();
        has_emitted_ = true;
        last_emit_ = now;
        if (emit_)
            emit_(snapshot());
    }

    std::string phase_;
    uint64_t items_done_ = 0;
    uint64_t items_total_ = 0;
    uint64_t remaining_est_ = 0;
    uint64_t comp_remaining_est_ = 0;
    uint64_t bytes_done_ = 0;
    uint64_t bytes_total_ = 0;
    std::string current_file_;
    uint64_t file_done_ = 0;
    uint64_t file_total_ = 0;
    std::string active_activity_;
    EmitFn emit_;
    std::chrono::milliseconds min_interval_;
    bool has_emitted_ = false;
    Clock::time_point last_emit_{};
};

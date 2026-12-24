#pragma once
#include "hive_edit.hpp"
#include "spill_store.hpp"
#include <array>
#include <functional>
#include <memory>
#include <libxml/tree.h>
#include <map>
#include <set>
#include <optional>
#include <string>
#include <vector>

struct RegisteredTask {
    enum class SystemTrigger { none, boot_states, logon_state, expired_time } system_trigger{};
    std::string uri, principal, command, module, arguments, working_directory, sddl;
    std::string action_id; // the Exec element's optional id attribute
    // The component destination holding `module` (Windows Defender runs
    // MpCmdRun.exe from Program Files).
    std::string module_dir = "$(runtime.system32)\\";
    // Further Exec actions of a multi-action task (MareBackup), in order.
    struct ExecAction {
        std::string id, command, arguments, working_directory, module;
    };
    std::vector<ExecAction> more_actions;
    std::string subscription, event_id, callback_dll, callback_export;
    std::string com_class, com_data;
    bool monthly_maintenance = false;
    bool canonical_task = false;
    bool boot_repair = false;
    uint32_t schema_version{};
    uint32_t trigger_crc{};
    struct FeatureTrigger {
        std::array<uint8_t, 8> state{};
        uint32_t delay{};
        std::vector<uint8_t> data;
        bool operator==(const FeatureTrigger &) const = default;
    };
    enum class FeatureSchedule { none, append_state, bootstrap_time, prototype } feature{};
    std::vector<FeatureTrigger> feature_states;
    std::array<uint8_t, 32> without_last_trigger{};
    uint32_t execution_seconds{}, periodic_seconds{}, random_delay{};
    uint64_t first_fire{};
    std::map<std::string, std::string> registration;
    std::array<uint8_t, 32> digest{};
    std::array<uint8_t, 8> wnf{};
    uint32_t flag_mask{}, flags{}, priority{}, interval{}, delay{};
    uint64_t start{};
    uint64_t end{};
    std::vector<std::array<uint8_t, 8>> states;
    struct BootJobTrigger {
        enum Kind { boot, state, time } kind;
        std::string id;
        std::array<uint8_t, 8> wnf{};
        std::vector<uint8_t> data;
        uint32_t delay{}, interval{};
        uint64_t start{};
    };
    std::vector<BootJobTrigger> boot_job;
    // The TaskCache registration offline CBS writes for this XML, when its
    // form is modelled: the JobBucket (with CRC), the action cache, the index
    // (1 Boot, 2 Logon, 3 Plain) and whether it is a maintenance task too.
    // Checked against every registered task of the 26100.1 image and the
    // new registrations of the 26100.1742 reference (qa/taskenc.py).
    struct Cache {
        std::vector<uint8_t> triggers, actions;
        uint32_t index{};
        uint32_t schema{}; // 0x10000 + n for <Task version="1.n">, else 0
        bool maintenance = false;
    };
    std::optional<Cache> cache;
    // A modeled task's XML read as a canonical one too (when it qualifies):
    // a retained registration still equal to the canonical image's is
    // compared with that image (Tpm-Maintenance in tpm-tasks 9444).
    std::shared_ptr<const RegisteredTask> canonical_form;
};
// Register a new task, or re-register a changed one under a new GUID (the
// previous Tasks record and index links are removed), exactly as offline CBS
// does: TaskCache only, no System32\Tasks file. Returns the GUID.
std::string write_task_registration(HiveEdit &software, const RegisteredTask &task);
// Unregister a task its component no longer declares (TaskCache only).
void remove_task_registration(HiveEdit &software, const std::string &uri);
bool read_registered_tasks(xmlNode *group, std::vector<RegisteredTask> &out);
void verify_registered_task(const HiveEdit &software, const RegisteredTask &task);

// Retain a task only when the old and new signed XML agree and the complete
// persisted registration agrees with the independently authenticated UUP hive.
class TaskBaseline {
  public:
    explicit TaskBaseline(std::function<std::vector<uint8_t>()> source);
    explicit TaskBaseline(std::shared_ptr<const wt_spill::SpillBlob> blob);
    ~TaskBaseline();
    void preload(std::span<const uint8_t> software_hive);
    std::string verify(const HiveEdit &installed, const RegisteredTask &task);
    void verify_reopened(const HiveEdit &installed);
    // A later component registered this task anew: its earlier retention no
    // longer holds (Compatibility Appraiser within one update).
    void rewritten(const std::string &uri);
    // The task went with its component: nothing is left to verify.
    void removed(const std::string &uri);
    // Whether a component of this servicing chain registered the task anew.
    // Or retained it, verified against another declaration of the same task.
    bool retained_otherwise(const std::string &uri, const std::array<uint8_t, 32> &digest) const {
        auto it = retained.find(uri);
        return it != retained.end() && it->second.digest != digest;
    }
    bool was_rewritten(const std::string &uri) const {
        return rewritten_uris.contains(uri);
    }
    void update_feature_tasks(HiveEdit &installed, const std::vector<RegisteredTask> &previous,
                              const std::vector<RegisteredTask> &incoming);
    bool used() const {
        return !retained.empty() || !modified.empty();
    }

  private:
    struct Snapshot;
    std::function<std::vector<uint8_t>()> source;
    std::shared_ptr<const wt_spill::SpillBlob> blob;
    std::unique_ptr<Snapshot> snapshot;
    const wt_spill::SpillBlob &ensure_blob();
    Snapshot &ensure_snapshot(const std::string &need_clsid = {});
    std::string verify_with(const HiveEdit &installed, const RegisteredTask &task, const Snapshot &orig);
    std::map<std::string, RegisteredTask> retained;
    std::set<std::string> rewritten_uris;
    struct Update {
        RegisteredTask task;
        std::string id;
        std::vector<uint8_t> actions, triggers, sd, tree_security, record_security, index_security;
    };
    std::map<std::string, Update> modified;
    static std::string verify_update(const HiveEdit &installed, const Update &expected);
};

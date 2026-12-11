#pragma once

#include "watchdog/accounts/registry.hpp"
#include "watchdog/core/host.hpp"
#include "watchdog/core/json.hpp"
#include "watchdog/core/protocol.hpp"
#include "watchdog/state/notifications.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace watchdog::state {

inline constexpr std::uint64_t STATE_VERSION = 1;
inline constexpr std::int64_t REPAIR_ATTEMPT_COOLDOWN_MS = 60 * 60'000;
inline constexpr std::string_view CYCLE_LOCK_FILE = "cycle.lock";
inline constexpr std::size_t VALIDATION_CACHE_ENTRIES = 8;

struct HostState {
    std::int64_t next_due_ms = 0;
    std::optional<std::int64_t> last_check_ms;
    std::string last_status = "pending";
    std::optional<std::string> relay;
    std::uint64_t consecutive_failures = 0;
    std::uint32_t consecutive_unobservable_failures = 0;
    std::uint32_t consecutive_relay_errored = 0;
    std::optional<std::int64_t> last_recovery_ms;
    std::optional<std::int64_t> last_daemon_restart_ms;
    std::optional<std::int64_t> last_update_ms;
    std::uint32_t update_failures = 0;
    std::optional<std::string> installed_version;
    std::optional<std::string> gateway;
    std::optional<std::string> gateway_fingerprint;
    std::optional<std::int64_t> gateway_attempt_ms;
    std::optional<std::string> gateway_outcome;
    std::optional<std::int64_t> gateway_outage_since_ms;
    std::optional<bool> gateway_outage_alerted;
    std::uint32_t gateway_unhealthy_cycles = 0;
    std::optional<std::int64_t> gateway_ensure_attempt_ms;
    std::optional<std::int64_t> gateway_restart_attempt_ms;
    std::optional<std::string> gateway_ensure_pending;
    std::optional<std::string> gateway_ensure_detail;
    std::optional<std::string> gateway_unit_state;
    core::JsonObject extra;

    bool operator==(const HostState&) const = default;
};

struct Hosts {
    HostState vps;
    HostState mac;
    core::JsonObject extra;

    [[nodiscard]] HostState& at(core::HostId host) noexcept;
    [[nodiscard]] const HostState& at(core::HostId host) const noexcept;
    bool operator==(const Hosts&) const = default;
};

struct RepairAgentState {
    std::int64_t last_ms;
    std::string runner;
    std::string outcome;
    core::JsonObject extra;

    bool operator==(const RepairAgentState&) const = default;
};

enum class FixedRepairFault {
    pool_dead_slot,
    config_missing_catalog,
    helper_error,
    repeated_probe_failure,
    relay_errored,
};

inline constexpr std::array FIXED_REPAIR_FAULTS{
    FixedRepairFault::pool_dead_slot,
    FixedRepairFault::config_missing_catalog,
    FixedRepairFault::helper_error,
    FixedRepairFault::repeated_probe_failure,
    FixedRepairFault::relay_errored,
};

[[nodiscard]] std::string_view as_str(FixedRepairFault fault);

struct RepairAttemptState {
    std::int64_t last_ms;
    std::string runner;
    std::string outcome;
    std::uint32_t consecutive_decision_failures = 0;
    bool decision_failure_alerted = false;
    core::JsonObject extra;

    bool operator==(const RepairAttemptState&) const = default;
};

struct ReleaseCheckState {
    std::int64_t checked_ms;
    std::optional<std::string> latest;
    core::JsonObject extra;

    bool operator==(const ReleaseCheckState&) const = default;
};

enum class AccessOwnerHost { vps, mac, pi };

[[nodiscard]] std::string_view as_str(AccessOwnerHost host);

struct AccessBinding {
    AccessOwnerHost owner_host;
    accounts::ProfileId owner_profile;
    std::string source_sha256;
    std::string leaf_sha256;
    std::string account_id_hash;
    std::string user_id_hash;
    core::JsonObject extra;

    [[nodiscard]] bool has_valid_shape() const noexcept;
    bool operator==(const AccessBinding&) const = default;
};

struct SharingReceipt {
    std::string share_outcome;
    std::int64_t share_ms;
    std::optional<std::string> owner;
    std::optional<std::string> pool_outcome;
    std::optional<std::int64_t> pool_ms;
    std::optional<std::string> pool_reason;
    core::JsonObject extra;

    bool operator==(const SharingReceipt&) const = default;
};

// Map keys remain their schema-1 wire tokens, including additive or legacy keys.
struct WatchdogState {
    std::uint64_t version = STATE_VERSION;
    std::int64_t updated_ms = 0;
    Hosts hosts;
    std::map<std::string, std::string> pins;
    std::optional<std::map<std::string, AccessBinding>> access_owners;
    std::optional<RepairAgentState> repair_agent;
    std::optional<std::map<std::string, RepairAttemptState>> repair_attempts;
    std::map<std::string, std::int64_t> credential_alerts;
    std::map<std::string, std::int64_t> refresh_attempts;
    std::optional<ReleaseCheckState> release;
    std::optional<std::map<std::string, SharingReceipt>> sharing_receipts;
    core::JsonObject extra;

    bool operator==(const WatchdogState&) const = default;
};

struct WatchdogPaths {
    std::filesystem::path root;
    std::filesystem::path state_file;
    std::filesystem::path lock_dir;

    bool operator==(const WatchdogPaths&) const = default;
};

enum class StateErrorKind { io, json, unsupported_version, missing_hosts, symlink_state };

struct StateError {
    StateErrorKind kind;
    std::error_code io_error{};
    std::uint64_t version = 0;

    [[nodiscard]] std::string message() const;
};

[[nodiscard]] HostState fresh_host_state(std::int64_t now_ms);
[[nodiscard]] WatchdogState fresh_state(std::int64_t now_ms);
[[nodiscard]] WatchdogPaths watchdog_paths(const std::filesystem::path& home);

[[nodiscard]] core::Json to_json(const WatchdogState& state);
[[nodiscard]] core::Result<WatchdogState, StateError> decode_watchdog_state(
    const core::Json& root, std::int64_t now_ms);
[[nodiscard]] core::Result<WatchdogState, StateError> load_watchdog_state(
    const WatchdogPaths& paths, std::int64_t now_ms);
[[nodiscard]] core::Result<void, StateError> save_watchdog_state(
    const WatchdogPaths& paths, const WatchdogState& state);

[[nodiscard]] std::string repair_attempt_key(core::HostId host, FixedRepairFault fault);
[[nodiscard]] bool repair_attempt_due(const WatchdogState& state, core::HostId host,
                                      FixedRepairFault fault, std::int64_t now_ms);
void record_repair_attempt(WatchdogState& state, core::HostId host, FixedRepairFault fault,
                           std::int64_t last_ms, std::string runner, std::string outcome);
[[nodiscard]] std::uint32_t record_decision_failure(WatchdogState& state, core::HostId host,
                                                   FixedRepairFault fault);
void reset_decision_failure(WatchdogState& state, core::HostId host, FixedRepairFault fault);
void mark_decision_failure_alerted(WatchdogState& state, core::HostId host, FixedRepairFault fault);

[[nodiscard]] std::vector<core::HostId> due_hosts(const WatchdogState& state, std::int64_t now_ms);
[[nodiscard]] std::int64_t next_due_slot_ms(std::uint64_t interval_ms, std::int64_t admitted_ms,
                                            std::int64_t previous_due_ms);
[[nodiscard]] HostState advance_host_state(const HostState& host, std::int64_t admitted_ms,
                                           core::HostId host_id, std::string_view status,
                                           std::optional<std::string> relay);

enum class WatchdogLockStatus { held, busy, unlocked };

class WatchdogLock {
public:
    ~WatchdogLock();
    WatchdogLock(WatchdogLock&& other) noexcept;
    WatchdogLock& operator=(WatchdogLock&& other) noexcept;
    WatchdogLock(const WatchdogLock&) = delete;
    WatchdogLock& operator=(const WatchdogLock&) = delete;

    [[nodiscard]] static WatchdogLock busy() noexcept;
    [[nodiscard]] static WatchdogLock unlocked() noexcept;
    [[nodiscard]] WatchdogLockStatus status() const noexcept { return status_; }
    [[nodiscard]] bool is_busy() const noexcept { return status_ == WatchdogLockStatus::busy; }

private:
    friend class FileStateStore;

    explicit WatchdogLock(WatchdogLockStatus status, int fd = -1) noexcept;
    WatchdogLockStatus status_;
    int fd_;
};

struct ValidationCacheEntry {
    std::string sha256;
    core::ValidationClass classification;
    std::optional<std::uint16_t> http_status;
    std::optional<std::string> detail;
    std::int64_t checked_ms;

    bool operator==(const ValidationCacheEntry&) const = default;
};

using ValidationCache = std::map<std::string, ValidationCacheEntry>;

[[nodiscard]] core::Result<ValidationCache, StateError> read_validation_cache(
    const std::filesystem::path& root);
[[nodiscard]] core::Result<void, StateError> write_validation_cache(
    const std::filesystem::path& root, const ValidationCache& cache);

class StateStorePort {
public:
    virtual ~StateStorePort() = default;

    [[nodiscard]] virtual core::Result<WatchdogState, StateError> load(std::int64_t now_ms) const = 0;
    [[nodiscard]] virtual core::Result<void, StateError> save(const WatchdogState& state) const = 0;

    [[nodiscard]] virtual core::Result<WatchdogLock, StateError> acquire_lock(std::int64_t now_ms) const {
        static_cast<void>(now_ms);
        return WatchdogLock::busy();
    }
    [[nodiscard]] virtual core::Result<ValidationCache, StateError> load_validation_cache() const {
        return ValidationCache{};
    }
    [[nodiscard]] virtual core::Result<void, StateError> save_validation_cache(
        const ValidationCache& cache) const {
        static_cast<void>(cache);
        return {};
    }
    [[nodiscard]] virtual std::optional<NotificationCooldown> notification_cooldown() const {
        return std::nullopt;
    }
};

class FileStateStore final : public StateStorePort {
public:
    explicit FileStateStore(WatchdogPaths paths);

    [[nodiscard]] const WatchdogPaths& paths() const noexcept { return paths_; }
    [[nodiscard]] core::Result<WatchdogState, StateError> load(std::int64_t now_ms) const override;
    [[nodiscard]] core::Result<void, StateError> save(const WatchdogState& state) const override;
    [[nodiscard]] core::Result<WatchdogLock, StateError> acquire_lock(std::int64_t now_ms) const override;
    [[nodiscard]] core::Result<ValidationCache, StateError> load_validation_cache() const override;
    [[nodiscard]] core::Result<void, StateError> save_validation_cache(const ValidationCache& cache) const override;
    [[nodiscard]] std::optional<NotificationCooldown> notification_cooldown() const override;

private:
    WatchdogPaths paths_;
};

}  // namespace watchdog::state

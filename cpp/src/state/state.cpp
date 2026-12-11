#include "watchdog/state/state.hpp"

#include "detail.hpp"

#include <algorithm>
#include <cerrno>
#include <limits>
#include <stdexcept>
#include <utility>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace watchdog::state {
namespace {

template <typename State>
auto find_attempt(State& state, core::HostId host, FixedRepairFault fault)
    -> decltype(&state.repair_attempts->begin()->second) {
    if (!state.repair_attempts) {
        return nullptr;
    }
    const auto found = state.repair_attempts->find(repair_attempt_key(host, fault));
    return found == state.repair_attempts->end() ? nullptr : &found->second;
}

auto& attempt_map(WatchdogState& state) {
    return state.repair_attempts ? *state.repair_attempts : state.repair_attempts.emplace();
}

bool is_lower_hex(std::string_view text, std::size_t size) noexcept {
    return text.size() == size && std::ranges::all_of(text, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

core::Result<bool, StateError> legacy_lock_exists(const std::filesystem::path& path) {
    struct stat info {};
    if (::lstat(path.c_str(), &info) == 0) {
        return true;
    }
    const auto error = detail::last_error();
    if (error == std::errc::no_such_file_or_directory) {
        return false;
    }
    return StateError{StateErrorKind::io, error};
}

StateError unsafe_lock() {
    return {StateErrorKind::io, std::make_error_code(std::errc::permission_denied)};
}

void close_lock(int fd) noexcept {
    if (fd != -1) {
        static_cast<void>(::close(fd));
    }
}

}  // namespace

HostState& Hosts::at(core::HostId host) noexcept {
    return host == core::HostId::vps ? vps : mac;
}

const HostState& Hosts::at(core::HostId host) const noexcept {
    return host == core::HostId::vps ? vps : mac;
}

std::string_view as_str(FixedRepairFault fault) {
    switch (fault) {
        case FixedRepairFault::pool_dead_slot: return "pool-dead-slot";
        case FixedRepairFault::config_missing_catalog: return "config-missing-catalog";
        case FixedRepairFault::helper_error: return "helper-error";
        case FixedRepairFault::repeated_probe_failure: return "repeated-probe-failure";
        case FixedRepairFault::relay_errored: return "relay-errored";
    }
    return {};
}

std::string_view as_str(AccessOwnerHost host) {
    switch (host) {
        case AccessOwnerHost::vps: return "vps";
        case AccessOwnerHost::mac: return "mac";
        case AccessOwnerHost::pi: return "pi";
    }
    return {};
}

bool AccessBinding::has_valid_shape() const noexcept {
    return owner_profile.value() == "primary" && is_lower_hex(source_sha256, 64) &&
        is_lower_hex(leaf_sha256, 64) && is_lower_hex(account_id_hash, 16) &&
        is_lower_hex(user_id_hash, 16);
}

std::string StateError::message() const {
    switch (kind) {
        case StateErrorKind::io: return "state I/O failed: " + io_error.message();
        case StateErrorKind::json: return "state JSON failed";
        case StateErrorKind::unsupported_version:
            return "state schema version " + std::to_string(version) + " is unsupported";
        case StateErrorKind::missing_hosts: return "state has no hosts object";
        case StateErrorKind::symlink_state: return "state file is a symlink";
    }
    return {};
}

HostState fresh_host_state(std::int64_t now_ms) {
    HostState state;
    state.next_due_ms = now_ms;
    return state;
}

WatchdogState fresh_state(std::int64_t now_ms) {
    WatchdogState state;
    state.updated_ms = now_ms;
    state.hosts.vps = fresh_host_state(now_ms);
    state.hosts.mac = fresh_host_state(now_ms);
    return state;
}

WatchdogPaths watchdog_paths(const std::filesystem::path& home) {
    auto root = home / ".local" / "state" / "codex-remote-watchdog";
    return {root, root / "state.json", root / "lock.d"};
}

core::Result<WatchdogState, StateError> load_watchdog_state(const WatchdogPaths& paths,
                                                          std::int64_t now_ms) {
    const auto body = detail::read_file(paths.state_file, true);
    if (!body) {
        if (body.error() == std::errc::no_such_file_or_directory) {
            return fresh_state(now_ms);
        }
        return StateError{StateErrorKind::io, body.error()};
    }
    const auto json = core::parse_json(*body);
    if (!json) {
        return StateError{StateErrorKind::json};
    }
    return decode_watchdog_state(*json, now_ms);
}

core::Result<void, StateError> save_watchdog_state(const WatchdogPaths& paths,
                                                   const WatchdogState& state) {
    struct stat info {};
    if (::lstat(paths.state_file.c_str(), &info) == 0 && S_ISLNK(info.st_mode)) {
        return StateError{StateErrorKind::symlink_state};
    }
    const auto directory = detail::create_private_directory(paths.root);
    if (!directory) {
        return StateError{StateErrorKind::io, directory.error()};
    }
    const auto name = paths.state_file.filename().string();
    const auto body = core::serialize_json(to_json(state), core::JsonFormat::pretty);
    if (!core::valid_utf8(body)) {
        return StateError{StateErrorKind::json};
    }
    const auto result = detail::atomic_write(
        paths.state_file, body, core::valid_utf8(name) ? std::string_view(name) : std::string_view("state"), true);
    if (!result) {
        return StateError{StateErrorKind::io, result.error()};
    }
    return {};
}

std::string repair_attempt_key(core::HostId host, FixedRepairFault fault) {
    std::string key(core::as_str(host));
    key += ':';
    key.append(as_str(fault));
    return key;
}

bool repair_attempt_due(const WatchdogState& state, core::HostId host, FixedRepairFault fault,
                        std::int64_t now_ms) {
    const auto* attempt = find_attempt(state, host, fault);
    return !attempt || detail::saturating_sub(now_ms, attempt->last_ms) >= REPAIR_ATTEMPT_COOLDOWN_MS;
}

void record_repair_attempt(WatchdogState& state, core::HostId host, FixedRepairFault fault,
                           std::int64_t last_ms, std::string runner, std::string outcome) {
    auto& attempt = attempt_map(state)[repair_attempt_key(host, fault)];
    attempt.last_ms = last_ms;
    attempt.runner = std::move(runner);
    attempt.outcome = std::move(outcome);
}

std::uint32_t record_decision_failure(WatchdogState& state, core::HostId host, FixedRepairFault fault) {
    auto& attempt = attempt_map(state).try_emplace(
        repair_attempt_key(host, fault),
        RepairAttemptState{0, std::string(core::as_str(host)), "requested", 0, false, {}}).first->second;
    if (attempt.consecutive_decision_failures < std::numeric_limits<std::uint32_t>::max()) {
        ++attempt.consecutive_decision_failures;
    }
    return attempt.consecutive_decision_failures;
}

void reset_decision_failure(WatchdogState& state, core::HostId host, FixedRepairFault fault) {
    if (auto* attempt = find_attempt(state, host, fault)) {
        attempt->consecutive_decision_failures = 0;
        attempt->decision_failure_alerted = false;
    }
}

void mark_decision_failure_alerted(WatchdogState& state, core::HostId host, FixedRepairFault fault) {
    if (auto* attempt = find_attempt(state, host, fault)) {
        attempt->decision_failure_alerted = true;
    }
}

std::vector<core::HostId> due_hosts(const WatchdogState& state, std::int64_t now_ms) {
    std::vector<core::HostId> due;
    for (const auto host : core::HOST_ORDER) {
        const auto& entry = state.hosts.at(host);
        if (entry.next_due_ms <= now_ms ||
            (entry.last_check_ms &&
             detail::saturating_sub(now_ms, *entry.last_check_ms) >=
                 static_cast<std::int64_t>(core::due_ms(host)))) {
            due.push_back(host);
        }
    }
    return due;
}

std::int64_t next_due_slot_ms(std::uint64_t interval_ms, std::int64_t admitted_ms,
                              std::int64_t previous_due_ms) {
    if (interval_ms == 0 ||
        interval_ms > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        throw std::invalid_argument("invalid host interval");
    }
    const auto interval = static_cast<std::int64_t>(interval_ms);
    const auto latest = previous_due_ms > 0 ? std::max(admitted_ms, previous_due_ms) : admitted_ms;
    const auto remainder = latest % interval;
    return detail::add_nonnegative(latest, remainder < 0 ? -remainder : interval - remainder);
}

HostState advance_host_state(const HostState& host, std::int64_t admitted_ms, core::HostId host_id,
                             std::string_view status, std::optional<std::string> relay) {
    auto next = host;
    next.next_due_ms = next_due_slot_ms(core::due_ms(host_id), admitted_ms, host.next_due_ms);
    next.last_check_ms = admitted_ms;
    next.last_status = status;
    next.relay = std::move(relay);
    if (status == "ok") {
        next.consecutive_failures = 0;
    } else if (host.consecutive_failures < std::numeric_limits<std::uint64_t>::max()) {
        ++next.consecutive_failures;
    }
    return next;
}

WatchdogLock::WatchdogLock(WatchdogLockStatus status, int fd) noexcept : status_(status), fd_(fd) {}

WatchdogLock::~WatchdogLock() {
    close_lock(fd_);
}

WatchdogLock::WatchdogLock(WatchdogLock&& other) noexcept
    : status_(std::exchange(other.status_, WatchdogLockStatus::unlocked)),
      fd_(std::exchange(other.fd_, -1)) {}

WatchdogLock& WatchdogLock::operator=(WatchdogLock&& other) noexcept {
    if (this != &other) {
        close_lock(fd_);
        status_ = std::exchange(other.status_, WatchdogLockStatus::unlocked);
        fd_ = std::exchange(other.fd_, -1);
    }
    return *this;
}

WatchdogLock WatchdogLock::busy() noexcept {
    return WatchdogLock(WatchdogLockStatus::busy);
}

WatchdogLock WatchdogLock::unlocked() noexcept {
    return WatchdogLock(WatchdogLockStatus::unlocked);
}

FileStateStore::FileStateStore(WatchdogPaths paths) : paths_(std::move(paths)) {}

core::Result<WatchdogState, StateError> FileStateStore::load(std::int64_t now_ms) const {
    return load_watchdog_state(paths_, now_ms);
}

core::Result<void, StateError> FileStateStore::save(const WatchdogState& state) const {
    return save_watchdog_state(paths_, state);
}

core::Result<WatchdogLock, StateError> FileStateStore::acquire_lock(std::int64_t) const {
    const auto directory = detail::create_private_directory(paths_.root);
    if (!directory) {
        return StateError{StateErrorKind::io, directory.error()};
    }
    const auto legacy_before = legacy_lock_exists(paths_.lock_dir);
    if (!legacy_before) {
        return legacy_before.error();
    }
    if (*legacy_before) {
        return WatchdogLock::busy();
    }

    const auto path = paths_.root / CYCLE_LOCK_FILE;
    detail::Descriptor file(::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (file.get() < 0) {
        return StateError{StateErrorKind::io, detail::last_error()};
    }
    struct stat metadata {};
    if (::fstat(file.get(), &metadata) != 0) {
        return StateError{StateErrorKind::io, detail::last_error()};
    }
    if (!S_ISREG(metadata.st_mode) || metadata.st_uid != ::geteuid() ||
        (metadata.st_mode & 0777) != 0600 || metadata.st_nlink != 1) {
        return unsafe_lock();
    }
    if (::flock(file.get(), LOCK_EX | LOCK_NB) != 0) {
        const auto error = detail::last_error();
        if (error == std::errc::operation_would_block) {
            return WatchdogLock::busy();
        }
        return StateError{StateErrorKind::io, error};
    }
    struct stat current {};
    if (::lstat(path.c_str(), &current) != 0) {
        return StateError{StateErrorKind::io, detail::last_error()};
    }
    if (S_ISLNK(current.st_mode) || current.st_dev != metadata.st_dev ||
        current.st_ino != metadata.st_ino) {
        return unsafe_lock();
    }
    const auto legacy_after = legacy_lock_exists(paths_.lock_dir);
    if (!legacy_after) {
        return legacy_after.error();
    }
    if (*legacy_after) {
        return WatchdogLock::busy();
    }
    return WatchdogLock(WatchdogLockStatus::held, file.release());
}

core::Result<ValidationCache, StateError> FileStateStore::load_validation_cache() const {
    return read_validation_cache(paths_.root);
}

core::Result<void, StateError> FileStateStore::save_validation_cache(const ValidationCache& cache) const {
    return write_validation_cache(paths_.root, cache);
}

std::optional<NotificationCooldown> FileStateStore::notification_cooldown() const {
    return NotificationCooldown(paths_.root / "notification-cooldowns.json", paths_.state_file);
}

}  // namespace watchdog::state

#pragma once

#include "watchdog/controller/model.hpp"

#include <deque>

namespace watchdog::controller::test {

inline constexpr auto vps = core::ExecutionTarget::remote(core::HostId::vps);
inline constexpr auto mac = core::ExecutionTarget::remote(core::HostId::mac);
inline constexpr auto pi = core::ExecutionTarget::local_pi();

class TempDir {
public:
    TempDir();
    ~TempDir();
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    const std::filesystem::path& path() const { return path_; }
private:
    std::filesystem::path path_;
};

class FakeClock : public core::Clock {
public:
    explicit FakeClock(std::int64_t now) : wall_(now) {}
    void set(std::int64_t now) { wall_ = now; }
    std::int64_t wall_ms() const override { return wall_; }
    std::uint64_t monotonic_ms() const override { return static_cast<std::uint64_t>(wall_); }
private:
    std::int64_t wall_;
};

class FakeState : public state::StateStorePort {
public:
    explicit FakeState(state::WatchdogState initial, bool ledger = false);
    static FakeState with_cooldown(state::WatchdogState initial) {
        return FakeState(std::move(initial), true);
    }
    state::WatchdogState snapshot() const { return saved; }
    std::size_t saves() const { return save_count; }
    std::optional<std::filesystem::path> cooldown_path() const;
    core::Result<state::WatchdogState, state::StateError> load(std::int64_t now) const override;
    core::Result<void, state::StateError> save(const state::WatchdogState& state) const override;
    core::Result<state::WatchdogLock, state::StateError> acquire_lock(std::int64_t now) const override;
    core::Result<state::ValidationCache, state::StateError> load_validation_cache() const override;
    core::Result<void, state::StateError> save_validation_cache(const state::ValidationCache& value) const override;
    std::optional<state::NotificationCooldown> notification_cooldown() const override;

    mutable state::WatchdogState saved;
    mutable state::ValidationCache cache;
private:
    std::unique_ptr<TempDir> directory;
    mutable std::size_t save_count = 0;
};

struct RecordedCall {
    core::ExecutionTarget target;
    std::string verb;
    std::optional<core::ProfileId> profile;
    std::optional<std::string> stdin_op;
    std::chrono::milliseconds deadline;
};

using RunResult = core::Result<core::HelperRun, core::RuntimeError>;
using HttpResult = core::Result<core::HttpReply, core::RuntimeError>;

class FakeRuntime : public core::RuntimePort {
public:
    void push(core::ExecutionTarget target, std::string_view verb, core::HelperRun run);
    void push_err(core::ExecutionTarget target, std::string_view verb, core::RuntimeError error);
    void push_notify(HttpResult reply);
    void push_system_one(HttpResult reply);
    std::vector<RecordedCall> helper_calls(std::string_view verb) const;
    std::size_t network_calls(std::string_view label) const;
    static core::HelperRun default_run(std::string_view verb);

    RunResult run_helper(core::ExecutionTarget target, const core::HelperRequest& request,
                         std::chrono::milliseconds deadline) override;
    HttpResult network(const core::NetworkRequest& request) override;
    core::Result<std::unique_ptr<core::RpcPort>, core::RuntimeError> rpc(const core::ProfileId&) override;
    core::Result<core::ProcessOutput, core::RuntimeError> fixed_operation(const core::FixedOperation&) override;

    std::vector<RecordedCall> calls;
    std::vector<core::NotifyRequest> notify_requests;
    std::vector<std::string> network_labels;
private:
    std::map<std::pair<std::string, std::string>, std::deque<RunResult>> queues_;
    std::deque<HttpResult> notify_;
    std::deque<HttpResult> system_one_;
};

core::Json json(std::string_view value);
std::vector<std::uint8_t> bytes(std::string_view value);
core::ProcessOutput process_output(std::int32_t code, std::vector<std::uint8_t> output);
core::HelperRun envelope_run(std::string_view op, std::optional<bool> ok, core::Json fields,
                             std::vector<std::uint8_t> output = {});
core::Json probe_report(std::string_view status, std::string_view relay);
core::Json gateway(std::string_view status);
core::Json profile(std::string_view name, bool exists, std::optional<std::string_view> auth_mode,
                   std::optional<std::string_view> sha, std::optional<std::string_view> account,
                   std::optional<std::string_view> user, std::optional<std::string_view> leaf,
                   std::optional<std::int64_t> expires_ms, std::optional<std::int64_t> last_refresh_ms,
                   std::optional<core::Json> owner = std::nullopt);
core::Json validation(std::string_view name, std::string_view classification, std::optional<std::uint16_t> status);
core::HelperRun cycle_run(std::string_view report_status, std::string_view relay,
                          core::JsonArray profiles = {}, core::JsonArray validations = {},
                          std::optional<core::Json> gateway = std::nullopt,
                          std::optional<core::Json> pool = std::nullopt,
                          std::optional<core::Json> gateway_auth = std::nullopt);
core::HelperRun healthy_cycle();
core::HelperRun errored_relay_cycle();
core::HelperRun catalog_missing_model_cycle(std::string_view relay);
void seed_alerted_repair_attempt(state::WatchdogState& initial, core::HostId host,
                                 state::FixedRepairFault fault, std::int64_t last_ms);
state::WatchdogState pinned_state(std::int64_t now, std::string_view account);
core::HelperRun helper_fixture(std::string_view name);

}  // namespace watchdog::controller::test

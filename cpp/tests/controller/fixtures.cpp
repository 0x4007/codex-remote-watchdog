#include "fixtures.hpp"

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <unistd.h>

namespace watchdog::controller::test {
namespace {

template<typename T>
core::Json nullable(const std::optional<T>& value) {
    return value ? core::Json(*value) : core::Json(nullptr);
}

template<typename T>
T pop(std::deque<T>& queue, T fallback) {
    if (queue.empty()) return fallback;
    T result = std::move(queue.front());
    queue.pop_front();
    return result;
}

}  // namespace

TempDir::TempDir() {
    auto name = (std::filesystem::path(WATCHDOG_CONTROLLER_TEST_DIR) / "cycle-XXXXXX").string();
    if (!::mkdtemp(name.data())) throw std::runtime_error("cannot create controller fixture directory");
    path_ = name;
}

TempDir::~TempDir() {
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
}

FakeState::FakeState(state::WatchdogState initial, bool ledger) : saved(std::move(initial)) {
    if (ledger) {
        directory = std::make_unique<TempDir>();
        if (!state::save_watchdog_state(state::watchdog_paths(directory->path()), saved)) {
            throw std::runtime_error("cannot seed fixture state");
        }
    }
}

std::optional<std::filesystem::path> FakeState::cooldown_path() const {
    if (!directory) return std::nullopt;
    return directory->path() / "notification-cooldowns.json";
}

core::Result<state::WatchdogState, state::StateError> FakeState::load(std::int64_t) const { return saved; }
core::Result<void, state::StateError> FakeState::save(const state::WatchdogState& value) const {
    saved = value;
    ++save_count;
    return {};
}
core::Result<state::WatchdogLock, state::StateError> FakeState::acquire_lock(std::int64_t) const {
    return state::WatchdogLock::unlocked();
}
core::Result<state::ValidationCache, state::StateError> FakeState::load_validation_cache() const {
    return cache;
}
core::Result<void, state::StateError> FakeState::save_validation_cache(const state::ValidationCache& value) const {
    cache = value;
    return {};
}
std::optional<state::NotificationCooldown> FakeState::notification_cooldown() const {
    if (!directory) return std::nullopt;
    return state::NotificationCooldown(*cooldown_path(), state::watchdog_paths(directory->path()).state_file);
}

core::Json json(std::string_view value) {
    auto parsed = core::parse_json(value);
    if (!parsed) throw std::runtime_error("invalid synthetic fixture JSON");
    return std::move(*parsed);
}
std::vector<std::uint8_t> bytes(std::string_view value) { return {value.begin(), value.end()}; }

core::ProcessOutput process_output(std::int32_t code, std::vector<std::uint8_t> output) {
    return {code, false, std::move(output), {}, false, false, 1};
}

core::HelperRun envelope_run(std::string_view op, std::optional<bool> ok, core::Json fields,
                             std::vector<std::uint8_t> output) {
    return {process_output(0, std::move(output)), core::HelperEnvelope{std::string(op), ok, std::nullopt,
            fields.as_object() ? std::move(*fields.as_object()) : core::JsonObject{}}};
}

core::Json probe_report(std::string_view status, std::string_view relay) {
    return core::JsonObject{
        {"status", status}, {"socketPresent", true}, {"codexPath", "/usr/local/bin/codex"},
        {"codexVersion", "0.163.0"}, {"appServerVersion", "0.163.0"}, {"managedCodexVersion", nullptr},
        {"initializeMs", 1}, {"remoteControl", core::JsonObject{{"status", relay}, {"environmentId", "fixture"}}},
        {"account", nullptr}, {"rateLimits", nullptr}, {"threads", core::JsonObject{{"total", 1}, {"active", 0}}},
        {"daemonCredential", nullptr}, {"catalog", nullptr}, {"detail", nullptr}};
}

core::Json gateway(std::string_view status) {
    return core::JsonObject{
        {"status", status}, {"applicable", true}, {"reachable", status == "ok"},
        {"listener", status == "ok" ? "ok" : "absent"}, {"plistTrusted", true},
        {"jobFailedOrNotRunning", status != "ok"}, {"staleDefinition", status == "stale_definition"},
        {"recoveryEligible", status == "stale_definition"}, {"fingerprint", nullptr}, {"detail", nullptr}};
}

core::Json profile(std::string_view name, bool exists, std::optional<std::string_view> auth_mode,
                   std::optional<std::string_view> sha, std::optional<std::string_view> account,
                   std::optional<std::string_view> user, std::optional<std::string_view> leaf,
                   std::optional<std::int64_t> expires_ms, std::optional<std::int64_t> last_refresh_ms,
                   std::optional<core::Json> owner) {
    core::JsonObject object{
        {"profile", name}, {"exists", exists}, {"mode", exists ? core::Json("600") : core::Json(nullptr)},
        {"sizeBytes", exists ? core::Json(1234) : core::Json(nullptr)}, {"sha256", nullable(sha)},
        {"accountIdHash", nullable(account)}, {"hasRefreshToken", exists && auth_mode != "chatgptAuthTokens"},
        {"accessExpiresMs", nullable(expires_ms)}, {"lastRefreshMs", nullable(last_refresh_ms)},
        {"authMode", nullable(auth_mode)}, {"userIdHash", nullable(user)}, {"leafSha256", nullable(leaf)}};
    if (owner) object.emplace_back("accessOwner", std::move(*owner));
    return object;
}

core::Json validation(std::string_view name, std::string_view classification, std::optional<std::uint16_t> status) {
    return core::JsonObject{{"profile", name}, {"class", classification}, {"httpStatus", nullable(status)}, {"detail", nullptr}};
}
core::HelperRun cycle_run(std::string_view report_status, std::string_view relay,
                          core::JsonArray profiles, core::JsonArray validations, std::optional<core::Json> gw,
                          std::optional<core::Json> pool, std::optional<core::Json> gateway_auth) {
    core::JsonObject fields{
        {"report", probe_report(report_status, relay)}, {"profiles", std::move(profiles)},
        {"validations", std::move(validations)},
        {"verbs", core::JsonArray{"cycle", "inspect", "probe", "validate", "validate-all", "refresh-profile",
             "recover", "restart-daemon", "logs", "update", "config-ensure", "gateway-reload", "gateway-pool",
             "gateway-pool-repair", "gateway-ensure", "gateway-restart", "adopt", "export", "import"}},
        {"credentialPolicy", "host-local"}, {"accessSharing", "access-only-v1"}};
    if (gw) fields.emplace_back("gateway", std::move(*gw));
    if (pool) fields.emplace_back("pool", std::move(*pool));
    if (gateway_auth) fields.emplace_back("gatewayAuth", std::move(*gateway_auth));
    return envelope_run("cycle", true, std::move(fields));
}

core::HelperRun healthy_cycle() { return cycle_run("ok", "connected", {}, {}, gateway("ok")); }
core::HelperRun errored_relay_cycle() { return cycle_run("ok", "errored", {}, {}, gateway("ok")); }
core::HelperRun catalog_missing_model_cycle(std::string_view relay) {
    auto run = cycle_run("ok", relay, {}, {}, gateway("ok"));
    auto* report = core::find(run.envelope->fields, "report")->as_object();
    core::set(*report, "catalog", core::JsonObject{
        {"status", "catalog_missing_model"}, {"activeProvider", "openai"}, {"configuredModel", nullptr},
        {"configuredModelPresent", false}, {"modelCount", nullptr}, {"providerCatalogUrlSet", nullptr},
        {"providerCatalogUrlIsGateway", nullptr}, {"apiKeyModelDiscovery", nullptr}, {"detail", nullptr}});
    return run;
}

void seed_alerted_repair_attempt(state::WatchdogState& initial, core::HostId host,
                                 state::FixedRepairFault fault, std::int64_t last_ms) {
    if (!initial.repair_attempts) initial.repair_attempts.emplace();
    initial.repair_attempts->insert_or_assign(state::repair_attempt_key(host, fault),
        state::RepairAttemptState{last_ms, std::string(core::as_str(host)), "requested", 2, true, {}});
}

state::WatchdogState pinned_state(std::int64_t now, std::string_view account) {
    auto state = state::fresh_state(now);
    state.pins["primary"] = account;
    return state;
}

core::HelperRun helper_fixture(std::string_view name) {
    static const auto fixtures = [] {
        std::ifstream input(std::filesystem::path(WATCHDOG_CONTROLLER_FIXTURES_DIR) / "helper-observations.json");
        if (!input) throw std::runtime_error("cannot read Rust helper observations");
        return json(std::string(std::istreambuf_iterator<char>(input), {}));
    }();
    const auto* fixture = fixtures.get(name);
    if (!fixture) throw std::runtime_error("missing Rust helper observation");
    return {process_output(0, bytes(core::serialize_json(*fixture))), std::nullopt};
}

void FakeRuntime::push(core::ExecutionTarget target, std::string_view verb, core::HelperRun run) {
    queues_[{std::string(core::as_str(target)), std::string(verb)}].emplace_back(std::move(run));
}
void FakeRuntime::push_err(core::ExecutionTarget target, std::string_view verb, core::RuntimeError error) {
    queues_[{std::string(core::as_str(target)), std::string(verb)}].emplace_back(error);
}
void FakeRuntime::push_notify(HttpResult reply) { notify_.push_back(std::move(reply)); }
void FakeRuntime::push_system_one(HttpResult reply) { system_one_.push_back(std::move(reply)); }

std::vector<RecordedCall> FakeRuntime::helper_calls(std::string_view verb) const {
    std::vector<RecordedCall> result;
    std::ranges::copy_if(calls, std::back_inserter(result), [verb](const auto& c) { return c.verb == verb; });
    return result;
}
std::size_t FakeRuntime::network_calls(std::string_view label) const {
    return static_cast<std::size_t>(std::ranges::count(network_labels, label));
}
core::HelperRun FakeRuntime::default_run(std::string_view verb) {
    if (verb == "inspect") return envelope_run(verb, true, core::JsonObject{{"profiles", core::JsonArray{}}});
    if (verb == "validate") {
        auto result = validation("primary", "valid", 200);
        core::set(*result.as_object(), "validatedSha256", std::string(64, 'e'));
        return envelope_run(verb, true, core::JsonObject{{"result", std::move(result)}});
    }
    if (verb == "import") return envelope_run(verb, true, json(R"({"result":{"code":"promoted"}})"));
    if (verb == "update") return envelope_run(verb, true, core::JsonObject{{"changed", false}});
    if (verb == "probe") return envelope_run(verb, true, core::JsonObject{{"report", probe_report("ok", "connected")}});
    if (verb == "refresh-profile") return envelope_run(verb, true, core::JsonObject{{"result", "fresh"}});
    const bool ok = verb == "adopt" || verb == "recover" || verb == "restart-daemon" ||
                    verb == "gateway-reload" || verb == "gateway-pool-repair";
    return envelope_run(verb, ok, core::JsonObject{});
}

RunResult FakeRuntime::run_helper(core::ExecutionTarget target, const core::HelperRequest& request,
                                  std::chrono::milliseconds deadline) {
    const auto& invocation = request.invocation();
    const std::string verb(core::as_str(invocation.verb()));
    std::optional<std::string> stdin_op;
    if (const auto& input = request.stdin_bytes(); input && !input->empty()) {
        const auto value = core::parse_json({reinterpret_cast<const char*>(input->data()), input->size()});
        if (value) {
            const auto* op = value->get("op");
            if (op && op->as_string()) stdin_op = *op->as_string();
        }
    }
    calls.push_back({target, verb, invocation.profile(), std::move(stdin_op), deadline});
    auto& queue = queues_[{std::string(core::as_str(target)), verb}];
    return pop(queue, RunResult(default_run(verb)));
}

HttpResult FakeRuntime::network(const core::NetworkRequest& request) {
    if (std::holds_alternative<core::network::LatestStableRelease>(request)) {
        network_labels.emplace_back("release");
        return core::HttpReply{302, {}, {{core::SafeHeader::location,
            "https://github.com/openai/codex/releases/tag/0.163.0"}}, false};
    }
    if (const auto* notify = std::get_if<core::network::Notify>(&request)) {
        notify_requests.push_back(notify->request);
        network_labels.emplace_back("notify");
        return pop(notify_, HttpResult(core::HttpReply{200, {}, {}, false}));
    }
    if (std::holds_alternative<core::network::SystemOne>(request)) {
        network_labels.emplace_back("system-one");
        return pop(system_one_, HttpResult(core::RuntimeError::denied));
    }
    network_labels.emplace_back(std::holds_alternative<core::network::GatewayRead>(request) ? "gateway" : "usage");
    return core::RuntimeError::unresolved;
}
core::Result<std::unique_ptr<core::RpcPort>, core::RuntimeError> FakeRuntime::rpc(const core::ProfileId&) {
    return core::RuntimeError::unresolved;
}
core::Result<core::ProcessOutput, core::RuntimeError> FakeRuntime::fixed_operation(const core::FixedOperation& op) {
    if (std::holds_alternative<core::fixed::VersionRead>(op)) return process_output(0, bytes("0.163.0\n"));
    return core::RuntimeError::unresolved;
}

}  // namespace watchdog::controller::test

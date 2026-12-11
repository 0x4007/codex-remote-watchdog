#include "watchdog/helper/gateway_ops.hpp"

#include "watchdog/credentials/credentials.hpp"
#include "watchdog/helper/config.hpp"
#include "watchdog/helper/support.hpp"

#include <chrono>
#include <filesystem>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

namespace watchdog::helper {
namespace {

using core::GatewayReadKind;
using core::HostId;
using core::Json;
using core::JsonObject;
using core::RuntimeError;
using core::RuntimePort;
using gateway::GatewayAuthExpectation;
using gateway::GatewayBindScope;
using gateway::GatewayEvaluation;
using gateway::GatewayInput;
using gateway::GatewayJobFacts;
using gateway::GatewayListenerFacts;
using gateway::GatewayListenerState;
using gateway::GatewayPoolRepairFacts;
using gateway::GatewayPoolState;
using gateway::GatewayStatus;

constexpr std::uint16_t GATEWAY_PORT = 7999;
constexpr std::string_view GATEWAY_RECOVERY_RECORD = "gateway-recovery.json";
constexpr std::uint64_t POOL_REPAIR_BUDGET_MS = 120'000;

enum class GatewayUnitState { active, inactive, unknown };
enum class GatewayServiceAction { start, restart };

std::string_view unit_state_name(GatewayUnitState state) {
    switch (state) {
        case GatewayUnitState::active: return "active";
        case GatewayUnitState::inactive: return "inactive";
        case GatewayUnitState::unknown: return "unknown";
    }
    return "unknown";
}

std::pair<GatewayListenerFacts, std::optional<std::string>> listener_facts(
    const HelperScope& scope, RuntimePort& runtime) {
    const bool cycle = scope.invocation.verb() == core::Verb::cycle;
    const auto expected = scope.target.remote_host() == HostId::mac
        ? GatewayAuthExpectation::local_no_auth : GatewayAuthExpectation::auth_required;
    GatewayListenerFacts facts{GatewayBindScope::unknown, {}, false, {}};
    if (!scope.allows(core::VerbNeed::service_read)) {
        return {std::move(facts), "gateway listener capability denied: serviceRead"};
    }
    const auto read = runtime.fixed_operation(core::fixed::GatewayListenerRead{});
    if (!read) {
        return {std::move(facts), read.error() == RuntimeError::denied
            ? "gateway listener capability denied: serviceRead" : "gateway listener table was unreadable"};
    }
    if (!read->timed_out && read->code && (!cycle || !read->stdout_truncated)) {
        facts.bind = gateway::parse_listener_bind_scope(utf8_lossy(read->stdout_bytes), GATEWAY_PORT);
        if (facts.bind == GatewayBindScope::absent && read->code != 0 && read->code != 1) {
            facts.bind = GatewayBindScope::unknown;
        }
    }
    const auto reply = runtime.network(core::network::GatewayRead{GatewayReadKind::auth_status});
    facts.auth = gateway::classify_gateway_auth(
        reply ? std::optional(reply->status) : std::nullopt, expected);
    if (!reply && reply.error() == RuntimeError::denied) {
        return {std::move(facts), "gateway auth status read capability denied"};
    }
    if (!reply && reply.error() == RuntimeError::deadline) {
        return {std::move(facts), "gateway auth status read timed out"};
    }
    if (!cycle && reply) {
        facts.reachable = true;
        return {std::move(facts), std::nullopt};
    }
    if (facts.bind != GatewayBindScope::unknown) {
        facts.refused = facts.bind == GatewayBindScope::absent;
        facts.reachable = !facts.refused;
    }
    if (cycle) {
        const auto health = runtime.network(core::network::GatewayRead{GatewayReadKind::health});
        if (health) {
            facts.health = health->status;
        }
    }
    return {std::move(facts), std::nullopt};
}

std::optional<GatewayJobFacts> job_facts(RuntimePort& runtime) {
    const auto output = runtime.fixed_operation(core::fixed::GatewayJobRead{});
    if (!output || output->timed_out || output->stdout_truncated || output->code != 0) {
        return std::nullopt;
    }
    return gateway::parse_launchctl_print(utf8_lossy(output->stdout_bytes));
}

GatewayUnitState mac_job_state(const std::optional<GatewayJobFacts>& facts) {
    if (!facts || !facts->known || !facts->state || facts->plist_path != gateway::GATEWAY_PLIST_PATH) {
        return GatewayUnitState::unknown;
    }
    const auto& state = *facts->state;
    if (state == "running") {
        return GatewayUnitState::active;
    }
    if (state == "spawn scheduled" || state == "exited" || state == "not running"
        || state == "waiting" || state == "stopped") {
        return GatewayUnitState::inactive;
    }
    return GatewayUnitState::unknown;
}

std::string exit_text(std::optional<std::int32_t> code) {
    return code ? std::to_string(*code) : "unknown";
}

std::pair<GatewayUnitState, std::optional<std::string>> unit_state(
    const HelperScope& scope, RuntimePort& runtime) {
    if (!scope.allows(core::VerbNeed::service_read)) {
        return {GatewayUnitState::unknown, "gateway unit state capability denied"};
    }
    if (scope.target.remote_host() == HostId::mac) {
        const auto state = mac_job_state(job_facts(runtime));
        return {state, state == GatewayUnitState::unknown
            ? std::optional{"gateway job state is not readable"} : std::nullopt};
    }
    const auto output = runtime.fixed_operation(core::fixed::GatewayUnitRead{});
    if (!output) {
        return {GatewayUnitState::unknown, output.error() == RuntimeError::denied
            ? "gateway unit state capability denied" : "gateway unit state backend unavailable"};
    }
    if (output->timed_out) {
        return {GatewayUnitState::unknown, "gateway unit state read timed out"};
    }
    if (output->code == 0 && !output->stdout_truncated) {
        const auto text = utf8_lossy(output->stdout_bytes);
        const auto line = std::string_view(text);
        const auto start = line.find_first_not_of(" \t\r\n");
        if (start != std::string_view::npos) {
            const auto state = line.substr(start, line.find_last_not_of(" \t\r\n") - start + 1);
            if (state == "active" || state == "activating" || state == "reloading") {
                return {GatewayUnitState::active, std::nullopt};
            }
            if (state == "inactive" || state == "failed") {
                return {GatewayUnitState::inactive, std::nullopt};
            }
        }
    }
    return {GatewayUnitState::unknown, "gateway unit state read exit " + exit_text(output->code)};
}

std::pair<std::filesystem::path, std::filesystem::path> gateway_paths(const HelperScope& scope) {
    if (scope.gateway_fixture()) {
        return {scope.home, scope.home / "Library/LaunchAgents/com.ubiquity.ai.local.plist"};
    }
    return {core::host_config(HostId::mac).home, gateway::GATEWAY_PLIST_PATH};
}

std::optional<std::vector<std::string>> on_disk_arguments(const std::filesystem::path& plist) {
    const auto bytes = credentials::read_regular_bytes(plist);
    return bytes ? gateway::parse_plist_program_arguments(utf8_lossy(*bytes)) : std::nullopt;
}

GatewayEvaluation evaluate_mac_gateway(const HelperScope& scope, RuntimePort& runtime) {
    const auto [expected_home, plist] = gateway_paths(scope);
    const bool host_match = scope.home == expected_home;
    const bool uid_match = host_match && current_uid() == gateway::GATEWAY_JOB_UID;
    GatewayInput input{host_match, uid_match, {}, GatewayListenerState::unknown, {}, {}, {}, {}, {}};
    if (!host_match || !uid_match) {
        return gateway::evaluate_gateway(std::move(input));
    }
    input.applicable = gateway_provider_applicable(scope);
    if (input.applicable != true) {
        return gateway::evaluate_gateway(std::move(input));
    }
    auto [facts, detail] = listener_facts(scope, runtime);
    if (detail) {
        input.plist_detail = std::move(detail);
        return gateway::evaluate_gateway(std::move(input));
    }
    auto [listener, listener_detail] = gateway::classify_gateway_listener(facts, true);
    input.health = facts.health;
    input.auth = std::move(facts.auth);
    input.listener = listener;
    input.plist_detail = std::move(listener_detail);
    const bool needs_definition = listener == GatewayListenerState::absent
        || listener == GatewayListenerState::unreachable;
    if (needs_definition) {
        auto trust = gateway::inspect_trusted_plist(plist, gateway::GATEWAY_JOB_UID);
        input.plist_trusted = trust.trusted;
        if (trust.detail) {
            input.plist_detail = std::move(trust.detail);
        }
        if (trust.trusted) {
            input.on_disk_arguments = on_disk_arguments(plist);
        }
    }
    const bool cycle = scope.invocation.verb() == core::Verb::cycle;
    if (cycle || needs_definition) {
        input.loaded = job_facts(runtime);
    }
    const auto state = mac_job_state(input.loaded);
    auto evaluation = gateway::evaluate_gateway(std::move(input));
    if (cycle) {
        evaluation.unit_state = unit_state_name(state);
    }
    return evaluation;
}

std::optional<std::string> prior_outcome(const HelperScope& scope, std::string_view fingerprint) {
    const auto record = read_state_json(state_file(scope, GATEWAY_RECOVERY_RECORD));
    if (record && pick_string(&*record, "fingerprint") == fingerprint) {
        return pick_string(&*record, "outcome");
    }
    return std::nullopt;
}

std::error_code write_attempt(const HelperScope& scope, std::string_view fingerprint,
                              std::int64_t attempted_at_ms, std::string_view outcome) {
    return write_state_json(state_file(scope, GATEWAY_RECOVERY_RECORD), JsonObject{
        {"attemptedAtMs", attempted_at_ms}, {"fingerprint", fingerprint}, {"outcome", outcome}, {"schema", 1},
    });
}

std::optional<bool> definition_current(const HelperScope& scope, RuntimePort& runtime) {
    const auto plist = gateway_paths(scope).second;
    if (!gateway::inspect_trusted_plist(plist, gateway::GATEWAY_JOB_UID).trusted) {
        return std::nullopt;
    }
    const auto disk = on_disk_arguments(plist);
    if (!disk) {
        return std::nullopt;
    }
    const auto loaded = job_facts(runtime);
    if (!loaded || !loaded->known || !loaded->state || !loaded->arguments
        || loaded->plist_path != gateway::GATEWAY_PLIST_PATH) {
        return std::nullopt;
    }
    return gateway::arguments_equal(*loaded->arguments, *disk);
}

std::pair<bool, std::optional<std::string>> reload_job(const HelperScope& scope, RuntimePort& runtime) {
    const auto output = runtime.fixed_operation(core::fixed::MacGatewayDefinitionReload{});
    if (!output) {
        return {false, output.error() == RuntimeError::denied
            ? "gateway reload capability denied" : "gateway reload failed"};
    }
    if (output->timed_out) {
        return {false, "gateway reload timed out"};
    }
    if (output->code != 0) {
        return {false, "gateway reload exit " + (output->code ? std::to_string(*output->code) : "unknown")};
    }
    const auto current = definition_current(scope, runtime);
    if (!current) {
        return {false, "reload verification inconclusive"};
    }
    if (!*current) {
        return {false, "loaded arguments still differ after reload"};
    }
    for (int attempt = 0; attempt < 3; ++attempt) {
        const auto [facts, detail] = listener_facts(scope, runtime);
        if (!detail && gateway::classify_gateway_listener(facts, true).first == GatewayListenerState::ok) {
            return {true, std::nullopt};
        }
        if (attempt < 2) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }
    }
    return {true, "definition reloaded; required gateway listener still failing"};
}

std::string repair_output_detail(const core::ProfileId& profile, const core::ProcessOutput& output) {
    const auto raw = profile.value() + ": " + utf8_lossy(output.stdout_bytes)
        + " " + utf8_lossy(output.stderr_bytes);
    std::string words;
    for (const auto word : split_whitespace(raw)) {
        if (!words.empty()) {
            words.push_back(' ');
        }
        words.append(word);
    }
    return truncate_detail(words, 300);
}

GatewayPoolRepairFacts repair_bound_primary(
    RuntimePort& runtime, const core::Clock& clock, const core::ProfileId& profile) {
    const auto started = clock.wall_ms();
    const auto now = clock.wall_ms();
    const auto elapsed = now > started
        ? static_cast<std::uint64_t>(now) - static_cast<std::uint64_t>(started) : 0;
    if (elapsed >= POOL_REPAIR_BUDGET_MS) {
        return {true, false, "gateway pool repair deadline exhausted"};
    }
    const auto reply = runtime.fixed_operation(
        core::fixed::ExternalOnlyGatewayPoolRepair{profile, POOL_REPAIR_BUDGET_MS - elapsed});
    if (!reply) {
        return {false, false, reply.error() == RuntimeError::denied
            ? "gateway pool repair capability denied" : "gateway pool repair backend unavailable"};
    }
    if (reply->timed_out) {
        return {true, false, profile.value() + ": gateway pool repair timed out"};
    }
    return {true, reply->code == 0, repair_output_detail(profile, *reply)};
}

bool has_bound_primary(const HelperScope& scope) {
    const auto& id = primary_profile();
    const auto* primary = scope.profile(id);
    if (!primary) {
        return false;
    }
    const auto bytes = credentials::read_regular_bytes(primary->auth_path);
    return bytes && credentials::inspect_access_binding(scope.home, id, *bytes).has_value();
}

core::HelperEnvelope run_gateway_service(const HelperScope& scope, RuntimePort& runtime,
                                         GatewayServiceAction action) {
    const bool restart = action == GatewayServiceAction::restart;
    const auto verb = restart ? "gateway-restart" : "gateway-ensure";
    const auto action_name = restart ? "restart" : "start";
    const auto failure = restart ? "restart-failed" : "start-failed";
    const auto result = [&](bool ok, std::string_view outcome, std::string_view effect,
                            GatewayUnitState state, std::optional<std::string> detail = {}) {
        return envelope(verb, ok, std::move(detail), {
            {"host", scope.host_name()}, {"result", outcome},
            {"action", effect}, {"activeState", unit_state_name(state)},
        });
    };
    if (!scope.target.remote_host()) {
        return result(false, "not-eligible", "none", GatewayUnitState::unknown,
                      "no gateway target on this host");
    }
    auto [before, detail] = unit_state(scope, runtime);
    if (before == GatewayUnitState::unknown) {
        return result(false, "state-unknown", "none", before, std::move(detail));
    }
    if (!restart && before == GatewayUnitState::active) {
        return result(true, "running", "none", before);
    }
    if (restart && before == GatewayUnitState::inactive) {
        return result(false, "not-active", "none", before, "gateway unit is not active");
    }

    const core::FixedOperation operation = restart
        ? core::FixedOperation(core::fixed::GatewayRestart{})
        : core::FixedOperation(core::fixed::GatewayEnsureStart{});
    const auto output = scope.allows(core::VerbNeed::service_tools)
        ? runtime.fixed_operation(operation) : RuntimeError::denied;
    if (!output) {
        const auto cause = output.error() == RuntimeError::denied
            ? " capability denied" : " backend unavailable";
        return result(false, failure, action_name, before, std::string("gateway ") + action_name + cause);
    }
    if (output->timed_out) {
        return result(false, failure, action_name, before, "service command timed out");
    }
    if (output->code != 0) {
        return result(false, failure, action_name, before, "service command exit " + exit_text(output->code));
    }

    auto after = GatewayUnitState::unknown;
    constexpr int max_readbacks = 5;
    for (int attempt = 0; attempt < max_readbacks; ++attempt) {
        after = unit_state(scope, runtime).first;
        if (after == GatewayUnitState::active) {
            return result(true, restart ? "restarted" : "started", action_name, after);
        }
        if (attempt + 1 < max_readbacks) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
    }
    return result(false, failure, action_name, after, restart
        ? "gateway unit is not active after restart" : "gateway unit did not become active after start");
}

}  // namespace

GatewayEvaluation host_gateway_evaluation(const HelperScope& scope, RuntimePort& runtime) {
    const auto host = scope.target.remote_host();
    if (host == HostId::vps) {
        auto [facts, detail] = listener_facts(scope, runtime);
        if (detail) {
            auto evaluation = gateway::evaluate_vps_gateway(GatewayListenerState::unknown, std::move(facts.auth));
            evaluation.detail = std::move(detail);
            return evaluation;
        }
        auto [listener, listener_detail] = gateway::classify_gateway_listener(facts, false);
        auto evaluation = gateway::evaluate_vps_gateway(listener, std::move(facts.auth));
        evaluation.health = facts.health;
        if (evaluation.health == 200 && evaluation.status == GatewayStatus::unavailable) {
            // PrivateUsers can hide the listener while the shared loopback answers.
            evaluation.status = GatewayStatus::ok;
            evaluation.detail.reset();
        }
        if (scope.invocation.verb() == core::Verb::cycle) {
            evaluation.unit_state = unit_state_name(unit_state(scope, runtime).first);
        }
        if (!evaluation.detail) {
            evaluation.detail = std::move(listener_detail);
        }
        return evaluation;
    }
    if (host == HostId::mac) {
        return evaluate_mac_gateway(scope, runtime);
    }
    return gateway::not_applicable_gateway();
}

GatewayPoolResult gateway_pool_result(const HelperScope& scope, RuntimePort& runtime,
                                      const core::Clock& clock) {
    if (!gateway_repo(scope)) {
        return GatewayPoolResult::not_attempted(gateway_unknown_pool("this host owns no gateway repository"));
    }
    const auto [upstream, upstream_read] = read_gateway_payload(runtime, GatewayReadKind::upstream_health);
    if (!upstream) {
        const auto* http = std::get_if<GatewayReadHttp>(&upstream_read);
        return GatewayPoolResult::not_attempted(gateway_unknown_pool(http && http->status != 200
            ? "pool health read returned HTTP " + std::to_string(http->status)
            : "pool health read was inconclusive"));
    }
    auto pool = gateway::parse_gateway_pool_facts(*upstream);
    auto [capacity, capacity_read] = read_gateway_payload(runtime, GatewayReadKind::admin_capacity);
    auto [identities, identity_read] = read_gateway_payload(runtime, GatewayReadKind::admin_identity);
    pool.auth_health = capacity && identities
        ? gateway::parse_gateway_account_health(*upstream, *capacity, *identities, clock.wall_ms())
        : gateway::unknown_gateway_account_health("gateway account health read was inconclusive");
    const auto cause = auth_health_cause(*pool.auth_health);
    return {std::move(pool), {std::move(capacity_read), std::move(identity_read), cause}};
}

gateway::GatewayPoolFacts gateway_pool_facts(const HelperScope& scope, RuntimePort& runtime,
                                             const core::Clock& clock) {
    return gateway_pool_result(scope, runtime, clock).facts;
}

core::HelperEnvelope gateway_pool(const HelperScope& scope, RuntimePort& runtime, const core::Clock& clock) {
    const bool applicable = gateway_repo(scope).has_value();
    if (!applicable) {
        return envelope("gateway-pool", true, {}, {
            {"applicable", false}, {"host", scope.host_name()}, {"pool", nullptr},
        });
    }
    const auto pool = gateway_pool_facts(scope, runtime, clock);
    const bool ok = pool.state == GatewayPoolState::ok && pool.auth_health
        && pool.auth_health->state == gateway::GatewayAccountHealthState::ok;
    return envelope("gateway-pool", ok, {}, {
        {"applicable", true}, {"host", scope.host_name()}, {"pool", to_json(pool)},
    });
}

core::HelperEnvelope gateway_reload(const HelperScope& scope, RuntimePort& runtime, const core::Clock& clock) {
    if (scope.target.remote_host() != HostId::mac) {
        return envelope("gateway-reload", false, "no Mac gateway target on this host",
            {{"fingerprint", nullptr}, {"result", "not-eligible"}});
    }
    const auto evaluation = host_gateway_evaluation(scope, runtime);
    if (!evaluation.recovery_eligible || !evaluation.fingerprint) {
        return envelope("gateway-reload", false, evaluation.detail,
            {{"fingerprint", nullptr}, {"result", "not-eligible"}});
    }
    const auto& fingerprint = *evaluation.fingerprint;
    const auto prefix = fingerprint.substr(0, 16);
    if (const auto prior = prior_outcome(scope, fingerprint)) {
        return envelope("gateway-reload", false, "prior outcome: " + *prior,
            {{"fingerprint", prefix}, {"result", "already-attempted"}});
    }
    if (write_attempt(scope, fingerprint, clock.wall_ms(), "attempting")) {
        return envelope("gateway-reload", false, "attempt record could not be written",
            {{"fingerprint", prefix}, {"result", "record-failed"}});
    }
    const auto confirm = host_gateway_evaluation(scope, runtime);
    if (!confirm.recovery_eligible || confirm.fingerprint != fingerprint) {
        static_cast<void>(write_attempt(scope, fingerprint, clock.wall_ms(), "precondition-changed"));
        return envelope("gateway-reload", false, "signature changed before the reload",
            {{"fingerprint", prefix}, {"result", "precondition-changed"}});
    }
    auto [ok, detail] = reload_job(scope, runtime);
    const auto result = ok ? "reloaded" : "reload-failed";
    static_cast<void>(write_attempt(scope, fingerprint, clock.wall_ms(), result));
    return envelope("gateway-reload", ok, std::move(detail),
        {{"fingerprint", prefix}, {"result", result}});
}

core::HelperEnvelope gateway_pool_repair(
    const HelperScope& scope, RuntimePort& runtime, const core::Clock& clock) {
    if (!gateway_repo(scope)) {
        const GatewayPoolRepairFacts repair{false, false, "no gateway on this host"};
        return envelope("gateway-pool-repair", false, repair.detail,
            {{"applicable", false}, {"host", scope.host_name()}, {"repair", to_json(repair)}});
    }
    const auto before = gateway_pool_facts(scope, runtime, clock);
    if (!has_bound_primary(scope)) {
        const GatewayPoolRepairFacts repair{false, false, "no bound external consumer"};
        return envelope("gateway-pool-repair", false, repair.detail, {
            {"after", to_json(before)}, {"applicable", true}, {"before", to_json(before)},
            {"host", scope.host_name()}, {"repair", to_json(repair)},
        });
    }
    const auto repair = repair_bound_primary(runtime, clock, primary_profile());
    const auto after = gateway_pool_facts(scope, runtime, clock);
    const auto ok = repair.ok && after.state == GatewayPoolState::ok;
    return envelope("gateway-pool-repair", ok, {}, {
        {"after", to_json(after)}, {"applicable", true}, {"before", to_json(before)},
        {"host", scope.host_name()}, {"repair", to_json(repair)},
    });
}

core::HelperEnvelope gateway_ensure(const HelperScope& scope, RuntimePort& runtime) {
    return run_gateway_service(scope, runtime, GatewayServiceAction::start);
}

core::HelperEnvelope gateway_restart(const HelperScope& scope, RuntimePort& runtime) {
    return run_gateway_service(scope, runtime, GatewayServiceAction::restart);
}

}  // namespace watchdog::helper

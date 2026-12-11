#include "access_fixture.hpp"
#include "watchdog/helper/gateway_ops.hpp"

#include <doctest.h>

#include <array>
#include <deque>
#include <string>
#include <utility>
#include <vector>

using namespace watchdog;
using namespace watchdog::core;
using namespace watchdog::gateway;
using namespace watchdog::helper;
using namespace watchdog::helper::test;

namespace {

using Reply = Result<HttpReply, RuntimeError>;
constexpr std::array pool_read_order{GatewayReadKind::upstream_health,
    GatewayReadKind::admin_capacity, GatewayReadKind::admin_identity};
const GatewayReadOutcome valid = GatewayReadHttp{200, false, GatewayJsonClass::valid};

class GatewayRuntime final : public FixtureRuntime {
public:
    std::deque<Reply> replies;
    std::vector<GatewayReadKind> kinds;
    std::deque<Result<ProcessOutput, RuntimeError>> processes;
    std::vector<FixedOperation> operations;

    Reply network(const NetworkRequest& request) override {
        const auto* read = std::get_if<network::GatewayRead>(&request);
        REQUIRE(read);
        kinds.push_back(read->kind);
        if (replies.empty()) {
            return RuntimeError::denied;
        }
        auto result = std::move(replies.front());
        replies.pop_front();
        return result;
    }

    Result<std::unique_ptr<RpcPort>, RuntimeError> rpc(const ProfileId&) override {
        return RuntimeError::denied;
    }

    Result<ProcessOutput, RuntimeError> fixed_operation(const FixedOperation& operation) override {
        operations.push_back(operation);
        REQUIRE_FALSE(processes.empty());
        auto result = std::move(processes.front());
        processes.pop_front();
        return result;
    }
};

class PoolRepairRuntime final : public AccessRuntime {
public:
    std::deque<ProcessOutput> repair_outputs;
    std::vector<ProfileId> repair_profiles;

    Result<ProcessOutput, RuntimeError> fixed_operation(const FixedOperation& operation) override {
        const auto* repair = std::get_if<fixed::ExternalOnlyGatewayPoolRepair>(&operation);
        REQUIRE(repair);
        CHECK(repair->timeout_ms == 120'000);
        repair_profiles.push_back(repair->profile);
        REQUIRE_FALSE(repair_outputs.empty());
        auto result = std::move(repair_outputs.front());
        repair_outputs.pop_front();
        return result;
    }
};

HelperScope pool_scope(const TempHome& home) {
    const auto invocation = HelperInvocation::make(Verb::gateway_pool);
    REQUIRE(invocation.has_value());
    return HelperScope::fixture(ExecutionTarget::remote(HostId::vps), home.path(),
                                *invocation, verb_needs(invocation->verb()));
}

HelperEnvelope dispatch_gateway_service(ExecutionTarget target, const TempHome& home,
                                        Verb verb, GatewayRuntime& runtime) {
    const auto invocation = HelperInvocation::make(verb);
    REQUIRE(invocation);
    const auto request = HelperRequest::make(*invocation);
    REQUIRE(request);
    const auto scope = HelperScope::fixture(target, home.path(), *invocation, verb_needs(verb));
    const auto reply = run_scope(scope, *request, runtime, AccessClock{});
    REQUIRE(reply);
    CHECK(reply->op == as_str(verb));
    CHECK(field(reply->fields, "host") == Json(as_str(target)));
    CHECK(runtime.kinds.empty());
    CHECK(runtime.processes.empty());
    return *reply;
}

ProcessOutput mac_job(std::string_view state, std::string_view path = GATEWAY_PLIST_PATH) {
    return output(0, "path = " + std::string(path) + "\nstate = " + std::string(state)
        + "\narguments = {\n/fixture/bin/gateway\n}\n");
}

Reply raw_reply(std::uint16_t status, std::string_view body, bool truncated = false) {
    return HttpReply{status, bytes(body), {}, truncated};
}

Reply reply(std::uint16_t status, const Json& body) {
    return raw_reply(status, json_bytes(body));
}

Json upstream(int count = 1) {
    return JsonObject{{"auth", JsonObject{
        {"account_count", count},
        {"accounts", JsonArray{JsonObject{{"slot", 1},
            {"access_token_expired", false}, {"native_owner_codex_home", nullptr}}}},
    }}};
}

Json capacity() {
    return JsonObject{{"cache_state", "live"},
        {"sources", JsonArray{JsonObject{{"source", "codex"}, {"slot", 1},
            {"state", "available"}, {"account_cohort_id", std::string(64, 'a')}}}}};
}

Json stale_capacity() {
    auto result = capacity();
    set(*result.as_object(), "cache_state", "persisted");
    set(*result.as_object(), "snapshot_at_ms", 1);
    set(*result.as_object(), "stale_after_ms", 1);
    return result;
}

Json identities(char cohort = 'a') {
    return JsonObject{{"data", JsonArray{JsonObject{{"slot", 1},
        {"account_id_hash", std::string(64, 'b')}, {"account_cohort_id", std::string(64, cohort)}}}}};
}

void assert_three_reads(std::span<const GatewayReadKind> kinds) {
    CHECK(std::ranges::equal(kinds, pool_read_order));
}

std::pair<GatewayPoolResult, std::vector<GatewayReadKind>> run_with_upstream(
    const Json& value, Reply capacity_reply, Reply identity_reply) {
    GatewayRuntime runtime;
    const TempHome home("gateway-pool");
    runtime.replies = {reply(200, value), std::move(capacity_reply), std::move(identity_reply)};
    auto result = gateway_pool_result(pool_scope(home), runtime, AccessClock{});
    return {std::move(result), std::move(runtime.kinds)};
}

std::pair<GatewayPoolResult, std::vector<GatewayReadKind>> run_pair(Reply capacity_reply, Reply identity_reply) {
    return run_with_upstream(upstream(), std::move(capacity_reply), std::move(identity_reply));
}

void assert_failure_pair(Reply capacity_reply, Reply identity_reply,
                         const GatewayReadOutcome& expected_capacity, const GatewayReadOutcome& expected_identity,
                         AuthHealthCause expected_cause) {
    const auto [result, kinds] = run_pair(std::move(capacity_reply), std::move(identity_reply));
    assert_three_reads(kinds);
    REQUIRE(result.facts.auth_health.has_value());
    CHECK(result.facts.auth_health->state == GatewayAccountHealthState::unknown);
    CHECK(result.diagnostics.capacity_read == expected_capacity);
    CHECK(result.diagnostics.identity_read == expected_identity);
    CHECK(result.diagnostics.auth_health_cause == expected_cause);
}

struct ReadCase {
    Reply reply;
    GatewayReadOutcome expected;
    AuthHealthCause cause;
};

std::array<ReadCase, 3> json_read_cases() {
    return {
        ReadCase{raw_reply(200, "not-json"), GatewayReadHttp{200, false, GatewayJsonClass::invalid},
                 AuthHealthCause::read_inconclusive},
        ReadCase{raw_reply(200, "{}", true), GatewayReadHttp{200, true, GatewayJsonClass::not_attempted},
                 AuthHealthCause::read_inconclusive},
        ReadCase{reply(200, JsonObject{{"unexpected", true}}), valid, AuthHealthCause::metadata_shape},
    };
}

}  // namespace

TEST_CASE("valid_admin_payloads_keep_health_ok_and_closed_diagnostics") {
    const auto [result, kinds] = run_pair(reply(200, capacity()), reply(200, identities()));
    assert_three_reads(kinds);
    REQUIRE(result.facts.auth_health.has_value());
    CHECK(result.facts.auth_health->state == GatewayAccountHealthState::ok);
    CHECK(result.diagnostics.auth_health_cause == AuthHealthCause::ok);
    CHECK(result.diagnostics.capacity_read == valid);
    CHECK(result.diagnostics.identity_read == valid);
    JsonObject diagnostic;
    result.append_to(diagnostic);
    CHECK(serialize_json(Json(diagnostic)) ==
          R"({"authHealthCause":"ok","capacityRead":{"kind":"http","status":200,"truncated":false,"json":"valid"},"identityRead":{"kind":"http","status":200,"truncated":false,"json":"valid"}})");
}

TEST_CASE("failed_or_malformed_admin_reads_keep_unknown_and_bounded_outcomes") {
    const auto json_cases = json_read_cases();
    const std::array cases{
        ReadCase{RuntimeError::denied, GatewayReadRuntime{GatewayRuntimeErrorClass::denied},
                 AuthHealthCause::read_inconclusive},
        ReadCase{reply(401, nullptr), GatewayReadHttp{401, false, GatewayJsonClass::not_attempted},
                 AuthHealthCause::read_inconclusive},
        json_cases[0], json_cases[1], json_cases[2],
    };
    for (const auto& item : cases) {
        const auto [result, kinds] = run_pair(item.reply, item.reply);
        REQUIRE(result.facts.auth_health.has_value());
        CHECK(result.facts.auth_health->state == GatewayAccountHealthState::unknown);
        CHECK(result.diagnostics.capacity_read == item.expected);
        CHECK(result.diagnostics.identity_read == item.expected);
        CHECK(result.diagnostics.auth_health_cause == item.cause);
    }
}

TEST_CASE("all_runtime_variants_are_reported_in_both_admin_read_positions") {
    const std::array cases{
        std::pair{RuntimeError::unresolved, GatewayRuntimeErrorClass::unresolved},
        std::pair{RuntimeError::deadline, GatewayRuntimeErrorClass::deadline},
        std::pair{RuntimeError::denied, GatewayRuntimeErrorClass::denied},
        std::pair{RuntimeError::missing_api_key, GatewayRuntimeErrorClass::missing_api_key},
        std::pair{RuntimeError::invalid_request, GatewayRuntimeErrorClass::invalid_request},
        std::pair{RuntimeError::transport, GatewayRuntimeErrorClass::transport},
        std::pair{RuntimeError::protocol, GatewayRuntimeErrorClass::protocol},
        std::pair{RuntimeError::truncated, GatewayRuntimeErrorClass::truncated},
        std::pair{RuntimeError::io, GatewayRuntimeErrorClass::io},
    };
    for (const auto& [error, error_class] : cases) {
        const GatewayReadOutcome failed = GatewayReadRuntime{error_class};
        assert_failure_pair(error, reply(200, identities()), failed, valid, AuthHealthCause::read_inconclusive);
        assert_failure_pair(reply(200, capacity()), error, valid, failed, AuthHealthCause::read_inconclusive);
    }
}

TEST_CASE("non_200_statuses_are_reported_in_both_admin_read_positions") {
    for (const auto status : {std::uint16_t{401}, std::uint16_t{403}, std::uint16_t{404}}) {
        const GatewayReadOutcome failed = GatewayReadHttp{status, false, GatewayJsonClass::not_attempted};
        assert_failure_pair(raw_reply(status, "{}"), reply(200, identities()),
                            failed, valid, AuthHealthCause::read_inconclusive);
        assert_failure_pair(reply(200, capacity()), raw_reply(status, "{}"),
                            valid, failed, AuthHealthCause::read_inconclusive);
    }
}

TEST_CASE("truncation_invalid_json_and_missing_schema_are_reported_in_both_positions") {
    for (const auto& item : json_read_cases()) {
        assert_failure_pair(item.reply, reply(200, identities()), item.expected, valid, item.cause);
        assert_failure_pair(reply(200, capacity()), item.reply, valid, item.expected, item.cause);
    }
}

TEST_CASE("parser_stale_count_cohort_and_joined_cases_keep_three_ordered_reads") {
    struct ParserCase {
        Json upstream;
        Json capacity;
        Json identity;
        GatewayAccountHealthState state;
        AuthHealthCause cause;
    };
    const std::array cases{
        ParserCase{upstream(), stale_capacity(), identities(), GatewayAccountHealthState::unknown,
                   AuthHealthCause::capacity_not_fresh},
        ParserCase{upstream(2), capacity(), identities(), GatewayAccountHealthState::unknown,
                   AuthHealthCause::slot_metadata_inconsistent},
        ParserCase{upstream(), capacity(), identities('c'), GatewayAccountHealthState::unknown,
                   AuthHealthCause::slots_not_fully_verified},
        ParserCase{upstream(), capacity(), identities(), GatewayAccountHealthState::ok, AuthHealthCause::ok},
    };
    for (const auto& item : cases) {
        const auto [result, kinds] = run_with_upstream(item.upstream, reply(200, item.capacity),
                                                       reply(200, item.identity));
        assert_three_reads(kinds);
        REQUIRE(result.facts.auth_health.has_value());
        CHECK(result.facts.auth_health->state == item.state);
        CHECK(result.diagnostics.auth_health_cause == item.cause);
        CHECK(result.diagnostics.capacity_read == valid);
        CHECK(result.diagnostics.identity_read == valid);
    }
}

TEST_CASE("upstream_failure_does_not_attempt_admin_reads") {
    GatewayRuntime runtime;
    const TempHome home("gateway-pool");
    runtime.replies = {RuntimeError::denied};
    const auto result = gateway_pool_result(pool_scope(home), runtime, AccessClock{});
    CHECK(runtime.kinds == std::vector<GatewayReadKind>{GatewayReadKind::upstream_health});
    CHECK(result.diagnostics.capacity_read == GatewayReadOutcome{GatewayReadNotAttempted{}});
    CHECK(result.diagnostics.identity_read == GatewayReadOutcome{GatewayReadNotAttempted{}});
    CHECK(result.diagnostics.auth_health_cause == AuthHealthCause::not_attempted);
}

TEST_CASE("auth_health_detail_mapping_is_closed") {
    const std::array cases{
        std::pair{"gateway account health metadata was unavailable", AuthHealthCause::metadata_shape},
        std::pair{"gateway account capacity snapshot was not fresh", AuthHealthCause::capacity_not_fresh},
        std::pair{"gateway account slot metadata was inconsistent", AuthHealthCause::slot_metadata_inconsistent},
        std::pair{"gateway account usage was not fully verified", AuthHealthCause::slots_not_fully_verified},
        std::pair{"gateway account health read was inconclusive", AuthHealthCause::read_inconclusive},
        std::pair{"SECRET_SENTINEL", AuthHealthCause::unrecognized},
    };
    for (const auto& [detail, expected] : cases) {
        CHECK(auth_health_cause({GatewayAccountHealthState::unknown, {}, detail}) == expected);
    }
}

TEST_CASE("missing_service_read_is_reported_unknown_not_a_healthy_listener") {
    const TempHome home("gateway-service-read");
    const auto invocation = *HelperInvocation::make(Verb::cycle);
    const auto needs = verb_needs(invocation.verb());
    auto missing = std::vector<VerbNeed>(needs.begin(), needs.end());
    REQUIRE(std::erase(missing, VerbNeed::service_read) == 1);
    const auto denied_scope = HelperScope::fixture(ExecutionTarget::remote(HostId::vps),
                                                    home.path(), invocation, missing);
    AccessRuntime denied_runtime;
    const auto denied = host_gateway_evaluation(denied_scope, denied_runtime);
    CHECK(denied.status == GatewayStatus::unknown);
    CHECK(denied.listener == GatewayListenerState::unknown);
    REQUIRE(denied.detail.has_value());
    CHECK(denied.detail->find("serviceRead") != std::string::npos);
    CHECK_FALSE(denied.recovery_eligible);
    CHECK(denied_runtime.fixed_calls == 0);

    const auto allowed_scope = HelperScope::fixture(ExecutionTarget::remote(HostId::vps),
                                                     home.path(), invocation, needs);
    AccessRuntime allowed_runtime;
    const auto allowed = host_gateway_evaluation(allowed_scope, allowed_runtime);
    CHECK((!allowed.detail || allowed.detail->find("capability denied") == std::string::npos));
    CHECK(allowed.listener == GatewayListenerState::ok);
    CHECK(allowed_runtime.fixed_calls == 2);
}

TEST_CASE("VPS cycle uses health 200 when wrapped lsof sees no listener") {
    const TempHome home("gateway-loopback");
    const auto invocation = *HelperInvocation::make(Verb::cycle);
    const auto scope = HelperScope::fixture(ExecutionTarget::remote(HostId::vps), home.path(),
        invocation, verb_needs(invocation.verb()));
    for (const auto status : {std::uint16_t{200}, std::uint16_t{503}}) {
        GatewayRuntime runtime;
        runtime.processes = {output(1), output(0, "active\n")};
        runtime.replies = {raw_reply(401, "{}"), raw_reply(status, "{}")};
        const auto result = host_gateway_evaluation(scope, runtime);
        CHECK(result.listener == GatewayListenerState::absent);
        CHECK(result.health == status);
        CHECK(result.unit_state == "active");
        CHECK(result.status == (status == 200 ? GatewayStatus::ok : GatewayStatus::unavailable));
        if (status == 200) {
            CHECK(result.detail == "no listener on the gateway port (connection refused)");
        }
        CHECK(runtime.kinds == std::vector{GatewayReadKind::auth_status, GatewayReadKind::health});
        CHECK(runtime.operations == std::vector<FixedOperation>{
            fixed::GatewayListenerRead{}, fixed::GatewayUnitRead{}});
    }

    GatewayRuntime denied;
    denied.processes = {output(1)};
    denied.replies = {RuntimeError::denied};
    const auto unknown = host_gateway_evaluation(scope, denied);
    CHECK(unknown.status == GatewayStatus::unknown);
    CHECK_FALSE(unknown.health);
    CHECK_FALSE(unknown.unit_state);
    CHECK(denied.kinds == std::vector{GatewayReadKind::auth_status});
    CHECK(denied.operations == std::vector<FixedOperation>{fixed::GatewayListenerRead{}});
}

TEST_CASE("gateway ensure starts a stopped VPS gateway and verifies the resulting unit state") {
    const TempHome home("gateway-vps");
    const auto target = ExecutionTarget::remote(HostId::vps);

    GatewayRuntime failed;
    auto command_output = output(1);
    command_output.stderr_bytes = bytes("untrusted diagnostic text");
    failed.processes = {output(0, "inactive\n"), std::move(command_output)};
    const auto failure = dispatch_gateway_service(target, home, Verb::gateway_ensure, failed);
    CHECK(failure.ok == false);
    CHECK(failure.detail == "service command exit 1");
    CHECK(field(failure.fields, "result") == Json("start-failed"));
    CHECK(failed.operations == std::vector<FixedOperation>{
        fixed::GatewayUnitRead{}, fixed::GatewayEnsureStart{}});

    GatewayRuntime succeeded;
    succeeded.processes = {output(0, "failed\n"), output(0), output(0, "active\n")};
    const auto success = dispatch_gateway_service(target, home, Verb::gateway_ensure, succeeded);
    CHECK(success.ok == true);
    CHECK(field(success.fields, "result") == Json("started"));
    CHECK(field(success.fields, "action") == Json("start"));
    CHECK(field(success.fields, "activeState") == Json("active"));
    CHECK(succeeded.operations == std::vector<FixedOperation>{
        fixed::GatewayUnitRead{}, fixed::GatewayEnsureStart{}, fixed::GatewayUnitRead{}});
}

TEST_CASE("gateway helpers keep Mac start and restart mutually exclusive") {
    const TempHome home("gateway-mac");
    const auto target = ExecutionTarget::remote(HostId::mac);

    GatewayRuntime healthy;
    healthy.processes = {mac_job("running")};
    const auto running = dispatch_gateway_service(target, home, Verb::gateway_ensure, healthy);
    CHECK(running.ok == true);
    CHECK(field(running.fields, "result") == Json("running"));
    CHECK(field(running.fields, "action") == Json("none"));
    CHECK(healthy.operations == std::vector<FixedOperation>{fixed::GatewayJobRead{}});

    GatewayRuntime stopped;
    stopped.processes = {mac_job("spawn scheduled")};
    const auto not_active = dispatch_gateway_service(target, home, Verb::gateway_restart, stopped);
    CHECK(not_active.ok == false);
    CHECK(field(not_active.fields, "result") == Json("not-active"));
    CHECK(field(not_active.fields, "action") == Json("none"));
    CHECK(stopped.operations == std::vector<FixedOperation>{fixed::GatewayJobRead{}});

    GatewayRuntime start;
    start.processes = {mac_job("spawn scheduled"), output(0), mac_job("running")};
    const auto started = dispatch_gateway_service(target, home, Verb::gateway_ensure, start);
    CHECK(started.ok == true);
    CHECK(field(started.fields, "result") == Json("started"));
    CHECK(start.operations == std::vector<FixedOperation>{
        fixed::GatewayJobRead{}, fixed::GatewayEnsureStart{}, fixed::GatewayJobRead{}});

    GatewayRuntime restart;
    restart.processes = {mac_job("running"), output(0), mac_job("spawn scheduled"), mac_job("running")};
    const auto restarted = dispatch_gateway_service(target, home, Verb::gateway_restart, restart);
    CHECK(restarted.ok == true);
    CHECK(field(restarted.fields, "result") == Json("restarted"));
    CHECK(field(restarted.fields, "action") == Json("restart"));
    CHECK(restart.operations == std::vector<FixedOperation>{
        fixed::GatewayJobRead{}, fixed::GatewayRestart{}, fixed::GatewayJobRead{}, fixed::GatewayJobRead{}});
}

TEST_CASE("gateway service dispatch refuses unknown, truncated, or mismatching state") {
    const TempHome home("gateway-state");
    auto truncated = output(0, "inactive\n");
    truncated.stdout_truncated = true;
    for (const auto verb : {Verb::gateway_ensure, Verb::gateway_restart}) {
        for (const auto& state : {output(0, "deactivating\n"), output(0, "inactive\nactive\n"),
                                  output(1, "inactive\n"), truncated}) {
            GatewayRuntime runtime;
            runtime.processes = {state};
            const auto result = dispatch_gateway_service(ExecutionTarget::remote(HostId::vps),
                home, verb, runtime);
            CHECK(result.ok == false);
            CHECK(field(result.fields, "result") == Json("state-unknown"));
            CHECK(field(result.fields, "action") == Json("none"));
            CHECK(runtime.operations == std::vector<FixedOperation>{fixed::GatewayUnitRead{}});
        }
        const auto incomplete = output(0, "path = " + std::string(GATEWAY_PLIST_PATH)
            + "\nstate = running\narguments = {\n/fixture/bin/gateway\n");
        for (const auto& job : {output(113), mac_job("uncertain"),
                               mac_job("running", "/fixture/other.plist"), incomplete}) {
            GatewayRuntime runtime;
            runtime.processes = {job};
            const auto result = dispatch_gateway_service(ExecutionTarget::remote(HostId::mac),
                home, verb, runtime);
            CHECK(result.ok == false);
            CHECK(field(result.fields, "result") == Json("state-unknown"));
            CHECK(field(result.fields, "action") == Json("none"));
            CHECK(runtime.operations == std::vector<FixedOperation>{fixed::GatewayJobRead{}});
        }
        GatewayRuntime local;
        const auto ineligible = dispatch_gateway_service(ExecutionTarget::local_pi(), home, verb, local);
        CHECK(ineligible.ok == false);
        CHECK(field(ineligible.fields, "result") == Json("not-eligible"));
        CHECK(local.operations.empty());
    }
}

TEST_CASE("gateway_pool_repair_uses_only_the_bound_primary_consumer") {
    const TempHome home("gateway-bound-primary");
    store_native(home.path());
    auto bound = store_bound_adopt(home.path());
    const auto primary = id("primary");
    const auto leaf = credentials::read_regular_bytes(profile_path(home.path(), primary));
    REQUIRE(leaf.has_value());
    REQUIRE(credentials::inspect_access_binding(home.path(), primary, *leaf).has_value());
    bound.envelope.op = credentials::AccessOperation::gateway_pool_repair;
    bound.envelope.auth.reset();
    const auto access = wire(bound.envelope);
    const auto invocation = *HelperInvocation::make(Verb::gateway_pool_repair);
    PoolRepairRuntime runtime;
    runtime.repair_outputs.push_back(output(0, "repaired"));
    const auto repaired = run(home.path(), invocation, runtime, access);
    CHECK(runtime.repair_profiles == std::vector<ProfileId>{primary});
    CHECK(field(field(repaired.fields, "repair"), "attempted") == Json(true));
    CHECK(field(field(repaired.fields, "repair"), "ok") == Json(true));

    PoolRepairRuntime all_fail;
    all_fail.repair_outputs.push_back(output(1, "primary failed"));
    const auto failed = run(home.path(), invocation, all_fail, access);
    CHECK(all_fail.repair_profiles == std::vector<ProfileId>{primary});
    CHECK(field(field(failed.fields, "repair"), "ok") == Json(false));
}

TEST_CASE("gateway_pool_repair_without_a_bound_external_consumer_is_not_attempted") {
    const TempHome home("gateway-unbound-primary");
    store_native(home.path());
    auto bound = bound_leaf();
    bound.envelope.op = credentials::AccessOperation::gateway_pool_repair;
    bound.envelope.auth.reset();
    const auto invocation = *HelperInvocation::make(Verb::gateway_pool_repair);
    PoolRepairRuntime runtime;
    const auto result = run(home.path(), invocation, runtime, wire(bound.envelope));
    CHECK(result.ok == false);
    CHECK(result.detail == "no bound external consumer");
    CHECK(runtime.usage_calls == 0);
    CHECK(runtime.repair_profiles.empty());
}

TEST_CASE("gateway_pool_helper_preserves_capacity_budget_and_strict_health") {
    const TempHome home("gateway-pool");
    for (const bool oversized : {false, true}) {
        auto capacity_value = capacity();
        set(*capacity_value.as_object(), "padding", "");
        const auto budget = MAX_ADMIN_CAPACITY_BODY_BYTES;
        const auto empty_size = serialize_json(capacity_value).size();
        REQUIRE(empty_size < budget);
        const auto size = budget + static_cast<std::size_t>(oversized);
        set(*capacity_value.as_object(), "padding", std::string(size - empty_size, 'p'));
        const auto capacity_body = json_bytes(capacity_value);
        REQUIRE(capacity_body.size() == size);

        GatewayRuntime runtime;
        runtime.replies = {reply(200, upstream()),
            raw_reply(200, std::string_view(capacity_body).substr(0, budget), oversized),
            reply(200, identities())};
        const auto result = gateway_pool(pool_scope(home), runtime, AccessClock{});
        const auto& pool = field(result.fields, "pool");
        CHECK(result.op == "gateway-pool");
        CHECK(result.ok == !oversized);
        CHECK(field(pool, "state") == Json("ok"));
        CHECK(field(field(pool, "authHealth"), "state") == Json(oversized ? "unknown" : "ok"));
        assert_three_reads(runtime.kinds);
    }
}

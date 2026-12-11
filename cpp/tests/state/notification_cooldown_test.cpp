#include "fixtures.hpp"
#include "watchdog/state/notifications.hpp"
#include "watchdog/state/state.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <optional>
#include <utility>

using namespace watchdog;
using namespace watchdog::state;
using namespace watchdog::state::tests;
using watchdog::core::HostId;

namespace {

using Send = core::Result<void, std::string_view>;

Send successful_send() {
    return {};
}

bool contains(std::string_view text, std::string_view part) {
    return text.find(part) != std::string_view::npos;
}

void check_receipt(const std::filesystem::path& file, std::string_view issue, std::int64_t at) {
    const auto value = parse(read_file(file));
    const auto* receipts = value.get("deliveredAt");
    REQUIRE(receipts != nullptr);
    REQUIRE(receipts->get(issue) != nullptr);
    CHECK(*receipts->get(issue) == core::Json(at));
}

class NotifyRuntime final : public core::RuntimePort {
public:
    core::Result<core::HttpReply, core::RuntimeError> reply = core::RuntimeError::denied;
    std::vector<NotifyRequest> requests;

    core::Result<core::HelperRun, core::RuntimeError> run_helper(
        core::ExecutionTarget, const core::HelperRequest&, std::chrono::milliseconds) override {
        return core::RuntimeError::unresolved;
    }

    core::Result<core::HttpReply, core::RuntimeError> network(const core::NetworkRequest& request) override {
        if (const auto* notify = std::get_if<core::network::Notify>(&request)) {
            requests.push_back(notify->request);
            return reply;
        }
        return core::RuntimeError::invalid_request;
    }

    core::Result<std::unique_ptr<core::RpcPort>, core::RuntimeError> rpc(
        const accounts::ProfileId&) override {
        return core::RuntimeError::unresolved;
    }

    core::Result<core::ProcessOutput, core::RuntimeError> fixed_operation(const core::FixedOperation&) override {
        return core::RuntimeError::unresolved;
    }
};

}  // namespace

TEST_CASE("successful_send_holds_six_hours_and_exact_boundary_sends_again") {
    const TempDir dir;
    const NotificationCooldown cooldown(dir.path() / "notification-cooldowns.json");
    constexpr auto now = 1'000'000;
    const auto first = cooldown.deliver_with_cooldown("fault:vps:relay", now, successful_send);
    REQUIRE(first.has_value());
    CHECK(first->status == NotificationResult::sent);

    unsigned calls = 0;
    const auto held = cooldown.deliver_with_cooldown("fault:vps:relay", now + 1'000, [&] {
        ++calls;
        return successful_send();
    });
    REQUIRE(held.has_value());
    CHECK(held->status == NotificationResult::cooldown);
    CHECK(calls == 0);

    const auto next = cooldown.deliver_with_cooldown("fault:vps:relay", now + NOTIFICATION_COOLDOWN_MS,
                                                     successful_send);
    REQUIRE(next.has_value());
    CHECK(next->status == NotificationResult::sent);
}

TEST_CASE("failed_send_consumes_no_window_and_retry_is_independent") {
    const TempDir dir;
    const NotificationCooldown cooldown(dir.path() / "notification-cooldowns.json");
    const auto failed = cooldown.deliver_with_cooldown("fault:mac:gateway", 10'000, [] {
        return Send(std::string_view("transport down"));
    });
    REQUIRE(failed.has_value());
    CHECK(failed->status == NotificationResult::failed);
    CHECK(failed->error == "transport down");

    const auto sent = cooldown.deliver_with_cooldown("fault:mac:gateway", 11'000, successful_send);
    REQUIRE(sent.has_value());
    CHECK(sent->status == NotificationResult::sent);
    const auto other = cooldown.deliver_with_cooldown("fault:vps:relay", 11'000, successful_send);
    REQUIRE(other.has_value());
    CHECK(other->status == NotificationResult::sent);
}

TEST_CASE("legacy_credential_alert_receipt_is_migrated_at_its_original_time") {
    const TempDir dir;
    const auto file = dir.path() / "notification-cooldowns.json";
    const auto state_file = dir.path() / "state.json";
    std::filesystem::copy_file(fixture_path("legacy-credential-alerts.json"), state_file);
    const NotificationCooldown cooldown(file, state_file);
    unsigned calls = 0;
    const auto result = cooldown.deliver_with_cooldown("credential:mac:primary:abc123", 1'000'000, [&] {
        ++calls;
        return successful_send();
    });
    REQUIRE(result.has_value());
    CHECK(result->status == NotificationResult::cooldown);
    CHECK(calls == 0);
    check_receipt(file, "credential:mac:primary:abc123", 900'000);
}

TEST_CASE("corrupt_ledger_refuses_delivery_before_send") {
    const TempDir dir;
    const auto file = dir.path() / "notification-cooldowns.json";
    write_file(file, "not-json");
    const NotificationCooldown cooldown(file);
    unsigned calls = 0;
    const auto result = cooldown.deliver_with_cooldown("fault:vps:relay", 10'000, [&] {
        ++calls;
        return successful_send();
    });
    CHECK_FALSE(result.has_value());
    CHECK(calls == 0);
}

TEST_CASE("seed_merges_receipts_without_moving_time_backwards") {
    const TempDir dir;
    const auto file = dir.path() / "notification-cooldowns.json";
    const NotificationCooldown cooldown(file);
    REQUIRE(cooldown.seed({{"fault:vps:relay", 20'000}}).has_value());
    REQUIRE(cooldown.seed({{"fault:vps:relay", 10'000}}).has_value());
    check_receipt(file, "fault:vps:relay", 20'000);
}

TEST_CASE("issue_keys_group_identity_and_fixed_fault_category") {
    CHECK(fault_issue_key(HostId::vps, "relay=errored helper=2") == "fault:vps:relay");
    const std::array<std::string, 2> primary{"mac/primary", "vps/primary"};
    CHECK(credential_issue_key(primary, "abc") == "credential:mac,vps:abc");
    const std::array<std::string, 1> secondary{"mac/pavlovcik"};
    CHECK(credential_issue_key(secondary, std::nullopt) == "credential:mac:profile:pavlovcik");
}

TEST_CASE("repair_and_credential_payloads_keep_fixed_safe_text") {
    const auto repair = build_repair_alert(HostId::vps, "relay=errored helper=2",
                                           "restart-daemon refused: no proven stale credential", 0.62);
    CHECK(repair.issue_key == "fault:vps:relay");
    CHECK(contains(repair.message, "Model confidence: 0.62"));
    CHECK_FALSE(contains(repair.message, "access_token"));

    const std::array<std::string, 2> primary{"mac/primary", "vps/primary"};
    const auto login = build_credential_alert(primary, "abc123",
        "host-local access credential is invalid or expired", "Automated repairs were already attempted",
        std::nullopt);
    CHECK(login.issue_key == "credential:mac,vps:abc123");
    CHECK(contains(login.title, "sign in required"));

    const std::array<std::string, 1> mac{"mac/primary"};
    const auto refresh = build_credential_alert(mac, "abc123", "proactive refresh failed", std::nullopt,
                                                CredentialAlertKind::refresh_unverified);
    CHECK(contains(refresh.title, "refresh not verified"));
    CHECK(contains(refresh.message, "The last access check succeeded"));

    const std::array<std::string, 1> vps{"vps/primary"};
    const auto sharing = build_credential_alert(vps, std::nullopt, "access-only owner sharing was not verified",
                                                std::nullopt, CredentialAlertKind::sharing_unverified);
    CHECK(sharing.issue_key == "credential:vps:profile:primary");
    CHECK(contains(sharing.title, "access sharing not verified"));
}

TEST_CASE("update_failure_alert_is_actionable_safe_and_stable_per_host") {
    const auto request = build_update_failure_alert(
        HostId::vps, "0.163.0", "0.166.0", "0.163.0", {UpdateFailureKind::non_zero_exit, 7}, 5 * 60'000);
    CHECK(request.issue_key == "update:vps");
    CHECK(request.title == "codex watchdog: vps Codex update failed");
    for (const auto expected : {
             "Installed before: 0.163.0", "Latest stable: 0.166.0", "Observed after: 0.163.0",
             "the updater exited unsuccessfully", "Exit code: 7",
             "does not consume a successful hourly update window", "Next automatic attempt: about 5 minute(s)",
             "inspect `codex update` on the host",
         }) {
        CAPTURE(expected);
        CHECK(contains(request.message, expected));
    }
    CHECK_FALSE(contains(request.message, "access_token"));
    CHECK_FALSE(contains(request.message, "stderr"));
}

TEST_CASE("gateway_decision_failure_alert_is_safe_and_unique_per_durable_attempt") {
    constexpr std::int64_t attempt = 1'800'000'000'000;
    const GatewayDecisionFailure failed{GatewayDecisionFailureKind::http_error, 402, true};
    const auto request = build_gateway_decision_failure_alert(HostId::mac, failed, attempt);
    CHECK(request.issue_key == "gateway-decision:mac:" + std::to_string(attempt));
    for (const auto expected : {
             "Host: mac", "Model: ~liquid/d1-ultra-latest", "Failure: http_error", "HTTP status: 402",
             "Truncated: true", "repair routing deferred", "no repair verb executed",
             "2027-01-15T09:00:00Z", "available credit",
         }) {
        CAPTURE(expected);
        CHECK(contains(request.message, expected));
    }
    const auto missing = build_gateway_decision_failure_alert(
        HostId::mac, GatewayDecisionFailure::from_runtime(core::RuntimeError::missing_api_key), attempt);
    CHECK(contains(missing.message, "Failure: missing_key"));
    CHECK(contains(missing.message, "HTTP status: not observed"));
    CHECK(contains(missing.message, "Configure UOS_AI_TOKEN"));
    CHECK(GatewayDecisionFailure::from_runtime(core::RuntimeError::denied).kind !=
          GatewayDecisionFailureKind::missing_key);

    const TempDir dir;
    const NotificationCooldown cooldown(dir.path() / "receipts.json");
    REQUIRE(cooldown.deliver_with_cooldown("fault:mac:relay", attempt - 1'000, successful_send).has_value());
    const auto sent = cooldown.deliver_with_cooldown(request.issue_key, attempt, successful_send);
    REQUIRE(sent.has_value());
    CHECK(sent->status == NotificationResult::sent);
    const auto held = cooldown.deliver_with_cooldown(request.issue_key, attempt + 1, successful_send);
    REQUIRE(held.has_value());
    CHECK(held->status == NotificationResult::cooldown);
    const auto next = build_gateway_decision_failure_alert(HostId::mac, failed, attempt + REPAIR_ATTEMPT_COOLDOWN_MS);
    CHECK(next.issue_key != request.issue_key);
    const auto sent_next = cooldown.deliver_with_cooldown(next.issue_key, attempt + REPAIR_ATTEMPT_COOLDOWN_MS,
                                                          successful_send);
    REQUIRE(sent_next.has_value());
    CHECK(sent_next->status == NotificationResult::sent);
}

TEST_CASE("notification_profile_contract_is_slash_based_and_key_shape_stays_stable") {
    const std::array<std::string, 1> qualified{"mac/primary"};
    const std::array<std::string, 1> unqualified{"primary"};
    CHECK(credential_issue_key(qualified, std::nullopt) == "credential:mac:profile:primary");
    CHECK(credential_issue_key(unqualified, std::nullopt) == "credential:profile:primary");
    CHECK(as_str(FixedRepairFault::pool_dead_slot) == "pool-dead-slot");
    CHECK(as_str(FixedRepairFault::config_missing_catalog) == "config-missing-catalog");
    CHECK(FIXED_REPAIR_FAULTS.size() == 5);
    CHECK(core::error_message(core::RuntimeError::unresolved) == "runtime implementation is unresolved");
}

TEST_CASE("notification_lock_spans_send_and_receipt_for_concurrent_callers") {
    using namespace std::chrono_literals;
    const TempDir dir;
    const auto file = dir.path() / "receipts.json";
    const NotificationCooldown first_cooldown(file);
    const NotificationCooldown second_cooldown(file);
    std::promise<void> first_entered;
    auto first_entered_signal = first_entered.get_future();
    std::promise<void> first_can_return;
    auto first_can_return_signal = first_can_return.get_future();
    const auto issue = "fault:vps:relay";
    auto first = std::async(std::launch::async, [&] {
        return first_cooldown.deliver_with_cooldown(issue, 1'000, [&] {
            first_entered.set_value();
            if (first_can_return_signal.wait_for(3s) != std::future_status::ready) {
                return Send(std::string_view("fixture release timed out"));
            }
            return successful_send();
        });
    });
    REQUIRE(first_entered_signal.wait_for(3s) == std::future_status::ready);

    std::atomic<unsigned> second_calls{0};
    std::promise<void> second_started;
    auto second_started_signal = second_started.get_future();
    auto second = std::async(std::launch::async, [&] {
        second_started.set_value();
        return second_cooldown.deliver_with_cooldown(issue, 1'001, [&] {
            second_calls.fetch_add(1, std::memory_order_relaxed);
            return successful_send();
        });
    });
    REQUIRE(second_started_signal.wait_for(1s) == std::future_status::ready);
    CHECK(second.wait_for(100ms) == std::future_status::timeout);
    first_can_return.set_value();

    const auto first_result = first.get();
    const auto second_result = second.get();
    REQUIRE(first_result.has_value());
    REQUIRE(second_result.has_value());
    CHECK(first_result->status == NotificationResult::sent);
    CHECK(second_result->status == NotificationResult::cooldown);
    CHECK(second_calls.load(std::memory_order_relaxed) == 0);
    check_receipt(file, issue, 1'000);
    CHECK((metadata(file).st_mode & 0777) == 0600);
}

TEST_CASE("notifications_require_a_successful_runtime_reply_to_persist_a_receipt") {
    const TempDir dir;
    const NotificationCooldown cooldown(dir.path() / "receipts.json");
    NotifyRuntime runtime;
    const auto request = build_host_unobservable_alert(HostId::vps, "unreachable");
    const auto refused = deliver_notification(runtime, cooldown, request, 1'000);
    REQUIRE(refused.has_value());
    CHECK(*refused == NotificationResult::failed);
    CHECK_FALSE(std::filesystem::exists(cooldown.file()));

    runtime.reply = core::HttpReply{429, {}, {}, false};
    const auto failed = deliver_notification(runtime, cooldown, request, 1'001);
    REQUIRE(failed.has_value());
    CHECK(*failed == NotificationResult::failed);
    CHECK_FALSE(std::filesystem::exists(cooldown.file()));

    runtime.reply = core::HttpReply{299, {}, {}, false};
    const auto sent = deliver_notification(runtime, cooldown, request, 1'002);
    REQUIRE(sent.has_value());
    CHECK(*sent == NotificationResult::sent);
    check_receipt(cooldown.file(), request.issue_key, 1'002);
    const auto suppressed = deliver_notification(runtime, cooldown, request, 1'003);
    REQUIRE(suppressed.has_value());
    CHECK(*suppressed == NotificationResult::cooldown);
    CHECK(runtime.requests == std::vector<NotifyRequest>(3, request));
}

TEST_CASE("malformed_delivery_schemas_refuse_send_with_the_deployed_error_kind") {
    const TempDir dir;
    const auto file = dir.path() / "receipts.json";
    const NotificationCooldown cooldown(file);
    const auto empty = cooldown.deliver_with_cooldown("", 1'000, successful_send);
    REQUIRE_FALSE(empty.has_value());
    CHECK(empty.error().kind == CooldownErrorKind::empty_issue);
    CHECK_FALSE(std::filesystem::exists(file));

    unsigned calls = 0;
    const auto send = [&] {
        ++calls;
        return successful_send();
    };
    const std::array cases{
        std::pair{R"({"version":1,"version":1,"deliveredAt":{}})", CooldownErrorKind::json},
        std::pair{R"({"version":1,"deliveredAt":{"fault:vps:relay":"bad"}})", CooldownErrorKind::json},
        std::pair{R"({"version":2,"deliveredAt":{"fault:vps:relay":0}})", CooldownErrorKind::unsupported_version},
        std::pair{R"({"version":1,"deliveredAt":{"fault:vps:relay":0}})", CooldownErrorKind::invalid_state},
    };
    for (const auto& [fixture, kind] : cases) {
        write_file(file, fixture);
        const auto result = cooldown.deliver_with_cooldown("fault:vps:relay", 1'000, send);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().kind == kind);
        CHECK(read_file(file) == fixture);
    }
    CHECK(calls == 0);
}

TEST_CASE("bare_relative_ledger_name_fails_without_sending_or_changing_the_current_directory") {
    const TempDir dir;
    class CurrentDirectory {
    public:
        explicit CurrentDirectory(const std::filesystem::path& path) : old_(std::filesystem::current_path()) {
            std::filesystem::current_path(path);
        }
        ~CurrentDirectory() {
            std::error_code error;
            std::filesystem::current_path(old_, error);
        }

    private:
        std::filesystem::path old_;
    };
    REQUIRE(::chmod(dir.path().c_str(), 0750) == 0);
    const CurrentDirectory work(dir.path());
    const NotificationCooldown cooldown("receipts.json");
    unsigned sends = 0;
    const auto result = cooldown.deliver_with_cooldown("fault:vps:relay", 1'000, [&] {
        ++sends;
        return successful_send();
    });
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().kind == CooldownErrorKind::io);
    CHECK(result.error().io_error == std::errc::no_such_file_or_directory);
    CHECK(sends == 0);
    CHECK(std::filesystem::is_empty(dir.path()));
    CHECK((metadata(dir.path()).st_mode & 0777) == 0750);
}

TEST_CASE("notification_ledger_reads_the_serde_sequence_form_and_writes_the_named_fields") {
    const TempDir dir;
    const auto file = dir.path() / "receipts.json";
    write_file(file, R"([1,{"fault:vps:relay":1000}])");
    const NotificationCooldown cooldown(file);
    unsigned sends = 0;
    const auto result = cooldown.deliver_with_cooldown("fault:vps:relay", 1'001, [&] {
        ++sends;
        return successful_send();
    });
    REQUIRE(result.has_value());
    CHECK(result->status == NotificationResult::cooldown);
    CHECK(sends == 0);
    CHECK(read_file(file) == "{\"version\":1,\"deliveredAt\":{\"fault:vps:relay\":1000}}\n");
}

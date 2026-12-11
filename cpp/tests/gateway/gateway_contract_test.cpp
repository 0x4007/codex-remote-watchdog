#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>

#include "watchdog/gateway/gateway.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

using namespace watchdog::gateway;
using watchdog::core::Json;

namespace {

const std::vector<std::string> on_disk{"/bin/bash", "-lc", "--allow-net=0.0.0.0:7999"};
const std::vector<std::string> loaded{"/bin/bash", "-lc", "--allow-net=127.0.0.1:7999"};

GatewayInput input(bool stale) {
    return {true, true, true, GatewayListenerState::unreachable, {}, true, {},
        GatewayJobFacts{true, "spawn scheduled", 1, stale ? loaded : on_disk, std::string(GATEWAY_PLIST_PATH)},
        on_disk};
}

}  // namespace

TEST_CASE("listener_table_distinguishes_lan_loopback_and_absent") {
    const std::string lan = "deno 1 nv 27u IPv4 0x1 0t0 TCP *:7999 (LISTEN)\n";
    const std::string loopback = "deno 1 nv 27u IPv4 0x1 0t0 TCP 127.0.0.1:7999 (LISTEN)\n";
    CHECK(parse_listener_bind_scope(lan, 7999) == GatewayBindScope::lan);
    CHECK(parse_listener_bind_scope(loopback, 7999) == GatewayBindScope::loopback);
    CHECK(parse_listener_bind_scope(lan + loopback, 7999) == GatewayBindScope::lan);
    CHECK(parse_listener_bind_scope("", 7999) == GatewayBindScope::absent);
    CHECK(parse_listener_bind_scope("deno 1 nv 27u IPv4 0x1 0t0 TCP *:9999 (LISTEN)\n", 7999)
          == GatewayBindScope::absent);
}

TEST_CASE("launchctl_and_plist_parsers_preserve_loaded_definition_evidence") {
    constexpr auto print =
        "gui/501/com.ubiquity.ai.local = {\n\tpath = "
        "/Users/nv/Library/LaunchAgents/com.ubiquity.ai.local.plist\n\tstate = spawn scheduled\n\n"
        "\targuments = {\n\t\t/bin/bash\n\t\t-lc\n\t\t--allow-net=127.0.0.1:7999\n\t}\n"
        "\truns = 19\n\tlast exit code = 1\n}\n";
    const auto facts = parse_launchctl_print(print);
    CHECK(facts.known);
    CHECK(facts.state == "spawn scheduled");
    CHECK(facts.last_exit_code == 1);
    CHECK(facts.arguments == loaded);
    CHECK(facts.plist_path == GATEWAY_PLIST_PATH);
    CHECK(job_failed_or_not_running("spawn scheduled", 1));
    CHECK_FALSE(job_failed_or_not_running("running", std::nullopt));
    CHECK(job_failed_or_not_running("running", 1));

    constexpr auto xml =
        "<plist><dict><key>ProgramArguments</key><array><string>/bin/bash</string>"
        "<string>-lc</string><string>--allow-net=0.0.0.0:7999</string></array></dict></plist>";
    CHECK(parse_plist_program_arguments(xml) == on_disk);
    CHECK_FALSE(parse_plist_program_arguments("<plist><dict/></plist>"));
}

TEST_CASE("gateway_listener_and_auth_classification_keep_unknown_distinct") {
    const GatewayListenerFacts healthy{GatewayBindScope::lan, true, false, {}};
    auto loopback = healthy;
    loopback.bind = GatewayBindScope::loopback;
    const GatewayListenerFacts absent{GatewayBindScope::absent, false, true, {}};
    const GatewayListenerFacts unknown{GatewayBindScope::lan, {}, false, {}};
    CHECK(classify_gateway_listener(healthy, true).first == GatewayListenerState::ok);
    CHECK(classify_gateway_listener(loopback, true).first == GatewayListenerState::loopback_only);
    CHECK(classify_gateway_listener(absent, true).first == GatewayListenerState::absent);
    CHECK(classify_gateway_listener(unknown, true).first == GatewayListenerState::unknown);

    CHECK(classify_gateway_auth(200, GatewayAuthExpectation::local_no_auth).state == GatewayAuthState::ok);
    CHECK(classify_gateway_auth(401, GatewayAuthExpectation::local_no_auth).state == GatewayAuthState::mismatch);
    CHECK(classify_gateway_auth(401, GatewayAuthExpectation::auth_required).state == GatewayAuthState::ok);
    CHECK(classify_gateway_auth(529, GatewayAuthExpectation::auth_required).state == GatewayAuthState::unknown);
    CHECK(classify_gateway_auth(std::nullopt, GatewayAuthExpectation::auth_required).state == GatewayAuthState::unknown);
}

TEST_CASE("only_a_failed_job_with_a_changed_definition_is_recovery_eligible") {
    const auto stale = evaluate_gateway(input(true));
    CHECK(stale.status == GatewayStatus::stale_definition);
    CHECK(stale.recovery_eligible);
    CHECK(stale.fingerprint == "ef60cb5f686137af5b53fe422b440153422206d4e0a079312c085a79bc818dff");
    const auto matching = evaluate_gateway(input(false));
    CHECK(matching.status == GatewayStatus::unavailable);
    CHECK_FALSE(matching.recovery_eligible);

    auto churn_input = input(true);
    churn_input.loaded->last_exit_code = 77;
    churn_input.loaded->state = "waiting";
    CHECK_MESSAGE(evaluate_gateway(churn_input).fingerprint == stale.fingerprint, "crash churn must not re-arm");
    CHECK(gateway_fingerprint(loaded, on_disk) == stale.fingerprint);
}

TEST_CASE("vps_gateway_is_report_only_and_auth_mismatch_never_becomes_an_action") {
    const auto health = evaluate_vps_gateway(GatewayListenerState::ok, {});
    CHECK(health.status == GatewayStatus::ok);
    CHECK_FALSE(health.recovery_eligible);
    const auto mismatch = evaluate_vps_gateway(GatewayListenerState::ok,
        classify_gateway_auth(200, GatewayAuthExpectation::auth_required));
    CHECK(mismatch.status == GatewayStatus::auth_mismatch);
    CHECK_FALSE(mismatch.recovery_eligible);
    const auto unavailable = evaluate_vps_gateway(GatewayListenerState::unreachable, {});
    CHECK(unavailable.status == GatewayStatus::unavailable);
    CHECK_FALSE(unavailable.recovery_eligible);
    CHECK(evaluate_vps_gateway(GatewayListenerState::unknown, {}).status == GatewayStatus::unknown);
}

TEST_CASE("socket_repair_requires_a_recorded_pid_and_a_verified_bound_socket") {
    const std::string path = "/tmp/codex-daemon-431/0123456789abcdef";
    CHECK(bound_socket_from_lsof("p431\nn" + path + " type=STREAM\n") == path);
    CHECK_FALSE(bound_socket_from_lsof("p431\nn/Users/nv/.codex/control.sock\n"));
    CHECK(socket_repair_target(false, {}, {}, {})
          == SocketRepairDecision{SocketRepairNoop{"no daemon pid recorded"}});
    CHECK(socket_repair_target(false, {}, 431, {})
          == SocketRepairDecision{SocketRepairNoop{"no bound control socket found for pid 431"}});
    CHECK(socket_repair_target(false, path, 431, path)
          == SocketRepairDecision{SocketRepairNoop{"the published socket already points at the running daemon"}});
    CHECK(socket_repair_target(false, {}, 431, path) == SocketRepairDecision{SocketRepair{431, path}});
}

TEST_CASE("active_provider_detection_requires_root_uos_and_exact_gateway_endpoint") {
    const std::string config =
        "model_provider = \"uos\"\n[model_providers.uos]\nbase_url = \"http://127.0.0.1:7999/v1\"\n";
    CHECK(active_provider_is_local_gateway(config) == true);
    auto other_port = config;
    other_port.replace(other_port.find("7999"), 4, "9999");
    CHECK(active_provider_is_local_gateway(other_port) == false);
    CHECK_FALSE(active_provider_is_local_gateway("model = \"x\"\n"));
    CHECK_FALSE(active_provider_is_local_gateway("[profiles.x]\n" + config));
    CHECK(active_provider_is_local_gateway(
        "model_provider = \"uos\" # local\n[model_providers.uos]\nbase_url = \"http://127.0.0.1:7999/v1/\"\n")
        == true);
}

TEST_CASE("gateway_reports_do_not_turn_unknown_account_metadata_into_a_fault") {
    auto evaluation = evaluate_vps_gateway(GatewayListenerState::ok, {});
    const auto value = to_json(evaluation);
    REQUIRE(value.get("auth"));
    CHECK(value.get("auth")->is_null());
    CHECK(unknown_gateway_account_health("unreadable").state == GatewayAccountHealthState::unknown);
    watchdog::core::set(evaluation.extra, "private", "discarded");
    CHECK(evaluation.extra.size() == 1);
    CHECK(gateway_evaluation_from_json(to_json(evaluation)) == evaluation);
}

TEST_CASE("gateway evaluations preserve typed health and unit state and accept old reports") {
    auto evaluation = evaluate_vps_gateway(GatewayListenerState::ok, {});
    const auto old_wire = to_json(evaluation);
    CHECK_FALSE(old_wire.get("health"));
    CHECK_FALSE(old_wire.get("unitState"));
    CHECK(gateway_evaluation_from_json(old_wire) == evaluation);

    evaluation.health = 200;
    evaluation.unit_state = "active";
    auto wire = to_json(evaluation);
    REQUIRE(wire.get("health"));
    REQUIRE(wire.get("unitState"));
    CHECK(wire.get("health")->as_u64() == 200);
    CHECK(*wire.get("unitState") == Json("active"));
    CHECK(gateway_evaluation_from_json(wire) == evaluation);
    watchdog::core::set(*wire.as_object(), "health", 65536);
    CHECK_FALSE(gateway_evaluation_from_json(wire));
}

TEST_CASE("pid_bound_lsof_parser_requires_the_exact_pid_and_an_unambiguous_socket") {
    const std::string path = "/tmp/codex-daemon-431/0123456789abcdef";
    CHECK(bound_socket_for_pid("p431\nf3\nn" + path + " type=STREAM\n", 431) == path);
    CHECK(bound_socket_for_pid("p431\nn" + path + "\np431\nn" + path + "\n", 431) == path);
    const std::string other_pid_path = "/tmp/codex-daemon-432/0123456789abcdef";
    CHECK(bound_socket_for_pid("p431\nn" + other_pid_path + "\n", 431) == other_pid_path);
    CHECK_FALSE(bound_socket_for_pid("p432\nn" + other_pid_path + "\n", 431));

    const std::string competing = "/tmp/codex-daemon-431/fedcba9876543210";
    CHECK_FALSE(bound_socket_for_pid("p431\nn" + path + "\nn" + competing + "\n", 431));
    CHECK_FALSE(bound_socket_for_pid("p431\nn/missing/" + path + "\n", 431));
    CHECK_FALSE(bound_socket_for_pid("p431\nn/tmp/codex-daemon-431/short\n", 431));
    const std::uint8_t malformed[]{0xff, 0xfe};
    CHECK_FALSE(bound_socket_for_pid(malformed, 431));
    CHECK_FALSE(bound_socket_for_pid("", 431));
    CHECK_FALSE(bound_socket_for_pid("p431\nn/Users/nv/unrelated.sock\n", 431));
    CHECK(bound_socket_for_pid("p431\nn/private/tmp/codex-daemon-431/0123456789abcdef\n", 431)
          == "/private/tmp/codex-daemon-431/0123456789abcdef");

    CHECK(bound_socket_from_lsof("p431\nn" + path + " type=STREAM\n") == path);
}

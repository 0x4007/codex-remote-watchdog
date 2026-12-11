#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>

#include "watchdog/accounts/registry.hpp"
#include "watchdog/core/host.hpp"
#include "watchdog/core/runtime.hpp"
#include "watchdog/core/verb.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <unistd.h>
#include <filesystem>
#include <fstream>
#include <string_view>
#include <vector>

namespace {

namespace fs = std::filesystem;
using namespace watchdog::core;
using namespace std::chrono_literals;

class FixtureDirectory {
public:
    FixtureDirectory() {
        auto pattern = (fs::current_path() / "core-fixture-XXXXXX").string();
        REQUIRE(::mkdtemp(pattern.data()) != nullptr);
        path_ = pattern;
    }

    ~FixtureDirectory() {
        std::error_code error;
        fs::remove_all(path_, error);
    }

    FixtureDirectory(const FixtureDirectory&) = delete;
    FixtureDirectory& operator=(const FixtureDirectory&) = delete;

    const fs::path& path() const { return path_; }

private:
    fs::path path_;
};

void write_fixture(const fs::path& path, std::string_view value) {
    std::ofstream file(path, std::ios::binary);
    file << value;
    file.close();
    REQUIRE(static_cast<bool>(file));
}

ReleasePin fixture_pin(NativeTarget target = NativeTarget::linux_arm64) {
    const auto pin = ReleasePin::make(std::string(40, 'a'), std::string(64, 'b'), target);
    REQUIRE(pin.has_value());
    return *pin;
}

ProfileId fixture_profile(std::string_view name) {
    const auto profile = ProfileId::parse(name);
    REQUIRE(profile.has_value());
    return *profile;
}

std::vector<std::uint8_t> bytes(std::string_view input) {
    return {input.begin(), input.end()};
}

bool has_need(Verb verb, VerbNeed need) {
    const auto needs = verb_needs(verb);
    return std::ranges::find(needs, need) != needs.end();
}

class EscapeFileSystem final : public FileSystem {
public:
    Result<fs::file_status, std::error_code> symlink_status(const fs::path&) const override {
        return fs::file_status(fs::file_type::regular);
    }

    Result<fs::path, std::error_code> canonical(const fs::path& path) const override {
        if (path.filename() == HELPER_PROGRAM) {
            return fs::path("/fixture/home-neighbor/run-helper");
        }
        return path;
    }

    Result<fs::file_status, std::error_code> status(const fs::path& path) const override {
        return fs::file_status(path.filename() == "linux-arm64" ? fs::file_type::directory
                                                               : fs::file_type::regular);
    }
};

class FixtureClock final : public Clock {
public:
    std::int64_t wall_ms() const override { return 9'000; }
    std::uint64_t monotonic_ms() const override { return 25; }
};

class DeniedRuntime final : public RuntimePort {
public:
    Result<HelperRun, RuntimeError> run_helper(
        ExecutionTarget, const HelperRequest&, std::chrono::milliseconds) override {
        return RuntimeError::denied;
    }

    Result<HttpReply, RuntimeError> network(const NetworkRequest&) override {
        return RuntimeError::denied;
    }

    Result<std::unique_ptr<RpcPort>, RuntimeError> rpc(const ProfileId&) override {
        return RuntimeError::denied;
    }

    Result<ProcessOutput, RuntimeError> fixed_operation(const FixedOperation&) override {
        return RuntimeError::denied;
    }
};

}  // namespace

TEST_CASE("release_layout_is_full_sha_platform_scoped_and_symlink_safe") {
    const FixtureDirectory fixture;
    const auto home = fixture.path();
    const auto pin = fixture_pin();
    const auto root = home / ".local/lib/codex-remote-watchdog/releases" / pin.git_sha() / "linux-arm64";
    fs::create_directories(root);
    write_fixture(root / CONTROLLER_PROGRAM, "controller");
    write_fixture(root / HELPER_PROGRAM, "helper");

    const auto release = resolve_native_release(home, pin);
    REQUIRE(release.has_value());
    CHECK(release->controller == root / CONTROLLER_PROGRAM);
    CHECK(release->helper == root / HELPER_PROGRAM);
    CHECK(release->pin == pin);

    const FixtureDirectory symlink_home;
    const auto symlink_root = release_root(symlink_home.path(), pin);
    fs::create_directories(symlink_root);
    const auto outside_release = symlink_home.path() / "outside";
    write_fixture(outside_release, "outside");
    fs::create_symlink(outside_release, symlink_root / HELPER_PROGRAM);
    write_fixture(symlink_root / CONTROLLER_PROGRAM, "controller");
    const auto symlink = resolve_native_release(symlink_home.path(), pin);
    REQUIRE_FALSE(symlink.has_value());
    CHECK(symlink.error().kind == HostErrorKind::symlink);
    CHECK(symlink.error().path == symlink_root / HELPER_PROGRAM);

    const auto bad_sha = ReleasePin::make("../escape", std::string(64, 'b'), NativeTarget::linux_arm64);
    REQUIRE_FALSE(bad_sha.has_value());
    CHECK(bad_sha.error().kind == HostErrorKind::invalid_release_sha);
    const auto bad_policy = ReleasePin::make(std::string(40, 'a'), "not-a-policy", NativeTarget::linux_arm64);
    REQUIRE_FALSE(bad_policy.has_value());
    CHECK(bad_policy.error().kind == HostErrorKind::invalid_policy_hash);
}

TEST_CASE("filesystem_port_leaves_canonical_path_escape_observable") {
    const auto result = resolve_native_release("/fixture/home", fixture_pin(), EscapeFileSystem{});
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().kind == HostErrorKind::path_escape);
}

TEST_CASE("local_pi_is_an_execution_target_not_a_model_host") {
    const auto pi = ExecutionTarget::local_pi();
    CHECK(as_str(pi) == "pi");
    CHECK(pi.home() == "/home/pi");
    CHECK(pi.native_target() == NativeTarget::linux_arm64);
    CHECK(ExecutionTarget::remote(HostId::mac).native_target() == NativeTarget::macos_arm64);
    CHECK(as_str(HostId::vps) == "vps");
    CHECK_FALSE(parse_host_id("pi").has_value());
    CHECK_FALSE(pi.remote_host().has_value());
    CHECK(HOST_ORDER == std::array{HostId::vps, HostId::mac});
}

TEST_CASE("retired_ubiquity_is_not_in_the_active_profile_set") {
    const FixtureDirectory fixture;
    const auto home = fixture.path() / "home";
    const auto state = state_root(home);
    for (const auto* profile : {".codex", ".codex-pavlovcik", ".codex-ubiquity"}) {
        fs::create_directories(home / profile);
        // Empty regular markers exercise discovery metadata only.
        write_fixture(home / profile / "auth.json", "");
    }
    fs::create_directories(state / "retired-accounts");
    write_fixture(state / "retired-accounts" / "ubiquity", "");

    auto active = watchdog::accounts::AccountRegistry::discover(home, state);
    REQUIRE(active.profiles.size() == 2);
    std::vector<std::string> ids;
    for (const auto& profile : active.profiles) {
        ids.push_back(profile.id.value());
    }
    CHECK(ids == std::vector<std::string>{"pavlovcik", "primary"});
    auto invocation = HelperInvocation::parse(std::vector<std::string>{"validate", "ubiquity"},
                                               active.profiles);
    REQUIRE_FALSE(invocation.has_value());
    CHECK(invocation.error().kind == InvocationErrorKind::unknown_profile);

    fs::create_directories(home / ".codex-team");
    write_fixture(home / ".codex-team" / "auth.json", "");
    active = watchdog::accounts::AccountRegistry::discover(home, state);
    invocation = HelperInvocation::parse(std::vector<std::string>{"validate", "team"}, active.profiles);
    REQUIRE(invocation.has_value());
    CHECK(invocation->profile() == ProfileId::parse("team"));
    CHECK(profile_config_home(home, *invocation->profile()) == home / ".codex-team");
    CHECK(profile_socket(home, *invocation->profile())
          == home / ".codex-team" / "app-server-control" / "app-server-control.sock");
}

TEST_CASE("closed_network_requests_and_diagnostics_are_secret_redacted") {
    const NetworkRequest usage = network::Usage{
        fixture_profile("primary"), "raw-access-secret", std::string(64, 'a'),
    };
    const auto request_debug = debug_string(usage);
    CHECK(request_debug.find("raw-access-secret") == std::string::npos);
    CHECK(request_debug.find("<redacted>") != std::string::npos);

    const NetworkRequest system_one = network::SystemOne{SystemOneRequest{RepairStateFacts{
        HostId::vps, "relay=errored", "errored", std::nullopt,
        std::nullopt, std::nullopt, std::nullopt, std::nullopt, 0,
    }}};
    CHECK(debug_string(system_one).find("refresh_token") == std::string::npos);
    CHECK(GatewayReadKind::auth_status == GatewayReadKind::auth_status);

    const HttpReply reply{200, bytes("raw response body"),
                          {{SafeHeader::content_type, "application/json"}}, false};
    const auto reply_debug = debug_string(reply);
    CHECK(reply_debug.find("raw response body") == std::string::npos);
    CHECK(reply_debug.find("body_bytes") != std::string::npos);

    const auto absent_candidate = network::UsageCandidate::make(fixture_profile("primary"), nullptr);
    REQUIRE_FALSE(absent_candidate.has_value());
    CHECK(absent_candidate.error() == RuntimeError::invalid_request);
}

TEST_CASE("helper_run_keeps_timeout_truncation_missing_and_valid_states_distinct") {
    const ProcessOutput base{0, false, bytes(R"({"op":"cycle","ok":true})"), {}, false, false, 1};
    const auto valid = HelperRun::from_process(base);
    REQUIRE(valid.envelope.has_value());
    CHECK(valid.envelope->op == "cycle");

    auto timed_out = base;
    timed_out.timed_out = true;
    CHECK_FALSE(HelperRun::from_process(timed_out).envelope.has_value());
    auto truncated = base;
    truncated.stdout_truncated = true;
    CHECK_FALSE(HelperRun::from_process(truncated).envelope.has_value());
    auto partial = base;
    partial.stdout_bytes = bytes(R"({"op":"cycle")");
    CHECK_FALSE(HelperRun::from_process(partial).envelope.has_value());

    auto stderr_truncated = base;
    stderr_truncated.stderr_truncated = true;
    stderr_truncated.code = 2;
    CHECK(HelperRun::from_process(stderr_truncated).envelope.has_value());
    auto unknown_operation = base;
    unknown_operation.stdout_bytes = bytes(R"({"op":"UNKNOWN_OP_CANARY"})");
    const auto text = debug_string(HelperRun::from_process(unknown_operation));
    CHECK(text.find("UNKNOWN_OP_CANARY") == std::string::npos);
    CHECK(text.find("<unrecognized>") != std::string::npos);
}

TEST_CASE("helper_request_debug_does_not_emit_raw_secret_bytes") {
    const auto invocation = HelperInvocation::make(Verb::export_profile, fixture_profile("primary"));
    REQUIRE(invocation.has_value());
    const auto request = HelperRequest::make(*invocation, bytes("raw-helper-secret"));
    REQUIRE(request.has_value());
    const auto debug = debug_string(*request);
    CHECK(debug.find("raw-helper-secret") == std::string::npos);
    CHECK(debug.find("stdin_bytes") != std::string::npos);

    const auto cycle = HelperInvocation::make(Verb::cycle);
    REQUIRE(cycle.has_value());
    const auto oversized = HelperRequest::make(*cycle, std::vector<std::uint8_t>(MAX_HELPER_STDIN_BYTES + 1));
    REQUIRE_FALSE(oversized.has_value());
    CHECK(oversized.error() == HelperRequestError::invalid_request);
    CHECK(HelperRequest::make(*cycle, std::vector<std::uint8_t>(MAX_HELPER_STDIN_BYTES)).has_value());
}

TEST_CASE("verified_socket_shape_is_narrow") {
    const std::string_view valid = "/tmp/codex-daemon-1234/0123456789abcdef";
    CHECK(VerifiedSocketPath::make(valid).has_value());
    CHECK(VerifiedSocketPath::make("/private/tmp/codex-daemon-1234/0123456789abcdef").has_value());
    for (const auto* invalid : {
             "/tmp/codex-daemon-1234/short",
             "/tmp/codex-daemon-1234/0123456789abcdeg",
             "/home/pi/codex-daemon-1234/0123456789abcdef",
             "/tmp/codex-daemon-x/0123456789abcdef",
         }) {
        const auto result = VerifiedSocketPath::make(invalid);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == RuntimeError::invalid_request);
    }
}

TEST_CASE("helper_grammar_accepts_exactly_nineteen_verbs") {
    const std::vector<std::vector<std::string>> helpers{
        {"inspect"}, {"probe"}, {"cycle"}, {"validate", "primary"}, {"validate-all"},
        {"refresh-profile", "pavlovcik"}, {"adopt"}, {"export", "primary"},
        {"import", "primary", "-", std::string(16, 'f')}, {"recover"}, {"restart-daemon"},
        {"logs", "40"}, {"update"}, {"config-ensure"}, {"gateway-reload"},
        {"gateway-pool"}, {"gateway-pool-repair"},
        {"gateway-ensure"}, {"gateway-restart"},
    };
    REQUIRE(helpers.size() == 19);
    for (std::size_t index = 0; index < helpers.size(); ++index) {
        const auto& args = helpers[index];
        const auto invocation = HelperInvocation::parse(args);
        REQUIRE(invocation.has_value());
        CHECK(as_str(invocation->verb()) == args[0]);
        CHECK(invocation->verb() == ALL_VERBS[index]);
        CHECK(invocation->remote_args() == args);
    }
    CHECK_FALSE(HelperInvocation::parse(std::vector<std::string>{"unknown"}).has_value());
    CHECK_FALSE(HelperInvocation::parse(std::vector<std::string>{"cycle", "extra"}).has_value());
}

TEST_CASE("malformed_or_free_form_helper_arguments_are_denied") {
    const std::array active{
        watchdog::accounts::Profile{fixture_profile("primary"), {}, {}, {}},
        watchdog::accounts::Profile{fixture_profile("pavlovcik"), {}, {}, {}},
    };
    const auto denied = [&](std::vector<std::string> args, InvocationErrorKind kind) {
        const auto invocation = HelperInvocation::parse(args, active);
        REQUIRE_FALSE(invocation.has_value());
        CHECK(invocation.error().kind == kind);
    };
    denied({"unknown"}, InvocationErrorKind::unsupported_verb);
    denied({"cycle", "extra"}, InvocationErrorKind::unexpected_arguments);
    denied({"validate", "not-a-profile"}, InvocationErrorKind::unknown_profile);
    denied({"validate", "../primary"}, InvocationErrorKind::unknown_profile);
    denied({"import", "primary", "not-a-hash", std::string(16, 'f')},
           InvocationErrorKind::bad_expected_hash);
    denied({"import", "not-a-profile", "not-a-hash", std::string(16, 'f')},
           InvocationErrorKind::unknown_profile);
    denied({"import", "not-a-profile"}, InvocationErrorKind::unknown_profile);
    denied({"logs", "201"}, InvocationErrorKind::bad_log_count);
    const auto parsed = HelperInvocation::parse(std::vector<std::string>{"validate", "primary"}, active);
    REQUIRE(parsed.has_value());
    CHECK(parsed->verb() == Verb::validate);
    CHECK(parsed->profile() == ProfileId::parse("primary"));
}

TEST_CASE("helper_argument_defaults_and_error_precedence_follow_the_native_parser") {
    const auto logs = HelperInvocation::parse(std::vector<std::string>{"logs"});
    REQUIRE(logs.has_value());
    CHECK(logs->remote_args() == std::vector<std::string>{"logs", "40"});
    const auto positive_lines = HelperInvocation::parse(std::vector<std::string>{"logs", "+0001"});
    REQUIRE(positive_lines.has_value());
    CHECK(positive_lines->remote_args() == std::vector<std::string>{"logs", "1"});
    const auto ignored_tail = HelperInvocation::parse(std::vector<std::string>{"validate", "primary", "extra"});
    REQUIRE(ignored_tail.has_value());
    CHECK(ignored_tail->remote_args() == std::vector<std::string>{"validate", "primary"});

    const auto invalid_expected = HelperInvocation::parse(std::vector<std::string>{"import", "primary", "bad"});
    REQUIRE_FALSE(invalid_expected.has_value());
    CHECK(invalid_expected.error().kind == InvocationErrorKind::bad_expected_hash);
    const auto missing_account = HelperInvocation::parse(std::vector<std::string>{"import", "primary", "-"});
    REQUIRE_FALSE(missing_account.has_value());
    CHECK(missing_account.error().kind == InvocationErrorKind::missing_arguments);
}

TEST_CASE("cycle_listener_reads_declare_service_read") {
    CHECK(has_need(Verb::cycle, VerbNeed::service_read));
    CHECK(permissions_for(Verb::cycle).service_read);
    CHECK_FALSE(permissions_for(Verb::cycle).service_tools);
    auto needs = verb_needs(Verb::cycle);
    std::vector<VerbNeed> removed;
    std::ranges::copy_if(needs, std::back_inserter(removed),
                         [](VerbNeed need) { return need != VerbNeed::service_read; });
    CHECK(std::ranges::find(removed, VerbNeed::service_read) == removed.end());
    CHECK(removed.size() != needs.size());
}

TEST_CASE("native_identity_rejects_mixed_protocol_identity") {
    const auto release = fixture_pin();
    const NativeIdentity identity{release, NATIVE_PROTOCOL_VERSION};
    CHECK(identity.compatible_with(release));
    CHECK_FALSE(identity.compatible_with(fixture_pin(NativeTarget::macos_arm64)));
    const NativeIdentity mixed{release, NATIVE_PROTOCOL_VERSION + 1};
    CHECK_FALSE(mixed.compatible_with(release));
    CHECK(error_message(RuntimeError::unresolved) == "runtime implementation is unresolved");
}

TEST_CASE("original_request_controls_core_http_body_allowance") {
    const NetworkRequest requests[]{
        network::Usage{fixture_profile("primary"), "fixture-access", std::string(64, 'a')},
        network::LatestStableRelease{},
        network::SystemOne{SystemOneRequest{RepairStateFacts{HostId::mac, "fixture",
            std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt, 0}}},
        network::Notify{NotifyRequest{"fixture", "fixture", "fixture", NotifyPriority::default_priority, {}}},
        network::GatewayRead{GatewayReadKind::models},
        network::GatewayRead{GatewayReadKind::auth_status},
        network::GatewayRead{GatewayReadKind::admin_identity},
        network::GatewayRead{GatewayReadKind::upstream_health},
    };
    CHECK(MAX_NETWORK_BODY_BYTES == 262'144);
    for (const auto& request : requests) {
        CHECK(max_reply_body_bytes(request) == MAX_NETWORK_BODY_BYTES);
    }
    const NetworkRequest capacity = network::GatewayRead{GatewayReadKind::admin_capacity};
    CHECK(MAX_ADMIN_CAPACITY_BODY_BYTES == 2'097'152);
    CHECK(max_reply_body_bytes(capacity) == MAX_ADMIN_CAPACITY_BODY_BYTES);
}

TEST_CASE("runtime_port_preserves_unknown_socket_and_injected_clock") {
    const FixtureClock fixture;
    const Clock& clock = fixture;
    CHECK(clock.wall_ms() == 9'000);
    CHECK(clock.monotonic_ms() == 25);
    CHECK(NETWORK_DEADLINE == 25s);
    DeniedRuntime runtime;
    const auto state = runtime.socket_state(fixture_profile("primary"));
    REQUIRE_FALSE(state.has_value());
    CHECK(state.error() == RuntimeError::unresolved);
    const auto result = runtime.fixed_operation(fixed::GatewayListenerRead{});
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == RuntimeError::denied);
}

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>

#include "controller-worker.hpp"
#include "helper-worker.hpp"
#include "worker-entry.hpp"
#include "../broker/runtime_fixture.hpp"
#include "../credentials/fixtures.hpp"
#include "../platform/platform_fixture.hpp"
#include "watchdog/io/process.hpp"
#include "watchdog/platform/confinement.hpp"

#include <future>
#include <sstream>
#include <sys/stat.h>

namespace watchdog::apps {
namespace {

namespace fs = std::filesystem;
namespace wire = platform::wire;
using platform::test::TempDirectory;
using namespace std::chrono_literals;

const std::string fixture_nonce(64, 'c');
const auto fixture_target = core::ExecutionTarget::remote(
    platform::platform_target() == core::NativeTarget::linux_arm64 ? core::HostId::vps : core::HostId::mac);

struct FixtureClock final : core::Clock {
    std::int64_t wall_ms() const override { return credentials_fixture::NOW; }
    std::uint64_t monotonic_ms() const override { return 0; }
};

struct OfflineRuntime final : core::RuntimePort {
    std::vector<std::pair<core::ExecutionTarget, core::Verb>> helpers;
    std::vector<platform::EndpointKind> endpoints;
    std::vector<platform::FixedOperationKind> fixed;
    std::vector<core::ProfileId> socket_queries;
    std::size_t rpc_calls = 0;

    core::Result<core::HelperRun, core::RuntimeError> run_helper(
        core::ExecutionTarget target, const core::HelperRequest& request,
        std::chrono::milliseconds) override {
        helpers.emplace_back(target, request.invocation().verb());
        return core::RuntimeError::deadline;
    }

    core::Result<core::HttpReply, core::RuntimeError> network(const core::NetworkRequest& request) override {
        endpoints.push_back(platform::endpoint_for(request));
        return core::RuntimeError::denied;
    }

    core::Result<std::unique_ptr<core::RpcPort>, core::RuntimeError> rpc(const core::ProfileId&) override {
        ++rpc_calls;
        return core::RuntimeError::denied;
    }

    core::Result<bool, core::RuntimeError> socket_state(const core::ProfileId& profile) override {
        socket_queries.push_back(profile);
        return false;
    }

    core::Result<core::ProcessOutput, core::RuntimeError> fixed_operation(
        const core::FixedOperation& operation) override {
        fixed.push_back(platform::fixed_operation_kind(operation));
        return core::RuntimeError::denied;
    }
};

core::ProcessOutput run_app(const fs::path& executable, std::vector<std::string> args,
    std::optional<std::vector<std::uint8_t>> input = std::nullopt,
    std::map<std::string, std::string> environment = {}) {
    auto result = io::run_bounded(
        {executable, std::move(args), 5s, std::move(input), 4096, std::move(environment)});
    REQUIRE(result);
    CHECK_FALSE(result->timed_out);
    CHECK_FALSE(result->stdout_truncated);
    CHECK_FALSE(result->stderr_truncated);
    return std::move(*result);
}

std::string text(const std::vector<std::uint8_t>& bytes) {
    return {bytes.begin(), bytes.end()};
}

core::ReleasePin release_pin() {
    const auto pin = core::ReleasePin::make(std::string(40, 'a'), std::string(64, 'b'),
                                            platform::platform_target());
    REQUIRE(pin);
    return *pin;
}

platform::HelperContext helper_context(const fs::path& home, const core::HelperInvocation& invocation) {
    auto context = platform::PlatformTestAccess::context(
        fixture_target, home, {release_pin(), core::NATIVE_PROTOCOL_VERSION},
        platform::PlatformTestAccess::capabilities(core::verb_needs(invocation.verb())), invocation);
    REQUIRE(context);
    return std::move(*context);
}

core::HelperEnvelope helper_output(const std::ostringstream& output) {
    const auto line = output.str();
    REQUIRE(line.ends_with('\n'));
    CHECK(std::ranges::count(line, '\n') == 1);
    const auto json = core::parse_json(line);
    REQUIRE(json);
    auto envelope = core::helper_envelope_from_json(*json);
    REQUIRE(envelope);
    return std::move(*envelope);
}

TEST_CASE("production supervisor invocations preserve CLI exit codes without a release") {
    for (const auto& args : std::vector<std::vector<std::string>>{
            {"--help"}, {"--version"}, {"inspect"}}) {
        const auto output = run_app(WATCHDOG_CONTROLLER_APP, args);
        CHECK(output.code == 64);
        CHECK(output.stdout_bytes.empty());
        CHECK(output.stderr_bytes.empty());
    }
    for (const auto& args : std::vector<std::vector<std::string>>{
            {}, {"--version"}, {"shell", "true"}, {"inspect", "extra"}, {"validate"},
            {"validate", "../primary"}, {"validate", "ubiquity"}, {"gateway-ensure", "vps"},
            {"gateway-restart", "other.service"}, {"logs", "no"}, {"import", "primary", "-", "bad"}}) {
        const auto output = run_app(WATCHDOG_HELPER_APP, args);
        CHECK(output.code == 64);
        CHECK(output.stdout_bytes.empty());
        CHECK(output.stderr_bytes.empty());
    }
    const auto controller = run_app(WATCHDOG_CONTROLLER_APP, {});
    const auto helper = run_app(WATCHDOG_HELPER_APP, {"inspect"},
        std::vector<std::uint8_t>(core::MAX_HELPER_STDIN_BYTES, std::uint8_t{0x42}));
    for (const auto* output : {&controller, &helper}) {
        CHECK(output->code == 78);
        CHECK(output->stdout_bytes.empty());
        CHECK(text(output->stderr_bytes) == "platform=unresolved stage=release-identity\n");
    }
    const auto oversized = run_app(WATCHDOG_HELPER_APP, {"inspect"},
        std::vector<std::uint8_t>(core::MAX_HELPER_STDIN_BYTES + 1, std::uint8_t{0x42}));
    CHECK(oversized.code == 65);
    CHECK(oversized.stdout_bytes.empty());
    CHECK(oversized.stderr_bytes.empty());
}

TEST_CASE("all native verb spellings reach worker bootstrap") {
    const std::vector<std::vector<std::string>> invocations{
        {"inspect"}, {"probe"}, {"cycle"}, {"validate", "primary"}, {"validate-all"},
        {"refresh-profile", "pavlovcik"}, {"adopt"}, {"export", "primary"},
        {"import", "primary", "-", std::string(16, 'f')}, {"recover"}, {"restart-daemon"},
        {"logs", "40"}, {"update"}, {"config-ensure"}, {"gateway-reload"}, {"gateway-pool"},
        {"gateway-pool-repair"}, {"gateway-ensure"}, {"gateway-restart"},
    };
    REQUIRE(invocations.size() == core::ALL_VERBS.size());
    for (const auto& args : invocations) {
        CAPTURE(args.front());
        // A missing broker stops accepted worker argv before any engine effect.
        const auto output = run_app(WATCHDOG_HELPER_APP, args, std::nullopt,
                                    {{"WATCHDOG_PLATFORM_WORKER", "1"}});
        CHECK(output.code == 78);
        CHECK(output.stdout_bytes.empty());
        CHECK(output.stderr_bytes.empty());
    }
}

TEST_CASE("unknown execution configuration and unauthenticated workers fail closed") {
    for (const auto* token : {"", "other", "pi "}) {
        const auto output = run_app(WATCHDOG_HELPER_APP, {"inspect"}, std::nullopt,
            {{"WATCHDOG_EXECUTION_TARGET", token}});
        CHECK(output.code == 64);
        CHECK(output.stdout_bytes.empty());
    }
    for (const auto host : core::HOST_ORDER) {
        const auto selected = run_app(WATCHDOG_HELPER_APP, {"inspect"}, std::nullopt,
            {{"WATCHDOG_EXECUTION_TARGET", std::string(core::as_str(host))}});
        CHECK(selected.code == (core::native_target(host) == platform::platform_target() ? 78 : 64));
        CHECK(selected.stdout_bytes.empty());
    }
    const auto on_pi = run_app(WATCHDOG_HELPER_APP, {"inspect"}, std::nullopt,
        {{"WATCHDOG_EXECUTION_TARGET", "pi"}});
    CHECK(on_pi.code == (platform::platform_target() == core::NativeTarget::linux_arm64 ? 78 : 64));
    const auto update_pi = run_app(WATCHDOG_HELPER_APP, {"update"}, std::nullopt,
        {{"WATCHDOG_EXECUTION_TARGET", "pi"}});
    CHECK(update_pi.code == (platform::platform_target() == core::NativeTarget::linux_arm64 ? 78 : 64));
    CHECK(update_pi.stdout_bytes.empty());
    CHECK(update_pi.stderr_bytes.empty());
    for (const auto& env : std::vector<std::map<std::string, std::string>>{
            {{"WATCHDOG_PLATFORM_WORKER", "1"}},
            {{"WATCHDOG_PLATFORM_WORKER", "typo"}},
            {{"WATCHDOG_WORKER_NONCE", fixture_nonce}}}) {
        const auto controller = run_app(WATCHDOG_CONTROLLER_APP, {}, std::nullopt, env);
        const auto helper = run_app(WATCHDOG_HELPER_APP, {"inspect"}, std::nullopt, env);
        for (const auto* output : {&controller, &helper}) {
            CHECK(output->code == 78);
            CHECK(output->stdout_bytes.empty());
            CHECK(output->stderr_bytes.empty());
        }
    }
}

bool reject_mismatched_bootstrap(platform::FdChannel channel, wire::BootstrapReply reply) {
    if (!channel.set_deadline(3s)) {
        return false;
    }
    const auto frame = channel.recv_encoded();
    if (!frame || frame->descriptor) {
        return false;
    }
    const auto request = wire::decode_envelope(frame->value);
    const auto* bootstrap = request ? std::get_if<wire::Bootstrap>(&request->request) : nullptr;
    if (!bootstrap || request->id != 1 || bootstrap->nonce != fixture_nonce) {
        return false;
    }
    const auto encoded = wire::encode(wire::Reply{request->id, std::move(reply)});
    if (!encoded || !channel.send_encoded(*encoded)) {
        return false;
    }
    const auto next = channel.recv_encoded();
    return !next && next.error().is_closed();
}

TEST_CASE("production workers require the trusted broker to match the requested role and args") {
    const auto pin = release_pin();
    const auto target = std::string(core::as_str(pin.target()));
    const auto host = std::string(core::as_str(fixture_target));
    for (const bool controller : {true, false}) {
        auto channels = platform::FdChannel::broker_pair();
        REQUIRE(channels);
        const std::vector<std::string> wrong_args{controller ? "inspect" : "probe"};
        auto peer = std::async(std::launch::async, reject_mismatched_bootstrap, std::move(channels->first),
            wire::BootstrapReply{pin.git_sha(), pin.policy_sha256(), target, host, "helper", wrong_args});
        const core::ProcessSpec spec{
            controller ? WATCHDOG_CONTROLLER_APP : WATCHDOG_HELPER_APP,
            controller ? std::vector<std::string>{} : std::vector<std::string>{"inspect"},
            5s, std::nullopt, 4096,
            std::map<std::string, std::string>{{"WATCHDOG_PLATFORM_WORKER", "1"},
                                               {"WATCHDOG_WORKER_NONCE", fixture_nonce}},
        };
        const auto output = io::run_bounded_with_fd(spec, std::move(channels->second).into_owned_fd(),
                                                    platform::WORKER_CHANNEL_FD);
        REQUIRE(output);
        CHECK(peer.get());
        CHECK(output->code == 78);
        CHECK(output->stdout_bytes.empty());
        CHECK(output->stderr_bytes.empty());
    }
}

std::vector<wire::Request> record_worker(platform::FdChannel channel, wire::BootstrapReply bootstrap) {
    if (!channel.set_deadline(5s)) {
        throw std::runtime_error("worker fixture could not set channel deadline");
    }
    std::vector<wire::Request> calls;
    std::uint64_t id = 1;
    for (;;) {
        const auto frame = channel.recv_encoded();
        if (!frame) {
            if (id != 1 && frame.error().is_closed()) {
                return calls;
            }
            throw std::runtime_error("worker fixture lost its channel");
        }
        auto request = wire::decode_envelope(frame->value);
        if (frame->descriptor || !request || request->id != id) {
            throw std::runtime_error("worker fixture received an invalid frame");
        }
        wire::Response response = wire::Error{"denied"};
        if (id == 1) {
            const auto* challenge = std::get_if<wire::Bootstrap>(&request->request);
            if (!challenge || challenge->nonce != fixture_nonce) {
                throw std::runtime_error("worker fixture did not receive its nonce");
            }
            response = std::move(bootstrap);
        } else {
            if (std::holds_alternative<wire::SocketState>(request->request)) {
                response = wire::SocketStateReply{false};
            } else if (std::holds_alternative<wire::RunHelper>(request->request)) {
                response = wire::Error{"deadline"};
            }
            calls.push_back(std::move(request->request));
        }
        const auto encoded = wire::encode(wire::Reply{id++, std::move(response)});
        if (!encoded || !channel.send_encoded(*encoded)) {
            throw std::runtime_error("worker fixture could not send its reply");
        }
    }
}

std::pair<core::ProcessOutput, std::vector<wire::Request>> run_with_recording_broker(
    const core::ProcessSpec& spec, core::ExecutionTarget target, platform::PlatformRole role,
    std::vector<std::string> worker_args) {
    const auto pin = release_pin();
    auto channels = platform::FdChannel::broker_pair();
    REQUIRE(channels);
    auto peer = std::async(std::launch::async, record_worker, std::move(channels->first),
        wire::BootstrapReply{pin.git_sha(), pin.policy_sha256(), std::string(core::as_str(pin.target())),
            std::string(core::as_str(target)), std::string(platform::as_str(role)), std::move(worker_args)});
    auto result = io::run_bounded_with_fd(spec, std::move(channels->second).into_owned_fd(),
                                           platform::WORKER_CHANNEL_FD);
    REQUIRE(result);
    INFO(text(result->stderr_bytes));
    REQUIRE_FALSE(result->timed_out);
    REQUIRE_FALSE(result->stdout_truncated);
    REQUIRE_FALSE(result->stderr_truncated);
    return {std::move(*result), peer.get()};
}

std::pair<core::ProcessOutput, std::vector<wire::Request>> run_isolated_worker(
    const fs::path& home, const fs::path& executable, platform::PlatformRole role,
    std::vector<std::string> worker_args = {},
    core::ExecutionTarget target = core::ExecutionTarget::local_pi()) {
    if constexpr (platform::platform_target() == core::NativeTarget::macos_arm64) {
        const auto invocation = core::HelperInvocation::parse(worker_args);
        REQUIRE(invocation);
        // The gateway read needs only a broker reply. Give Seatbelt a fabricated
        // home and release with no account or gateway directories in its roots.
        const auto root = fs::canonical(home);
        const auto grant = platform::PlatformTestAccess::grant(root, target, role, *invocation, {}, {});
        auto plan = platform::macos::plan(grant, executable, root, WATCHDOG_APP_MACOS_POLICIES);
        REQUIRE(plan);
        plan->args.insert(plan->args.end(), worker_args.begin(), worker_args.end());
        const core::ProcessSpec spec{plan->program, std::move(plan->args), 8s, std::nullopt, 32 * 1024,
            std::map<std::string, std::string>{{"HOME", root.string()}, {"WATCHDOG_PLATFORM_WORKER", "1"},
                                               {"WATCHDOG_WORKER_NONCE", fixture_nonce}}};
        return run_with_recording_broker(spec, target, role, std::move(worker_args));
    }

    // Bind only the synthetic profile and state paths used by these Linux grants.
    std::vector<std::string> args{
        "--unshare-user", "--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", executable.string(), "/worker",
        "--ro-bind", (home / ".codex").string(), (fs::path(target.home()) / ".codex").string(),
    };
    for (const auto* directory : {"/usr/lib", "/lib", "/lib64"}) {
        if (fs::is_directory(directory)) {
            args.insert(args.end(), {"--ro-bind", directory, directory});
        }
    }
    if (role == platform::PlatformRole::controller) {
        const auto state_dir = core::state_root(home);
        fs::create_directories(state_dir);
        args.insert(args.end(), {"--bind", state_dir.string(), core::state_root(target.home()).string()});
    }
    args.insert(args.end(), {"--setenv", "HOME", std::string(target.home()), "--setenv",
        "WATCHDOG_PLATFORM_WORKER", "1", "--setenv", "WATCHDOG_WORKER_NONCE", fixture_nonce,
        "--", "/worker"});
    args.insert(args.end(), worker_args.begin(), worker_args.end());
    const core::ProcessSpec spec{fs::path(platform::linux_confinement::BWRAP), std::move(args), 8s,
        std::nullopt, 32 * 1024, std::map<std::string, std::string>{}};
    return run_with_recording_broker(spec, target, role, std::move(worker_args));
}

TEST_CASE("supervised helper reports a broker-denied gateway read under its native sandbox") {
    const TempDirectory fixture("wd-supervised-app-");
    fs::create_directories(fixture.path() / ".codex");
    const auto [helper, calls] = run_isolated_worker(fixture.path(), WATCHDOG_HELPER_APP,
        platform::PlatformRole::helper, {"gateway-pool"}, fixture_target);
    REQUIRE(helper.code == 0);
    const auto envelope = helper_output(std::ostringstream(text(helper.stdout_bytes)));
    CHECK(envelope.op == "gateway-pool");
    CHECK(envelope.ok == false);
    const auto* pool = core::find(envelope.fields, "pool");
    REQUIRE(pool);
    REQUIRE(pool->get("state"));
    CHECK(*pool->get("state") == core::Json("unknown"));
    REQUIRE(calls.size() == 1);
    const auto* read = std::get_if<wire::NetworkGatewayRead>(&calls.front());
    REQUIRE(read);
    CHECK(read->kind == "upstream-health");
}

TEST_CASE("confined gateway helpers dispatch only the admitted fixed host command") {
    namespace fx = core::fixed;
    using platform::FixedFixturePhase;
    using platform::tests::process;
    const TempDirectory fixture("wd-gateway-worker-");
    const auto home = fs::canonical(fixture.path());
    const auto release = platform::tests::fixture_release(home / "release", fixture_target);
    fs::create_directory(release.root);
#ifdef __APPLE__
    const core::FixedOperation read = fx::GatewayJobRead{};
    const std::string job = "\npath = " + std::string(platform::GATEWAY_PLIST_PATH) +
                            "\narguments = {\nfixture-gateway\n}\n";
    const auto active = process(0, "state = running" + job);
    const auto inactive = process(0, "state = exited" + job);
#else
    const core::FixedOperation read = fx::GatewayUnitRead{};
    const auto active = process(0, "active\n");
    const auto inactive = process(0, "inactive\n");
#endif
    for (const bool start : {true, false}) {
        const auto name = start ? "gateway-ensure" : "gateway-restart";
        const std::vector<std::string> args{name};
        const core::FixedOperation effect = start ? core::FixedOperation(fx::GatewayEnsureStart{})
                                                  : core::FixedOperation(fx::GatewayRestart{});
        for (const bool remove_grant : {false, true}) {
            CAPTURE(name);
            CAPTURE(remove_grant);
            auto grant = platform::admit_helper_for_fixture(home, fixture_target, args);
            REQUIRE(grant);
            std::vector<platform::FixedFixtureStep> steps{{read, FixedFixturePhase::main, start ? inactive : active}};
            if (remove_grant) {
                REQUIRE(grant->remove_fixed_for_fixture(platform::fixed_operation_kind(effect)));
            } else {
                steps.push_back({effect, FixedFixturePhase::main, process(0)});
                steps.push_back({read, FixedFixturePhase::main, active});
            }
            auto setup = platform::Supervisor::fixture_with_fixed_effects(*grant, release,
                std::make_unique<platform::tests::NoNetwork>(), std::move(steps));
            REQUIRE(setup);
            auto launch = platform::prepare(*grant, WATCHDOG_HELPER_APP, release.root,
                                            WATCHDOG_APP_MACOS_POLICIES, args);
            REQUIRE(launch);
            launch->set_fixture_deadline(5s);
            const auto output = platform::run_confined(std::move(setup->first), std::move(*launch));
            REQUIRE(output);
            INFO(text(output->stderr_bytes));
            REQUIRE(output->code == 0);
            const auto envelope = helper_output(std::ostringstream(text(output->stdout_bytes)));
            CHECK(envelope.op == name);
            CHECK(envelope.ok == !remove_grant);
            const auto* result = core::find(envelope.fields, "result");
            REQUIRE(result);
            REQUIRE(setup->second.assert_consumed());
            const auto calls = setup->second.calls();
            if (remove_grant) {
                CHECK(*result == core::Json(start ? "start-failed" : "restart-failed"));
                REQUIRE(calls.size() == 1);
            } else {
                CHECK(*result == core::Json(start ? "started" : "restarted"));
                REQUIRE(calls.size() == 3);
                CHECK(calls[1].timeout == (start ? 30s : 45s));
                CHECK_FALSE(calls[1].stdin_present);
#ifdef __APPLE__
                const std::string label = "gui/501/com.ubiquity.ai.local";
                CHECK(calls[0].program == "/bin/launchctl");
                CHECK(calls[0].args == std::vector<std::string>{"print", label});
                CHECK(calls[1].program == "/bin/launchctl");
                const auto expected = start ? std::vector<std::string>{"kickstart", label}
                                            : std::vector<std::string>{"kickstart", "-k", label};
#else
                CHECK(calls[0].program == "/usr/bin/systemctl");
                CHECK(calls[0].args == std::vector<std::string>{"show", "--property=ActiveState", "--value", "ai-ubq-fi.service"});
                CHECK(calls[1].program == "/usr/bin/sudo");
                const std::vector<std::string> expected{"-n", "/usr/bin/systemctl",
                                                        start ? "start" : "restart", "ai-ubq-fi.service"};
#endif
                CHECK(calls[1].args == expected);
            }
        }
    }
}

#ifdef __linux__
TEST_CASE("real Linux workers complete their engines inside a fabricated host and recording broker") {
    const TempDirectory home("wd-real-apps-");
    const auto auth = home.path() / ".codex/auth.json";
    fs::create_directories(auth.parent_path());
    platform::test::write(auth, "{}");

    const auto [helper, helper_calls] = run_isolated_worker(home.path(), WATCHDOG_HELPER_APP,
        platform::PlatformRole::helper, {"inspect"});
    REQUIRE(helper.code == 0);
    const auto reply = helper_output(std::ostringstream(text(helper.stdout_bytes)));
    CHECK(reply.op == "inspect");
    CHECK(reply.ok == true);
    REQUIRE(helper_calls.size() == 1);
    const auto* socket = std::get_if<wire::SocketState>(&helper_calls.front());
    REQUIRE(socket);
    CHECK(socket->profile == "primary");

    const auto [update, update_calls] = run_isolated_worker(home.path(), WATCHDOG_HELPER_APP,
        platform::PlatformRole::helper, {"update"});
    CHECK(update.code == 78);
    CHECK(update.stdout_bytes.empty());
    CHECK(update_calls.empty());

    const auto [controller, cycle_calls] = run_isolated_worker(home.path(), WATCHDOG_CONTROLLER_APP,
        platform::PlatformRole::controller);
    REQUIRE(controller.code == 0);
    CHECK(text(controller.stdout_bytes).find("watchdog action=host host=vps result=timeout") != std::string::npos);
    REQUIRE(cycle_calls.size() == 5);
    CHECK(std::holds_alternative<wire::NetworkRelease>(cycle_calls[0]));
    for (std::size_t index = 0; index < core::HOST_ORDER.size(); ++index) {
        const auto* probe = std::get_if<wire::RunHelper>(&cycle_calls[index + 1]);
        REQUIRE(probe);
        CHECK(probe->target == core::ExecutionTarget::remote(core::HOST_ORDER[index]));
        CHECK(probe->args == std::vector<std::string>{"cycle"});
    }
    CHECK(std::holds_alternative<wire::FixedVersion>(cycle_calls[3]));
    const auto* inspect = std::get_if<wire::RunHelper>(&cycle_calls[4]);
    REQUIRE(inspect);
    CHECK(inspect->target == core::ExecutionTarget::local_pi());
    CHECK(inspect->args == std::vector<std::string>{"inspect"});
    const auto persisted = state::FileStateStore(state::watchdog_paths(home.path())).load(0);
    REQUIRE(persisted);
    CHECK(persisted->hosts.vps.last_status == "timeout");
    CHECK(persisted->hosts.mac.last_status == "timeout");
}
#endif

TEST_CASE("manifest identity is bound to the actual immutable executable path and its role") {
    const TempDirectory home("wd-app-binding-");
    const auto pin = release_pin();
    platform::ReleaseManifest manifest{
        .schema_version = platform::SCHEMA_VERSION,
        .source_sha = pin.git_sha(),
        .tree_sha = std::string(40, 'd'),
        .platform = std::string(core::as_str(pin.target())),
        .rustc = "fixture",
        .compiler = "fixture",
        .linker = "fixture",
        .cargo_lock_sha256 = std::string(64, 'e'),
        .policy_sha256 = pin.policy_sha256(),
        .abi_policy = "fixture",
        .abi_policy_sha256 = std::string(64, 'f'),
        .binaries = {},
        .files = {},
    };
    const auto root = core::release_root(home.path(), pin);
    const auto displaced = root.parent_path().parent_path() / std::string(40, 'x') / manifest.platform;
    for (const auto& directory : {root, displaced}) {
        fs::create_directories(directory);
        platform::test::write(directory / platform::MANIFEST_FILE,
            core::serialize_json(platform::to_json(manifest)));
    }
    CHECK(release_matches_executable(root / core::HELPER_PROGRAM, core::HELPER_PROGRAM));
    CHECK_FALSE(release_matches_executable(root / core::HELPER_PROGRAM, core::CONTROLLER_PROGRAM));
    CHECK_FALSE(release_matches_executable(displaced / core::HELPER_PROGRAM, core::HELPER_PROGRAM));
    fs::remove(displaced / platform::MANIFEST_FILE);
    CHECK_FALSE(release_matches_executable(displaced / core::HELPER_PROGRAM, core::HELPER_PROGRAM));
    REQUIRE(::mkfifo((displaced / platform::MANIFEST_FILE).c_str(), 0600) == 0);
    CHECK_FALSE(release_matches_executable(displaced / core::HELPER_PROGRAM, core::HELPER_PROGRAM));
    fs::resize_file(root / platform::MANIFEST_FILE, 1024 * 1024 + 1);
    CHECK_FALSE(release_matches_executable(root / core::HELPER_PROGRAM, core::HELPER_PROGRAM));
}

TEST_CASE("the controller app cycle writes durable state and only its safe journal") {
    const TempDirectory home("wd-controller-app-");
    const FixtureClock clock;
    OfflineRuntime runtime;
    std::ostringstream journal;
    REQUIRE(run_controller_cycle(home.path(), runtime, clock, journal) == 0);
    CHECK(journal.str().find("watchdog action=host host=vps result=timeout") != std::string::npos);
    CHECK(journal.str().find("watchdog action=host host=mac result=timeout") != std::string::npos);
    const auto persisted = state::FileStateStore(state::watchdog_paths(home.path())).load(clock.wall_ms());
    REQUIRE(persisted);
    CHECK(persisted->updated_ms == clock.wall_ms());
    CHECK(persisted->hosts.vps.last_check_ms == clock.wall_ms());
    CHECK(persisted->hosts.mac.last_check_ms == clock.wall_ms());
    const std::vector expected{
        std::pair{core::ExecutionTarget::remote(core::HostId::vps), core::Verb::cycle},
        std::pair{core::ExecutionTarget::remote(core::HostId::mac), core::Verb::cycle},
        std::pair{core::ExecutionTarget::local_pi(), core::Verb::inspect},
    };
    CHECK(runtime.helpers == expected);
    CHECK(runtime.endpoints == std::vector{platform::EndpointKind::latest_stable_release});
    CHECK(runtime.fixed == std::vector{platform::FixedOperationKind::version_cli});
    CHECK(runtime.rpc_calls == 0);

    platform::test::write(state::watchdog_paths(home.path()).state_file, "{");
    std::ostringstream invalid;
    CHECK(run_controller_cycle(home.path(), runtime, clock, invalid) == 65);
    CHECK(invalid.str().empty());
    CHECK(runtime.helpers == expected);
}

TEST_CASE("helper app JSON uses discovered accounts and does not expose the retired store") {
    const TempDirectory home("wd-helper-app-");
    for (const auto* name : {".codex-primary", ".codex-pavlovcik", ".codex-ubiquity"}) {
        const auto profile = home.path() / name;
        fs::create_directories(profile);
        platform::test::write(profile / "auth.json", "{}");
    }
    const auto silent = core::state_root(home.path()) / "silent-accounts";
    fs::create_directories(silent);
    platform::test::write(silent / "pavlovcik", "");
    const FixtureClock clock;
    OfflineRuntime runtime;
    const auto inspect = core::HelperInvocation::make(core::Verb::inspect);
    REQUIRE(inspect);
    const auto request = core::HelperRequest::make(*inspect);
    REQUIRE(request);
    const auto context = helper_context(home.path(), *inspect);
    std::ostringstream output;
    REQUIRE(dispatch_helper_request(context, *request, runtime, clock, output) == 0);
    const auto envelope = helper_output(output);
    CHECK(envelope.op == "inspect");
    CHECK(envelope.ok == true);
    const auto* profiles = core::find(envelope.fields, "profiles");
    REQUIRE(profiles);
    REQUIRE(profiles->as_array());
    REQUIRE(profiles->as_array()->size() == 2);
    const auto& discovered = *profiles->as_array();
    const auto* primary = discovered[1].get("profile");
    const auto* primary_exists = discovered[1].get("exists");
    REQUIRE(primary);
    REQUIRE(primary_exists);
    CHECK(*primary == core::Json("primary"));
    CHECK(*primary_exists == core::Json(true));
    CHECK(output.str().find("\"ubiquity\"") == std::string::npos);
    CHECK(runtime.socket_queries == std::vector{*core::ProfileId::parse("primary")});
    CHECK(runtime.endpoints.empty());
    CHECK(runtime.helpers.empty());
    CHECK(runtime.fixed.empty());

    const auto validate = core::HelperInvocation::make(core::Verb::validate, *core::ProfileId::parse("primary"));
    REQUIRE(validate);
    const auto wrong_request = core::HelperRequest::make(*validate);
    REQUIRE(wrong_request);
    std::ostringstream invalid;
    CHECK(dispatch_helper_request(context, *wrong_request, runtime, clock, invalid) == 65);
    CHECK(invalid.str().empty());
    CHECK(runtime.endpoints.empty());
}

TEST_CASE("account discovery failures block dependent helper operations only") {
    const TempDirectory home("wd-helper-discovery-");
    const auto auth = home.path() / ".codex/auth.json";
    fs::create_directories(auth.parent_path());
    platform::test::write(auth, "{}");
    REQUIRE(::chmod(home.path().c_str(), 0770) == 0);
    const FixtureClock clock;
    OfflineRuntime runtime;
    for (const auto verb : {core::Verb::inspect, core::Verb::restart_daemon}) {
        const auto invocation = core::HelperInvocation::make(verb);
        REQUIRE(invocation);
        const auto request = core::HelperRequest::make(*invocation);
        REQUIRE(request);
        std::ostringstream output;
        CHECK(dispatch_helper_request(helper_context(home.path(), *invocation), *request,
                                      runtime, clock, output) == 78);
        CHECK(output.str().empty());
    }
    CHECK(runtime.fixed.empty());
    CHECK(runtime.socket_queries.empty());

    const auto pool = core::HelperInvocation::make(core::Verb::gateway_pool);
    REQUIRE(pool);
    const auto request = core::HelperRequest::make(*pool);
    REQUIRE(request);
    std::ostringstream output;
    REQUIRE(dispatch_helper_request(helper_context(home.path(), *pool), *request,
                                    runtime, clock, output) == 0);
    const auto result = helper_output(output);
    CHECK(result.op == "gateway-pool");
    CHECK(result.ok == false);
    const auto* facts = core::find(result.fields, "pool");
    REQUIRE(facts);
    const auto* status = facts->get("state");
    REQUIRE(status);
    CHECK(*status == core::Json("unknown"));
    CHECK(runtime.endpoints == std::vector{platform::EndpointKind::gateway_read});
    CHECK(runtime.fixed.empty());
}

TEST_CASE("helper app candidate encoding uses the same access-only shape on broker IPC") {
    const auto auth = credentials_fixture::native_store(credentials_fixture::NOW + 3'600'000);
    const auto envelope = credentials_fixture::binding_for(auth);
    const auto candidate = core::network::UsageCandidate::make(
        credentials_fixture::profile(), std::make_shared<const credentials::AccessEnvelope>(envelope));
    REQUIRE(candidate);
    auto channels = platform::FdChannel::broker_pair();
    REQUIRE(channels);
    auto peer = std::async(std::launch::async,
        [channel = std::move(channels->first)]() mutable -> std::optional<wire::NetworkUsageCandidate> {
            if (!channel.set_deadline(3s)) {
                return std::nullopt;
            }
            const auto frame = channel.recv_encoded();
            if (!frame || frame->descriptor) {
                return std::nullopt;
            }
            const auto request = wire::decode_envelope(frame->value);
            const auto* usage = request ? std::get_if<wire::NetworkUsageCandidate>(&request->request) : nullptr;
            if (!usage || request->id != 1) {
                return std::nullopt;
            }
            const auto reply = wire::encode(wire::Reply{request->id, wire::Error{"denied"}});
            if (!reply || !channel.send_encoded(*reply)) {
                return std::nullopt;
            }
            return *usage;
        });
    platform::BrokerRuntime runtime(std::move(channels->second), encode_access_candidate);
    const auto reply = runtime.network(*candidate);
    REQUIRE_FALSE(reply);
    CHECK(reply.error() == core::RuntimeError::denied);
    const auto observed = peer.get();
    REQUIRE(observed);
    CHECK(observed->profile == "primary");
    CHECK(observed->envelope == credentials::to_json(envelope));
    CHECK(core::serialize_json(observed->envelope).find(credentials_fixture::REFRESH) == std::string::npos);
}

}  // namespace
}  // namespace watchdog::apps

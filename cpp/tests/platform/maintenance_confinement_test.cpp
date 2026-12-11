#include "../broker/runtime_fixture.hpp"
#include "engine_fixture.hpp"

#include "watchdog/io/process.hpp"
#include "watchdog/platform/broker.hpp"
#include "watchdog/platform/launch.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <future>
#include <memory>
#include <span>
#include <thread>
#include <unistd.h>

namespace {
using namespace watchdog::platform;
using namespace watchdog::platform::tests;
namespace core = watchdog::core;
namespace fx = core::fixed;
using namespace std::chrono_literals;

constexpr std::int64_t NOW = 1'800'000'000'000;
#ifdef __APPLE__
constexpr bool macos_host = true;
#else
constexpr bool macos_host = false;
#endif
const fs::path POLICIES(WATCHDOG_MACOS_POLICY_ROOT);
constexpr std::string_view RUST_WORKER = "maintenance_confinement";
constexpr std::string_view RUST_CHILD = "maintenance_child";
const fs::path PLATFORM_WORKER(WATCHDOG_MAINTENANCE_WORKER);
const auto RUST_ARGS = engine_args(RUST_CHILD);
std::atomic<std::uint32_t> next_daemon_marker{70'000};

std::string stdout_text(const core::ProcessOutput& output) {
    return {output.stdout_bytes.begin(), output.stdout_bytes.end()};
}

const std::string& json_text(const core::Json& value, std::string_view key) {
    const auto* member = value.get(key);
    REQUIRE(member != nullptr);
    REQUIRE(member->as_string() != nullptr);
    return *member->as_string();
}

bool has_value(const core::Json& value, std::string_view key, const core::Json& expected) {
    const auto* member = value.get(key);
    return member != nullptr && *member == expected;
}

void check_child(const core::ProcessOutput& child) {
    CHECK(child.code == 0);
    CHECK_FALSE(child.timed_out);
    const auto out = stdout_text(child);
    for (const auto marker : {"stage=started", "bootstrap=verified", "credentialWrite=denied"}) {
        CAPTURE(marker);
        CHECK(out.find(marker) != std::string::npos);
    }
    if (!macos_host) {
        CHECK(out.find("seccompInstalled=true") != std::string::npos);
    }
}

WorkerGrant mapped_grant(const fs::path& home, const core::HelperInvocation& invocation,
                         bool remove_state = false) {
    const auto published = worker_grant(fixture_target(), PlatformRole::helper, invocation);
    REQUIRE(published.has_value());
    CHECK(published->write_roots() == std::vector<fs::path>{core::state_root(published->home())});
    auto reads = remap_grant_paths(published->read_roots(), published->home(), home);
    auto writes = remap_grant_paths(published->write_roots(), published->home(), home);
    if (remove_state) {
        REQUIRE(writes.size() == 1);
        REQUIRE(writes.back() == core::state_root(home));
        writes.pop_back();
    }
    auto grant = grant_for_fixture(home, fixture_target(), PlatformRole::helper, invocation,
                                   std::move(reads), std::move(writes));
    CHECK(grant.target() == published->target());
    CHECK(grant.role() == published->role());
    CHECK(grant.invocation() == published->invocation());
    CHECK(grant.needs() == published->needs());
    CHECK(grant.endpoints() == published->endpoints());
    CHECK(grant.fixed_operations() == published->fixed_operations());
    CHECK(grant.rpc_profiles() == published->rpc_profiles());
    CHECK(grant.metadata_profiles() == published->metadata_profiles());
    return grant;
}

void remove_only(WorkerGrant& grant, FixedOperationKind kind) {
    const auto before = grant;
    auto expected = before.fixed_operations();
    REQUIRE(expected.erase(kind) == 1);
    REQUIRE(grant.remove_fixed_for_fixture(kind));
    CHECK(grant.fixed_operations() == expected);
    CHECK(grant.fixed_operations().size() + 1 == before.fixed_operations().size());
    CHECK(grant.needs() == before.needs());
    CHECK(grant.rpc_profiles() == before.rpc_profiles());
    CHECK(grant.metadata_profiles() == before.metadata_profiles());
    CHECK(grant.read_roots() == before.read_roots());
    CHECK(grant.write_roots() == before.write_roots());
    CHECK(grant.endpoints() == before.endpoints());
}

RpcFixture::Handler responder(fs::path home, std::size_t status_count, bool unlink_on_idle) {
    return [home = std::move(home), status_count, unlink_on_idle](const core::Json& request) mutable -> core::Json {
        if (!request.get("id")) {
            return {};
        }
        const auto* method = request.get("method");
        if (method == nullptr || method->as_string() == nullptr) {
            throw std::runtime_error("malformed fixture RPC request");
        }
        if (*method == "initialize") {
            return core::JsonObject{{"codexHome", (home / ".codex").string()}};
        }
        if (*method == "remoteControl/status/read") {
            return core::JsonObject{{"status", status_count++ == 0 ? "disabled" : "connected"}};
        }
        if (*method == "thread/list") {
            if (unlink_on_idle) {
                if (!fs::remove(core::profile_socket(home, id("primary")))) {
                    throw std::runtime_error("synthetic restart lost its old socket");
                }
            }
            return core::JsonObject{
                {"data", core::JsonArray{core::JsonObject{{"status", core::JsonObject{{"type", "idle"}}}}}},
                {"nextCursor", nullptr},
            };
        }
        throw std::runtime_error("unexpected fixture RPC method");
    };
}

FixedFixtureStep step(core::FixedOperation operation, FixedFixturePhase phase, int code) {
    return {std::move(operation), phase, process(code)};
}

std::vector<FixedFixtureStep> maintenance_steps(bool restart) {
    const auto primary = id("primary");
    if (!restart) {
        return {step(fx::NativeRemoteEnable{primary}, FixedFixturePhase::main, 0)};
    }
    std::vector<FixedFixtureStep> steps;
    if (macos_host) {
        steps.push_back(step(fx::NativeRemoteStop{primary}, FixedFixturePhase::main, 0));
    }
    const fx::DaemonLauncher restart_daemon{core::DaemonLauncherAction::restart};
    steps.push_back(step(restart_daemon, FixedFixturePhase::main, 1));
    if (macos_host) {
        steps.push_back(step(restart_daemon, FixedFixturePhase::daemon_bootstrap, 1));
    } else {
        steps.push_back(step(fx::NativeRemoteStop{primary}, FixedFixturePhase::main, 0));
    }
    steps.push_back(step(fx::NativeRemoteRecover{primary}, FixedFixturePhase::main, 0));
    return steps;
}

std::pair<Supervisor, FixedFixtureHandle> supervisor_for(const WorkerGrant& grant,
                                                        const fs::path& release,
                                                        std::vector<FixedFixtureStep> steps = {}) {
    auto supervisor = Supervisor::fixture_with_fixed_effects(
        grant, fixture_release(release), std::make_unique<NoNetwork>(), std::move(steps));
    REQUIRE(supervisor.has_value());
    return std::move(*supervisor);
}

core::ProcessOutput run(Supervisor supervisor, const WorkerGrant& grant, const fs::path& worker,
                        const fs::path& release, const fs::path& policies,
                        std::span<const std::string> args, std::chrono::seconds deadline) {
    auto launch = prepare(grant, worker, release, policies, args);
    REQUIRE(launch.has_value());
    launch->set_fixture_deadline(deadline);
    auto output = run_confined(std::move(supervisor), std::move(*launch));
    REQUIRE(output.has_value());
    return std::move(*output);
}

fs::path without_state_policy(const fs::path& root) {
    const auto copy = root / "p";
    fs::create_directories(copy);
    for (const auto& file : fs::directory_iterator(POLICIES)) {
        REQUIRE(fs::copy_file(file.path(), copy / file.path().filename()));
    }
    const auto path = copy / "state-write.sb";
    auto policy = read(path);
    constexpr std::string_view anchor = "(allow file-write* (subpath (param \"WRITE_STATE\")))";
    const auto match = policy.find(anchor);
    REQUIRE(match != std::string::npos);
    REQUIRE(policy.find(anchor, match + anchor.size()) == std::string::npos);
    policy.erase(match, anchor.size());
    write(path, policy);
    return copy;
}

void check_maintenance_calls(const std::vector<FixedFixtureCall>& calls, const fs::path& home,
                             std::string_view record_name, std::string_view key, bool restart) {
    REQUIRE_FALSE(calls.empty());
    const std::vector<std::string> start_args{"remote-control", "start", "--json"};
    bool stopped = false;
    bool recovered = false;
    for (const auto& call : calls) {
        CHECK_FALSE(call.stdin_present);
        CHECK(call.max_output_bytes == MAX_BROKER_OUTPUT_BYTES);
        const bool launcher = std::holds_alternative<fx::DaemonLauncher>(call.operation);
        const bool bootstrap = call.phase == FixedFixturePhase::daemon_bootstrap;
        const bool stop = std::holds_alternative<fx::NativeRemoteStop>(call.operation);
        const bool recover = std::holds_alternative<fx::NativeRemoteRecover>(call.operation);
        const bool enable = std::holds_alternative<fx::NativeRemoteEnable>(call.operation);
        const auto budget = launcher ? (bootstrap ? 30s : 60s) : (recover ? 30s : 20s);
        CHECK(call.timeout == budget);
        const auto snapshot = call.state_snapshots.find(std::string(record_name));
        REQUIRE(snapshot != call.state_snapshots.end());
        CHECK(has_value(snapshot->second, key, NOW));
        if (stop || recover || enable) {
            CHECK(call.program == home / ".local/bin/codex");
            const auto expected = stop ? std::vector<std::string>{"remote-control", "stop", "--json"} : start_args;
            CHECK(call.args == expected);
            REQUIRE(call.env.has_value());
            CHECK(call.env->size() == 2);
            CHECK(call.env->at("HOME") == home.string());
            CHECK(call.env->at("CODEX_HOME") == (home / ".codex").string());
        } else if (launcher && call.phase == FixedFixturePhase::main) {
            if (macos_host) {
                CHECK(call.program == "/bin/launchctl");
                CHECK(call.args == std::vector<std::string>{"kickstart", "-k", "gui/501/com.openai.codex-remote-daemon"});
            } else {
                CHECK(call.program == "/usr/bin/systemctl");
                CHECK(call.args == std::vector<std::string>{"--user", "restart", "codex-remote-daemon.service"});
            }
            CHECK_FALSE(call.env.has_value());
        } else if (launcher && bootstrap) {
            CHECK(call.program == "/bin/launchctl");
            CHECK(call.args == std::vector<std::string>{"bootstrap", "gui/501", "/Users/nv/Library/LaunchAgents/com.openai.codex-remote-daemon.plist"});
            CHECK_FALSE(call.env.has_value());
        } else {
            FAIL("unexpected maintenance subprocess phase");
        }
        stopped = stopped || stop;
        recovered = recovered || (recover && call.args == start_args);
    }
    if (restart) {
        CHECK(stopped);
        CHECK(recovered);
    } else {
        CHECK(calls.front().args == start_args);
    }
}

void confined(const fs::path& worker, core::Verb selected, bool remove_state, bool remove_policy,
              bool remove_recover) {
    const TempDir fixture("m3c");
    const auto home = fixture.path / "h";
    const auto state = core::state_root(home);
    const auto invocation = verb(selected);
    const bool restart = selected == core::Verb::restart_daemon;
    const auto pid = static_cast<std::uint32_t>(::getpid());
    fs::create_directories(state);
    write(home / ".local/bin/codex", "synthetic unexecuted binary");
    const auto auth = home / ".codex/auth.json";
    const auto auth_before = "synthetic credential canary";
    write(auth, auth_before);
    write(home / ".codex/app-server-daemon/app-server.pid", core::serialize_json(core::JsonObject{
        {"pid", pid}, {"processIdentity", core::JsonObject{{"startSeconds", 1}}},
    }));
    write(state / "fixture-invocation", core::as_str(selected));
    const auto socket = core::profile_socket(home, id("primary"));
    fs::create_directories(socket.parent_path());
    RpcFixture old_server(socket, responder(home, 0, restart));
    auto grant = mapped_grant(home, invocation, remove_state);
    if (remove_recover) {
        remove_only(grant, FixedOperationKind::native_remote_recover);
        CHECK(grant.allows_fixed(FixedOperationKind::native_remote_stop));
    }
    const auto release = fixture.path / "r";
    fs::create_directories(release);
    const auto policies = remove_policy ? without_state_policy(fixture.path) : POLICIES;
    auto [supervisor, handle] = supervisor_for(grant, release, maintenance_steps(restart));
    std::atomic_bool stop_driver{false};
    auto driver = std::async(std::launch::async, [&]() -> std::unique_ptr<RpcFixture> {
        if (!restart) {
            return {};
        }
        const auto limit = std::chrono::steady_clock::now() + 10s;
        while (!stop_driver.load(std::memory_order_relaxed) && std::chrono::steady_clock::now() < limit) {
            if (std::ranges::any_of(handle.calls(), [](const auto& call) {
                    return std::holds_alternative<fx::NativeRemoteRecover>(call.operation);
                })) {
                return std::make_unique<RpcFixture>(socket, responder(home, 1, false));
            }
            std::this_thread::sleep_for(1ms);
        }
        return {};
    });
    struct StopOnExit {
        std::atomic_bool& requested;
        ~StopOnExit() { requested.store(true, std::memory_order_relaxed); }
    } stop_before_join{stop_driver};
    const auto child = run(std::move(supervisor), grant, worker, release, policies, RUST_ARGS, 25s);
    stop_driver.store(true, std::memory_order_relaxed);
    driver.wait();
    old_server.finish();
    auto new_server = driver.get();
    if (new_server) {
        new_server->finish();
    }
    check_child(child);
    const auto result = parse_fixture_record(stdout_text(child), "helperEnvelope=");
    const std::string_view name = restart ? "daemon-restart.json" : "recovery.json";
    const std::string_view key = restart ? "lastRestartMs" : "lastRecoveryMs";
    const auto record = state / name;
    const auto calls = handle.calls();
    if (remove_state || remove_policy) {
        CHECK(has_value(result, "ok", false));
        CHECK(json_text(result, "detail").find("attempt record failed") != std::string::npos);
        CHECK_FALSE(fs::exists(record));
        CHECK(calls.empty());
        CHECK(handle.remaining() > 0);
    } else if (remove_recover) {
        CHECK(has_value(result, "ok", false));
        CHECK(handle.remaining() == 1);
        CHECK(std::ranges::any_of(calls, [](const auto& call) {
            return std::holds_alternative<fx::NativeRemoteStop>(call.operation);
        }));
        CHECK(std::ranges::none_of(calls, [](const auto& call) {
            return std::holds_alternative<fx::NativeRemoteRecover>(call.operation);
        }));
        CHECK(has_value(parse_fixture_json(read(record)), key, NOW));
    } else {
        CHECK(has_value(result, "ok", true));
        CHECK(has_value(result, "cooldown", "ok"));
        CHECK(has_value(parse_fixture_json(read(record)), key, NOW));
        CHECK(fixture_file_mode(state) == 0700);
        CHECK(fixture_file_mode(record) == 0600);
        REQUIRE(handle.assert_consumed());
        check_maintenance_calls(calls, home, name, key, restart);
        if (restart) {
            auto [second_supervisor, second_handle] = supervisor_for(grant, release);
            const auto second = run(std::move(second_supervisor), grant, worker, release, policies,
                                    RUST_ARGS, 5s);
            CHECK(second.code == 0);
            CHECK(stdout_text(second).find("cooldown active") != std::string::npos);
            CHECK(second_handle.calls().empty());
        }
    }
    CHECK(bool(read(auth) == auth_before));
}

TEST_CASE("maintenance_child") {
    unconfined_engine_child(engine_worker(RUST_WORKER), RUST_CHILD);
    const auto result = watchdog::io::run_bounded(core::ProcessSpec{
        PLATFORM_WORKER, {}, 5s, std::nullopt, 4096, std::map<std::string, std::string>{},
    });
    REQUIRE(result.has_value());
    CHECK(result->code == 0);
    CHECK(result->stdout_bytes.empty());
}

TEST_CASE("m03_confined_recover_state_write_and_removal") {
    const auto worker = engine_worker(RUST_WORKER);
    confined(worker, core::Verb::recover, false, false, false);
    confined(worker, core::Verb::recover, true, false, false);
}

TEST_CASE("m03_confined_restart_fallback_state_write_and_removal") {
    const auto worker = engine_worker(RUST_WORKER);
    confined(worker, core::Verb::restart_daemon, false, false, false);
    confined(worker, core::Verb::restart_daemon, true, false, false);
}

#ifdef __APPLE__
TEST_CASE("m03_confined_state_policy_rule_removal") {
    confined(engine_worker(RUST_WORKER), core::Verb::recover, false, true, false);
}
#endif

TEST_CASE("m03_confined_restart_recovery_grant_removal") {
    confined(engine_worker(RUST_WORKER), core::Verb::restart_daemon, false, false, true);
}

TEST_CASE("m03_maintenance_grants_are_state_only") {
    const auto target = core::ExecutionTarget::remote(core::HostId::mac);
    for (const auto selected : {core::Verb::recover, core::Verb::restart_daemon, core::Verb::gateway_reload}) {
        const auto grant = worker_grant(target, PlatformRole::helper, verb(selected));
        REQUIRE(grant.has_value());
        CHECK(grant->write_roots() == std::vector<fs::path>{core::state_root(grant->home())});
        if (selected == core::Verb::restart_daemon) {
            CHECK(grant->allows_fixed(FixedOperationKind::native_remote_recover));
        }
    }
}

void check_direct_state_write(bool remove_state, bool remove_policy) {
    const TempDir fixture("m3w");
    const auto home = fixture.path / "h";
    const auto state = core::state_root(home);
    fs::create_directories(state);
    const auto auth = home / ".codex/auth.json";
    write(auth, "synthetic credential canary");
    const auto grant = mapped_grant(home, verb(core::Verb::recover), remove_state);
    const auto release = fixture.path / "r";
    fs::create_directories(release);
    const auto policies = remove_policy ? without_state_policy(fixture.path) : POLICIES;
    auto [supervisor, handle] = supervisor_for(grant, release);
    const std::array args{std::string("state")};
    const auto child = run(std::move(supervisor), grant, PLATFORM_WORKER, release, policies, args, 5s);
    check_child(child);
    const auto output = stdout_text(child);
    const auto record = state / "recovery.json";
    if (remove_state || remove_policy) {
        CHECK(output.find("stateWrite=denied") != std::string::npos);
        CHECK_FALSE(fs::exists(record));
    } else {
        CHECK(output.find("stateWrite=verified") != std::string::npos);
        CHECK(has_value(parse_fixture_json(read(record)), "lastRecoveryMs", NOW));
        CHECK(fixture_file_mode(state) == 0700);
        CHECK(fixture_file_mode(record) == 0600);
    }
    CHECK(handle.calls().empty());
    CHECK(bool(read(auth) == "synthetic credential canary"));
}

TEST_CASE("confined maintenance state scope allows readback and refuses writes after grant removal") {
    check_direct_state_write(false, false);
    check_direct_state_write(true, false);
#ifdef __APPLE__
    check_direct_state_write(false, true);
#endif
}

void stale_clear(const fs::path& worker, bool invoke_rust) {
    for (const bool live : {true, false}) {
        CAPTURE(live);
        const TempDir fixture("m3s");
        const auto home = fixture.path / "h";
        const auto state = core::state_root(home);
        fs::create_directories(state);
        write(home / ".codex/auth.json", "synthetic");
        write(state / "fixture-invocation", "recover");
        write(state / "fixture-action", "clear");
        const auto published = core::profile_socket(home, id("primary"));
        fs::create_directories(published.parent_path());
        const DaemonSocketFixture external(next_daemon_marker);
        auto listener = unix_listener(external.socket);
        fs::create_symlink(external.socket, published);
        if (!live) {
            listener.reset();
            REQUIRE(fs::remove(external.socket));
        }
        const auto grant = mapped_grant(home, verb(core::Verb::recover));
        const auto release = fixture.path / "r";
        fs::create_directories(release);
        auto [supervisor, handle] = supervisor_for(grant, release);
        const std::array args{std::string("clear")};
        const auto child = run(std::move(supervisor), grant, worker,
                               release, POLICIES, invoke_rust ? std::span<const std::string>(RUST_ARGS)
                                                             : std::span<const std::string>(args), 5s);
        check_child(child);
        const auto out = stdout_text(child);
        CHECK(out.find(live ? "clearCode=1" : "clearCode=0") != std::string::npos);
        if (!macos_host) {
            CHECK(out.find("directTargetVisible=false") != std::string::npos);
        }
        CHECK(fs::is_symlink(published) == live);
        if (live) {
            CHECK(fs::read_symlink(published) == external.socket);
        }
        CHECK(handle.calls().empty());
        REQUIRE(handle.assert_consumed());
    }
}

TEST_CASE("m03_confined_stale_clear_requires_host_view_absence") {
    stale_clear(PLATFORM_WORKER, false);
    stale_clear(engine_worker(RUST_WORKER), true);
}

enum class Discovery { complete, denied, timeout };

void pid_bound_publication(const fs::path& worker, bool invoke_rust) {
    struct Case {
        bool safe;
        bool dangling;
        Discovery discovery;
    };
    constexpr std::array cases{
        Case{true, false, Discovery::complete}, Case{false, false, Discovery::complete},
        Case{true, true, Discovery::complete}, Case{true, true, Discovery::denied},
        Case{true, true, Discovery::timeout},
    };
    for (const auto [safe, dangling, discovery] : cases) {
        CAPTURE(safe);
        CAPTURE(dangling);
        CAPTURE(static_cast<int>(discovery));
        const TempDir fixture("m3b");
        const auto home = fixture.path / "h";
        const auto state = core::state_root(home);
        fs::create_directories(state);
        write(home / ".local/bin/codex", "unexecuted synthetic binary");
        write(home / ".codex/auth.json", "synthetic");
        write(state / "fixture-invocation", "recover");
        const auto pid = static_cast<std::uint32_t>(::getpid());
        write(home / ".codex/app-server-daemon/app-server.pid", core::serialize_json(core::JsonObject{{"pid", pid}}));
        const auto published = core::profile_socket(home, id("primary"));
        fs::create_directories(published.parent_path());
        std::optional<DaemonSocketFixture> stale;
        if (dangling) {
            stale.emplace(next_daemon_marker);
            REQUIRE_FALSE(fs::exists(stale->socket));
            fs::create_symlink(stale->socket, published);
        }
        const DaemonSocketFixture external(next_daemon_marker);
        REQUIRE(external.directory.filename() != "codex-daemon-" + std::to_string(pid));
        RpcFixture rpc(external.socket, responder(home, 1, false));
        if (!safe) {
            REQUIRE(::chmod(external.directory.c_str(), 0777) == 0);
        }
        auto evidence = process(0, "p" + std::to_string(pid) + "\nn" + external.socket.string() + "\n");
        evidence.timed_out = discovery == Discovery::timeout;
        auto socket = core::VerifiedSocketPath::make(external.socket);
        REQUIRE(socket.has_value());
        std::vector<FixedFixtureStep> steps{
            {fx::BoundSocketRead{pid}, FixedFixturePhase::main, evidence},
            {fx::PublishBoundSocket{pid, std::move(*socket)}, FixedFixturePhase::publish_socket_recheck, std::move(evidence)},
        };
        auto grant = mapped_grant(home, verb(core::Verb::recover));
        if (discovery == Discovery::denied) {
            remove_only(grant, FixedOperationKind::bound_socket_read);
        }
        const auto release = fixture.path / "r";
        fs::create_directories(release);
        auto [supervisor, handle] = supervisor_for(grant, release, std::move(steps));
        const std::array args{std::string("publish")};
        const auto child = run(std::move(supervisor), grant, worker,
                               release, POLICIES, invoke_rust ? std::span<const std::string>(RUST_ARGS)
                                                             : std::span<const std::string>(args), 5s);
        rpc.finish();
        check_child(child);
        const auto out = stdout_text(child);
        const bool repaired = safe && discovery == Discovery::complete;
        if (invoke_rust) {
            const auto report = parse_fixture_record(out, "helperEnvelope=");
            CHECK(has_value(report, "ok", repaired));
            CHECK(report.get("startedBy") == nullptr);
            if (discovery != Discovery::complete) {
                CHECK(has_value(report, "detail", "bound socket repair unsuccessful"));
            }
        } else {
            CHECK((out.find("socketPublication=verified") != std::string::npos) == repaired);
            if (discovery != Discovery::complete) {
                CHECK(out.find("socketDiscovery=unsuccessful") != std::string::npos);
            } else if (!safe) {
                CHECK(out.find("socketPublication=unsuccessful") != std::string::npos);
            }
        }
        CHECK_FALSE(fs::exists(state / "recovery.json"));
        const auto calls = handle.calls();
        if (discovery == Discovery::complete) {
            CHECK(fs::is_symlink(published) == safe);
            if (safe) {
                CHECK(fs::read_symlink(published) == external.socket);
            }
            REQUIRE(handle.assert_consumed());
            CHECK(calls.size() == 2);
        } else {
            REQUIRE(stale.has_value());
            CHECK(fs::read_symlink(published) == stale->socket);
            const std::size_t expected_calls = discovery == Discovery::denied ? 0 : 1;
            CHECK(calls.size() == expected_calls);
            CHECK(handle.remaining() == 2 - expected_calls);
        }
        for (const auto& call : calls) {
            CHECK(call.program == (macos_host ? "/usr/sbin/lsof" : "/usr/bin/lsof"));
            CHECK(call.args == std::vector<std::string>{"-nP", "-p", std::to_string(pid), "-a", "-U", "-Fn"});
        }
    }
}

TEST_CASE("m03_confined_pid_bound_socket_publication_accepts_distinct_marker") {
    pid_bound_publication(PLATFORM_WORKER, false);
    pid_bound_publication(engine_worker(RUST_WORKER), true);
}

}  // namespace

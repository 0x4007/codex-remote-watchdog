#include "../platform/fixtures.hpp"
#include "../../src/broker/fixed_internal.hpp"
#include "watchdog/platform/digest.hpp"

namespace watchdog::platform::tests {
namespace {
namespace fx = core::fixed;
using namespace std::chrono_literals;
using E = core::RuntimeError;
using Phase = FixedFixturePhase;

struct Fixed {
    TempDir temp;
    fs::path home = temp.path / "home";
    core::NativeRelease release;
    WorkerGrant grant;
    fixed_detail::Executor executor;

    explicit Fixed(core::HelperInvocation inv,
                   core::ExecutionTarget target = fixture_target())
        : release(fixture_release(temp.path / "watchdog-release", target)),
          grant(grant_for_fixture(home, target, PlatformRole::helper, inv, {home}, {home})),
          executor{grant, release} {
        fs::create_directories(home);
    }
};

TEST_CASE("fixed_argv_is_constructed_from_closed_values_only") {
    Fixed f(verb(core::Verb::cycle));
    auto listener = f.executor.fixed_spec(fx::GatewayListenerRead{});
    REQUIRE(listener);
    CHECK(listener->args == std::vector<std::string>{"-nP", "-iTCP:7999", "-sTCP:LISTEN"});
    for (const auto& arg : listener->args) CHECK(arg.find("sh") == std::string::npos);
    auto launcher = f.executor.fixed_spec(fx::DaemonLauncher{core::DaemonLauncherAction::restart});
    REQUIRE(launcher);
    for (const auto& arg : launcher->args) CHECK(arg.find(' ') == std::string::npos);
    const auto socket = core::VerifiedSocketPath::make("/tmp/codex-daemon-1234/0123456789abcdef");
    auto publish = f.executor.fixed_spec(fx::PublishBoundSocket{1234, *socket});
    REQUIRE_FALSE(publish);
    CHECK(publish.error() == E::invalid_request);
    auto spec = f.executor.fixed_spec(fx::BoundSocketRead{4321});
    REQUIRE(spec);
    CHECK(spec->program == fixed_detail::lsof);
    CHECK(spec->args == std::vector<std::string>{"-nP", "-p", "4321", "-a", "-U", "-Fn"});
    REQUIRE(spec->env);
    CHECK(spec->env->empty());
    CHECK_FALSE(spec->stdin_bytes);
    CHECK(spec->timeout == 15s);
    CHECK(spec->max_output_bytes == 1024 * 1024);
}

TEST_CASE("missing_executable_and_pid_records_fail_before_effects") {
    Fixed f(verb(core::Verb::update), core::ExecutionTarget::local_pi());
    CHECK(f.grant.target() == core::ExecutionTarget::local_pi());
    CHECK(f.grant.home() == f.home);
    CHECK(f.home != f.grant.target().home());
    CHECK_FALSE(f.executor.resolve_codex());
    auto update = f.executor.execute(fx::CodexUpdate{});
    REQUIRE_FALSE(update);
    CHECK(update.error() == E::denied);
    auto bound = f.executor.execute(fx::BoundSocketRead{431});
    REQUIRE_FALSE(bound);
    CHECK(bound.error() == E::invalid_request);
    auto publish = f.executor.execute(fx::PublishBoundSocket{
        431, *core::VerifiedSocketPath::make("/tmp/codex-daemon-431/0123456789abcdef")});
    REQUIRE_FALSE(publish);
    CHECK(publish.error() == E::invalid_request);
}

TEST_CASE("isolated_updater_fixture_uses_only_its_owned_executable_trap") {
    Fixed f(verb(core::Verb::update), core::ExecutionTarget::local_pi());
    const auto trap = f.home / ".local/bin/codex";
    write(trap, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$HOME/fixed-executable-trap\"\n", 0700);
    const auto program = f.executor.resolve_codex();
    REQUIRE(program);
    CHECK(*program == trap);
    const auto result = execute_fixed(f.grant, f.release, fx::CodexUpdate{});
    REQUIRE(result);
    CHECK(result->code == 0);
    CHECK(read(f.home / "fixed-executable-trap") == "update\n");
}

TEST_CASE("launcher_argv_is_registered_and_bounded") {
    Fixed f(verb(core::Verb::restart_daemon));
    auto start = f.executor.fixed_spec(fx::DaemonLauncher{core::DaemonLauncherAction::start});
    auto restart = f.executor.fixed_spec(fx::DaemonLauncher{core::DaemonLauncherAction::restart});
    REQUIRE(start);
    REQUIRE(restart);
#ifdef __APPLE__
    CHECK(start->args == std::vector<std::string>{"kickstart", "gui/501/com.openai.codex-remote-daemon"});
    CHECK(restart->args == std::vector<std::string>{"kickstart", "-k", "gui/501/com.openai.codex-remote-daemon"});
#else
    CHECK(start->args == std::vector<std::string>{"--user", "start", "codex-remote-daemon.service"});
    CHECK(restart->args == std::vector<std::string>{"--user", "restart", "codex-remote-daemon.service"});
#endif
    CHECK_FALSE(f.executor.fixed_spec(fx::DaemonLauncher{core::DaemonLauncherAction::stop}));
}

TEST_CASE("clear_requires_the_exact_unchanged_symlink_snapshot") {
    TempDir tmp;
    const auto path = tmp.path / "socket";
    fs::create_symlink("/tmp/codex-daemon-1/0123456789abcdef", path);
    const auto before = fixed_detail::destination_snapshot(path);
    REQUIRE(before);
    const auto cleared = fixed_detail::clear_link_if_unchanged(path, *before);
    REQUIRE(cleared);
    CHECK(*cleared);
    CHECK_FALSE(fs::is_symlink(path));
    fs::create_symlink("/tmp/codex-daemon-1/0123456789abcdef", path);
    const auto second = fixed_detail::destination_snapshot(path);
    REQUIRE(second);
    fs::remove(path);
    fs::create_symlink("/tmp/codex-daemon-1/fedcba9876543210", path);
    const auto refused = fixed_detail::clear_link_if_unchanged(path, *second);
    REQUIRE(refused);
    CHECK_FALSE(*refused);
    CHECK(fs::is_symlink(path));
}

TEST_CASE("regular_file_destination_is_never_cleared_or_replaced") {
    TempDir tmp;
    const auto path = tmp.path / "socket";
    write(path, "regular");
    CHECK_FALSE(fixed_detail::destination_snapshot(path));
    CHECK(read(path) == "regular");
}

TEST_CASE("replacement_refuses_a_concurrent_destination_change") {
    TempDir tmp;
    const auto path = tmp.path / "socket";
    fs::create_symlink("/tmp/codex-daemon-1/0123456789abcdef", path);
    auto before = fixed_detail::destination_snapshot(path);
    REQUIRE(before);
    fs::remove(path);
    fs::create_symlink("/tmp/codex-daemon-1/fedcba9876543210", path);
    auto replaced = fixed_detail::replace_link_if_unchanged(path, *before, "/tmp/codex-daemon-1/aaaaaaaaaaaaaaaa");
    REQUIRE(replaced);
    CHECK_FALSE(*replaced);
}

TEST_CASE("finite_plan_rejects_unsupported_phases_and_over_budget_outputs") {
    for (const auto& op : std::vector<core::FixedOperation>{
             fx::CodexUpdate{}, fx::NativeOwnerDaemonStop{id("primary")},
             fx::ExternalOnlyGatewayPoolRepair{id("pavlovcik"), 120'000}}) {
        CHECK_FALSE(FixedFixtureHandle::make({{op, Phase::main, process(0)}}));
    }
    CHECK_FALSE(FixedFixtureHandle::make({{fx::NativeRemoteStop{id("primary")}, Phase::gateway_bootout, process(0)}}));
    auto large = process(0);
    large.stderr_bytes.resize(1024 * 1024 + 1);
    CHECK_FALSE(FixedFixtureHandle::make({{fx::GatewayListenerRead{}, Phase::main, large}}));
    CHECK_FALSE(FixedFixtureHandle::make(std::vector<FixedFixtureStep>(
        65, {fx::GatewayListenerRead{}, Phase::main, process(0)})));
}

TEST_CASE("legacy_subprocess_entry_refuses_when_fixture_mode_is_active") {
    Fixed f(verb(core::Verb::recover));
    auto handle = FixedFixtureHandle::make({});
    REQUIRE(handle);
    f.executor.fixture = &*handle;
    auto child = f.executor.run({"/usr/bin/true", {}, 1s, std::nullopt, 1024, fixed_detail::Env{}});
    REQUIRE_FALSE(child);
    CHECK(child.error() == E::denied);
    auto result = f.executor.execute(fx::CodexUpdate{});
    REQUIRE_FALSE(result);
    CHECK(result.error() == E::denied);
}
}  // namespace
}  // namespace watchdog::platform::tests

#include "runtime_fixture.hpp"
#include "../../src/broker/fixed_internal.hpp"

#include <array>

namespace watchdog::platform::tests {
namespace {
namespace fixed = core::fixed;

struct FixedHome {
    TempDir tmp{"wd-fixed"};
    fs::path home = tmp.path / "home";
    fs::path codex = home / ".local/bin/codex";
    fs::path log = home / "fixed-calls.log";

    FixedHome() {
        write(codex, R"(#!/bin/sh
printf '%s|%s|%s\n' "$HOME" "$CODEX_HOME" "$*" >> "$HOME/fixed-calls.log"
exit 0
)", 0755);
    }
};

core::HelperInvocation refresh(std::string_view profile) {
    return *core::HelperInvocation::make(core::Verb::refresh_profile, id(profile));
}

TEST_CASE("refresh_owner_start_and_stop_use_only_the_selected_profile") {
    const FixedHome f;
    local_broker(local_grant(f.home, refresh("pavlovcik"), {f.home}), [](BrokerRuntime& runtime) {
        require_error(runtime.fixed_operation(fixed::NativeOwnerDaemonStart{id("pavlovcik")}), core::RuntimeError::denied);
        require_error(runtime.fixed_operation(fixed::NativeOwnerDaemonStop{id("pavlovcik")}), core::RuntimeError::denied);
    });
    CHECK_FALSE(fs::exists(f.log));
}

TEST_CASE("fixed owner specifications use the admitted primary alias") {
    const FixedHome f;
    const auto alias = f.home / ".codex-primary";
    write(alias / "auth.json", "{}");
    write(f.codex, R"(#!/bin/sh
printf '%s\n' "$HOME" "$CODEX_HOME" "$#" "$@" >> "$HOME/fixed-calls.log"
)", 0755);
    const auto target = fixture_target();
    const auto grant = admit_helper_for_fixture(f.home, target, refresh("primary").remote_args());
    REQUIRE(grant);
    const auto primary = id("primary");
    REQUIRE(grant->profile_config_home(primary) == alias);
    const auto release = fixture_release(f.tmp.path / "release", target);
    const std::array<core::FixedOperation, 2> operations{
        fixed::NativeOwnerDaemonStart{primary}, fixed::NativeOwnerDaemonStop{primary}};

    local_broker(*grant, [&](BrokerRuntime& runtime) {
        for (const auto& operation : operations) {
            require_error(runtime.fixed_operation(operation), core::RuntimeError::denied);
        }
    });
    REQUIRE_FALSE(fs::exists(f.log));

    // Drive the retained owner effect directly against the fixture executable.
    const fixed_detail::Executor executor{*grant, release};
    for (const auto& operation : operations) {
        const auto spec = executor.fixed_spec(operation);
        REQUIRE(spec);
        REQUIRE(spec->program == f.codex);
        const auto result = executor.run(*spec);
        REQUIRE(result);
        CHECK(result->code == 0);
    }
    const auto prefix = f.home.string() + "\n" + alias.string() + "\n3\napp-server\ndaemon\n";
    CHECK(read(f.log) == prefix + "start\n" + prefix + "stop\n");
}

TEST_CASE("restart_family_has_remote_stop_not_transient_owner_stop") {
    const FixedHome f;
    const fixed::NativeRemoteStop stop{id("primary")};
    local_broker(local_grant(f.home, verb(core::Verb::restart_daemon), {f.home}), [&](BrokerRuntime& runtime) {
        const auto result = runtime.fixed_operation(stop);
        REQUIRE(result);
        CHECK(result->code == 0);
    });
    CHECK(read(f.log) == f.home.string() + "|" + (f.home / ".codex").string() + "|remote-control stop --json\n");
    local_broker(local_grant(f.home, refresh("primary"), {f.home}), [&](BrokerRuntime& runtime) {
        require_error(runtime.fixed_operation(stop), core::RuntimeError::denied);
    });
}

TEST_CASE("update_runs_only_the_fixed_cli_update_effect") {
    const FixedHome f;
    write(f.codex, R"(#!/bin/sh
printf '%s|%s|%s|%s\n' "$HOME" "$CODEX_HOME" "$PATH" "$*" >> "$HOME/fixed-calls.log"
test -n "$PATH"
)", 0755);
    local_broker(local_grant(f.home, verb(core::Verb::update), {f.home}), [](BrokerRuntime& runtime) {
        const auto result = runtime.fixed_operation(fixed::CodexUpdate{});
        REQUIRE(result);
        CHECK(result->code == 0);
    });
    CHECK(read(f.log) == f.home.string() + "|" + (f.home / ".codex").string() + "|" +
          (f.home / ".local/bin").string() + ":/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin|update\n");
}

TEST_CASE("wrong_profile_is_denied_before_any_fake_codex_launch") {
    const FixedHome f;
    local_broker(local_grant(f.home, refresh("pavlovcik"), {f.home}), [](BrokerRuntime& runtime) {
        require_error(runtime.fixed_operation(fixed::NativeOwnerDaemonStart{id("primary")}), core::RuntimeError::denied);
    });
    CHECK_FALSE(fs::exists(f.log));
}
}  // namespace
}  // namespace watchdog::platform::tests

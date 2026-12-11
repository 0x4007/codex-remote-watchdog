#include <doctest.h>

#include "watchdog/io/ssh.hpp"

#include <algorithm>

namespace {

using watchdog::core::HelperInvocation;
using watchdog::core::HostId;
using watchdog::core::ProfileId;
using watchdog::core::ReleasePin;
using watchdog::core::Verb;
using watchdog::io::SshError;
using watchdog::io::ssh_argv;
using watchdog::io::vps_wrapped;
using watchdog::io::vps_wrapper_write_paths;

const std::vector<std::string> common_argv{
    "/usr/bin/ssh",
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=8",
    "-o", "ServerAliveInterval=5",
    "-o", "ServerAliveCountMax=1",
    "-o", "ConnectionAttempts=1",
};
const std::vector<std::string> wrapper_argv{
    "systemd-run", "--user", "--wait", "--pipe", "--collect",
    "--property=PrivateUsers=yes", "--property=ProtectSystem=strict",
    "--property=ProtectHome=read-only",
};

ReleasePin pin(HostId host) {
    return ReleasePin::make(std::string(40, 'a'), std::string(64, 'b'), native_target(host)).value();
}

struct Case {
    std::vector<std::string> helper_argv;
    bool wrapped;
    std::vector<std::string> write_paths{};
};

}  // namespace

TEST_CASE("all_helper_invocations_freeze_typed_ssh_argv") {
    const std::string socket = "/home/codex/.codex/app-server-control/app-server-control.sock";
    const std::array cases{
        Case{{"inspect"}, true},
        Case{{"probe"}, true, {socket}},
        Case{{"cycle"}, true, {socket}},
        Case{{"validate", "primary"}, true},
        Case{{"validate-all"}, true},
        Case{{"refresh-profile", "pavlovcik"}, false},
        Case{{"adopt"}, false},
        Case{{"export", "primary"}, true},
        Case{{"import", "primary", std::string(64, 'e'), std::string(16, 'f')}, false},
        Case{{"recover"}, false},
        Case{{"restart-daemon"}, false},
        Case{{"logs", "40"}, true},
        Case{{"update"}, false},
        Case{{"config-ensure"}, false},
        Case{{"gateway-reload"}, false},
        Case{{"gateway-pool"}, false},
        Case{{"gateway-pool-repair"}, true,
             {"/home/codex/repos/ubiquity/ai.ubq.fi/.data", "/home/codex/.codex",
              "/home/codex/.codex-pavlovcik", "/home/codex/.local/state/codex-remote-watchdog"}},
        Case{{"gateway-ensure"}, false},
        Case{{"gateway-restart"}, false},
    };
    CHECK_EQ(cases.size(), watchdog::core::ALL_VERBS.size());
    const auto release = pin(HostId::vps);
    const auto helper = "/home/codex/.local/lib/codex-remote-watchdog/releases/" +
                        release.git_sha() + "/linux-arm64/run-helper";
    for (const auto& test : cases) {
        CAPTURE(test.helper_argv.front());
        const auto invocation = HelperInvocation::parse(test.helper_argv);
        REQUIRE(invocation.has_value());
        const auto argv = ssh_argv(HostId::vps, release, *invocation);
        REQUIRE(argv.has_value());
        REQUIRE_GT(argv->size(), 11);
        CHECK_EQ((*argv)[0], "/usr/bin/ssh");
        CHECK_EQ((*argv)[11], "codex@ssh.vps.pavlovcik.com");
        CHECK_EQ(vps_wrapped(invocation->verb()), test.wrapped);
        CHECK_EQ(vps_wrapper_write_paths("/home/codex", invocation->verb()), test.write_paths);
        auto expected = common_argv;
        expected.emplace_back("codex@ssh.vps.pavlovcik.com");
        if (test.wrapped) {
            expected.insert(expected.end(), wrapper_argv.begin(), wrapper_argv.end());
            for (const auto& path : test.write_paths) {
                expected.push_back("--property=ReadWritePaths=-" + path);
            }
            expected.emplace_back("--setenv=HOME=/home/codex");
            expected.emplace_back("--");
            CHECK_EQ(expected.size(), 22 + test.write_paths.size());
        } else {
            CHECK_EQ(expected.size(), 12);
        }
        expected.push_back(helper);
        expected.insert(expected.end(), test.helper_argv.begin(), test.helper_argv.end());
        CHECK_EQ(*argv, expected);
        for (const auto& arg : *argv) {
            CHECK_EQ(arg.find_first_of(";$ "), std::string::npos);
            CHECK_NE(arg, "sh");
        }

        const auto mac = ssh_argv(HostId::mac, pin(HostId::mac), *invocation);
        REQUIRE(mac.has_value());
        auto mac_expected = common_argv;
        mac_expected.emplace_back("nv@m1.local");
        mac_expected.push_back("/Users/nv/.local/lib/codex-remote-watchdog/releases/" +
                               release.git_sha() + "/macos-arm64/run-helper");
        mac_expected.insert(mac_expected.end(), test.helper_argv.begin(), test.helper_argv.end());
        CHECK_EQ(*mac, mac_expected);
    }
}

TEST_CASE("m04_missing_destination_sentinel_is_only_an_import_expected_hash") {
    const auto pavlovcik = ProfileId::parse("pavlovcik");
    REQUIRE(pavlovcik.has_value());
    for (const auto host : {HostId::vps, HostId::mac}) {
        const auto invocation = HelperInvocation::make_import(*pavlovcik, std::nullopt, std::string(16, 'c'));
        REQUIRE(invocation.has_value());
        const auto argv = ssh_argv(host, pin(host), *invocation);
        REQUIRE(argv.has_value());
        REQUIRE_GE(argv->size(), 4);
        const std::vector<std::string> suffix(argv->end() - 4, argv->end());
        const std::vector<std::string> expected{"import", "pavlovcik", "-", std::string(16, 'c')};
        CHECK_EQ(suffix, expected);
        for (const auto malformed : {"-", "--option", "-n", "hash;exit"}) {
            CHECK_FALSE(HelperInvocation::make_import(*pavlovcik, std::string(malformed), std::string(16, 'c')));
        }
        CHECK_FALSE(HelperInvocation::make_import(*pavlovcik, std::nullopt, "--option"));
    }
}

TEST_CASE("ssh_refuses_mixed_release_targets_and_accepts_dynamic_profile_ids") {
    const auto profile = ProfileId::parse("team.new-1");
    REQUIRE(profile.has_value());
    const auto invocation = HelperInvocation::make(Verb::validate, *profile);
    REQUIRE(invocation.has_value());
    const auto mixed = ssh_argv(HostId::vps, pin(HostId::mac), *invocation);
    REQUIRE_FALSE(mixed.has_value());
    CHECK_EQ(mixed.error(), SshError::mixed_release_target);
    const auto valid = ssh_argv(HostId::vps, pin(HostId::vps), *invocation);
    REQUIRE(valid.has_value());
    CHECK_EQ(valid->back(), "team.new-1");
}

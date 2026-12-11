#include <doctest.h>

#include "support_test.hpp"
#include "watchdog/gateway/listener.hpp"
#include "watchdog/helper/support.hpp"

#include <algorithm>
#include <array>

using namespace watchdog;
using namespace watchdog::core;
using namespace watchdog::helper;
using namespace watchdog::helper::test;
namespace fs = std::filesystem;

namespace {

constexpr std::string_view BEFORE_REFRESH =
    R"({"tokens":{"refresh_token":"fixture-before","account_id":"fixture-account"}})";
constexpr std::string_view AFTER_REFRESH =
    R"({"tokens":{"refresh_token":"fixture-after","account_id":"fixture-account"}})";

class RecoveryRuntime final : public FixtureRuntime {
public:
    RecoveryRuntime(fs::path home, bool is_present, std::string relay_status)
        : present(is_present), relay(std::move(relay_status)), home_(std::move(home)) {}

    Result<bool, RuntimeError> present;
    std::string relay;
    Json threads = parse(R"({"data":[],"nextCursor":null})");
    std::vector<FixedOperation> calls;
    std::optional<ProcessOutput> bound;
    bool rpc_denied = false;
    bool enable_connects = true;
    std::optional<Json> attempt_before_enable;

    Result<bool, RuntimeError> socket_state(const ProfileId&) override { return present; }

    Result<ProcessOutput, RuntimeError> fixed_operation(const FixedOperation& operation) override {
        calls.push_back(operation);
        if (std::holds_alternative<fixed::BoundSocketRead>(operation) && bound) {
            return std::move(*std::exchange(bound, std::nullopt));
        }
        if (std::holds_alternative<fixed::NativeRemoteEnable>(operation)) {
            attempt_before_enable = read_state_json(state_root(home_) / "recovery.json");
            if (enable_connects) {
                relay = "connected";
            }
            return output(0);
        }
        if (std::holds_alternative<fixed::ClearStalePrimarySocket>(operation)) {
            return output(0);
        }
        return RuntimeError::denied;
    }

    Result<std::unique_ptr<RpcPort>, RuntimeError> rpc(const ProfileId&) override {
        if (rpc_denied) {
            return RuntimeError::protocol;
        }
        auto pair = rpc_pair([home = home_ / ".codex", status = relay, rows = threads](Peer& peer) {
            while (const auto request = peer.next_request()) {
                if (!request->get("id")) {
                    continue;
                }
                const auto& method = field(*request, "method");
                if (method == Json("initialize")) {
                    peer.respond(*request, JsonObject{{"codexHome", home.string()}});
                } else if (method == Json("remoteControl/status/read")) {
                    peer.respond(*request, JsonObject{{"status", status}});
                } else if (method == Json("thread/list")) {
                    peer.respond(*request, rows);
                } else if (method == Json("account/read")) {
                    if (field(field(*request, "params"), "refreshToken") == Json(true)) {
                        write_fixture(home / "auth.json", AFTER_REFRESH);
                    }
                    peer.respond(*request, parse(R"({"accountId":"fixture-account"})"));
                } else {
                    expect(false, "unexpected fixture RPC method");
                }
            }
        });
        servers_.push_back(std::move(pair.server));
        return open_rpc(std::move(pair.client));
    }

    void settle() {
        for (auto& server : servers_) {
            server.get();
        }
        servers_.clear();
    }

private:
    fs::path home_;
    std::vector<std::future<void>> servers_;
};

HelperEnvelope run(const fs::path& home, const HelperInvocation& invocation, RecoveryRuntime& runtime) {
    const auto scope = HelperScope::fixture(ExecutionTarget::local_pi(), home, invocation,
                                            verb_needs(invocation.verb()));
    const auto result = run_scope(scope, HelperRequest::make(invocation).value(), runtime, FixtureClock());
    REQUIRE(result);
    return *result;
}

}  // namespace

TEST_CASE("m03_marker_is_not_daemon_pid") {
    CHECK(gateway::bound_socket_for_pid("p431\nn/tmp/codex-daemon-501/0123456789abcdef\n", 431) ==
          "/tmp/codex-daemon-501/0123456789abcdef");
}

TEST_CASE("m03_disabled_relay_requires_guarded_enable_and_connected_readback") {
    const auto invocation = HelperInvocation::make(Verb::recover).value();
    for (const auto& [relay, connects] : std::array{
        std::pair{"disabled", true}, std::pair{"disabled", false},
        std::pair{"errored", true}, std::pair{"errored", false},
    }) {
        const TempHome home("m3");
        fs::create_directory(home.path() / ".codex");
        RecoveryRuntime runtime(home.path(), true, relay);
        runtime.enable_connects = connects;
        const auto result = run(home.path(), invocation, runtime);
        CHECK(std::ranges::count_if(runtime.calls, [](const FixedOperation& x) {
            return std::holds_alternative<fixed::NativeRemoteEnable>(x);
        }) == 1);
        CHECK(result.ok == connects);
        REQUIRE(runtime.attempt_before_enable);
        CHECK(field(*runtime.attempt_before_enable, "lastRecoveryMs") == Json(FixtureClock().wall_ms()));
        const auto path = state_root(home.path()) / "recovery.json";
        CHECK(fs::status(path).permissions() == (fs::perms::owner_read | fs::perms::owner_write));
        CHECK(fs::status(path.parent_path()).permissions() == fs::perms::owner_all);
        runtime.settle();
    }
}

TEST_CASE("m03_unknown_relay_never_mutates") {
    const auto invocation = HelperInvocation::make(Verb::recover).value();
    for (const auto* relay : {"unknown", "connecting", ""}) {
        const TempHome home("m3");
        fs::create_directory(home.path() / ".codex");
        RecoveryRuntime runtime(home.path(), true, relay);
        const auto result = run(home.path(), invocation, runtime);
        CHECK(result.ok == false);
        CHECK(runtime.calls.empty());
        runtime.settle();
    }
}

TEST_CASE("m03_incomplete_or_unknown_thread_rows_never_enable_recovery") {
    const auto invocation = HelperInvocation::make(Verb::recover).value();
    for (const auto* rows : {
        R"({"data":[{"status":{"type":"idle"}}],"nextCursor":"later-active-page"})",
        R"({"data":[{"status":{"type":"unrecognized"}}]})",
        R"({"data":[{}]})",
        R"({"data":null})",
        R"({"data":[{"status":{"type":"active"}}]})",
    }) {
        const TempHome home("m3");
        fs::create_directory(home.path() / ".codex");
        RecoveryRuntime runtime(home.path(), true, "errored");
        runtime.threads = parse(rows);
        const auto result = run(home.path(), invocation, runtime);
        CHECK(result.ok == false);
        CHECK(runtime.calls.empty());
        runtime.settle();
    }
}

TEST_CASE("m03_dormant_refresh_defers_before_launch_and_serving_refresh_still_rotates") {
    const auto invocation = HelperInvocation::make(Verb::refresh_profile, primary_profile()).value();
    for (const Result<bool, RuntimeError>& present : {Result<bool, RuntimeError>(false),
             Result<bool, RuntimeError>(RuntimeError::denied), Result<bool, RuntimeError>(RuntimeError::protocol)}) {
        const TempHome home("m3");
        const auto auth = home.path() / ".codex/auth.json";
        write_fixture(auth, BEFORE_REFRESH);
        RecoveryRuntime runtime(home.path(), false, "connected");
        runtime.present = present;
        const auto result = run(home.path(), invocation, runtime);
        CHECK(result.ok == false);
        CHECK(runtime.calls.empty());
        CHECK((read_fixture(auth) == BEFORE_REFRESH));
        runtime.settle();
    }
    const TempHome home("m3");
    write_fixture(home.path() / ".codex/auth.json", BEFORE_REFRESH);
    RecoveryRuntime runtime(home.path(), true, "connected");
    const auto result = run(home.path(), invocation, runtime);
    CHECK(result.ok == true);
    CHECK(field(result.fields, "result") == Json("rotated"));
    CHECK(runtime.calls.empty());
    runtime.settle();
}

TEST_CASE("m03_uncertain_discovery_preserves_published_socket") {
    const auto invocation = HelperInvocation::make(Verb::recover).value();
    for (int mode = 0; mode < 4; ++mode) {
        const TempHome home("m3");
        const auto link = published_socket(home.path());
        fs::create_directories(link.parent_path());
        fs::create_symlink("/tmp/codex-daemon-501/0123456789abcdef", link);
        write_fixture(home.path() / ".codex/app-server-daemon/app-server.pid", R"({"pid":431})");
        RecoveryRuntime runtime(home.path(), true, "connected");
        runtime.rpc_denied = true;
        auto read = output(0);
        switch (mode) {
        case 0: read.timed_out = true; break;
        case 1: read.stdout_truncated = true; break;
        case 2: read.code = 1; break;
        default: read.stdout_bytes = bytes("ambiguous"); break;
        }
        runtime.bound = std::move(read);
        const auto result = run(home.path(), invocation, runtime);
        CHECK(result.ok == false);
        CHECK_FALSE(std::ranges::any_of(runtime.calls, [](const FixedOperation& x) {
            return std::holds_alternative<fixed::ClearStalePrimarySocket>(x);
        }));
        CHECK(fs::is_symlink(link));
        runtime.settle();
    }
}

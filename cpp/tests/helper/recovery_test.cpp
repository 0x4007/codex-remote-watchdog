#include <doctest.h>

#include "support_test.hpp"

#include <algorithm>
#include <atomic>
#include <bit>
#include <iomanip>
#include <sstream>

using namespace watchdog;
using namespace watchdog::core;
using namespace watchdog::helper;
using namespace watchdog::helper::test;
namespace fs = std::filesystem;

namespace {

class SyntheticSocket {
public:
    SyntheticSocket() {
        bool created = false;
        while (!created && pid_ < 99'999) {
            pid_ = next_pid_.fetch_add(1);
            directory_ = fs::path("/tmp") / ("codex-daemon-" + std::to_string(pid_));
            created = fs::create_directory(directory_);
        }
        expect(created, "create synthetic daemon directory");
        const auto nanos = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        const auto nonce = static_cast<std::uint64_t>(nanos);
        std::ostringstream name;
        name << std::hex << std::setfill('0') << std::setw(16) << nonce
             << std::setw(16) << std::rotl(nonce, 17);
        path_ = directory_ / name.str();
    }

    ~SyntheticSocket() {
        std::error_code error;
        fs::remove(path_, error);
        fs::remove(directory_, error);
    }

    SyntheticSocket(const SyntheticSocket&) = delete;
    SyntheticSocket& operator=(const SyntheticSocket&) = delete;
    [[nodiscard]] std::uint32_t pid() const { return pid_; }
    [[nodiscard]] const fs::path& path() const { return path_; }

private:
    static inline std::atomic<std::uint32_t> next_pid_{60'001};
    std::uint32_t pid_ = 0;
    fs::path directory_;
    fs::path path_;
};

void rpc_server(Peer& peer) {
    peer.respond(peer.expect_method("initialize"), parse(R"({"codexHome":"/fixture/helper-home"})"));
    static_cast<void>(peer.expect_method("initialized"));
    peer.respond(peer.expect_method("remoteControl/status/read"), parse(R"({"status":"connected"})"));
    peer.expect_close();
}

class RecordingRuntime final : public FixtureRuntime {
public:
    std::vector<FixedOperation> calls;
    Result<ProcessOutput, RuntimeError> bound = RuntimeError::denied;
    Result<ProcessOutput, RuntimeError> publish = RuntimeError::denied;
    Result<ProcessOutput, RuntimeError> clear = RuntimeError::denied;
    io::UniqueFd rpc_client;
    std::size_t rpc_calls = 0;
    bool socket_present = false;
    std::optional<RuntimeError> socket_error;

    static RecordingRuntime success(const SyntheticSocket& socket, io::UniqueFd client = io::UniqueFd{}) {
        RecordingRuntime runtime;
        runtime.bound = output(0, "p" + std::to_string(socket.pid()) + "\nf3\nn" +
                                   socket.path().string() + " type=STREAM\n");
        runtime.publish = output(0);
        runtime.rpc_client = std::move(client);
        return runtime;
    }

    Result<std::unique_ptr<RpcPort>, RuntimeError> rpc(const ProfileId&) override {
        ++rpc_calls;
        return open_rpc(std::move(rpc_client));
    }

    Result<bool, RuntimeError> socket_state(const ProfileId&) override {
        if (socket_error) {
            return *socket_error;
        }
        return socket_present;
    }

    Result<ProcessOutput, RuntimeError> fixed_operation(const FixedOperation& operation) override {
        calls.push_back(operation);
        if (std::holds_alternative<fixed::BoundSocketRead>(operation)) {
            return std::exchange(bound, RuntimeError::denied);
        }
        if (std::holds_alternative<fixed::PublishBoundSocket>(operation)) {
            return std::exchange(publish, RuntimeError::denied);
        }
        if (std::holds_alternative<fixed::ClearStalePrimarySocket>(operation)) {
            return std::exchange(clear, RuntimeError::denied);
        }
        return RuntimeError::denied;
    }
};

void write_pid(const fs::path& home, std::uint32_t pid) {
    write_fixture(home / ".codex/app-server-daemon/app-server.pid",
                  serialize_json(JsonObject{{"pid", pid}}));
}

HelperEnvelope run_recover(const fs::path& home, RecordingRuntime& runtime) {
    const auto invocation = HelperInvocation::make(Verb::recover).value();
    const auto scope = HelperScope::fixture(ExecutionTarget::local_pi(), home, invocation, verb_needs(Verb::recover));
    const auto result = run_scope(scope, HelperRequest::make(invocation).value(), runtime, FixtureClock());
    REQUIRE(result);
    return *result;
}

}  // namespace

TEST_CASE("real_recover_orchestrates_bound_read_publication_and_rpc_verification") {
    const TempHome fixture("wd-helper-recover-");
    const auto home = fixture.path() / "home";
    fs::create_directories(home);
    const SyntheticSocket socket;
    write_pid(home, socket.pid());
    auto pair = rpc_pair(rpc_server);
    auto runtime = RecordingRuntime::success(socket, std::move(pair.client));
    const auto result = run_recover(home, runtime);
    CHECK(result.op == "recover");
    CHECK(result.ok == true);
    CHECK(field(result.fields, "repairedTo") == Json(socket.path().string()));
    CHECK(field(result.fields, "pid") == Json(socket.pid()));
    REQUIRE(runtime.calls.size() == 2);
    const auto* read = std::get_if<fixed::BoundSocketRead>(&runtime.calls[0]);
    REQUIRE(read);
    CHECK(read->daemon_pid == socket.pid());
    const auto* publish = std::get_if<fixed::PublishBoundSocket>(&runtime.calls[1]);
    REQUIRE(publish);
    CHECK(publish->daemon_pid == socket.pid());
    CHECK(publish->socket.as_path() == socket.path());
    CHECK(runtime.rpc_calls == 1);
    pair.server.get();
}

TEST_CASE("healthy_published_socket_is_a_no_op_with_no_fixed_mutation") {
    const TempHome fixture("wd-helper-healthy-");
    const auto home = fixture.path() / "home";
    const auto listener = bind_socket(published_socket(home));
    auto pair = rpc_pair(rpc_server);
    RecordingRuntime runtime;
    runtime.rpc_client = std::move(pair.client);
    runtime.socket_present = true;
    const auto result = run_recover(home, runtime);
    CHECK(result.ok == true);
    CHECK(field(result.fields, "socketRepair") == Json("published socket answers"));
    CHECK(runtime.calls.empty());
    CHECK(runtime.rpc_calls == 1);
    pair.server.get();
}

TEST_CASE("mismatched_pid_or_ambiguous_machine_output_never_publishes") {
    for (const auto* machine : {
        "p432\nn/tmp/codex-daemon-432/0123456789abcdef\n",
        "p431\nn/tmp/codex-daemon-431/0123456789abcdef\nn/tmp/codex-daemon-431/fedcba9876543210\n",
        "not valid machine output",
    }) {
        const TempHome fixture("wd-helper-bad-read-");
        const auto home = fixture.path() / "home";
        write_pid(home, 431);
        RecordingRuntime runtime;
        runtime.bound = output(0, machine);
        const auto result = run_recover(home, runtime);
        CHECK(result.ok == false);
        CHECK(result.detail == "bound socket repair unsuccessful");
        REQUIRE(runtime.calls.size() == 1);
        const auto* read = std::get_if<fixed::BoundSocketRead>(&runtime.calls[0]);
        REQUIRE(read);
        CHECK(read->daemon_pid == 431);
    }
}

TEST_CASE("failed_read_or_publication_returns_unsuccessful_without_guessing") {
    const TempHome fixture("wd-helper-publish-fail-");
    const auto home = fixture.path() / "home";
    const SyntheticSocket socket;
    write_pid(home, socket.pid());
    auto runtime = RecordingRuntime::success(socket);
    runtime.publish = RuntimeError::denied;
    const auto failed = run_recover(home, runtime);
    CHECK(failed.ok == false);
    CHECK(field(failed.fields, "socketRepair").as_string());
    CHECK(runtime.calls.size() == 2);
    CHECK(runtime.rpc_calls == 0);

    RecordingRuntime denied;
    const auto rejected = run_recover(home, denied);
    CHECK(rejected.ok == false);
    REQUIRE(denied.calls.size() == 1);
    CHECK(std::holds_alternative<fixed::BoundSocketRead>(denied.calls[0]));
}

TEST_CASE("stale_published_symlink_is_cleared_through_the_fixed_effect") {
    const TempHome fixture("wd-helper-clear-");
    const auto home = fixture.path() / "home";
    const auto published = published_socket(home);
    fs::create_directories(published.parent_path());
    fs::create_symlink("/tmp/codex-daemon-999/0123456789abcdef", published);
    RecordingRuntime runtime;
    runtime.clear = output(0);
    const auto result = run_recover(home, runtime);
    CHECK(field(result.fields, "socketRepair") == Json("stale published control socket removed"));
    CHECK(std::ranges::any_of(runtime.calls, [](const FixedOperation& call) {
        return std::holds_alternative<fixed::ClearStalePrimarySocket>(call);
    }));
}

TEST_CASE("regular_file_destination_is_refused_before_publication") {
    const TempHome fixture("wd-helper-regular-");
    const auto home = fixture.path() / "home";
    write_fixture(published_socket(home), "not a socket");
    const SyntheticSocket socket;
    write_pid(home, socket.pid());
    auto runtime = RecordingRuntime::success(socket);
    const auto result = run_recover(home, runtime);
    CHECK(result.ok == false);
    CHECK(field(result.fields, "socketRepair") == Json("published control socket is a regular file"));
    REQUIRE(runtime.calls.size() == 1);
    CHECK(std::holds_alternative<fixed::BoundSocketRead>(runtime.calls[0]));
}

TEST_CASE("unknown_socket_metadata_never_authorizes_recovery_or_release") {
    const TempHome fixture("wd-helper-unknown-");
    const auto home = fixture.path() / "home";
    write_pid(home, 431);
    RecordingRuntime runtime;
    runtime.socket_error = RuntimeError::protocol;
    runtime.bound = output(0, "p431\nn/tmp/codex-daemon-431/0123456789abcdef\n");
    runtime.publish = output(0);
    runtime.clear = output(0);
    const auto result = run_recover(home, runtime);
    CHECK(result.ok == false);
    CHECK(result.detail == "idle gate indeterminate");
    CHECK(field(result.fields, "socketRepair") == Json("control socket state unknown"));
    CHECK(runtime.calls.empty());
    CHECK(runtime.rpc_calls == 0);
}

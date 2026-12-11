#include "platform_fixture.hpp"

#include "watchdog/io/process.hpp"
#include "watchdog/platform/broker.hpp"
#include "watchdog/platform/confinement.hpp"
#include "watchdog/platform/launch.hpp"
#include "watchdog/platform/transport.hpp"
#include "watchdog/state/state.hpp"

#include <doctest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <future>
#include <iterator>
#include <sstream>
#include <sys/stat.h>
#include <thread>

namespace watchdog::platform {

struct LaunchTestAccess {
    static const core::ProcessSpec& spec(const WorkerLaunch& launch) { return launch.spec_; }
    static void deadline(WorkerLaunch& launch, std::chrono::milliseconds timeout) {
        launch.spec_.timeout = timeout;
    }
};

namespace {

namespace fs = std::filesystem;
using core::ExecutionTarget;
using core::HelperInvocation;
using core::HostId;
using core::NativeTarget;
using core::RuntimeError;
using core::Verb;
using namespace std::chrono_literals;

const fs::path canary(WATCHDOG_PLATFORM_CANARY);
const fs::path helper(WATCHDOG_PLATFORM_HELPER);
const fs::path policies(WATCHDOG_MACOS_POLICY_ROOT);

#ifdef __APPLE__
constexpr auto fixture_target = ExecutionTarget::remote(HostId::mac);
constexpr auto controller_target = fixture_target;
constexpr bool seccomp = false;
#else
constexpr auto fixture_target = ExecutionTarget::remote(HostId::vps);
constexpr auto controller_target = ExecutionTarget::local_pi();
constexpr bool seccomp = true;
#endif

std::string text(const std::vector<std::uint8_t>& bytes) {
    return {bytes.begin(), bytes.end()};
}

core::NativeRelease release_fixture(const fs::path& root) {
    auto pin = core::ReleasePin::make(std::string(40, 'a'), std::string(64, 'b'),
                                      fixture_target.native_target()).value();
    return {std::move(pin), root, root / core::CONTROLLER_PROGRAM, root / core::HELPER_PROGRAM};
}

class OfflineTransport final : public TransportPort {
public:
    explicit OfflineTransport(bool large_reply) : large_reply_(large_reply) {}

    core::Result<core::HttpReply, RuntimeError> send(const core::NetworkRequest& request) const override {
        const auto* read = std::get_if<core::network::GatewayRead>(&request);
        if (large_reply_ && read && read->kind == core::GatewayReadKind::auth_status) {
            return core::HttpReply{200, std::vector<std::uint8_t>(256 * 1024, 'A'), {}, false};
        }
        return RuntimeError::denied;
    }

    core::Result<core::HttpReply, RuntimeError> usage_with_account(
        std::string_view, std::optional<std::string_view>) const override {
        return RuntimeError::denied;
    }

    void set_gateway_admin_token(std::optional<std::string>) override {}

private:
    bool large_reply_;
};

struct Fixture {
    explicit Fixture(const std::string& prefix)
        : directory(prefix), home(directory.path() / "home"), profile(home / ".codex"),
          release(directory.path() / "release") {
        fs::create_directories(profile);
        fs::create_directories(release);
    }

    [[nodiscard]] const fs::path& policy_root() const {
#ifdef __APPLE__
        return policies;
#else
        return release;
#endif
    }

    test::TempDirectory directory;
    fs::path home;
    fs::path profile;
    fs::path release;
};

WorkerGrant helper_grant(const Fixture& fixture, Verb verb) {
    const auto invocation = HelperInvocation::make(verb).value();
    return PlatformTestAccess::grant(fixture.home, fixture_target, PlatformRole::helper, invocation,
                                     {fixture.home}, {});
}

#ifndef NDEBUG
Supervisor supervisor_for(const Fixture& fixture, const WorkerGrant& grant, bool large_reply = false) {
    return Supervisor::fixture(grant, release_fixture(fixture.release),
                               std::make_unique<OfflineTransport>(large_reply));
}
#endif

TEST_CASE("prepared_worker_carries_a_random_nonce_only_in_private_launch_env") {
#ifdef __APPLE__
    const Fixture fixture("wd-launch-");
    const auto worker = fixture.directory.path() / "run-helper";
    test::write(worker, "worker");
    const auto grant = PlatformTestAccess::grant(fixture.home, fixture_target, PlatformRole::helper,
        HelperInvocation::make(Verb::inspect).value(), {fixture.profile}, {});
    const std::array args{std::string("inspect")};
    const auto launch = prepare(grant, worker, fixture.release, policies, args);
    REQUIRE(launch);
    const auto& spec = LaunchTestAccess::spec(*launch);
    REQUIRE(spec.env);
    const auto& nonce = spec.env->at(std::string(WORKER_NONCE_ENV));
    const bool valid = nonce.size() == 64 && std::ranges::all_of(nonce, [](char digit) {
        return (digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f');
    });
    CHECK(valid);
    CHECK(core::debug_string(spec).find(nonce) == std::string::npos);
    CHECK(std::ranges::find(spec.args, nonce) == spec.args.end());
#endif
}

TEST_CASE("worker_launch_requires_a_worker_grant_and_matching_platform") {
    // Rust's controller fixture rejects /bin/true before it can launch. Use a
    // guaranteed missing final component, plus independent role and target controls.
    const Fixture fixture("wd-launch-invalid-");
    const auto controller = PlatformTestAccess::grant(fixture.home, fixture_target,
        PlatformRole::controller, std::nullopt, {}, {});
    CHECK_FALSE(prepare(controller, fixture.directory.path() / "missing", fixture.release,
                        fixture.policy_root(), {}));
    const auto worker_role = worker_grant(fixture_target, PlatformRole::worker,
                                         HelperInvocation::make(Verb::inspect).value()).value();
    const auto bad_role = prepare(worker_role, "/bin/true", "/tmp", "/tmp", {});
    REQUIRE_FALSE(bad_role);
    CHECK(bad_role.error().kind == PlatformErrorKind::invalid_entrypoint);
    const auto other = ExecutionTarget::remote(seccomp ? HostId::mac : HostId::vps);
    const auto bad_target_grant = worker_grant(other, PlatformRole::helper,
                                               HelperInvocation::make(Verb::inspect).value()).value();
    const auto bad_target = prepare(bad_target_grant, "/bin/true", "/tmp", "/tmp", {});
    REQUIRE_FALSE(bad_target);
    CHECK(bad_target.error().kind == PlatformErrorKind::mixed_release_target);
}

TEST_CASE("broker_dispatch_requires_the_explicit_fixture_argument_and_marker") {
    const std::map<std::string, std::string> unmarked;
    const core::ProcessSpec plain{canary, {"broker-bootstrap"}, 5s, std::nullopt, 64 * 1024, unmarked};
    const auto rejected = io::run_bounded(plain);
    REQUIRE(rejected);
    CHECK(rejected->code == 64);
    CHECK(rejected->stdout_bytes.empty());
    const std::map<std::string, std::string> marked{{std::string(WORKER_MARKER_ENV), "1"}};
    const core::ProcessSpec no_args{canary, {}, 5s, std::nullopt, 64 * 1024, marked};
    const auto no_dispatch = io::run_bounded(no_args);
    REQUIRE(no_dispatch);
    CHECK(no_dispatch->code == 64);
    CHECK(no_dispatch->stdout_bytes.empty());
    const Fixture fixture("wd-canary-gate-");
    for (const auto* operation : {"read", "write", "socket", "socketpair"}) {
        const auto fake_file = fixture.profile / (std::string(operation) + "-fixture");
        test::write(fake_file, "canary");
        const core::ProcessSpec unprivileged{canary, {operation, fake_file.string()}, 5s,
                                              std::nullopt, 64 * 1024, marked};
        const auto output = io::run_bounded(unprivileged);
        REQUIRE(output);
        CHECK(text(output->stdout_bytes).find("broker=bootstrap") == std::string::npos);
        CHECK(text(output->stderr_bytes).find("broker_channel_failed") == std::string::npos);
    }
}

#ifndef NDEBUG
TEST_CASE("prepared_confined_worker_authenticates_and_gets_a_real_broker_reply") {
#ifdef __linux__
    if (!fs::is_regular_file(linux_confinement::BWRAP)) {
        MESSAGE("actual_supervisor=blocked_missing_bwrap");
        return;
    }
#endif
    const Fixture fixture("wd-prepared-worker-");
    const auto grant = helper_grant(fixture, Verb::inspect);
    const std::array args{std::string("broker-bootstrap")};
    auto launch = prepare(grant, canary, fixture.release, fixture.policy_root(), args);
    REQUIRE(launch);
    const auto output = run_confined(supervisor_for(fixture, grant), std::move(*launch));
    REQUIRE(output);
    const auto stderr_text = text(output->stderr_bytes);
    if (output->code == 71 && stderr_text.find("sandbox_apply: Operation not permitted") != std::string::npos) {
        MESSAGE("actual_supervisor=blocked_sandbox_apply_eperm");
        return;
    }
    INFO(stderr_text);
    CHECK(output->code == 0);
    CHECK(text(output->stdout_bytes).find("started=1 broker=bootstrap request=denied") != std::string::npos);
}

TEST_CASE("actual_helper_bootstrap_args_mismatch_exits_78_before_context") {
    constexpr std::string_view fabricated = "fabricated-bounded-stdin";
    using Input = std::optional<std::vector<std::uint8_t>>;
    for (const auto& input : {Input{}, Input(std::vector<std::uint8_t>(fabricated.begin(), fabricated.end()))}) {
        const Fixture fixture("wd-actual-helper-");
        const auto grant = helper_grant(fixture, Verb::cycle);
        const std::array args{std::string("inspect")};
        auto launch = prepare(grant, helper, fixture.release, fixture.policy_root(), args, input);
        REQUIRE(launch);
        const auto output = run_confined(supervisor_for(fixture, grant), std::move(*launch));
        REQUIRE(output);
        INFO(text(output->stderr_bytes));
        CHECK(output->code == 78);
        CHECK_FALSE(output->timed_out);
        CHECK_FALSE(output->stdout_truncated);
        CHECK_FALSE(output->stderr_truncated);
        CHECK(text(output->stderr_bytes).find("stage=confined-run") == std::string::npos);
        CHECK(output->stdout_bytes.empty());
    }
}

TEST_CASE("actual_helper_wrong_nonce_returns_supervisor_error_before_context") {
    const Fixture fixture("wd-actual-helper-wrong-nonce-");
    const auto grant = helper_grant(fixture, Verb::cycle);
    const std::array args{std::string("inspect")};
    auto launch = prepare(grant, helper, fixture.release, fixture.policy_root(), args);
    REQUIRE(launch);
    const auto output = run_confined_with_bootstrap_nonce(supervisor_for(fixture, grant),
                                                          std::move(*launch), std::string(64, '0'));
    REQUIRE_FALSE(output);
    CHECK(output.error() == RuntimeError::denied);
}

WorkerGrant remapped_controller(const fs::path& home, bool remove_write) {
    const auto production = worker_grant(controller_target, PlatformRole::controller).value();
    const auto remap = [&](const auto& roots, const fs::path& from, const fs::path& to) {
        std::vector<fs::path> paths;
        for (const auto& root : roots) {
            const auto suffix = root.lexically_relative(from);
            REQUIRE_FALSE(suffix.empty());
            REQUIRE(*suffix.begin() != "..");
            paths.push_back(to / suffix);
        }
        return paths;
    };
    const auto reads = remap(production.read_roots(), production.home(), home);
    auto writes = remap(production.write_roots(), production.home(), home);
    const auto restored = PlatformTestAccess::grant(production.home(), controller_target,
        PlatformRole::controller, std::nullopt, remap(reads, home, production.home()),
        remap(writes, home, production.home()));
    REQUIRE(restored == production);
    if (remove_write) {
        const auto root = core::state_root(home);
        REQUIRE(std::erase(writes, root) == 1);
        CHECK(std::ranges::find(writes, root) == writes.end());
        CHECK(std::ranges::find(reads, root) != reads.end());
    }
    auto grant = PlatformTestAccess::grant(home, controller_target, PlatformRole::controller,
                                           std::nullopt, reads, writes);
    CHECK_FALSE(grant.invocation());
    CHECK(grant.role() == PlatformRole::controller);
    return grant;
}

std::vector<core::Json> controller_case(const Fixture& fixture, std::string_view mode, bool remove) {
    const auto home = fs::canonical(fixture.home);
    const auto grant = remapped_controller(home, remove);
    test::write(core::state_root(home) / "fixture-mode", mode);
    const std::array args{std::string("controller-lock")};
    auto launch = prepare(grant, canary, fs::canonical(fixture.release), fixture.policy_root(), args);
    REQUIRE(launch);
    LaunchTestAccess::deadline(*launch, 8s);
    const auto output = run_confined(supervisor_for(fixture, grant), std::move(*launch));
    REQUIRE(output);
    INFO(text(output->stderr_bytes));
    REQUIRE(output->code == 0);
    CHECK_FALSE(output->timed_out);
    CHECK_FALSE(output->stdout_truncated);
    CHECK_FALSE(output->stderr_truncated);
    std::istringstream stream(text(output->stdout_bytes));
    constexpr std::string_view prefix = "controller-lock-proof ";
    std::vector<core::Json> records;
    for (std::string line; std::getline(stream, line);) {
        if (const auto at = line.find(prefix); at != std::string::npos) {
            auto record = core::parse_json(std::string_view(line).substr(at + prefix.size()));
            REQUIRE(record);
            records.push_back(std::move(*record));
        }
    }
    REQUIRE(std::ranges::any_of(records, [](const core::Json& record) {
        return record.get("stage") && *record.get("stage") == core::Json("started") &&
               record.get("role") && *record.get("role") == core::Json("controller") &&
               record.get("args") && *record.get("args") == core::Json("empty") &&
               record.get("seccomp") && *record.get("seccomp") == core::Json(seccomp);
    }));
    return records;
}

auto find_stage(const std::vector<core::Json>& records, const char* stage) {
    return std::ranges::find_if(records, [stage](const core::Json& record) {
        return record.get("stage") && *record.get("stage") == core::Json(stage);
    });
}

TEST_CASE("confined_controller_lock_child") {
    // A direct, unmarked invocation must fail before it can admit a cycle.
    const std::map<std::string, std::string> unmarked;
    const core::ProcessSpec spec{canary, {"controller-lock"}, 5s, std::nullopt, 64 * 1024, unmarked};
    const auto output = io::run_bounded(spec);
    REQUIRE(output);
    CHECK(output->code == 64);
    CHECK(output->stdout_bytes.empty());
}

TEST_CASE("actual_controller_lock_confinement_and_permission_removal") {
    const Fixture fixture("wd-controller-lock-");
    const auto home = fs::canonical(fixture.home);
    const auto root = core::state_root(home);
    fs::create_directories(root);
    REQUIRE(chmod(root.c_str(), 0700) == 0);
    const auto records = controller_case(fixture, "free", false);
    const auto acquired = find_stage(records, "acquired");
    REQUIRE(acquired != records.end());
    const auto path = root / state::CYCLE_LOCK_FILE;
    struct stat original {};
    REQUIRE(lstat(path.c_str(), &original) == 0);
    REQUIRE(acquired->get("device"));
    REQUIRE(acquired->get("inode"));
    CHECK(*acquired->get("device") == core::Json(original.st_dev));
    CHECK(*acquired->get("inode") == core::Json(original.st_ino));
    CHECK((original.st_mode & 0777U) == 0600U);
    CHECK(original.st_nlink == 1);
    const state::FileStateStore store(state::watchdog_paths(home));
    {
        const auto held = store.acquire_lock(0);
        REQUIRE(held);
        CHECK(held->status() == state::WatchdogLockStatus::held);
        const auto busy = controller_case(fixture, "held", false);
        CHECK(find_stage(busy, "host-held-busy") != busy.end());
    }
    const auto denied = controller_case(fixture, "denied", true);
    CHECK(find_stage(denied, "write-root-denied") != denied.end());
    struct stat after {};
    REQUIRE(lstat(path.c_str(), &after) == 0);
    CHECK(after.st_dev == original.st_dev);
    CHECK(after.st_ino == original.st_ino);
    CHECK(after.st_mode == original.st_mode);
    CHECK(after.st_uid == original.st_uid);
    CHECK(after.st_nlink == original.st_nlink);
    CHECK(after.st_size == original.st_size);
    {
        const auto released = store.acquire_lock(0);
        REQUIRE(released);
        CHECK(released->status() == state::WatchdogLockStatus::held);
    }
    CHECK(fs::is_regular_file(path));
}

TEST_CASE("backpressure_child_worker") {
    const std::map<std::string, std::string> unmarked;
    const core::ProcessSpec spec{canary, {"backpressure_child_worker"}, 5s, std::nullopt, 64 * 1024, unmarked};
    const auto output = io::run_bounded(spec);
    REQUIRE(output);
    CHECK(output->code == 64);
    CHECK(output->stdout_bytes.empty());
}

TEST_CASE("current_thread_backpressure_releases_and_cleans_stalled_child") {
    const Fixture fixture("wd-ipc-backpressure-");
    const auto grant = PlatformTestAccess::grant(fixture.home, fixture_target, PlatformRole::helper,
        HelperInvocation::make(Verb::gateway_pool_repair).value(), {fixture.profile}, {fixture.profile});
    const std::array args{std::string("backpressure_child_worker")};
    auto launch = prepare(grant, canary, fixture.release, fixture.policy_root(), args);
    REQUIRE(launch);
    LaunchTestAccess::deadline(*launch, 500ms);
    const auto marker = fixture.profile / ".watchdog-backpressure-request-sent";
    const auto started = std::chrono::steady_clock::now();
    auto run = std::async(std::launch::async, [supervisor = supervisor_for(fixture, grant, true),
                                              launch = std::move(*launch)]() mutable {
        return run_confined(std::move(supervisor), std::move(launch));
    });
    auto heartbeat = 0;
    auto marker_seen = false;
    do {
        ++heartbeat;
        marker_seen = marker_seen || fs::is_regular_file(marker);
    } while (std::chrono::steady_clock::now() - started < 3s && run.wait_for(10ms) != std::future_status::ready);
    REQUIRE(run.wait_for(0ms) == std::future_status::ready);
    const auto outcome = run.get();
    CHECK(std::chrono::steady_clock::now() - started < 3s);
    CHECK(heartbeat > 1);
    CHECK(marker_seen);
    std::ifstream marker_file(marker);
    const std::string body((std::istreambuf_iterator<char>(marker_file)), {});
    CHECK(body == "request-sent\n");
    CHECK_FALSE(outcome);
}
#endif

}  // namespace
}  // namespace watchdog::platform

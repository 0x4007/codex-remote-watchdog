#include "platform_fixture.hpp"

#include "watchdog/io/process.hpp"
#include "watchdog/platform/confinement.hpp"

#include <doctest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <future>
#include <iterator>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace watchdog::platform {
namespace {

namespace fs = std::filesystem;
using core::ExecutionTarget;
using core::HelperInvocation;
using core::HostId;
using core::ProcessOutput;
using core::ProcessSpec;
using core::Verb;
using namespace std::chrono_literals;

const fs::path canary(WATCHDOG_PLATFORM_CANARY);
const fs::path policies(WATCHDOG_MACOS_POLICY_ROOT);

std::string text(const std::vector<std::uint8_t>& bytes) {
    return {bytes.begin(), bytes.end()};
}

std::string read_text(const fs::path& path) {
    std::ifstream input(path);
    REQUIRE(input);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

std::string join(const std::vector<std::string>& values, char separator) {
    std::string result;
    for (const auto& value : values) {
        if (!result.empty()) {
            result.push_back(separator);
        }
        result += value;
    }
    return result;
}

WorkerGrant inspect(HostId host) {
    return worker_grant(ExecutionTarget::remote(host), PlatformRole::worker,
                        HelperInvocation::make(Verb::inspect).value()).value();
}

WorkerGrant config_fixture(const fs::path& home, ExecutionTarget target, bool granted) {
    const auto roots = granted ? std::vector{home / ".codex"} : std::vector<fs::path>{};
    return PlatformTestAccess::grant(home, target, PlatformRole::helper,
                                    HelperInvocation::make(Verb::config_ensure).value(), roots, roots);
}

ProcessOutput run(const ProcessSpec& spec) {
    auto output = io::run_bounded(spec);
    REQUIRE(output);
    return std::move(*output);
}

TEST_CASE("plan_unshares_network_and_never_binds_the_whole_home") {
    const test::TempDirectory fixture("wd-linux-plan-");
    const auto worker = fixture.path() / "worker";
    test::write(worker, "fixture");
    const auto plan = linux_confinement::plan(inspect(HostId::vps), worker);
    REQUIRE(plan);
    const auto args = join(plan->args, ' ');
    for (const std::string_view required : {"--unshare-user", "--unshare-net", "--unshare-pid",
           "--unshare-ipc", "--unshare-uts", "--die-with-parent", "--cap-drop ALL", "--clearenv"}) {
        CHECK(args.find(required) != std::string::npos);
    }
    for (const std::string_view forbidden : {"--share-net", "--bind /home", "--bind /Users", "--dev-bind /"}) {
        CHECK(args.find(forbidden) == std::string::npos);
    }
}

TEST_CASE("confinement refuses embedded NUL paths before resolving their prefix") {
    const test::TempDirectory fixture("wd-path-plan-");
    const auto worker = fixture.path() / "worker";
    test::write(worker, "fixture");
    const auto with_nul = [](const fs::path& path) {
        return fs::path(path.native() + '\0' + "suffix");
    };
    const auto linux_plan = linux_confinement::plan(inspect(HostId::vps), with_nul(worker));
    REQUIRE_FALSE(linux_plan);
    CHECK(linux_plan.error() == "file name contained an unexpected NUL byte");
#ifdef __APPLE__
    const auto grant = inspect(HostId::mac);
    for (const auto& args : {std::array{with_nul(worker), fixture.path(), fixture.path()},
                             std::array{worker, with_nul(fixture.path()), fixture.path()},
                             std::array{worker, fixture.path(), with_nul(fixture.path())}}) {
        const auto mac_plan = macos::plan(grant, args[0], args[1], args[2]);
        REQUIRE_FALSE(mac_plan);
        CHECK(mac_plan.error() == "file name contained an unexpected NUL byte");
    }
#endif
}

TEST_CASE("filter_denies_exec_and_socket_on_linux") {
    const auto source = read_text(fs::path(WATCHDOG_CPP_SOURCE_DIR) / "src/platform/linux.cpp");
    for (const std::string_view syscall : {"SYS_execve", "SYS_execveat", "SYS_socket",
           "SYS_socketpair", "SYS_mount", "SYS_unshare", "SYS_setns", "SYS_ptrace", "SYS_bpf",
           "CLONE_NEWUSER", "SYS_clone3"}) {
        CHECK(source.find(syscall) != std::string::npos);
    }
#ifdef __linux__
    const std::map<std::string, std::string> filter{{"WATCHDOG_CANARY_SECCOMP", "1"}};
    const std::map<std::string, std::string> unfiltered;
    // The unconfined control proves creation and exec can succeed on this runner.
    for (const auto* op : {"socket", "socketpair"}) {
        const ProcessSpec baseline{canary, {op}, 5s, std::nullopt, 64 * 1024, unfiltered};
        CHECK(run(baseline).code == 0);
        const ProcessSpec filtered{canary, {op}, 5s, std::nullopt, 64 * 1024, filter};
        const auto output = run(filtered);
        CHECK(output.code == 1);
        CHECK(text(output.stdout_bytes).find("started=1 operation=" + std::string(op) +
              " result=-1 errno=1") != std::string::npos);
    }
    const ProcessSpec baseline{canary, {"exec", "/usr/bin/true"}, 5s, std::nullopt, 64 * 1024, unfiltered};
    CHECK(run(baseline).code == 0);
    const ProcessSpec filtered{canary, {"exec", "/usr/bin/true"}, 5s, std::nullopt, 64 * 1024, filter};
    const auto output = run(filtered);
    CHECK(output.code == 1);
    CHECK(text(output.stdout_bytes).find("started=1 operation=exec result=-1 errno=1") != std::string::npos);
    const ProcessSpec clone{canary, {"seccomp-clone"}, 5s, std::nullopt, 64 * 1024, filter};
    const auto clone_output = run(clone);
    CHECK(clone_output.code == 0);
    CHECK(text(clone_output.stdout_bytes).find("started=1 clone=allowed namespaces=denied clone3=enosys") !=
          std::string::npos);
#endif
}

TEST_CASE("profiles_are_deny_default_and_never_grant_broad_execution_or_network") {
    for (const auto profile : {macos::PROFILE_READ, macos::PROFILE_STATE_WRITE,
                               macos::PROFILE_CREDENTIALS_WRITE, macos::PROFILE_CONFIG_WRITE,
                               macos::PROFILE_GATEWAY_READ, macos::PROFILE_GATEWAY_WRITE}) {
        const auto policy = read_text(policies / profile);
        CHECK(policy.find("(deny default)") != std::string::npos);
        CHECK(policy.find("(allow process-exec (literal (param \"WORKER\")))") != std::string::npos);
        CHECK(policy.find("(allow network") == std::string::npos);
        CHECK(policy.find("(allow process-exec)") == std::string::npos);
    }
}

TEST_CASE("removed_roots_become_empty_parameters_in_the_immutable_profile") {
    const test::TempDirectory fixture("wd-mac-plan-");
    const auto home = fixture.path() / "home";
    const auto profile = home / ".codex";
    fs::create_directories(profile);
    const auto worker = fixture.path() / "worker";
    test::write(worker, "worker");
    const auto release = fixture.path() / "release";
    fs::create_directories(release);
    const auto target = ExecutionTarget::remote(HostId::mac);
    const auto enabled = macos::plan(config_fixture(home, target, true), worker, release, policies);
#ifdef __APPLE__
    REQUIRE(enabled);
    auto params = join(enabled->args, '\n');
    const auto canonical = fs::canonical(profile).string();
    CHECK(params.find("READ_PRIMARY=" + canonical) != std::string::npos);
    CHECK(params.find("WRITE_PRIMARY=" + canonical) != std::string::npos);
    const auto removed = macos::plan(config_fixture(home, target, false), worker, release, policies);
    REQUIRE(removed);
    params = join(removed->args, '\n');
    const auto empty = fs::canonical("/var/empty").string();
    CHECK(params.find("READ_PRIMARY=" + empty) != std::string::npos);
    CHECK(params.find("WRITE_PRIMARY=" + empty) != std::string::npos);
#else
    REQUIRE_FALSE(enabled);
    CHECK(enabled.error() == "Seatbelt is unavailable on this target");
#endif
}

TEST_CASE("capability_removal_selects_a_stricter_profile") {
    CHECK(macos::profile_name(inspect(HostId::mac)) == macos::PROFILE_READ);
    const auto write = worker_grant(ExecutionTarget::remote(HostId::mac), PlatformRole::worker,
                                   HelperInvocation::make(Verb::config_ensure).value());
    REQUIRE(write);
    CHECK(macos::profile_name(*write) == macos::PROFILE_CONFIG_WRITE);
}

void require_started(const ProcessOutput& output) {
    INFO(text(output.stderr_bytes));
    CHECK(text(output.stdout_bytes).find("started=1") != std::string::npos);
}

void inherited_fd_round_trip(const ProcessSpec& spec) {
    int sockets[2];
    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    const io::UniqueFd peer(sockets[0]);
    io::UniqueFd local(sockets[1]);
    const timeval timeout{2, 0};
    REQUIRE(setsockopt(peer.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    auto responder = std::async(std::launch::async, [&peer] {
        std::array<char, 4> ping{};
        return recv(peer.get(), ping.data(), ping.size(), MSG_WAITALL) == 4 &&
            std::string_view(ping.data(), ping.size()) == "ping" &&
            write(peer.get(), "pong", 4) == 4;
    });
    const auto output = io::run_bounded_with_fd(spec, std::move(local), 4);
    REQUIRE(output);
    CHECK(output->code == 0);
    require_started(*output);
    CHECK(responder.get());
}

struct ConfinementFixture {
    explicit ConfinementFixture(const std::string& prefix)
        : directory(prefix), home(directory.path() / "home"), profile(home / ".codex"),
          outside(directory.path() / "outside"), release(directory.path() / "release") {
        fs::create_directories(profile);
        fs::create_directories(outside);
        fs::create_directories(release);
        test::write(profile / "read", "allowed");
        test::write(outside / "read", "denied");
    }

    test::TempDirectory directory;
    fs::path home;
    fs::path profile;
    fs::path outside;
    fs::path release;
};

void common_permission_cases(const ConfinementFixture& fixture, const auto& spec) {
    const auto read_allowed = run(spec({"read", (fixture.profile / "read").string()}));
    CHECK(read_allowed.code == 0);
    require_started(read_allowed);
    const auto read_denied = run(spec({"read", (fixture.outside / "read").string()}));
    CHECK(read_denied.code != 0);
    require_started(read_denied);
    const auto write_allowed = run(spec({"write", (fixture.profile / "written").string()}));
    CHECK(write_allowed.code == 0);
    const auto write_denied = run(spec({"write", (fixture.outside / "written").string()}));
    CHECK(write_denied.code != 0);
    require_started(write_denied);
    const auto exec_denied = run(spec({"exec", "/usr/bin/true"}));
    CHECK(exec_denied.code != 0);
    require_started(exec_denied);
}

#ifdef __linux__
ProcessSpec make_spec(const linux_confinement::BubblewrapPlan& plan,
                      const std::vector<std::string>& args) {
    auto argv = plan.args;
    const auto separator = std::find(argv.rbegin(), argv.rend(), "--");
    REQUIRE(separator != argv.rend());
    argv.insert(std::prev(separator.base()), {"--setenv", "WATCHDOG_CANARY_SECCOMP", "1"});
    argv.insert(argv.end(), args.begin(), args.end());
    return {plan.program, std::move(argv), 5s, std::nullopt, 64 * 1024, std::nullopt};
}

TEST_CASE("started_canaries_prove_namespace_seccomp_and_permission_removal" * doctest::skip()) {
    if (!fs::is_regular_file(linux_confinement::BWRAP)) {
        MESSAGE("actual_enforcement=blocked_missing_bwrap");
        return;
    }
    const ConfinementFixture fixture("watchdog-linux-canary-");
    const auto target = ExecutionTarget::local_pi();
    const auto plan = linux_confinement::plan(config_fixture(fixture.home, target, true), canary);
    REQUIRE(plan);
    const auto spec = [&](const std::vector<std::string>& args) { return make_spec(*plan, args); };
    common_permission_cases(fixture, spec);
    const auto timer = run(spec({"tokio"}));
    CHECK(timer.code == 0);
    CHECK(text(timer.stdout_bytes).find("started=1 operation=tokio result=0 errno=0") != std::string::npos);
    for (const auto* operation : {"socketpair", "socket"}) {
        const auto output = run(spec({operation}));
        CHECK(output.code != 0);
        CHECK(text(output.stdout_bytes).find("started=1 operation=" + std::string(operation) +
              " result=-1 errno=1") != std::string::npos);
    }
    const auto connected = run(spec({"connect", "/tmp/fixture.sock"}));
    CHECK(connected.code != 0);
    require_started(connected);
    inherited_fd_round_trip(spec({"fd", "4"}));
    const auto removed = linux_confinement::plan(config_fixture(fixture.home, target, false), canary);
    REQUIRE(removed);
    const auto denied = run(make_spec(*removed, {"read", (fixture.profile / "read").string()}));
    CHECK(denied.code != 0);
    require_started(denied);
    MESSAGE("actual_enforcement=completed");
}
#endif

#ifdef __APPLE__
ProcessSpec make_spec(const macos::SeatbeltPlan& plan, const std::vector<std::string>& args) {
    auto argv = plan.args;
    argv.insert(argv.end(), args.begin(), args.end());
    return {plan.program, std::move(argv), 5s, std::nullopt, 64 * 1024, std::nullopt};
}

TEST_CASE("started_canaries_prove_allow_deny_and_permission_removal" * doctest::skip()) {
    const ProcessSpec outer{fs::path(macos::SANDBOX_EXEC), {"-p", "(version 1)(allow default)",
        "/usr/bin/true"}, 5s, std::nullopt, 64 * 1024, std::nullopt};
    const auto permitted = io::run_bounded(outer);
    if (!permitted || permitted->code != 0) {
        MESSAGE("actual_enforcement=blocked_by_outer_sandbox command=/usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true");
        return;
    }
    const ConfinementFixture fixture("watchdog-mac-canary-");
    const auto target = ExecutionTarget::remote(HostId::mac);
    const auto plan = macos::plan(config_fixture(fixture.home, target, true), canary, fixture.release, policies);
    REQUIRE(plan);
    const auto spec = [&](const std::vector<std::string>& args) { return make_spec(*plan, args); };
    common_permission_cases(fixture, spec);
    CHECK(fs::exists(fixture.profile / "written"));
    CHECK_FALSE(fs::exists(fixture.outside / "written"));
    const io::UniqueFd listener(socket(AF_UNIX, SOCK_STREAM, 0));
    REQUIRE(listener);
    const auto socket_path = (fixture.profile / "fixture.sock").string();
    sockaddr_un address{};
    REQUIRE(socket_path.size() < sizeof(address.sun_path));
    const auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + socket_path.size() + 1);
    address.sun_family = AF_UNIX;
    address.sun_len = static_cast<decltype(address.sun_len)>(length);
    std::memcpy(address.sun_path, socket_path.c_str(), socket_path.size() + 1);
    REQUIRE(bind(listener.get(), reinterpret_cast<sockaddr*>(&address), length) == 0);
    REQUIRE(listen(listener.get(), 1) == 0);
    const auto connected = run(spec({"connect", socket_path}));
    CHECK(connected.code != 0);
    require_started(connected);
    inherited_fd_round_trip(spec({"fd", "4"}));
    const auto removed = macos::plan(config_fixture(fixture.home, target, false), canary, fixture.release, policies);
    REQUIRE(removed);
    const auto denied = run(make_spec(*removed, {"read", (fixture.profile / "read").string()}));
    CHECK(denied.code != 0);
    require_started(denied);
    MESSAGE("actual_enforcement=completed");
}
#endif

}  // namespace
}  // namespace watchdog::platform

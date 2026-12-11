#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>

#include "../platform/platform_fixture.hpp"
#include "../platform/release_fixtures.hpp"
#include "watchdog/io/process.hpp"
#include "watchdog/platform/launch.hpp"
#include "watchdog/platform/wire.hpp"

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <future>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace {

namespace core = watchdog::core;
namespace fs = std::filesystem;
namespace io = watchdog::io;
namespace platform = watchdog::platform;
namespace wire = watchdog::platform::wire;
using namespace std::chrono_literals;
using release_fixtures::read;
using release_fixtures::write;

using Environment = std::map<std::string, std::string>;
const fs::path ops_app(WATCHDOG_NATIVE_OPS_APP);
const fs::path canary_app(WATCHDOG_CANARY_APP);

std::string text(const std::vector<std::uint8_t>& bytes) {
    return {bytes.begin(), bytes.end()};
}

core::ProcessOutput invoke(const fs::path& program, std::vector<std::string> args,
                           const Environment& env = {}, io::UniqueFd descriptor = io::UniqueFd{},
                           int target_fd = -1) {
    const core::ProcessSpec spec{program, std::move(args), 5s, std::nullopt, 256 * 1024, env};
    auto output = descriptor ? io::run_bounded_with_fd(spec, std::move(descriptor), target_fd)
                             : io::run_bounded(spec);
    REQUIRE(output);
    INFO(text(output->stderr_bytes));
    REQUIRE_FALSE(output->timed_out);
    REQUIRE_FALSE(output->stdout_truncated);
    REQUIRE_FALSE(output->stderr_truncated);
    return std::move(*output);
}

void invalid(const core::ProcessOutput& output, std::string_view diagnostic = {}) {
    CHECK(output.code == 64);
    CHECK(output.stdout_bytes.empty());
    CHECK(text(output.stderr_bytes) == diagnostic);
}

TEST_SUITE("native-ops") {

#ifdef __linux__
TEST_CASE("resource reads the cgroup named by the process's own membership") {
    const release_fixtures::TemporaryDirectory fixture;
    const auto membership = fixture.path / "cgroup";
    const auto scope = fixture.path / "test.scope";
    fs::create_directory(scope);
    write(membership, "0::/test.scope\n");
    write(scope / "memory.max", "65536\n");
    std::vector<std::string> args{
        "--unshare-all", "--die-with-parent", "--clearenv", "--cap-drop", "ALL",
        "--ro-bind", ops_app.string(), "/ops", "--ro-bind", membership.string(), "/proc/self/cgroup",
        "--ro-bind", scope.string(), "/sys/fs/cgroup/test.scope",
    };
    for (const auto* root : {"/usr/lib", "/lib", "/lib64"}) {
        if (fs::exists(root)) {
            args.insert(args.end(), {"--ro-bind", root, root});
        }
    }
    args.insert(args.end(), {"--", "/ops", "resource"});
    const auto output = invoke("/usr/bin/bwrap", std::move(args));
    CHECK(output.code == 0);
    CHECK(text(output.stdout_bytes) == "cgroup=/sys/fs/cgroup/test.scope\nmemory.max=65536\n"
          "unavailable=memory.high,memory.swap.max,cpu.max,pids.max,memory.current,memory.peak,"
          "memory.swap.current,pids.current,cpu.stat");
    CHECK(output.stderr_bytes.empty());
}
#endif

TEST_CASE("offline operator validates command shape and refuses release selectors") {
    invalid(invoke(ops_app, {}), "usage: manifest|verify|abi|resource|bundle-manifest|bundle-verify\n");
    invalid(invoke(ops_app, {"manifest"}), "missing root\n");
    invalid(invoke(ops_app, {"verify", "fixture"}), "missing sha\n");
    invalid(invoke(ops_app, {"abi", "fixture", "linux-x86_64"}), "invalid target\n");
    invalid(invoke(ops_app, {"abi", "fixture"}), "invalid target\n");
    invalid(invoke(ops_app, {"abi", "", "linux-arm64"}), "missing path\n");
    invalid(invoke(ops_app, {"resource", "extra"}), "unexpected argument\n");
    invalid(invoke(ops_app, {"verify", "fixture", "bad", std::string(64, 'a'), "linux-arm64"}),
            "release Git SHA must be a full lowercase 40-character SHA\n");
    invalid(invoke(ops_app, {"verify", "fixture", std::string(40, 'a'), "bad", "linux-arm64"}),
            "policy hash must be a full lowercase 64-character SHA-256\n");

    const release_fixtures::TemporaryDirectory fixture;
    const auto home = fixture.path.string();
    invalid(invoke(ops_app, {"select", home, std::string(40, 'a'), std::string(64, 'b'),
                            "linux-arm64", "-", std::string(64, 'b')}),
            "release selector operations are unavailable in this build\n");
    invalid(invoke(ops_app, {"rollback", home, "-"}),
            "release selector operations are unavailable in this build\n");
    CHECK(fs::is_empty(fixture.path));
}

TEST_CASE("offline operator reports a closed stdout as a delivery error") {
    const release_fixtures::TemporaryDirectory fixture;
    const auto binary = fixture.path / "arm64-macho";
    write(binary, release_fixtures::minimal_macho());
    int descriptors[2];
    REQUIRE(pipe(descriptors) == 0);
    io::UniqueFd reader(descriptors[0]);
    io::UniqueFd writer(descriptors[1]);
    reader.reset();
    const auto output = invoke(ops_app, {"abi", binary.string(), "macos-arm64"},
                               {}, std::move(writer), STDOUT_FILENO);
    invalid(output, "stdout write failed\n");
}

TEST_CASE("offline operator writes and verifies a deterministic schema-2 fixture") {
    const release_fixtures::TemporaryDirectory fixture;
    const std::string sha(40, 'a');
    const std::string tree(40, 'b');
    const std::string lock(64, 'c');
    const auto root = fixture.path / core::RELEASES_DIR / sha / "macos-arm64";
    fs::create_directories(root / "policies");
    fs::create_directories(root / "ops");
    const auto macho = release_fixtures::minimal_macho();
    for (const auto binary : {"run-controller", "run-helper", "watchdog-native-ops", "watchdog-platform-canary"}) {
        write(root / binary, macho);
        fs::permissions(root / binary, fs::perms::owner_exec, fs::perm_options::add);
    }
    write(root / platform::BRIDGE_FILE, "fixture bridge\n");
    write(root / "native-cycle", "fixture script\n");
    fs::permissions(root / "native-cycle", fs::perms::owner_exec, fs::perm_options::add);
    write(root / "policies/read.sb", "fixture policy\n");

    const std::vector<std::string> manifest_args{"manifest", root.string(), sha, tree, "fixture rustc",
                                                 "fixture compiler", "fixture linker", lock, "macos-arm64"};
    auto invalid_args = manifest_args;
    invalid_args.push_back("extra");
    invalid(invoke(ops_app, invalid_args), "unexpected argument\n");
    CHECK_FALSE(fs::exists(root / platform::MANIFEST_FILE));

    const auto built = invoke(ops_app, manifest_args);
    REQUIRE(built.code == 0);
    CHECK(built.stderr_bytes.empty());
    auto json = core::parse_json(text(built.stdout_bytes));
    REQUIRE(json);
    auto manifest = platform::release_manifest_from_json(*json);
    REQUIRE(manifest);
    CHECK(manifest->schema_version == 2);
    CHECK(manifest->source_sha == sha);
    CHECK(manifest->tree_sha == tree);
    CHECK(manifest->cargo_lock_sha256 == lock);
    CHECK(manifest->compiler == "fixture compiler");
    CHECK(manifest->linker == "fixture linker");
    CHECK(manifest->binaries.size() == 4);
    CHECK(manifest->files.size() == 7);
    const auto manifest_path = root / platform::MANIFEST_FILE;
    const auto bytes = read(manifest_path);
    const auto rebuilt = invoke(ops_app, manifest_args);
    CHECK(rebuilt.code == 0);
    CHECK(rebuilt.stdout_bytes == built.stdout_bytes);
    CHECK(read(manifest_path) == bytes);

    const auto policy = platform::policy_hash(root);
    REQUIRE(policy);
    const std::vector<std::string> verify_args{"verify", fixture.path.string(), sha, *policy, "macos-arm64"};
    const auto verified = invoke(ops_app, verify_args);
    CHECK(verified.code == 0);
    CHECK(verified.stdout_bytes == built.stdout_bytes);

    const auto evidence = invoke(ops_app, {"abi", (root / core::HELPER_PROGRAM).string(), "macos-arm64"});
    CHECK(evidence.code == 0);
    auto abi = core::parse_json(text(evidence.stdout_bytes));
    REQUIRE(abi);
    REQUIRE_FALSE(manifest->binaries.empty());
    CHECK(*abi == platform::to_json(manifest->binaries.front().abi));

    auto wrong_arch = macho;
    release_fixtures::put(wrong_arch, 4, 0x0100'0007u);
    const auto mismatched = fixture.path / "x86_64-macho";
    write(mismatched, wrong_arch);
    const auto rejected = invoke(ops_app, {"abi", mismatched.string(), "macos-arm64"});
    CHECK(rejected.code == 64);
    CHECK(rejected.stdout_bytes.empty());
    CHECK(text(rejected.stderr_bytes).starts_with("binary ABI does not match the release target:"));

    write(root / platform::BRIDGE_FILE, "altered bridge\n");
    const auto edited = invoke(ops_app, verify_args);
    invalid(edited, "release file hash differs: ops/gateway-repair-bridge.mjs\n");
    write(root / platform::BRIDGE_FILE, "fixture bridge\n");
    REQUIRE(fs::remove(root / core::HELPER_PROGRAM));
    const auto missing = invoke(ops_app, verify_args);
    CHECK(missing.code == 64);
    CHECK(missing.stdout_bytes.empty());
    CHECK(text(missing.stderr_bytes).starts_with("release layout is invalid:"));
}

}  // TEST_SUITE

TEST_SUITE("platform-canary") {

TEST_CASE("canary refuses unsupported invocation without a started marker") {
    for (const auto& args : std::vector<std::vector<std::string>>{
             {}, {"unknown"}, {"read"}, {"read", "/tmp/read"}, {"fd", "-1"}, {"fd", "2"},
             {"fd", "3x"}, {"fd", "2147483648"}, {"exec", "/bin/sh"},
             {"exec", "/usr/bin/true", "extra"}, {"socket", "extra"}, {"broker-bootstrap"},
         }) {
        CAPTURE(args.size());
        invalid(invoke(canary_app, args));
    }
    invalid(invoke(canary_app, {"socket"}, {{"WATCHDOG_CANARY_SECCOMP", "yes"}}), "invalid_seccomp_marker\n");
    const Environment worker{{std::string(platform::WORKER_MARKER_ENV), "1"}};
    invalid(invoke(canary_app, {"broker-bootstrap", "extra"}, worker));
    const auto channel = invoke(canary_app, {"broker-bootstrap"}, worker);
    CHECK(channel.code == 65);
    CHECK(channel.stdout_bytes.empty());
    CHECK(text(channel.stderr_bytes) == "broker_channel_failed\n");
}

TEST_CASE("canary reads and creates only private fixture leaves") {
    const platform::test::TempDirectory fixture("watchdog-linux-canary-");
    const auto profile = fixture.path() / "home/.codex";
    fs::create_directories(profile);
    fs::permissions(profile.parent_path(), fs::perms::owner_all);
    fs::permissions(profile, fs::perms::owner_all);
    write(profile / "read", "allowed");
    fs::permissions(profile / "read", fs::perms::owner_read | fs::perms::owner_write);
    const auto readable = invoke(canary_app, {"read", (profile / "read").string()});
    CHECK(readable.code == 0);
    CHECK(text(readable.stdout_bytes) == "started=1 operation=read result=7 errno=0\n");
    const auto written = profile / "written";
    const auto created = invoke(canary_app, {"write", written.string()});
    CHECK(created.code == 0);
    CHECK(text(created.stdout_bytes) == "started=1 operation=write result=0 errno=0\n");
    CHECK(read(written) == "canary");
    const auto existing = invoke(canary_app, {"write", written.string()});
    CHECK(existing.code == 1);
    CHECK(text(existing.stdout_bytes) == "started=1 operation=write result=-1 errno=" +
          std::to_string(EEXIST) + '\n');
    CHECK(read(written) == "canary");

    const release_fixtures::TemporaryDirectory outside;
    write(outside.path / "read", "synthetic outside");
    invalid(invoke(canary_app, {"read", (outside.path / "read").string()}));
    fs::create_directory_symlink(outside.path, fixture.path() / "outside");
    const auto escaped = invoke(canary_app, {"write", (fixture.path() / "outside/written").string()});
    CHECK(escaped.code == 1);
    CHECK_FALSE(fs::exists(outside.path / "written"));
    REQUIRE(fs::remove(profile / "read"));
    fs::create_symlink(outside.path / "read", profile / "read");
    const auto link = invoke(canary_app, {"read", (profile / "read").string()});
    CHECK(link.code == 1);
    CHECK(text(link.stdout_bytes).starts_with("started=1 operation=read result=-1 errno="));
}

TEST_CASE("canary connects only to a local fixture socket") {
    const platform::test::TempDirectory fixture("watchdog-linux-canary-");
    const auto path = fixture.path() / "fixture.sock";
    const io::UniqueFd listener(socket(AF_UNIX, SOCK_STREAM, 0));
    REQUIRE(listener);
    sockaddr_un address{};
    const auto name = path.string();
    REQUIRE(name.size() < sizeof(address.sun_path));
    const auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + name.size() + 1);
    address.sun_family = AF_UNIX;
#ifdef __APPLE__
    address.sun_len = static_cast<decltype(address.sun_len)>(length);
#endif
    std::memcpy(address.sun_path, name.c_str(), name.size() + 1);
    REQUIRE(bind(listener.get(), reinterpret_cast<sockaddr*>(&address), length) == 0);
    fs::permissions(path, fs::perms::owner_all);
    REQUIRE(listen(listener.get(), 1) == 0);
    const auto connected = invoke(canary_app, {"connect", path.string()});
    CHECK(connected.code == 0);
    CHECK(text(connected.stdout_bytes) == "started=1 operation=connect result=0 errno=0\n");
    fs::remove(path);
    const auto missing = invoke(canary_app, {"connect", path.string()});
    CHECK(missing.code == 1);
    CHECK(text(missing.stdout_bytes) == "started=1 operation=connect result=-1 errno=" +
          std::to_string(ENOENT) + '\n');
}

TEST_CASE("canary performs the inherited ping/pong round trip") {
    auto pair = platform::FdChannel::pair();
    REQUIRE(pair);
    REQUIRE(pair->first.set_deadline(3s));
    auto peer = std::async(std::launch::async, [channel = std::move(pair->first)] {
        std::array<char, 4> ping{};
        const auto fd = channel.native_handle();
        return recv(fd, ping.data(), ping.size(), MSG_WAITALL) == 4 &&
            std::string_view(ping.data(), ping.size()) == "ping" &&
            send(fd, "po", 2, 0) == 2 && send(fd, "ng", 2, 0) == 2;
    });
    const auto output = invoke(canary_app, {"fd", "+4"}, {}, std::move(pair->second).into_owned_fd(), 4);
    CHECK(output.code == 0);
    CHECK(text(output.stdout_bytes) == "started=1 operation=fd result=4 errno=0\n");
    CHECK(peer.get());
}

TEST_CASE("worker canary composes authenticated FD3 bootstrap and expects typed denial") {
    auto pair = platform::FdChannel::broker_pair();
    REQUIRE(pair);
    REQUIRE(pair->first.set_deadline(3s));
    const std::string nonce(64, 'c');
    auto peer = std::async(std::launch::async, [channel = std::move(pair->first), nonce] {
        const auto first = channel.recv_encoded();
        if (!first || first->descriptor) return false;
        const auto envelope = wire::decode_envelope(first->value);
        if (!envelope || envelope->id != 1) return false;
        const auto* bootstrap = std::get_if<wire::Bootstrap>(&envelope->request);
        if (bootstrap == nullptr || bootstrap->nonce != nonce) return false;
#ifdef __APPLE__
        constexpr const char* target = "macos-arm64";
        constexpr const char* execution = "mac";
#else
        constexpr const char* target = "linux-arm64";
        constexpr const char* execution = "pi";
#endif
        const auto handshake = wire::encode(wire::Reply{1, wire::BootstrapReply{
            std::string(40, 'a'), std::string(64, 'b'), target, execution, "helper", {"inspect"},
        }});
        if (!handshake || !channel.send_encoded(*handshake)) return false;
        const auto next = channel.recv_encoded();
        if (!next || next->descriptor) return false;
        const auto operation = wire::decode_envelope(next->value);
        if (!operation || operation->id != 2 ||
            !std::holds_alternative<wire::FixedGatewayListenerRead>(operation->request)) return false;
        const auto response = wire::encode(wire::Reply{2, wire::Error{"denied"}});
        return response && channel.send_encoded(*response);
    });
    const Environment env{{std::string(platform::WORKER_MARKER_ENV), "1"},
                          {std::string(platform::WORKER_NONCE_ENV), nonce}};
    const auto output = invoke(canary_app, {"broker-bootstrap"}, env,
                               std::move(pair->second).into_owned_fd(), platform::WORKER_CHANNEL_FD);
    CHECK(output.code == 0);
    CHECK(text(output.stdout_bytes) == "started=1 broker=bootstrap request=denied\n");
    CHECK(peer.get());
}

TEST_CASE("Linux canary distinguishes successful syscalls from filtered denials") {
    const Environment filtered{{"WATCHDOG_CANARY_SECCOMP", "1"}};
#ifdef __linux__
    for (const auto& operation : std::vector<std::vector<std::string>>{
             {"exec", "/usr/bin/true"}, {"socket"}, {"socketpair"},
         }) {
        const auto marker = "started=1 operation=" + operation.front();
        const auto allowed = invoke(canary_app, operation);
        CHECK(allowed.code == 0);
        CHECK(text(allowed.stdout_bytes) == marker + " result=0 errno=0\n");
        const auto denied = invoke(canary_app, operation, filtered);
        CHECK(denied.code == 1);
        CHECK(text(denied.stdout_bytes) == marker + " result=-1 errno=" + std::to_string(EPERM) + '\n');
    }
#else
    for (const std::string operation : {"socket", "socketpair"}) {
        invalid(invoke(canary_app, {operation}), operation + "_canary_requires_linux\n");
    }
    const auto unsupported = invoke(canary_app, {"exec", "/usr/bin/true"}, filtered);
    CHECK(unsupported.code == 65);
    CHECK(unsupported.stdout_bytes.empty());
    CHECK(text(unsupported.stderr_bytes) == "seccomp_unavailable\n");
#endif
}

TEST_CASE("Rust-only Tokio canary never reports a started C++ runtime") {
    const Environment filtered{{"WATCHDOG_CANARY_SECCOMP", "1"}};
    for (const auto& env : {Environment{}, filtered}) {
        const auto output = invoke(canary_app, {"tokio"}, env);
#ifdef __linux__
        CHECK(output.code == 65);
        CHECK(output.stdout_bytes.empty());
        CHECK(text(output.stderr_bytes) == "tokio_runtime_unavailable\n");
#else
        invalid(output, "tokio_canary_requires_linux\n");
#endif
    }
}

}  // TEST_SUITE

}  // namespace

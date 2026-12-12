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
#include <map>
#include <sys/socket.h>
#include <sys/stat.h>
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

void write_release_files(const fs::path& root, std::string_view policy) {
    fs::create_directories(root / "policies");
    fs::create_directories(root / "ops");
    const auto macho = release_fixtures::minimal_macho();
    for (const auto binary : {core::CONTROLLER_PROGRAM, core::HELPER_PROGRAM,
                              platform::WATCHDOG_OPS_PROGRAM, platform::CANARY_PROGRAM}) {
        write(root / binary, macho);
        fs::permissions(root / binary, fs::perms::owner_exec, fs::perm_options::add);
    }
    write(root / platform::BRIDGE_FILE, "fixture bridge\n");
    write(root / platform::NATIVE_CYCLE_PROGRAM, "fixture script\n");
    fs::permissions(root / platform::NATIVE_CYCLE_PROGRAM, fs::perms::owner_exec, fs::perm_options::add);
    write(root / "policies/read.sb", policy);
}

std::vector<std::string> fixture_manifest_args(const fs::path& root, const std::string& sha) {
    return {"manifest", root.string(), sha, std::string(40, 'b'), "fixture rustc", "fixture compiler",
            "fixture linker", std::string(64, 'c'), "macos-arm64"};
}

struct ReleaseFixture {
    fs::path root;
    std::string sha;
    std::string policy;
};

ReleaseFixture verified_release(const fs::path& home, char sha_digit, std::string_view policy_contents) {
    const std::string sha(40, sha_digit);
    const auto root = home / core::RELEASES_DIR / sha / "macos-arm64";
    write_release_files(root, policy_contents);
    const auto built = invoke(ops_app, fixture_manifest_args(root, sha));
    REQUIRE(built.code == 0);
    CHECK(built.stderr_bytes.empty());
    const auto policy = release_fixtures::take(platform::policy_hash(root));
    const auto verified = invoke(ops_app, {"verify", home.string(), sha, policy, "macos-arm64"});
    REQUIRE(verified.code == 0);
    CHECK(verified.stderr_bytes.empty());
    CHECK(verified.stdout_bytes == built.stdout_bytes);
    return {root, sha, policy};
}

std::vector<std::string> select_args(const fs::path& home, const ReleaseFixture& release,
                                     std::string_view expected_current) {
    return {"select", home.string(), release.sha, release.policy, "macos-arm64",
            std::string(expected_current), release.policy};
}

void selected(const core::ProcessOutput& output, const fs::path& root) {
    INFO(text(output.stderr_bytes));
    REQUIRE(output.code == 0);
    CHECK(output.stderr_bytes.empty());
    REQUIRE(root.is_absolute());
    CHECK(text(output.stdout_bytes) == root.native() + '\n');
}

struct FixtureEntry {
    mode_t mode;
    ino_t inode;
    time_t modified_seconds;
    long modified_nanoseconds;
    std::string bytes;

    bool operator==(const FixtureEntry&) const = default;
};

FixtureEntry snapshot_entry(const fs::path& path) {
    struct stat info{};
    REQUIRE(::lstat(path.c_str(), &info) == 0);
#ifdef __APPLE__
    const auto modified = info.st_mtimespec;
#else
    const auto modified = info.st_mtim;
#endif
    std::string bytes;
    if (S_ISLNK(info.st_mode)) {
        bytes = fs::read_symlink(path).native();
    } else if (S_ISREG(info.st_mode)) {
        bytes = read(path);
    } else {
        REQUIRE(S_ISDIR(info.st_mode));
    }
    return {info.st_mode, info.st_ino, modified.tv_sec, modified.tv_nsec, std::move(bytes)};
}

std::map<fs::path, FixtureEntry> snapshot_home(const fs::path& home) {
    std::map<fs::path, FixtureEntry> snapshot{{".", snapshot_entry(home)}};
    for (const auto& entry : fs::recursive_directory_iterator(home)) {
        snapshot.emplace(entry.path().lexically_relative(home), snapshot_entry(entry.path()));
    }
    return snapshot;
}

void refuses_selector(const fs::path& home, std::vector<std::string> args, std::string_view diagnostic) {
    const auto command = args.front();
    INFO(command << ' ' << diagnostic);
    const auto before = snapshot_home(home);
    invalid(invoke(ops_app, std::move(args)), diagnostic);
    CHECK(snapshot_home(home) == before);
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

TEST_CASE("offline operator validates command shape") {
    invalid(invoke(ops_app, {}), "usage: manifest|verify|select|rollback|abi|resource|bundle-manifest|bundle-verify\n");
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
}

TEST_CASE("select checks the pin shape and the closed target set before touching the home") {
    const release_fixtures::TemporaryDirectory fixture;
    const auto home = fixture.path.string();
    const std::string sha(40, 'a');
    const std::string policy(64, 'b');
    refuses_selector(fixture.path, {"select"}, "missing home\n");
    refuses_selector(fixture.path, {"select", home}, "missing sha\n");
    refuses_selector(fixture.path, {"select", home, sha}, "missing policy-sha256\n");
    refuses_selector(fixture.path, {"select", home, sha, policy}, "invalid target\n");
    refuses_selector(fixture.path, {"select", home, sha, policy, "linux-x86_64", "-", policy},
                     "invalid target\n");
    refuses_selector(fixture.path, {"select", home, sha, policy, "linux-arm64"}, "missing policy-sha256\n");
    refuses_selector(fixture.path, {"select", home, sha, policy, "linux-arm64", "-"}, "missing policy-sha256\n");
    for (const auto& bad_sha : {std::string(39, 'a'), std::string(40, 'A'), std::string(40, 'g')}) {
        CAPTURE(bad_sha);
        refuses_selector(fixture.path, {"select", home, bad_sha, policy, "linux-arm64", "-", policy},
                         "release Git SHA must be a full lowercase 40-character SHA\n");
    }
    for (const auto& bad_policy : {std::string(63, 'a'), std::string(64, 'A'), std::string(64, 'g')}) {
        CAPTURE(bad_policy);
        refuses_selector(fixture.path, {"select", home, sha, bad_policy, "macos-arm64", "-", policy},
                         "policy hash must be a full lowercase 64-character SHA-256\n");
    }
    refuses_selector(fixture.path, {"rollback"}, "missing home\n");
}

TEST_CASE("valid selector commands refuse an uninstalled home without creating a release base") {
    const release_fixtures::TemporaryDirectory fixture;
    const auto home = fixture.path.string();
    const std::string sha(40, 'a');
    const std::string policy(64, 'b');
    for (const auto& args : std::vector<std::vector<std::string>>{
             {"select", home, sha, policy, "linux-arm64", "-", policy}, {"rollback", home, "-"},
         }) {
        CAPTURE(args.front());
        const auto result = invoke(ops_app, args);
        CHECK(result.code == 64);
        CHECK(result.stdout_bytes.empty());
        CHECK_FALSE(result.stderr_bytes.empty());
        CHECK(fs::is_empty(fixture.path));
    }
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
    write_release_files(root, "fixture policy\n");
    const auto manifest_args = fixture_manifest_args(root, sha);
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

    auto wrong_arch = release_fixtures::minimal_macho();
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

TEST_CASE("offline operator selects two verified releases and rolls back with both policy forms") {
    const release_fixtures::TemporaryDirectory fixture;
    const auto home = fs::absolute(fixture.path);
    const auto base = (home / core::RELEASES_DIR).parent_path();
    const auto current = base / platform::CURRENT_LINK;
    const auto previous = base / platform::PREVIOUS_LINK;
    const auto first = verified_release(home, '1', "first policy\n");
    const auto second = verified_release(home, '2', "second policy\n");
    REQUIRE(first.policy != second.policy);

    auto initial = select_args(home, first, "-");
    initial.push_back("unused");
    selected(invoke(ops_app, std::move(initial)), first.root);
    CHECK(fs::read_symlink(current).native() == first.root.native());
    CHECK(fs::symlink_status(previous).type() == fs::file_type::not_found);
    REQUIRE(fs::is_regular_file(base / platform::DELIVERY_LOCK));
    refuses_selector(home, {"rollback", home.string(), first.root.native()},
                     "release selector precondition changed\n");
    refuses_selector(home, select_args(home, second, second.root.native()),
                     "release selector precondition changed\n");
    refuses_selector(home, select_args(home, second, "none"), "release selector precondition changed\n");
    auto wrong_policy = select_args(home, second, first.root.native());
    wrong_policy.back() = first.policy;
    refuses_selector(home, std::move(wrong_policy), "release file hash differs: expected policy\n");
    refuses_selector(home, {"select", home.string(), second.sha, first.policy, "macos-arm64",
                             first.root.native(), first.policy},
                     "release manifest is invalid: identity differs from release pin or ABI policy\n");

    selected(invoke(ops_app, select_args(home, second, first.root.native())), second.root);
    CHECK(fs::read_symlink(current).native() == second.root.native());
    CHECK(fs::read_symlink(previous).native() == first.root.native());
    refuses_selector(home, {"rollback", home.string(), first.root.native(), first.policy},
                     "release selector precondition changed\n");
    refuses_selector(home, {"rollback", home.string()}, "release selector precondition changed\n");
    for (const auto& policy : {second.policy, std::string{}}) {
        refuses_selector(home, {"rollback", home.string(), second.root.native(), policy},
                         "release file hash differs: rollback policy\n");
    }

    REQUIRE(fs::remove(previous));
    fs::create_symlink(fs::path(".") / first.root.lexically_relative(base), previous);
    selected(invoke(ops_app, {"rollback", home.string(), second.root.native(), first.policy, "unused"}), first.root);
    CHECK(fs::read_symlink(current).native() == first.root.native());
    CHECK(fs::read_symlink(previous).native() == second.root.native());
    selected(invoke(ops_app, {"rollback", home.string(), first.root.native()}), second.root);
    CHECK(fs::read_symlink(current).native() == second.root.native());
    CHECK(fs::read_symlink(previous).native() == first.root.native());
}

TEST_CASE("selectors reject copied or aliased predecessors and changed release bytes") {
    const release_fixtures::TemporaryDirectory fixture;
    const auto home = fs::absolute(fixture.path);
    const auto base = (home / core::RELEASES_DIR).parent_path();
    const auto previous = base / platform::PREVIOUS_LINK;
    const auto first = verified_release(home, '3', "first policy\n");
    const auto second = verified_release(home, '4', "second policy\n");
    selected(invoke(ops_app, select_args(home, first, "none")), first.root);
    selected(invoke(ops_app, select_args(home, second, first.root.native())), second.root);
    const std::vector<std::string> rollback{"rollback", home.string(), second.root.native(), first.policy};

    const auto copy = base / "unverified-copy";
    fs::create_directory(copy);
    REQUIRE(fs::copy_file(first.root / platform::MANIFEST_FILE, copy / platform::MANIFEST_FILE));
    CHECK(read(copy / platform::MANIFEST_FILE) == read(first.root / platform::MANIFEST_FILE));
    const auto alias = base / "release-alias";
    fs::create_symlink(first.root, alias);
    for (const auto& target : {copy, alias}) {
        CAPTURE(target);
        REQUIRE(fs::remove(previous));
        fs::create_symlink(target, previous);
        refuses_selector(home, rollback, "release selector precondition changed\n");
    }

    REQUIRE(fs::remove(previous));
    fs::create_symlink(first.root, previous);
    write(first.root / platform::BRIDGE_FILE, "Fixture bridge\n");
    const auto diagnostic = "release file hash differs: ops/gateway-repair-bridge.mjs\n";
    refuses_selector(home, rollback, diagnostic);
    refuses_selector(home, select_args(home, first, second.root.native()), diagnostic);
}

TEST_CASE("selector verifier never executes the operator in current or a candidate") {
    const platform::test::TempDirectory fixture("watchdog-verifier-");
    const auto home = fixture.path() / "home";
    const auto first = verified_release(home, '5', "first policy\n");
    const auto second = verified_release(home, '6', "second policy\n");
    const auto first_ops = first.root / platform::WATCHDOG_OPS_PROGRAM;
    const auto second_ops = second.root / platform::WATCHDOG_OPS_PROGRAM;

    const auto marker = fixture.path() / "verifier-ran";
    const auto trap = "#!/bin/sh\n: > '" + marker.native() + "'\n";
    const auto control = fixture.path() / "verifier-trap";
    write(control, trap);
    fs::permissions(control, fs::perms::owner_exec, fs::perm_options::add);
    REQUIRE(invoke(control, {}).code == 0);
    REQUIRE(fs::is_regular_file(marker));
    REQUIRE(fs::remove(marker));

    selected(invoke(ops_app, select_args(home, first, "-")), first.root);
    write(first_ops, trap);
    selected(invoke(ops_app, select_args(home, second, first.root.native())), second.root);
    const std::vector<std::string> rollback{"rollback", home.string(), second.root.native(), first.policy};
    const auto diagnostic = "release file hash differs: watchdog-native-ops\n";
    refuses_selector(home, rollback, diagnostic);

    write(first_ops, release_fixtures::minimal_macho());
    write(second_ops, trap);
    selected(invoke(ops_app, rollback), first.root);
    refuses_selector(home, select_args(home, second, first.root.native()), diagnostic);
    CHECK_FALSE(fs::exists(marker));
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

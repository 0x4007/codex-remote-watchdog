#include "../platform/socket_fixture.hpp"
#include "../../src/broker/home_detail.hpp"
#include "watchdog/io/process.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

namespace watchdog::platform::tests {
namespace {

using core::RuntimeError;
using namespace std::chrono_literals;
namespace hd = home_detail;

void expect_denied(const auto& result) {
    REQUIRE_FALSE(result);
    CHECK(result.error() == RuntimeError::denied);
}

struct stat info(const fs::path& path) {
    struct stat status{};
    REQUIRE(::lstat(path.c_str(), &status) == 0);
    return status;
}

TEST_CASE("ownership_guard_rejects_a_mismatched_uid") {
    const TempDir fixture("wd-socket-owner");
    const auto file = fixture.path / "owned";
    write(file, "fixture");
    const auto metadata = info(file);
    CHECK(hd::require_owned(metadata, ::geteuid()));
    expect_denied(hd::require_owned(metadata, ::geteuid() + 1));
}

TEST_CASE("pid_record_recheck_detects_a_changed_pid") {
    const TempDir fixture("wd-socket-pid");
    const auto path = fixture.path / "app-server.pid";
    const auto first = static_cast<std::uint32_t>(::getpid());
    const auto second = first + 1;
    write(path, "{\"pid\":" + std::to_string(first) + "}");
    auto result = hd::read_pid_record_matching(path, first);
    REQUIRE(result);
    CHECK(*result == first);
    write(path, "{\"pid\":" + std::to_string(second) + "}");
    expect_denied(hd::read_pid_record_matching(path, first));
    result = hd::read_pid_record(path);
    REQUIRE(result);
    CHECK(*result == second);
    CHECK(hd::read_pid_record_matching(path, second));
}

TEST_CASE("missing_record_is_classified_only_on_linux") {
    const TempDir fixture("wd-socket-missing-record");
    const auto path = fixture.path / "app-server.pid";
#ifdef __linux__
    const auto original = hd::read_record_evidence(path);
    REQUIRE(original);
    CHECK_FALSE(original->has_value());
#else
    expect_denied(hd::read_record_evidence(path));
#endif
    write(path, "not-json");
    expect_denied(hd::read_record_evidence(path));
#ifdef __linux__
    REQUIRE(fs::remove(path));
    const auto missing = hd::record_is_missing(path);
    REQUIRE(missing);
    CHECK(*missing);
    write(path, R"({"pid":431})");
    const auto present = hd::record_is_missing(path);
    REQUIRE(present);
    CHECK_FALSE(*present);
    const auto record = hd::read_record_evidence(path);
    REQUIRE(record);
    REQUIRE(record->has_value());
    CHECK((*record)->pid == 431);
#endif
}

TEST_CASE("identity_recheck_rejects_parent_link_and_socket_changes") {
    const TempDir fixture("wd-socket-identity");
    const auto parent = fixture.path / "parent";
    fs::create_directory(parent);
    REQUIRE(::chmod(parent.c_str(), 0700) == 0);
    const auto socket = parent / "socket";
    auto initial = unix_listener(socket);
    const auto selected = fixture.path / "selected";
    fs::create_symlink(socket, selected);
    const hd::SocketIdentity identity{socket, fs::canonical(socket), parent,
        hd::NodeIdentity::from_metadata(info(selected)), hd::NodeIdentity::from_metadata(info(parent)),
        hd::NodeIdentity::from_metadata(info(socket))};
    CHECK(hd::recheck_external_identity(selected, identity));

    REQUIRE(::chmod(parent.c_str(), 0777) == 0);
    expect_denied(hd::recheck_external_identity(selected, identity));
    REQUIRE(::chmod(parent.c_str(), 0700) == 0);

    const auto other = parent / "other";
    auto other_listener = unix_listener(other);
    REQUIRE(fs::remove(selected));
    fs::create_symlink(other, selected);
    expect_denied(hd::recheck_external_identity(selected, identity));
    REQUIRE(fs::remove(selected));
    fs::create_symlink(socket, selected);

    REQUIRE(fs::remove(socket));
    auto replacement = unix_listener(socket);
    expect_denied(hd::recheck_external_identity(selected, identity));
}

TEST_CASE("pid_record_must_be_a_private_regular_file") {
    const TempDir fixture("wd-socket-pid-file");
    const auto path = fixture.path / "app-server.pid";
    write(path, "{\"pid\":" + std::to_string(::getpid()) + "}", 0622);
    expect_denied(hd::read_pid_record(path));
    REQUIRE(::chmod(path.c_str(), 0600) == 0);
    const auto link = fixture.path / "linked.pid";
    fs::create_symlink(path, link);
    expect_denied(hd::read_pid_record(link));
}

class BacklogExternal {
public:
    explicit BacklogExternal(const fs::path& fixture) {
        for (std::uint32_t offset = 1; offset < 1000; ++offset) {
            const auto marker = (static_cast<std::uint32_t>(::getpid()) + 10'000 + offset) % MAX_PLATFORM_PID;
            if (marker == 0) {
                continue;
            }
            const fs::path candidate = "/tmp/codex-daemon-" + std::to_string(marker);
            if (::mkdir(candidate.c_str(), 0700) == 0) {
                directory_ = candidate;
                std::ofstream manifest(fixture / "externals", std::ios::app);
                REQUIRE(manifest);
                manifest << directory_.string() << '\n';
                return;
            }
            REQUIRE(errno == EEXIST);
        }
        FAIL("no task-owned external fixture directory");
    }
    ~BacklogExternal() {
        std::error_code ignored;
        fs::remove_all(directory_, ignored);
    }
    BacklogExternal(const BacklogExternal&) = delete;
    BacklogExternal& operator=(const BacklogExternal&) = delete;
    const fs::path& directory() const { return directory_; }

private:
    fs::path directory_;
};

io::UniqueFd backlog_connection(const fs::path& path) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const auto& name = path.native();
    REQUIRE(name.size() < sizeof(address.sun_path));
    name.copy(address.sun_path, name.size());
    const auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + name.size() + 1);
#ifdef __APPLE__
    address.sun_len = static_cast<decltype(address.sun_len)>(length);
#endif
    io::UniqueFd socket(::socket(AF_UNIX, SOCK_STREAM, 0));
    REQUIRE(socket);
    REQUIRE(::fcntl(socket.get(), F_SETFL, O_NONBLOCK) == 0);
    if (::connect(socket.get(), reinterpret_cast<const sockaddr*>(&address), length) == 0) {
        return socket;
    }
    if (errno == EINPROGRESS) {
        pollfd item{socket.get(), POLLOUT, 0};
        int pending_error = 0;
        socklen_t error_length = sizeof(pending_error);
        if (::poll(&item, 1, 5) > 0
            && ::getsockopt(socket.get(), SOL_SOCKET, SO_ERROR, &pending_error, &error_length) == 0
            && pending_error == 0) {
            return socket;
        }
    }
    return io::UniqueFd();
}

std::size_t descriptor_count() {
    return static_cast<std::size_t>(std::distance(fs::directory_iterator("/dev/fd"),
                                                  fs::directory_iterator()));
}

TEST_CASE("backlog_socket_connect_child") {
    const auto* value = std::getenv("WATCHDOG_BACKLOG_FIXTURE");
    if (!value) {
        return;
    }
    const fs::path fixture(value);
    for (int branch = 0; branch < 4; ++branch) {
#ifndef __linux__
        if (branch == 3) {
            continue;
        }
#endif
        CAPTURE(branch);
        const auto home = fixture / ("h" + std::to_string(branch));
        const auto selected = core::profile_socket(home, id("primary"));
        fs::create_directories(selected.parent_path());
        std::optional<BacklogExternal> external;
        if (branch >= 2) {
            external.emplace(fixture);
        }
        const auto target = external ? external->directory() / "0011223344556677"
            : branch == 1 ? home / "real.sock" : selected;
        auto listener = unix_listener(target);
        REQUIRE(::listen(listener.get(), 1) == 0);
        if (branch != 0) {
            fs::create_symlink(target, selected);
        }
        if (branch == 2) {
            write(home / ".codex/app-server-daemon/app-server.pid",
                  "{\"pid\":" + std::to_string(::getpid()) + "}");
        }
        std::vector<io::UniqueFd> held;
        bool saturated = false;
        for (int attempt = 0; attempt < 128; ++attempt) {
            auto stream = backlog_connection(target);
            if (!stream) {
                saturated = true;
                break;
            }
            held.push_back(std::move(stream));
        }
        REQUIRE(saturated);
        const auto grant = grant_for_fixture(home, fixture_target(), PlatformRole::helper,
                                             verb(core::Verb::probe), {home}, {});
        const auto descriptors = descriptor_count();
        const auto before = std::chrono::steady_clock::now();
        const auto result = hd::connect_profile_socket_with_deadline(grant, id("primary"), 40ms);
        REQUIRE_FALSE(result);
        CHECK((result.error() == RuntimeError::deadline || result.error() == RuntimeError::io));
        CHECK(std::chrono::steady_clock::now() - before < 300ms);
        CHECK(descriptor_count() == descriptors);
        held.clear();
        listener.reset();
        REQUIRE(fs::remove(target));
        auto replacement = unix_listener(target);
        REQUIRE(replacement);
    }
}

fs::path executable() {
#ifdef __APPLE__
    std::uint32_t size = 0;
    static_cast<void>(::_NSGetExecutablePath(nullptr, &size));
    std::string path(size, '\0');
    REQUIRE(::_NSGetExecutablePath(path.data(), &size) == 0);
    path.resize(std::char_traits<char>::length(path.c_str()));
    return fs::canonical(path);
#else
    return fs::read_symlink("/proc/self/exe");
#endif
}

void cleanup_externals(const fs::path& fixture) {
    std::ifstream manifest(fixture / "externals");
    constexpr std::string_view prefix = "/tmp/codex-daemon-";
    std::string directory;
    while (std::getline(manifest, directory)) {
        const auto digits = std::string_view(directory).substr(prefix.size());
        REQUIRE(directory.starts_with(prefix));
        REQUIRE_FALSE(digits.empty());
        REQUIRE(digits.find_first_not_of("0123456789") == std::string_view::npos);
        fs::remove_all(directory);
    }
}

TEST_CASE("every_socket_connect_branch_is_bounded_on_current_thread") {
    const TempDir fixture("wd-backlog");
    const auto result = io::run_bounded(core::ProcessSpec{
        executable(), {"--test-case=backlog_socket_connect_child", "--no-colors"},
        2s, std::nullopt, 16 * 1024,
        std::map<std::string, std::string>{{"WATCHDOG_BACKLOG_FIXTURE", fixture.path.string()}}});
    cleanup_externals(fixture.path);
    REQUIRE(result);
    INFO(std::string(result->stdout_bytes.begin(), result->stdout_bytes.end()));
    INFO(std::string(result->stderr_bytes.begin(), result->stderr_bytes.end()));
    CHECK_FALSE(result->timed_out);
    CHECK(result->code == 0);
}

TEST_CASE("pending_connection_obeys_deadline_while_executor_keeps_polling") {
    int descriptors[2];
    REQUIRE(::pipe(descriptors) == 0);
    io::UniqueFd read_end(descriptors[0]);
    io::UniqueFd write_end(descriptors[1]);
    // With no bytes written and the writer open, the wait must time out.
    const auto started = std::chrono::steady_clock::now();
    auto timer = std::async(std::launch::async, [] {
        std::this_thread::sleep_for(10ms);
        return std::chrono::steady_clock::now();
    });
    const auto result = hd::wait_for_connect(read_end.get(), started + 40ms);
    REQUIRE_FALSE(result);
    CHECK(result.error() == RuntimeError::deadline);
    CHECK(timer.get() - started < 150ms);
    CHECK(std::chrono::steady_clock::now() - started < 150ms);
}

}  // namespace
}  // namespace watchdog::platform::tests

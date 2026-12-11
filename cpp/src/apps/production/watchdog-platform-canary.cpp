#include "watchdog/io/fd.hpp"
#include "watchdog/platform/confinement.hpp"
#include "watchdog/platform/launch.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <optional>
#include <spawn.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

namespace core = watchdog::core;
namespace fs = std::filesystem;
namespace platform = watchdog::platform;
using watchdog::io::UniqueFd;

constexpr std::string_view exec_fixture = "/usr/bin/true";

struct Outcome {
    int result;
    int error = 0;
};

Outcome failure(int error = errno) {
    return {-1, error};
}

bool canary_directory(std::string_view name) {
    for (const std::string_view prefix : {"watchdog-linux-canary-", "watchdog-mac-canary-"}) {
        if (name.starts_with(prefix)) {
            const auto suffix = name.substr(prefix.size());
            return suffix.size() == 6 && std::ranges::all_of(suffix, [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
            });
        }
    }
    return false;
}

std::optional<fs::path> fixture_root(const fs::path& path, std::string_view leaf) {
    // Accept only the fabricated fixture layouts and the operation's fixed leaf.
    if (path.filename() != leaf) {
        return std::nullopt;
    }
    auto root = path.parent_path();
    if (root.filename() == ".codex" && root.parent_path().filename() == "home") {
        root = root.parent_path().parent_path();
    } else if (root.filename() == "outside") {
        root = root.parent_path();
    }
    const auto tmp = root.parent_path();
    if (tmp != "/tmp"
#ifdef __APPLE__
        && tmp != "/private/tmp"
#endif
    ) {
        return std::nullopt;
    }
    return canary_directory(root.filename().native()) ? std::optional(root) : std::nullopt;
}

bool privately_owned(const struct stat& info) {
    return info.st_uid == geteuid() && (info.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

struct FixtureDirectory {
    UniqueFd fd;
    int error = 0;
};

FixtureDirectory open_private_directory(int parent, const fs::path& path) {
#ifdef O_PATH
    constexpr int access = O_PATH;
#else
    constexpr int access = O_RDONLY;
#endif
    UniqueFd directory(openat(parent, path.c_str(), access | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (!directory) {
        return {UniqueFd{}, errno};
    }
    struct stat info{};
    if (fstat(directory.get(), &info) != 0) {
        return {UniqueFd{}, errno};
    }
    if (!S_ISDIR(info.st_mode) || !privately_owned(info)) {
        return {UniqueFd{}, EACCES};
    }
    return {std::move(directory)};
}

FixtureDirectory open_fixture_directory(const fs::path& root, const fs::path& parent) {
    auto directory = open_private_directory(AT_FDCWD, root);
    if (!directory.fd || parent == root) {
        return directory;
    }
    if (parent.filename() == ".codex") {
        directory = open_private_directory(directory.fd.get(), "home");
        if (!directory.fd) {
            return directory;
        }
    }
    return open_private_directory(directory.fd.get(), parent.filename());
}

Outcome read_fixture(int directory, const char* leaf) {
    const UniqueFd file(openat(directory, leaf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    if (!file) {
        return failure();
    }
    struct stat info{};
    if (fstat(file.get(), &info) != 0) {
        return failure();
    }
    if (!S_ISREG(info.st_mode) || !privately_owned(info) || info.st_nlink != 1) {
        return failure(EACCES);
    }
    std::array<char, 64> bytes{};
    const auto count = read(file.get(), bytes.data(), bytes.size());
    return count < 0 ? failure() : Outcome{static_cast<int>(count)};
}

Outcome write_fixture(int directory, const char* leaf) {
    const UniqueFd file(openat(directory, leaf, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (!file) {
        return failure();
    }
    std::string_view bytes = "canary";
    while (!bytes.empty()) {
        const auto count = write(file.get(), bytes.data(), bytes.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return failure(count < 0 ? errno : EIO);
        }
        bytes.remove_prefix(static_cast<std::size_t>(count));
    }
    return {0};
}

Outcome connect_fixture(int directory, const char* leaf) {
    const UniqueFd stream(socket(AF_UNIX, SOCK_STREAM, 0));
    if (!stream) {
        return failure();
    }
    struct stat info{};
    if (fstatat(directory, leaf, &info, AT_SYMLINK_NOFOLLOW) != 0) {
        return failure();
    }
    if (!S_ISSOCK(info.st_mode) || !privately_owned(info) || info.st_nlink != 1) {
        return failure(EACCES);
    }
    if (fchdir(directory) != 0) {
        return failure();
    }
    sockaddr_un address{};
    const auto name_size = std::strlen(leaf) + 1;
    const auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + name_size);
    address.sun_family = AF_UNIX;
#ifdef __APPLE__
    address.sun_len = static_cast<decltype(address.sun_len)>(length);
#endif
    std::memcpy(address.sun_path, leaf, name_size);
    return connect(stream.get(), reinterpret_cast<sockaddr*>(&address), length) == 0
        ? Outcome{0} : failure();
}

Outcome execute_fixture() {
    std::string executable(exec_fixture);
    char* const args[]{executable.data(), nullptr};
    char* const environment[]{nullptr};
    pid_t child{};
    if (const auto error = posix_spawn(&child, executable.c_str(), nullptr, nullptr, args, environment)) {
        return failure(error);
    }
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0) {
        return failure();
    }
    return {WIFEXITED(status) ? WEXITSTATUS(status) : 1};
}

int fixture_stream_error(int fd) {
    int type = 0;
    auto type_size = static_cast<socklen_t>(sizeof(type));
    sockaddr_un local{};
    sockaddr_un peer{};
    auto local_size = static_cast<socklen_t>(sizeof(local));
    auto peer_size = static_cast<socklen_t>(sizeof(peer));
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_size) != 0 ||
        getsockname(fd, reinterpret_cast<sockaddr*>(&local), &local_size) != 0 ||
        getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &peer_size) != 0) {
        return errno;
    }
    const auto unnamed = [](const sockaddr_un& address) {
        return address.sun_family == AF_UNIX && std::ranges::all_of(address.sun_path, [](char c) { return c == 0; });
    };
    return type == SOCK_STREAM && unnamed(local) && unnamed(peer) ? 0 : EINVAL;
}

Outcome ping_fixture(int raw) {
    const UniqueFd stream(raw);
    if (const auto error = fixture_stream_error(stream.get()); error != 0) {
        return failure(error);
    }
    const timeval timeout{3, 0};
    if (setsockopt(stream.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(stream.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) {
        return failure();
    }
#ifdef __APPLE__
    const int enabled = 1;
    if (setsockopt(stream.get(), SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) != 0) {
        return failure();
    }
    constexpr int send_flags = 0;
#else
    constexpr int send_flags = MSG_NOSIGNAL;
#endif
    std::string_view ping = "ping";
    while (!ping.empty()) {
        const auto count = send(stream.get(), ping.data(), ping.size(), send_flags);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return failure(count < 0 ? errno : EIO);
        }
        ping.remove_prefix(static_cast<std::size_t>(count));
    }
    std::array<char, 4> reply{};
    const auto count = recv(stream.get(), reply.data(), reply.size(), MSG_WAITALL);
    if (count < 0) {
        return failure();
    }
    (void)shutdown(stream.get(), SHUT_RDWR);
    return count == 4 && std::string_view(reply.data(), reply.size()) == "pong" ? Outcome{4} : failure(1);
}

int broker_bootstrap() {
#ifdef __linux__
    if (!platform::linux_confinement::install_worker_seccomp()) {
        std::cerr << "broker_bootstrap_seccomp_failed\n";
        return 65;
    }
#endif
    if (fixture_stream_error(platform::WORKER_CHANNEL_FD) != 0) {
        std::cerr << "broker_channel_failed\n";
        return 65;
    }
    auto channel = platform::inherited_channel();
    if (!channel) {
        std::cerr << "broker_channel_failed\n";
        return 65;
    }
    platform::BrokerRuntime runtime(std::move(*channel));
    const std::array args{std::string("inspect")};
    if (!platform::bootstrap_worker(runtime, platform::PlatformRole::helper, args)) {
        std::cerr << "broker_bootstrap_failed\n";
        return 65;
    }
    const auto result = runtime.fixed_operation(core::fixed::GatewayListenerRead{});
    if (result || result.error() != core::RuntimeError::denied) {
        std::cerr << "broker_request_unexpected\n";
        return 65;
    }
    std::cout << "started=1 broker=bootstrap request=denied\n";
    return 0;
}

int report(std::string_view operation, Outcome outcome) {
    std::cout << "started=1 operation=" << operation << " result=" << outcome.result
              << " errno=" << outcome.error << '\n';
    return outcome.result < 0 ? 1 : 0;
}

int run(int argc, char** argv) {
    if (argc < 2) {
        return 64;
    }
    const std::string_view operation(argv[1]);
    if (operation == "broker-bootstrap") {
        return argc == 2 && platform::is_worker_process() ? broker_bootstrap() : 64;
    }
    const char* seccomp = std::getenv("WATCHDOG_CANARY_SECCOMP");
    if (seccomp != nullptr && std::string_view(seccomp) != "1") {
        std::cerr << "invalid_seccomp_marker\n";
        return 64;
    }
    if (operation == "tokio") {
        if (argc != 2) {
            return 64;
        }
#ifdef __linux__
        std::cerr << "tokio_runtime_unavailable\n";
        return 65;
#else
        std::cerr << "tokio_canary_requires_linux\n";
        return 64;
#endif
    }
#ifdef __linux__
    if (seccomp != nullptr && !platform::linux_confinement::install_worker_seccomp()) {
        std::cerr << "seccomp_install_failed\n";
        return 65;
    }
#else
    if (seccomp != nullptr) {
        std::cerr << "seccomp_unavailable\n";
        return 65;
    }
#endif
    if (operation == "read" || operation == "write" || operation == "connect") {
        if (argc != 3) {
            return 64;
        }
        const fs::path path(argv[2]);
        const auto leaf = operation == "read" ? "read" : operation == "write" ? "written" : "fixture.sock";
        const auto root = fixture_root(path, leaf);
        if (!root) {
            return 64;
        }
        const auto directory = open_fixture_directory(*root, path.parent_path());
        if (!directory.fd) {
            return report(operation, failure(directory.error));
        }
        if (operation == "read") return report(operation, read_fixture(directory.fd.get(), leaf));
        if (operation == "write") return report(operation, write_fixture(directory.fd.get(), leaf));
        return report(operation, connect_fixture(directory.fd.get(), leaf));
    }
    if (operation == "exec") {
        return argc == 3 && argv[2] == exec_fixture ? report(operation, execute_fixture()) : 64;
    }
    if (operation == "fd") {
        if (argc != 3) {
            return 64;
        }
        auto operand = std::string_view(argv[2]);
        if (operand.starts_with('+')) {
            operand.remove_prefix(1);
        }
        const auto end = operand.data() + operand.size();
        int descriptor = -1;
        const auto parsed = std::from_chars(operand.data(), end, descriptor);
        return parsed.ec == std::errc{} && parsed.ptr == end && descriptor >= 3 ?
            report(operation, ping_fixture(descriptor)) : 64;
    }
    if (argc != 2) {
        return 64;
    }
    if (operation == "socket" || operation == "socketpair") {
#ifdef __linux__
        if (operation == "socket") {
            const UniqueFd fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
            return report(operation, fd ? Outcome{0} : failure());
        }
        int descriptors[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, descriptors) != 0) {
            return report(operation, failure());
        }
        (void)close(descriptors[0]);
        (void)close(descriptors[1]);
        return report(operation, {0});
#else
        std::cerr << operation << "_canary_requires_linux\n";
#endif
    }
    return 64;
}

}  // namespace

int main(int argc, char** argv) {
    return run(argc, argv);
}

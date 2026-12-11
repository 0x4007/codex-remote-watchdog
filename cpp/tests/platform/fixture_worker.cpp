#include "watchdog/io/fd.hpp"
#include "watchdog/platform/broker.hpp"
#include "watchdog/platform/confinement.hpp"
#include "watchdog/platform/launch.hpp"
#include "watchdog/state/state.hpp"

#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#ifdef __linux__
#include <linux/sched.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#endif

namespace {

namespace fs = std::filesystem;
namespace platform = watchdog::platform;
namespace core = watchdog::core;
namespace state = watchdog::state;
using watchdog::io::UniqueFd;
using namespace std::chrono_literals;

constexpr std::string_view lock_marker = "controller-lock-proof ";

void emit_lock(core::JsonObject fields) {
    std::cout << lock_marker << core::serialize_json(std::move(fields)) << '\n';
}

int lock_engine(core::ExecutionTarget target, core::RuntimePort&) {
#ifdef __APPLE__
    constexpr bool seccomp = false;
    const auto expected = core::ExecutionTarget::remote(core::HostId::mac);
#else
    constexpr bool seccomp = true;
    const auto expected = core::ExecutionTarget::local_pi();
#endif
    const char* home = std::getenv("HOME");
    if (target != expected || home == nullptr) {
        return 65;
    }
    const state::FileStateStore store(state::watchdog_paths(home));
    std::ifstream mode_file(store.paths().root / "fixture-mode");
    const std::string mode((std::istreambuf_iterator<char>(mode_file)), {});
    emit_lock({{"stage", "started"}, {"role", "controller"}, {"args", "empty"},
               {"seccomp", seccomp}, {"mode", mode}});
    if (mode == "free") {
        const auto path = store.paths().root / state::CYCLE_LOCK_FILE;
        struct stat before {};
        {
            const auto first = store.acquire_lock(0);
            const auto second = store.acquire_lock(0);
            if (!first || first->status() != state::WatchdogLockStatus::held || !second ||
                !second->is_busy() || lstat(path.c_str(), &before) != 0) {
                return 65;
            }
        }
        struct stat after {};
        {
            const auto replacement = store.acquire_lock(0);
            if (!replacement || replacement->status() != state::WatchdogLockStatus::held ||
                lstat(path.c_str(), &after) != 0 || before.st_dev != after.st_dev ||
                before.st_ino != after.st_ino) {
                return 65;
            }
        }
        if (!fs::is_regular_file(path)) {
            return 65;
        }
        emit_lock({{"stage", "acquired"}, {"second", "busy"}, {"reacquired", true},
                   {"permanent", true}, {"device", after.st_dev}, {"inode", after.st_ino},
                   {"mode", after.st_mode & 0777U}, {"uid", after.st_uid}, {"nlink", after.st_nlink}});
        return 0;
    }
    const auto result = store.acquire_lock(0);
    if (mode == "held" && result && result->is_busy()) {
        emit_lock({{"stage", "host-held-busy"}});
        return 0;
    }
    if (mode == "denied" && !result && result.error().kind == state::StateErrorKind::io) {
        const auto error = result.error().io_error.value();
        if (error == EACCES || error == EPERM || error == EROFS) {
            emit_lock({{"stage", "write-root-denied"}, {"errno", error}});
            return 0;
        }
    }
    return 65;
}

bool broker_dispatch_requested(std::span<const std::string> args, bool marker) {
    return marker && !args.empty() && args.front() == "broker-bootstrap";
}

int broker_bootstrap() {
#ifdef __linux__
    if (!platform::linux_confinement::install_worker_seccomp()) {
        std::cerr << "broker_bootstrap_seccomp_failed\n";
        return 65;
    }
#endif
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
    const auto effect = runtime.fixed_operation(core::fixed::GatewayListenerRead{});
    if (effect || effect.error() != core::RuntimeError::denied) {
        std::cerr << "broker_request_unexpected\n";
        return 65;
    }
    std::cout << "started=1 broker=bootstrap request=denied\n";
    return 0;
}

#ifndef NDEBUG
int backpressure_child() {
    auto channel = platform::inherited_channel();
    if (!channel) {
        return 65;
    }
    platform::BrokerRuntime runtime(std::move(*channel));
    const std::array args{std::string("gateway-pool-repair")};
    if (!platform::bootstrap_worker(runtime, platform::PlatformRole::helper, args) ||
        !runtime.send_gateway_auth_status_without_receive()) {
        return 65;
    }
    const char* home = std::getenv("HOME");
    if (home == nullptr) {
        return 65;
    }
    const auto marker = fs::path(home) / ".codex/.watchdog-backpressure-request-sent";
    std::ofstream output(marker, std::ios::binary);
    output << "request-sent\n";
    output.close();
    if (!output) {
        return 65;
    }
    std::this_thread::sleep_for(30s);
    return 0;
}
#endif

#ifdef __linux__
int clone_canary() {
    constexpr std::array flags{CLONE_NEWUSER, CLONE_NEWNS, CLONE_NEWNET, CLONE_NEWPID,
                               CLONE_NEWIPC, CLONE_NEWUTS, CLONE_NEWCGROUP, CLONE_NEWTIME};
    for (const auto flag : flags) {
        const auto child = syscall(SYS_clone, flag | SIGCHLD, nullptr, nullptr, nullptr, 0);
        if (child == 0) {
            _exit(0);
        }
        if (child > 0) {
            (void)waitpid(static_cast<pid_t>(child), nullptr, 0);
            return 1;
        }
        if (errno != EPERM) {
            return 1;
        }
    }
    if (syscall(SYS_clone3, nullptr, 0) != -1 || errno != ENOSYS) {
        return 1;
    }
    const auto child = fork();
    if (child == 0) {
        _exit(0);
    }
    int status = 0;
    if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 1;
    }
    std::cout << "started=1 clone=allowed namespaces=denied clone3=enosys\n";
    return 0;
}
#endif

int canary(std::span<const std::string> args) {
#ifdef __linux__
    const char* seccomp = std::getenv("WATCHDOG_CANARY_SECCOMP");
    if (seccomp != nullptr && std::string_view(seccomp) == "1" &&
        !platform::linux_confinement::install_worker_seccomp()) {
        std::cerr << "seccomp_install_failed\n";
        return 65;
    }
#endif
    if (args.empty()) {
        return 64;
    }
    const auto& operation = args.front();
    const auto operand = args.size() > 1 ? args[1].c_str() : nullptr;
    int result = -1;
    int failure = 0;
    if (operation == "read" && operand != nullptr) {
        const UniqueFd fd(open(operand, O_RDONLY | O_CLOEXEC));
        std::array<char, 64> buffer{};
        result = fd ? static_cast<int>(read(fd.get(), buffer.data(), buffer.size())) : -1;
        failure = result < 0 ? errno : 0;
    } else if (operation == "write" && operand != nullptr) {
        const UniqueFd fd(open(operand, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666));
        result = fd && write(fd.get(), "canary", 6) == 6 ? 0 : -1;
        failure = result < 0 ? errno : 0;
    } else if (operation == "exec" && operand != nullptr) {
        execl(operand, operand, static_cast<const char*>(nullptr));
        failure = errno;
    } else if (operation == "connect" && operand != nullptr) {
        sockaddr_un address{};
        const auto size = std::strlen(operand);
        if (size >= sizeof(address.sun_path)) {
            return 64;
        }
        const auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + size + 1);
        address.sun_family = AF_UNIX;
#ifdef __APPLE__
        address.sun_len = static_cast<decltype(address.sun_len)>(length);
#endif
        std::memcpy(address.sun_path, operand, size + 1);
        const UniqueFd fd(socket(AF_UNIX, SOCK_STREAM, 0));
        result = fd ? connect(fd.get(), reinterpret_cast<sockaddr*>(&address), length) : -1;
        failure = result < 0 ? errno : 0;
    } else if (operation == "fd" && operand != nullptr) {
        int raw = -1;
        const auto end = operand + std::strlen(operand);
        const auto parsed = std::from_chars(operand, end, raw);
        if (parsed.ec != std::errc() || parsed.ptr != end) {
            return 64;
        }
        const UniqueFd fd(raw);
        std::array<char, 4> reply{};
        result = write(fd.get(), "ping", 4) == 4 && read(fd.get(), reply.data(), reply.size()) == 4 &&
            std::string_view(reply.data(), reply.size()) == "pong" ? 4 : -1;
        failure = result < 0 ? errno : 0;
        (void)shutdown(fd.get(), SHUT_RDWR);
#ifdef __linux__
    } else if (operation == "seccomp-clone") {
        return clone_canary();
    } else if (operation == "socketpair") {
        int fds[2]{-1, -1};
        result = socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds);
        failure = result < 0 ? errno : 0;
        if (result == 0) {
            close(fds[0]);
            close(fds[1]);
        }
    } else if (operation == "socket") {
        const UniqueFd fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
        result = fd ? 0 : -1;
        failure = result < 0 ? errno : 0;
    } else if (operation == "tokio") {
        if (seccomp == nullptr || std::string_view(seccomp) != "1") {
            return 65;
        }
        std::this_thread::yield();
        std::this_thread::sleep_for(1ms);
        result = 0;
#endif
    } else {
        return 64;
    }
    std::cout << "started=1 operation=" << operation << " result=" << result << " errno=" << failure << '\n';
    return result >= 0 ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
    const std::vector<std::string> args(argv + 1, argv + argc);
    const bool worker = platform::is_worker_process();
    if (broker_dispatch_requested(args, worker)) {
        return broker_bootstrap();
    }
    if (worker && !args.empty() && args.front() == "controller-lock") {
        return platform::run_controller_worker(lock_engine);
    }
#ifndef NDEBUG
    if (worker && !args.empty() && args.front() == "backpressure_child_worker") {
        return backpressure_child();
    }
#endif
    return canary(args);
}

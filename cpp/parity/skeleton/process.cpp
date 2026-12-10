#include "process.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <stdexcept>
#include <system_error>
#include <thread>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

namespace parity {
namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr std::size_t output_limit = 1024 * 1024;
constexpr auto process_timeout = 5s;
constexpr auto cleanup_grace = 250ms;

void check(int error, const char* operation) {
    if (error != 0) {
        throw std::system_error(error, std::generic_category(), operation);
    }
}

class FileDescriptor {
public:
    FileDescriptor() = default;
    FileDescriptor(const FileDescriptor&) = delete;
    FileDescriptor& operator=(const FileDescriptor&) = delete;
    ~FileDescriptor() { reset(); }

    void reset(int next = -1) {
        if (descriptor_ != -1) {
            static_cast<void>(close(descriptor_));
        }
        descriptor_ = next;
    }

    [[nodiscard]] int get() const { return descriptor_; }

private:
    int descriptor_ = -1;
};

struct Pipe {
    Pipe() {
        std::array<int, 2> descriptors{};
        if (pipe(descriptors.data()) == -1) {
            check(errno, "pipe");
        }
        reader.reset(descriptors[0]);
        writer.reset(descriptors[1]);

        // Keep pipe handles distinct from the child's standard descriptors.
        prepare(reader);
        prepare(writer);
        if (fcntl(reader.get(), F_SETFL, O_NONBLOCK) == -1) {
            check(errno, "make pipe reader nonblocking");
        }
    }

    FileDescriptor reader;
    FileDescriptor writer;

private:
    static void prepare(FileDescriptor& descriptor) {
        if (descriptor.get() <= STDERR_FILENO) {
            const int duplicate = fcntl(descriptor.get(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
            if (duplicate == -1) {
                check(errno, "duplicate pipe descriptor");
            }
            descriptor.reset(duplicate);
        } else if (fcntl(descriptor.get(), F_SETFD, FD_CLOEXEC) == -1) {
            check(errno, "set close-on-exec");
        }
    }
};

struct SpawnActions {
    SpawnActions() { check(posix_spawn_file_actions_init(&value), "initialize spawn actions"); }
    SpawnActions(const SpawnActions&) = delete;
    SpawnActions& operator=(const SpawnActions&) = delete;
    ~SpawnActions() { posix_spawn_file_actions_destroy(&value); }

    posix_spawn_file_actions_t value{};
};

struct SpawnAttributes {
    SpawnAttributes() { check(posix_spawnattr_init(&value), "initialize spawn attributes"); }
    SpawnAttributes(const SpawnAttributes&) = delete;
    SpawnAttributes& operator=(const SpawnAttributes&) = delete;
    ~SpawnAttributes() { posix_spawnattr_destroy(&value); }

    posix_spawnattr_t value{};
};

class Child {
public:
    explicit Child(pid_t pid) : pid_(pid) {}
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;
    ~Child() {
        if (pid_ == -1) {
            return;
        }
        // The PID still belongs to our unreaped child, even if it has exited.
        static_cast<void>(kill(-pid_, SIGKILL));
        static_cast<void>(kill(pid_, SIGKILL));
        const auto deadline = Clock::now() + cleanup_grace;
        do {
            const pid_t result = waitpid(pid_, nullptr, WNOHANG);
            if (result == pid_ || (result == -1 && errno != EINTR)) {
                return;
            }
            std::this_thread::sleep_for(1ms);
        } while (Clock::now() < deadline);
    }

    bool exited() {
        // Observe exit without releasing the group leader's PID before cleanup.
        siginfo_t info{};
        if (waitid(P_PID, static_cast<id_t>(pid_), &info, WEXITED | WNOHANG | WNOWAIT) == -1) {
            if (errno == EINTR) {
                return false;
            }
            const int error = errno;
            if (error == ECHILD) {
                pid_ = -1;
            }
            check(error, "observe fixture status");
        }
        return info.si_pid != 0;
    }

    void stop_descendants() const {
        // Darwin reports EPERM for a process group whose only member is the
        // unreaped zombie leader; that group has no live descendant to stop.
        if (kill(-pid_, SIGKILL) == -1 && errno != ESRCH && errno != EPERM) {
            check(errno, "stop fixture process group");
        }
    }

    int reap() {
        int status = 0;
        pid_t result;
        do {
            result = waitpid(pid_, &status, 0);
        } while (result == -1 && errno == EINTR);
        if (result == -1) {
            const int error = errno;
            if (error == ECHILD) {
                pid_ = -1;
            }
            check(error, "collect fixture status");
        }
        pid_ = -1;
        return status;
    }

private:
    pid_t pid_;
};

void receive(FileDescriptor& reader, std::string& output, const char* limit_error) {
    std::array<char, 8192> buffer{};
    const ssize_t received = read(reader.get(), buffer.data(), buffer.size());
    if (received == 0) {
        reader.reset();
    } else if (received > 0) {
        const auto size = static_cast<std::size_t>(received);
        if (size > output_limit - output.size()) {
            throw std::runtime_error(limit_error);
        }
        output.append(buffer.data(), size);
    } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        check(errno, "read fixture output");
    }
}

}  // namespace

ProcessOutput run_fixture(char* command, char* fixture) {
    Pipe standard_output;
    Pipe standard_error;
    SpawnActions actions;
    check(posix_spawn_file_actions_addopen(&actions.value, STDIN_FILENO, "/dev/null", O_RDONLY, 0),
          "redirect fixture stdin");
    check(posix_spawn_file_actions_adddup2(&actions.value, standard_output.writer.get(), STDOUT_FILENO),
          "redirect fixture stdout");
    check(posix_spawn_file_actions_adddup2(&actions.value, standard_error.writer.get(), STDERR_FILENO),
          "redirect fixture stderr");

    SpawnAttributes attributes;
    check(posix_spawnattr_setpgroup(&attributes.value, 0), "set fixture process group");
    check(posix_spawnattr_setflags(&attributes.value, POSIX_SPAWN_SETPGROUP),
          "enable fixture process group");

    // Pass the fixture as exactly one argument and do not inherit caller secrets.
    std::array<char*, 3> arguments{command, fixture, nullptr};
    char path[] = "PATH=/usr/bin:/bin";
    char locale[] = "LC_ALL=C";
    std::array<char*, 3> environment{path, locale, nullptr};
    pid_t pid = 0;
    const auto deadline = Clock::now() + process_timeout;
    check(posix_spawn(&pid, command, &actions.value, &attributes.value, arguments.data(), environment.data()),
          "spawn fixture command");
    Child child(pid);
    standard_output.writer.reset();
    standard_error.writer.reset();

    ProcessOutput output;
    bool exited = false;
    while (true) {
        if (!exited && child.exited()) {
            child.stop_descendants();
            exited = true;
        }

        std::array<pollfd, 2> streams{{
            {standard_output.reader.get(), POLLIN, 0},
            {standard_error.reader.get(), POLLIN, 0},
        }};
        if (exited && streams[0].fd == -1 && streams[1].fd == -1) {
            output.status = child.reap();
            return output;
        }
        if (Clock::now() >= deadline) {
            throw std::runtime_error("fixture command timed out");
        }
        if (poll(streams.data(), static_cast<nfds_t>(streams.size()), 25) == -1) {
            if (errno == EINTR) {
                continue;
            }
            check(errno, "poll fixture output");
        }
        if (streams[0].revents != 0) {
            receive(standard_output.reader, output.standard_output, "fixture stdout exceeds 1 MiB");
        }
        if (streams[1].revents != 0) {
            receive(standard_error.reader, output.standard_error, "fixture stderr exceeds 1 MiB");
        }
    }
}

}  // namespace parity

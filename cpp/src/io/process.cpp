#include "watchdog/io/process.hpp"

#include "posix.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <limits>
#include <string_view>
#include <thread>

#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <crt_externs.h>
#else
extern char** environ;
#endif

namespace watchdog::io {
namespace {

using core::ProcessError;
using core::ProcessErrorKind;
using core::ProcessOutput;
using core::ProcessSpec;
using core::Result;
using detail::Deadline;
using detail::SteadyClock;
using detail::deadline_after;
using detail::os_error;
using namespace std::chrono_literals;

constexpr auto cleanup_grace = 250ms;
constexpr auto child_poll_interval = 10ms;

void check(int error) {
    if (error != 0) {
        throw std::system_error(os_error(error));
    }
}

void check_syscall(int result) {
    if (result == -1) {
        check(errno);
    }
}

void move_above_stdio(UniqueFd& descriptor) {
    if (descriptor.get() >= 0 && descriptor.get() <= STDERR_FILENO) {
        const int moved = ::fcntl(descriptor.get(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        check_syscall(moved);
        descriptor.reset(moved);
    }
}

void set_nonblocking(const UniqueFd& descriptor) {
    const int flags = ::fcntl(descriptor.get(), F_GETFL);
    check_syscall(flags);
    check_syscall(::fcntl(descriptor.get(), F_SETFL, flags | O_NONBLOCK));
}

struct Pipe {
    UniqueFd reader;
    UniqueFd writer;

    static Pipe open() {
        std::array<int, 2> descriptors{};
#if defined(__APPLE__)
        check_syscall(::pipe(descriptors.data()));
#else
        check_syscall(::pipe2(descriptors.data(), O_CLOEXEC));
#endif
        Pipe pipe{UniqueFd(descriptors[0]), UniqueFd(descriptors[1])};
#if defined(__APPLE__)
        check_syscall(::fcntl(pipe.reader.get(), F_SETFD, FD_CLOEXEC));
        check_syscall(::fcntl(pipe.writer.get(), F_SETFD, FD_CLOEXEC));
#endif
        move_above_stdio(pipe.reader);
        move_above_stdio(pipe.writer);
        return pipe;
    }
};

class SpawnActions {
public:
    SpawnActions() { check(::posix_spawn_file_actions_init(&value)); }
    SpawnActions(const SpawnActions&) = delete;
    SpawnActions& operator=(const SpawnActions&) = delete;
    ~SpawnActions() { static_cast<void>(::posix_spawn_file_actions_destroy(&value)); }

    void duplicate(int source, int target) {
        check(::posix_spawn_file_actions_adddup2(&value, source, target));
    }

    posix_spawn_file_actions_t value{};
};

class SpawnAttributes {
public:
    SpawnAttributes() { check(::posix_spawnattr_init(&value)); }
    SpawnAttributes(const SpawnAttributes&) = delete;
    SpawnAttributes& operator=(const SpawnAttributes&) = delete;
    ~SpawnAttributes() { static_cast<void>(::posix_spawnattr_destroy(&value)); }

    posix_spawnattr_t value{};
};

char** inherited_environment() noexcept {
#if defined(__APPLE__)
    return *_NSGetEnviron();
#else
    return environ;
#endif
}

void check_c_string(std::string_view value) {
    if (value.find('\0') != std::string_view::npos) {
        check(EINVAL);
    }
}

std::string_view search_path(const ProcessSpec& spec) {
    constexpr std::string_view default_path = "/bin:/usr/bin";
    if (spec.env) {
        const auto found = spec.env->find("PATH");
        return found == spec.env->end() ? default_path : std::string_view(found->second);
    }
    const char* path = std::getenv("PATH");
    return path == nullptr ? default_path : std::string_view(path);
}

pid_t spawn(const ProcessSpec& spec, const SpawnActions& actions, const SpawnAttributes& attributes) {
    const auto& program = spec.program.native();
    check_c_string(program);
    if (program.empty()) {
        check(ENOENT);
    }

    std::vector<char*> arguments;
    arguments.reserve(spec.args.size() + 2);
    arguments.push_back(const_cast<char*>(program.c_str()));
    for (const auto& arg : spec.args) {
        check_c_string(arg);
        arguments.push_back(const_cast<char*>(arg.c_str()));
    }
    arguments.push_back(nullptr);

    std::vector<std::string> assignments;
    std::vector<char*> environment;
    if (spec.env) {
        for (const auto& [key, value] : *spec.env) {
            check_c_string(key);
            check_c_string(value);
            assignments.push_back(key + '=' + value);
        }
        for (auto& assignment : assignments) {
            environment.push_back(assignment.data());
        }
        environment.push_back(nullptr);
    }
    char** envp = spec.env ? environment.data() : inherited_environment();
    pid_t pid = 0;
    const auto try_spawn = [&](const char* path) {
        return ::posix_spawn(&pid, path, &actions.value, &attributes.value, arguments.data(), envp);
    };

    if (program.find('/') != std::string::npos) {
        check(try_spawn(program.c_str()));
        return pid;
    }

    // posix_spawnp can search the parent's PATH even when envp overrides it.
    // Resolve the selected PATH explicitly and attempt each candidate once.
    auto paths = search_path(spec);
    int search_error = ENOENT;
    while (true) {
        const auto separator = paths.find(':');
        auto candidate = std::string(paths.substr(0, separator));
        if (!candidate.empty()) {
            candidate += '/';
        }
        candidate += program;
        const int error = try_spawn(candidate.c_str());
        if (error == 0) {
            return pid;
        }
        if (error == EACCES) {
            search_error = error;
        } else if (error != ENOENT && error != ENOTDIR) {
            check(error);
        }
        if (separator == std::string_view::npos) {
            break;
        }
        paths.remove_prefix(separator + 1);
    }
    check(search_error);
    return pid;
}

struct RunningProcess {
    pid_t pid;
    UniqueFd input;
    UniqueFd output;
    UniqueFd error;
};

RunningProcess start_child(const ProcessSpec& spec, UniqueFd descriptor, std::optional<int> target) {
    if (target) {
        if (!descriptor || *target < 0 || *target == std::numeric_limits<int>::max()) {
            check(EBADF);
        }
        move_above_stdio(descriptor);
        const int flags = ::fcntl(descriptor.get(), F_GETFD);
        check_syscall(flags);
        check_syscall(::fcntl(descriptor.get(), F_SETFD, flags | FD_CLOEXEC));
    }

    Pipe process_input;
    if (spec.stdin_bytes) {
        process_input = Pipe::open();
        set_nonblocking(process_input.writer);
    }
    auto process_output = Pipe::open();
    auto process_error = Pipe::open();
    set_nonblocking(process_output.reader);
    set_nonblocking(process_error.reader);

    SpawnActions actions;
    if (spec.stdin_bytes) {
        actions.duplicate(process_input.reader.get(), STDIN_FILENO);
    } else {
        check(::posix_spawn_file_actions_addopen(&actions.value, STDIN_FILENO, "/dev/null", O_RDONLY, 0));
    }
    actions.duplicate(process_output.writer.get(), STDOUT_FILENO);
    actions.duplicate(process_error.writer.get(), STDERR_FILENO);
    UniqueFd duplicate;
    constexpr int first_extra_fd = STDERR_FILENO + 1;
#if !defined(__APPLE__)
    const bool has_worker = target && *target >= first_extra_fd;
#endif
    if (target) {
#if defined(__APPLE__)
        const int staging_fd = *target;
#else
        const int staging_fd = has_worker ? first_extra_fd : *target;
#endif
        if (descriptor.get() == staging_fd) {
            const int moved = ::fcntl(descriptor.get(), F_DUPFD_CLOEXEC, first_extra_fd);
            check_syscall(moved);
            duplicate.reset(moved);
        }
        actions.duplicate(duplicate ? duplicate.get() : descriptor.get(), staging_fd);
    }

    short spawn_flags = POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGDEF;
#if defined(__APPLE__)
    // Only descriptor targets named by file actions survive exec on Darwin.
    spawn_flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
#else
    // Stage the worker below the close range, then move it into its final slot.
    check(::posix_spawn_file_actions_addclosefrom_np(&actions.value, first_extra_fd + (has_worker ? 1 : 0)));
    if (target && *target > first_extra_fd) {
        actions.duplicate(first_extra_fd, *target);
        check(::posix_spawn_file_actions_addclose(&actions.value, first_extra_fd));
    }
#endif

    SpawnAttributes attributes;
    sigset_t default_signals;
    ::sigemptyset(&default_signals);
    ::sigaddset(&default_signals, SIGPIPE);
    check(::posix_spawnattr_setsigdefault(&attributes.value, &default_signals));
    check(::posix_spawnattr_setpgroup(&attributes.value, 0));
    check(::posix_spawnattr_setflags(&attributes.value, spawn_flags));

    const auto pid = spawn(spec, actions, attributes);
    return {pid, std::move(process_input.writer), std::move(process_output.reader),
            std::move(process_error.reader)};
}

class Child {
public:
    explicit Child(pid_t pid) noexcept : pid_(pid) {}
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;

    ~Child() {
        if (pid_ <= 0) {
            return;
        }
        if (cleanup_deadline_ == Deadline::min()) {
            static_cast<void>(terminate(false));
            static_cast<void>(::kill(pid_, SIGKILL));
            cleanup_deadline_ = deadline_after(SteadyClock::now(), cleanup_grace);
        }
        while (true) {
            const auto status = reap();
            if (!status || *status || SteadyClock::now() >= cleanup_deadline_) {
                return;
            }
            std::this_thread::sleep_for(1ms);
        }
    }

    Result<bool, ProcessError> exited() {
        // Observe the exit while keeping the leader's PID reserved for killpg.
        siginfo_t info{};
        if (::waitid(P_PID, static_cast<id_t>(pid_), &info, WEXITED | WNOHANG | WNOWAIT) == 0) {
            return info.si_pid != 0;
        }
        if (errno == EINTR) {
            return false;
        }
        return wait_error();
    }

    Result<std::optional<int>, ProcessError> reap() {
        int status = 0;
        const auto waited = ::waitpid(pid_, &status, WNOHANG);
        if (waited == pid_) {
            pid_ = -1;
            return std::optional(status);
        }
        if (waited == 0 || errno == EINTR) {
            return std::optional<int>{};
        }
        return wait_error();
    }

    std::error_code terminate(bool exited) const noexcept {
        if (pid_ <= 0 || ::kill(-pid_, SIGKILL) == 0 || errno == ESRCH) {
            return {};
        }
#if defined(__APPLE__)
        // Darwin returns EPERM when the unreaped leader is the only group member.
        if (exited && errno == EPERM) {
            return {};
        }
#else
        static_cast<void>(exited);
#endif
        return os_error();
    }

    Deadline start_cleanup() noexcept {
        cleanup_deadline_ = deadline_after(SteadyClock::now(), cleanup_grace);
        return cleanup_deadline_;
    }

private:
    ProcessError wait_error() noexcept {
        const auto error = os_error();
        if (error.value() == ECHILD) {
            pid_ = -1;
        }
        const auto kill_error = terminate(false);
        return {kill_error ? ProcessErrorKind::wait_and_kill : ProcessErrorKind::wait,
                error, kill_error};
    }

    pid_t pid_;
    Deadline cleanup_deadline_ = Deadline::min();
};

void drain(UniqueFd& descriptor, std::vector<std::uint8_t>& output, bool& truncated,
           std::size_t limit, std::optional<ProcessError>& error) {
    std::array<std::uint8_t, 16 * 1024> buffer{};
    const auto count = ::read(descriptor.get(), buffer.data(), buffer.size());
    if (count > 0) {
        const auto received = static_cast<std::size_t>(count);
        const auto kept = std::min(limit - output.size(), received);
        output.insert(output.end(), buffer.data(), buffer.data() + kept);
        truncated = truncated || kept < received;
    } else if (count == 0) {
        descriptor.reset();
    } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
        error = ProcessError{ProcessErrorKind::io, os_error()};
        descriptor.reset();
    }
}

// A child can close stdin at any time. Suppress SIGPIPE for this write without
// changing process-wide handlers or consuming an already pending signal.
ssize_t write_pipe(int descriptor, const std::uint8_t* bytes, std::size_t length) noexcept {
    sigset_t signals;
    sigset_t previous;
    sigset_t pending;
    ::sigemptyset(&signals);
    ::sigaddset(&signals, SIGPIPE);
    const int mask_error = ::pthread_sigmask(SIG_BLOCK, &signals, &previous);
    if (mask_error != 0) {
        errno = mask_error;
        return -1;
    }
    const bool was_pending = ::sigpending(&pending) == 0 && ::sigismember(&pending, SIGPIPE) == 1;
    const auto count = ::write(descriptor, bytes, length);
    const int error = errno;
    if (count < 0 && error == EPIPE && !was_pending &&
        ::sigpending(&pending) == 0 && ::sigismember(&pending, SIGPIPE) == 1) {
        int signal = 0;
        static_cast<void>(::sigwait(&signals, &signal));
    }
    static_cast<void>(::pthread_sigmask(SIG_SETMASK, &previous, nullptr));
    errno = error;
    return count;
}

void feed(UniqueFd& descriptor, const std::vector<std::uint8_t>& input,
          std::size_t& offset, std::optional<ProcessError>& error) {
    const auto length = std::min<std::size_t>(input.size() - offset, 16 * 1024);
    const auto count = write_pipe(descriptor.get(), input.data() + offset, length);
    if (count >= 0) {
        offset += static_cast<std::size_t>(count);
        if (offset == input.size()) {
            descriptor.reset();
        }
    } else if (errno == EPIPE) {
        descriptor.reset();
    } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
        error = ProcessError{ProcessErrorKind::stdin_write, os_error()};
        descriptor.reset();
    }
}

Result<ProcessOutput, ProcessError> supervise(const ProcessSpec& spec, RunningProcess process,
                                              Deadline started) {
    Child child(process.pid);
    auto deadline = deadline_after(started, spec.timeout);
    std::optional<int> status;
    bool terminating = false;
    ProcessOutput output{};
    std::optional<ProcessError> input_error;
    std::optional<ProcessError> output_error;
    std::optional<ProcessError> stderr_error;
    std::size_t input_offset = 0;
    if (spec.stdin_bytes && spec.stdin_bytes->empty()) {
        process.input.reset();
    }

    while (true) {
        const auto now = SteadyClock::now();
        if (!terminating) {
            const auto exited = child.exited();
            if (!exited) {
                return exited.error();
            }
            if (*exited || now >= deadline) {
                const auto error = child.terminate(*exited);
                if (error) {
                    return ProcessError{ProcessErrorKind::kill, error};
                }
                output.timed_out = !*exited;
                deadline = child.start_cleanup();
                terminating = true;
            }
        }
        if (terminating && !status) {
            auto collected = child.reap();
            if (!collected) {
                return collected.error();
            }
            status = *collected;
        }
        if (status && !process.input && !process.output && !process.error) {
            break;
        }
        if (terminating && now >= deadline) {
            if (!status) {
                return ProcessError{ProcessErrorKind::wait_timeout};
            }
            if (process.input) {
                return ProcessError{ProcessErrorKind::stdin_timeout};
            }
            output.stdout_truncated = output.stdout_truncated || static_cast<bool>(process.output);
            output.stderr_truncated = output.stderr_truncated || static_cast<bool>(process.error);
            break;
        }

        std::array<pollfd, 3> streams{{
            {process.input.get(), POLLOUT, 0},
            {process.output.get(), POLLIN, 0},
            {process.error.get(), POLLIN, 0},
        }};
        const auto next_check = status ? deadline : std::min(deadline, deadline_after(now, child_poll_interval));
        const int ready = ::poll(streams.data(), streams.size(), detail::poll_timeout(next_check));
        if (ready < 0 && errno != EINTR) {
            return ProcessError{ProcessErrorKind::io, os_error()};
        }
        if (ready <= 0) {
            continue;
        }
        if (streams[0].revents != 0 && spec.stdin_bytes) {
            feed(process.input, *spec.stdin_bytes, input_offset, input_error);
        }
        if (streams[1].revents != 0) {
            drain(process.output, output.stdout_bytes, output.stdout_truncated, spec.max_output_bytes, output_error);
        }
        if (streams[2].revents != 0) {
            drain(process.error, output.stderr_bytes, output.stderr_truncated, spec.max_output_bytes, stderr_error);
        }
    }

    for (const auto& error : {input_error, output_error, stderr_error}) {
        if (error) {
            return *error;
        }
    }
    if (WIFEXITED(*status)) {
        output.code = WEXITSTATUS(*status);
    }
    output.duration_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(SteadyClock::now() - started).count());
    return output;
}

Result<ProcessOutput, ProcessError> run(const ProcessSpec& spec, UniqueFd descriptor,
                                        std::optional<int> target) {
    if (spec.max_output_bytes == 0) {
        return ProcessError{ProcessErrorKind::invalid_output_limit};
    }
    if (spec.timeout <= std::chrono::milliseconds::zero()) {
        return ProcessError{ProcessErrorKind::invalid_timeout};
    }
    const auto started = SteadyClock::now();
    try {
        auto process = start_child(spec, std::move(descriptor), target);
        if (process.pid <= 0 || process.pid > std::numeric_limits<std::int32_t>::max()) {
            const auto kind = process.pid == 0 ? ProcessErrorKind::missing_pid : ProcessErrorKind::invalid_pid;
            return ProcessError{kind};
        }
        return supervise(spec, std::move(process), started);
    } catch (const std::system_error& error) {
        return ProcessError{ProcessErrorKind::spawn, error.code()};
    }
}

}  // namespace

Result<ProcessOutput, ProcessError> run_bounded(const ProcessSpec& spec) {
    return run(spec, UniqueFd{}, std::nullopt);
}

Result<ProcessOutput, ProcessError> run_bounded_with_fd(const ProcessSpec& spec,
                                                       UniqueFd descriptor, int target_fd) {
    return run(spec, std::move(descriptor), target_fd);
}

Result<ProcessOutput, ProcessError> PosixProcessRunner::run(const ProcessSpec& spec) {
    return run_bounded(spec);
}

}  // namespace watchdog::io

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>

#include "watchdog/io/process.hpp"

#include <array>
#include <chrono>
#include <future>
#include <limits>
#include <string_view>

#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

using watchdog::core::ProcessErrorKind;
using watchdog::core::ProcessSpec;
using watchdog::io::UniqueFd;
using watchdog::io::run_bounded;
using watchdog::io::run_bounded_with_fd;
using namespace std::chrono_literals;

ProcessSpec spec(const std::filesystem::path& program, std::vector<std::string> args,
                 std::chrono::milliseconds timeout) {
    return ProcessSpec{program, std::move(args), timeout, std::nullopt, 1024, std::nullopt};
}

std::vector<std::uint8_t> bytes(std::string_view value) {
    return {value.begin(), value.end()};
}

std::array<UniqueFd, 2> channel_pair() {
    std::array<int, 2> descriptors{};
    REQUIRE_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, descriptors.data()), 0);
    std::array<UniqueFd, 2> sockets{UniqueFd(descriptors[0]), UniqueFd(descriptors[1])};
    for (const auto& socket : sockets) {
        REQUIRE_EQ(::fcntl(socket.get(), F_SETFD, FD_CLOEXEC), 0);
    }
    const timeval timeout{2, 0};
    REQUIRE_EQ(::setsockopt(sockets[0].get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), 0);
#if defined(__APPLE__)
    const int enabled = 1;
    REQUIRE_EQ(::setsockopt(sockets[0].get(), SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)), 0);
#endif
    return sockets;
}

std::future<bool> ping_responder(UniqueFd peer) {
    return std::async(std::launch::async, [socket = std::move(peer)] {
        std::array<char, 4> ping{};
        std::size_t received = 0;
        while (received < ping.size()) {
            const auto count = ::read(socket.get(), ping.data() + received, ping.size() - received);
            if (count <= 0) {
                return false;
            }
            received += static_cast<std::size_t>(count);
        }
        if (std::string_view(ping.data(), ping.size()) != "ping") {
            return false;
        }
#if defined(__APPLE__)
        constexpr int flags = 0;
#else
        constexpr int flags = MSG_NOSIGNAL;
#endif
        return ::send(socket.get(), "pong", 4, flags) == 4;
    });
}

}  // namespace

TEST_CASE("actual_child_stdin_stdout_and_nonzero_status_are_observed") {
    auto cat = spec("/bin/cat", {}, 2s);
    cat.stdin_bytes = bytes("fixture bytes");
    const auto output = run_bounded(cat);
    REQUIRE(output.has_value());
    CHECK_EQ(output->code, 0);
    CHECK_FALSE(output->timed_out);
    CHECK_EQ(output->stdout_bytes, bytes("fixture bytes"));

    const auto false_child = run_bounded(spec("/usr/bin/false", {}, 2s));
    REQUIRE(false_child.has_value());
    CHECK_NE(false_child->code, 0);
}

TEST_CASE("actual_child_deadline_kills_and_reaps") {
    const auto output = run_bounded(spec("/bin/sleep", {"1"}, 50ms));
    REQUIRE(output.has_value());
    CHECK(output->timed_out);
    CHECK_LT(output->duration_ms, 1'000);
}

TEST_CASE("actual_child_output_is_bounded_while_excess_is_drained") {
    auto cat = spec("/bin/cat", {}, 2s);
    cat.stdin_bytes = std::vector<std::uint8_t>(4096, 'x');
    cat.max_output_bytes = 16;
    const auto output = run_bounded(cat);
    REQUIRE(output.has_value());
    CHECK_EQ(output->code, 0);
    CHECK_EQ(output->stdout_bytes.size(), 16);
    CHECK(output->stdout_truncated);
}

TEST_CASE("total_deadline_kills_owned_group_and_background_descendant") {
    const auto fixture = spec("/bin/sh", {"-c", "/bin/sleep 1 & wait"}, 50ms);
    const auto output = run_bounded(fixture);
    REQUIRE(output.has_value());
    CHECK(output->timed_out);
    CHECK_LT(output->duration_ms, 500);
    CHECK_FALSE(output->stdout_truncated);
    CHECK_FALSE(output->stderr_truncated);
}

TEST_CASE("successful_parent_exit_cleans_descendant_holding_pipe_handles") {
    const auto fixture = spec("/bin/sh", {"-c", "/bin/sleep 1 &"}, 2s);
    const auto output = run_bounded(fixture);
    REQUIRE(output.has_value());
    CHECK_EQ(output->code, 0);
    CHECK_FALSE(output->timed_out);
    CHECK_LT(output->duration_ms, 500);
    CHECK_FALSE(output->stdout_truncated);
    CHECK_FALSE(output->stderr_truncated);
}

TEST_CASE("stderr_cap_applies_to_a_successful_child") {
    auto fixture = spec("/bin/sh", {"-c", "/usr/bin/head -c 4096 /dev/zero >&2"}, 2s);
    fixture.max_output_bytes = 16;
    const auto output = run_bounded(fixture);
    REQUIRE(output.has_value());
    CHECK_EQ(output->code, 0);
    CHECK_EQ(output->stderr_bytes.size(), 16);
    CHECK(output->stderr_truncated);
}

TEST_CASE("exactly_one_inherited_descriptor_is_installed_at_the_worker_fd") {
    auto [peer, local] = channel_pair();
    auto responder = ping_responder(std::move(peer));
    const auto fixture = spec(WATCHDOG_IO_FD_CANARY, {"fd", "3"}, 2s);
    const auto output = run_bounded_with_fd(fixture, std::move(local), 3);
    REQUIRE(output.has_value());
    CHECK_EQ(output->code, 0);
    const std::string text(output->stdout_bytes.begin(), output->stdout_bytes.end());
    CHECK_NE(text.find("started=1"), std::string::npos);
    CHECK(responder.get());
}

TEST_CASE("in_place_worker_fd_handoff_closes_other_descriptors_only_in_the_child") {
    auto [peer, local] = channel_pair();
    auto responder = ping_responder(std::move(peer));
    UniqueFd unrelated(::open("/dev/null", O_RDONLY));
    REQUIRE(static_cast<bool>(unrelated));
    REQUIRE_EQ(::fcntl(unrelated.get(), F_GETFD), 0);
    const int target = local.get();
    REQUIRE_GE(target, 3);
    REQUIRE_EQ(::fcntl(target, F_GETFD), FD_CLOEXEC);
    const auto fixture = spec(WATCHDOG_IO_FD_CANARY,
                              {"fd", std::to_string(target), std::to_string(unrelated.get())}, 2s);
    const auto output = run_bounded_with_fd(fixture, std::move(local), target);
    REQUIRE(output.has_value());
    CHECK_EQ(output->code, 0);
    CHECK_EQ(::fcntl(unrelated.get(), F_GETFD), 0);
    const int parent_target = ::fcntl(target, F_GETFD);
    const auto descriptor_error = errno;
    CHECK_EQ(parent_target, -1);
    CHECK_EQ(descriptor_error, EBADF);
    CHECK(responder.get());
}

TEST_CASE("process_debug_does_not_emit_raw_secret_bytes") {
    auto fixture = spec("/bin/cat", {"secret-argv"}, 10ms);
    fixture.stdin_bytes = bytes("raw-stdin-secret");
    fixture.max_output_bytes = 32;
    const auto debug = watchdog::core::debug_string(fixture);
    const bool has_stdin = debug.find("raw-stdin-secret") != std::string::npos;
    const bool has_argument = debug.find("secret-argv") != std::string::npos;
    const bool has_length = debug.find("stdin_bytes") != std::string::npos;
    CHECK_FALSE(has_stdin);
    CHECK_FALSE(has_argument);
    CHECK(has_length);
}

TEST_CASE("process_boundary_errors_and_exact_output_limit") {
    auto fixture = spec("/bin/cat", {}, 2s);
    fixture.max_output_bytes = 0;
    const auto no_capacity = run_bounded(fixture);
    REQUIRE_FALSE(no_capacity.has_value());
    CHECK_EQ(no_capacity.error().kind, ProcessErrorKind::invalid_output_limit);
    fixture.max_output_bytes = 2;
    fixture.timeout = 0ms;
    const auto no_timeout = run_bounded(fixture);
    REQUIRE_FALSE(no_timeout.has_value());
    CHECK_EQ(no_timeout.error().kind, ProcessErrorKind::invalid_timeout);

    fixture.timeout = 2s;
    fixture.stdin_bytes = bytes("ok");
    const auto exact = run_bounded(fixture);
    REQUIRE(exact.has_value());
    CHECK_EQ(exact->stdout_bytes, bytes("ok"));
    CHECK_FALSE(exact->stdout_truncated);

    fixture.program = "/missing-watchdog-io-fixture";
    const auto missing = run_bounded(fixture);
    REQUIRE_FALSE(missing.has_value());
    CHECK_EQ(missing.error().kind, ProcessErrorKind::spawn);
    CHECK_EQ(missing.error().source.value(), ENOENT);
}

TEST_CASE("worker_fd_outside_the_os_range_fails_without_linear_setup") {
    auto [peer, local] = channel_pair();
    const auto fixture = spec("/usr/bin/false", {}, 50ms);
    const auto started = std::chrono::steady_clock::now();
    const auto result = run_bounded_with_fd(fixture, std::move(local), std::numeric_limits<int>::max() - 1);
    const auto elapsed = std::chrono::steady_clock::now() - started;
    REQUIRE_FALSE(result.has_value());
    CHECK_EQ(result.error().kind, ProcessErrorKind::spawn);
    CHECK_LT(std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count(), 500);
}

TEST_CASE("a_child_that_closes_stdin_cannot_signal_the_parent") {
    auto fixture = spec("/usr/bin/false", {}, 2s);
    fixture.stdin_bytes = std::vector<std::uint8_t>(128 * 1024, 'x');
    const auto output = run_bounded(fixture);
    REQUIRE(output.has_value());
    CHECK_NE(output->code, 0);
    CHECK_FALSE(output->timed_out);
}

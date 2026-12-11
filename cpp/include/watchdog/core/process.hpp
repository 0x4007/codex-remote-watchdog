#pragma once

#include "watchdog/core/result.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace watchdog::core {

// Trusted adapters construct raw process specifications. The engine-facing
// RuntimePort only accepts closed operation types.
struct ProcessSpec {
    std::filesystem::path program;
    std::vector<std::string> args;
    std::chrono::milliseconds timeout{};
    std::optional<std::vector<std::uint8_t>> stdin_bytes;
    std::size_t max_output_bytes = 0;
    // An absent override inherits the parent environment. A present map
    // replaces it.
    std::optional<std::map<std::string, std::string>> env;
};

struct ProcessOutput {
    std::optional<std::int32_t> code;
    bool timed_out = false;
    std::vector<std::uint8_t> stdout_bytes;
    std::vector<std::uint8_t> stderr_bytes;
    bool stdout_truncated = false;
    bool stderr_truncated = false;
    std::uint64_t duration_ms = 0;
    bool operator==(const ProcessOutput&) const = default;
};

enum class ProcessErrorKind {
    spawn, missing_pid, invalid_pid, wait, wait_and_kill, wait_timeout, kill, io,
    stdin_write, stdin_timeout, task, invalid_output_limit, invalid_timeout,
};

struct ProcessError {
    ProcessErrorKind kind;
    std::error_code source{};
    std::error_code kill_error{};
    bool operator==(const ProcessError&) const = default;
};

[[nodiscard]] std::string_view error_message(ProcessErrorKind kind) noexcept;
[[nodiscard]] std::string debug_string(const ProcessSpec& spec);
[[nodiscard]] std::string debug_string(const ProcessOutput& output);

class ProcessRunner {
public:
    virtual ~ProcessRunner() = default;
    [[nodiscard]] virtual Result<ProcessOutput, ProcessError> run(const ProcessSpec& spec) = 0;
};

}  // namespace watchdog::core

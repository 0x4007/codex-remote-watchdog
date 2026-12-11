#pragma once

#include "watchdog/core/host.hpp"
#include "watchdog/core/result.hpp"
#include "watchdog/core/verb.hpp"

#include <array>
#include <string>
#include <string_view>
#include <vector>

namespace watchdog::io {

inline constexpr std::string_view SSH_PROGRAM = "/usr/bin/ssh";
inline constexpr std::array<std::string_view, 10> SSH_COMMON_ARGS = {
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=8",
    "-o", "ServerAliveInterval=5",
    "-o", "ServerAliveCountMax=1",
    "-o", "ConnectionAttempts=1",
};

enum class SshError {
    unsafe_target,
    unsafe_helper,
    unsafe_argument,
    mixed_release_target,
};

[[nodiscard]] std::string_view message(SshError error) noexcept;
[[nodiscard]] core::Result<std::vector<std::string>, SshError>
ssh_argv(core::HostId host, const core::ReleasePin& release,
         const core::HelperInvocation& invocation);

[[nodiscard]] bool vps_wrapped(core::Verb verb) noexcept;
[[nodiscard]] std::vector<std::string>
vps_wrapper_write_paths(std::string_view home, core::Verb verb);

}  // namespace watchdog::io

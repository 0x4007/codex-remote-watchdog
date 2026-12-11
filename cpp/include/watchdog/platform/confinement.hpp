#pragma once

#include "watchdog/platform/platform.hpp"

namespace watchdog::platform::linux_confinement {

inline constexpr std::string_view BWRAP = "/usr/bin/bwrap";
inline constexpr std::string_view WORKER_MOUNT = "/worker";

struct BubblewrapPlan {
    std::filesystem::path program;
    std::vector<std::string> args;
    std::filesystem::path worker;
    bool seccomp_worker;
    bool operator==(const BubblewrapPlan&) const = default;
};

[[nodiscard]] core::Result<BubblewrapPlan, std::string> plan(
    const WorkerGrant& grant, const std::filesystem::path& worker);
[[nodiscard]] core::Result<void, std::string> install_worker_seccomp();

}  // namespace watchdog::platform::linux_confinement

namespace watchdog::platform::macos {

inline constexpr std::string_view SANDBOX_EXEC = "/usr/bin/sandbox-exec";
inline constexpr std::string_view PROFILE_READ = "read.sb";
inline constexpr std::string_view PROFILE_STATE_WRITE = "state-write.sb";
inline constexpr std::string_view PROFILE_CREDENTIALS_WRITE = "credentials-write.sb";
inline constexpr std::string_view PROFILE_CONFIG_WRITE = "config-write.sb";
inline constexpr std::string_view PROFILE_GATEWAY_READ = "gateway-read.sb";
inline constexpr std::string_view PROFILE_GATEWAY_WRITE = "gateway-write.sb";

struct SeatbeltPlan {
    std::filesystem::path program;
    std::vector<std::string> args;
    std::filesystem::path profile;
    bool operator==(const SeatbeltPlan&) const = default;
};

[[nodiscard]] std::string_view profile_name(const WorkerGrant& grant);
[[nodiscard]] core::Result<SeatbeltPlan, std::string> plan(
    const WorkerGrant& grant, const std::filesystem::path& worker,
    const std::filesystem::path& release, const std::filesystem::path& policy_root);

}  // namespace watchdog::platform::macos

#pragma once

#include "watchdog/accounts/registry.hpp"
#include "watchdog/core/result.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>

namespace watchdog::core {

using accounts::ProfileId;

enum class HostId { vps, mac };
enum class NativeTarget { linux_arm64, macos_arm64 };

inline constexpr std::array HOST_ORDER{HostId::vps, HostId::mac};
inline constexpr std::string_view LOCAL_PI_HOME = "/home/pi";

[[nodiscard]] std::string_view as_str(HostId host) noexcept;
[[nodiscard]] std::string_view as_str(NativeTarget target) noexcept;
[[nodiscard]] std::optional<HostId> parse_host_id(std::string_view value) noexcept;
[[nodiscard]] std::optional<NativeTarget> parse_native_target(std::string_view value) noexcept;
[[nodiscard]] NativeTarget native_target(HostId host);

struct HostConfig {
    HostId id;
    std::string_view ssh_target;
    std::string_view home;
    std::string_view gateway_repo;
    std::string_view legacy_helper;
    std::string_view legacy_deno;
    std::span<const std::string_view> codex;
    std::string_view socket;
};

extern const std::array<HostConfig, 2> HOSTS;
[[nodiscard]] const HostConfig& host_config(HostId id);

// The local Pi can execute helper work without becoming a supervised host.
class ExecutionTarget {
public:
    [[nodiscard]] static constexpr ExecutionTarget remote(HostId host) noexcept {
        return ExecutionTarget{host};
    }
    [[nodiscard]] static constexpr ExecutionTarget local_pi() noexcept {
        return ExecutionTarget{std::nullopt};
    }
    [[nodiscard]] constexpr std::optional<HostId> remote_host() const noexcept { return host_; }
    [[nodiscard]] std::string_view home() const;
    [[nodiscard]] NativeTarget native_target() const;
    bool operator==(const ExecutionTarget&) const = default;

private:
    explicit constexpr ExecutionTarget(std::optional<HostId> host) noexcept : host_(host) {}

    std::optional<HostId> host_;
};

[[nodiscard]] std::string_view as_str(ExecutionTarget target) noexcept;

inline constexpr std::string_view RELEASES_DIR = ".local/lib/codex-remote-watchdog/releases";
inline constexpr std::string_view CONTROLLER_PROGRAM = "run-controller";
inline constexpr std::string_view HELPER_PROGRAM = "run-helper";

enum class HostErrorKind {
    invalid_release_sha,
    invalid_policy_hash,
    path_escape,
    symlink,
    not_directory,
    not_file,
    io,
};

struct HostError {
    HostErrorKind kind;
    std::filesystem::path path{};
    std::error_code source{};
};

[[nodiscard]] std::string_view error_message(HostErrorKind kind) noexcept;

class ReleasePin {
public:
    [[nodiscard]] static Result<ReleasePin, HostError> make(std::string_view git_sha,
                                                            std::string_view policy_sha256,
                                                            NativeTarget target);
    [[nodiscard]] const std::string& git_sha() const noexcept { return git_sha_; }
    [[nodiscard]] const std::string& policy_sha256() const noexcept { return policy_sha256_; }
    [[nodiscard]] NativeTarget target() const noexcept { return target_; }
    bool operator==(const ReleasePin&) const = default;

private:
    ReleasePin(std::string_view git_sha, std::string_view policy_sha256, NativeTarget target)
        : git_sha_(git_sha), policy_sha256_(policy_sha256), target_(target) {}

    std::string git_sha_;
    std::string policy_sha256_;
    NativeTarget target_;
};

struct NativeRelease {
    ReleasePin pin;
    std::filesystem::path root;
    std::filesystem::path controller;
    std::filesystem::path helper;
    bool operator==(const NativeRelease&) const = default;
};

// Metadata-only filesystem interface for release resolution. Callers provide
// the trusted home and its ancestry. The resolver inspects the release below it.
class FileSystem {
public:
    virtual ~FileSystem() = default;
    [[nodiscard]] virtual Result<std::filesystem::file_status, std::error_code> symlink_status(
        const std::filesystem::path& path) const = 0;
    [[nodiscard]] virtual Result<std::filesystem::path, std::error_code> canonical(
        const std::filesystem::path& path) const = 0;
    [[nodiscard]] virtual Result<std::filesystem::file_status, std::error_code> status(
        const std::filesystem::path& path) const = 0;
};

[[nodiscard]] std::filesystem::path release_root(const std::filesystem::path& home,
                                                  const ReleasePin& pin);
[[nodiscard]] Result<NativeRelease, HostError> resolve_native_release(
    const std::filesystem::path& home, const ReleasePin& pin, const FileSystem& filesystem);
[[nodiscard]] Result<NativeRelease, HostError> resolve_native_release(
    const std::filesystem::path& home, const ReleasePin& pin);

// Fixed canonical profile paths. Prefer accounts::Profile's discovered paths
// after discovery, which also admits the .codex-primary directory alias.
[[nodiscard]] std::filesystem::path profile_config_home(const std::filesystem::path& home,
                                                          const ProfileId& id);
[[nodiscard]] std::filesystem::path profile_path(const std::filesystem::path& home,
                                                  const ProfileId& id);
[[nodiscard]] std::filesystem::path profile_socket(const std::filesystem::path& home,
                                                    const ProfileId& id);
[[nodiscard]] std::filesystem::path state_root(const std::filesystem::path& home);

inline constexpr std::uint64_t DUE_SECONDS_VPS = 300;
inline constexpr std::uint64_t DUE_SECONDS_MAC = 300;
inline constexpr std::int64_t REFRESH_ATTEMPT_INTERVAL_MS = 24 * 60 * 60 * 1'000;
inline constexpr std::int64_t REFRESH_FRESH_WINDOW_MS = 20 * 60 * 60 * 1'000;
inline constexpr std::uint64_t PROCESS_DEADLINE_MS = 25'000;
inline constexpr std::uint64_t RPC_DEADLINE_MS = 12'000;
inline constexpr std::uint64_t VALIDATE_DEADLINE_MS = 15'000;
inline constexpr std::uint64_t SSH_DEADLINE_MS = 45'000;
inline constexpr std::int64_t RECOVERY_COOLDOWN_MS = 30 * 60'000;
inline constexpr std::int64_t DAEMON_RESTART_COOLDOWN_MS = 30 * 60'000;
inline constexpr std::int64_t RELEASE_CHECK_COOLDOWN_MS = 60 * 60'000;
inline constexpr std::int64_t UPDATE_COOLDOWN_MS = 60 * 60'000;
inline constexpr std::int64_t VALIDATION_FRESHNESS_MS = 30 * 60'000;

[[nodiscard]] std::uint64_t due_ms(HostId host) noexcept;

}  // namespace watchdog::core

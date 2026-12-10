#pragma once

#include <compare>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace watchdog::accounts {

class ProfileId {
public:
    // IDs match [a-z0-9][a-z0-9._-]{0,31}.
    [[nodiscard]] static std::optional<ProfileId> parse(std::string_view value);

    ProfileId(const ProfileId&) = default;
    ProfileId& operator=(const ProfileId&) = default;

    [[nodiscard]] const std::string& value() const noexcept { return value_; }
    auto operator<=>(const ProfileId&) const = default;

private:
    explicit ProfileId(std::string_view value) : value_(value) {}

    std::string value_;
};

struct Profile {
    ProfileId id;
    std::filesystem::path auth_path;
    std::filesystem::path config_home;
    std::filesystem::path socket_path;
    bool silent = false;
    bool retired = false;
};

enum class DiagnosticKind {
    invalid_id,
    duplicate_id,
    invalid_directory,
    unsafe_directory,
    directory_unreadable,
    invalid_auth,
    auth_unreadable,
    invalid_marker,
    marker_unreadable,
};

struct Diagnostic {
    DiagnosticKind kind;
    std::filesystem::path path;
    std::error_code error;
};

struct DiscoveryResult {
    // Sorted by ID. Retired accounts and accounts with unknown retirement status are omitted.
    // An account with unknown silence status is returned with silent set to true.
    std::vector<Profile> profiles;
    // Sorted by path and kind.
    std::vector<Diagnostic> diagnostics;
};

class AccountRegistry {
public:
    // Root ancestry is caller-trusted. The supplied roots and discovered directories
    // themselves must be non-symlink directories owned by the effective UID, without
    // group or other write permission.
    // Retirement is checked before inspecting an account directory.
    [[nodiscard]] static DiscoveryResult discover(const std::filesystem::path& home,
                                                  const std::filesystem::path& state_root);
};

}  // namespace watchdog::accounts

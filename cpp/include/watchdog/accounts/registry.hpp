#pragma once

#include <compare>
#include <cstddef>
#include <filesystem>
#include <optional>
#include <span>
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
    bool operator==(const Profile&) const = default;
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
    // The home listing and the retirement directory were accessible. A missing
    // retirement directory is allowed. Uncertain per-account retirement still
    // withholds the associated account.
    bool complete = false;
};

class AccountRegistry {
public:
    // Root ancestry is caller-trusted. The supplied roots and discovered directories
    // themselves must be non-symlink directories owned by the effective UID, without
    // group or other write permission.
    // Retirement is checked before inspecting an account directory.
    [[nodiscard]] static DiscoveryResult discover(const std::filesystem::path& home,
                                                  const std::filesystem::path& state_root);

    // Stop at the snapshot account limit. Globally retired accounts are skipped
    // before inspecting their directories.
    [[nodiscard]] static DiscoveryResult discover_for_snapshot(const std::filesystem::path& home,
                                                               const std::filesystem::path& state_root);
};

class AccountSnapshot {
public:
    static constexpr std::size_t max_profiles = 32;
    // Version and end lines, plus the longest supported account lines.
    static constexpr std::size_t max_wire_bytes = 1127;

    // First import may supply the canonical primary only after the caller has
    // admitted its fixed directory and confirmed the absence precondition.
    [[nodiscard]] static std::optional<AccountSnapshot> from_discovery(
        const std::filesystem::path& home, const DiscoveryResult& discovery,
        bool include_missing_primary = false);
    // Check the fixed first-import directories and retirement marker using
    // metadata only. Opening the home directory for reading requires a wider grant.
    [[nodiscard]] static bool primary_creation_allowed(const std::filesystem::path& home,
                                                       const std::filesystem::path& state_root);

    // Only IDs and silence flags are transmitted. Derive every path beneath the
    // trusted home without inspecting it.
    [[nodiscard]] static std::optional<AccountSnapshot> decode(
        const std::filesystem::path& home, std::string_view wire);
    [[nodiscard]] std::string encode() const;
    [[nodiscard]] std::span<const Profile> profiles() const noexcept { return profiles_; }
    bool operator==(const AccountSnapshot&) const = default;

private:
    explicit AccountSnapshot(std::vector<Profile> profiles);

    std::vector<Profile> profiles_;
};

}  // namespace watchdog::accounts

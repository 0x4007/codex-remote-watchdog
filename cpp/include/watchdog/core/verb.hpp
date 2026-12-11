#pragma once

#include "watchdog/core/host.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace watchdog::core {

enum class Verb {
    inspect, probe, cycle, validate, validate_all, refresh_profile, adopt, export_profile,
    import_profile, recover, restart_daemon, logs, update, config_ensure, gateway_reload,
    gateway_pool, gateway_pool_repair, gateway_ensure, gateway_restart,
};

[[nodiscard]] constexpr bool is_gateway_service_verb(Verb verb) noexcept {
    return verb == Verb::gateway_ensure || verb == Verb::gateway_restart;
}

// Dispatch order is part of the helper capability report.
inline constexpr std::array ALL_VERBS{
    Verb::inspect, Verb::probe, Verb::cycle, Verb::validate, Verb::validate_all,
    Verb::refresh_profile, Verb::adopt, Verb::export_profile, Verb::import_profile,
    Verb::recover, Verb::restart_daemon, Verb::logs, Verb::update, Verb::config_ensure,
    Verb::gateway_reload, Verb::gateway_pool, Verb::gateway_pool_repair,
    Verb::gateway_ensure, Verb::gateway_restart,
};

enum class VerbNeed {
    codex_credentials_read, codex_credentials_write, socket, profile_sockets, loopback,
    codex_binary, interpreter, ssh, chatgpt, script_root, script_write, service_tools,
    service_read, process_table, launcher,
};

[[nodiscard]] std::string_view as_str(Verb verb) noexcept;
[[nodiscard]] std::string_view as_str(VerbNeed need) noexcept;
[[nodiscard]] std::optional<Verb> parse_verb(std::string_view text) noexcept;
[[nodiscard]] std::optional<VerbNeed> parse_verb_need(std::string_view text) noexcept;
[[nodiscard]] std::span<const VerbNeed> verb_needs(Verb verb) noexcept;

struct Permissions {
    bool read;
    bool write;
    bool net;
    bool run;
    bool profile_sockets;
    bool interpreter;
    bool ssh;
    bool socket;
    bool loopback;
    bool service_tools;
    bool service_read;
    bool process_table;
    bool launcher;
    bool gateway_pool_repair;
    bool script_root;
    bool script_write;
    bool operator==(const Permissions&) const = default;
};

[[nodiscard]] Permissions permissions_for(Verb verb) noexcept;

enum class InvocationErrorKind {
    unsupported_verb, unexpected_arguments, missing_arguments, unknown_profile,
    bad_expected_hash, bad_account_hash, bad_log_count,
};

struct InvocationError {
    InvocationErrorKind kind;
    std::optional<Verb> verb{};
    bool operator==(const InvocationError&) const = default;
};

[[nodiscard]] std::string error_message(const InvocationError& error);

// A validated invocation. Hashes, counts and profile IDs only enter argv
// through this boundary.
class HelperInvocation {
public:
    [[nodiscard]] static Result<HelperInvocation, InvocationError> parse(
        std::span<const std::string> argv);
    // Dispatch also checks the active registry snapshot. Syntax validation
    // alone only establishes that the profile name is safe to transport.
    [[nodiscard]] static Result<HelperInvocation, InvocationError> parse(
        std::span<const std::string> argv, std::span<const accounts::Profile> active_profiles);
    [[nodiscard]] static Result<HelperInvocation, InvocationError> make(Verb verb);
    [[nodiscard]] static Result<HelperInvocation, InvocationError> make(Verb verb,
                                                                        ProfileId profile);
    [[nodiscard]] static Result<HelperInvocation, InvocationError> make_import(
        ProfileId profile, std::optional<std::string> expected_sha256, std::string account_hash);
    [[nodiscard]] static Result<HelperInvocation, InvocationError> make_logs(std::uint16_t lines);

    [[nodiscard]] Verb verb() const noexcept { return verb_; }
    [[nodiscard]] const std::optional<ProfileId>& profile() const noexcept { return profile_; }
    [[nodiscard]] const std::optional<std::string>& expected_sha256() const noexcept {
        return expected_sha256_;
    }
    [[nodiscard]] const std::optional<std::string>& account_hash() const noexcept {
        return account_hash_;
    }
    [[nodiscard]] std::optional<std::uint16_t> lines() const noexcept { return lines_; }
    [[nodiscard]] std::vector<std::string> remote_args() const;
    bool operator==(const HelperInvocation&) const = default;

private:
    explicit HelperInvocation(Verb verb) : verb_(verb) {}

    Verb verb_;
    std::optional<ProfileId> profile_;
    std::optional<std::string> expected_sha256_;
    std::optional<std::string> account_hash_;
    std::optional<std::uint16_t> lines_;
};

struct HostInvocation {
    HostId host;
    HelperInvocation invocation;
    bool operator==(const HostInvocation&) const = default;
};

}  // namespace watchdog::core

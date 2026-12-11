#pragma once

#include "watchdog/core/runtime.hpp"

#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace watchdog::helper {

class HelperScope;

[[nodiscard]] const core::ProfileId& primary_profile();
[[nodiscard]] std::filesystem::path profile_home_for(const HelperScope& scope,
                                                     const core::ProfileId& profile);
[[nodiscard]] std::filesystem::path profile_socket_for(const HelperScope& scope,
                                                       const core::ProfileId& profile);
[[nodiscard]] std::optional<std::filesystem::path> resolve_codex_path(const HelperScope& scope);
[[nodiscard]] std::optional<std::string> cli_version(core::RuntimePort& runtime);
[[nodiscard]] std::optional<std::string> managed_codex_version(core::RuntimePort& runtime);
[[nodiscard]] std::optional<std::uint32_t> daemon_pid(const HelperScope& scope);
[[nodiscard]] core::DaemonCredentialReport daemon_credential_report(const HelperScope& scope);

struct RefreshInfo {
    bool ok = false;
    std::optional<std::string> digest;
    std::optional<std::string> account_id;
    std::optional<std::int64_t> last_refresh_ms;
    std::optional<std::int64_t> access_expires_ms;
};

[[nodiscard]] RefreshInfo read_refresh_info(const std::filesystem::path& auth_path);
[[nodiscard]] std::optional<std::string> refresh_digest_for(const std::filesystem::path& auth_path);
[[nodiscard]] std::optional<core::Json> rpc_or_null(core::RpcPort& session, std::string_view method,
                                                   core::Json params);
[[nodiscard]] std::optional<std::uint64_t> active_session_count(core::RuntimePort& runtime);
[[nodiscard]] std::optional<bool> wait_socket_released(core::RuntimePort& runtime);
[[nodiscard]] std::string_view runtime_detail(core::RuntimeError error) noexcept;

[[nodiscard]] core::Json nullable(const std::optional<std::string>& value);
[[nodiscard]] std::optional<std::string> pick_string(const core::Json* source, std::string_view key);
[[nodiscard]] std::optional<double> pick_number(const core::Json* source, std::string_view key);
[[nodiscard]] std::string utf8_lossy(std::string_view text);
[[nodiscard]] std::string utf8_lossy(std::span<const std::uint8_t> bytes);
[[nodiscard]] std::vector<std::string_view> split_whitespace(std::string_view text);
[[nodiscard]] std::string truncate_detail(std::string_view value, std::size_t limit);

[[nodiscard]] std::optional<core::Json> read_state_json(const std::filesystem::path& path);
[[nodiscard]] std::error_code prepare_private_dir(const std::filesystem::path& path);
[[nodiscard]] std::error_code write_state_json(const std::filesystem::path& path,
                                               const core::Json& value);
[[nodiscard]] std::filesystem::path state_file(const HelperScope& scope, std::string_view name);
[[nodiscard]] std::optional<std::string_view> gateway_repo(const HelperScope& scope);
[[nodiscard]] std::uint32_t current_uid() noexcept;

}  // namespace watchdog::helper

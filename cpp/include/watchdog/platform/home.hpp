#pragma once

#include "watchdog/io/fd.hpp"
#include "watchdog/platform/platform.hpp"

namespace watchdog::platform {

[[nodiscard]] core::Result<bool, core::RuntimeError> profile_socket_state(
    const WorkerGrant& grant, const core::ProfileId& profile);
[[nodiscard]] core::Result<io::UniqueFd, core::RuntimeError> connect_profile_socket(
    const WorkerGrant& grant, const core::ProfileId& profile);
[[nodiscard]] core::Result<std::string, core::RuntimeError> usage_account_from_profile(
    const WorkerGrant& grant, const core::ProfileId& profile, std::string_view expected_sha256,
    std::string_view access_token);
[[nodiscard]] core::Result<std::pair<std::string, std::string>, core::RuntimeError>
usage_candidate_from_import(
    const WorkerGrant& grant, const core::ProfileId& profile, const core::Json& envelope);
[[nodiscard]] std::optional<std::string> read_gateway_admin_token(core::HostId host);

}  // namespace watchdog::platform

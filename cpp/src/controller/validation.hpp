#pragma once

#include "watchdog/controller/model.hpp"

#include <span>

namespace watchdog::controller {

using ValidationDonor = std::pair<core::ExecutionTarget, core::ProfileId>;

[[nodiscard]] std::optional<ValidationDonor> validation_donor(
    std::span<const ValidationDonor> donors);

[[nodiscard]] std::optional<ProfileSummary> inspect_profile(core::RuntimePort& runtime,
                                                           core::ExecutionTarget target,
                                                           const core::ProfileId& profile);

[[nodiscard]] ValidationVerdict validate_profile(
    core::RuntimePort& runtime, core::ExecutionTarget target, const core::ProfileId& profile,
    std::optional<std::string_view> expected_sha256 = std::nullopt);

}  // namespace watchdog::controller

#pragma once

#include "watchdog/platform/launch.hpp"

namespace watchdog::platform::detail {

using HelperInput = std::optional<std::vector<std::uint8_t>>;
[[nodiscard]] core::Result<HelperInput, core::HelperRequestError> read_helper_stdin();

}  // namespace watchdog::platform::detail

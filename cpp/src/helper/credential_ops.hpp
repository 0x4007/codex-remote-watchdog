#pragma once

#include "watchdog/helper/helper.hpp"

namespace watchdog::helper {

[[nodiscard]] core::HelperEnvelope credential_operation(const HelperScope& scope,
    const core::HelperRequest& request, core::RuntimePort& runtime, const core::Clock& clock);

}  // namespace watchdog::helper

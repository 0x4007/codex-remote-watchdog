#pragma once

#include "watchdog/core/runtime.hpp"

#include <string>
#include <utility>

namespace watchdog::helper {

class HelperScope;

[[nodiscard]] std::pair<std::string, core::ProbeReport> probe_report(const HelperScope& scope,
                                                                    core::RuntimePort& runtime,
                                                                    const core::Clock& clock);
[[nodiscard]] core::HelperEnvelope probe_envelope(const HelperScope& scope, core::RuntimePort& runtime,
                                                  const core::Clock& clock);

}  // namespace watchdog::helper

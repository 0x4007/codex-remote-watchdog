#pragma once

#include "watchdog/core/runtime.hpp"

namespace watchdog::helper {

class HelperScope;

[[nodiscard]] core::HelperEnvelope inspect(const HelperScope& scope, core::RuntimePort& runtime);
[[nodiscard]] core::HelperEnvelope cycle(const HelperScope& scope, core::RuntimePort& runtime,
                                         const core::Clock& clock);
[[nodiscard]] core::HelperEnvelope validate(const HelperScope& scope, const core::ProfileId& profile,
                                            core::RuntimePort& runtime, const core::Clock& clock);
[[nodiscard]] core::HelperEnvelope validate_all(const HelperScope& scope, core::RuntimePort& runtime,
                                                const core::Clock& clock);
[[nodiscard]] core::HelperEnvelope refresh_profile(const HelperScope& scope,
                                                   const core::ProfileId& profile,
                                                   core::RuntimePort& runtime,
                                                   const core::Clock& clock);
[[nodiscard]] core::HelperEnvelope recover(const HelperScope& scope, core::RuntimePort& runtime,
                                           const core::Clock& clock);
[[nodiscard]] core::HelperEnvelope restart_daemon(const HelperScope& scope, core::RuntimePort& runtime,
                                                  const core::Clock& clock);
[[nodiscard]] core::HelperEnvelope logs(const HelperScope& scope, std::uint16_t lines);
[[nodiscard]] core::HelperEnvelope update(const HelperScope& scope, core::RuntimePort& runtime,
                                          const core::Clock& clock);

}  // namespace watchdog::helper

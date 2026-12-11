#pragma once

#include "watchdog/gateway/gateway.hpp"
#include "watchdog/helper/diagnostics.hpp"
#include "watchdog/helper/helper.hpp"

namespace watchdog::helper {

[[nodiscard]] gateway::GatewayEvaluation host_gateway_evaluation(const HelperScope& scope,
                                                                  core::RuntimePort& runtime);
[[nodiscard]] core::HelperEnvelope gateway_ensure(const HelperScope& scope, core::RuntimePort& runtime);
[[nodiscard]] core::HelperEnvelope gateway_restart(const HelperScope& scope, core::RuntimePort& runtime);
[[nodiscard]] GatewayPoolResult gateway_pool_result(const HelperScope& scope, core::RuntimePort& runtime,
                                                     const core::Clock& clock);
[[nodiscard]] gateway::GatewayPoolFacts gateway_pool_facts(const HelperScope& scope,
                                                           core::RuntimePort& runtime,
                                                           const core::Clock& clock);
[[nodiscard]] core::HelperEnvelope gateway_pool(const HelperScope& scope, core::RuntimePort& runtime,
                                                const core::Clock& clock);
[[nodiscard]] core::HelperEnvelope gateway_reload(const HelperScope& scope, core::RuntimePort& runtime,
                                                  const core::Clock& clock);
[[nodiscard]] core::HelperEnvelope gateway_pool_repair(const HelperScope& scope,
                                                       core::RuntimePort& runtime,
                                                       const core::Clock& clock);

}  // namespace watchdog::helper

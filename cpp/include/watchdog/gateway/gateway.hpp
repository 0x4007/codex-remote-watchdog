#pragma once

#include "watchdog/gateway/health.hpp"
#include "watchdog/gateway/listener.hpp"

namespace watchdog::gateway {

// A passive probe reports observed evidence through a typed error boundary.
template <typename Error = core::RuntimeError>
class GatewayProbe {
public:
    virtual ~GatewayProbe() = default;
    [[nodiscard]] virtual core::Result<GatewayEvaluation, Error> probe(core::HostId host) = 0;
};

}  // namespace watchdog::gateway

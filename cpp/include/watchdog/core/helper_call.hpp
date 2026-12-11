#pragma once

#include "watchdog/core/protocol.hpp"

namespace watchdog::core {

// The run-helper member of the worker/supervisor JSON protocol. The broker
// authorizes the target, role and deadline before dispatching the request.
struct HelperCall {
    std::uint64_t id;
    ExecutionTarget target;
    HelperRequest request;
    std::uint64_t deadline_ms;
};

[[nodiscard]] Json to_json(const HelperCall& call);
[[nodiscard]] Result<HelperCall, ProtocolError> helper_call_from_json(const Json& value);

}  // namespace watchdog::core

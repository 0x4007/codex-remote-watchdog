#include "watchdog/controller/controller.hpp"

namespace watchdog::controller {

core::Result<core::HelperRun, core::RuntimeError> invoke(
    core::RuntimePort& runtime, core::ExecutionTarget target,
    core::Result<core::HelperInvocation, core::InvocationError> invocation,
    std::chrono::milliseconds deadline, std::optional<std::vector<std::uint8_t>> input) {
    if (!invocation) return core::RuntimeError::invalid_request;
    auto request = core::HelperRequest::make(std::move(*invocation), std::move(input));
    if (!request) return core::RuntimeError::invalid_request;
    return runtime.run_helper(target, *request, deadline);
}

core::Json to_json(const CycleEvent& event) {
    const auto nullable = [](const std::optional<std::string>& value) -> core::Json {
        return value ? core::Json(*value) : core::Json(nullptr);
    };
    core::JsonObject fields;
    for (const auto& [key, value] : event.fields) fields.emplace_back(key, value);
    return core::JsonObject{{"action", event.action}, {"host", nullable(event.host)},
                            {"result", nullable(event.result)}, {"detail", nullable(event.detail)},
                            {"fields", std::move(fields)}};
}

std::string error_message(ControllerError error) {
    switch (error.kind()) {
        case ControllerError::Kind::unresolved: return "controller engine is unresolved in the shared foundation";
        case ControllerError::Kind::invalid_state: return "controller state is invalid";
        case ControllerError::Kind::persistence: return "controller state could not be persisted";
        case ControllerError::Kind::denied: return "controller effect was denied";
        case ControllerError::Kind::runtime:
            return "controller runtime failed: " + std::string(core::error_message(*error.runtime_cause()));
    }
    return "controller runtime failed";
}

}  // namespace watchdog::controller

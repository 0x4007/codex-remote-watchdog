#pragma once

#include "watchdog/core/runtime.hpp"
#include "watchdog/gateway/health.hpp"

#include <cstdint>
#include <optional>
#include <utility>
#include <variant>

namespace watchdog::helper {

enum class GatewayRuntimeErrorClass {
    unresolved, deadline, denied, missing_api_key, invalid_request, transport, protocol, truncated, io,
};
enum class GatewayJsonClass { not_attempted, invalid, valid };
enum class AuthHealthCause {
    not_attempted, read_inconclusive, metadata_shape, capacity_not_fresh, slot_metadata_inconsistent,
    slots_not_fully_verified, auth_failed, ok, unrecognized,
};

struct GatewayReadNotAttempted {
    bool operator==(const GatewayReadNotAttempted&) const = default;
};

struct GatewayReadRuntime {
    GatewayRuntimeErrorClass error;
    bool operator==(const GatewayReadRuntime&) const = default;
};

struct GatewayReadHttp {
    std::uint16_t status;
    bool truncated;
    GatewayJsonClass json;
    bool operator==(const GatewayReadHttp&) const = default;
};

using GatewayReadOutcome = std::variant<GatewayReadNotAttempted, GatewayReadRuntime, GatewayReadHttp>;

struct GatewayPoolDiagnostics {
    GatewayReadOutcome capacity_read;
    GatewayReadOutcome identity_read;
    AuthHealthCause auth_health_cause;

    [[nodiscard]] static GatewayPoolDiagnostics not_attempted();
    void append_to(core::JsonObject& fields) const;
};

struct GatewayPoolResult {
    gateway::GatewayPoolFacts facts;
    GatewayPoolDiagnostics diagnostics;

    [[nodiscard]] static GatewayPoolResult not_attempted(gateway::GatewayPoolFacts facts);
    void append_to(core::JsonObject& fields) const;
};

[[nodiscard]] GatewayRuntimeErrorClass gateway_error_class(core::RuntimeError error) noexcept;
[[nodiscard]] core::Json to_json(const GatewayReadOutcome& outcome);
[[nodiscard]] std::pair<std::optional<core::Json>, GatewayReadOutcome> read_gateway_payload(
    core::RuntimePort& runtime, core::GatewayReadKind kind);
[[nodiscard]] AuthHealthCause auth_health_cause(const gateway::GatewayAccountHealth& health);

}  // namespace watchdog::helper

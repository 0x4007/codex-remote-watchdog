#include "watchdog/helper/diagnostics.hpp"

#include <string_view>
#include <type_traits>
#include <utility>

namespace watchdog::helper {
namespace {

using core::Json;
using core::JsonObject;

std::string_view as_str(GatewayRuntimeErrorClass error) noexcept {
    switch (error) {
    case GatewayRuntimeErrorClass::unresolved: return "unresolved";
    case GatewayRuntimeErrorClass::deadline: return "deadline";
    case GatewayRuntimeErrorClass::denied: return "denied";
    case GatewayRuntimeErrorClass::missing_api_key: return "missing_api_key";
    case GatewayRuntimeErrorClass::invalid_request: return "invalid_request";
    case GatewayRuntimeErrorClass::transport: return "transport";
    case GatewayRuntimeErrorClass::protocol: return "protocol";
    case GatewayRuntimeErrorClass::truncated: return "truncated";
    case GatewayRuntimeErrorClass::io: return "io";
    }
    return {};
}

std::string_view as_str(GatewayJsonClass json) noexcept {
    switch (json) {
    case GatewayJsonClass::not_attempted: return "not_attempted";
    case GatewayJsonClass::invalid: return "invalid";
    case GatewayJsonClass::valid: return "valid";
    }
    return {};
}

std::string_view as_str(AuthHealthCause cause) noexcept {
    switch (cause) {
    case AuthHealthCause::not_attempted: return "not_attempted";
    case AuthHealthCause::read_inconclusive: return "read_inconclusive";
    case AuthHealthCause::metadata_shape: return "metadata_shape";
    case AuthHealthCause::capacity_not_fresh: return "capacity_not_fresh";
    case AuthHealthCause::slot_metadata_inconsistent: return "slot_metadata_inconsistent";
    case AuthHealthCause::slots_not_fully_verified: return "slots_not_fully_verified";
    case AuthHealthCause::auth_failed: return "auth_failed";
    case AuthHealthCause::ok: return "ok";
    case AuthHealthCause::unrecognized: return "unrecognized";
    }
    return {};
}

}  // namespace

GatewayRuntimeErrorClass gateway_error_class(core::RuntimeError error) noexcept {
    switch (error) {
    case core::RuntimeError::unresolved: return GatewayRuntimeErrorClass::unresolved;
    case core::RuntimeError::deadline: return GatewayRuntimeErrorClass::deadline;
    case core::RuntimeError::denied: return GatewayRuntimeErrorClass::denied;
    case core::RuntimeError::missing_api_key: return GatewayRuntimeErrorClass::missing_api_key;
    case core::RuntimeError::invalid_request: return GatewayRuntimeErrorClass::invalid_request;
    case core::RuntimeError::transport: return GatewayRuntimeErrorClass::transport;
    case core::RuntimeError::protocol: return GatewayRuntimeErrorClass::protocol;
    case core::RuntimeError::truncated: return GatewayRuntimeErrorClass::truncated;
    case core::RuntimeError::io: return GatewayRuntimeErrorClass::io;
    }
    return GatewayRuntimeErrorClass::unresolved;
}

Json to_json(const GatewayReadOutcome& outcome) {
    return std::visit([](const auto& value) -> Json {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, GatewayReadHttp>) {
            return JsonObject{{"kind", "http"}, {"status", value.status},
                {"truncated", value.truncated}, {"json", as_str(value.json)}};
        } else if constexpr (std::is_same_v<T, GatewayReadRuntime>) {
            return JsonObject{{"kind", "runtime"}, {"error", as_str(value.error)}};
        } else {
            return JsonObject{{"kind", "not_attempted"}};
        }
    }, outcome);
}

GatewayPoolDiagnostics GatewayPoolDiagnostics::not_attempted() {
    return {GatewayReadNotAttempted{}, GatewayReadNotAttempted{}, AuthHealthCause::not_attempted};
}

void GatewayPoolDiagnostics::append_to(JsonObject& fields) const {
    core::set(fields, "authHealthCause", as_str(auth_health_cause));
    core::set(fields, "capacityRead", to_json(capacity_read));
    core::set(fields, "identityRead", to_json(identity_read));
}

GatewayPoolResult GatewayPoolResult::not_attempted(gateway::GatewayPoolFacts facts) {
    return {std::move(facts), GatewayPoolDiagnostics::not_attempted()};
}

void GatewayPoolResult::append_to(JsonObject& fields) const {
    diagnostics.append_to(fields);
}

std::pair<std::optional<Json>, GatewayReadOutcome> read_gateway_payload(
    core::RuntimePort& runtime, core::GatewayReadKind kind) {
    const auto reply = runtime.network(core::network::GatewayRead{kind});
    if (!reply) {
        return {std::nullopt, GatewayReadRuntime{gateway_error_class(reply.error())}};
    }
    GatewayReadHttp outcome{reply->status, reply->truncated, GatewayJsonClass::not_attempted};
    if (reply->status != 200 || reply->truncated) {
        return {std::nullopt, outcome};
    }
    const auto body = reply->body.empty() ? std::string_view{}
        : std::string_view(reinterpret_cast<const char*>(reply->body.data()), reply->body.size());
    auto result = core::parse_json(body);
    outcome.json = result ? GatewayJsonClass::valid : GatewayJsonClass::invalid;
    return {result ? std::optional(std::move(*result)) : std::nullopt, outcome};
}

AuthHealthCause auth_health_cause(const gateway::GatewayAccountHealth& health) {
    switch (health.state) {
    case gateway::GatewayAccountHealthState::ok: return AuthHealthCause::ok;
    case gateway::GatewayAccountHealthState::auth_failed: return AuthHealthCause::auth_failed;
    case gateway::GatewayAccountHealthState::unknown: break;
    }
    if (health.detail == "gateway account health read was inconclusive") {
        return AuthHealthCause::read_inconclusive;
    }
    if (health.detail == "gateway account health metadata was unavailable"
        || health.detail == "gateway account health was not reported"
        || health.detail == "gateway account health report was malformed") {
        return AuthHealthCause::metadata_shape;
    }
    if (health.detail == "gateway account capacity snapshot was not fresh") {
        return AuthHealthCause::capacity_not_fresh;
    }
    if (health.detail == "gateway account slot metadata was inconsistent") {
        return AuthHealthCause::slot_metadata_inconsistent;
    }
    if (health.detail == "gateway account usage was not fully verified") {
        return AuthHealthCause::slots_not_fully_verified;
    }
    return AuthHealthCause::unrecognized;
}

}  // namespace watchdog::helper

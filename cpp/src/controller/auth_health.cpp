#include "auth_health.hpp"

#include <array>
#include <limits>
#include <utility>

namespace watchdog::controller::diagnostics {
namespace {

using namespace std::string_view_literals;

constexpr std::array cause_tokens{
    std::pair{AuthHealthCause::not_attempted, "not_attempted"sv},
    std::pair{AuthHealthCause::read_inconclusive, "read_inconclusive"sv},
    std::pair{AuthHealthCause::metadata_shape, "metadata_shape"sv},
    std::pair{AuthHealthCause::capacity_not_fresh, "capacity_not_fresh"sv},
    std::pair{AuthHealthCause::slot_metadata_inconsistent, "slot_metadata_inconsistent"sv},
    std::pair{AuthHealthCause::slots_not_fully_verified, "slots_not_fully_verified"sv},
    std::pair{AuthHealthCause::auth_failed, "auth_failed"sv},
    std::pair{AuthHealthCause::ok, "ok"sv},
};

constexpr std::array runtime_error_tokens{
    std::pair{core::RuntimeError::unresolved, "unresolved"sv},
    std::pair{core::RuntimeError::deadline, "deadline"sv},
    std::pair{core::RuntimeError::denied, "denied"sv},
    std::pair{core::RuntimeError::missing_api_key, "missing_api_key"sv},
    std::pair{core::RuntimeError::invalid_request, "invalid_request"sv},
    std::pair{core::RuntimeError::transport, "transport"sv},
    std::pair{core::RuntimeError::protocol, "protocol"sv},
    std::pair{core::RuntimeError::truncated, "truncated"sv},
    std::pair{core::RuntimeError::io, "io"sv},
};

constexpr std::array json_class_tokens{
    std::pair{ReadJsonClass::not_attempted, "not_attempted"sv},
    std::pair{ReadJsonClass::invalid, "invalid"sv},
    std::pair{ReadJsonClass::valid, "valid"sv},
};

std::string_view read_state_name(ReadState state) {
    switch (state) {
    case ReadState::absent: return "absent";
    case ReadState::malformed: return "malformed";
    case ReadState::not_attempted: return "not_attempted";
    }
    return "malformed";
}

std::optional<ReadJsonClass> read_json_class(const core::Json* value) {
    const auto* text = value ? value->as_string() : nullptr;
    if (text) {
        for (const auto& [classification, token] : json_class_tokens) {
            if (*text == token) {
                return classification;
            }
        }
    }
    return std::nullopt;
}

std::string_view read_json_name(ReadJsonClass classification) {
    for (const auto& [kind, token] : json_class_tokens) {
        if (kind == classification) {
            return token;
        }
    }
    return "invalid";
}

}  // namespace

std::string_view runtime_error_name(core::RuntimeError error) noexcept {
    for (const auto& [kind, token] : runtime_error_tokens) {
        if (kind == error) {
            return token;
        }
    }
    return "unknown";
}

std::optional<core::RuntimeError> parse_runtime_error(std::string_view value) noexcept {
    for (const auto& [kind, token] : runtime_error_tokens) {
        if (value == token) {
            return kind;
        }
    }
    return std::nullopt;
}

AuthHealthCause auth_health_cause(const core::Json* value) {
    if (!value) {
        return AuthHealthCause::absent;
    }
    const auto* text = value->as_string();
    if (!text) {
        return AuthHealthCause::malformed;
    }
    for (const auto& [cause, token] : cause_tokens) {
        if (*text == token) {
            return cause;
        }
    }
    return AuthHealthCause::unrecognized;
}

std::string_view as_str(AuthHealthCause cause) noexcept {
    for (const auto& [kind, token] : cause_tokens) {
        if (kind == cause) {
            return token;
        }
    }
    if (cause == AuthHealthCause::absent) {
        return "absent";
    }
    return cause == AuthHealthCause::malformed ? "malformed" : "unrecognized";
}

ReadOutcome read_outcome(const core::Json* value) {
    if (!value) {
        return ReadState::absent;
    }
    const auto* field = value->get("kind");
    const auto* kind = field ? field->as_string() : nullptr;
    if (!kind) {
        return ReadState::malformed;
    }
    if (*kind == "not_attempted") {
        return ReadState::not_attempted;
    }
    if (*kind == "runtime") {
        const auto* error = value->get("error");
        const auto* name = error ? error->as_string() : nullptr;
        if (name) {
            if (const auto parsed = parse_runtime_error(*name)) {
                return *parsed;
            }
        }
        return ReadState::malformed;
    }
    if (*kind != "http") {
        return ReadState::malformed;
    }
    const auto* status_field = value->get("status");
    const auto* truncated_field = value->get("truncated");
    if (!status_field || !truncated_field) {
        return ReadState::malformed;
    }
    const auto status = status_field->as_u64();
    const auto truncated = truncated_field->as_bool();
    const auto json = read_json_class(value->get("json"));
    if (!status || *status > std::numeric_limits<std::uint16_t>::max() || !truncated || !json) {
        return ReadState::malformed;
    }
    return HttpRead{static_cast<std::uint16_t>(*status), *truncated, *json};
}

core::Json to_json(const ReadOutcome& outcome) {
    if (const auto* state = std::get_if<ReadState>(&outcome)) {
        return core::JsonObject{{"kind", read_state_name(*state)}};
    }
    if (const auto* error = std::get_if<core::RuntimeError>(&outcome)) {
        return core::JsonObject{{"kind", "runtime"}, {"error", runtime_error_name(*error)}};
    }
    const auto& http = std::get<HttpRead>(outcome);
    return core::JsonObject{
        {"kind", "http"},
        {"status", http.status},
        {"truncated", http.truncated},
        {"json", read_json_name(http.json)},
    };
}

}  // namespace watchdog::controller::diagnostics

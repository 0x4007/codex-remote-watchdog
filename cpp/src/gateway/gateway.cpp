#include "watchdog/gateway/gateway.hpp"

#include "detail.hpp"

#include <array>
#include <functional>
#include <initializer_list>
#include <iterator>

namespace watchdog::gateway {
namespace {

using core::Json;
using core::JsonObject;
using detail::nullable;
using namespace std::string_view_literals;

inline constexpr std::array gateway_statuses{
    std::pair{GatewayStatus::ok, "ok"sv},
    std::pair{GatewayStatus::not_applicable, "not_applicable"sv},
    std::pair{GatewayStatus::unknown, "unknown"sv},
    std::pair{GatewayStatus::unavailable, "unavailable"sv},
    std::pair{GatewayStatus::loopback_only, "loopback_only"sv},
    std::pair{GatewayStatus::auth_mismatch, "auth_mismatch"sv},
    std::pair{GatewayStatus::stale_definition, "stale_definition"sv},
    std::pair{GatewayStatus::unsafe_plist, "unsafe_plist"sv},
    std::pair{GatewayStatus::job_unknown, "job_unknown"sv},
};
inline constexpr std::array listener_states{
    std::pair{GatewayListenerState::ok, "ok"sv},
    std::pair{GatewayListenerState::loopback_only, "loopback_only"sv},
    std::pair{GatewayListenerState::absent, "absent"sv},
    std::pair{GatewayListenerState::unreachable, "unreachable"sv},
    std::pair{GatewayListenerState::unknown, "unknown"sv},
};
inline constexpr std::array auth_expectations{
    std::pair{GatewayAuthExpectation::local_no_auth, "local_no_auth"sv},
    std::pair{GatewayAuthExpectation::auth_required, "auth_required"sv},
};
inline constexpr std::array auth_states{
    std::pair{GatewayAuthState::ok, "ok"sv},
    std::pair{GatewayAuthState::mismatch, "mismatch"sv},
    std::pair{GatewayAuthState::unknown, "unknown"sv},
};

template <typename T, std::size_t N>
std::string_view print(const std::array<std::pair<T, std::string_view>, N>& values,
                       T value) noexcept {
    for (const auto& [candidate, text] : values) {
        if (candidate == value) {
            return text;
        }
    }
    return {};
}

template <typename T, std::size_t N>
std::optional<T> parse(const std::array<std::pair<T, std::string_view>, N>& values,
                       std::string_view text) noexcept {
    for (const auto& [candidate, candidate_text] : values) {
        if (candidate_text == text) {
            return candidate;
        }
    }
    return std::nullopt;
}

JsonObject with_extra(JsonObject fields, const JsonObject& extra) {
    auto sorted = core::sorted_json(Json(extra));
    auto* members = sorted.as_object();
    fields.insert(fields.end(), std::make_move_iterator(members->begin()),
                  std::make_move_iterator(members->end()));
    return fields;
}

std::optional<JsonObject> extra_fields(
    const Json& value, std::initializer_list<std::string_view> known) {
    const auto* object = value.as_object();
    if (!object) {
        return std::nullopt;
    }
    for (const auto field : known) {
        if (std::ranges::count(*object, field, [](const auto& member) {
                return std::string_view(member.first);
            }) > 1) {
            return std::nullopt;
        }
    }
    JsonObject extra;
    for (const auto& [key, entry] : *object) {
        if (std::ranges::find(known, key) == known.end()) {
            extra.emplace_back(key, entry);
        }
    }
    auto sorted = core::sorted_json(Json(std::move(extra)));
    return std::move(*sorted.as_object());
}

std::optional<std::string> read_string(const Json& value) {
    return value.as_string() ? std::optional(*value.as_string()) : std::nullopt;
}

std::optional<std::uint16_t> read_http_status(const Json& value) {
    const auto status = value.as_u64();
    return status && std::in_range<std::uint16_t>(*status)
        ? std::optional(static_cast<std::uint16_t>(*status)) : std::nullopt;
}

template <typename T, typename Convert>
bool read_optional(const Json& source, std::string_view key, std::optional<T>& out, Convert convert) {
    const auto* value = source.get(key);
    if (value && !value->is_null()) {
        out = std::invoke(convert, *value);
        return out.has_value();
    }
    return true;
}

}  // namespace

std::string_view as_str(GatewayStatus status) noexcept { return print(gateway_statuses, status); }
std::string_view as_str(GatewayListenerState state) noexcept { return print(listener_states, state); }
std::string_view as_str(GatewayAuthExpectation expected) noexcept { return print(auth_expectations, expected); }
std::string_view as_str(GatewayAuthState state) noexcept { return print(auth_states, state); }

std::string_view as_str(GatewayBindScope bind) noexcept {
    switch (bind) {
    case GatewayBindScope::lan: return "lan";
    case GatewayBindScope::loopback: return "loopback";
    case GatewayBindScope::absent: return "absent";
    case GatewayBindScope::unknown: return "unknown";
    }
    return {};
}

std::optional<GatewayStatus> parse_gateway_status(std::string_view text) noexcept {
    return parse(gateway_statuses, text);
}
std::optional<GatewayListenerState> parse_gateway_listener_state(std::string_view text) noexcept {
    return parse(listener_states, text);
}
std::optional<GatewayAuthExpectation> parse_gateway_auth_expectation(std::string_view text) noexcept {
    return parse(auth_expectations, text);
}
std::optional<GatewayAuthState> parse_gateway_auth_state(std::string_view text) noexcept {
    return parse(auth_states, text);
}

Json to_json(const GatewayAuthFacts& facts) {
    return with_extra({
        {"expected", as_str(facts.expected)},
        {"state", as_str(facts.state)},
        {"status", nullable(facts.status)},
        {"detail", nullable(facts.detail)},
    }, facts.extra);
}

Json to_json(const GatewayEvaluation& evaluation) {
    JsonObject fields{
        {"status", as_str(evaluation.status)},
        {"applicable", nullable(evaluation.applicable)},
        {"reachable", nullable(evaluation.reachable)},
        {"listener", as_str(evaluation.listener)},
    };
    if (evaluation.health) {
        fields.emplace_back("health", *evaluation.health);
    }
    if (evaluation.unit_state) {
        fields.emplace_back("unitState", *evaluation.unit_state);
    }
    fields.insert(fields.end(), {
        {"auth", evaluation.auth ? to_json(*evaluation.auth) : Json(nullptr)},
        {"plistTrusted", nullable(evaluation.plist_trusted)},
        {"jobFailedOrNotRunning", nullable(evaluation.job_failed_or_not_running)},
        {"staleDefinition", nullable(evaluation.stale_definition)},
        {"recoveryEligible", evaluation.recovery_eligible},
        {"fingerprint", nullable(evaluation.fingerprint)},
        {"detail", nullable(evaluation.detail)},
    });
    return with_extra(std::move(fields), evaluation.extra);
}

Json to_json(const GatewayListenerFacts& facts) {
    JsonObject result{
        {"bind", as_str(facts.bind)},
        {"reachable", nullable(facts.reachable)},
        {"refused", facts.refused},
    };
    if (facts.health) {
        result.emplace_back("health", *facts.health);
    }
    if (facts.auth) {
        result.emplace_back("auth", to_json(*facts.auth));
    }
    return result;
}

Json to_json(const GatewayJobFacts& facts) {
    return JsonObject{
        {"known", facts.known},
        {"state", nullable(facts.state)},
        {"lastExitCode", nullable(facts.last_exit_code)},
        {"arguments", facts.arguments ? Json(detail::json_array(*facts.arguments, [](const auto& arg) {
             return Json(arg);
         })) : Json(nullptr)},
        {"plistPath", nullable(facts.plist_path)},
    };
}

std::optional<GatewayAuthFacts> gateway_auth_facts_from_json(const Json& value) {
    auto extra = extra_fields(value, {"expected", "state", "status", "detail"});
    const auto* expected_text = detail::string_at(value.get("expected"));
    const auto* state_text = detail::string_at(value.get("state"));
    if (!extra || !expected_text || !state_text) {
        return std::nullopt;
    }
    const auto expected = parse_gateway_auth_expectation(*expected_text);
    const auto state = parse_gateway_auth_state(*state_text);
    if (!expected || !state) {
        return std::nullopt;
    }
    GatewayAuthFacts result{*expected, *state, {}, {}, std::move(*extra)};
    if (!read_optional(value, "status", result.status, read_http_status)
        || !read_optional(value, "detail", result.detail, read_string)) {
        return std::nullopt;
    }
    return result;
}

std::optional<GatewayEvaluation> gateway_evaluation_from_json(const Json& value) {
    auto extra = extra_fields(value, {"status", "applicable", "reachable", "listener", "auth",
        "plistTrusted", "jobFailedOrNotRunning", "staleDefinition", "recoveryEligible",
        "fingerprint", "detail", "health", "unitState"});
    const auto* status_text = detail::string_at(value.get("status"));
    const auto* listener_text = detail::string_at(value.get("listener"));
    const auto* recovery_eligible = value.get("recoveryEligible");
    if (!extra || !status_text || !listener_text || !recovery_eligible) {
        return std::nullopt;
    }
    const auto status = parse_gateway_status(*status_text);
    const auto listener = parse_gateway_listener_state(*listener_text);
    const auto eligible = recovery_eligible->as_bool();
    if (!status || !listener || !eligible) {
        return std::nullopt;
    }
    GatewayEvaluation result{*status, {}, {}, *listener, {}, {}, {}, {}, *eligible, {}, {},
                             std::move(*extra)};
    if (!read_optional(value, "applicable", result.applicable, &Json::as_bool)
        || !read_optional(value, "reachable", result.reachable, &Json::as_bool)
        || !read_optional(value, "auth", result.auth, gateway_auth_facts_from_json)
        || !read_optional(value, "plistTrusted", result.plist_trusted, &Json::as_bool)
        || !read_optional(value, "jobFailedOrNotRunning", result.job_failed_or_not_running, &Json::as_bool)
        || !read_optional(value, "staleDefinition", result.stale_definition, &Json::as_bool)
        || !read_optional(value, "fingerprint", result.fingerprint, read_string)
        || !read_optional(value, "detail", result.detail, read_string)
        || !read_optional(value, "health", result.health, read_http_status)
        || !read_optional(value, "unitState", result.unit_state, read_string)) {
        return std::nullopt;
    }
    return result;
}

}  // namespace watchdog::gateway

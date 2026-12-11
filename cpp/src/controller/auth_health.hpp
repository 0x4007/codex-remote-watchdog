#pragma once

#include "watchdog/core/runtime.hpp"

#include <cstdint>
#include <optional>
#include <string_view>
#include <variant>

namespace watchdog::controller::diagnostics {

enum class AuthHealthCause {
    absent, malformed, unrecognized, not_attempted, read_inconclusive, metadata_shape,
    capacity_not_fresh, slot_metadata_inconsistent, slots_not_fully_verified, auth_failed, ok,
};

enum class ReadState { absent, malformed, not_attempted };
enum class ReadJsonClass { not_attempted, invalid, valid };

struct HttpRead {
    std::uint16_t status;
    bool truncated;
    ReadJsonClass json;
};

using ReadOutcome = std::variant<ReadState, core::RuntimeError, HttpRead>;

[[nodiscard]] AuthHealthCause auth_health_cause(const core::Json* value);
[[nodiscard]] ReadOutcome read_outcome(const core::Json* value);
[[nodiscard]] std::string_view as_str(AuthHealthCause cause) noexcept;
[[nodiscard]] core::Json to_json(const ReadOutcome& outcome);
[[nodiscard]] std::string_view runtime_error_name(core::RuntimeError error) noexcept;
[[nodiscard]] std::optional<core::RuntimeError> parse_runtime_error(
    std::string_view value) noexcept;

}  // namespace watchdog::controller::diagnostics

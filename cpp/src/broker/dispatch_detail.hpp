#pragma once

#include "watchdog/platform/wire.hpp"

namespace watchdog::platform::dispatch_detail {

inline constexpr auto IPC_GRACE = std::chrono::seconds(5);

[[nodiscard]] std::string_view error_code(core::RuntimeError error) noexcept;
[[nodiscard]] core::RuntimeError error_from_code(std::string_view code) noexcept;
[[nodiscard]] std::string_view gateway_read_name(core::GatewayReadKind kind) noexcept;
[[nodiscard]] std::optional<core::GatewayReadKind> parse_gateway_read(std::string_view value) noexcept;
[[nodiscard]] wire::Request wire_operation(const core::FixedOperation& operation);
[[nodiscard]] core::Result<core::FixedOperation, core::RuntimeError> parse_fixed(
    const wire::Request& request);

}  // namespace watchdog::platform::dispatch_detail

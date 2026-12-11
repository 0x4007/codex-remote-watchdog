#pragma once

#include "watchdog/platform/wire.hpp"

namespace watchdog::platform::wire_detail {

// AccessEnvelope's flattened serde representation, including typed field order.
[[nodiscard]] core::Result<core::Json, IpcError> access_envelope(const core::Json& value);

}  // namespace watchdog::platform::wire_detail

#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace watchdog::controller {

[[nodiscard]] std::optional<std::string> sha256_hex(std::string_view bytes);

}  // namespace watchdog::controller

#pragma once

#include "watchdog/core/result.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace watchdog::helper {

struct ConfigEdit {
    std::string provider;
    std::vector<std::string> changed;
    std::optional<std::string> updated;
};

[[nodiscard]] core::Result<ConfigEdit, std::string> add_catalog_keys(std::string_view original);

}  // namespace watchdog::helper

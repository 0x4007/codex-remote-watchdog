#pragma once

#include <iosfwd>
#include <string_view>

namespace parity {

bool compare_json(std::string_view rust, std::string_view cpp, std::ostream& diagnostics);

}  // namespace parity

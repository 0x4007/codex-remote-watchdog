#pragma once

#include <toml++/toml.hpp>

#include <optional>
#include <string_view>
#include <vector>

namespace watchdog::credentials {

// toml++ reports one-based Unicode columns. Keep byte offsets into the
// original document for lexical checks and lossless insertions.
class TomlSource {
public:
    explicit TomlSource(std::string_view text);
    [[nodiscard]] std::size_t offset(toml::source_position position) const;
    [[nodiscard]] std::string_view slice(const toml::source_region& region) const;

private:
    std::string_view text_;
    std::vector<std::size_t> lines_;
};

[[nodiscard]] std::optional<toml::table> parse_toml(std::string_view text);

}  // namespace watchdog::credentials

#pragma once

#include <toml++/toml.hpp>

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace watchdog::credentials {

// toml++ reports one-based Unicode columns. Keep byte offsets into the
// original document for lexical checks and lossless insertions.
class TomlSource {
public:
    explicit TomlSource(std::string_view text);
    [[nodiscard]] bool valid() const { return valid_; }
    [[nodiscard]] std::string_view parser_input() const {
        return columns_.empty() ? text_ : std::string_view(normalized_);
    }
    [[nodiscard]] std::size_t offset(toml::source_position position) const;
    [[nodiscard]] std::string_view slice(const toml::source_region& region) const;

private:
    void prepare_unicode();
    std::string_view text_;
    std::string normalized_;
    std::vector<std::size_t> lines_;
    std::vector<std::size_t> columns_;
    bool valid_ = true;
};

[[nodiscard]] std::optional<toml::table> parse_toml(std::string_view text);

}  // namespace watchdog::credentials

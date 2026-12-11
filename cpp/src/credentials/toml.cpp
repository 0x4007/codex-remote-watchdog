#include "watchdog/credentials/toml.hpp"

#include <algorithm>

namespace watchdog::credentials {

TomlSource::TomlSource(std::string_view text)
    : text_(text), lines_{text.starts_with("\xef\xbb\xbf") ? 3U : 0U} {
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\n') lines_.push_back(i + 1);
    }
}

std::size_t TomlSource::offset(toml::source_position position) const {
    if (!position || position.line > lines_.size()) return text_.size();
    auto byte = lines_[position.line - 1];
    for (toml::source_index column = 1; column < position.column && byte < text_.size(); ++column) {
        ++byte;
        while (byte < text_.size() && (static_cast<unsigned char>(text_[byte]) & 0xc0U) == 0x80U)
            ++byte;
    }
    return byte;
}

std::string_view TomlSource::slice(const toml::source_region& region) const {
    const auto begin = offset(region.begin);
    return text_.substr(begin, offset(region.end) - begin);
}

namespace {

// The vendored 1.0 parser's opt-in features include the 1.1 syntax used by
// toml_edit, plus two proposals that did not ship in 1.1.
bool spec_compatible(const toml::node& node, const TomlSource& source) {
    if (const auto* table = node.as_table()) {
        for (const auto& [key, value] : *table) {
            const auto spelling = source.slice(key.source());
            if (!spelling.starts_with('"') && !spelling.starts_with('\'') &&
                std::ranges::any_of(spelling, [](unsigned char c) { return c == '+' || c >= 0x80U; }))
                return false;
            if (!spec_compatible(value, source)) return false;
        }
    } else if (const auto* array = node.as_array()) {
        return std::ranges::all_of(*array, [&](const auto& v) { return spec_compatible(v, source); });
    } else if (node.is_floating_point()) {
        auto spelling = source.slice(node.source());
        if (spelling.starts_with('+') || spelling.starts_with('-')) spelling.remove_prefix(1);
        return !spelling.starts_with("0x") && !spelling.starts_with("0X");
    }
    return true;
}

}  // namespace

std::optional<toml::table> parse_toml(std::string_view text) {
    try {
        auto document = toml::parse(text);
        if (spec_compatible(document, TomlSource(text))) return document;
    } catch (const toml::parse_error&) {
        // Diagnostics from the parser can contain private configuration text.
    }
    return std::nullopt;
}

}  // namespace watchdog::credentials

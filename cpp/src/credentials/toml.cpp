#include "config_toml.hpp"

#include "watchdog/core/json.hpp"

#include <algorithm>

namespace watchdog::credentials {

TomlSource::TomlSource(std::string_view text) : text_(text), lines_{0} {
    if (std::ranges::any_of(text, [](unsigned char c) { return c >= 0x80U; })) {
        valid_ = core::valid_utf8(text);
        if (valid_) prepare_unicode();
    } else {
        for (std::size_t i = 0; i < text.size(); ++i)
            if (text[i] == '\n') lines_.push_back(i + 1);
    }
}

void TomlSource::prepare_unicode() {
    // TOML 1.1 allows non-ASCII in strings, quoted keys and comments. The
    // vendored parser's whitespace lookup has an unreachable branch for some
    // ordinary code points. Keep those out of bare syntax. In a multiline
    // basic string it also asks about whitespace after a line continuation,
    // so use an equivalent Unicode escape there. Record original positions
    // for the config editor, including positions after an expanded escape.
    char quote = 0;
    bool multiline = false;
    bool escaped = false;
    bool comment = false;
    std::size_t at = text_.starts_with("\xef\xbb\xbf") ? 3U : 0U;
    while (at < text_.size()) {
        const char c = text_[at];
        const auto lead = static_cast<unsigned char>(c);
        if (lead >= 0x80U) {
            if (!comment && (quote == 0 || escaped)) {
                valid_ = false;
                return;
            }
            const std::size_t width = lead < 0xe0U ? 2U : lead < 0xf0U ? 3U : 4U;
            if (quote == '"' && multiline) {
                unsigned codepoint = lead & (0x7fU >> width);
                for (std::size_t i = 1; i < width; ++i)
                    codepoint = (codepoint << 6) | (static_cast<unsigned char>(text_[at + i]) & 0x3fU);
                const int digits = width == 4 ? 8 : 4;
                columns_.insert(columns_.end(), static_cast<std::size_t>(digits + 2), at);
                normalized_ += digits == 8 ? "\\U" : "\\u";
                for (int shift = (digits - 1) * 4; shift >= 0; shift -= 4)
                    normalized_ += "0123456789abcdef"[(codepoint >> shift) & 15U];
            } else {
                columns_.push_back(at);
                normalized_.append(text_.substr(at, width));
            }
            at += width;
            continue;
        }

        std::size_t count = 1;
        if (comment) {
            if (c == '\n') comment = false;
        } else if (escaped) {
            escaped = false;
        } else if (quote == 0) {
            if (c == '#') comment = true;
            if (c == '\'' || c == '"') {
                quote = c;
                multiline = at + 2 < text_.size() && text_[at + 1] == c && text_[at + 2] == c;
                if (multiline) count = 3;
            }
        } else if (quote == '"' && c == '\\') {
            escaped = true;
        } else if (quote == c) {
            if (multiline) {
                while (count < 5 && at + count < text_.size() && text_[at + count] == c) ++count;
            }
            if (!multiline || count >= 3) quote = 0;
        }
        normalized_.append(text_.substr(at, count));
        for (std::size_t i = 0; i < count; ++i) columns_.push_back(at + i);
        if (c == '\n') lines_.push_back(columns_.size());
        at += count;
    }
    columns_.push_back(text_.size());
}

std::size_t TomlSource::offset(toml::source_position position) const {
    if (!position || position.line > lines_.size()) return text_.size();
    const auto column = lines_[position.line - 1] + position.column - 1;
    if (columns_.empty()) return std::min(column, text_.size());
    return column < columns_.size() ? columns_[column] : text_.size();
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
    const TomlSource source(text);
    if (!source.valid()) return std::nullopt;
    try {
        auto document = toml::parse(source.parser_input());
        if (spec_compatible(document, source)) return document;
    } catch (const toml::parse_error&) {
        // Diagnostics from the parser can contain private configuration text.
    }
    return std::nullopt;
}

}  // namespace watchdog::credentials

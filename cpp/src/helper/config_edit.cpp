#include "config_edit.hpp"

#include "config_toml.hpp"
#include "watchdog/helper/config.hpp"

#include <algorithm>
#include <span>

namespace watchdog::helper {
namespace {

using Path = std::span<const std::string_view>;

// toml++ supplies the parsed key and value ranges but does not retain trivia
// when rendering a table. Splice the two assignments into the original text.
class TableEditor {
public:
    explicit TableEditor(std::string_view text) : text_(text), source_(text) {}

    std::string add(const toml::table& root, Path path, std::string assignment) const {
        const toml::table* parent = &root;
        const toml::table* inline_parent = nullptr;
        std::string absolute;
        std::string relative;
        for (const auto key : path) {
            const auto it = parent->find(key);
            if (it == parent->end()) {
                // A new features table precedes the document's trailing comments.
                return lines_after(last_statement(root), "\n[features]\n" + assignment + "\n");
            }
            const auto spelling = source_.slice(it->first.source());
            append_key(absolute, spelling);
            append_key(relative, spelling);
            parent = it->second.as_table();
            if (parent->is_inline()) {
                inline_parent = parent;
                relative.clear();
            } else if (explicit_header(*parent)) {
                inline_parent = nullptr;
                relative.clear();
            }
        }
        const auto start = source_.offset(parent->source().begin);
        if (!inline_parent && text_[start] == '[' && !explicit_header(*parent)) {
            // [parent.child] implicitly declared parent. Give parent a header
            // before the first child, keeping its previous header and keys.
            const auto line = text_.rfind('\n', start);
            const auto pos = line == std::string_view::npos ? 0 : line + 1;
            return insert(pos, "\n[" + absolute + "]\n" + assignment + "\n");
        }
        if (!relative.empty()) assignment = relative + "." + assignment;
        if (inline_parent) return add_inline(*inline_parent, assignment);
        return lines_after(local_values_end(*parent), assignment + "\n");
    }

private:
    std::string_view text_;
    credentials::TomlSource source_;

    static void append_key(std::string& path, std::string_view key) {
        if (!path.empty()) path += '.';
        path += key;
    }

    bool explicit_header(const toml::table& table) const {
        const auto start = table.source().begin;
        if (text_[source_.offset(start)] != '[') return false;
        return std::ranges::none_of(table, [start](const auto& member) {
            return member.second.source().begin == start;
        });
    }

    static bool table_array(const toml::node& node) {
        const auto* array = node.as_array();
        if (!array || array->empty()) return false;
        const auto* first = array->front().as_table();
        return first && !first->is_inline() && first->source().begin == array->source().begin;
    }

    std::size_t line_end(std::size_t at) const {
        const auto newline = text_.find('\n', at);
        return newline == std::string_view::npos ? text_.size() : newline + 1;
    }

    std::size_t local_values_end(const toml::table& table) const {
        auto end = line_end(source_.offset(table.source().begin));
        for (const auto& [key, node] : table) {
            if (const auto* child = node.as_table(); child && !child->is_inline()) {
                if (text_[source_.offset(child->source().begin)] != '[')
                    end = std::max(end, local_values_end(*child));
            } else if (!table_array(node)) {
                end = std::max(end, line_end(source_.offset(node.source().end)));
            }
        }
        return end;
    }

    std::size_t last_statement(const toml::table& table) const {
        auto end = local_values_end(table);
        for (const auto& [key, node] : table) {
            if (const auto* child = node.as_table(); child && !child->is_inline()) {
                end = std::max(end, last_statement(*child));
            } else if (table_array(node)) {
                for (const auto& element : *node.as_array())
                    end = std::max(end, last_statement(*element.as_table()));
            }
        }
        return end;
    }

    std::size_t last_inline_value_end(const toml::table& table) const {
        auto end = source_.offset(table.source().begin);
        for (const auto& [key, node] : table) {
            const auto* child = node.as_table();
            const auto value_end = child && !child->is_inline()
                ? last_inline_value_end(*child) : source_.offset(node.source().end);
            end = std::max(end, value_end);
        }
        return end;
    }

    std::string add_inline(const toml::table& table, const std::string& assignment) const {
        if (table.empty())
            return insert(source_.offset(table.source().begin) + 1, " " + assignment + " ");
        const auto close = source_.offset(table.source().end) - 1;
        for (auto at = last_inline_value_end(table); at < close; ++at) {
            if (text_[at] == ',') return insert(at, ", " + assignment + " ");
            if (text_[at] == '#') at = line_end(at) - 1;
        }
        return insert(close, ", " + assignment + " ");
    }

    std::string lines_after(std::size_t position, std::string addition) const {
        if (position && text_[position - 1] != '\n') addition.insert(0, "\n");
        return insert(position, addition);
    }

    std::string insert(std::size_t position, const std::string& addition) const {
        std::string result(text_);
        result.insert(position, addition);
        return result;
    }
};

}  // namespace

core::Result<ConfigEdit, std::string> add_catalog_keys(std::string_view original) {
    auto document = credentials::parse_toml(original);
    if (!document) return std::string("config.toml is not valid TOML");
    const auto provider = (*document)["model_provider"].value<std::string>();
    if (!provider) return std::string("model_provider is not set");
    const auto* table = (*document)["model_providers"][*provider].as_table();
    if (!table) return "[model_providers." + *provider + "] not found";
    const auto* features = document->get("features");
    if (features && !features->is_table()) return std::string("[features] is not a table");

    ConfigEdit edit{*provider, {}, {}};
    const bool add_url = !table->contains("model_catalog_url");
    const bool add_discovery = !features || !features->as_table()->contains("api_key_model_discovery");
    if (!add_url && !add_discovery) return edit;

    std::string text(original);
    if (add_url) {
        const std::string_view path[]{"model_providers", *provider};
        text = TableEditor(text).add(*document, path, "model_catalog_url = \"" + std::string(GATEWAY_CATALOG_ENDPOINT) + "\"");
        edit.changed.emplace_back("model_catalog_url");
        document = credentials::parse_toml(text);
        if (!document || (*document)["model_providers"][*provider]["model_catalog_url"].value<std::string>()
                         != GATEWAY_CATALOG_ENDPOINT)
            return std::string("config write failed");
    }
    if (add_discovery) {
        const std::string_view path[]{"features"};
        text = TableEditor(text).add(*document, path, "api_key_model_discovery = true");
        edit.changed.emplace_back("features.api_key_model_discovery");
        document = credentials::parse_toml(text);
        if (!document || (*document)["features"]["api_key_model_discovery"].value_exact<bool>() != true)
            return std::string("config write failed");
    }
    edit.updated = std::move(text);
    return edit;
}

}  // namespace watchdog::helper

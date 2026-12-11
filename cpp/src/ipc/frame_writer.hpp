#pragma once

#include "watchdog/core/json.hpp"

#include <algorithm>
#include <charconv>
#include <concepts>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace watchdog::platform::ipc_detail {

struct FrameTooLarge {};

enum class ObjectOrder { encounter, sorted };

class FrameWriter {
public:
    explicit FrameWriter(std::size_t limit) : limit_(limit) {}

    void add(std::string_view part) {
        require(part.size());
        bytes_ += part;
    }

    void string(std::string_view text) {
        require(text.size(), 2);
        add("\"");
        while (!text.empty()) {
            const auto chunk = text.substr(0, 256);
            const auto escape = [](unsigned char byte) { return byte < 0x20 || byte == '"' || byte == '\\'; };
            if (std::ranges::any_of(chunk, escape)) {
                // The frozen compact serializer escapes strings bytewise. Remove
                // the delimiters from each independently escaped, fixed-size slice.
                const auto escaped = core::serialize_json(core::Json(chunk));
                add(std::string_view(escaped).substr(1, escaped.size() - 2));
            } else {
                add(chunk);
            }
            text.remove_prefix(chunk.size());
        }
        add("\"");
    }

    template <std::integral Number>
    void number(Number value) {
        char buffer[32];
        const auto end = std::to_chars(buffer, buffer + sizeof(buffer), value).ptr;
        add({buffer, static_cast<std::size_t>(end - buffer)});
    }

    void boolean(bool value) { add(value ? "true" : "false"); }

    void byte_array(std::span<const std::uint8_t> bytes) {
        add("[");
        bool first = true;
        for (const auto byte : bytes) {
            comma(first);
            number(byte);
        }
        add("]");
    }

    void strings(const std::vector<std::string>& values) {
        add("[");
        bool first = true;
        for (const auto& value : values) {
            comma(first);
            string(value);
        }
        add("]");
    }

    void key(std::string_view name) {
        string(name);
        add(":");
    }

    void json(const core::Json& value, ObjectOrder order = ObjectOrder::encounter) {
        if (const auto* text = value.as_string()) {
            string(*text);
        } else if (const auto* object = value.as_object()) {
            add("{");
            if (order == ObjectOrder::sorted) {
                sorted_fields(*object, {}, true);
            } else {
                bool first = true;
                for (const auto& [name, member] : *object) {
                    comma(first);
                    key(name);
                    json(member);
                }
            }
            add("}");
        } else if (const auto* array = value.as_array()) {
            add("[");
            bool first = true;
            for (const auto& member : *array) {
                comma(first);
                json(member, order);
            }
            add("]");
        } else {
            add(core::serialize_json(value));
        }
    }

    void sorted_fields(const core::JsonObject& fields, std::initializer_list<std::string_view> excluded,
                       bool first = false) {
        // Store borrowed references. A new distinct key costs at least its raw
        // length, quotes, colon and one byte of value. Bound the index before
        // emitting it, including when repeated keys collapse to the last value.
        std::map<std::string_view, const core::Json*> sorted;
        std::size_t minimum = 0;
        for (const auto& [name, value] : fields) {
            if (std::ranges::find(excluded, name) != excluded.end()) {
                continue;
            }
            const auto [position, inserted] = sorted.insert_or_assign(name, &value);
            if (inserted) {
                const auto punctuation = first && sorted.size() == 1 ? 4U : 5U;
                require(punctuation, minimum);
                minimum += punctuation;
                require(position->first.size(), minimum);
                minimum += position->first.size();
            }
        }
        for (const auto& [name, value] : sorted) {
            comma(first);
            key(name);
            json(*value, ObjectOrder::sorted);
        }
    }

    template <class T>
    void field(std::string_view name, const T& value) {
        add(",");
        key(name);
        write(value);
    }

    [[nodiscard]] std::string finish() && { return std::move(bytes_); }

private:
    void require(std::size_t requested, std::size_t reserved = 0) const {
        const auto remaining = limit_ - bytes_.size();
        if (reserved > remaining || requested > remaining - reserved) {
            throw FrameTooLarge{};
        }
    }

    void comma(bool& first) {
        if (!first) {
            add(",");
        }
        first = false;
    }

    void write(const char* value) { string(value); }
    void write(std::string_view value) { string(value); }
    void write(const std::string& value) { string(value); }
    void write(bool value) { boolean(value); }
    void write(const std::vector<std::string>& value) { strings(value); }
    void write(const std::vector<std::uint8_t>& value) { byte_array(value); }

    template <std::integral Number>
    void write(Number value) { number(value); }

    template <class T>
    void write(const std::optional<T>& value) {
        if (value) {
            write(*value);
        } else {
            add("null");
        }
    }

    std::size_t limit_;
    std::string bytes_;
};

}  // namespace watchdog::platform::ipc_detail

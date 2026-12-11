#pragma once

#include "watchdog/core/result.hpp"

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace watchdog::core {

class Json;
enum class JsonFormat { compact, pretty };
using JsonObject = std::vector<std::pair<std::string, Json>>;
using JsonArray = std::vector<Json>;

// An owning JSON value. Object members retain encounter order, including
// repeated names, so typed decoders can reject duplicate known fields.
class Json {
public:
    Json() = default;
    Json(std::nullptr_t) {}
    Json(bool value) : value_(value) {}

    template <std::integral T>
        requires (!std::same_as<T, bool> && sizeof(T) <= sizeof(std::uint64_t))
    Json(T value) {
        if constexpr (std::is_signed_v<T>) {
            if (value < 0) {
                value_ = static_cast<std::int64_t>(value);
                return;
            }
        }
        value_ = static_cast<std::uint64_t>(value);
    }

    Json(double value);
    Json(std::string value) : value_(std::move(value)) {}
    Json(std::string_view value) : value_(std::string(value)) {}
    Json(const char* value) : value_(std::string(value)) {}
    Json(JsonObject value) : value_(std::move(value)) {}
    Json(JsonArray value) : value_(std::move(value)) {}

    [[nodiscard]] bool is_null() const noexcept;
    [[nodiscard]] std::optional<bool> as_bool() const noexcept;
    [[nodiscard]] std::optional<std::int64_t> as_i64() const noexcept;
    [[nodiscard]] std::optional<std::uint64_t> as_u64() const noexcept;
    [[nodiscard]] std::optional<double> as_f64() const noexcept;
    [[nodiscard]] const std::string* as_string() const noexcept;
    [[nodiscard]] const JsonArray* as_array() const noexcept;
    [[nodiscard]] JsonArray* as_array() noexcept;
    [[nodiscard]] const JsonObject* as_object() const noexcept;
    [[nodiscard]] JsonObject* as_object() noexcept;
    [[nodiscard]] const Json* get(std::string_view key) const noexcept;
    [[nodiscard]] Json* get(std::string_view key) noexcept;

    // Objects compare by key and value independently of field order. For
    // repeated names, the last value is the map entry used for equality.
    [[nodiscard]] bool operator==(const Json& other) const;

private:
    std::variant<std::nullptr_t, bool, std::int64_t, std::uint64_t, double,
                 std::string, JsonArray, JsonObject> value_{nullptr};
};

enum class JsonError {
    invalid_syntax,
    invalid_utf8,
    number_out_of_range,
    too_deep,
    resource_limit,
};

[[nodiscard]] bool valid_utf8(std::string_view text) noexcept;
[[nodiscard]] Result<Json, JsonError> parse_json(std::string_view text);
[[nodiscard]] std::string serialize_json(const Json& value,
                                         JsonFormat format = JsonFormat::compact);

[[nodiscard]] Json* find(JsonObject& object, std::string_view key) noexcept;
[[nodiscard]] const Json* find(const JsonObject& object, std::string_view key) noexcept;
void set(JsonObject& object, std::string key, Json value);

// Flattened fields are semantically maps. Equality ignores encounter order
// and compares the last value for repeated names. Serialization still uses
// the supplied order and occurrences.
[[nodiscard]] bool operator==(const JsonObject& left, const JsonObject& right);

// Match serde_json::Value's recursively sorted object maps, applying
// last-value-wins for duplicate names. Typed serializers write their declared
// fields in order and use this function for generic nested values.
[[nodiscard]] Json sorted_json(const Json& value);

}  // namespace watchdog::core

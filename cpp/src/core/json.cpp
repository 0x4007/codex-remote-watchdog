#include "watchdog/core/json.hpp"

#include <simdjson.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <limits>
#include <map>

namespace watchdog::core {
namespace {

using simdjson::ondemand::document;
using simdjson::ondemand::value;
using simdjson::ondemand::json_type;

// Decimal powers are rounded once by the compiler. Using pow() here can round
// differently between standard libraries and change the serialized state.
constexpr std::array decimal_powers{
    1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8,
    1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16, 1e17,
    1e18, 1e19, 1e20, 1e21, 1e22, 1e23, 1e24, 1e25, 1e26,
    1e27, 1e28, 1e29, 1e30, 1e31, 1e32, 1e33, 1e34, 1e35,
    1e36, 1e37, 1e38, 1e39, 1e40, 1e41, 1e42, 1e43, 1e44,
    1e45, 1e46, 1e47, 1e48, 1e49, 1e50, 1e51, 1e52, 1e53,
    1e54, 1e55, 1e56, 1e57, 1e58, 1e59, 1e60, 1e61, 1e62,
    1e63, 1e64, 1e65, 1e66, 1e67, 1e68, 1e69, 1e70, 1e71,
    1e72, 1e73, 1e74, 1e75, 1e76, 1e77, 1e78, 1e79, 1e80,
    1e81, 1e82, 1e83, 1e84, 1e85, 1e86, 1e87, 1e88, 1e89,
    1e90, 1e91, 1e92, 1e93, 1e94, 1e95, 1e96, 1e97, 1e98,
    1e99, 1e100, 1e101, 1e102, 1e103, 1e104, 1e105, 1e106, 1e107,
    1e108, 1e109, 1e110, 1e111, 1e112, 1e113, 1e114, 1e115, 1e116,
    1e117, 1e118, 1e119, 1e120, 1e121, 1e122, 1e123, 1e124, 1e125,
    1e126, 1e127, 1e128, 1e129, 1e130, 1e131, 1e132, 1e133, 1e134,
    1e135, 1e136, 1e137, 1e138, 1e139, 1e140, 1e141, 1e142, 1e143,
    1e144, 1e145, 1e146, 1e147, 1e148, 1e149, 1e150, 1e151, 1e152,
    1e153, 1e154, 1e155, 1e156, 1e157, 1e158, 1e159, 1e160, 1e161,
    1e162, 1e163, 1e164, 1e165, 1e166, 1e167, 1e168, 1e169, 1e170,
    1e171, 1e172, 1e173, 1e174, 1e175, 1e176, 1e177, 1e178, 1e179,
    1e180, 1e181, 1e182, 1e183, 1e184, 1e185, 1e186, 1e187, 1e188,
    1e189, 1e190, 1e191, 1e192, 1e193, 1e194, 1e195, 1e196, 1e197,
    1e198, 1e199, 1e200, 1e201, 1e202, 1e203, 1e204, 1e205, 1e206,
    1e207, 1e208, 1e209, 1e210, 1e211, 1e212, 1e213, 1e214, 1e215,
    1e216, 1e217, 1e218, 1e219, 1e220, 1e221, 1e222, 1e223, 1e224,
    1e225, 1e226, 1e227, 1e228, 1e229, 1e230, 1e231, 1e232, 1e233,
    1e234, 1e235, 1e236, 1e237, 1e238, 1e239, 1e240, 1e241, 1e242,
    1e243, 1e244, 1e245, 1e246, 1e247, 1e248, 1e249, 1e250, 1e251,
    1e252, 1e253, 1e254, 1e255, 1e256, 1e257, 1e258, 1e259, 1e260,
    1e261, 1e262, 1e263, 1e264, 1e265, 1e266, 1e267, 1e268, 1e269,
    1e270, 1e271, 1e272, 1e273, 1e274, 1e275, 1e276, 1e277, 1e278,
    1e279, 1e280, 1e281, 1e282, 1e283, 1e284, 1e285, 1e286, 1e287,
    1e288, 1e289, 1e290, 1e291, 1e292, 1e293, 1e294, 1e295, 1e296,
    1e297, 1e298, 1e299, 1e300, 1e301, 1e302, 1e303, 1e304, 1e305,
    1e306, 1e307, 1e308,
};

bool digit(char byte) noexcept {
    return byte >= '0' && byte <= '9';
}

bool decimal_accumulate(std::uint64_t& number, char byte) noexcept {
    const auto value = static_cast<std::uint64_t>(byte - '0');
    if (number > (std::numeric_limits<std::uint64_t>::max() - value) / 10) {
        return false;
    }
    number = number * 10 + value;
    return true;
}

Result<Json, JsonError> decimal_number(std::uint64_t significand, std::int64_t exponent,
                                       bool negative) {
    // serde_json's default parser converts the integer significand once,
    // then scales it, including repeated divisions for very small exponents.
    auto magnitude = static_cast<double>(significand);
    while (exponent < -308 && magnitude != 0.0) {
        magnitude /= decimal_powers.back();
        exponent += 308;
    }
    if (magnitude != 0.0) {
        if (exponent > 308) {
            return JsonError::number_out_of_range;
        }
        if (exponent >= 0) {
            magnitude *= decimal_powers[static_cast<std::size_t>(exponent)];
        } else {
            magnitude /= decimal_powers[static_cast<std::size_t>(-exponent)];
        }
        if (!std::isfinite(magnitude)) {
            return JsonError::number_out_of_range;
        }
    }
    return Json(negative ? -magnitude : magnitude);
}

Result<Json, JsonError> read_number(std::string_view token) {
    const auto last = token.find_last_not_of(" \t\r\n");
    if (last == std::string_view::npos) {
        return JsonError::invalid_syntax;
    }
    token = token.substr(0, last + 1);
    const bool negative = token.starts_with('-');
    if (negative) {
        token.remove_prefix(1);
    }
    if (token.empty() || !digit(token.front())
        || (token.size() > 1 && token.front() == '0' && digit(token[1]))) {
        return JsonError::invalid_syntax;
    }

    std::uint64_t significand = 0;
    std::int64_t exponent = 0;
    while (!token.empty() && digit(token.front())) {
        if (exponent != 0 || !decimal_accumulate(significand, token.front())) {
            ++exponent;
        }
        token.remove_prefix(1);
    }

    if (token.empty() && exponent == 0) {
        if (!negative) {
            return Json(significand);
        }
        constexpr std::uint64_t signed_limit = std::uint64_t{1} << 63;
        if (significand == signed_limit) {
            return Json(std::numeric_limits<std::int64_t>::min());
        }
        if (significand > 0 && significand < signed_limit) {
            return Json(-static_cast<std::int64_t>(significand));
        }
        // An integer outside the signed range and negative zero use f64.
        return decimal_number(significand, exponent, negative);
    }

    if (token.starts_with('.')) {
        token.remove_prefix(1);
        if (token.empty() || !digit(token.front())) {
            return JsonError::invalid_syntax;
        }
        bool keep_digits = true;
        while (!token.empty() && digit(token.front())) {
            keep_digits = keep_digits && decimal_accumulate(significand, token.front());
            if (keep_digits) {
                --exponent;
            }
            token.remove_prefix(1);
        }
    }

    if (token.starts_with('e') || token.starts_with('E')) {
        token.remove_prefix(1);
        const bool negative_exponent = token.starts_with('-');
        if (negative_exponent || token.starts_with('+')) {
            token.remove_prefix(1);
        }
        if (token.empty() || !std::ranges::all_of(token, digit)) {
            return JsonError::invalid_syntax;
        }
        std::int32_t explicit_exponent = 0;
        const auto parsed = std::from_chars(token.data(), token.data() + token.size(), explicit_exponent);
        if (parsed.ec == std::errc::result_out_of_range) {
            if (!negative_exponent && significand != 0) {
                return JsonError::number_out_of_range;
            }
            return Json(negative ? -0.0 : 0.0);
        }
        exponent += negative_exponent ? -explicit_exponent : explicit_exponent;
        token = {};
    }
    if (!token.empty()) {
        return JsonError::invalid_syntax;
    }
    return decimal_number(significand, exponent, negative);
}

std::string_view number_token(document& item) {
    return item.raw_json().value();
}

std::string_view number_token(value& item) {
    return item.raw_json_token();
}

template <typename Item>
Result<Json, JsonError> copy_value(Item& item, unsigned depth) {
    // serde_json permits at most 127 open arrays/objects.
    constexpr unsigned max_depth = 127;
    switch (item.type().value()) {
    case json_type::array: {
        if (depth >= max_depth) {
            return JsonError::too_deep;
        }
        JsonArray elements;
        auto array = item.get_array().value();
        for (auto child_result : array) {
            auto child = std::move(child_result).value();
            auto element = copy_value(child, depth + 1);
            if (!element) {
                return element.error();
            }
            elements.push_back(std::move(*element));
        }
        return Json(std::move(elements));
    }
    case json_type::object: {
        if (depth >= max_depth) {
            return JsonError::too_deep;
        }
        JsonObject members;
        auto object = item.get_object().value();
        for (auto field_result : object) {
            auto key = std::string(field_result.unescaped_key().value());
            auto child = field_result.value().value();
            auto element = copy_value(child, depth + 1);
            if (!element) {
                return element.error();
            }
            members.emplace_back(std::move(key), std::move(*element));
        }
        return Json(std::move(members));
    }
    case json_type::number:
        return read_number(number_token(item));
    case json_type::string:
        return Json(item.get_string().value());
    case json_type::boolean:
        return Json(item.get_bool().value());
    case json_type::null:
        if (item.is_null().value()) {
            return Json(nullptr);
        }
        return JsonError::invalid_syntax;
    }
    return JsonError::invalid_syntax;
}

template <typename Object>
auto lookup(Object& object, std::string_view key) noexcept {
    using Value = std::conditional_t<std::is_const_v<Object>, const Json, Json>;
    for (auto member = object.rbegin(); member != object.rend(); ++member) {
        if (member->first == key) {
            return &member->second;
        }
    }
    return static_cast<Value*>(nullptr);
}

std::map<std::string_view, const Json*> as_map(const JsonObject& object) {
    std::map<std::string_view, const Json*> entries;
    for (const auto& [key, member] : object) {
        entries.insert_or_assign(key, &member);
    }
    return entries;
}

class JsonWriter {
public:
    explicit JsonWriter(JsonFormat format) : pretty_(format == JsonFormat::pretty) {}

    std::string write(const Json& value) {
        append(value, 0);
        return std::move(output_);
    }

private:
    void indent(std::size_t depth) {
        if (pretty_) {
            output_ += '\n';
            output_.append(depth * 2, ' ');
        }
    }

    void append_string(std::string_view text) {
        constexpr std::string_view hex = "0123456789abcdef";
        output_ += '"';
        for (const char byte : text) {
            switch (byte) {
            case '"': output_ += "\\\""; break;
            case '\\': output_ += "\\\\"; break;
            case '\b': output_ += "\\b"; break;
            case '\f': output_ += "\\f"; break;
            case '\n': output_ += "\\n"; break;
            case '\r': output_ += "\\r"; break;
            case '\t': output_ += "\\t"; break;
            default:
                if (const auto code = static_cast<unsigned char>(byte); code < 0x20) {
                    output_ += "\\u00";
                    output_ += hex[code >> 4];
                    output_ += hex[code & 0x0f];
                } else {
                    output_ += byte;
                }
            }
        }
        output_ += '"';
    }

    template <typename T>
    void append_integer(T number) {
        std::array<char, 24> buffer{};
        const auto converted = std::to_chars(buffer.data(), buffer.data() + buffer.size(), number);
        output_.append(buffer.data(), converted.ptr);
    }

    void append_double(double number) {
        // Start with the shortest round-tripping digits. Apply serde/Ryu's
        // decimal point and exponent spelling to those same digits.
        std::array<char, 32> buffer{};
        const auto converted = std::to_chars(buffer.data(), buffer.data() + buffer.size(),
                                             number, std::chars_format::scientific);
        auto spelling = std::string_view(buffer.data(),
                                         static_cast<std::size_t>(converted.ptr - buffer.data()));
        if (spelling.starts_with('-')) {
            output_ += '-';
            spelling.remove_prefix(1);
        }
        const auto marker = spelling.find('e');
        auto exponent_text = spelling.substr(marker + 1);
        if (exponent_text.starts_with('+')) {
            exponent_text.remove_prefix(1);
        }
        int exponent = 0;
        std::from_chars(exponent_text.data(), exponent_text.data() + exponent_text.size(), exponent);
        const auto mantissa = spelling.substr(0, marker);
        if (exponent < -5 || exponent >= 16) {
            output_ += mantissa;
            output_ += 'e';
            append_integer(exponent);
        } else if (exponent < 0) {
            output_ += "0.";
            output_.append(static_cast<std::size_t>(-exponent - 1), '0');
            output_ += mantissa[0];
            if (mantissa.size() > 1) {
                output_ += mantissa.substr(2);
            }
        } else {
            std::string digits{mantissa};
            std::erase(digits, '.');
            const auto integral_digits = static_cast<std::size_t>(exponent + 1);
            if (integral_digits >= digits.size()) {
                output_ += digits;
                output_.append(integral_digits - digits.size(), '0');
                output_ += ".0";
            } else {
                output_ += std::string_view(digits).substr(0, integral_digits);
                output_ += '.';
                output_ += std::string_view(digits).substr(integral_digits);
            }
        }
    }

    void append_object(const JsonObject& object, std::size_t depth) {
        output_ += '{';
        bool first = true;
        for (const auto& [key, member] : object) {
            if (!first) {
                output_ += ',';
            }
            first = false;
            indent(depth + 1);
            append_string(key);
            output_ += pretty_ ? ": " : ":";
            append(member, depth + 1);
        }
        if (!object.empty()) {
            indent(depth);
        }
        output_ += '}';
    }

    void append_array(const JsonArray& array, std::size_t depth) {
        output_ += '[';
        bool first = true;
        for (const auto& element : array) {
            if (!first) {
                output_ += ',';
            }
            first = false;
            indent(depth + 1);
            append(element, depth + 1);
        }
        if (!array.empty()) {
            indent(depth);
        }
        output_ += ']';
    }

    void append(const Json& value, std::size_t depth) {
        if (value.is_null()) {
            output_ += "null";
        } else if (const auto boolean = value.as_bool()) {
            output_ += *boolean ? "true" : "false";
        } else if (const auto* text = value.as_string()) {
            append_string(*text);
        } else if (const auto* object = value.as_object()) {
            append_object(*object, depth);
        } else if (const auto* array = value.as_array()) {
            append_array(*array, depth);
        } else if (const auto signed_number = value.as_i64()) {
            append_integer(*signed_number);
        } else if (const auto unsigned_number = value.as_u64()) {
            append_integer(*unsigned_number);
        } else {
            append_double(value.as_f64().value());
        }
    }

    std::string output_;
    bool pretty_;
};

}  // namespace

Json::Json(double value) {
    if (std::isfinite(value)) {
        value_ = value;
    }
}

bool Json::is_null() const noexcept {
    return std::holds_alternative<std::nullptr_t>(value_);
}

std::optional<bool> Json::as_bool() const noexcept {
    if (const auto* value = std::get_if<bool>(&value_)) {
        return *value;
    }
    return std::nullopt;
}

std::optional<std::int64_t> Json::as_i64() const noexcept {
    if (const auto* value = std::get_if<std::int64_t>(&value_)) {
        return *value;
    }
    if (const auto* value = std::get_if<std::uint64_t>(&value_);
        value && std::in_range<std::int64_t>(*value)) {
        return static_cast<std::int64_t>(*value);
    }
    return std::nullopt;
}

std::optional<std::uint64_t> Json::as_u64() const noexcept {
    if (const auto* value = std::get_if<std::uint64_t>(&value_)) {
        return *value;
    }
    return std::nullopt;
}

std::optional<double> Json::as_f64() const noexcept {
    if (const auto* value = std::get_if<double>(&value_)) {
        return *value;
    }
    if (const auto* value = std::get_if<std::int64_t>(&value_)) {
        return static_cast<double>(*value);
    }
    if (const auto* value = std::get_if<std::uint64_t>(&value_)) {
        return static_cast<double>(*value);
    }
    return std::nullopt;
}

const std::string* Json::as_string() const noexcept {
    return std::get_if<std::string>(&value_);
}

const JsonArray* Json::as_array() const noexcept {
    return std::get_if<JsonArray>(&value_);
}

JsonArray* Json::as_array() noexcept {
    return std::get_if<JsonArray>(&value_);
}

const JsonObject* Json::as_object() const noexcept {
    return std::get_if<JsonObject>(&value_);
}

JsonObject* Json::as_object() noexcept {
    return std::get_if<JsonObject>(&value_);
}

const Json* Json::get(std::string_view key) const noexcept {
    const auto* object = as_object();
    return object ? find(*object, key) : nullptr;
}

Json* Json::get(std::string_view key) noexcept {
    auto* object = as_object();
    return object ? find(*object, key) : nullptr;
}

bool Json::operator==(const Json& other) const {
    const auto* object = as_object();
    const auto* other_object = other.as_object();
    if (object && other_object) {
        return *object == *other_object;
    }
    return value_ == other.value_;
}

bool valid_utf8(std::string_view text) noexcept {
    return simdjson::validate_utf8(text);
}

Result<Json, JsonError> parse_json(std::string_view text) {
    if (text.starts_with("\xef\xbb\xbf")) {
        return JsonError::invalid_syntax;
    }
    try {
        const simdjson::padded_string padded(text);
        if (padded.size() != text.size()) {
            return JsonError::resource_limit;
        }
        simdjson::ondemand::parser parser;
        auto root = parser.iterate(padded).value();
        auto decoded = copy_value(root, 0);
        if (decoded && !root.at_end()) {
            return JsonError::invalid_syntax;
        }
        return decoded;
    } catch (const simdjson::simdjson_error& error) {
        switch (error.error()) {
        case simdjson::UTF8_ERROR: return JsonError::invalid_utf8;
        case simdjson::CAPACITY:
        case simdjson::MEMALLOC: return JsonError::resource_limit;
        case simdjson::DEPTH_ERROR: return JsonError::too_deep;
        default: return JsonError::invalid_syntax;
        }
    }
}

std::string serialize_json(const Json& value, JsonFormat format) {
    return JsonWriter(format).write(value);
}

Json* find(JsonObject& object, std::string_view key) noexcept {
    return lookup(object, key);
}

const Json* find(const JsonObject& object, std::string_view key) noexcept {
    return lookup(object, key);
}

void set(JsonObject& object, std::string key, Json value) {
    if (auto* entry = find(object, key)) {
        *entry = std::move(value);
    } else {
        object.emplace_back(std::move(key), std::move(value));
    }
}

bool operator==(const JsonObject& left, const JsonObject& right) {
    const auto left_entries = as_map(left);
    const auto right_entries = as_map(right);
    return std::ranges::equal(left_entries, right_entries, [](const auto& a, const auto& b) {
        return a.first == b.first && *a.second == *b.second;
    });
}

Json sorted_json(const Json& value) {
    if (const auto* object = value.as_object()) {
        JsonObject sorted;
        const auto entries = as_map(*object);
        sorted.reserve(entries.size());
        for (const auto& [key, member] : entries) {
            sorted.emplace_back(std::string(key), sorted_json(*member));
        }
        return Json(std::move(sorted));
    }
    if (const auto* array = value.as_array()) {
        JsonArray sorted;
        sorted.reserve(array->size());
        for (const auto& member : *array) {
            sorted.push_back(sorted_json(member));
        }
        return Json(std::move(sorted));
    }
    return value;
}

}  // namespace watchdog::core

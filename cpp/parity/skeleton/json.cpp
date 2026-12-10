#include "json.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <map>
#include <ostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace parity {
namespace {

// A decimal is represented exactly as a signed coefficient times a power of ten.
struct Number {
    std::string_view literal;
    std::string coefficient;
    std::string exponent;
    bool negative{};

    bool operator==(const Number& other) const {
        return coefficient == other.coefficient && exponent == other.exponent &&
            negative == other.negative;
    }
};

struct Json {
    using Scalar = std::variant<std::nullptr_t, bool, Number, std::string>;
    using Array = std::vector<Json>;
    using Object = std::map<std::string, Json, std::less<>>;
    std::variant<Scalar, Array, Object> value;
};

bool digit(char character) {
    return character >= '0' && character <= '9';
}

bool letter(char character) {
    return (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z');
}

bool volatile_key(std::string_view key) {
    constexpr std::array<std::string_view, 5> keys{
        "timestamp", "elapsed_ms", "pid", "run_id", "hostname",
    };
    for (const auto candidate : keys) {
        if (key == candidate) {
            return true;
        }
    }
    return false;
}

std::string adjusted_exponent(std::string_view digits, bool negative, std::int64_t offset) {
    const auto first = digits.find_first_not_of('0');
    if (first == std::string_view::npos) {
        return std::to_string(offset);
    }
    digits.remove_prefix(first);
    if (digits.size() <= 9) {
        std::int64_t exponent{};
        // Up to nine validated decimal digits always fit.
        std::from_chars(digits.data(), digits.data() + digits.size(), exponent);
        return std::to_string((negative ? -exponent : exponent) + offset);
    }

    // The input cap bounds the correction to 1 MiB, so an exponent with at
    // least ten significant digits cannot cross zero when adjusted.
    std::string result(digits);
    auto carry = negative ? -offset : offset;
    for (auto current = result.rbegin(); current != result.rend() && carry != 0; ++current) {
        const auto sum = *current - '0' + carry;
        carry = sum / 10;
        auto next_digit = sum % 10;
        if (next_digit < 0) {
            next_digit += 10;
            --carry;
        }
        *current = static_cast<char>('0' + next_digit);
    }
    if (carry > 0) {
        result.insert(0, std::to_string(carry));
    }
    result.erase(0, result.find_first_not_of('0'));
    if (negative) {
        result.insert(result.begin(), '-');
    }
    return result;
}

void append_utf8(std::string& output, std::uint32_t scalar) {
    if (scalar <= 0x7F) {
        output.push_back(static_cast<char>(scalar));
    } else if (scalar <= 0x7FF) {
        output.push_back(static_cast<char>(0xC0U | (scalar >> 6U)));
        output.push_back(static_cast<char>(0x80U | (scalar & 0x3FU)));
    } else if (scalar <= 0xFFFF) {
        output.push_back(static_cast<char>(0xE0U | (scalar >> 12U)));
        output.push_back(static_cast<char>(0x80U | ((scalar >> 6U) & 0x3FU)));
        output.push_back(static_cast<char>(0x80U | (scalar & 0x3FU)));
    } else {
        output.push_back(static_cast<char>(0xF0U | (scalar >> 18U)));
        output.push_back(static_cast<char>(0x80U | ((scalar >> 12U) & 0x3FU)));
        output.push_back(static_cast<char>(0x80U | ((scalar >> 6U) & 0x3FU)));
        output.push_back(static_cast<char>(0x80U | (scalar & 0x3FU)));
    }
}

class Parser {
public:
    Parser(std::string_view input, std::string_view source) : input_(input), source_(source) {}

    Json parse() {
        auto result = value(0);
        whitespace();
        if (position_ != input_.size()) {
            fail("trailing content");
        }
        return result;
    }

private:
    static constexpr std::size_t max_depth = 128;

    [[noreturn]] void fail(std::string_view reason) const {
        throw std::runtime_error(std::string(source_) + " invalid JSON at byte " +
                                 std::to_string(position_) + " (" + std::string(reason) + ')');
    }

    char peek() const { return position_ == input_.size() ? '\0' : input_[position_]; }

    char next() {
        if (position_ == input_.size()) {
            fail("unexpected end");
        }
        return input_[position_++];
    }

    bool take(char character) {
        if (peek() != character) {
            return false;
        }
        ++position_;
        return true;
    }

    void require(char character) {
        if (!take(character)) {
            fail("unexpected character");
        }
    }

    void whitespace() {
        while (peek() == ' ' || peek() == '\t' || peek() == '\r' || peek() == '\n') {
            ++position_;
        }
    }

    void literal(std::string_view expected) {
        if (!input_.substr(position_).starts_with(expected)) {
            fail("invalid literal");
        }
        position_ += expected.size();
    }

    std::string_view decimal_digits() {
        const auto start = position_;
        while (digit(peek())) {
            ++position_;
        }
        if (start == position_) {
            fail("expected decimal digit");
        }
        return input_.substr(start, position_ - start);
    }

    Number number() {
        const auto start = position_;
        const bool negative = take('-');
        const auto whole = take('0') ? std::string_view("0") : decimal_digits();
        const auto fraction = take('.') ? decimal_digits() : std::string_view{};
        const bool has_exponent = take('e') || take('E');
        const bool negative_exponent = has_exponent && take('-');
        std::string_view exponent;
        if (has_exponent) {
            if (!negative_exponent) {
                take('+');
            }
            exponent = decimal_digits();
        }
        const auto token = input_.substr(start, position_ - start);
        std::string coefficient(whole);
        coefficient.append(fraction);
        const auto first = coefficient.find_first_not_of('0');
        if (first == std::string::npos) {
            return Number{token, "0", "0", false};
        }
        const auto last = coefficient.find_last_not_of('0');
        const auto trailing = coefficient.size() - last - 1;
        const auto offset = static_cast<std::int64_t>(trailing) -
            static_cast<std::int64_t>(fraction.size());
        return Number{token, coefficient.substr(first, last - first + 1),
                      adjusted_exponent(exponent, negative_exponent, offset), negative};
    }

    std::uint32_t hex_quad() {
        std::uint32_t codepoint = 0;
        for (int index = 0; index < 4; ++index) {
            const char character = next();
            unsigned int value{};
            if (digit(character)) {
                value = static_cast<unsigned int>(character - '0');
            } else if (character >= 'a' && character <= 'f') {
                value = static_cast<unsigned int>(character - 'a' + 10);
            } else if (character >= 'A' && character <= 'F') {
                value = static_cast<unsigned int>(character - 'A' + 10);
            } else {
                fail("invalid Unicode escape");
            }
            codepoint = (codepoint << 4U) | value;
        }
        return codepoint;
    }

    static bool surrogate(std::uint32_t codepoint) {
        return codepoint >= 0xD800 && codepoint <= 0xDFFF;
    }

    void escape(std::string& output) {
        switch (const char character = next()) {
        case '"': case '\\': case '/': output.push_back(character); break;
        case 'b': output.push_back('\b'); break;
        case 'f': output.push_back('\f'); break;
        case 'n': output.push_back('\n'); break;
        case 'r': output.push_back('\r'); break;
        case 't': output.push_back('\t'); break;
        case 'u': {
            auto codepoint = hex_quad();
            if (codepoint >= 0xD800 && codepoint <= 0xDBFF) {
                require('\\');
                require('u');
                const auto low = hex_quad();
                if (low < 0xDC00 || low > 0xDFFF) {
                    fail("invalid surrogate pair");
                }
                codepoint = 0x10000U + ((codepoint - 0xD800U) << 10U) + (low - 0xDC00U);
            } else if (surrogate(codepoint)) {
                fail("unpaired surrogate");
            }
            append_utf8(output, codepoint);
            break;
        }
        default: fail("invalid escape");
        }
    }

    void utf8(std::string& output, unsigned char initial) {
        const auto start = position_ - 1;
        auto codepoint = static_cast<std::uint32_t>(initial);
        std::uint32_t minimum{};
        int continuation{};
        if (initial >= 0xC2 && initial <= 0xDF) {
            minimum = 0x80;
            continuation = 1;
            codepoint &= 0x1F;
        } else if (initial >= 0xE0 && initial <= 0xEF) {
            minimum = 0x800;
            continuation = 2;
            codepoint &= 0x0F;
        } else if (initial >= 0xF0 && initial <= 0xF4) {
            minimum = 0x10000;
            continuation = 3;
            codepoint &= 0x07;
        } else {
            fail("invalid UTF-8");
        }
        for (int index = 0; index < continuation; ++index) {
            const auto byte = static_cast<unsigned char>(next());
            if ((byte & 0xC0U) != 0x80U) {
                fail("invalid UTF-8");
            }
            codepoint = (codepoint << 6U) | (byte & 0x3FU);
        }
        if (codepoint < minimum || codepoint > 0x10FFFF || surrogate(codepoint)) {
            fail("invalid UTF-8");
        }
        output.append(input_.substr(start, position_ - start));
    }

    std::string string() {
        require('"');
        std::string output;
        while (true) {
            const auto byte = static_cast<unsigned char>(next());
            if (byte == '"') {
                return output;
            }
            if (byte == '\\') {
                escape(output);
            } else if (byte < 0x20) {
                fail("unescaped control character");
            } else if (byte >= 0x80) {
                utf8(output, byte);
            } else {
                output.push_back(static_cast<char>(byte));
            }
        }
    }

    Json::Array array(std::size_t depth) {
        require('[');
        Json::Array result;
        whitespace();
        if (!take(']')) {
            do {
                result.push_back(value(depth + 1));
                whitespace();
            } while (take(','));
            require(']');
        }
        return result;
    }

    Json::Object object(std::size_t depth) {
        require('{');
        Json::Object result;
        whitespace();
        if (!take('}')) {
            do {
                whitespace();
                auto key = string();
                whitespace();
                require(':');
                if (!result.try_emplace(std::move(key), value(depth + 1)).second) {
                    fail("duplicate object key");
                }
                whitespace();
            } while (take(','));
            require('}');
        }
        for (auto current = result.begin(); current != result.end();) {
            if (volatile_key(current->first)) {
                current = result.erase(current);
            } else {
                ++current;
            }
        }
        return result;
    }

    Json value(std::size_t depth) {
        if (depth > max_depth) {
            fail("nesting exceeds 128 levels");
        }
        whitespace();
        switch (peek()) {
        case '{': return Json{object(depth)};
        case '[': return Json{array(depth)};
        case '"': return Json{Json::Scalar{string()}};
        case 'n': literal("null"); return Json{Json::Scalar{nullptr}};
        case 't': literal("true"); return Json{Json::Scalar{true}};
        case 'f': literal("false"); return Json{Json::Scalar{false}};
        default: return Json{Json::Scalar{number()}};
        }
    }

    std::string_view input_;
    std::string_view source_;
    std::size_t position_ = 0;
};

std::string quote(std::string_view text) {
    constexpr std::string_view hex = "0123456789abcdef";
    std::string result(1, '"');
    for (const char character : text) {
        const auto byte = static_cast<unsigned char>(character);
        if (byte < 0x20 || byte == 0x7F) {
            result.append("\\u00");
            result.push_back(hex[byte >> 4U]);
            result.push_back(hex[byte & 0x0FU]);
        } else {
            if (character == '"' || character == '\\') {
                result.push_back('\\');
            }
            result.push_back(character);
        }
    }
    result.push_back('"');
    return result;
}

std::string key_path(std::string_view key) {
    const auto identifier_character = [](char character) {
        return letter(character) || digit(character) || character == '_';
    };
    if (!key.empty() && !digit(key.front()) && std::ranges::all_of(key, identifier_character)) {
        return "." + std::string(key);
    }
    return '[' + quote(key) + ']';
}

std::string index_path(std::size_t index) {
    return '[' + std::to_string(index) + ']';
}

void write_json(std::ostream& output, const Json* json) {
    if (json == nullptr) {
        output << "<missing>";
    } else if (const auto* object = std::get_if<Json::Object>(&json->value)) {
        output << '{';
        for (auto current = object->begin(); current != object->end(); ++current) {
            if (current != object->begin()) {
                output << ',';
            }
            output << quote(current->first) << ':';
            write_json(output, &current->second);
        }
        output << '}';
    } else if (const auto* array = std::get_if<Json::Array>(&json->value)) {
        output << '[';
        for (std::size_t index = 0; index < array->size(); ++index) {
            if (index != 0) {
                output << ',';
            }
            write_json(output, &(*array)[index]);
        }
        output << ']';
    } else {
        const auto& scalar = std::get<Json::Scalar>(json->value);
        if (const auto* number = std::get_if<Number>(&scalar)) {
            output << number->literal;
        } else if (const auto* string = std::get_if<std::string>(&scalar)) {
            output << quote(*string);
        } else if (const auto* boolean = std::get_if<bool>(&scalar)) {
            output << (*boolean ? "true" : "false");
        } else {
            output << "null";
        }
    }
}

bool report(std::ostream& output, std::string_view path, const Json* rust, const Json* cpp) {
    output << "Mismatch at " << path << "\nRust: ";
    write_json(output, rust);
    output << "\nC++: ";
    write_json(output, cpp);
    output << '\n';
    return false;
}

bool compare(const Json& rust, const Json& cpp, std::string& path, std::ostream& output);

bool compare_child(const Json* rust, const Json* cpp, std::string_view suffix,
                   std::string& path, std::ostream& output) {
    const auto parent_size = path.size();
    path.append(suffix);
    const bool equal = rust != nullptr && cpp != nullptr
        ? compare(*rust, *cpp, path, output)
        : report(output, path, rust, cpp);
    path.resize(parent_size);
    return equal;
}

bool compare(const Json& rust, const Json& cpp, std::string& path, std::ostream& output) {
    if (rust.value.index() != cpp.value.index()) {
        return report(output, path, &rust, &cpp);
    }
    if (const auto* left = std::get_if<Json::Object>(&rust.value)) {
        const auto& right = std::get<Json::Object>(cpp.value);
        auto rust_item = left->begin();
        auto cpp_item = right.begin();
        while (rust_item != left->end() || cpp_item != right.end()) {
            if (cpp_item == right.end() ||
                (rust_item != left->end() && rust_item->first < cpp_item->first)) {
                return compare_child(&rust_item->second, nullptr, key_path(rust_item->first), path, output);
            }
            if (rust_item == left->end() || cpp_item->first < rust_item->first) {
                return compare_child(nullptr, &cpp_item->second, key_path(cpp_item->first), path, output);
            }
            if (!compare_child(&rust_item->second, &cpp_item->second, key_path(rust_item->first), path, output)) {
                return false;
            }
            ++rust_item;
            ++cpp_item;
        }
        return true;
    }
    if (const auto* left = std::get_if<Json::Array>(&rust.value)) {
        const auto& right = std::get<Json::Array>(cpp.value);
        std::size_t index = 0;
        while (index < left->size() && index < right.size()) {
            if (!compare_child(&(*left)[index], &right[index], index_path(index), path, output)) {
                return false;
            }
            ++index;
        }
        if (index < left->size()) {
            return compare_child(&(*left)[index], nullptr, index_path(index), path, output);
        }
        if (index < right.size()) {
            return compare_child(nullptr, &right[index], index_path(index), path, output);
        }
        return true;
    }
    if (std::get<Json::Scalar>(rust.value) != std::get<Json::Scalar>(cpp.value)) {
        return report(output, path, &rust, &cpp);
    }
    return true;
}

}  // namespace

bool compare_json(std::string_view rust, std::string_view cpp, std::ostream& diagnostics) {
    const auto rust_json = Parser(rust, "Rust stdout").parse();
    const auto cpp_json = Parser(cpp, "C++ stdout").parse();
    std::string path = "$";
    return compare(rust_json, cpp_json, path, diagnostics);
}

}  // namespace parity

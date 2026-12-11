#include "internal.hpp"

#include <type_traits>

namespace watchdog::platform {
namespace {

using core::Json;
using core::JsonArray;
using core::JsonObject;

template <typename Record, typename Member>
struct Field {
    std::string_view name;
    Member Record::*member;
};

template <typename T>
constexpr auto fields();

template <>
constexpr auto fields<VersionLibrary>() {
    return std::tuple{
        Field{"library", &VersionLibrary::library},
        Field{"versions", &VersionLibrary::versions},
    };
}

template <>
constexpr auto fields<AbiEvidence>() {
    return std::tuple{
        Field{"format", &AbiEvidence::format},
        Field{"architecture", &AbiEvidence::architecture},
        Field{"fileType", &AbiEvidence::file_type},
        Field{"dynamic", &AbiEvidence::dynamic},
        Field{"interpreter", &AbiEvidence::interpreter},
        Field{"needed", &AbiEvidence::needed},
        Field{"versionLibraries", &AbiEvidence::version_libraries},
        Field{"glibcVersions", &AbiEvidence::glibc_versions},
        Field{"maxGlibc", &AbiEvidence::max_glibc},
        Field{"otherVersionNeeds", &AbiEvidence::other_version_needs},
        Field{"rpath", &AbiEvidence::rpath},
        Field{"runpath", &AbiEvidence::runpath},
        Field{"macosPlatform", &AbiEvidence::macos_platform},
        Field{"macosMinimumOs", &AbiEvidence::macos_minimum_os},
        Field{"macosSdk", &AbiEvidence::macos_sdk},
        Field{"macosDylibs", &AbiEvidence::macos_dylibs},
    };
}

template <>
constexpr auto fields<ReleaseBinaryAbi>() {
    return std::tuple{
        Field{"path", &ReleaseBinaryAbi::path},
        Field{"sha256", &ReleaseBinaryAbi::sha256},
        Field{"bytes", &ReleaseBinaryAbi::bytes},
        Field{"abi", &ReleaseBinaryAbi::abi},
    };
}

template <>
constexpr auto fields<ReleaseFile>() {
    return std::tuple{
        Field{"path", &ReleaseFile::path},
        Field{"sha256", &ReleaseFile::sha256},
        Field{"bytes", &ReleaseFile::bytes},
        Field{"executable", &ReleaseFile::executable},
    };
}

template <>
constexpr auto fields<ReleaseManifest>() {
    return std::tuple{
        Field{"schemaVersion", &ReleaseManifest::schema_version},
        Field{"sourceSha", &ReleaseManifest::source_sha},
        Field{"treeSha", &ReleaseManifest::tree_sha},
        Field{"platform", &ReleaseManifest::platform},
        Field{"rustc", &ReleaseManifest::rustc},
        Field{"compiler", &ReleaseManifest::compiler},
        Field{"linker", &ReleaseManifest::linker},
        Field{"cargoLockSha256", &ReleaseManifest::cargo_lock_sha256},
        Field{"policySha256", &ReleaseManifest::policy_sha256},
        Field{"abiPolicy", &ReleaseManifest::abi_policy},
        Field{"abiPolicySha256", &ReleaseManifest::abi_policy_sha256},
        Field{"binaries", &ReleaseManifest::binaries},
        Field{"files", &ReleaseManifest::files},
    };
}

template <typename T>
struct Codec {
    static Json encode(const T& record) {
        JsonObject object;
        std::apply([&](const auto&... field) {
            (object.emplace_back(field.name, Codec<std::remove_cvref_t<decltype(record.*field.member)>>::encode(
                                                 record.*field.member)), ...);
        }, fields<T>());
        return object;
    }

    static bool decode(const Json& value, T& record) {
        if (const auto* object = value.as_object()) {
            return std::apply([&](const auto&... field) {
                return (decode_field(*object, field, record.*field.member) && ...);
            }, fields<T>());
        }
        if (const auto* array = value.as_array()) {
            if (array->size() != std::tuple_size_v<decltype(fields<T>())>) {
                return false;
            }
            std::size_t index = 0;
            return std::apply([&](const auto&... field) {
                return (Codec<std::remove_cvref_t<decltype(record.*field.member)>>::decode(
                            (*array)[index++], record.*field.member) && ...);
            }, fields<T>());
        }
        return false;
    }

private:
    template <typename Member>
    static bool decode_field(const JsonObject& object, Field<T, Member> field, Member& member) {
        const Json* value = nullptr;
        for (const auto& [key, candidate] : object) {
            if (key == field.name) {
                if (value != nullptr) {
                    return false;
                }
                value = &candidate;
            }
        }
        if (value != nullptr) {
            return Codec<Member>::decode(*value, member);
        }
        return std::is_same_v<Member, std::optional<std::string>>;
    }
};

template <>
struct Codec<std::string> {
    static Json encode(const std::string& value) { return value; }
    static bool decode(const Json& value, std::string& text) {
        const auto* decoded = value.as_string();
        if (decoded == nullptr) {
            return false;
        }
        text = *decoded;
        return true;
    }
};

template <>
struct Codec<bool> {
    static Json encode(bool value) { return value; }
    static bool decode(const Json& value, bool& boolean) {
        const auto decoded = value.as_bool();
        if (!decoded) {
            return false;
        }
        boolean = *decoded;
        return true;
    }
};

template <std::unsigned_integral T>
struct Codec<T> {
    static Json encode(T value) { return value; }
    static bool decode(const Json& value, T& integer) {
        const auto decoded = value.as_u64();
        if (!decoded || *decoded > std::numeric_limits<T>::max()) {
            return false;
        }
        integer = static_cast<T>(*decoded);
        return true;
    }
};

template <typename T>
struct Codec<std::optional<T>> {
    static Json encode(const std::optional<T>& value) {
        return value ? Codec<T>::encode(*value) : Json{};
    }
    static bool decode(const Json& value, std::optional<T>& element) {
        if (value.is_null()) {
            element.reset();
            return true;
        }
        return Codec<T>::decode(value, element.emplace());
    }
};

template <typename T>
struct Codec<std::vector<T>> {
    static Json encode(const std::vector<T>& values) {
        JsonArray array;
        array.reserve(values.size());
        for (const auto& value : values) {
            array.push_back(Codec<T>::encode(value));
        }
        return array;
    }
    static bool decode(const Json& value, std::vector<T>& elements) {
        const auto* array = value.as_array();
        if (array == nullptr) {
            return false;
        }
        elements.reserve(array->size());
        for (const auto& entry : *array) {
            if (!Codec<T>::decode(entry, elements.emplace_back())) {
                return false;
            }
        }
        return true;
    }
};

// Serde's IgnoredAny checks syntax without decoding arbitrary nesting, number
// magnitudes, or Unicode in skipped strings. Ordinary manifest fields still
// go through the same strict owning JSON parser and typed decoder.
class ManifestText {
public:
    explicit ManifestText(std::string_view bytes) : remaining_(bytes) {}

    bool take(char token) {
        skip_space();
        return take_raw(token);
    }

    bool at_end() {
        skip_space();
        return remaining_.empty();
    }

    std::optional<Json> decoded_key() {
        skip_space();
        const auto before = remaining_;
        if (!skip_string()) {
            return std::nullopt;
        }
        return decoded_prefix(before);
    }

    std::optional<Json> decoded_value() {
        skip_space();
        const auto before = remaining_;
        if (!skip_value()) {
            return std::nullopt;
        }
        return decoded_prefix(before);
    }

    bool skip_value() {
        std::vector<char> closing;
        for (;;) {
            skip_space();
            const auto start = peek();
            if (start == '{' || start == '[') {
                remaining_.remove_prefix(1);
                const auto end = start == '{' ? '}' : ']';
                if (!take(end)) {
                    closing.push_back(end);
                    if (end == '}' && !skip_member_key()) {
                        return false;
                    }
                    continue;
                }
            } else if (!skip_atom()) {
                return false;
            }
            while (!closing.empty() && take(closing.back())) {
                closing.pop_back();
            }
            if (closing.empty()) {
                return true;
            }
            if (!take(',') || (closing.back() == '}' && !skip_member_key())) {
                return false;
            }
        }
    }

private:
    std::string_view remaining_;

    void skip_space() {
        const auto first = remaining_.find_first_not_of(" \r\n\t");
        remaining_.remove_prefix(std::min(first, remaining_.size()));
    }

    char peek() const { return remaining_.empty() ? '\0' : remaining_.front(); }

    bool take_raw(char token) {
        if (!remaining_.starts_with(token)) {
            return false;
        }
        remaining_.remove_prefix(1);
        return true;
    }

    static bool is_digit(char token) { return token >= '0' && token <= '9'; }

    bool skip_digits() {
        const auto before = remaining_.size();
        while (is_digit(peek())) {
            remaining_.remove_prefix(1);
        }
        return remaining_.size() != before;
    }

    bool skip_number() {
        take_raw('-');
        const bool valid_integer = take_raw('0') ? !is_digit(peek()) : skip_digits();
        if (!valid_integer) {
            return false;
        }
        if (take_raw('.') && !skip_digits()) {
            return false;
        }
        if (take_raw('e') || take_raw('E')) {
            if (!take_raw('+')) {
                take_raw('-');
            }
            return skip_digits();
        }
        return true;
    }

    bool skip_atom() {
        std::string_view literal;
        switch (peek()) {
        case 'n': literal = "null"; break;
        case 't': literal = "true"; break;
        case 'f': literal = "false"; break;
        case '"': return skip_string();
        default: return skip_number();
        }
        if (!remaining_.starts_with(literal)) {
            return false;
        }
        remaining_.remove_prefix(literal.size());
        return true;
    }

    bool skip_string() {
        if (!take_raw('"')) {
            return false;
        }
        while (!remaining_.empty()) {
            const auto byte = static_cast<unsigned char>(peek());
            remaining_.remove_prefix(1);
            if (byte == '"') {
                return true;
            }
            if (byte < 0x20 || (byte == '\\' && !skip_escape())) {
                return false;
            }
        }
        return false;
    }

    bool skip_escape() {
        if (take_raw('u')) {
            constexpr std::string_view hex = "0123456789abcdefABCDEF";
            if (remaining_.size() < 4 ||
                remaining_.substr(0, 4).find_first_not_of(hex) != std::string_view::npos) {
                return false;
            }
            remaining_.remove_prefix(4);
            return true;
        }
        constexpr std::string_view escapes = "\"\\/bfnrt";
        if (escapes.find(peek()) == std::string_view::npos) {
            return false;
        }
        remaining_.remove_prefix(1);
        return true;
    }

    bool skip_member_key() {
        skip_space();
        return skip_string() && take(':');
    }

    std::optional<Json> decoded_prefix(std::string_view before) const {
        auto json = core::parse_json(before.substr(0, before.size() - remaining_.size()));
        return json ? std::optional<Json>(std::move(*json)) : std::nullopt;
    }
};

template <typename T>
std::optional<Json> read_known_fields(ManifestText& input);

template <typename T>
std::optional<Json> read_record_object(ManifestText& input) {
    JsonObject object;
    if (input.take('}')) {
        return Json(std::move(object));
    }
    do {
        const auto key = input.decoded_key();
        const auto* name = key ? key->as_string() : nullptr;
        if (name == nullptr || !input.take(':')) {
            return std::nullopt;
        }
        std::optional<Json> element;
        const auto read_member = [&]<typename Member>(Field<T, Member> field) {
            if (field.name != *name) {
                return false;
            }
            element = read_known_fields<Member>(input);
            return true;
        };
        const auto recognized = std::apply([&](const auto&... field) { return (read_member(field) || ...); },
                                           fields<T>());
        if (recognized) {
            if (!element) {
                return std::nullopt;
            }
            object.emplace_back(*name, std::move(*element));
        } else if (!input.skip_value()) {
            return std::nullopt;
        }
    } while (input.take(','));
    return input.take('}') ? std::optional<Json>(Json(std::move(object))) : std::nullopt;
}

template <typename T>
std::optional<Json> read_record_tuple(ManifestText& input) {
    JsonArray array;
    const auto read_member = [&]<typename Member>(Field<T, Member>) {
        if (!array.empty() && !input.take(',')) {
            return false;
        }
        auto value = read_known_fields<Member>(input);
        if (!value) {
            return false;
        }
        array.push_back(std::move(*value));
        return true;
    };
    const auto complete = std::apply([&](const auto&... field) { return (read_member(field) && ...); },
                                     fields<T>());
    return complete && input.take(']') ? std::optional<Json>(Json(std::move(array))) : std::nullopt;
}

template <typename Element>
std::optional<Json> read_array(ManifestText& input) {
    if (!input.take('[')) {
        return std::nullopt;
    }
    JsonArray array;
    if (input.take(']')) {
        return Json(std::move(array));
    }
    do {
        auto value = read_known_fields<Element>(input);
        if (!value) {
            return std::nullopt;
        }
        array.push_back(std::move(*value));
    } while (input.take(','));
    return input.take(']') ? std::optional<Json>(Json(std::move(array))) : std::nullopt;
}

template <typename T>
std::optional<Json> read_known_fields(ManifestText& input) {
    if constexpr (std::is_same_v<T, std::string> || std::is_same_v<T, std::optional<std::string>> ||
                  std::unsigned_integral<T>) {
        return input.decoded_value();
    } else if constexpr (requires { typename T::value_type; }) {
        return read_array<typename T::value_type>(input);
    } else {
        if (input.take('{')) {
            return read_record_object<T>(input);
        }
        return input.take('[') ? read_record_tuple<T>(input) : std::nullopt;
    }
}

}  // namespace

core::Json to_json(const AbiEvidence& abi) {
    return Codec<AbiEvidence>::encode(abi);
}

core::Json to_json(const ReleaseManifest& manifest) {
    return Codec<ReleaseManifest>::encode(manifest);
}

core::Result<ReleaseManifest, ReleaseError> release_manifest_from_json(const core::Json& value) {
    ReleaseManifest result;
    if (!Codec<ReleaseManifest>::decode(value, result)) {
        return ReleaseError{ReleaseErrorKind::json, "invalid release manifest shape"};
    }
    return result;
}

core::Result<ReleaseManifest, ReleaseError> read_manifest(const std::filesystem::path& path) {
    const auto bytes = release_detail::read_bytes(path);
    if (!bytes) {
        return bytes.error();
    }
    const auto text = release_detail::byte_text(*bytes);
    if (const auto json = core::parse_json(text); json) {
        return release_manifest_from_json(*json);
    }
    ManifestText input(text);
    const auto decoded = read_known_fields<ReleaseManifest>(input);
    if (!decoded || !input.at_end()) {
        return ReleaseError{ReleaseErrorKind::json, "invalid release manifest JSON"};
    }
    return release_manifest_from_json(*decoded);
}

}  // namespace watchdog::platform

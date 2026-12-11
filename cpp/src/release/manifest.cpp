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
    const auto json = core::parse_json(release_detail::byte_text(*bytes));
    if (!json) {
        return ReleaseError{ReleaseErrorKind::json, "invalid release manifest JSON"};
    }
    return release_manifest_from_json(*json);
}

}  // namespace watchdog::platform

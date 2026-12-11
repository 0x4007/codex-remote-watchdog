#pragma once

#include "watchdog/core/host.hpp"
#include "watchdog/core/json.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace watchdog::platform {

inline constexpr std::string_view MANIFEST_FILE = ".release.json";
inline constexpr std::uint32_t SCHEMA_VERSION = 2;
inline constexpr std::string_view CURRENT_LINK = "current";
inline constexpr std::string_view PREVIOUS_LINK = "previous";
inline constexpr std::string_view DELIVERY_LOCK = ".delivery.lock";
inline constexpr std::string_view WATCHDOG_OPS_PROGRAM = "watchdog-native-ops";
inline constexpr std::string_view NATIVE_CYCLE_PROGRAM = "native-cycle";
inline constexpr std::string_view CANARY_PROGRAM = "watchdog-platform-canary";
inline constexpr std::string_view BRIDGE_FILE = "ops/gateway-repair-bridge.mjs";
inline constexpr std::array REQUIRED_ABI_BINARIES{
    core::CONTROLLER_PROGRAM, core::HELPER_PROGRAM, WATCHDOG_OPS_PROGRAM,
};

struct BuildProvenance {
    std::string rustc;
    std::string compiler;
    std::string linker;
    bool operator==(const BuildProvenance&) const = default;
};

struct VersionLibrary {
    std::string library;
    std::vector<std::string> versions;
    bool operator==(const VersionLibrary&) const = default;
};

struct AbiEvidence {
    std::string format;
    std::string architecture;
    std::string file_type;
    bool dynamic{};
    std::optional<std::string> interpreter;
    std::vector<std::string> needed;
    std::vector<VersionLibrary> version_libraries;
    std::vector<std::string> glibc_versions;
    std::optional<std::string> max_glibc;
    std::vector<std::string> other_version_needs;
    std::vector<std::string> rpath;
    std::vector<std::string> runpath;
    std::optional<std::string> macos_platform;
    std::optional<std::string> macos_minimum_os;
    std::optional<std::string> macos_sdk;
    std::vector<std::string> macos_dylibs;
    bool operator==(const AbiEvidence&) const = default;
};

struct ReleaseBinaryAbi {
    std::string path;
    std::string sha256;
    std::uint64_t bytes{};
    AbiEvidence abi;
    bool operator==(const ReleaseBinaryAbi&) const = default;
};

struct ReleaseFile {
    std::string path;
    std::string sha256;
    std::uint64_t bytes{};
    bool executable{};
    bool operator==(const ReleaseFile&) const = default;
};

struct ReleaseManifest {
    std::uint32_t schema_version{};
    std::string source_sha;
    std::string tree_sha;
    std::string platform;
    std::string rustc;
    std::string compiler;
    std::string linker;
    std::string cargo_lock_sha256;
    std::string policy_sha256;
    std::string abi_policy;
    std::string abi_policy_sha256;
    std::vector<ReleaseBinaryAbi> binaries;
    std::vector<ReleaseFile> files;
    bool operator==(const ReleaseManifest&) const = default;
};

struct VerifiedRelease {
    core::NativeRelease native;
    ReleaseManifest manifest;
    std::string verified_policy_sha256;
};

enum class ReleaseErrorKind {
    layout, manifest, hash, unsafe_entry, selector_conflict, io, json, mixed_target, wrong_abi,
};

struct ReleaseError {
    ReleaseErrorKind kind;
    std::string detail{};
    std::error_code source{};
};

[[nodiscard]] std::string error_message(const ReleaseError& error);
[[nodiscard]] core::Json to_json(const AbiEvidence& abi);
[[nodiscard]] core::Json to_json(const ReleaseManifest& manifest);
[[nodiscard]] core::Result<ReleaseManifest, ReleaseError> release_manifest_from_json(
    const core::Json& value);
[[nodiscard]] core::Result<ReleaseManifest, ReleaseError> read_manifest(
    const std::filesystem::path& path);

[[nodiscard]] core::Result<AbiEvidence, ReleaseError> inspect_binary_abi(
    const std::filesystem::path& path, core::NativeTarget target);
[[nodiscard]] core::Result<void, ReleaseError> verify_binary_abi(
    const std::filesystem::path& path, core::NativeTarget target);
[[nodiscard]] std::string abi_policy_sha256();
[[nodiscard]] core::Result<std::string, ReleaseError> sha256_file(const std::filesystem::path& path);
[[nodiscard]] core::Result<std::string, ReleaseError> policy_hash(const std::filesystem::path& root);
[[nodiscard]] core::Result<ReleaseManifest, ReleaseError> build_manifest(
    const std::filesystem::path& root, const core::ReleasePin& pin,
    std::string_view source_sha, std::string_view tree_sha, const BuildProvenance& provenance,
    std::string_view cargo_lock_sha256);
[[nodiscard]] core::Result<void, ReleaseError> write_manifest(
    const std::filesystem::path& root, const ReleaseManifest& manifest);
[[nodiscard]] core::Result<VerifiedRelease, ReleaseError> verify_release(
    const std::filesystem::path& home, const core::ReleasePin& pin);
[[nodiscard]] core::Result<std::filesystem::path, ReleaseError> select_release(
    const std::filesystem::path& home, const core::ReleasePin& pin,
    const std::optional<std::filesystem::path>& expected_current,
    std::string_view expected_policy_hash);
[[nodiscard]] core::Result<std::filesystem::path, ReleaseError> rollback_release(
    const std::filesystem::path& home, const std::optional<std::filesystem::path>& expected_current,
    std::optional<std::string_view> expected_policy_hash);

[[nodiscard]] bool target_matches(core::ExecutionTarget target, const core::ReleasePin& pin);
[[nodiscard]] inline constexpr core::NativeTarget platform_target() noexcept {
#ifdef __APPLE__
    return core::NativeTarget::macos_arm64;
#else
    return core::NativeTarget::linux_arm64;
#endif
}

}  // namespace watchdog::platform

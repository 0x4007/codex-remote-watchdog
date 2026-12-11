#include "internal.hpp"

#include <array>
#include <cerrno>
#include <charconv>
#include <sys/stat.h>

#if defined(__linux__) && defined(__GLIBC__)
#include <gnu/libc-version.h>
#elif defined(__APPLE__)
#include <sys/sysctl.h>
#endif

namespace watchdog::platform::release_detail {
namespace {

ReleaseError wrong_abi(std::string detail) {
    return {ReleaseErrorKind::wrong_abi, std::move(detail)};
}

#if defined(__linux__) && defined(__GLIBC__)
std::optional<std::pair<std::uint64_t, std::uint64_t>> host_glibc() {
    const char* version = gnu_get_libc_version();
    if (version != nullptr) {
        if (const auto parsed = parse_dotted(version)) {
            return std::pair{std::get<0>(*parsed), std::get<1>(*parsed)};
        }
    }
    return std::nullopt;
}
#endif

std::optional<Version> host_macos() {
#ifdef __APPLE__
    constexpr auto name = "kern.osproductversion";
    std::array<char, 64> buffer{};
    std::size_t length = 0;
    if (::sysctlbyname(name, nullptr, &length, nullptr, 0) != 0 ||
        length == 0 || length > buffer.size() ||
        ::sysctlbyname(name, buffer.data(), &length, nullptr, 0) != 0) {
        return std::nullopt;
    }
    const auto end = std::ranges::find(buffer, '\0');
    return parse_dotted(std::string_view(buffer.begin(), end));
#else
    return std::nullopt;
#endif
}

Result<void> validate_linux(const AbiEvidence& evidence) {
    using namespace std::string_view_literals;
    constexpr auto interpreter = "/lib/ld-linux-aarch64.so.1"sv;
    constexpr std::array system_libraries{
        "libc.so.6"sv, "libgcc_s.so.1"sv, "libm.so.6"sv,
        "libdl.so.2"sv, "libpthread.so.0"sv, "librt.so.1"sv,
    };
    if (evidence.format != "elf" || evidence.file_type != "pie-executable") {
        return wrong_abi("Linux binary must be a dynamically loaded PIE ELF executable");
    }
    if (!evidence.dynamic || evidence.interpreter != interpreter) {
        return wrong_abi("Linux interpreter must be " + std::string(interpreter));
    }
    if (evidence.needed.empty() || std::ranges::any_of(evidence.needed, [&](const auto& name) {
            return name.find('/') != std::string::npos ||
                   std::ranges::find(system_libraries, name) == system_libraries.end();
        })) {
        return wrong_abi("Linux dependencies escape the fixed system set");
    }
    if (!evidence.rpath.empty() || !evidence.runpath.empty()) {
        return wrong_abi("Linux RPATH/RUNPATH is not permitted");
    }
    if (std::ranges::any_of(evidence.other_version_needs, [](const auto& name) {
            return name == "GLIBC_PRIVATE" ||
                   !(name.starts_with("GCC_") || name.starts_with("GLIBCXX_"));
        })) {
        return wrong_abi("unexpected or private version dependency");
    }
    if (evidence.glibc_versions.empty()) {
        return wrong_abi("no GLIBC symbol-version evidence");
    }
    const auto version = evidence.max_glibc ? parse_dotted(*evidence.max_glibc) : std::nullopt;
    if (!version) {
        return wrong_abi("GLIBC maximum is unparseable");
    }
    const auto [major, minor, patch] = *version;
    const auto maximum = std::pair{major, minor};
    if (maximum > LINUX_MAX_GLIBC) {
        return wrong_abi("required GLIBC " + std::to_string(major) + '.' +
                         std::to_string(minor) + " exceeds 2.36");
    }
#if defined(__linux__) && defined(__GLIBC__)
    const auto host = host_glibc();
    if (!host) {
        return wrong_abi("host GLIBC version could not be proven");
    }
    if (maximum > *host) {
        return wrong_abi("required GLIBC " + std::to_string(major) + '.' +
                         std::to_string(minor) + " exceeds this host's " +
                         std::to_string(host->first) + '.' + std::to_string(host->second));
    }
#elif defined(__linux__)
    return wrong_abi("host GLIBC version could not be proven");
#endif
    return {};
}

Result<void> validate_macos(const AbiEvidence& evidence) {
    if (evidence.format != "macho" || evidence.file_type != "executable" ||
        evidence.macos_platform != "macos") {
        return wrong_abi("Mac binary must be an arm64 macOS executable");
    }
    if (!evidence.rpath.empty() || !evidence.runpath.empty()) {
        return wrong_abi("macOS RPATH/RUNPATH is not permitted");
    }
    if (std::ranges::any_of(evidence.macos_dylibs, [](const auto& path) {
            return !(path.starts_with("/usr/lib/") || path.starts_with("/System/Library/Frameworks/"));
        })) {
        return wrong_abi("macOS dependency escapes the system library locations");
    }
    const auto minimum = evidence.macos_minimum_os ? parse_dotted(*evidence.macos_minimum_os)
                                                  : std::nullopt;
    if (!minimum) {
        return wrong_abi("macOS minimum OS is unparseable");
    }
    const auto host = host_macos().value_or(Version{11, 0, 0});
    if (*minimum > host) {
        const auto [major, minor, patch] = *minimum;
        const auto [host_major, host_minor, host_patch] = host;
        return wrong_abi("macOS minimum " + std::to_string(major) + '.' + std::to_string(minor) +
                         " exceeds selected host " + std::to_string(host_major) + '.' +
                         std::to_string(host_minor));
    }
    return {};
}

}  // namespace

std::optional<Version> parse_dotted(std::string_view value) {
    std::array<std::uint64_t, 3> parts{};
    for (auto& part : parts) {
        const auto separator = value.find('.');
        auto token = value.substr(0, separator);
        if (token.starts_with('+')) {
            token.remove_prefix(1);
        }
        if (token.empty()) {
            return std::nullopt;
        }
        const auto [end, error] = std::from_chars(token.data(), token.data() + token.size(), part);
        if (error != std::errc{} || end != token.data() + token.size()) {
            return std::nullopt;
        }
        if (separator == std::string_view::npos) {
            return Version{parts[0], parts[1], parts[2]};
        }
        value.remove_prefix(separator + 1);
    }
    return std::nullopt;
}

std::string format_dotted(Version version) {
    const auto [major, minor, patch] = version;
    auto text = std::to_string(major) + '.' + std::to_string(minor);
    if (patch != 0) {
        text += '.' + std::to_string(patch);
    }
    return text;
}

void sort_versions(std::vector<std::string>& versions) {
    std::ranges::sort(versions, [](const auto& left, const auto& right) {
        const auto left_version = parse_dotted(left);
        const auto right_version = parse_dotted(right);
        return left_version == right_version ? left < right : left_version < right_version;
    });
    versions.erase(std::unique(versions.begin(), versions.end()), versions.end());
}

std::optional<std::string> max_glibc(const std::vector<std::string>& versions) {
    if (versions.empty()) {
        return std::nullopt;
    }
    // The ELF parser checks each token before sorting the numeric versions.
    return versions.back();
}

Result<void> validate_policy(const AbiEvidence& evidence, NativeTarget target) {
    const bool linux_target = target == NativeTarget::linux_arm64;
    if (evidence.architecture != (linux_target ? "aarch64" : "arm64")) {
        return wrong_abi("architecture " + evidence.architecture + " does not match target");
    }
    return linux_target ? validate_linux(evidence) : validate_macos(evidence);
}

}  // namespace watchdog::platform::release_detail

namespace watchdog::platform {

core::Result<AbiEvidence, ReleaseError> inspect_binary_abi(const std::filesystem::path& path,
                                                         core::NativeTarget target) {
    using namespace release_detail;
    if (path_has_nul(path)) {
        return io_error(EINVAL);
    }
    struct stat info{};
    if (::stat(path.c_str(), &info) != 0) {
        return io_error(errno);
    }
    if (!S_ISREG(info.st_mode)) {
        return ReleaseError{ReleaseErrorKind::wrong_abi, path.string() + " is not a regular file"};
    }
    if (static_cast<std::uint64_t>(info.st_size) > MAX_BINARY_BYTES) {
        return ReleaseError{ReleaseErrorKind::wrong_abi,
                            path.string() + " exceeds the bounded binary size"};
    }
    const auto bytes = read_bytes(path, MAX_BINARY_BYTES);
    if (!bytes) {
        return bytes.error();
    }
    const bool linux_target = target == NativeTarget::linux_arm64;
    if (linux_target && !has_magic(*bytes, ELF_MAGIC)) {
        return ReleaseError{ReleaseErrorKind::wrong_abi,
                            "expected a 64-bit little-endian AArch64 ELF executable"};
    }
    if (!linux_target && !has_magic(*bytes, MACHO64_MAGIC) && !has_magic(*bytes, MACHO32_MAGIC)) {
        return ReleaseError{ReleaseErrorKind::wrong_abi,
                            "expected a 64-bit little-endian arm64 Mach-O executable"};
    }
    auto evidence = linux_target ? parse_elf(*bytes) : parse_macho(*bytes);
    if (!evidence) {
        return evidence.error();
    }
    const auto policy = validate_policy(*evidence, target);
    if (!policy) {
        return policy.error();
    }
    return evidence;
}

core::Result<void, ReleaseError> verify_binary_abi(const std::filesystem::path& path,
                                                  core::NativeTarget target) {
    const auto abi = inspect_binary_abi(path, target);
    if (!abi) {
        return abi.error();
    }
    return {};
}

}  // namespace watchdog::platform

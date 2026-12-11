#pragma once

#include "watchdog/platform/release.hpp"

#include <algorithm>
#include <concepts>
#include <limits>
#include <span>
#include <tuple>

namespace watchdog::platform::release_detail {

namespace fs = std::filesystem;
using core::NativeTarget;
using Bytes = std::span<const std::uint8_t>;
using Version = std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>;

inline bool path_has_nul(const fs::path& path) {
    return path.native().find('\0') != fs::path::string_type::npos;
}

template <typename T>
using Result = core::Result<T, ReleaseError>;

inline constexpr std::string_view ABI_POLICY =
    "watchdog-native-abi-v1:linux-arm64=elf64-le-aarch64,interp=/lib/ld-linux-aarch64.so.1,"
    "max-glibc=2.36,system-needed-only,no-rpath;macos-arm64=macho64-arm64,platform=macos,"
    "minimum-os<=host,system-dylibs-only,no-rpath";
inline constexpr std::pair<std::uint64_t, std::uint64_t> LINUX_MAX_GLIBC{2, 36};
inline constexpr std::size_t MAX_BINARY_BYTES = 64 * 1024 * 1024;

inline constexpr std::array<std::uint8_t, 4> ELF_MAGIC{0x7f, 'E', 'L', 'F'};
inline constexpr std::array<std::uint8_t, 4> MACHO64_MAGIC{0xcf, 0xfa, 0xed, 0xfe};
inline constexpr std::array<std::uint8_t, 4> MACHO32_MAGIC{0xce, 0xfa, 0xed, 0xfe};

inline bool has_magic(Bytes bytes, const std::array<std::uint8_t, 4>& magic) {
    return bytes.size() >= magic.size() && std::ranges::equal(bytes.first(magic.size()), magic);
}

// Call only after bounding the enclosing structure or field in the file.
template <std::unsigned_integral T>
T little(Bytes bytes, std::size_t offset) {
    std::uint64_t value{};
    for (std::size_t i = 0; i < sizeof(T); ++i) {
        value |= std::uint64_t{bytes[offset + i]} << (i * 8);
    }
    return static_cast<T>(value);
}

inline std::string_view byte_text(Bytes bytes) {
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

inline void sort_unique(std::vector<std::string>& list) {
    std::ranges::sort(list);
    list.erase(std::unique(list.begin(), list.end()), list.end());
}

Result<AbiEvidence> parse_elf(Bytes bytes);
Result<AbiEvidence> parse_macho(Bytes bytes);
Result<void> validate_policy(const AbiEvidence& evidence, NativeTarget target);
std::optional<Version> parse_dotted(std::string_view value);
std::string format_dotted(Version version);
void sort_versions(std::vector<std::string>& versions);
std::optional<std::string> max_glibc(const std::vector<std::string>& versions);

ReleaseError io_error(int value);
Result<std::vector<std::uint8_t>> read_bytes(
    const fs::path& path, std::size_t limit = std::numeric_limits<std::size_t>::max());

}  // namespace watchdog::platform::release_detail

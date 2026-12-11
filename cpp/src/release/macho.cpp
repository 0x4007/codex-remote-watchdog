#include "internal.hpp"

namespace watchdog::platform::release_detail {
namespace {

constexpr std::size_t HEADER = 32;
constexpr std::size_t MAX_COMMANDS = 4096;
constexpr std::uint32_t LC_VERSION_MIN_MACOSX = 0x24;
constexpr std::uint32_t LC_BUILD_VERSION = 0x32;
constexpr std::uint32_t LC_LOAD_DYLIB = 0x0c;
constexpr std::uint32_t LC_ID_DYLIB = 0x0d;
constexpr std::uint32_t LC_LOAD_WEAK_DYLIB = 0x8000'0018;
constexpr std::uint32_t LC_REEXPORT_DYLIB = 0x8000'001f;
constexpr std::uint32_t LC_LAZY_LOAD_DYLIB = 0x20;
constexpr std::uint32_t LC_LOAD_UPWARD_DYLIB = 0x8000'0023;
constexpr std::uint32_t LC_RPATH = 0x8000'001c;
constexpr std::uint32_t PLATFORM_MACOS = 1;
constexpr std::size_t MAX_DYLIB_PATH = 1024;

struct Build {
    std::uint32_t platform;
    std::string minimum;
    std::string sdk;
};

ReleaseError abi_error(std::string_view detail) {
    return {ReleaseErrorKind::wrong_abi, "Mach-O: " + std::string(detail)};
}

std::string version(std::uint32_t value) {
    return format_dotted({value >> 16, (value >> 8) & 0xffu, value & 0xffu});
}

Result<std::string> lc_string(Bytes command) {
    if (command.size() < 12) {
        return abi_error("lc_str command is truncated");
    }
    const auto offset = little<std::uint32_t>(command, 8);
    if (offset < 12 || offset >= command.size()) {
        return abi_error("lc_str offset escapes the command");
    }
    const auto tail = command.subspan(offset);
    const auto end = std::ranges::find(tail, std::uint8_t{0});
    if (end == tail.end()) {
        return abi_error("lc_str is unterminated");
    }
    const auto length = static_cast<std::size_t>(end - tail.begin());
    if (length > MAX_DYLIB_PATH) {
        return abi_error("lc_str exceeds the bound");
    }
    const auto text = byte_text(tail.first(length));
    if (!core::valid_utf8(text)) {
        return abi_error("lc_str is not UTF-8");
    }
    return std::string(text);
}

}  // namespace

Result<AbiEvidence> parse_macho(Bytes bytes) {
    if (bytes.size() < HEADER || !has_magic(bytes, MACHO64_MAGIC)) {
        return abi_error("header is absent, big-endian, or truncated");
    }
    if (little<std::uint32_t>(bytes, 4) != 0x0100'000c) {
        return abi_error("CPU type must be arm64");
    }
    if (little<std::uint32_t>(bytes, 12) != 2) {
        return abi_error("only MH_EXECUTE is accepted");
    }
    const auto count = little<std::uint32_t>(bytes, 16);
    const std::size_t command_bytes = little<std::uint32_t>(bytes, 20);
    if (count == 0 || count > MAX_COMMANDS) {
        return abi_error("load-command count is invalid");
    }
    if (command_bytes > bytes.size() - HEADER) {
        return abi_error("load commands escape the file");
    }
    const auto end = HEADER + command_bytes;
    auto offset = HEADER;
    std::optional<Build> build;
    AbiEvidence evidence;
    for (std::uint32_t index = 0; index < count; ++index) {
        if (bytes.size() - offset < 8) {
            return abi_error("u32 escapes the file");
        }
        const auto tag = little<std::uint32_t>(bytes, offset);
        const std::size_t size = little<std::uint32_t>(bytes, offset + 4);
        if (size < 8 || size % 4 != 0) {
            return abi_error("load-command size is invalid");
        }
        if (size > end - offset) {
            return abi_error("load command escapes sizeofcmds");
        }
        const auto command = bytes.subspan(offset, size);
        switch (tag) {
        case LC_BUILD_VERSION:
            if (size < 24) {
                return abi_error("LC_BUILD_VERSION is truncated");
            }
            if (build) {
                return abi_error("multiple build-version commands");
            }
            build = Build{little<std::uint32_t>(command, 8),
                          version(little<std::uint32_t>(command, 12)),
                          version(little<std::uint32_t>(command, 16))};
            break;
        case LC_VERSION_MIN_MACOSX:
            if (size < 16) {
                return abi_error("LC_VERSION_MIN_MACOSX is truncated");
            }
            if (!build) {
                build = Build{PLATFORM_MACOS, version(little<std::uint32_t>(command, 8)),
                              version(little<std::uint32_t>(command, 12))};
            }
            break;
        case LC_LOAD_DYLIB:
        case LC_LOAD_WEAK_DYLIB:
        case LC_REEXPORT_DYLIB:
        case LC_LAZY_LOAD_DYLIB:
        case LC_LOAD_UPWARD_DYLIB:
        case LC_RPATH:
        case LC_ID_DYLIB: {
            auto path = lc_string(command);
            if (!path) {
                return path.error();
            }
            if (tag == LC_RPATH) {
                evidence.rpath.push_back(std::move(*path));
            } else if (tag != LC_ID_DYLIB) {
                if (path->empty()) {
                    return abi_error("dylib path is invalid");
                }
                evidence.macos_dylibs.push_back(std::move(*path));
            }
            break;
        }
        default:
            break;
        }
        offset += size;
    }
    if (offset != end) {
        return abi_error("load-command accounting differs");
    }
    if (!build) {
        return abi_error("no macOS platform/minimum command");
    }
    if (build->platform != PLATFORM_MACOS) {
        return abi_error("platform is not macOS");
    }
    sort_unique(evidence.macos_dylibs);
    evidence.format = "macho";
    evidence.architecture = "arm64";
    evidence.file_type = "executable";
    evidence.dynamic = true;
    evidence.macos_platform = "macos";
    evidence.macos_minimum_os = std::move(build->minimum);
    evidence.macos_sdk = std::move(build->sdk);
    return evidence;
}

}  // namespace watchdog::platform::release_detail

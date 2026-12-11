#include "release_fixtures.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <span>

namespace {
using namespace release_fixtures;
using namespace watchdog::platform;
using watchdog::core::NativeTarget;
using namespace std::string_view_literals;

const fs::path LINUX_RELEASE =
    "/tmp/watchdog-audit-20261019/release-cross-proof/target/aarch64-unknown-linux-gnu/release";
const fs::path LINUX_OPS = LINUX_RELEASE / "watchdog-native-ops";
const fs::path MAC_OPS = "/tmp/watchdog-audit-20261019/target-platform/debug/watchdog-native-ops";

std::optional<Bytes> actual(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        return std::nullopt;
    }
    Bytes bytes{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    if (file.bad()) {
        return std::nullopt;
    }
    return bytes;
}

template <std::unsigned_integral T>
T get(const Bytes& bytes, std::size_t offset) {
    REQUIRE(offset <= bytes.size());
    REQUIRE(sizeof(T) <= bytes.size() - offset);
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < sizeof(T); ++i) {
        value |= std::uint64_t{bytes[offset + i]} << (8 * i);
    }
    return static_cast<T>(value);
}

void replace_all(Bytes& bytes, std::string_view from, std::string_view to) {
    REQUIRE(from.size() == to.size());
    bool found = false;
    for (std::size_t at = 0; at + from.size() <= bytes.size(); ++at) {
        auto window = std::span(bytes).subspan(at, from.size());
        if (std::ranges::equal(window, from)) {
            std::ranges::copy(to, window.begin());
            found = true;
        }
    }
    REQUIRE(found);
}

void replace_token(Bytes& bytes, std::string_view from, std::string_view to) {
    const auto position = std::ranges::search(bytes, from).begin();
    REQUIRE(position != bytes.end());
    const auto width = std::min(from.size(), to.size());
    const auto end = std::ranges::copy(to.substr(0, width), position).out;
    std::fill_n(end, from.size() - width, std::uint8_t{0});
}

void patch_dynamic_null_tag(Bytes& bytes, std::uint32_t tag) {
    const auto phoff = get<std::uint64_t>(bytes, 32);
    const auto phentsize = get<std::uint16_t>(bytes, 54);
    const auto phnum = get<std::uint16_t>(bytes, 56);
    REQUIRE(phentsize == 56);
    for (std::size_t i = 0; i < phnum; ++i) {
        const auto at = phoff + i * phentsize;
        if (get<std::uint32_t>(bytes, at) != 2) {
            continue;
        }
        const auto offset = get<std::uint64_t>(bytes, at + 8);
        const auto filesz = get<std::uint64_t>(bytes, at + 32);
        for (std::size_t entry = 0; entry < filesz / 16; ++entry) {
            const auto entry_at = offset + entry * 16;
            if (get<std::uint64_t>(bytes, entry_at) == 0) {
                put(bytes, entry_at, tag);
                return;
            }
        }
    }
    FAIL("DT_NULL was not found");
}

void patch_macho_minimum(Bytes& bytes, std::uint32_t value) {
    const auto count = get<std::uint32_t>(bytes, 16);
    std::size_t offset = 32;
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto command = get<std::uint32_t>(bytes, offset);
        const auto size = get<std::uint32_t>(bytes, offset + 4);
        if (command == 0x32) {
            put(bytes, offset + 12, value);
            return;
        }
        offset += size;
    }
    FAIL("LC_BUILD_VERSION was not found");
}

void check_linux(const fs::path& path) {
    const auto abi = take(inspect_binary_abi(path, NativeTarget::linux_arm64));
    CHECK(abi.format == "elf");
    CHECK(abi.architecture == "aarch64");
    CHECK(abi.interpreter == "/lib/ld-linux-aarch64.so.1");
    CHECK(abi.needed == std::vector<std::string>{"libc.so.6"});
    CHECK(abi.max_glibc == "2.34");
    CHECK(abi.rpath.empty());
    CHECK(abi.runpath.empty());
    CHECK(abi.other_version_needs.empty());
}

void check_macos(const fs::path& path) {
    const auto abi = take(inspect_binary_abi(path, NativeTarget::macos_arm64));
    CHECK(abi.format == "macho");
    CHECK(abi.architecture == "arm64");
    CHECK(abi.macos_platform == "macos");
    CHECK(abi.macos_minimum_os == "11.0");
    CHECK(abi.macos_sdk == "27.0");
    CHECK(std::ranges::all_of(abi.macos_dylibs, [](const auto& dylib) {
        return dylib.starts_with("/usr/lib/");
    }));
}

void reject_fixture(const fs::path& root, std::string_view name, const Bytes& bytes, NativeTarget target) {
    CAPTURE(name);
    const auto path = root / name;
    write(path, bytes);
    const auto result = inspect_binary_abi(path, target);
    REQUIRE_FALSE(result.has_value());
    CHECK((result.error().kind == ReleaseErrorKind::wrong_abi || result.error().kind == ReleaseErrorKind::io));
}

void check_linux_rejections(const fs::path& root, const Bytes& good) {
    auto bytes = good;
    put(bytes, 18, std::uint16_t{62});
    reject_fixture(root, "wrong-arch", bytes, NativeTarget::linux_arm64);
    bytes = good;
    replace_all(bytes, "GLIBC_2.34", "GLIBC_2.39");
    reject_fixture(root, "glibc2.39", bytes, NativeTarget::linux_arm64);
    bytes = good;
    replace_token(bytes, "/lib/ld-linux-aarch64.so.1\0"sv, "/lib/ld-linux-x86-64.so.2\0"sv);
    reject_fixture(root, "wrong-loader", bytes, NativeTarget::linux_arm64);
    bytes = good;
    replace_all(bytes, "libc.so.6", "libssl.so");
    reject_fixture(root, "wrong-dependency", bytes, NativeTarget::linux_arm64);
    bytes = good;
    constexpr auto token = "GLIBC_2.17\0"sv;
    constexpr auto private_version = "GLIBC_PRIVATE\0"sv;
    const auto at = std::ranges::search(bytes, token).begin();
    REQUIRE(at != bytes.end());
    REQUIRE(static_cast<std::size_t>(bytes.end() - at) >= private_version.size());
    std::ranges::copy(private_version, at);
    reject_fixture(root, "glibc-private", bytes, NativeTarget::linux_arm64);
    bytes = good;
    patch_dynamic_null_tag(bytes, 15);
    reject_fixture(root, "rpath", bytes, NativeTarget::linux_arm64);
    bytes = good;
    patch_dynamic_null_tag(bytes, 29);
    reject_fixture(root, "runpath", bytes, NativeTarget::linux_arm64);
    REQUIRE(good.size() >= 64);
    reject_fixture(root, "truncated", Bytes(good.begin(), good.begin() + 64), NativeTarget::linux_arm64);
    bytes = good;
    put(bytes, 32, std::numeric_limits<std::uint64_t>::max());
    reject_fixture(root, "overflow", bytes, NativeTarget::linux_arm64);
    bytes = good;
    put(bytes, 56, std::numeric_limits<std::uint16_t>::max());
    reject_fixture(root, "huge-phnum", bytes, NativeTarget::linux_arm64);
}

void check_macos_rejections(const fs::path& root, const Bytes& good) {
    auto bytes = good;
    put(bytes, 4, 0x0100'0007u);
    reject_fixture(root, "wrong-arch", bytes, NativeTarget::macos_arm64);
    bytes = good;
    patch_macho_minimum(bytes, 99u << 16);
    reject_fixture(root, "wrong-minimum", bytes, NativeTarget::macos_arm64);
    bytes = good;
    replace_token(bytes, "/usr/lib/libiconv.2.dylib\0"sv, "/tmp/libiconv.2.dylib\0"sv);
    reject_fixture(root, "wrong-dylib", bytes, NativeTarget::macos_arm64);
    REQUIRE(good.size() >= 16);
    reject_fixture(root, "truncated", Bytes(good.begin(), good.begin() + 16), NativeTarget::macos_arm64);
    bytes = good;
    put(bytes, 36, 1u);
    reject_fixture(root, "bad-cmdsize", bytes, NativeTarget::macos_arm64);
}

void check_mixed(const fs::path& root, const Bytes& elf, const Bytes& mac) {
    const auto linux_path = root / "linux-cross";
    const auto mac_path = root / "mac-cross";
    write(linux_path, elf);
    write(mac_path, mac);
    CHECK_FALSE(inspect_binary_abi(linux_path, NativeTarget::macos_arm64));
    CHECK_FALSE(inspect_binary_abi(mac_path, NativeTarget::linux_arm64));
}

TEST_CASE("actual_cross_built_linux_artifacts_have_the_required_gnu_abi") {
    const std::array expected{
        std::pair{"run-controller", "bde9a0b7bcc20a22a871cf78d5246e8bcde731412606c05541474aafd168a32b"},
        std::pair{"run-helper", "e31a84b8e9cda0f17d161fda040960cd872c313319c35d2eaf61c7ab504e8d33"},
        std::pair{"watchdog-native-ops", "9b29ff2f5fa7c2d70b3c0bf86534b391f071721f089a61eb449abb6398742d67"},
        std::pair{"watchdog-platform-canary", "954f55f87238831ff7a1dc94056c56f533f8aa56dbafdea474f5861df4c84ae6"},
    };
    const TemporaryDirectory temporary;
    std::size_t checked = 0;
    for (const auto& [name, hash] : expected) {
        const auto path = LINUX_RELEASE / name;
        const auto bytes = actual(path);
        if (!bytes) {
            continue;
        }
        CAPTURE(name);
        CHECK(take(sha256_file(path)) == hash);
        const auto local = temporary.path / name;
        write(local, *bytes);
        check_linux(local);
        ++checked;
    }
    if (checked == 0) {
        MESSAGE("actual cross-built Linux artifacts are unavailable");
    }
}

TEST_CASE("actual_macos_artifact_has_arm64_platform_and_system_dylibs") {
    const auto bytes = actual(MAC_OPS);
    if (!bytes) {
        MESSAGE("actual macOS artifact is unavailable");
        return;
    }
    const TemporaryDirectory temporary;
    const auto path = temporary.path / "mac-ops";
    write(path, *bytes);
    check_macos(path);
}

TEST_CASE("incompatible_or_malformed_linux_fixtures_are_rejected") {
    const auto good = actual(LINUX_OPS);
    if (!good) {
        MESSAGE("actual cross-built Linux artifact is unavailable");
        return;
    }
    const TemporaryDirectory temporary;
    check_linux_rejections(temporary.path, *good);
}

TEST_CASE("incompatible_or_malformed_macos_fixtures_are_rejected") {
    const auto good = actual(MAC_OPS);
    if (!good) {
        MESSAGE("actual macOS artifact is unavailable");
        return;
    }
    const TemporaryDirectory temporary;
    check_macos_rejections(temporary.path, *good);
}

TEST_CASE("linux_parser_cannot_be_used_as_a_mac_parser_and_vice_versa") {
    const auto elf = actual(LINUX_OPS);
    const auto mac = actual(MAC_OPS);
    if (elf && mac) {
        const TemporaryDirectory temporary;
        check_mixed(temporary.path, *elf, *mac);
    }
}

TEST_CASE("actual_vps_debug_artifact_is_not_available_locally") {
    const fs::path path =
        "/var/tmp/watchdog-platform-linux-20261019T030744Z-89ee7bd7/target/debug/run-helper";
    if (fs::exists(path)) {
        CHECK_FALSE(inspect_binary_abi(path, NativeTarget::linux_arm64));
    }
}

Bytes synthetic_elf() {
    constexpr std::uint64_t base = 0x40'0000;
    constexpr auto interpreter = "/lib/ld-linux-aarch64.so.1\0"sv;
    constexpr auto strings = "\0libc.so.6\0GLIBC_2.17\0\0\0\0GLIBC_2.34\0"sv;
    constexpr std::uint64_t interpreter_at = 240;
    constexpr std::uint64_t dynamic_at = 288;
    constexpr std::uint64_t strings_at = 416;
    constexpr std::uint64_t versions_at = 512;
    const std::array dynamic{
        std::pair<std::uint64_t, std::uint64_t>{1, 1},
        std::pair<std::uint64_t, std::uint64_t>{5, base + strings_at},
        std::pair<std::uint64_t, std::uint64_t>{10, strings.size()},
        std::pair<std::uint64_t, std::uint64_t>{0x6fff'fffe, base + versions_at},
        std::pair<std::uint64_t, std::uint64_t>{0x6fff'ffff, 1},
        std::pair<std::uint64_t, std::uint64_t>{0, 0},
        std::pair<std::uint64_t, std::uint64_t>{0, 0},
    };
    Bytes bytes(560);
    put(bytes, 0, 0x464c'457fu);
    bytes[4] = 2;
    bytes[5] = 1;
    put(bytes, 16, std::uint16_t{3});
    put(bytes, 18, std::uint16_t{183});
    put(bytes, 20, 1u);
    put(bytes, 32, std::uint64_t{64});
    put(bytes, 54, std::uint16_t{56});
    put(bytes, 56, std::uint16_t{3});
    put(bytes, 64, 1u);                   // PT_LOAD
    put(bytes, 64 + 16, base);
    put(bytes, 64 + 32, bytes.size());
    put(bytes, 120, 3u);                  // PT_INTERP
    put(bytes, 120 + 8, interpreter_at);
    put(bytes, 120 + 32, interpreter.size());
    put(bytes, 176, 2u);                  // PT_DYNAMIC
    put(bytes, 176 + 8, dynamic_at);
    put(bytes, 176 + 32, dynamic.size() * 16);
    std::ranges::copy(interpreter, bytes.begin() + interpreter_at);
    std::ranges::copy(strings, bytes.begin() + strings_at);
    for (std::size_t i = 0; i < dynamic.size(); ++i) {
        put(bytes, dynamic_at + 16 * i, dynamic[i].first);
        put(bytes, dynamic_at + 16 * i + 8, dynamic[i].second);
    }
    put(bytes, versions_at, std::uint16_t{1});
    put(bytes, versions_at + 2, std::uint16_t{2});
    put(bytes, versions_at + 4, 1u);
    put(bytes, versions_at + 8, 16u);
    put(bytes, versions_at + 16 + 8, static_cast<std::uint32_t>(strings.find("GLIBC_2.17")));
    put(bytes, versions_at + 16 + 12, 16u);
    put(bytes, versions_at + 32 + 8, static_cast<std::uint32_t>(strings.find("GLIBC_2.34")));
    return bytes;
}

Bytes synthetic_macho() {
    constexpr auto dylib = "/usr/lib/libiconv.2.dylib\0"sv;
    constexpr std::size_t size = (24 + dylib.size() + 3) & ~std::size_t{3};
    auto bytes = minimal_macho();
    bytes.resize(64 + size);
    put(bytes, 16, 2u);
    put(bytes, 20, static_cast<std::uint32_t>(32 + size));
    put(bytes, 64, 0x0cu);
    put(bytes, 68, static_cast<std::uint32_t>(size));
    put(bytes, 72, 24u);
    std::ranges::copy(dylib, bytes.begin() + 64 + 24);
    return bytes;
}

TEST_CASE("synthetic ELF validates the pinned compatibility rules without historical artifacts") {
    const TemporaryDirectory temporary;
    const auto path = temporary.path / "elf";
    const auto elf = synthetic_elf();
    write(path, elf);
    check_linux(path);
    const auto abi = take(inspect_binary_abi(path, NativeTarget::linux_arm64));
    CHECK(abi.glibc_versions == std::vector<std::string>{"2.17", "2.34"});
    CHECK(abi.version_libraries == std::vector<VersionLibrary>{{"libc.so.6", {"GLIBC_2.17", "GLIBC_2.34"}}});
    check_linux_rejections(temporary.path, elf);
}

TEST_CASE("synthetic Mach-O validates the pinned compatibility rules without historical artifacts") {
    const TemporaryDirectory temporary;
    const auto path = temporary.path / "macho";
    const auto macho = synthetic_macho();
    write(path, macho);
    check_macos(path);
    const auto abi = take(inspect_binary_abi(path, NativeTarget::macos_arm64));
    CHECK(abi.macos_dylibs == std::vector<std::string>{"/usr/lib/libiconv.2.dylib"});
    check_macos_rejections(temporary.path, macho);
    auto rpath = macho;
    put(rpath, 64, 0x8000'001cu);
    reject_fixture(temporary.path, "rpath", rpath, NativeTarget::macos_arm64);
    check_mixed(temporary.path, synthetic_elf(), macho);
}

template <typename T>
void invalid_path(const watchdog::core::Result<T, ReleaseError>& result) {
    refused(result, ReleaseErrorKind::io);
    CHECK(result.error().source == std::errc::invalid_argument);
}

TEST_CASE("release operations reject embedded NUL bytes without touching the path prefix") {
    const TemporaryDirectory temporary;
    const auto absent = temporary.path / "absent";
    const auto malformed = [](const fs::path& path) {
        return fs::path(path.native() + '\0' + "/ignored");
    };
    const auto write_result = write_manifest(malformed(absent), ReleaseManifest{});
    CHECK_FALSE(fs::exists(absent));
    invalid_path(write_result);

    const auto present = temporary.path / "present";
    fs::create_directory(present);
    const auto path = malformed(present);
    const auto source_sha = std::string(40, 'a');
    const auto policy_sha = std::string(64, 'b');
    const auto pin = take(watchdog::core::ReleasePin::make(source_sha, policy_sha, NativeTarget::macos_arm64));
    invalid_path(read_manifest(path));
    invalid_path(sha256_file(path));
    invalid_path(inspect_binary_abi(path, pin.target()));
    invalid_path(verify_binary_abi(path, pin.target()));
    refused(policy_hash(path), ReleaseErrorKind::manifest);
    refused(build_manifest(path, pin, source_sha, std::string(40, 'c'),
                           {"fixture rustc", "fixture compiler", "fixture linker"}, std::string(64, 'd')),
            ReleaseErrorKind::manifest);
    refused(verify_release(path, pin), ReleaseErrorKind::layout);
    refused(select_release(path, pin, std::nullopt, policy_sha), ReleaseErrorKind::layout);
    invalid_path(rollback_release(path, std::nullopt, policy_sha));
    CHECK(fs::is_empty(present));
}

}  // namespace

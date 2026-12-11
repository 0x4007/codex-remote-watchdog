#pragma once

#include <doctest.h>

#include "watchdog/platform/release.hpp"

#include <concepts>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace release_fixtures {

namespace fs = std::filesystem;
using watchdog::platform::ReleaseErrorKind;
using Bytes = std::vector<std::uint8_t>;

class TemporaryDirectory {
public:
    TemporaryDirectory() {
        auto pattern = (fs::temp_directory_path() / "watchdog-release-XXXXXX").string();
        const auto* directory = ::mkdtemp(pattern.data());
        REQUIRE(directory != nullptr);
        path = directory;
    }
    ~TemporaryDirectory() {
        std::error_code error;
        fs::remove_all(path, error);
    }
    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;

    fs::path path;
};

template <typename T, typename E>
T take(watchdog::core::Result<T, E> result) {
    REQUIRE(result.has_value());
    return std::move(*result);
}

template <typename T>
void refused(const watchdog::core::Result<T, watchdog::platform::ReleaseError>& result,
             ReleaseErrorKind kind) {
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().kind == kind);
}

inline void write(const fs::path& path, std::string_view bytes) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    REQUIRE(file);
    file.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    file.close();
    REQUIRE(file);
}

inline void write(const fs::path& path, const Bytes& bytes) {
    write(path, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
}

inline std::string read(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    REQUIRE(file);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

template <std::unsigned_integral T>
void put(Bytes& bytes, std::size_t offset, T value) {
    REQUIRE(offset <= bytes.size());
    REQUIRE(sizeof(T) <= bytes.size() - offset);
    for (std::size_t i = 0; i < sizeof(T); ++i) {
        bytes[offset + i] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xffu);
    }
}

inline Bytes minimal_macho() {
    Bytes bytes(64);
    put(bytes, 0, 0xfeed'facfu);
    put(bytes, 4, 0x0100'000cu);
    put(bytes, 12, 2u);
    put(bytes, 16, 1u);
    put(bytes, 20, 32u);
    put(bytes, 32, 0x32u);
    put(bytes, 36, 32u);
    put(bytes, 40, 1u);
    put(bytes, 44, 11u << 16);
    put(bytes, 48, 27u << 16);
    put(bytes, 52, 1u);
    put(bytes, 56, 3u);
    return bytes;
}

}  // namespace release_fixtures

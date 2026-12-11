#pragma once

#include "doctest.h"
#include "watchdog/core/json.hpp"

#include <chrono>
#include <cstdlib>
#include <unistd.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>

#include <sys/stat.h>

namespace watchdog::state::tests {

class TempDir {
public:
    TempDir() {
        auto name = (std::filesystem::path(WATCHDOG_STATE_TEST_DIR) / "state-fixture-XXXXXX").string();
        if (!::mkdtemp(name.data())) {
            throw std::runtime_error("could not create fixture directory");
        }
        path_ = name;
    }

    ~TempDir() {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }

    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

private:
    std::filesystem::path path_;
};

[[nodiscard]] inline std::filesystem::path fixture_path(std::string_view name) {
    return std::filesystem::path(WATCHDOG_STATE_FIXTURES) / name;
}

[[nodiscard]] inline std::string read_file(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("could not open fixture");
    }
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

inline void write_file(const std::filesystem::path& path, std::string_view text) {
    std::ofstream file(path, std::ios::binary);
    file << text;
    file.close();
    if (!file) {
        throw std::runtime_error("could not write fixture");
    }
}

[[nodiscard]] inline core::Json parse(std::string_view text) {
    auto parsed = core::parse_json(text);
    REQUIRE(parsed.has_value());
    return std::move(parsed).value();
}

[[nodiscard]] inline struct stat metadata(const std::filesystem::path& path) {
    struct stat info {};
    REQUIRE(::stat(path.c_str(), &info) == 0);
    return info;
}

template <typename Condition>
void wait_for_fixture(Condition condition) {
    using namespace std::chrono_literals;
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    while (!condition()) {
        if (std::chrono::steady_clock::now() >= deadline) {
            throw std::runtime_error("cycle-lock fixture barrier timed out");
        }
        std::this_thread::sleep_for(2ms);
    }
}

extern std::filesystem::path executable_path;

int cycle_lock_fixture_child(const std::filesystem::path& root, std::string_view id);

}  // namespace watchdog::state::tests

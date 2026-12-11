#pragma once

#include <doctest.h>

#include "watchdog/platform/platform.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace watchdog::platform::tests {
namespace fs = std::filesystem;

class TempDir {
public:
    explicit TempDir(std::string_view prefix = "wd-p2") {
        std::string name = "/tmp/" + std::string(prefix) + "-XXXXXX";
        if (!::mkdtemp(name.data())) throw std::runtime_error("create fixture directory");
        path = std::move(name);
    }
    ~TempDir() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    fs::path path;
};

inline void write(const fs::path& path, std::string_view value, mode_t mode = 0600) {
    fs::create_directories(path.parent_path());
    std::ofstream file(path, std::ios::binary);
    file << value;
    file.close();
    if (!file || ::chmod(path.c_str(), mode) != 0) throw std::runtime_error("write fixture file");
}

inline std::string read(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("open fixture file");
    return {std::istreambuf_iterator<char>(file), {}};
}

inline core::ExecutionTarget fixture_target() {
#ifdef __APPLE__
    return core::ExecutionTarget::remote(core::HostId::mac);
#else
    return core::ExecutionTarget::remote(core::HostId::vps);
#endif
}

inline core::NativeRelease fixture_release(const fs::path& root, core::ExecutionTarget target = fixture_target()) {
    auto pin = core::ReleasePin::make(std::string(40, 'a'), std::string(64, 'b'), target.native_target());
    return {*pin, root, root / "run-controller", root / "run-helper"};
}

inline core::ProfileId id(std::string_view name) {
    return *core::ProfileId::parse(name);
}

inline core::HelperInvocation verb(core::Verb value) {
    return *core::HelperInvocation::make(value);
}

inline core::ProcessOutput process(int code, std::string_view out = {}) {
    return {code, false, {out.begin(), out.end()}, {}, false, false, 1};
}
}  // namespace watchdog::platform::tests

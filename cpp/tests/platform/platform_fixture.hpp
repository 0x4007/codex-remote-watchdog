#pragma once

#include "watchdog/platform/platform.hpp"

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <unistd.h>
#include <vector>

namespace watchdog::platform {

struct PlatformTestAccess {
    static EnforcedCapabilities capabilities(std::span<const core::VerbNeed> needs) {
        return EnforcedCapabilities(needs);
    }

    static core::Result<HelperContext, PlatformError> context(
        core::ExecutionTarget target, std::filesystem::path home, core::NativeIdentity identity,
        EnforcedCapabilities capabilities, core::HelperInvocation invocation) {
        return HelperContext::from_platform(target, std::move(home), std::move(identity),
                                             std::move(capabilities), std::move(invocation));
    }

    static WorkerGrant grant(std::filesystem::path home, core::ExecutionTarget target,
                             PlatformRole role, std::optional<core::HelperInvocation> invocation,
                             std::vector<std::filesystem::path> reads,
                             std::vector<std::filesystem::path> writes) {
        auto result = worker_grant(target, role, std::move(invocation)).value();
        result.home_ = std::move(home);
        result.read_roots_ = std::move(reads);
        result.write_roots_ = std::move(writes);
        return result;
    }
};

namespace test {

class TempDirectory {
public:
    explicit TempDirectory(const std::string& prefix) {
        const auto marker = "/tmp/" + prefix + "XXXXXX";
        std::vector<char> path(marker.begin(), marker.end());
        path.push_back('\0');
        if (mkdtemp(path.data()) == nullptr) {
            throw std::system_error(errno, std::generic_category(), "mkdtemp");
        }
        path_ = path.data();
    }
    TempDirectory(const TempDirectory&) = delete;
    TempDirectory& operator=(const TempDirectory&) = delete;
    ~TempDirectory() {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }
    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

private:
    std::filesystem::path path_;
};

inline void write(const std::filesystem::path& file, std::string_view bytes) {
    std::ofstream output(file, std::ios::binary);
    output.exceptions(std::ios::badbit | std::ios::failbit);
    output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    output.close();
}

}  // namespace test
}  // namespace watchdog::platform

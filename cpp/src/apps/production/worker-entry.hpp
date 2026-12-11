#pragma once

#include "watchdog/io/fd.hpp"
#include "watchdog/platform/entry.hpp"
#include "watchdog/platform/release.hpp"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

namespace watchdog::apps {

inline bool valid_worker_configuration() {
    if (const char* marker = std::getenv(platform::WORKER_MARKER_ENV.data())) {
        return std::string_view(marker) == "1";
    }
    return std::getenv(platform::WORKER_NONCE_ENV.data()) == nullptr;
}

inline bool ignore_broken_pipe() {
    return std::signal(SIGPIPE, SIG_IGN) != SIG_ERR;
}

inline std::optional<platform::ReleaseManifest> read_entry_manifest(const std::filesystem::path& path) {
    constexpr std::int64_t max_manifest_bytes = 1024 * 1024;
    const io::UniqueFd descriptor(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    struct stat metadata {};
    if (!descriptor || ::fstat(descriptor.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode)
        || metadata.st_size <= 0 || metadata.st_size > max_manifest_bytes) {
        return std::nullopt;
    }
    const auto size = static_cast<std::size_t>(metadata.st_size);
    std::string bytes(size + 1, '\0');
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const auto count = ::read(descriptor.get(), bytes.data() + offset, bytes.size() - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return std::nullopt;
        }
        if (count == 0) {
            break;
        }
        offset += static_cast<std::size_t>(count);
    }
    if (offset != size) {
        return std::nullopt;
    }
    const auto value = core::parse_json(std::string_view(bytes.data(), size));
    if (!value) {
        return std::nullopt;
    }
    auto manifest = platform::release_manifest_from_json(*value);
    return manifest ? std::optional{std::move(*manifest)} : std::nullopt;
}

inline bool release_matches_executable(const std::filesystem::path& executable,
                                       std::string_view program) {
    namespace fs = std::filesystem;
    const auto root = executable.parent_path();
    const auto manifest_path = root / platform::MANIFEST_FILE;
    std::error_code error;
    const auto status = fs::symlink_status(manifest_path, error);
    if (error || !fs::is_regular_file(status)) {
        return false;
    }
    const auto manifest = read_entry_manifest(manifest_path);
    const auto target = manifest ? core::parse_native_target(manifest->platform) : std::nullopt;
    if (!target || *target != platform::platform_target()) {
        return false;
    }
    const auto pin = core::ReleasePin::make(manifest->source_sha, manifest->policy_sha256, *target);
    auto home = root;
    for (int depth = 0; depth < 6; ++depth) {
        const auto parent = home.parent_path();
        if (parent.empty() || parent == home) {
            return false;
        }
        home = parent;
    }
    // The platform verifies the release resolved from the manifest. Bind that
    // release to the actual executable and role before forwarding the launch.
    return pin && executable == core::release_root(home, *pin) / program;
}

inline bool supervisor_release_matches(std::string_view program) {
#ifdef __APPLE__
    std::vector<char> executable_path(1024);
    auto size = static_cast<std::uint32_t>(executable_path.size());
    if (_NSGetExecutablePath(executable_path.data(), &size) != 0) {
        executable_path.resize(size);
        if (_NSGetExecutablePath(executable_path.data(), &size) != 0) {
            return false;
        }
    }
    const std::filesystem::path executable(executable_path.data());
#else
    const std::filesystem::path executable("/proc/self/exe");
#endif
    std::error_code error;
    const auto canonical = std::filesystem::canonical(executable, error);
    return !error && release_matches_executable(canonical, program);
}

inline int release_identity_failure() {
    std::fputs("platform=unresolved stage=release-identity\n", stderr);
    return platform::UNRESOLVED_BACKEND_EXIT_CODE;
}

}  // namespace watchdog::apps

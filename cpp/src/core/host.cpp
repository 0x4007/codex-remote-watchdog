#include "watchdog/core/host.hpp"

#include "detail.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace watchdog::core {
namespace {

using namespace std::string_view_literals;
namespace fs = std::filesystem;

constexpr std::array vps_codex{
    "/home/codex/.codex/packages/standalone/current/bin/codex"sv,
    "/usr/local/bin/codex"sv,
    "/home/codex/.local/bin/codex"sv,
};
constexpr std::array mac_codex{
    "/Users/nv/.local/bin/codex"sv,
    "/Users/nv/.codex/packages/standalone/current/bin/codex"sv,
    "/opt/homebrew/bin/codex"sv,
    "/usr/local/bin/codex"sv,
};

class NativeFileSystem final : public FileSystem {
public:
    Result<fs::file_status, std::error_code> symlink_status(const fs::path& path) const override {
        std::error_code error;
        auto value = fs::symlink_status(path, error);
        if (error) {
            return error;
        }
        if (!fs::exists(value)) {
            return std::make_error_code(std::errc::no_such_file_or_directory);
        }
        return value;
    }

    Result<fs::path, std::error_code> canonical(const fs::path& path) const override {
        std::error_code error;
        auto value = fs::canonical(path, error);
        if (error) {
            return error;
        }
        return value;
    }

    Result<fs::file_status, std::error_code> status(const fs::path& path) const override {
        std::error_code error;
        auto value = fs::status(path, error);
        if (error) {
            return error;
        }
        if (!fs::exists(value)) {
            return std::make_error_code(std::errc::no_such_file_or_directory);
        }
        return value;
    }
};

Result<void, HostError> reject_symlink_ancestry(const FileSystem& filesystem, const fs::path& home,
                                                const fs::path& target) {
    const auto relative = target.lexically_relative(home);
    if (relative.empty() || relative.is_absolute()) {
        return HostError{HostErrorKind::path_escape};
    }
    auto current = home;
    for (const auto& component : relative) {
        if (component.empty() || component == "." || component == "..") {
            return HostError{HostErrorKind::path_escape};
        }
        current /= component;
        const auto status = filesystem.symlink_status(current);
        if (!status) {
            return HostError{HostErrorKind::io, current, status.error()};
        }
        if (fs::is_symlink(*status)) {
            return HostError{HostErrorKind::symlink, current};
        }
    }
    return {};
}

}  // namespace

const std::array<HostConfig, 2> HOSTS{{
    {
        HostId::vps,
        "codex@ssh.vps.pavlovcik.com",
        "/home/codex",
        "/home/codex/repos/ubiquity/ai.ubq.fi",
        "/home/codex/.local/lib/codex-remote-watchdog/host-helper.ts",
        "/usr/local/bin/deno",
        vps_codex,
        "/home/codex/.codex/app-server-control/app-server-control.sock",
    },
    {
        HostId::mac,
        "nv@m1.local",
        "/Users/nv",
        "/Users/nv/repos/ubiquity/ai.ubq.fi",
        "/Users/nv/.local/lib/codex-remote-watchdog/host-helper.ts",
        "/Users/nv/.deno/bin/deno",
        mac_codex,
        "/Users/nv/.codex/app-server-control/app-server-control.sock",
    },
}};

std::string_view as_str(HostId host) noexcept {
    switch (host) {
    case HostId::vps: return "vps";
    case HostId::mac: return "mac";
    }
    return {};
}

std::string_view as_str(NativeTarget target) noexcept {
    switch (target) {
    case NativeTarget::linux_arm64: return "linux-arm64";
    case NativeTarget::macos_arm64: return "macos-arm64";
    }
    return {};
}

std::optional<HostId> parse_host_id(std::string_view value) noexcept {
    for (const auto host : HOST_ORDER) {
        if (as_str(host) == value) {
            return host;
        }
    }
    return std::nullopt;
}

std::optional<NativeTarget> parse_native_target(std::string_view value) noexcept {
    if (value == "linux-arm64") {
        return NativeTarget::linux_arm64;
    }
    if (value == "macos-arm64") {
        return NativeTarget::macos_arm64;
    }
    return std::nullopt;
}

NativeTarget native_target(HostId host) {
    switch (host) {
    case HostId::vps: return NativeTarget::linux_arm64;
    case HostId::mac: return NativeTarget::macos_arm64;
    }
    throw std::invalid_argument("unknown monitored host");
}

const HostConfig& host_config(HostId id) {
    switch (id) {
    case HostId::vps: return HOSTS[0];
    case HostId::mac: return HOSTS[1];
    }
    throw std::invalid_argument("unknown monitored host");
}

std::string_view ExecutionTarget::home() const {
    return host_ ? host_config(*host_).home : LOCAL_PI_HOME;
}

NativeTarget ExecutionTarget::native_target() const {
    return host_ ? core::native_target(*host_) : NativeTarget::linux_arm64;
}

std::string_view as_str(ExecutionTarget target) noexcept {
    const auto host = target.remote_host();
    return host ? as_str(*host) : "pi";
}

std::string_view error_message(HostErrorKind kind) noexcept {
    switch (kind) {
    case HostErrorKind::invalid_release_sha: return "release Git SHA must be a full lowercase 40-character SHA";
    case HostErrorKind::invalid_policy_hash: return "policy hash must be a full lowercase 64-character SHA-256";
    case HostErrorKind::path_escape: return "release path escapes the fixed home";
    case HostErrorKind::symlink: return "release path component is a symlink";
    case HostErrorKind::not_directory: return "release path is not a directory";
    case HostErrorKind::not_file: return "release entry is not a regular file";
    case HostErrorKind::io: return "release I/O failed";
    }
    return {};
}

Result<ReleasePin, HostError> ReleasePin::make(std::string_view git_sha, std::string_view policy_sha256,
                                               NativeTarget target) {
    if (!detail::is_lower_hex(git_sha, 40)) {
        return HostError{HostErrorKind::invalid_release_sha};
    }
    if (!detail::is_lower_hex(policy_sha256, 64)) {
        return HostError{HostErrorKind::invalid_policy_hash};
    }
    if (as_str(target).empty()) {
        throw std::invalid_argument("unknown native target");
    }
    return ReleasePin{git_sha, policy_sha256, target};
}

fs::path release_root(const fs::path& home, const ReleasePin& pin) {
    return home / RELEASES_DIR / pin.git_sha() / as_str(pin.target());
}

Result<NativeRelease, HostError> resolve_native_release(const fs::path& home, const ReleasePin& pin,
                                                        const FileSystem& filesystem) {
    const auto root = release_root(home, pin);
    const auto controller = root / CONTROLLER_PROGRAM;
    const auto helper = root / HELPER_PROGRAM;
    for (const auto* path : {&root, &controller, &helper}) {
        const auto checked = reject_symlink_ancestry(filesystem, home, *path);
        if (!checked) {
            return checked.error();
        }
    }

    const auto canonical_home = filesystem.canonical(home);
    if (!canonical_home) {
        return HostError{HostErrorKind::io, home, canonical_home.error()};
    }
    for (const auto* path : {&root, &controller, &helper}) {
        const auto canonical = filesystem.canonical(*path);
        if (!canonical) {
            return HostError{HostErrorKind::io, *path, canonical.error()};
        }
        const auto prefix = std::mismatch(canonical_home->begin(), canonical_home->end(),
                                          canonical->begin(), canonical->end());
        if (prefix.first != canonical_home->end()) {
            return HostError{HostErrorKind::path_escape};
        }
        const auto status = filesystem.status(*canonical);
        if (!status) {
            return HostError{HostErrorKind::io, *path, status.error()};
        }
        if (path == &root) {
            if (!fs::is_directory(*status)) {
                return HostError{HostErrorKind::not_directory, *path};
            }
        } else if (!fs::is_regular_file(*status)) {
            return HostError{HostErrorKind::not_file, *path};
        }
    }
    return NativeRelease{pin, root, controller, helper};
}

Result<NativeRelease, HostError> resolve_native_release(const fs::path& home, const ReleasePin& pin) {
    return resolve_native_release(home, pin, NativeFileSystem{});
}

fs::path profile_config_home(const fs::path& home, const ProfileId& id) {
    return home / (id.value() == "primary" ? ".codex" : ".codex-" + id.value());
}

fs::path profile_path(const fs::path& home, const ProfileId& id) {
    return profile_config_home(home, id) / "auth.json";
}

fs::path profile_socket(const fs::path& home, const ProfileId& id) {
    return profile_config_home(home, id) / "app-server-control" / "app-server-control.sock";
}

fs::path state_root(const fs::path& home) {
    return home / ".local/state/codex-remote-watchdog";
}

std::uint64_t due_ms(HostId host) noexcept {
    switch (host) {
    case HostId::vps: return DUE_SECONDS_VPS * 1'000;
    case HostId::mac: return DUE_SECONDS_MAC * 1'000;
    }
    return 0;
}

}  // namespace watchdog::core

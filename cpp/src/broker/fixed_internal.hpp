#pragma once

#include "watchdog/platform/fixed.hpp"
#include <sys/types.h>

namespace watchdog::platform::fixed_detail {

namespace fs = std::filesystem;
using namespace std::chrono_literals;
using Error = core::RuntimeError;
template <class T> using Result = core::Result<T, Error>;
using Operation = core::FixedOperation;
using Spec = core::ProcessSpec;
using Output = core::ProcessOutput;
using Env = std::map<std::string, std::string>;

inline constexpr std::size_t output_limit = 1024 * 1024;
#ifdef __APPLE__
inline constexpr std::string_view lsof = "/usr/sbin/lsof";
#else
inline constexpr std::string_view lsof = "/usr/bin/lsof";
#endif

#ifndef NDEBUG
using Phase = FixedFixturePhase;
[[nodiscard]] bool supported_fixture_operation(const Operation& op);
#else
enum class Phase { main, daemon_bootstrap, daemon_retry, gateway_bootout, gateway_bootstrap,
                   gateway_verify, publish_socket_recheck };
#endif

struct Executor {
    const WorkerGrant& grant;
    const core::NativeRelease& release;
#ifndef NDEBUG
    FixedFixtureHandle* fixture = nullptr;
#endif

    [[nodiscard]] Result<fs::path> resolve_codex() const;
    [[nodiscard]] Result<Spec> fixed_spec(const Operation& op) const;
    [[nodiscard]] Result<Output> run(const Spec& spec) const;
    [[nodiscard]] Result<Output> run_phase(const Operation& op, Phase phase, const Spec& spec) const;
    [[nodiscard]] Result<Output> execute(const Operation& op) const;
    [[nodiscard]] Result<Output> launch_daemon(const core::fixed::DaemonLauncher& op) const;
    [[nodiscard]] Result<Output> reload_gateway() const;
    [[nodiscard]] Result<Output> repair_gateway(const core::fixed::ExternalOnlyGatewayPoolRepair& op,
                                                const fs::path& root) const;
    [[nodiscard]] Result<std::uint32_t> current_daemon_pid() const;
    [[nodiscard]] Result<Output> bound_socket(const core::fixed::BoundSocketRead& op) const;
    [[nodiscard]] Result<Output> publish_socket(const core::fixed::PublishBoundSocket& op) const;
    [[nodiscard]] Result<Output> clear_stale() const;
};

[[nodiscard]] Result<Spec> socket_read_spec(std::uint32_t pid);
[[nodiscard]] Result<fs::path> gateway_release(const fs::path& root);

// Snapshot of the published link itself, never of the object it points at.
struct LinkSnapshot {
    fs::path target;
    dev_t dev;
    ino_t ino;
    std::int64_t mtime_sec;
    long mtime_nsec;
    bool operator==(const LinkSnapshot&) const = default;
};
[[nodiscard]] Result<std::optional<LinkSnapshot>> destination_snapshot(const fs::path& path);
[[nodiscard]] Result<bool> replace_link_if_unchanged(
    const fs::path& destination, const std::optional<LinkSnapshot>& before, const fs::path& target);
[[nodiscard]] Result<bool> clear_link_if_unchanged(
    const fs::path& destination, const std::optional<LinkSnapshot>& before);

}  // namespace watchdog::platform::fixed_detail

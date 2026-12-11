#pragma once

#include "watchdog/platform/client.hpp"
#include "watchdog/platform/fixed.hpp"
#include "watchdog/platform/transport.hpp"

namespace watchdog::platform {

inline constexpr std::size_t MAX_BROKER_REQUESTS = 128;
inline constexpr std::size_t MAX_BROKER_OUTPUT_BYTES = 1024 * 1024;
inline constexpr std::string_view BROKER_FAILURE_PREFIX = "watchdog-broker-diagnostic ";

class Supervisor {
public:
    [[nodiscard]] static core::Result<Supervisor, core::RuntimeError> production(
        WorkerGrant grant, core::NativeRelease release);

    void with_bootstrap_nonce(std::string nonce);
    [[nodiscard]] core::Result<void, core::RuntimeError> serve(FdChannel channel);
#ifndef NDEBUG
    [[nodiscard]] static Supervisor fixture(
        WorkerGrant grant, core::NativeRelease release, std::unique_ptr<TransportPort> transport);
    [[nodiscard]] static core::Result<std::pair<Supervisor, FixedFixtureHandle>, core::RuntimeError>
    fixture_with_fixed_effects(
        WorkerGrant grant, core::NativeRelease release, std::unique_ptr<TransportPort> transport,
        std::vector<FixedFixtureStep> steps);
#endif

private:
    Supervisor(WorkerGrant grant, core::NativeRelease release, std::unique_ptr<TransportPort> transport);

    struct DispatchReply {
        wire::Response response;
        io::UniqueFd descriptor{};
    };

    [[nodiscard]] core::Result<DispatchReply, core::RuntimeError> dispatch(wire::Request request);
    [[nodiscard]] core::Result<DispatchReply, core::RuntimeError> dispatch_network(wire::Request request);
    [[nodiscard]] core::Result<core::ProcessOutput, core::RuntimeError> run_helper(wire::RunHelper request) const;

    WorkerGrant grant_;
    core::NativeRelease release_;
    std::unique_ptr<TransportPort> transport_;
    std::optional<std::string> bootstrap_nonce_;
#ifndef NDEBUG
    std::optional<FixedFixtureHandle> fixture_fixed_;
    std::optional<std::string> fixture_gateway_admin_token_;
#endif
};

}  // namespace watchdog::platform

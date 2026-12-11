#pragma once

#include "watchdog/platform/wire.hpp"

namespace watchdog::platform {

using WorkerBootstrap = wire::BootstrapReply;
using AccessEnvelopeEncoder = core::Result<core::Json, core::RuntimeError> (*)(
    const credentials::AccessEnvelope& envelope);

class BrokerRuntime final : public core::RuntimePort {
public:
    explicit BrokerRuntime(FdChannel channel, AccessEnvelopeEncoder encode_access_envelope = nullptr);

    [[nodiscard]] core::Result<WorkerBootstrap, core::RuntimeError> bootstrap(std::string nonce);
    [[nodiscard]] core::Result<core::HelperRun, core::RuntimeError> run_helper(
        core::ExecutionTarget target, const core::HelperRequest& request,
        std::chrono::milliseconds deadline) override;
    [[nodiscard]] core::Result<core::HttpReply, core::RuntimeError> network(
        const core::NetworkRequest& request) override;
    [[nodiscard]] core::Result<std::unique_ptr<core::RpcPort>, core::RuntimeError> rpc(
        const core::ProfileId& profile) override;
    [[nodiscard]] core::Result<bool, core::RuntimeError> socket_state(const core::ProfileId& profile) override;
    [[nodiscard]] core::Result<core::ProcessOutput, core::RuntimeError> fixed_operation(
        const core::FixedOperation& operation) override;
#ifndef NDEBUG
    [[nodiscard]] core::Result<void, core::RuntimeError> send_gateway_auth_status_without_receive();
#endif

private:
    [[nodiscard]] core::Result<void, core::RuntimeError> send(
        const wire::Envelope& envelope, std::chrono::milliseconds timeout);
    [[nodiscard]] core::Result<Received<wire::Reply>, core::RuntimeError> call(
        wire::Request request, std::chrono::milliseconds deadline);

    FdChannel channel_;
    AccessEnvelopeEncoder encode_access_envelope_;
    std::uint64_t next_id_ = 1;
};

}  // namespace watchdog::platform

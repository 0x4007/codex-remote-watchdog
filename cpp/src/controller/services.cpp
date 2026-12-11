#include "watchdog/controller/controller.hpp"

namespace watchdog::controller {
namespace {

// The frozen notification ledger and engine use RuntimePort. Project that
// interface onto the five operations implemented by a controller-role broker.
class ServiceRuntime final : public core::RuntimePort {
public:
    explicit ServiceRuntime(ControllerServices& services) : services_(services) {}

    core::Result<core::HelperRun, core::RuntimeError> run_helper(
        core::ExecutionTarget target, const core::HelperRequest& request,
        std::chrono::milliseconds deadline) override {
        return services_.helper(target, request, deadline);
    }

    core::Result<core::HttpReply, core::RuntimeError> network(const core::NetworkRequest& request) override {
        if (std::holds_alternative<core::network::LatestStableRelease>(request)) {
            return services_.latest_stable_release();
        }
        if (const auto* decision = std::get_if<core::network::SystemOne>(&request)) {
            return services_.repair_decision(decision->typed_request);
        }
        if (const auto* notify = std::get_if<core::network::Notify>(&request)) {
            return services_.notify(notify->request);
        }
        return core::RuntimeError::denied;
    }

    core::Result<core::ProcessOutput, core::RuntimeError> fixed_operation(
        const core::FixedOperation& operation) override {
        const auto* read = std::get_if<core::fixed::VersionRead>(&operation);
        if (read && read->kind == core::VersionReadKind::cli) return services_.local_cli_version();
        return core::RuntimeError::denied;
    }

    core::Result<std::unique_ptr<core::RpcPort>, core::RuntimeError> rpc(const core::ProfileId&) override {
        return core::RuntimeError::denied;
    }

private:
    ControllerServices& services_;
};

}  // namespace

core::Result<CycleSummary, ControllerError> run_cycle(const state::StateStorePort& store,
                                                     ControllerServices& services, const core::Clock& clock) {
    ServiceRuntime runtime(services);
    return run_cycle(store, runtime, clock);
}

}  // namespace watchdog::controller

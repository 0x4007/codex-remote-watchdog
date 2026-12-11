#include "dispatch_detail.hpp"

#include <algorithm>
#include <array>

namespace watchdog::platform::dispatch_detail {
namespace {

using core::DaemonLauncherAction;
using core::FixedOperation;
using core::GatewayReadKind;
using core::RuntimeError;
using namespace core::fixed;

template <class... Visitors>
struct Overload : Visitors... { using Visitors::operator()...; };
template <class... Visitors>
Overload(Visitors...) -> Overload<Visitors...>;

constexpr std::array gateway_read_kinds{
    std::pair(GatewayReadKind::models, std::string_view("models")),
    std::pair(GatewayReadKind::auth_status, std::string_view("auth-status")),
    std::pair(GatewayReadKind::health, std::string_view("health")),
    std::pair(GatewayReadKind::admin_identity, std::string_view("admin-identity")),
    std::pair(GatewayReadKind::admin_capacity, std::string_view("admin-capacity")),
    std::pair(GatewayReadKind::upstream_health, std::string_view("upstream-health")),
};

constexpr std::array launcher_actions{
    std::pair(DaemonLauncherAction::start, std::string_view("start")),
    std::pair(DaemonLauncherAction::stop, std::string_view("stop")),
    std::pair(DaemonLauncherAction::restart, std::string_view("restart")),
    std::pair(DaemonLauncherAction::kickstart, std::string_view("kickstart")),
};

constexpr std::array runtime_errors{
    std::pair(RuntimeError::unresolved, std::string_view("unresolved")),
    std::pair(RuntimeError::deadline, std::string_view("deadline")),
    std::pair(RuntimeError::denied, std::string_view("denied")),
    std::pair(RuntimeError::missing_api_key, std::string_view("missing-api-key")),
    std::pair(RuntimeError::invalid_request, std::string_view("invalid-request")),
    std::pair(RuntimeError::transport, std::string_view("transport")),
    std::pair(RuntimeError::protocol, std::string_view("protocol")),
    std::pair(RuntimeError::truncated, std::string_view("truncated")),
    std::pair(RuntimeError::io, std::string_view("io")),
};

template <class T, std::size_t N>
std::string_view name_of(const std::array<std::pair<T, std::string_view>, N>& table, T value) {
    const auto entry = std::ranges::find(table, value, &std::pair<T, std::string_view>::first);
    return entry != table.end() ? entry->second : std::string_view{};
}

template <class T, std::size_t N>
std::optional<T> parse_name(const std::array<std::pair<T, std::string_view>, N>& table,
                             std::string_view name) {
    const auto entry = std::ranges::find(table, name, &std::pair<T, std::string_view>::second);
    return entry != table.end() ? std::optional(entry->first) : std::nullopt;
}

}  // namespace

std::string_view error_code(RuntimeError error) noexcept {
    return name_of(runtime_errors, error);
}

RuntimeError error_from_code(std::string_view code) noexcept {
    return parse_name(runtime_errors, code).value_or(RuntimeError::io);
}

std::string_view gateway_read_name(GatewayReadKind kind) noexcept {
    return name_of(gateway_read_kinds, kind);
}

std::optional<GatewayReadKind> parse_gateway_read(std::string_view name) noexcept {
    return parse_name(gateway_read_kinds, name);
}

wire::Request wire_operation(const FixedOperation& operation) {
    return std::visit(Overload{
        [](const VersionRead& value) -> wire::Request {
            return wire::FixedVersion{value.kind == core::VersionReadKind::managed_package};
        },
        [](const NativeOwnerDaemonStart& value) -> wire::Request {
            return wire::FixedNativeOwner{true, value.profile.value()};
        },
        [](const NativeOwnerDaemonStop& value) -> wire::Request {
            return wire::FixedNativeOwner{false, value.profile.value()};
        },
        [](const NativeRemoteEnable& value) -> wire::Request {
            return wire::FixedNativeRemote{"enable", value.profile.value()};
        },
        [](const NativeRemoteRecover& value) -> wire::Request {
            return wire::FixedNativeRemote{"recover", value.profile.value()};
        },
        [](const NativeRemoteStop& value) -> wire::Request {
            return wire::FixedNativeRemote{"stop", value.profile.value()};
        },
        [](CodexUpdate) -> wire::Request { return wire::FixedCodexUpdate{}; },
        [](const DaemonLauncher& value) -> wire::Request {
            return wire::FixedDaemonLauncher{std::string(name_of(launcher_actions, value.action))};
        },
        [](GatewayListenerRead) -> wire::Request { return wire::FixedGatewayListenerRead{}; },
        [](GatewayJobRead) -> wire::Request { return wire::FixedGatewayJobRead{}; },
        [](GatewayUnitRead) -> wire::Request { return wire::FixedGatewayUnitRead{}; },
        [](GatewayEnsureStart) -> wire::Request { return wire::FixedGatewayEnsureStart{}; },
        [](GatewayRestart) -> wire::Request { return wire::FixedGatewayRestart{}; },
        [](BoundSocketRead value) -> wire::Request { return wire::FixedBoundSocketRead{value.daemon_pid}; },
        [](const PublishBoundSocket& value) -> wire::Request {
            const auto& socket = value.socket.as_path().native();
            return wire::FixedPublishBoundSocket{value.daemon_pid, socket};
        },
        [](ClearStalePrimarySocket) -> wire::Request { return wire::FixedClearStalePrimarySocket{}; },
        [](MacGatewayDefinitionReload) -> wire::Request { return wire::FixedMacGatewayDefinitionReload{}; },
        [](const ExternalOnlyGatewayPoolRepair& value) -> wire::Request {
            return wire::FixedExternalOnlyGatewayPoolRepair{value.profile.value(), value.timeout_ms};
        },
    }, operation);
}

core::Result<FixedOperation, RuntimeError> parse_fixed(const wire::Request& request) {
    using Result = core::Result<FixedOperation, RuntimeError>;
    return std::visit(Overload{
        [](wire::FixedVersion value) -> Result { return FixedOperation(VersionRead{
            value.managed ? core::VersionReadKind::managed_package : core::VersionReadKind::cli}); },
        [](const wire::FixedNativeOwner& value) -> Result {
            const auto profile = core::ProfileId::parse(value.profile);
            if (!profile) {
                return RuntimeError::invalid_request;
            }
            return value.start ? FixedOperation(NativeOwnerDaemonStart{*profile})
                               : FixedOperation(NativeOwnerDaemonStop{*profile});
        },
        [](const wire::FixedNativeRemote& value) -> Result {
            const auto profile = core::ProfileId::parse(value.profile);
            if (!profile) {
                return RuntimeError::invalid_request;
            }
            if (value.mode == "enable") {
                return FixedOperation(NativeRemoteEnable{*profile});
            }
            if (value.mode == "recover") {
                return FixedOperation(NativeRemoteRecover{*profile});
            }
            if (value.mode == "stop") {
                return FixedOperation(NativeRemoteStop{*profile});
            }
            return RuntimeError::invalid_request;
        },
        [](wire::FixedCodexUpdate) -> Result { return FixedOperation(CodexUpdate{}); },
        [](const wire::FixedDaemonLauncher& value) -> Result {
            const auto action = parse_name(launcher_actions, value.action);
            if (!action) {
                return RuntimeError::invalid_request;
            }
            return FixedOperation(DaemonLauncher{*action});
        },
        [](wire::FixedGatewayListenerRead) -> Result { return FixedOperation(GatewayListenerRead{}); },
        [](wire::FixedGatewayJobRead) -> Result { return FixedOperation(GatewayJobRead{}); },
        [](wire::FixedGatewayUnitRead) -> Result { return FixedOperation(GatewayUnitRead{}); },
        [](wire::FixedGatewayEnsureStart) -> Result { return FixedOperation(GatewayEnsureStart{}); },
        [](wire::FixedGatewayRestart) -> Result { return FixedOperation(GatewayRestart{}); },
        [](wire::FixedBoundSocketRead value) -> Result {
            return FixedOperation(BoundSocketRead{value.daemon_pid});
        },
        [](const wire::FixedPublishBoundSocket& value) -> Result {
            auto socket = core::VerifiedSocketPath::make(value.socket);
            if (!socket) {
                return socket.error();
            }
            return FixedOperation(PublishBoundSocket{value.daemon_pid, std::move(*socket)});
        },
        [](wire::FixedClearStalePrimarySocket) -> Result { return FixedOperation(ClearStalePrimarySocket{}); },
        [](wire::FixedMacGatewayDefinitionReload) -> Result { return FixedOperation(MacGatewayDefinitionReload{}); },
        [](const wire::FixedExternalOnlyGatewayPoolRepair& value) -> Result {
            const auto profile = core::ProfileId::parse(value.profile);
            if (!profile) {
                return RuntimeError::invalid_request;
            }
            return FixedOperation(ExternalOnlyGatewayPoolRepair{*profile, value.timeout_ms});
        },
        [](const auto&) -> Result { return RuntimeError::invalid_request; }
    }, request);
}

}  // namespace watchdog::platform::dispatch_detail

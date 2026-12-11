#include "watchdog/platform/client.hpp"

#include "dispatch_detail.hpp"
#include "watchdog/io/rpc.hpp"
#include "watchdog/platform/fixed.hpp"

#include <algorithm>
#include <limits>

namespace watchdog::platform {
namespace {

using core::Result;
using core::RuntimeError;
using namespace std::chrono_literals;

template <class... Visitors>
struct Overload : Visitors... { using Visitors::operator()...; };
template <class... Visitors>
Overload(Visitors...) -> Overload<Visitors...>;

RuntimeError map_ipc_error(const IpcError& error) {
    switch (error.kind) {
    case IpcErrorKind::frame_too_large: return RuntimeError::truncated;
    case IpcErrorKind::json:
    case IpcErrorKind::descriptor_contract: return RuntimeError::protocol;
    case IpcErrorKind::timeout: return RuntimeError::deadline;
    case IpcErrorKind::io:
        if (error.source == std::errc::timed_out
            || error.source == std::errc::operation_would_block
            || error.source == std::errc::resource_unavailable_try_again) {
            return RuntimeError::deadline;
        }
        return RuntimeError::io;
    }
    return RuntimeError::io;
}

RuntimeError map_rpc_error(core::RpcErrorKind error) {
    using enum core::RpcErrorKind;
    switch (error) {
    case connect_timeout:
    case handshake_timeout:
    case read_timeout:
    case write_timeout: return RuntimeError::deadline;
    case message_too_large: return RuntimeError::truncated;
    case framing:
    case json:
    case upgrade_status: return RuntimeError::protocol;
    case closed:
    case eof:
    case response:
    case io:
    case websocket: return RuntimeError::transport;
    }
    return RuntimeError::transport;
}

template <class T>
Result<T, RuntimeError> response_as(wire::Reply reply) {
    if (auto* value = std::get_if<T>(&reply.response)) {
        return std::move(*value);
    }
    if (const auto* error = std::get_if<wire::Error>(&reply.response)) {
        return dispatch_detail::error_from_code(error->code);
    }
    return RuntimeError::protocol;
}

Result<wire::Request, RuntimeError> wire_network(
    const core::NetworkRequest& request, AccessEnvelopeEncoder encode_envelope) {
    using Result = core::Result<wire::Request, RuntimeError>;
    using namespace core::network;
    return std::visit(Overload{
        [](const Usage& usage) -> Result {
            return wire::Request(wire::NetworkUsage{usage.profile.value(), usage.access_token, usage.expected_sha256});
        },
        [encode_envelope](const UsageCandidate& usage) -> Result {
            if (!encode_envelope) {
                return RuntimeError::unresolved;
            }
            auto envelope = encode_envelope(usage.envelope());
            if (!envelope) {
                return envelope.error();
            }
            return wire::Request(wire::NetworkUsageCandidate{usage.profile().value(), std::move(*envelope)});
        },
        [](LatestStableRelease) -> Result { return wire::Request(wire::NetworkRelease{}); },
        [](const SystemOne& decision) -> Result {
            const auto& facts = decision.typed_request.facts;
            return wire::Request(wire::NetworkSystemOne{wire::Facts{
                std::string(core::as_str(facts.host)), facts.reason, facts.relay_status,
                facts.daemon_credential_stale, facts.app_server_version, facts.codex_version,
                facts.daemon_log_tail, facts.pool_state, facts.recovery_attempts}});
        },
        [](const Notify& notify) -> Result { return wire::Request(wire::NetworkNotify{notify.request}); },
        [](const GatewayRead& gateway) -> Result {
            return wire::Request(wire::NetworkGatewayRead{
                std::string(dispatch_detail::gateway_read_name(gateway.kind))});
        },
    }, request);
}

}  // namespace

BrokerRuntime::BrokerRuntime(FdChannel channel, AccessEnvelopeEncoder encode_access_envelope)
    : channel_(std::move(channel)), encode_access_envelope_(encode_access_envelope) {}

Result<void, RuntimeError> BrokerRuntime::send(const wire::Envelope& envelope,
                                                std::chrono::milliseconds timeout) {
    if (!channel_.set_deadline(timeout)) {
        return RuntimeError::io;
    }
    auto bytes = wire::encode(envelope, channel_.send_limit());
    if (!bytes) {
        return map_ipc_error(bytes.error());
    }
    const auto sent = channel_.send_encoded(*bytes);
    if (!sent) {
        return map_ipc_error(sent.error());
    }
    return {};
}

Result<Received<wire::Reply>, RuntimeError> BrokerRuntime::call(
    wire::Request request, std::chrono::milliseconds deadline) {
    if (next_id_ == std::numeric_limits<std::uint64_t>::max()) {
        return RuntimeError::protocol;
    }
    const auto id = next_id_++;
    constexpr auto grace = std::chrono::duration_cast<std::chrono::milliseconds>(dispatch_detail::IPC_GRACE);
    const auto timeout = std::clamp(deadline, 0ms, std::chrono::milliseconds::max() - grace) + grace;
    const auto sent = send({id, std::move(request)}, timeout);
    if (!sent) {
        return sent.error();
    }
    auto received = channel_.recv_encoded();
    if (!received) {
        return map_ipc_error(received.error());
    }
    auto decoded = wire::decode_reply(received->value);
    if (!decoded) {
        return map_ipc_error(decoded.error());
    }
    if (decoded->id != id) {
        return RuntimeError::protocol;
    }
    return Received<wire::Reply>{std::move(*decoded), std::move(received->descriptor)};
}

Result<WorkerBootstrap, RuntimeError> BrokerRuntime::bootstrap(std::string nonce) {
    auto received = call(wire::Bootstrap{std::move(nonce)}, 10s);
    if (!received) {
        return received.error();
    }
    return response_as<WorkerBootstrap>(std::move(received->value));
}

Result<core::HelperRun, RuntimeError> BrokerRuntime::run_helper(
    core::ExecutionTarget target, const core::HelperRequest& request, std::chrono::milliseconds deadline) {
    auto received = call(wire::RunHelper{
        target, request.invocation().remote_args(), request.stdin_bytes(),
        static_cast<std::uint64_t>(std::max(deadline, 0ms).count())}, deadline);
    if (!received) {
        return received.error();
    }
    auto response = response_as<wire::Process>(std::move(received->value));
    if (!response) {
        return response.error();
    }
    return core::HelperRun::from_process(std::move(response->output));
}

Result<core::HttpReply, RuntimeError> BrokerRuntime::network(const core::NetworkRequest& request) {
    const auto limit = core::max_reply_body_bytes(request);
    auto wire_request = wire_network(request, encode_access_envelope_);
    if (!wire_request) {
        return wire_request.error();
    }
    auto received = call(std::move(*wire_request), core::NETWORK_DEADLINE);
    if (!received) {
        return received.error();
    }
    auto response = response_as<wire::Http>(std::move(received->value));
    if (!response) {
        return response.error();
    }
    return std::move(*response).into_reply(limit);
}

Result<std::unique_ptr<core::RpcPort>, RuntimeError> BrokerRuntime::rpc(const core::ProfileId& profile) {
    auto received = call(wire::Rpc{profile.value()}, 20s);
    if (!received) {
        return received.error();
    }
    const auto response = response_as<wire::RpcReply>(std::move(received->value));
    if (!response) {
        return response.error();
    }
    if (!received->descriptor || response->role != "rpc") {
        return RuntimeError::protocol;
    }
    auto session = io::RpcSession::from_stream(std::move(received->descriptor));
    if (!session) {
        return map_rpc_error(session.error().kind);
    }
    return std::unique_ptr<core::RpcPort>(std::make_unique<io::RpcSession>(std::move(*session)));
}

Result<bool, RuntimeError> BrokerRuntime::socket_state(const core::ProfileId& profile) {
    auto received = call(wire::SocketState{profile.value()}, core::NETWORK_DEADLINE);
    if (!received) {
        return received.error();
    }
    if (received->descriptor) {
        return RuntimeError::protocol;
    }
    const auto response = response_as<wire::SocketStateReply>(std::move(received->value));
    if (!response) {
        return response.error();
    }
    return response->present;
}

Result<core::ProcessOutput, RuntimeError> BrokerRuntime::fixed_operation(const core::FixedOperation& operation) {
    auto received = call(dispatch_detail::wire_operation(operation), fixed_timeout(operation));
    if (!received) {
        return received.error();
    }
    auto response = response_as<wire::Process>(std::move(received->value));
    if (!response) {
        return response.error();
    }
    return std::move(response->output);
}

#ifndef NDEBUG
Result<void, RuntimeError> BrokerRuntime::send_gateway_auth_status_without_receive() {
    if (next_id_ == std::numeric_limits<std::uint64_t>::max()) {
        return RuntimeError::protocol;
    }
    return send({next_id_++, wire::NetworkGatewayRead{"auth-status"}}, core::NETWORK_DEADLINE);
}
#endif

}  // namespace watchdog::platform

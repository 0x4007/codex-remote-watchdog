#include "watchdog/platform/broker.hpp"

#include "dispatch_detail.hpp"
#include "watchdog/io/process.hpp"
#include "watchdog/io/ssh.hpp"
#include "watchdog/platform/home.hpp"

#include <cstdio>
#include <iterator>

namespace watchdog::platform {
namespace {

using core::RuntimeError;
using core::Result;
using namespace std::chrono_literals;
constexpr std::uint64_t MAX_HELPER_EFFECT_MS = 240'000;
constexpr std::size_t MAX_USAGE_TOKEN_BYTES = 16 * 1024;

void emit_broker_failure(std::string_view phase, std::string_view cause, RuntimeError error) {
    const auto code = error == RuntimeError::invalid_request
        ? "invalid_request" : dispatch_detail::error_code(error);
    const auto line = std::string(BROKER_FAILURE_PREFIX) + core::serialize_json(core::JsonObject{
        {"cause", cause}, {"error", code}, {"phase", phase}, {"schema", 1}}) + '\n';
    static_cast<void>(std::fputs(line.c_str(), stderr));
}

Result<void, IpcError> send_reply(const FdChannel& channel, const wire::Reply& reply,
                                 std::optional<int> descriptor = std::nullopt) {
    const auto bytes = wire::encode(reply, channel.send_limit());
    if (!bytes) {
        return bytes.error();
    }
    return channel.send_encoded(*bytes, descriptor);
}

std::optional<EndpointKind> request_endpoint(const wire::Request& request) {
    if (std::holds_alternative<wire::NetworkUsage>(request)
        || std::holds_alternative<wire::NetworkUsageCandidate>(request)) {
        return EndpointKind::usage;
    }
    if (std::holds_alternative<wire::NetworkRelease>(request)) {
        return EndpointKind::latest_stable_release;
    }
    if (std::holds_alternative<wire::NetworkSystemOne>(request)) {
        return EndpointKind::gateway_decision;
    }
    if (std::holds_alternative<wire::NetworkNotify>(request)) {
        return EndpointKind::notify;
    }
    if (std::holds_alternative<wire::NetworkGatewayRead>(request)) {
        return EndpointKind::gateway_read;
    }
    return std::nullopt;
}

bool token_in_budget(std::string_view token) {
    return !token.empty() && token.size() <= MAX_USAGE_TOKEN_BYTES;
}

}  // namespace

Supervisor::Supervisor(WorkerGrant grant, core::NativeRelease release, std::unique_ptr<TransportPort> transport)
    : grant_(std::move(grant)), release_(std::move(release)), transport_(std::move(transport)) {}

#ifndef NDEBUG
Supervisor Supervisor::fixture(WorkerGrant grant, core::NativeRelease release,
                               std::unique_ptr<TransportPort> transport) {
    Supervisor supervisor(std::move(grant), std::move(release), std::move(transport));
    supervisor.bootstrap_nonce_ = "fixture";
    supervisor.fixture_gateway_admin_token_ = "fixture-admin";
    return supervisor;
}

Result<std::pair<Supervisor, FixedFixtureHandle>, RuntimeError> Supervisor::fixture_with_fixed_effects(
    WorkerGrant grant, core::NativeRelease release, std::unique_ptr<TransportPort> transport,
    std::vector<FixedFixtureStep> steps) {
    auto handle = FixedFixtureHandle::make(std::move(steps));
    if (!handle) {
        return handle.error();
    }
    auto supervisor = fixture(std::move(grant), std::move(release), std::move(transport));
    supervisor.fixture_fixed_ = *handle;
    return std::pair(std::move(supervisor), std::move(*handle));
}
#endif

void Supervisor::with_bootstrap_nonce(std::string nonce) {
    bootstrap_nonce_ = std::move(nonce);
}

Result<void, RuntimeError> Supervisor::serve(FdChannel channel) {
    std::uint64_t last_id = 0;
    bool authenticated = false;
    for (std::size_t received = 0; received < MAX_BROKER_REQUESTS; ++received) {
        auto frame = channel.recv_encoded();
        if (!frame && frame.error().is_closed()) {
            return {};
        }
        auto envelope = frame ? wire::decode_envelope(frame->value)
                              : Result<wire::Envelope, IpcError>(frame.error());
        if (!envelope) {
            emit_broker_failure("receive", "protocol", RuntimeError::protocol);
            return RuntimeError::protocol;
        }
        const auto id = envelope->id;
        if (id != last_id + 1) {
            emit_broker_failure("request_order", "protocol", RuntimeError::protocol);
            static_cast<void>(send_reply(channel, {id, wire::Error{"protocol"}}));
            return RuntimeError::protocol;
        }
        last_id = id;
        if (!authenticated && !std::holds_alternative<wire::Bootstrap>(envelope->request)) {
            emit_broker_failure("authenticate", "denied", RuntimeError::denied);
            static_cast<void>(send_reply(channel, {id, wire::Error{"denied"}}));
            return RuntimeError::denied;
        }

        auto reply = dispatch(std::move(envelope->request));
        if (!authenticated) {
            if (!reply || !std::holds_alternative<wire::BootstrapReply>(reply->response)) {
                emit_broker_failure("authenticate", "denied", RuntimeError::denied);
                static_cast<void>(send_reply(channel, {id, wire::Error{"denied"}}));
                return RuntimeError::denied;
            }
            authenticated = true;
        }
        if (!reply) {
            reply = DispatchReply{wire::Error{std::string(dispatch_detail::error_code(reply.error()))}};
        }
        const auto descriptor = reply->descriptor ? std::optional(reply->descriptor.get()) : std::nullopt;
        const auto sent = send_reply(channel, {id, std::move(reply->response)}, descriptor);
        if (!sent) {
            const auto io = sent.error().kind == IpcErrorKind::io;
            const auto error = io ? RuntimeError::io : RuntimeError::protocol;
            emit_broker_failure("send", io ? "io" : "protocol", error);
            return error;
        }
    }
    emit_broker_failure("request_limit", "protocol", RuntimeError::protocol);
    return RuntimeError::protocol;
}

Result<Supervisor::DispatchReply, RuntimeError> Supervisor::dispatch(wire::Request request) {
    if (const auto* bootstrap = std::get_if<wire::Bootstrap>(&request)) {
        if (bootstrap_nonce_ != bootstrap->nonce) {
            return RuntimeError::denied;
        }
        const auto& pin = release_.pin;
        const auto& invocation = grant_.invocation();
        return DispatchReply{wire::BootstrapReply{
            pin.git_sha(), pin.policy_sha256(), std::string(core::as_str(pin.target())),
            std::string(core::as_str(grant_.target())), std::string(as_str(grant_.role())),
            invocation ? invocation->remote_args() : std::vector<std::string>{}}};
    }
    if (auto* helper = std::get_if<wire::RunHelper>(&request)) {
        auto output = run_helper(std::move(*helper));
        if (!output) {
            return output.error();
        }
        return DispatchReply{wire::Process{std::move(*output)}};
    }
    if (const auto endpoint = request_endpoint(request)) {
        if (!grant_.allows_endpoint(*endpoint)) {
            return RuntimeError::denied;
        }
        return dispatch_network(std::move(request));
    }
    if (const auto* rpc = std::get_if<wire::Rpc>(&request)) {
        const auto profile = core::ProfileId::parse(rpc->profile);
        if (!profile) {
            return RuntimeError::invalid_request;
        }
        auto descriptor = connect_profile_socket(grant_, *profile);
        if (!descriptor) {
            return descriptor.error();
        }
        return DispatchReply{wire::RpcReply{"rpc"}, std::move(*descriptor)};
    }
    if (const auto* socket = std::get_if<wire::SocketState>(&request)) {
        const auto profile = core::ProfileId::parse(socket->profile);
        if (!profile) {
            return RuntimeError::invalid_request;
        }
        const auto present = profile_socket_state(grant_, *profile);
        if (!present) {
            return present.error();
        }
        return DispatchReply{wire::SocketStateReply{*present}};
    }
    const auto operation = dispatch_detail::parse_fixed(request);
    if (!operation) {
        return operation.error();
    }
    auto output = execute_fixed(grant_, release_, *operation
#ifndef NDEBUG
        , fixture_fixed_ ? &*fixture_fixed_ : nullptr
#endif
    );
    if (!output) {
        return output.error();
    }
    return DispatchReply{wire::Process{std::move(*output)}};
}

Result<Supervisor::DispatchReply, RuntimeError> Supervisor::dispatch_network(wire::Request request) {
    using core::GatewayReadKind;
    const auto wrap = [](Result<core::HttpReply, RuntimeError> reply) -> Result<DispatchReply, RuntimeError> {
        if (!reply) {
            return reply.error();
        }
        return DispatchReply{wire::Http::from_reply(std::move(*reply))};
    };
    if (const auto* usage = std::get_if<wire::NetworkUsage>(&request)) {
        if (!token_in_budget(usage->access_token)) {
            return RuntimeError::invalid_request;
        }
        const auto profile = core::ProfileId::parse(usage->profile);
        if (!profile) {
            return RuntimeError::invalid_request;
        }
        const auto account = usage_account_from_profile(grant_, *profile, usage->expected_sha256,
                                                         usage->access_token);
        if (!account) {
            return account.error();
        }
        return wrap(transport_->usage_with_account(usage->access_token, *account));
    }
    if (const auto* usage = std::get_if<wire::NetworkUsageCandidate>(&request)) {
        const auto profile = core::ProfileId::parse(usage->profile);
        if (!profile) {
            return RuntimeError::invalid_request;
        }
        const auto candidate = usage_candidate_from_import(grant_, *profile, usage->envelope);
        if (!candidate) {
            return candidate.error();
        }
        if (!token_in_budget(candidate->first)) {
            return RuntimeError::invalid_request;
        }
        return wrap(transport_->usage_with_account(candidate->first, candidate->second));
    }
    if (std::holds_alternative<wire::NetworkRelease>(request)) {
        return wrap(transport_->send(core::network::LatestStableRelease{}));
    }
    if (auto* decision = std::get_if<wire::NetworkSystemOne>(&request)) {
        auto& facts = decision->facts;
        const auto host = core::parse_host_id(facts.host);
        if (!host) {
            return RuntimeError::invalid_request;
        }
        return wrap(transport_->send(core::network::SystemOne{{core::RepairStateFacts{
            *host, std::move(facts.reason), std::move(facts.relay_status), facts.daemon_credential_stale,
            std::move(facts.app_server_version), std::move(facts.codex_version),
            std::move(facts.daemon_log_tail), std::move(facts.pool_state), facts.recovery_attempts}}}));
    }
    if (auto* notify = std::get_if<wire::NetworkNotify>(&request)) {
        return wrap(transport_->send(core::network::Notify{std::move(notify->request)}));
    }
    const auto gateway = std::get_if<wire::NetworkGatewayRead>(&request);
    if (!gateway) {
        return RuntimeError::invalid_request;
    }
    const auto kind = dispatch_detail::parse_gateway_read(gateway->kind);
    if (!kind) {
        return RuntimeError::invalid_request;
    }
    if (*kind == GatewayReadKind::health &&
        (!grant_.target().remote_host() || !grant_.invocation() ||
         grant_.invocation()->verb() != core::Verb::cycle)) {
        return RuntimeError::denied;
    }
    if (grant_.invocation() && grant_.invocation()->verb() == core::Verb::gateway_reload
        && *kind != GatewayReadKind::auth_status) {
        return RuntimeError::denied;
    }
    if (*kind == GatewayReadKind::admin_identity || *kind == GatewayReadKind::admin_capacity
        || *kind == GatewayReadKind::upstream_health) {
        std::optional<std::string> token;
        if (const auto host = grant_.target().remote_host()) {
#ifndef NDEBUG
            if (fixture_gateway_admin_token_) {
                token = fixture_gateway_admin_token_;
            } else
#endif
            {
                token = read_gateway_admin_token(*host);
            }
        }
        transport_->set_gateway_admin_token(std::move(token));
    }
    return wrap(transport_->send(core::network::GatewayRead{*kind}));
}

Result<core::ProcessOutput, RuntimeError> Supervisor::run_helper(wire::RunHelper request) const {
    if (grant_.role() != PlatformRole::controller
        || request.deadline_ms == 0 || request.deadline_ms > MAX_HELPER_EFFECT_MS) {
        return RuntimeError::denied;
    }
    const auto invocation = core::HelperInvocation::parse(request.args);
    if (!invocation || invocation->remote_args() != request.args) {
        return RuntimeError::invalid_request;
    }
    if (core::is_gateway_service_verb(invocation->verb()) &&
        (!request.target.remote_host() || (request.stdin_bytes && !request.stdin_bytes->empty()))) {
        return RuntimeError::invalid_request;
    }
    core::ProcessSpec spec;
    spec.timeout = std::chrono::milliseconds(request.deadline_ms);
    spec.max_output_bytes = MAX_BROKER_OUTPUT_BYTES;
    spec.stdin_bytes = std::move(request.stdin_bytes);
    if (const auto host = request.target.remote_host()) {
        const auto pin = core::ReleasePin::make(release_.pin.git_sha(), release_.pin.policy_sha256(),
                                                request.target.native_target());
        if (!pin) {
            return RuntimeError::invalid_request;
        }
        auto argv = io::ssh_argv(*host, *pin, *invocation);
        if (!argv) {
            return RuntimeError::invalid_request;
        }
        spec.program = io::SSH_PROGRAM;
        spec.args.assign(std::make_move_iterator(argv->begin() + 1), std::make_move_iterator(argv->end()));
    } else {
        if (release_.pin.target() != request.target.native_target()) {
            return RuntimeError::denied;
        }
        spec.program = core::release_root(request.target.home(), release_.pin) / core::HELPER_PROGRAM;
        spec.args = std::move(request.args);
        spec.env = std::map<std::string, std::string>{{"WATCHDOG_EXECUTION_TARGET", "pi"}};
    }
    auto output = io::run_bounded(spec);
    if (!output) {
        return map_process_error(output.error());
    }
    return std::move(*output);
}

}  // namespace watchdog::platform

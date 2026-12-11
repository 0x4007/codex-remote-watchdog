#pragma once

#include "watchdog/core/runtime.hpp"
#include "watchdog/platform/ipc.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace watchdog::platform::wire {

struct Bootstrap { std::string nonce; };
struct RunHelper {
    core::ExecutionTarget target;
    std::vector<std::string> args;
    std::optional<std::vector<std::uint8_t>> stdin_bytes;
    std::uint64_t deadline_ms;
};
struct NetworkUsage {
    std::string profile;
    std::string access_token;
    std::string expected_sha256;
};
struct NetworkUsageCandidate {
    std::string profile;
    core::Json envelope;
};
struct NetworkRelease {};
struct Facts {
    std::string host;
    std::string reason;
    std::optional<std::string> relay_status;
    std::optional<bool> daemon_credential_stale;
    std::optional<std::string> app_server_version;
    std::optional<std::string> codex_version;
    std::optional<std::string> daemon_log_tail;
    std::optional<std::string> pool_state;
    std::uint64_t recovery_attempts;
};
struct NetworkSystemOne { Facts facts; };
struct NetworkNotify { core::NotifyRequest request; };
struct NetworkGatewayRead { std::string kind; };
struct Rpc { std::string profile; };
struct SocketState { std::string profile; };
struct FixedVersion { bool managed; };
struct FixedNativeOwner { bool start; std::string profile; };
struct FixedNativeRemote { std::string mode; std::string profile; };
struct FixedCodexUpdate {};
struct FixedDaemonLauncher { std::string action; };
struct FixedGatewayListenerRead {};
struct FixedGatewayJobRead {};
struct FixedGatewayUnitRead {};
struct FixedGatewayEnsureStart {};
struct FixedGatewayRestart {};
struct FixedBoundSocketRead { std::uint32_t daemon_pid; };
struct FixedPublishBoundSocket { std::uint32_t daemon_pid; std::string socket; };
struct FixedClearStalePrimarySocket {};
struct FixedMacGatewayDefinitionReload {};
struct FixedExternalOnlyGatewayPoolRepair { std::string profile; std::uint64_t timeout_ms; };

using Request = std::variant<Bootstrap, RunHelper, NetworkUsage, NetworkUsageCandidate,
    NetworkRelease, NetworkSystemOne, NetworkNotify, NetworkGatewayRead, Rpc, SocketState,
    FixedVersion, FixedNativeOwner, FixedNativeRemote, FixedCodexUpdate, FixedDaemonLauncher,
    FixedGatewayListenerRead, FixedGatewayJobRead, FixedGatewayUnitRead, FixedGatewayEnsureStart,
    FixedGatewayRestart, FixedBoundSocketRead, FixedPublishBoundSocket,
    FixedClearStalePrimarySocket, FixedMacGatewayDefinitionReload, FixedExternalOnlyGatewayPoolRepair>;

struct Envelope {
    std::uint64_t id;
    Request request;
};

struct BootstrapReply {
    std::string git_sha;
    std::string policy_sha256;
    std::string target;
    std::string execution_target;
    std::string role;
    std::vector<std::string> args;
};
struct Process { core::ProcessOutput output; };
struct Http {
    std::uint16_t status;
    std::vector<std::uint8_t> body;
    bool truncated;
    std::vector<std::pair<std::string, std::string>> headers;

    [[nodiscard]] static Http from_reply(core::HttpReply reply);
    [[nodiscard]] core::Result<core::HttpReply, core::RuntimeError> into_reply(
        std::size_t body_limit = core::MAX_NETWORK_BODY_BYTES) &&;
};
struct RpcReply { std::string role; };
struct SocketStateReply { bool present; };
struct Error { std::string code; };

using Response = std::variant<BootstrapReply, Process, Http, RpcReply, SocketStateReply, Error>;

struct Reply {
    std::uint64_t id;
    Response response;
};

[[nodiscard]] core::Result<std::string, IpcError> encode(
    const Envelope& envelope, std::size_t limit = MAX_FRAME_BYTES);
[[nodiscard]] core::Result<std::string, IpcError> encode(
    const Reply& reply, std::size_t limit = MAX_SUPERVISOR_REPLY_FRAME_BYTES);
[[nodiscard]] core::Result<Envelope, IpcError> decode_envelope(std::string_view bytes);
[[nodiscard]] core::Result<Reply, IpcError> decode_reply(std::string_view bytes);

}  // namespace watchdog::platform::wire

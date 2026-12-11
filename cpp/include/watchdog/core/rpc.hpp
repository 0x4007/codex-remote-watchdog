#pragma once

#include "watchdog/core/json.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>

namespace watchdog::core {

enum class RpcErrorKind {
    connect_timeout, handshake_timeout, read_timeout, write_timeout, io, websocket,
    upgrade_status, eof, framing, json, response, closed, message_too_large,
};

struct RpcError {
    RpcErrorKind kind;
    std::error_code io_error{};
    std::optional<std::uint16_t> http_status{};
    std::optional<std::int64_t> response_code{};
    // Peer-supplied data. Safe diagnostics use the error kind alone.
    std::string response_message{};
    bool operator==(const RpcError&) const = default;
};

[[nodiscard]] std::string_view error_message(RpcErrorKind kind) noexcept;

struct RpcNotification {
    std::string method;
    Json params;
    bool operator==(const RpcNotification&) const = default;
};

struct ClientInfo {
    std::string name;
    std::string version;
    std::optional<std::string> title;
    bool operator==(const ClientInfo&) const = default;
};

struct InitializeResult {
    std::optional<std::string> codex_home;
    JsonObject extra;
    bool operator==(const InitializeResult&) const = default;
};

class RpcPort {
public:
    virtual ~RpcPort() = default;
    [[nodiscard]] virtual Result<Json, RpcError> request(std::string_view method, Json params) = 0;
    [[nodiscard]] virtual Result<void, RpcError> notify(std::string_view method,
                                                        std::optional<Json> params) = 0;
    [[nodiscard]] virtual Result<InitializeResult, RpcError> initialize(const ClientInfo& client) = 0;
    [[nodiscard]] virtual std::span<const RpcNotification> notifications() const noexcept = 0;
    virtual void close() noexcept = 0;
};

}  // namespace watchdog::core

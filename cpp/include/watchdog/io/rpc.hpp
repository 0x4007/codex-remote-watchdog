#pragma once

#include "watchdog/core/host.hpp"
#include "watchdog/core/rpc.hpp"
#include "watchdog/io/fd.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>

namespace watchdog::io {

inline constexpr std::uint64_t WS_HANDSHAKE_MS = 8'000;
inline constexpr std::size_t WS_MAX_MESSAGE_BYTES = 4 * 1024 * 1024;
inline constexpr std::size_t MAX_NOTIFICATIONS = 16;

struct RpcDeadlines {
    std::chrono::milliseconds connect{WS_HANDSHAKE_MS};
    std::chrono::milliseconds handshake{WS_HANDSHAKE_MS};
    std::chrono::milliseconds read{core::RPC_DEADLINE_MS};
    std::chrono::milliseconds write{core::RPC_DEADLINE_MS};
};

class RpcSession final : public core::RpcPort {
public:
    ~RpcSession() override;
    RpcSession(RpcSession&&) noexcept;
    RpcSession& operator=(RpcSession&&) noexcept;

    // Connects to an existing Unix-domain app-server socket.
    [[nodiscard]] static core::Result<RpcSession, core::RpcError>
    connect_unix(const std::filesystem::path& path, RpcDeadlines deadlines = {});

    // Upgrades an already connected Unix stream supplied by the broker.
    [[nodiscard]] static core::Result<RpcSession, core::RpcError>
    from_stream(UniqueFd stream, RpcDeadlines deadlines = {});

    [[nodiscard]] core::Result<core::Json, core::RpcError>
    request(std::string_view method, core::Json params) override;

    [[nodiscard]] core::Result<void, core::RpcError>
    notify(std::string_view method, std::optional<core::Json> params = std::nullopt) override;

    [[nodiscard]] core::Result<core::InitializeResult, core::RpcError>
    initialize(const core::ClientInfo& client) override;

    [[nodiscard]] std::span<const core::RpcNotification> notifications() const noexcept override;
    void close() noexcept override;

private:
    struct Impl;
    explicit RpcSession(std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> impl_;
};

}  // namespace watchdog::io

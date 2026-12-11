#pragma once

#include "posix.hpp"
#include "watchdog/io/rpc.hpp"

namespace watchdog::io::detail {

[[nodiscard]] core::Result<UniqueFd, core::RpcError>
connect_unix_socket(const std::filesystem::path& path, Deadline deadline);

enum class Opcode : std::uint8_t { continuation, text, binary, close = 8, ping, pong };

struct Message {
    Opcode opcode;
    std::string payload;
};

class WebSocket {
public:
    [[nodiscard]] static core::Result<WebSocket, core::RpcError>
    upgrade(UniqueFd descriptor, Deadline deadline);

    [[nodiscard]] core::Result<Message, core::RpcError> read(Deadline deadline);
    [[nodiscard]] core::Result<void, core::RpcError>
    send(Opcode opcode, std::string_view payload, Deadline deadline, core::RpcErrorKind timeout_kind);
    void disconnect() noexcept { descriptor_.reset(); }

private:
    explicit WebSocket(UniqueFd descriptor) : descriptor_(std::move(descriptor)) {}

    [[nodiscard]] core::Result<void, core::RpcError>
    receive(Deadline deadline, core::RpcErrorKind timeout_kind);
    [[nodiscard]] core::Result<void, core::RpcError> ensure(std::size_t count, Deadline deadline);
    [[nodiscard]] core::Result<void, core::RpcError>
    flush(Deadline deadline, core::RpcErrorKind timeout_kind);

    [[nodiscard]] std::string_view available() const noexcept;

    UniqueFd descriptor_;
    std::string incoming_;
    std::size_t incoming_offset_ = 0;
    std::string outgoing_;
    std::size_t outgoing_offset_ = 0;
    std::optional<Opcode> fragment_opcode_;
    std::string fragments_;
};

}  // namespace watchdog::io::detail

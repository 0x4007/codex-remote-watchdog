#pragma once

#include "watchdog/core/json.hpp"
#include "watchdog/io/fd.hpp"

#include <chrono>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace watchdog::platform {

inline constexpr std::size_t MAX_FRAME_BYTES = 320 * 1024;
inline constexpr std::size_t MAX_SUPERVISOR_REPLY_FRAME_BYTES = 4 * (2 * 1024 * 1024) + 64 * 1024;

enum class IpcErrorKind { io, frame_too_large, json, descriptor_contract, timeout };

struct IpcError {
    IpcErrorKind kind;
    std::error_code source{};
    [[nodiscard]] bool is_closed() const noexcept;
};

template <typename T>
struct Received {
    T value;
    io::UniqueFd descriptor;
};

// A private socketpair endpoint. The broker pair has directional frame limits.
class FdChannel {
public:
    [[nodiscard]] static core::Result<std::pair<FdChannel, FdChannel>, IpcError> pair();
    [[nodiscard]] static core::Result<std::pair<FdChannel, FdChannel>, IpcError> broker_pair();
    [[nodiscard]] static FdChannel from_stream(io::UniqueFd stream);
    [[nodiscard]] static FdChannel from_worker_stream(io::UniqueFd stream);

    [[nodiscard]] io::UniqueFd into_owned_fd() && { return std::move(stream_); }
    [[nodiscard]] int native_handle() const noexcept { return stream_.get(); }
    [[nodiscard]] core::Result<FdChannel, IpcError> try_clone() const;
    [[nodiscard]] core::Result<void, IpcError> set_deadline(std::chrono::milliseconds timeout) const;
    [[nodiscard]] std::size_t send_limit() const noexcept { return send_max_frame_; }

    [[nodiscard]] core::Result<void, IpcError> send_encoded(
        std::string_view json, std::optional<int> descriptor = std::nullopt) const;
    [[nodiscard]] core::Result<Received<std::string>, IpcError> recv_encoded() const;

    [[nodiscard]] core::Result<void, IpcError> send(
        const core::Json& value, std::optional<int> descriptor = std::nullopt) const;
    [[nodiscard]] core::Result<Received<core::Json>, IpcError> recv_json() const;
    [[nodiscard]] core::Result<Received<core::Json>, IpcError> request(
        const core::Json& value, std::chrono::milliseconds deadline) const;

private:
    FdChannel(io::UniqueFd stream, std::size_t send_max_frame, std::size_t recv_max_frame);

    io::UniqueFd stream_;
    std::size_t send_max_frame_;
    std::size_t recv_max_frame_;
};

}  // namespace watchdog::platform

#include "watchdog/platform/ipc.hpp"

#include "frame_writer.hpp"

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace watchdog::platform {
namespace {

IpcError io_error(int error = errno) {
    return IpcError{IpcErrorKind::io, {error, std::generic_category()}};
}

bool set_cloexec(int descriptor) {
    const auto flags = ::fcntl(descriptor, F_GETFD);
    return flags >= 0 && ::fcntl(descriptor, F_SETFD, flags | FD_CLOEXEC) >= 0;
}

core::Result<std::pair<io::UniqueFd, io::UniqueFd>, IpcError> socket_pair() {
    int sockets[2];
#ifdef SOCK_CLOEXEC
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) < 0) {
        return io_error();
    }
#else
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) < 0) {
        return io_error();
    }
#endif
    io::UniqueFd left(sockets[0]);
    io::UniqueFd right(sockets[1]);
#if defined(__APPLE__)
    const int enabled = 1;
    if (::setsockopt(left.get(), SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) < 0 ||
        ::setsockopt(right.get(), SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) < 0) {
        return io_error();
    }
#endif
#ifndef SOCK_CLOEXEC
    if (!set_cloexec(left.get()) || !set_cloexec(right.get())) {
        return io_error();
    }
#endif
    return std::pair(std::move(left), std::move(right));
}

constexpr auto header_bytes = 4;
constexpr auto control_bytes = 64;
const auto descriptor_contract = IpcError{IpcErrorKind::descriptor_contract};

core::Result<io::UniqueFd, IpcError> take_descriptor(msghdr& message) {
    io::UniqueFd first;
    bool extra = false;
    // recv_encoded supplies exactly this many control bytes. The kernel can
    // report a larger cmsg_len when SCM_RIGHTS is truncated; parsing that
    // claimed length would read beyond the buffer and close arbitrary fds.
    constexpr std::size_t max_control = control_bytes;
    auto* control = CMSG_FIRSTHDR(&message);
    if (control != nullptr) {
        const auto* base = reinterpret_cast<const unsigned char*>(message.msg_control);
        const auto offset = static_cast<std::size_t>(
            reinterpret_cast<const unsigned char*>(control) - base);
        if (offset > max_control || control->cmsg_len < CMSG_LEN(0)) {
            extra = true;
        } else {
            const auto available = max_control - offset;
            const auto size = std::min<std::size_t>(control->cmsg_len, available);
            if (control->cmsg_level != SOL_SOCKET || control->cmsg_type != SCM_RIGHTS) {
                extra = true;
            } else {
                const auto payload = size - CMSG_LEN(0);
                for (std::size_t position = 0; position + sizeof(int) <= payload;
                     position += sizeof(int)) {
                    int transferred = -1;
                    std::memcpy(&transferred, CMSG_DATA(control) + position, sizeof(transferred));
                    io::UniqueFd descriptor(transferred);
                    if (first || !descriptor) {
                        extra = true;
                    } else {
                        first = std::move(descriptor);
                    }
                }
                extra |= payload % sizeof(int) != 0;
            }
            extra |= size != control->cmsg_len;
        }
    }
    if (extra || (message.msg_flags & MSG_CTRUNC)) {
        return descriptor_contract;
    }
    if (first && !set_cloexec(first.get())) {
        return io_error();
    }
    return first;
}

core::Result<void, IpcError> send_bytes(int stream, std::string_view bytes,
                                        std::optional<int> descriptor) {
    while (!bytes.empty()) {
        iovec part{const_cast<char*>(bytes.data()), bytes.size()};
        alignas(cmsghdr) std::array<unsigned char, control_bytes> control{};
        msghdr message{};
        message.msg_iov = &part;
        message.msg_iovlen = 1;
        if (descriptor) {
            message.msg_control = control.data();
            message.msg_controllen = CMSG_SPACE(sizeof(int));
            auto* header = CMSG_FIRSTHDR(&message);
            header->cmsg_level = SOL_SOCKET;
            header->cmsg_type = SCM_RIGHTS;
            header->cmsg_len = CMSG_LEN(sizeof(int));
            std::memcpy(CMSG_DATA(header), &*descriptor, sizeof(int));
        }
#if defined(__APPLE__)
        constexpr int send_flags = 0;  // SO_NOSIGPIPE is set on every channel.
#else
        constexpr int send_flags = MSG_NOSIGNAL;
#endif
        const auto sent = ::sendmsg(stream, &message, send_flags);
        if (sent < 0 && errno == EINTR) {
            continue;
        }
        if (sent <= 0) {
            return io_error(sent < 0 ? errno : EIO);
        }
        bytes.remove_prefix(static_cast<std::size_t>(sent));
        descriptor.reset();
    }
    return {};
}

}  // namespace

bool IpcError::is_closed() const noexcept {
    return kind == IpcErrorKind::io
        && (source == std::errc::connection_reset || source == std::errc::broken_pipe
            || source == std::error_code(ENODATA, std::generic_category()));
}

FdChannel::FdChannel(io::UniqueFd stream, std::size_t send_max_frame, std::size_t recv_max_frame)
    : stream_(std::move(stream)), send_max_frame_(send_max_frame), recv_max_frame_(recv_max_frame) {}

core::Result<std::pair<FdChannel, FdChannel>, IpcError> FdChannel::pair() {
    auto pair = socket_pair();
    if (!pair) {
        return pair.error();
    }
    return std::pair(from_stream(std::move(pair->first)), from_stream(std::move(pair->second)));
}

core::Result<std::pair<FdChannel, FdChannel>, IpcError> FdChannel::broker_pair() {
    auto pair = socket_pair();
    if (!pair) {
        return pair.error();
    }
    return std::pair(FdChannel(std::move(pair->first), MAX_SUPERVISOR_REPLY_FRAME_BYTES,
                                MAX_FRAME_BYTES),
                     from_worker_stream(std::move(pair->second)));
}

FdChannel FdChannel::from_stream(io::UniqueFd stream) {
    return FdChannel(std::move(stream), MAX_FRAME_BYTES, MAX_FRAME_BYTES);
}

FdChannel FdChannel::from_worker_stream(io::UniqueFd stream) {
    return FdChannel(std::move(stream), MAX_FRAME_BYTES, MAX_SUPERVISOR_REPLY_FRAME_BYTES);
}

core::Result<FdChannel, IpcError> FdChannel::try_clone() const {
    io::UniqueFd copy(::fcntl(native_handle(), F_DUPFD_CLOEXEC, 0));
    if (!copy) {
        return io_error();
    }
    return FdChannel(std::move(copy), send_max_frame_, recv_max_frame_);
}

core::Result<void, IpcError> FdChannel::set_deadline(std::chrono::milliseconds timeout) const {
    if (timeout <= std::chrono::milliseconds::zero()) {
        return io_error(EINVAL);
    }
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(timeout);
    const auto micros = std::chrono::duration_cast<std::chrono::microseconds>(timeout - seconds);
    timeval value{};
    value.tv_sec = static_cast<decltype(value.tv_sec)>(seconds.count());
    value.tv_usec = static_cast<decltype(value.tv_usec)>(micros.count());
    if (::setsockopt(native_handle(), SOL_SOCKET, SO_RCVTIMEO, &value, sizeof(value)) < 0
        || ::setsockopt(native_handle(), SOL_SOCKET, SO_SNDTIMEO, &value, sizeof(value)) < 0) {
        return io_error();
    }
    return {};
}

core::Result<void, IpcError> FdChannel::send_encoded(
    std::string_view json, std::optional<int> descriptor) const {
    if (json.size() > send_max_frame_) {
        return IpcError{IpcErrorKind::frame_too_large};
    }
    const auto size = static_cast<std::uint32_t>(json.size());
    const std::array<char, header_bytes> header{
        static_cast<char>(size >> 24), static_cast<char>(size >> 16),
        static_cast<char>(size >> 8), static_cast<char>(size)};
    auto sent = send_bytes(native_handle(), {header.data(), header.size()}, descriptor);
    if (!sent) {
        return sent.error();
    }
    return send_bytes(native_handle(), json, std::nullopt);
}

core::Result<Received<std::string>, IpcError> FdChannel::recv_encoded() const {
    std::array<unsigned char, header_bytes> header{};
    io::UniqueFd descriptor;
    std::size_t filled = 0;
    while (filled < header.size()) {
        iovec part{header.data() + filled, header.size() - filled};
        alignas(cmsghdr) std::array<unsigned char, control_bytes> control{};
        msghdr message{};
        message.msg_iov = &part;
        message.msg_iovlen = 1;
        message.msg_control = control.data();
        message.msg_controllen = static_cast<decltype(message.msg_controllen)>(control.size());
#ifdef MSG_CMSG_CLOEXEC
        constexpr auto receive_flags = MSG_CMSG_CLOEXEC;
#else
        constexpr auto receive_flags = 0;
#endif
        const auto count = ::recvmsg(native_handle(), &message, receive_flags);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return io_error(count < 0 ? errno : ENODATA);
        }
        auto transferred = take_descriptor(message);
        if (message.msg_flags & MSG_TRUNC) {
            return io_error(EBADMSG);
        }
        if (!transferred) {
            return transferred.error();
        }
        if (*transferred) {
            if (filled != 0) {
                return descriptor_contract;
            }
            descriptor = std::move(*transferred);
        }
        filled += static_cast<std::size_t>(count);
    }
    std::size_t size = 0;
    for (const auto byte : header) {
        size = (size << 8) | byte;
    }
    if (size > recv_max_frame_) {
        return IpcError{IpcErrorKind::frame_too_large};
    }
    std::string body(size, '\0');
    filled = 0;
    while (filled < body.size()) {
        const auto count = ::read(native_handle(), body.data() + filled, body.size() - filled);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return io_error(count < 0 ? errno : ENODATA);
        }
        filled += static_cast<std::size_t>(count);
    }
    return Received<std::string>{std::move(body), std::move(descriptor)};
}

core::Result<void, IpcError> FdChannel::send(
    const core::Json& value, std::optional<int> descriptor) const {
    try {
        ipc_detail::FrameWriter writer(send_max_frame_);
        writer.json(value);
        return send_encoded(std::move(writer).finish(), descriptor);
    } catch (const ipc_detail::FrameTooLarge&) {
        return IpcError{IpcErrorKind::frame_too_large};
    }
}

core::Result<Received<core::Json>, IpcError> FdChannel::recv_json() const {
    auto received = recv_encoded();
    if (!received) {
        return received.error();
    }
    auto value = core::parse_json(received->value);
    if (!value) {
        return IpcError{IpcErrorKind::json};
    }
    return Received<core::Json>{std::move(*value), std::move(received->descriptor)};
}

core::Result<Received<core::Json>, IpcError> FdChannel::request(
    const core::Json& value, std::chrono::milliseconds deadline) const {
    if (const auto configured = set_deadline(deadline); !configured) {
        return configured.error();
    }
    if (const auto sent = send(value); !sent) {
        return sent.error();
    }
    return recv_json();
}

}  // namespace watchdog::platform

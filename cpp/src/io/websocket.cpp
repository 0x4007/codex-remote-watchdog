#include "websocket.hpp"

#include <array>
#include <cstdlib>
#include <thread>

#include <fcntl.h>
#include <llhttp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>

#if defined(WATCHDOG_IO_USE_OPENSSL)
#include <openssl/evp.h>
#include <openssl/rand.h>
#else
#include <CommonCrypto/CommonDigest.h>
#endif

namespace watchdog::io::detail {
namespace {

using core::Result;
using core::RpcError;
using core::RpcErrorKind;
using namespace std::chrono_literals;

constexpr std::size_t max_http_header_bytes = 64 * 1024;
constexpr std::size_t max_http_headers = 124;
constexpr std::size_t max_control_payload = 125;
constexpr std::string_view websocket_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

// Tungstenite's handshake reader counts successful reads, including any bytes
// of the first frame already received with the HTTP header.
constexpr bool within_upgrade_budget(std::size_t reads, std::size_t bytes) {
    return bytes <= max_http_header_bytes && reads <= 512 && (reads <= 64 || bytes >= reads * 128);
}

static_assert(within_upgrade_budget(64, 64));
static_assert(!within_upgrade_budget(65, 65 * 128 - 1));
static_assert(within_upgrade_budget(512, 65'536));
static_assert(!within_upgrade_budget(513, 65'536));

Result<void, RpcError> wait_ready(int descriptor, short events, Deadline deadline,
                                 RpcErrorKind timeout_kind, RpcErrorKind error_kind) {
    while (SteadyClock::now() < deadline) {
        pollfd watched{descriptor, events, 0};
        const int status = ::poll(&watched, 1, poll_timeout(deadline));
        if (status > 0) {
            return {};
        }
        if (status < 0 && errno != EINTR) {
            return RpcError{error_kind, os_error()};
        }
    }
    return RpcError{timeout_kind};
}

Result<void, RpcError> configure_socket(const UniqueFd& descriptor) {
    const int fd_flags = ::fcntl(descriptor.get(), F_GETFD);
    const int status_flags = ::fcntl(descriptor.get(), F_GETFL);
    if (fd_flags < 0 || status_flags < 0 ||
        ::fcntl(descriptor.get(), F_SETFD, fd_flags | FD_CLOEXEC) < 0 ||
        ::fcntl(descriptor.get(), F_SETFL, status_flags | O_NONBLOCK) < 0) {
        return RpcError{RpcErrorKind::io, os_error()};
    }
#if defined(__APPLE__)
    const int enabled = 1;
    if (::setsockopt(descriptor.get(), SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) < 0) {
        return RpcError{RpcErrorKind::io, os_error()};
    }
#endif
    return {};
}

Result<UniqueFd, RpcError> open_unix_socket() {
#if defined(__APPLE__)
    UniqueFd descriptor(::socket(AF_UNIX, SOCK_STREAM, 0));
#else
    UniqueFd descriptor(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
#endif
    if (!descriptor) {
        return RpcError{RpcErrorKind::io, os_error()};
    }
    if (auto configured = configure_socket(descriptor); !configured) {
        return configured.error();
    }
    return descriptor;
}

bool random_bytes(std::span<std::uint8_t> bytes) {
#if defined(WATCHDOG_IO_USE_OPENSSL)
    return ::RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) == 1;
#else
    ::arc4random_buf(bytes.data(), bytes.size());
    return true;
#endif
}

std::string base64(std::span<const std::uint8_t> bytes) {
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string encoded;
    encoded.reserve(((bytes.size() + 2) / 3) * 4);
    for (std::size_t offset = 0; offset < bytes.size(); offset += 3) {
        const auto count = bytes.size() - offset;
        const auto first = static_cast<std::uint32_t>(bytes[offset]);
        const auto second = count >= 2 ? static_cast<std::uint32_t>(bytes[offset + 1]) : 0U;
        const auto third = count >= 3 ? static_cast<std::uint32_t>(bytes[offset + 2]) : 0U;
        const auto group = (first << 16U) | (second << 8U) | third;
        encoded += alphabet[(group >> 18U) & 63U];
        encoded += alphabet[(group >> 12U) & 63U];
        encoded += count >= 2 ? alphabet[(group >> 6U) & 63U] : '=';
        encoded += count >= 3 ? alphabet[group & 63U] : '=';
    }
    return encoded;
}

Result<std::string, RpcError> websocket_accept(std::string key) {
    key += websocket_guid;
    // RFC 6455 mandates SHA-1 here for a handshake digest, with no trust role.
    std::array<std::uint8_t, 20> digest{};
#if defined(WATCHDOG_IO_USE_OPENSSL)
    unsigned int size = 0;
    if (::EVP_Digest(key.data(), key.size(), digest.data(), &size, ::EVP_sha1(), nullptr) != 1 ||
        size != digest.size()) {
        return RpcError{RpcErrorKind::websocket};
    }
#else
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    if (::CC_SHA1(key.data(), static_cast<CC_LONG>(key.size()), digest.data()) == nullptr) {
        return RpcError{RpcErrorKind::websocket};
    }
#pragma clang diagnostic pop
#endif
    return base64(digest);
}

char ascii_lower(char value) noexcept {
    return value >= 'A' && value <= 'Z' ? static_cast<char>(value + ('a' - 'A')) : value;
}

bool ascii_equal(std::string_view left, std::string_view right) noexcept {
    return std::ranges::equal(left, right, [](char first, char second) {
        return ascii_lower(first) == ascii_lower(second);
    });
}

std::string_view trim_header(std::string_view value) {
    const auto start = value.find_first_not_of(" \t");
    if (start == std::string_view::npos) {
        return {};
    }
    return value.substr(start, value.find_last_not_of(" \t") - start + 1);
}

struct UpgradeHeaders {
    std::string name;
    std::string value;
    std::vector<std::pair<std::string, std::string>> fields;
    bool complete = false;

    std::optional<std::string_view> get(std::string_view match) const {
        for (const auto& [field, content] : fields) {
            if (ascii_equal(field, match)) {
                return trim_header(content);
            }
        }
        return std::nullopt;
    }
};

Result<void, RpcError> verify_upgrade(std::string_view response, std::string_view expected_accept) {
    UpgradeHeaders headers;
    llhttp_settings_t settings;
    ::llhttp_settings_init(&settings);
    settings.on_header_field = [](llhttp_t* parser, const char* data, std::size_t length) {
        static_cast<UpgradeHeaders*>(parser->data)->name.append(data, length);
        return 0;
    };
    settings.on_header_value = [](llhttp_t* parser, const char* data, std::size_t length) {
        static_cast<UpgradeHeaders*>(parser->data)->value.append(data, length);
        return 0;
    };
    settings.on_header_value_complete = [](llhttp_t* parser) {
        auto& parsed = *static_cast<UpgradeHeaders*>(parser->data);
        if (parsed.fields.size() == max_http_headers) {
            return -1;
        }
        parsed.fields.emplace_back(std::exchange(parsed.name, {}), std::exchange(parsed.value, {}));
        return 0;
    };
    settings.on_headers_complete = [](llhttp_t* parser) {
        static_cast<UpgradeHeaders*>(parser->data)->complete = true;
        return 2;  // Pause before the first WebSocket frame.
    };
    llhttp_t parser;
    ::llhttp_init(&parser, HTTP_RESPONSE, &settings);
    parser.data = &headers;
    const auto parsed = ::llhttp_execute(&parser, response.data(), response.size());
    if (!headers.complete || (parsed != HPE_OK && parsed != HPE_PAUSED_UPGRADE) ||
        ::llhttp_get_http_major(&parser) != 1 || ::llhttp_get_http_minor(&parser) != 1) {
        return RpcError{RpcErrorKind::websocket};
    }
    const auto status = static_cast<std::uint16_t>(::llhttp_get_status_code(&parser));
    if (status != 101) {
        // Tungstenite rejects HTTP errors before a session is constructed.
        return RpcError{.kind = RpcErrorKind::websocket, .http_status = status};
    }
    const auto upgrade = headers.get("Upgrade");
    const auto connection = headers.get("Connection");
    const auto accept = headers.get("Sec-WebSocket-Accept");
    if (!upgrade || !ascii_equal(*upgrade, "websocket") || !connection ||
        !ascii_equal(*connection, "upgrade") || !accept || *accept != expected_accept ||
        headers.get("Sec-WebSocket-Protocol")) {
        return RpcError{RpcErrorKind::websocket};
    }
    return {};
}

std::uint8_t byte_at(std::string_view bytes, std::size_t index) noexcept {
    return static_cast<std::uint8_t>(bytes[index]);
}

void append_big_endian(std::string& bytes, std::uint64_t value, std::size_t count) {
    for (std::size_t i = count; i > 0; --i) {
        const auto shift = (i - 1) * 8;
        bytes += static_cast<char>((value >> shift) & 0xffU);
    }
}

bool valid_close(std::string_view payload) {
    return payload.empty() || (payload.size() >= 2 && core::valid_utf8(payload.substr(2)));
}

}  // namespace

Result<UniqueFd, RpcError> connect_unix_socket(const std::filesystem::path& path,
                                             Deadline deadline) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const auto& name = path.native();
#if defined(__linux__)
    const bool abstract = !name.empty() && name.front() == '\0';
#else
    constexpr bool abstract = false;
#endif
    if (name.empty() || (!abstract && name.find('\0') != std::string::npos)) {
        return RpcError{RpcErrorKind::io, os_error(EINVAL)};
    }
    const auto bytes = name.size() + (abstract ? 0 : 1);
    if (bytes > sizeof(address.sun_path)) {
        return RpcError{RpcErrorKind::io, os_error(ENAMETOOLONG)};
    }
    std::ranges::copy(name, address.sun_path);
    const auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + bytes);
#if defined(__APPLE__)
    address.sun_len = static_cast<decltype(address.sun_len)>(length);
#endif
    auto descriptor = open_unix_socket();
    if (!descriptor) {
        return descriptor.error();
    }
    while (true) {
        if (::connect(descriptor->get(), reinterpret_cast<const sockaddr*>(&address), length) == 0) {
            return std::move(*descriptor);
        }
        const int error = errno;
        if (error == EINTR || error == EAGAIN) {
            if (SteadyClock::now() >= deadline) {
                return RpcError{RpcErrorKind::connect_timeout};
            }
            if (error == EAGAIN) {
                // A Unix listen backlog can fill without queuing this connection.
                std::this_thread::sleep_for(1ms);
            }
            continue;
        }
        if (error != EINPROGRESS && error != EALREADY) {
            return RpcError{RpcErrorKind::io, os_error(error)};
        }
        break;
    }
    const auto ready = wait_ready(descriptor->get(), POLLOUT, deadline,
                                  RpcErrorKind::connect_timeout, RpcErrorKind::io);
    if (!ready) {
        return ready.error();
    }
    int error = 0;
    socklen_t error_size = sizeof(error);
    if (::getsockopt(descriptor->get(), SOL_SOCKET, SO_ERROR, &error, &error_size) < 0) {
        return RpcError{RpcErrorKind::io, os_error()};
    }
    if (error != 0) {
        return RpcError{RpcErrorKind::io, os_error(error)};
    }
    return std::move(*descriptor);
}

Result<WebSocket, RpcError> WebSocket::upgrade(UniqueFd descriptor, Deadline deadline) {
    int type = 0;
    socklen_t type_size = sizeof(type);
    if (::getsockopt(descriptor.get(), SOL_SOCKET, SO_TYPE, &type, &type_size) < 0) {
        return RpcError{RpcErrorKind::io, os_error()};
    }
    sockaddr_storage peer{};
    socklen_t peer_size = sizeof(peer);
    if (::getpeername(descriptor.get(), reinterpret_cast<sockaddr*>(&peer), &peer_size) < 0) {
        return RpcError{RpcErrorKind::io, os_error()};
    }
    if (type != SOCK_STREAM || peer.ss_family != AF_UNIX) {
        return RpcError{RpcErrorKind::io, os_error(EPROTOTYPE)};
    }
    if (auto configured = configure_socket(descriptor); !configured) {
        return configured.error();
    }
    std::array<std::uint8_t, 16> nonce{};
    if (!random_bytes(nonce)) {
        return RpcError{RpcErrorKind::websocket};
    }
    const auto key = base64(nonce);
    const auto expected_accept = websocket_accept(key);
    if (!expected_accept) {
        return expected_accept.error();
    }

    WebSocket socket(std::move(descriptor));
    socket.outgoing_ = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n"
                       "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " +
                       key + "\r\n\r\n";
    if (auto sent = socket.flush(deadline, RpcErrorKind::handshake_timeout); !sent) {
        return sent.error();
    }
    std::size_t searched = 0;
    std::size_t reads = 0;
    while (true) {
        const auto available = socket.available();
        const auto end = available.find("\r\n\r\n", searched);
        if (end != std::string_view::npos && end + 4 <= max_http_header_bytes) {
            const auto verified = verify_upgrade(available.substr(0, end + 4), *expected_accept);
            if (!verified) {
                return verified.error();
            }
            socket.incoming_offset_ = end + 4;
            return socket;
        }
        if (available.size() >= max_http_header_bytes) {
            return RpcError{RpcErrorKind::websocket};
        }
        searched = available.size() > 3 ? available.size() - 3 : 0;
        if (auto received = socket.receive(deadline, RpcErrorKind::handshake_timeout); !received) {
            return received.error();
        }
        if (!within_upgrade_budget(++reads, socket.available().size())) {
            return RpcError{RpcErrorKind::websocket};
        }
    }
}

std::string_view WebSocket::available() const noexcept {
    return std::string_view(incoming_).substr(incoming_offset_);
}

Result<void, RpcError> WebSocket::receive(Deadline deadline, RpcErrorKind timeout_kind) {
    std::array<char, 8192> buffer{};
    while (SteadyClock::now() < deadline) {
        const auto count = ::recv(descriptor_.get(), buffer.data(), buffer.size(), 0);
        if (count > 0) {
            incoming_.append(buffer.data(), static_cast<std::size_t>(count));
            return {};
        }
        if (count == 0) {
            return RpcError{RpcErrorKind::websocket};
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            return RpcError{RpcErrorKind::websocket, os_error()};
        }
        const auto ready = wait_ready(descriptor_.get(), POLLIN, deadline, timeout_kind, RpcErrorKind::websocket);
        if (!ready) {
            return ready.error();
        }
    }
    return RpcError{timeout_kind};
}

Result<void, RpcError> WebSocket::ensure(std::size_t count, Deadline deadline) {
    if (SteadyClock::now() >= deadline) {
        return RpcError{RpcErrorKind::read_timeout};
    }
    if (incoming_offset_ > incoming_.size() / 2) {
        incoming_.erase(0, incoming_offset_);
        incoming_offset_ = 0;
    }
    while (available().size() < count) {
        if (auto result = receive(deadline, RpcErrorKind::read_timeout); !result) {
            return result.error();
        }
    }
    return {};
}

Result<Message, RpcError> WebSocket::read(Deadline deadline) {
    while (true) {
        if (auto header = ensure(2, deadline); !header) {
            return header.error();
        }
        const auto first = byte_at(available(), 0);
        const auto second = byte_at(available(), 1);
        const auto opcode = static_cast<Opcode>(first & 0x0fU);
        const bool final = (first & 0x80U) != 0;
        const bool control = (first & 0x08U) != 0;
        std::uint64_t length = second & 0x7fU;
        if ((first & 0x70U) != 0 || (second & 0x80U) != 0 ||
            (control && (!final || length > max_control_payload))) {
            return RpcError{RpcErrorKind::websocket};
        }
        const auto extra_bytes = length <= 125 ? 0U : (length == 126 ? 2U : 8U);
        const auto header_size = 2U + extra_bytes;
        if (extra_bytes != 0) {
            if (auto header = ensure(header_size, deadline); !header) {
                return header.error();
            }
            length = 0;
            for (std::size_t index = 2; index < header_size; ++index) {
                length = (length << 8U) | byte_at(available(), index);
            }
        }
        if (length > WS_MAX_MESSAGE_BYTES || (!control && length > WS_MAX_MESSAGE_BYTES - fragments_.size())) {
            return RpcError{RpcErrorKind::websocket};
        }
        const auto payload_size = static_cast<std::size_t>(length);
        if (auto complete = ensure(header_size + payload_size, deadline); !complete) {
            return complete.error();
        }
        const auto payload = available().substr(header_size, payload_size);
        incoming_offset_ += header_size + payload_size;

        if (control) {
            if (opcode == Opcode::ping || opcode == Opcode::pong ||
                (opcode == Opcode::close && valid_close(payload))) {
                return Message{opcode, std::string(payload)};
            }
            return RpcError{RpcErrorKind::websocket};
        }
        if (opcode == Opcode::continuation && fragment_opcode_) {
            fragments_ += payload;
            if (final) {
                const auto completed_opcode = *std::exchange(fragment_opcode_, std::nullopt);
                if (completed_opcode == Opcode::text && !core::valid_utf8(fragments_)) {
                    return RpcError{RpcErrorKind::websocket};
                }
                return Message{completed_opcode, std::exchange(fragments_, {})};
            }
        } else if ((opcode == Opcode::text || opcode == Opcode::binary) && !fragment_opcode_) {
            if (final) {
                if (opcode == Opcode::text && !core::valid_utf8(payload)) {
                    return RpcError{RpcErrorKind::websocket};
                }
                return Message{opcode, std::string(payload)};
            }
            fragment_opcode_ = opcode;
            fragments_ = payload;
        } else {
            return RpcError{RpcErrorKind::websocket};
        }
    }
}

Result<void, RpcError> WebSocket::send(Opcode opcode, std::string_view payload,
                                       Deadline deadline, RpcErrorKind timeout_kind) {
    if (auto drained = flush(deadline, timeout_kind); !drained) {
        return drained.error();
    }
    std::array<std::uint8_t, 4> mask{};
    if (!random_bytes(mask)) {
        return RpcError{RpcErrorKind::websocket};
    }
    outgoing_.reserve(payload.size() + 14);
    outgoing_ += static_cast<char>(0x80U | static_cast<unsigned int>(opcode));
    if (payload.size() <= 125) {
        outgoing_ += static_cast<char>(0x80U | payload.size());
    } else if (payload.size() <= 0xffffU) {
        outgoing_ += static_cast<char>(0xfeU);
        append_big_endian(outgoing_, payload.size(), 2);
    } else {
        outgoing_ += static_cast<char>(0xffU);
        append_big_endian(outgoing_, payload.size(), 8);
    }
    for (const auto byte : mask) {
        outgoing_ += static_cast<char>(byte);
    }
    for (std::size_t i = 0; i < payload.size(); ++i) {
        outgoing_ += static_cast<char>(byte_at(payload, i) ^ mask[i % mask.size()]);
    }
    return flush(deadline, timeout_kind);
}

Result<void, RpcError> WebSocket::flush(Deadline deadline, RpcErrorKind timeout_kind) {
#if defined(__APPLE__)
    constexpr int send_flags = 0;  // SO_NOSIGPIPE was set before the upgrade.
#else
    constexpr int send_flags = MSG_NOSIGNAL;
#endif
    while (outgoing_offset_ < outgoing_.size()) {
        if (SteadyClock::now() >= deadline) {
            return RpcError{timeout_kind};
        }
        const auto count = ::send(descriptor_.get(), outgoing_.data() + outgoing_offset_,
                                  outgoing_.size() - outgoing_offset_, send_flags);
        if (count > 0) {
            outgoing_offset_ += static_cast<std::size_t>(count);
            continue;
        }
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
            return RpcError{RpcErrorKind::websocket, os_error(count == 0 ? EPIPE : errno)};
        }
        const auto ready = wait_ready(descriptor_.get(), POLLOUT, deadline,
                                      timeout_kind, RpcErrorKind::websocket);
        if (!ready) {
            return ready.error();
        }
    }
    outgoing_.clear();
    outgoing_offset_ = 0;
    return {};
}

}  // namespace watchdog::io::detail

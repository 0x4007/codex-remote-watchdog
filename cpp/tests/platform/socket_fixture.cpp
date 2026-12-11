#include "socket_fixture.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <charconv>
#include <cstring>
#include <fcntl.h>
#include <openssl/evp.h>
#include <poll.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace watchdog::platform::tests {
namespace {

void expect(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

bool read_exact(int fd, char* buf, std::size_t size) {
    while (size) {
        const auto n = ::recv(fd, buf, size, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        size -= static_cast<std::size_t>(n);
        buf += n;
    }
    return true;
}

bool send_all(int fd, std::string_view bytes) {
#if defined(__APPLE__)
    constexpr int send_flags = 0;  // SO_NOSIGPIPE is set on accepted sockets.
#else
    constexpr int send_flags = MSG_NOSIGNAL;
#endif
    while (!bytes.empty()) {
        const auto n = ::send(fd, bytes.data(), bytes.size(), send_flags);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes.remove_prefix(static_cast<std::size_t>(n));
    }
    return true;
}

std::optional<std::string> header_block(int fd) {
    std::string headers;
    while (headers.size() < 64 * 1024 && !headers.ends_with("\r\n\r\n")) {
        char c = 0;
        if (!read_exact(fd, &c, 1)) return std::nullopt;
        headers += c;
    }
    expect(headers.ends_with("\r\n\r\n"), "oversized fixture headers");
    return headers;
}

std::string_view header_value(std::string_view request, std::string_view lower_key) {
    while (!request.empty()) {
        const auto eol = request.find("\r\n");
        if (eol == std::string_view::npos) break;
        const auto line = request.substr(0, eol);
        request.remove_prefix(eol + 2);
        const auto colon = line.find(':');
        if (colon == std::string_view::npos || colon != lower_key.size()) continue;
        if (!std::ranges::equal(line.substr(0, colon), lower_key, [](char a, char b) {
                return std::tolower(static_cast<unsigned char>(a)) == b;
            })) continue;
        auto value = line.substr(colon + 1);
        while (value.starts_with(' ') || value.starts_with('\t')) value.remove_prefix(1);
        return value;
    }
    return {};
}

bool upgrade(int fd) {
    auto request = header_block(fd);
    if (!request) return false;
    const auto key = header_value(*request, "sec-websocket-key");
    expect(key.size() == 24, "missing fixture websocket key");
    const auto challenge = std::string(key) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    std::array<unsigned char, 20> digest{};
    unsigned size = 0;
    expect(EVP_Digest(challenge.data(), challenge.size(), digest.data(), &size,
                      EVP_sha1(), nullptr) == 1 && size == digest.size(), "websocket fixture SHA1");
    std::array<unsigned char, 29> base64{};
    expect(EVP_EncodeBlock(base64.data(), digest.data(), 20) == 28, "websocket fixture base64");
    return send_all(fd, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                        "Upgrade: websocket\r\nSec-WebSocket-Accept: " +
                        std::string(reinterpret_cast<const char*>(base64.data()), 28) + "\r\n\r\n");
}

std::optional<std::string> read_frame(int fd) {
    std::array<char, 2> header{};
    if (!read_exact(fd, header.data(), 2)) return std::nullopt;
    const auto opcode = static_cast<unsigned char>(header[0]) & 15U;
    if (opcode == 8) return std::nullopt;
    expect(opcode == 1 && (static_cast<unsigned char>(header[1]) & 128U), "fixture client text frame");
    std::size_t n = static_cast<unsigned char>(header[1]) & 127U;
    if (n >= 126) {
        const auto count = n == 126 ? 2U : 8U;
        n = 0;
        for (unsigned i = 0; i < count; ++i) {
            char byte = 0;
            if (!read_exact(fd, &byte, 1)) return std::nullopt;
            n = (n << 8U) | static_cast<unsigned char>(byte);
        }
    }
    expect(n <= 256 * 1024, "oversized fixture websocket frame");
    std::array<char, 4> mask{};
    std::string body(n, '\0');
    if (!read_exact(fd, mask.data(), mask.size()) || !read_exact(fd, body.data(), n)) return std::nullopt;
    for (std::size_t i = 0; i < n; ++i) body[i] ^= mask[i % mask.size()];
    return body;
}

bool write_frame(int fd, std::string_view text) {
    std::string header(1, static_cast<char>(0x81));
    if (text.size() < 126) header.push_back(static_cast<char>(text.size()));
    else {
        const bool wide = text.size() > 65'535;
        header.push_back(static_cast<char>(wide ? 127 : 126));
        for (int shift = wide ? 56 : 8; shift >= 0; shift -= 8) {
            header.push_back(static_cast<char>((static_cast<std::uint64_t>(text.size()) >> shift) & 255U));
        }
    }
    return send_all(fd, header) && send_all(fd, text);
}

io::UniqueFd accept_one(int fd, const std::atomic_bool& stopping) {
    while (!stopping.load()) {
        pollfd ready{fd, POLLIN, 0};
        const auto status = ::poll(&ready, 1, 20);
        if (status < 0 && errno == EINTR) continue;
        expect(status >= 0, "poll fixture listener");
        if (status == 0) continue;
        io::UniqueFd client(::accept(fd, nullptr, nullptr));
        if (!client && errno == EINTR) continue;
        expect(bool(client), "accept fixture connection");
#if defined(__APPLE__)
        const int enabled = 1;
        expect(::setsockopt(client.get(), SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) == 0,
               "fixture no-SIGPIPE setup");
#endif
        timeval timeout{3, 0};
        expect(::setsockopt(client.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
               ::setsockopt(client.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
               "fixture timeout setup");
        return client;
    }
    return io::UniqueFd{};
}

void close_listener(io::UniqueFd& listener, std::atomic_bool& stopping, std::future<void>& server) {
    stopping.store(true);
    if (server.valid()) server.get();
    listener.reset();
}
}  // namespace

io::UniqueFd unix_listener(const fs::path& path) {
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const auto& name = path.native();
    expect(name.size() < sizeof(addr.sun_path), "Unix fixture path too long");
    std::memcpy(addr.sun_path, name.c_str(), name.size() + 1);
    const auto len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + name.size() + 1);
#ifdef __APPLE__
    addr.sun_len = static_cast<decltype(addr.sun_len)>(len);
#endif
    io::UniqueFd listener(::socket(AF_UNIX, SOCK_STREAM, 0));
    expect(bool(listener) && ::bind(listener.get(), reinterpret_cast<sockaddr*>(&addr), len) == 0 &&
           ::listen(listener.get(), 8) == 0, "bind Unix fixture");
    return listener;
}

DaemonSocketFixture::DaemonSocketFixture(std::atomic<std::uint32_t>& next_marker) {
    for (;;) {
        const auto marker = next_marker.fetch_add(1, std::memory_order_relaxed);
        expect(valid_platform_pid(marker), "synthetic daemon marker limit");
        directory = fs::path("/tmp") / ("codex-daemon-" + std::to_string(marker));
        if (::mkdir(directory.c_str(), 0700) == 0) {
            break;
        }
        expect(errno == EEXIST, "create synthetic daemon directory");
    }
    struct stat info{};
    if (::chmod(directory.c_str(), 0700) != 0 || ::lstat(directory.c_str(), &info) != 0) {
        ::rmdir(directory.c_str());
        throw std::runtime_error("inspect synthetic daemon directory");
    }
    device_ = info.st_dev;
    inode_ = info.st_ino;
    socket = directory / "0123456789abcdef0123456789abcdef";
}

DaemonSocketFixture::~DaemonSocketFixture() {
    struct stat info{};
    if (::lstat(directory.c_str(), &info) == 0 && info.st_dev == device_ && info.st_ino == inode_ &&
        info.st_uid == ::geteuid() && S_ISDIR(info.st_mode)) {
        ::unlink(socket.c_str());
        ::rmdir(directory.c_str());
    }
}

RpcFixture::RpcFixture(const fs::path& path, Handler handler, Notifications notifications)
    : listener_(unix_listener(path)),
      server_(std::async(std::launch::async,
          [this, handler = std::move(handler), notifications = std::move(notifications)] {
              serve(handler, notifications);
          })) {}
RpcFixture::~RpcFixture() { stopping_.store(true); if (server_.valid()) server_.wait(); }
void RpcFixture::finish() { close_listener(listener_, stopping_, server_); }

void RpcFixture::serve(const Handler& handler, const Notifications& notifications) {
    while (auto client = accept_one(listener_.get(), stopping_)) {
        ++accepts_;
        if (!upgrade(client.get())) continue;
        while (auto frame = read_frame(client.get())) {
            auto request = core::parse_json(*frame);
            expect(bool(request), "invalid JSON in fixture request");
            auto result = handler(*request);
            if (const auto* id_value = request->get("id")) {
                const auto reply = core::serialize_json(core::JsonObject{{"id", *id_value}, {"result", result}});
                if (!write_frame(client.get(), reply)) break;
                if (notifications && !std::ranges::all_of(notifications(*request), [&](const auto& notice) {
                        return write_frame(client.get(), core::serialize_json(notice));
                    })) break;
            }
        }
    }
}

HttpFixture::HttpFixture(Handler handler) : listener_(::socket(AF_INET, SOCK_STREAM, 0)) {
    expect(bool(listener_), "create loopback fixture");
    int reuse = 1;
    expect(::setsockopt(listener_.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) == 0, "fixture reuse");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(addr);
    expect(::bind(listener_.get(), reinterpret_cast<sockaddr*>(&addr), len) == 0 &&
           ::getsockname(listener_.get(), reinterpret_cast<sockaddr*>(&addr), &len) == 0 &&
           ::listen(listener_.get(), 8) == 0, "bind loopback fixture");
    port_ = ntohs(addr.sin_port);
    server_ = std::async(std::launch::async, [this, handler = std::move(handler)] { serve(handler); });
}
HttpFixture::~HttpFixture() { stopping_.store(true); if (server_.valid()) server_.wait(); }
void HttpFixture::finish() { close_listener(listener_, stopping_, server_); }
std::string HttpFixture::base() const { return "http://127.0.0.1:" + std::to_string(port_); }

void HttpFixture::serve(const Handler& handler) {
    while (auto client = accept_one(listener_.get(), stopping_)) {
        ++accepts_;
        auto request = header_block(client.get());
        if (!request) continue;
        auto size_text = header_value(*request, "content-length");
        if (!size_text.empty()) {
            std::size_t size = 0;
            const auto [end, ec] = std::from_chars(size_text.data(), size_text.data() + size_text.size(), size);
            expect(ec == std::errc{} && end == size_text.data() + size_text.size() && size <= 256 * 1024,
                   "invalid fixture request body size");
            std::string body(size, '\0');
            if (!read_exact(client.get(), body.data(), size)) continue;
            *request += body;
        }
        ++requests_;
        send_all(client.get(), handler(*request));
    }
}

std::string http_response(unsigned status, std::string_view body, bool chunked) {
    std::string result = "HTTP/1.1 " + std::to_string(status) + " Fixture\r\ncontent-type: application/json\r\n";
    if (chunked) {
        std::ostringstream length;
        length << std::hex << body.size();
        result += "transfer-encoding: chunked\r\nconnection: close\r\n\r\n";
        if (!body.empty()) result += length.str() + "\r\n" + std::string(body) + "\r\n";
        return result + "0\r\n\r\n";
    }
    return result + "content-length: " + std::to_string(body.size()) + "\r\nconnection: close\r\n\r\n" + std::string(body);
}

}  // namespace watchdog::platform::tests

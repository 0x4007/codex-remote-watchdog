#include "support_test.hpp"

#include <array>
#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <unistd.h>

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>

#if defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#else
#include <openssl/evp.h>
#endif

namespace watchdog::helper::test {
namespace {

using namespace std::chrono_literals;
namespace fs = std::filesystem;

std::string accept_key(std::string challenge) {
    challenge += "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    std::array<std::uint8_t, 20> digest{};
#if defined(__APPLE__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    expect(::CC_SHA1(challenge.data(), static_cast<CC_LONG>(challenge.size()), digest.data()), "SHA-1 failed");
#pragma clang diagnostic pop
#else
    unsigned int size = 0;
    expect(::EVP_Digest(challenge.data(), challenge.size(), digest.data(), &size, EVP_sha1(), nullptr) == 1 &&
           size == digest.size(), "SHA-1 failed");
#endif
    return encode_base64(digest);
}

std::pair<sockaddr_un, socklen_t> socket_address(const fs::path& path) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const auto& native = path.native();
    expect(native.size() < sizeof(address.sun_path), "Unix fixture path is too long");
    native.copy(address.sun_path, native.size());
    const auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + native.size() + 1);
#if defined(__APPLE__)
    address.sun_len = static_cast<decltype(address.sun_len)>(length);
#endif
    return {address, length};
}

void run_peer(io::UniqueFd socket, const PeerHandler& handler) {
    Peer peer(std::move(socket));
    peer.upgrade();
    handler(peer);
}

}  // namespace

void expect(bool condition, const char* detail) {
    if (!condition) {
        throw std::runtime_error(detail);
    }
}

TempHome::TempHome(std::string_view prefix) {
    auto pattern = std::string("/tmp/") + std::string(prefix) + "XXXXXX";
    expect(::mkdtemp(pattern.data()) != nullptr, "create fixture home");
    path_ = pattern;
}

TempHome::~TempHome() {
    std::error_code error;
    fs::remove_all(path_, error);
}

core::Result<core::HelperRun, core::RuntimeError> FixtureRuntime::run_helper(core::ExecutionTarget,
    const core::HelperRequest&, std::chrono::milliseconds) {
    return core::RuntimeError::denied;
}

core::Result<core::HttpReply, core::RuntimeError> FixtureRuntime::network(const core::NetworkRequest&) {
    return core::RuntimeError::denied;
}

Peer::Peer(io::UniqueFd socket) : socket_(std::move(socket)) {
    const timeval timeout{2, 0};
    expect(::setsockopt(socket_.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0,
           "fixture receive timeout setup failed");
    expect(::setsockopt(socket_.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
           "fixture send timeout setup failed");
#if defined(__APPLE__)
    const int enabled = 1;
    expect(::setsockopt(socket_.get(), SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) == 0,
           "fixture SIGPIPE setup failed");
#endif
}

void Peer::upgrade() {
    std::string request;
    while (!request.ends_with("\r\n\r\n")) {
        expect(request.size() < 2048, "invalid fixture upgrade request");
        request += receive_bytes(1);
    }
    expect(request.starts_with("GET / HTTP/1.1\r\n"), "incorrect upgrade URI");
    expect(request.find("\r\nHost: localhost\r\n") != std::string::npos, "incorrect Host header");
    expect(request.find("Sec-WebSocket-Extensions:") == std::string::npos, "extensions requested");
    constexpr std::string_view key_line = "\r\nSec-WebSocket-Key: ";
    const auto start = request.find(key_line);
    expect(start != std::string::npos, "missing WebSocket key");
    const auto offset = start + key_line.size();
    const auto end = request.find("\r\n", offset);
    expect(end != std::string::npos && end - offset == 24, "invalid WebSocket key");
    send_bytes("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
               "Upgrade: websocket\r\nSec-WebSocket-Accept: " + accept_key(request.substr(offset, 24)) + "\r\n\r\n");
}

std::optional<core::Json> Peer::next_request() {
    auto [opcode, payload] = frame();
    if (opcode == 8) {
        return std::nullopt;
    }
    expect(opcode == 1, "expected a text frame");
    return parse(payload);
}

core::Json Peer::expect_method(std::string_view method) {
    auto request = next_request();
    expect(request && field(*request, "method") == core::Json(method), "unexpected fixture RPC method");
    return std::move(*request);
}

void Peer::send(const core::Json& value) {
    const auto payload = core::serialize_json(value);
    expect(payload.size() < 4096, "fixture response exceeds allowed size");
    std::string header(1, static_cast<char>(0x81));
    if (payload.size() < 126) {
        header += static_cast<char>(payload.size());
    } else {
        header += static_cast<char>(126);
        header += static_cast<char>(payload.size() >> 8U);
        header += static_cast<char>(payload.size() & 0xffU);
    }
    send_bytes(header);
    send_bytes(payload);
}

void Peer::respond(const core::Json& request, core::Json result) {
    send(core::JsonObject{{"id", field(request, "id")}, {"result", std::move(result)}});
}

void Peer::expect_close() {
    expect(!next_request(), "fixture RPC session did not close");
}

std::pair<std::uint8_t, std::string> Peer::frame() {
    const auto header = receive_bytes(2);
    const auto first = static_cast<std::uint8_t>(header[0]);
    const auto second = static_cast<std::uint8_t>(header[1]);
    expect((first & 0xf0U) == 0x80U && (second & 0x80U) != 0, "invalid client frame header");
    std::size_t size = second & 0x7fU;
    if (size >= 126) {
        expect(size == 126, "fixture request exceeds allowed size");
        const auto encoded = receive_bytes(2);
        size = (static_cast<std::size_t>(static_cast<unsigned char>(encoded[0])) << 8U) |
               static_cast<unsigned char>(encoded[1]);
    }
    expect(size < 4096, "fixture request exceeds allowed size");
    const auto mask = receive_bytes(4);
    auto payload = receive_bytes(size);
    for (std::size_t i = 0; i < size; ++i) {
        payload[i] = static_cast<char>(payload[i] ^ mask[i % 4]);
    }
    return {static_cast<std::uint8_t>(first & 0xfU), std::move(payload)};
}

std::string Peer::receive_bytes(std::size_t size) {
    std::string result(size, '\0');
    std::size_t offset = 0;
    while (offset < result.size()) {
        const auto received = ::recv(socket_.get(), result.data() + offset, result.size() - offset, 0);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        expect(received > 0, "fixture peer disconnected or timed out");
        offset += static_cast<std::size_t>(received);
    }
    return result;
}

void Peer::send_bytes(std::string_view bytes) {
#if defined(__APPLE__)
    constexpr int flags = 0;
#else
    constexpr int flags = MSG_NOSIGNAL;
#endif
    while (!bytes.empty()) {
        const auto count = ::send(socket_.get(), bytes.data(), bytes.size(), flags);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        expect(count > 0, "fixture WebSocket send failed");
        bytes.remove_prefix(static_cast<std::size_t>(count));
    }
}

RpcPair rpc_pair(PeerHandler handler) {
    std::array<int, 2> sockets{};
    expect(::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets.data()) == 0, "create fixture Unix pair");
    io::UniqueFd client(sockets[0]);
    io::UniqueFd peer(sockets[1]);
    return {std::async(std::launch::async, run_peer, std::move(peer), std::move(handler)), std::move(client)};
}

io::UniqueFd bind_socket(const fs::path& path) {
    fs::create_directories(path.parent_path());
    io::UniqueFd socket(::socket(AF_UNIX, SOCK_STREAM, 0));
    expect(static_cast<bool>(socket), "create fixture Unix socket");
    const auto [address, length] = socket_address(path);
    expect(::bind(socket.get(), reinterpret_cast<const sockaddr*>(&address), length) == 0,
           "bind fixture Unix socket");
    expect(::listen(socket.get(), 1) == 0, "listen fixture Unix socket");
    return socket;
}

RpcPair listen_socket(const fs::path& path, PeerHandler handler) {
    auto listener = bind_socket(path);
    io::UniqueFd client(::socket(AF_UNIX, SOCK_STREAM, 0));
    expect(static_cast<bool>(client), "create fixture Unix client");
    const auto [address, length] = socket_address(path);
    expect(::connect(client.get(), reinterpret_cast<const sockaddr*>(&address), length) == 0,
           "connect fixture Unix client");
    auto server = std::async(std::launch::async, [listener = std::move(listener), handler = std::move(handler)] {
        pollfd ready{listener.get(), POLLIN, 0};
        expect(::poll(&ready, 1, 2000) == 1, "fixture listener timed out");
        io::UniqueFd accepted(::accept(listener.get(), nullptr, nullptr));
        expect(static_cast<bool>(accepted), "accept fixture Unix connection");
        run_peer(std::move(accepted), handler);
    });
    return {std::move(server), std::move(client)};
}

core::Result<std::unique_ptr<core::RpcPort>, core::RuntimeError> open_rpc(io::UniqueFd stream) {
    if (!stream) {
        return core::RuntimeError::denied;
    }
    auto session = io::RpcSession::from_stream(std::move(stream), {2s, 2s, 2s, 2s});
    if (!session) {
        return core::RuntimeError::protocol;
    }
    return std::unique_ptr<core::RpcPort>(std::make_unique<io::RpcSession>(std::move(*session)));
}

std::string encode_base64(std::span<const std::uint8_t> input) {
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    unsigned int bits = 0;
    unsigned int bit_count = 0;
    std::string result;
    for (const auto byte : input) {
        bits = (bits << 8U) | byte;
        bit_count += 8;
        while (bit_count >= 6) {
            bit_count -= 6;
            result += alphabet[(bits >> bit_count) & 63U];
        }
    }
    if (bit_count != 0) {
        result += alphabet[(bits << (6U - bit_count)) & 63U];
    }
    while (result.size() % 4 != 0) {
        result += '=';
    }
    return result;
}

std::vector<std::uint8_t> bytes(std::string_view text) {
    return {text.begin(), text.end()};
}

core::ProcessOutput output(int code, std::string_view stdout_text) {
    return {code, false, bytes(stdout_text), {}, false, false, 1};
}

core::Json parse(std::string_view input) {
    auto result = core::parse_json(input);
    expect(static_cast<bool>(result), "parse fixture JSON");
    return std::move(*result);
}

const core::Json& field(const core::JsonObject& object, std::string_view key) {
    const auto* result = core::find(object, key);
    expect(result != nullptr, "missing fixture JSON member");
    return *result;
}

const core::Json& field(const core::Json& value, std::string_view key) {
    const auto* result = value.get(key);
    expect(result != nullptr, "missing fixture JSON member");
    return *result;
}

fs::path published_socket(const fs::path& home) {
    return home / ".codex/app-server-control/app-server-control.sock";
}

void write_fixture(const fs::path& path, std::string_view text) {
    fs::create_directories(path.parent_path());
    std::ofstream file(path, std::ios::binary);
    file.write(text.data(), static_cast<std::streamsize>(text.size()));
    file.close();
    expect(static_cast<bool>(file), "write fixture file");
}

std::string read_fixture(const fs::path& path) {
    const std::ifstream checked(path, std::ios::binary);
    expect(static_cast<bool>(checked), "open fixture file");
    return {std::istreambuf_iterator<char>(checked.rdbuf()), std::istreambuf_iterator<char>()};
}

}  // namespace watchdog::helper::test

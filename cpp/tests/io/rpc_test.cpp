#include <doctest.h>

#include "watchdog/io/rpc.hpp"

#include <array>
#include <chrono>
#include <cstdlib>
#include <unistd.h>
#include <future>
#include <stdexcept>
#include <thread>

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>

#if defined(WATCHDOG_IO_USE_OPENSSL)
#include <openssl/evp.h>
#else
#include <CommonCrypto/CommonDigest.h>
#endif

namespace {

using watchdog::core::ClientInfo;
using watchdog::core::Json;
using watchdog::core::JsonObject;
using watchdog::core::RpcErrorKind;
using watchdog::io::RpcDeadlines;
using watchdog::io::RpcSession;
using watchdog::io::UniqueFd;
using watchdog::io::WS_MAX_MESSAGE_BYTES;
using namespace std::chrono_literals;

void expect(bool condition, const char* context) {
    if (!condition) {
        throw std::runtime_error(context);
    }
}

std::string accept_key(std::string challenge) {
    challenge += "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    std::array<unsigned char, 20> digest{};
#if defined(WATCHDOG_IO_USE_OPENSSL)
    unsigned int digest_size = 0;
    expect(::EVP_Digest(challenge.data(), challenge.size(), digest.data(), &digest_size,
                        EVP_sha1(), nullptr) == 1 && digest_size == digest.size(), "SHA-1 failed");
    std::array<unsigned char, 29> encoded{};
    const int length = ::EVP_EncodeBlock(encoded.data(), digest.data(), static_cast<int>(digest.size()));
    expect(length == 28, "base64 failed");
    return {reinterpret_cast<const char*>(encoded.data()), static_cast<std::size_t>(length)};
#else
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    expect(::CC_SHA1(challenge.data(), static_cast<CC_LONG>(challenge.size()), digest.data()) != nullptr,
           "SHA-1 failed");
#pragma clang diagnostic pop
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    unsigned int bits = 0;
    unsigned int bit_count = 0;
    std::string encoded;
    for (const auto byte : digest) {
        bits = (bits << 8) | byte;
        bit_count += 8;
        while (bit_count >= 6) {
            bit_count -= 6;
            encoded += alphabet[(bits >> bit_count) & 63U];
        }
    }
    expect(bit_count == 4, "base64 remainder");
    encoded += alphabet[(bits << 2) & 63U];
    encoded += '=';
    return encoded;
#endif
}

std::pair<sockaddr_un, socklen_t> socket_address(const std::filesystem::path& path) {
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

struct Frame {
    std::uint8_t opcode;
    std::string payload;
};

// Independent fixture peer. It reads a client's upgrade request and masked
// frames over an actual Unix stream, and emits the server fixture bytes.
class Peer {
public:
    explicit Peer(UniqueFd socket) : socket_(std::move(socket)) {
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

    void upgrade(bool inspect_request = false) {
        const auto request = read_http_headers();
        expect(request.starts_with("GET / HTTP/1.1\r\n"), "incorrect upgrade URI");
        if (inspect_request) {
            expect(request.find("\r\nHost: localhost\r\n") != std::string::npos, "incorrect Host header");
            expect(request.find("Sec-WebSocket-Extensions:") == std::string::npos, "extensions requested");
        }
        constexpr std::string_view key_line = "\r\nSec-WebSocket-Key: ";
        const auto start = request.find(key_line);
        expect(start != std::string::npos, "missing WebSocket key");
        const auto offset = start + key_line.size();
        const auto end = request.find("\r\n", offset);
        expect(end != std::string::npos && end - offset == 24, "invalid WebSocket key");
        const auto accept = accept_key(request.substr(offset, end - offset));
        expect(send_bytes("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                          "Upgrade: websocket\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"),
               "fixture upgrade response failed");
    }

    std::string read_http_headers() {
        std::string request;
        while (!request.ends_with("\r\n\r\n")) {
            expect(request.size() < 2048, "invalid fixture upgrade request");
            request += read_bytes(1);
        }
        return request;
    }

    std::string read_text() {
        auto frame = read_frame();
        expect(frame.opcode == 1, "expected a text frame");
        return frame.payload;
    }

    Frame read_frame() {
        const auto header = read_bytes(2);
        const auto first = static_cast<std::uint8_t>(header[0]);
        const auto second = static_cast<std::uint8_t>(header[1]);
        expect((first & 0xf0U) == 0x80U && (second & 0x80U) != 0, "invalid client frame header");
        std::size_t size = second & 0x7fU;
        if (size >= 126) {
            const auto encoded = read_bytes(size == 126 ? 2 : 8);
            size = 0;
            for (const auto byte : encoded) {
                size = (size << 8) | static_cast<std::uint8_t>(byte);
            }
        }
        expect(size < 4096, "fixture request exceeds allowed size");
        const auto mask = read_bytes(4);
        auto payload = read_bytes(size);
        for (std::size_t i = 0; i < size; ++i) {
            payload[i] = static_cast<char>(payload[i] ^ mask[i % 4]);
        }
        return {static_cast<std::uint8_t>(first & 0xfU), std::move(payload)};
    }

    bool send_frame(std::uint8_t opcode, std::string_view payload, bool final = true) {
        std::string header{static_cast<char>((final ? 0x80U : 0U) | opcode)};
        if (payload.size() <= 125) {
            header += static_cast<char>(payload.size());
        } else {
            const auto count = payload.size() <= 0xffffU ? 2 : 8;
            header += static_cast<char>(count == 2 ? 126 : 127);
            for (int shift = (count - 1) * 8; shift >= 0; shift -= 8) {
                header += static_cast<char>((payload.size() >> shift) & 0xffU);
            }
        }
        return send_bytes(header) && send_bytes(payload);
    }

    void send_text(std::string_view text) {
        expect(send_frame(1, text), "fixture text response failed");
    }

    bool send_bytes(std::string_view bytes) {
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
            if (count <= 0) {
                return false;
            }
            bytes.remove_prefix(static_cast<std::size_t>(count));
        }
        return true;
    }

private:
    std::string read_bytes(std::size_t count) {
        std::string data(count, '\0');
        std::size_t offset = 0;
        while (offset < count) {
            const auto received = ::recv(socket_.get(), data.data() + offset, count - offset, 0);
            if (received < 0 && errno == EINTR) {
                continue;
            }
            expect(received > 0, "fixture peer disconnected or timeout");
            offset += static_cast<std::size_t>(received);
        }
        return data;
    }

    UniqueFd socket_;
};

class UnixFixture {
public:
    explicit UnixFixture(std::string_view filename) : path_(directory_ / filename),
                                                       listener_(::socket(AF_UNIX, SOCK_STREAM, 0)) {
        expect(static_cast<bool>(listener_), "could not create fixture socket");
        const auto [address, length] = socket_address(path_);
        if (::bind(listener_.get(), reinterpret_cast<const sockaddr*>(&address), length) != 0 ||
            ::listen(listener_.get(), 1) != 0) {
            cleanup();
            throw std::runtime_error("could not bind fixture socket");
        }
    }

    ~UnixFixture() { cleanup(); }

    template <typename Handler>
    std::future<void> serve(Handler handler) {
        return std::async(std::launch::async, [this, handler = std::move(handler)] {
            pollfd ready{listener_.get(), POLLIN, 0};
            expect(::poll(&ready, 1, 2000) == 1, "fixture listener timeout");
            UniqueFd accepted(::accept(listener_.get(), nullptr, nullptr));
            expect(static_cast<bool>(accepted), "fixture accept failed");
            Peer peer(std::move(accepted));
            handler(peer);
        });
    }

    const std::filesystem::path& path() const noexcept { return path_; }

    UniqueFd connect_raw() const {
        UniqueFd stream(::socket(AF_UNIX, SOCK_STREAM, 0));
        expect(static_cast<bool>(stream), "could not create supplied fixture socket");
        const auto [address, length] = socket_address(path_);
        expect(::connect(stream.get(), reinterpret_cast<const sockaddr*>(&address), length) == 0,
               "could not connect supplied fixture socket");
        return stream;
    }

private:
    static std::filesystem::path create_directory() {
        char relative[] = "wd-rpc-XXXXXX";
        const auto* name = ::mkdtemp(relative);
        expect(name != nullptr, "could not create fixture directory");
        return name;
    }

    void cleanup() noexcept {
        listener_.reset();
        std::error_code error;
        std::filesystem::remove_all(directory_, error);
    }

    std::filesystem::path directory_ = create_directory();
    std::filesystem::path path_;
    UniqueFd listener_;
};

}  // namespace

TEST_CASE("real_unix_upgrade_uses_localhost_without_extensions_and_preserves_rpc_order") {
    UnixFixture fixture("control.sock");
    auto server = fixture.serve([](Peer& peer) {
        peer.upgrade(true);
        expect(peer.read_text() ==
               R"({"id":1,"method":"initialize","params":{"capabilities":{"experimentalApi":true},"clientInfo":{"name":"watchdog-fixture","title":null,"version":"1.0.0"}}})",
               "incorrect initialize frame");
        peer.send_text(R"({"id":1,"result":{"codexHome":"/fixture/codex","futureField":true}})");
        expect(peer.read_text() == R"({"method":"initialized"})", "incorrect initialized frame");
        peer.send_text(R"({"method":"account/updated","params":{"authMode":"chatgptAuthTokens"}})");
        expect(peer.read_text() == R"({"id":2,"method":"account/read","params":{"refreshToken":true}})",
               "incorrect account/read frame");
        peer.send_text(R"({"id":2,"result":{"account":{"planType":"fixture"}}})");
        expect(peer.read_frame().opcode == 8, "expected close frame");
    });
    auto session = RpcSession::connect_unix(fixture.path());
    REQUIRE(session.has_value());
    const auto initialized = session->initialize(ClientInfo{"watchdog-fixture", "1.0.0", std::nullopt});
    REQUIRE(initialized.has_value());
    CHECK_EQ(initialized->codex_home, "/fixture/codex");
    REQUIRE(watchdog::core::find(initialized->extra, "futureField") != nullptr);
    CHECK_EQ(*watchdog::core::find(initialized->extra, "futureField"), Json(true));

    const auto account = session->request("account/read", JsonObject{{"refreshToken", true}});
    REQUIRE(account.has_value());
    REQUIRE(account->get("account") != nullptr);
    REQUIRE(account->get("account")->get("planType") != nullptr);
    CHECK_EQ(*account->get("account")->get("planType"), Json("fixture"));
    REQUIRE_EQ(session->notifications().size(), 1);
    CHECK_EQ(session->notifications()[0].method, "account/updated");
    session->close();
    server.get();
}

TEST_CASE("jsonrpc_null_member_is_rejected_like_the_rust_protocol") {
    UnixFixture fixture("jsonrpc.sock");
    auto server = fixture.serve([](Peer& peer) {
        peer.upgrade();
        static_cast<void>(peer.read_text());
        peer.send_text(R"({"id":1,"result":{},"jsonrpc":null})");
    });
    auto session = RpcSession::connect_unix(fixture.path());
    REQUIRE(session.has_value());
    const auto result = session->request("initialize", JsonObject{});
    REQUIRE_FALSE(result.has_value());
    CHECK_EQ(result.error().kind, RpcErrorKind::framing);
    session->close();
    server.get();
}

TEST_CASE("read_deadline_terminates_a_stalled_unix_fixture") {
    UnixFixture fixture("deadline.sock");
    auto server = fixture.serve([](Peer& peer) {
        peer.upgrade();
        static_cast<void>(peer.read_text());
        std::this_thread::sleep_for(300ms);
    });
    auto session = RpcSession::connect_unix(fixture.path(), RpcDeadlines{.read = 40ms});
    REQUIRE(session.has_value());
    const auto result = session->request("initialize", JsonObject{});
    REQUIRE_FALSE(result.has_value());
    CHECK_EQ(result.error().kind, RpcErrorKind::read_timeout);
    session->close();
    server.get();
}

TEST_CASE("disconnect_is_reported_not_hung") {
    UnixFixture fixture("disconnect.sock");
    auto server = fixture.serve([](Peer& peer) {
        peer.upgrade();
        static_cast<void>(peer.read_text());
    });
    auto session = RpcSession::connect_unix(fixture.path());
    REQUIRE(session.has_value());
    const auto result = session->request("initialize", JsonObject{});
    REQUIRE_FALSE(result.has_value());
    const auto kind = result.error().kind;
    CHECK((kind == RpcErrorKind::eof || kind == RpcErrorKind::io || kind == RpcErrorKind::websocket));
    session->close();
    server.get();
}

TEST_CASE("oversized_inbound_message_is_a_protocol_error") {
    UnixFixture fixture("oversized.sock");
    auto server = fixture.serve([](Peer& peer) {
        peer.upgrade();
        static_cast<void>(peer.read_text());
        static_cast<void>(peer.send_frame(1, std::string(WS_MAX_MESSAGE_BYTES + 1, 'x')));
    });
    auto session = RpcSession::connect_unix(fixture.path());
    REQUIRE(session.has_value());
    const auto result = session->request("initialize", JsonObject{});
    REQUIRE_FALSE(result.has_value());
    CHECK_EQ(result.error().kind, RpcErrorKind::websocket);
    session->close();
    server.get();
}

TEST_CASE("from_stream_uses_the_same_upgrade_with_a_broker_supplied_capability") {
    UnixFixture fixture("supplied.sock");
    auto server = fixture.serve([](Peer& peer) {
        peer.upgrade();
        expect(peer.read_text() == R"({"id":1,"method":"initialize","params":{"clientInfo":{"name":"fixture"}}})",
               "incorrect initialize ID or fields");
        peer.send_text(R"({"id":1,"result":{"codexHome":"/fixture/supplied"}})");
        expect(peer.read_frame().opcode == 8, "expected supplied capability close");
    });
    auto session = RpcSession::from_stream(fixture.connect_raw());
    REQUIRE(session.has_value());
    const auto result = session->request("initialize", JsonObject{{"clientInfo", JsonObject{{"name", "fixture"}}}});
    REQUIRE(result.has_value());
    REQUIRE(result->get("codexHome") != nullptr);
    CHECK_EQ(*result->get("codexHome"), Json("/fixture/supplied"));
    session->close();
    server.get();
}

TEST_CASE("busy_notifications_ids_and_ping_pong_do_not_extend_request_deadline") {
    UnixFixture fixture("busy.sock");
    auto server = fixture.serve([](Peer& peer) {
        peer.upgrade();
        expect(peer.read_text() == R"({"id":1,"method":"fixture/read","params":{}})", "unexpected read");
        for (int index = 0; index < 30; ++index) {
            bool sent = false;
            const std::string payload(1, static_cast<char>(index));
            switch (index % 4) {
            case 0:
                sent = peer.send_frame(1, R"({"method":"fixture/notice","params":{"n":)" +
                                          std::to_string(index) + "}}");
                break;
            case 1:
                sent = peer.send_frame(1, R"({"id":999,"result":null})");
                break;
            case 2:
                sent = peer.send_frame(9, payload);
                break;
            case 3:
                sent = peer.send_frame(10, payload);
                break;
            }
            if (!sent) {
                return;
            }
            std::this_thread::sleep_for(8ms);
        }
        static_cast<void>(peer.send_frame(1, R"({"id":1,"result":"late"})"));
    });
    auto session = RpcSession::connect_unix(fixture.path(), RpcDeadlines{.read = 50ms, .write = 50ms});
    REQUIRE(session.has_value());
    const auto started = std::chrono::steady_clock::now();
    const auto result = session->request("fixture/read", JsonObject{});
    const auto elapsed = std::chrono::steady_clock::now() - started;
    REQUIRE_FALSE(result.has_value());
    CHECK_EQ(result.error().kind, RpcErrorKind::read_timeout);
    CHECK_LT(std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count(), 180);
    CHECK_FALSE(session->notifications().empty());
    session->close();
    server.get();
}

TEST_CASE("rpc_buffers_sixteen_notifications_and_pongs_during_fragmented_text") {
    UnixFixture fixture("fragments.sock");
    auto server = fixture.serve([](Peer& peer) {
        peer.upgrade();
        static_cast<void>(peer.read_text());
        for (int index = 0; index < 20; ++index) {
            peer.send_text(R"({"method":"fixture/notice","params":)" + std::to_string(index) + "}");
        }
        expect(peer.send_frame(1, R"({"id":1,)", false), "first fragment failed");
        expect(peer.send_frame(9, "fixture/ping"), "ping failed");
        const auto pong = peer.read_frame();
        expect(pong.opcode == 10 && pong.payload == "fixture/ping", "pong did not preserve bytes");
        expect(peer.send_frame(0, R"("result":{"ok":true}})"), "continuation failed");
        expect(peer.read_frame().opcode == 8, "expected close frame");
    });
    auto session = RpcSession::connect_unix(fixture.path());
    REQUIRE(session.has_value());
    const auto result = session->request("fixture/read", JsonObject{});
    REQUIRE(result.has_value());
    REQUIRE(result->get("ok") != nullptr);
    CHECK_EQ(*result->get("ok"), Json(true));
    REQUIRE_EQ(session->notifications().size(), 16);
    CHECK_EQ(session->notifications().front().params, Json(4));
    CHECK_EQ(session->notifications().back().params, Json(19));
    session->close();
    server.get();
}

TEST_CASE("rpc_requires_a_connected_unix_stream_capability") {
    std::array<int, 2> descriptors{};
    REQUIRE_EQ(::socketpair(AF_UNIX, SOCK_DGRAM, 0, descriptors.data()), 0);
    const UniqueFd other_end(descriptors[1]);
    const auto datagram = RpcSession::from_stream(UniqueFd(descriptors[0]), RpcDeadlines{.handshake = 40ms});
    REQUIRE_FALSE(datagram.has_value());
    CHECK_EQ(datagram.error().kind, RpcErrorKind::io);
    char unexpected = 0;
    CHECK_EQ(::recv(other_end.get(), &unexpected, 1, MSG_DONTWAIT), -1);

    UniqueFd unconnected(::socket(AF_UNIX, SOCK_STREAM, 0));
    REQUIRE(static_cast<bool>(unconnected));
    const auto stream = RpcSession::from_stream(std::move(unconnected));
    REQUIRE_FALSE(stream.has_value());
    CHECK_EQ(stream.error().kind, RpcErrorKind::io);
}

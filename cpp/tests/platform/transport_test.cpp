#include "engine_fixture.hpp"
#include "../../src/platform/transport_internal.hpp"

#include <cstring>
#include <netinet/in.h>
#include <poll.h>

namespace watchdog::platform::tests {
namespace {
using Error = core::RuntimeError;
using Kind = core::GatewayReadKind;
using core::network::GatewayRead;
using namespace std::chrono_literals;

TEST_CASE("gateway_token_is_the_only_credential_and_missing_key_is_distinct") {
    const auto read = [](std::string_view name) -> std::optional<std::string> {
        if (name == "UOS_AI_TOKEN") return "fixture-gateway";
        if (name == "OPENROUTER_API_KEY") return "fixture-obsolete";
        return {};
    };
    const auto token = http_detail::gateway_api_token(read);
    REQUIRE(token);
    CHECK(*token == "fixture-gateway");
    for (const auto& value : {std::optional<std::string>{}, std::optional<std::string>{""}}) {
        const auto result = http_detail::gateway_api_token([&](std::string_view name) {
            return name == "OPENROUTER_API_KEY" ? std::optional<std::string>("fixture-obsolete") : value;
        });
        REQUIRE_FALSE(result);
        CHECK(result.error() == Error::missing_api_key);
    }
    CHECK(Error::missing_api_key != Error::denied);
}

TEST_CASE("usage_sends_only_the_bearer_and_derived_account_and_redacts_reply") {
    std::string request;
    HttpFixture peer([&](std::string_view input) {
        request = input;
        return http_response(200, R"({"ok":true})");
    });
    const Transport transport(Endpoints::fixture(peer.base()));
    // Unsigned synthetic claims naming only the literal fixture account.
    const auto reply = transport.send(core::network::Usage{id("primary"),
        "e30.eyJodHRwczovL2FwaS5vcGVuYWkuY29tL2F1dGgiOnsiY2hhdGdwdF9hY2NvdW50X2lkIjoiYWNjdCJ9fQ.sig",
        std::string(64, 'a')});
    REQUIRE(reply);
    CHECK(reply->status == 200);
    peer.finish();
    CHECK(request.find("authorization: Bearer ") != std::string::npos);
    CHECK(request.find("chatgpt-account-id: acct\r\n") != std::string::npos);
    CHECK(request.find("user-agent: codex-remote-watchdog/1\r\n") != std::string::npos);
    CHECK(core::debug_string(*reply).find(R"({"ok":true})") == std::string::npos);
}

TEST_CASE("system_one_request_keeps_the_exact_typed_shape") {
    const core::RepairStateFacts facts{core::HostId::vps, "relay=errored", "errored", {}, {}, {}, "tail", {}, 2};
    const auto body = system_one_body(facts);
    CHECK(field(body, "model") == "~liquid/d1-ultra-latest");
    const auto state = *field(body, "state").as_string();
    CHECK(state.find("Host: vps") != std::string::npos);
    CHECK(state.find("daemon log tail: tail") != std::string::npos);
    const auto& question = field(field(body, "questions"), "repair_action");
    CHECK(field(question, "type") == "choice");
    CHECK(field(question, "criteria").get("needs_human") != nullptr);
    CHECK(core::serialize_json(body).find("refresh_token") == std::string::npos);
}

TEST_CASE("stalled_server_is_cancelled_at_the_request_deadline") {
    HttpFixture peer([](std::string_view) {
        std::this_thread::sleep_for(300ms);
        return std::string{};
    });
    const Transport transport(Endpoints::fixture(peer.base()), 50ms);
    const auto reply = transport.send(core::network::LatestStableRelease{});
    REQUIRE_FALSE(reply);
    CHECK(reply.error() == Error::deadline);
    peer.finish();
}

TEST_CASE("redirects_are_returned_but_never_followed") {
    HttpFixture peer([](std::string_view) {
        return "HTTP/1.1 302 Found\r\nlocation: https://evil.invalid/\r\ncontent-length: 0\r\n\r\n";
    });
    const Transport transport(Endpoints::fixture(peer.base()));
    const auto reply = transport.send(core::network::LatestStableRelease{});
    REQUIRE(reply);
    CHECK(reply->status == 302);
    CHECK(reply->headers.at(core::SafeHeader::location) == "https://evil.invalid/");
    peer.finish();
    CHECK(peer.requests() == 1);
}

TEST_CASE("admin_identity_uses_the_retained_overage_usage_endpoint") {
    std::string request;
    HttpFixture peer([&](std::string_view input) {
        request = input;
        if (!input.starts_with("GET /admin/providers/codex/overage-usage HTTP/1.1\r\n")) return http_response(404, "{}");
        return http_response(200, R"({"data":[{"slot":1,"account_id_hash":")" + std::string(64, 'a') +
                                  R"(","account_cohort_id":")" + std::string(64, 'b') + R"("}]})");
    });
    const Transport transport(Endpoints::fixture(peer.base()));
    const auto reply = transport.send(GatewayRead{Kind::admin_identity});
    REQUIRE(reply);
    CHECK(reply->status == 200);
    const auto body = parse_fixture_json(std::string(reply->body.begin(), reply->body.end()));
    CHECK(field(field(body, "data").as_array()->at(0), "slot") == 1);
    peer.finish();
    CHECK(request.starts_with("GET /admin/providers/codex/overage-usage HTTP/1.1\r\n"));
    CHECK(request.find("authorization: Bearer fixture-admin") != std::string::npos);
    CHECK_FALSE(request.starts_with("GET /admin/identity "));
}

TEST_CASE("admin_identity_without_admin_token_is_denied") {
    auto endpoints = Endpoints::fixture("http://127.0.0.1:1");
    endpoints.gateway_admin_token.reset();
    const auto reply = Transport(std::move(endpoints)).send(GatewayRead{Kind::admin_identity});
    REQUIRE_FALSE(reply);
    CHECK(reply.error() == Error::denied);
}

TEST_CASE("admin_identity_non_200_is_returned_without_following") {
    std::string request;
    HttpFixture peer([&](std::string_view input) {
        request = input;
        return http_response(503, "");
    });
    const auto reply = Transport(Endpoints::fixture(peer.base())).send(GatewayRead{Kind::admin_identity});
    REQUIRE(reply);
    CHECK(reply->status == 503);
    peer.finish();
    CHECK(request.starts_with("GET /admin/providers/codex/overage-usage HTTP/1.1\r\n"));
}

TEST_CASE("notification_default_topic_is_never_used") {
    auto endpoints = Endpoints::fixture("http://127.0.0.1:1");
    endpoints.notify = DEFAULT_NOTIFY_TOPIC;
    const auto reply = Transport(std::move(endpoints)).send(core::network::Notify{
        {"x", "t", "m", core::NotifyPriority::high, {"warning"}}});
    REQUIRE_FALSE(reply);
    CHECK(reply.error() == Error::denied);
}

void check_size(Kind kind, std::size_t limit, std::size_t extra, bool chunked) {
    std::string request;
    HttpFixture peer([&](std::string_view input) {
        request = input;
        return http_response(200, std::string(limit + extra, ' '), chunked);
    });
    const auto reply = Transport(Endpoints::fixture(peer.base())).send(GatewayRead{kind});
    REQUIRE(reply);
    CHECK(reply->status == 200);
    CHECK(reply->body.size() == limit);
    CHECK(reply->truncated == (extra != 0));
    peer.finish();
    require_fixture_rebound(peer.port());
    if (kind == Kind::admin_capacity) {
        CHECK(request.starts_with("GET /admin/providers/capacity HTTP/1.1\r\n"));
        CHECK(request.find("authorization: Bearer fixture-admin") != std::string::npos);
    }
}

TEST_CASE("admin_capacity_accepts_exact_budget_and_truncates_one_extra_byte") {
    for (const auto chunked : {false, true}) {
        for (const auto extra : {0U, 1U}) check_size(Kind::admin_capacity, core::MAX_ADMIN_CAPACITY_BODY_BYTES, extra, chunked);
    }
}

TEST_CASE("other_gateway_reads_keep_the_exact_ordinary_body_limit") {
    for (const auto kind : {Kind::models, Kind::auth_status, Kind::health, Kind::admin_identity, Kind::upstream_health}) {
        for (const auto extra : {0U, 1U}) check_size(kind, core::MAX_NETWORK_BODY_BYTES, extra, false);
    }
}

TEST_CASE("only the first safe final response headers and decoded body cross the transport") {
    HttpFixture peer([](std::string_view) {
        return "HTTP/1.1 103 Early Hints\r\nlocation: /interim\r\n\r\n"
               "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
               "Location: /first\r\nlocation: /second\r\nX-Unused: fixture\r\n"
               "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nLocation: /trailer\r\n\r\n";
    });
    const auto reply = Transport(Endpoints::fixture(peer.base())).send(core::network::LatestStableRelease{});
    REQUIRE(reply);
    CHECK(reply->status == 200);
    CHECK(reply->headers.size() == 2);
    CHECK(reply->headers.at(core::SafeHeader::location) == "/first");
    CHECK(reply->headers.at(core::SafeHeader::content_type) == "application/json");
    CHECK(std::string(reply->body.begin(), reply->body.end()) == "{}");
    peer.finish();
}

TEST_CASE("invalid header values are rejected before connecting") {
    HttpFixture peer([](std::string_view) { return http_response(200, ""); });
    const Transport transport(Endpoints::fixture(peer.base()));
    const auto reply = transport.usage_with_account("fixture\r\nextra: injected", {});
    REQUIRE_FALSE(reply);
    CHECK(reply.error() == Error::invalid_request);
    peer.finish();
    CHECK(peer.accepts() == 0);
}

TEST_CASE("response framing distinguishes a clean EOF from a partial declared body") {
    for (const bool length : {false, true}) {
        HttpFixture peer([&](std::string_view) {
            return std::string("HTTP/1.0 200 OK\r\n") + (length ? "content-length: 4\r\n" : "") + "\r\n{}";
        });
        const auto reply = Transport(Endpoints::fixture(peer.base())).send(core::network::LatestStableRelease{});
        if (length) {
            REQUIRE_FALSE(reply);
            CHECK(reply.error() == Error::transport);
        } else {
            REQUIRE(reply);
            CHECK(reply->body.size() == 2);
            CHECK_FALSE(reply->truncated);
        }
        peer.finish();
    }
}

namespace {
sockaddr_in loopback_socket_address(std::uint16_t port) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
#ifdef __APPLE__
    address.sin_len = static_cast<decltype(address.sin_len)>(sizeof(address));
#endif
    return address;
}

http_detail::Address loopback_address(std::uint16_t port) {
    http_detail::Address address;
    const auto value = loopback_socket_address(port);
    address.size = sizeof(value);
    std::memcpy(&address.storage, &value, sizeof(value));
    return address;
}

std::uint16_t unused_loopback_port() {
    const io::UniqueFd probe(::socket(AF_INET, SOCK_STREAM, 0));
    REQUIRE(probe);
    auto address = loopback_socket_address(0);
    REQUIRE(::bind(probe.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
    socklen_t size = sizeof(address);
    REQUIRE(::getsockname(probe.get(), reinterpret_cast<sockaddr*>(&address), &size) == 0);
    return ntohs(address.sin_port);
}

#if defined(__linux__)
// Linux silently drops a SYN once the listener's accept queue is full, which
// makes a deterministic unresponsive address without root or firewall rules.
class BlackholedAddress {
public:
    BlackholedAddress() {
        listener_.reset(::socket(AF_INET, SOCK_STREAM, 0));
        REQUIRE(listener_);
        const int reuse = 1;
        REQUIRE(::setsockopt(listener_.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) == 0);
        auto address = loopback_socket_address(0);
        REQUIRE(::bind(listener_.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
        REQUIRE(::listen(listener_.get(), 1) == 0);
        socklen_t size = sizeof(address);
        REQUIRE(::getsockname(listener_.get(), reinterpret_cast<sockaddr*>(&address), &size) == 0);
        port_ = ntohs(address.sin_port);

        for (int attempt = 0; attempt < 64; ++attempt) {
            io::UniqueFd pending(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
            REQUIRE(pending);
            const auto attempt_address = loopback_socket_address(port_);
            const auto rc = ::connect(pending.get(), reinterpret_cast<const sockaddr*>(&attempt_address),
                                      sizeof(attempt_address));
            if (rc != 0 && errno != EINPROGRESS && errno != EINTR) continue;
            pollfd ready{pending.get(), POLLOUT, 0};
            const auto state = ::poll(&ready, 1, 50);
            REQUIRE(state >= 0);
            if (state == 0) {
                pending_ = std::move(pending);
                return;
            }
            int error = 0;
            socklen_t error_size = sizeof(error);
            (void)::getsockopt(pending.get(), SOL_SOCKET, SO_ERROR, &error, &error_size);
            held_.push_back(std::move(pending));
        }
        FAIL("could not fill the Linux black-hole accept queue");
    }

    http_detail::Address address() const { return loopback_address(port_); }

private:
    io::UniqueFd listener_;
    io::UniqueFd pending_;
    std::vector<io::UniqueFd> held_;
    std::uint16_t port_ = 0;
};
#endif
}  // namespace

TEST_CASE("refused_first_address_falls_back_to_the_next") {
    HttpFixture peer([](std::string_view) { return http_response(200, R"({"ok":true})"); });
    const auto resolver = [&](const std::string&, std::uint16_t, std::chrono::steady_clock::time_point)
        -> http_detail::Result<std::vector<http_detail::Address>> {
        return std::vector<http_detail::Address>{loopback_address(unused_loopback_port()),
                                                 loopback_address(peer.port())};
    };
    const http_detail::Request request{"GET", "http://fallback.invalid/fixture", {}, std::nullopt};
    const auto reply = http_detail::exchange_with_resolver(request, core::MAX_NETWORK_BODY_BYTES, 2s, resolver);
    REQUIRE(reply);
    CHECK(reply->status == 200);
    CHECK(std::string(reply->body.begin(), reply->body.end()) == R"({"ok":true})");
    peer.finish();
    CHECK(peer.requests() == 1);
}

#if defined(__linux__)
TEST_CASE("blackholed_first_address_does_not_consume_the_shared_deadline") {
    HttpFixture peer([](std::string_view) { return http_response(200, R"({"ok":true})"); });
    const BlackholedAddress blackhole;
    const auto resolver = [&](const std::string&, std::uint16_t, std::chrono::steady_clock::time_point)
        -> http_detail::Result<std::vector<http_detail::Address>> {
        return std::vector<http_detail::Address>{blackhole.address(), loopback_address(peer.port())};
    };
    const auto started = std::chrono::steady_clock::now();
    const http_detail::Request request{"GET", "http://fallback.invalid/fixture", {}, std::nullopt};
    const auto reply = http_detail::exchange_with_resolver(request, core::MAX_NETWORK_BODY_BYTES, 1500ms, resolver);
    const auto elapsed = std::chrono::steady_clock::now() - started;
    REQUIRE(reply);
    CHECK(reply->status == 200);
    CHECK(std::string(reply->body.begin(), reply->body.end()) == R"({"ok":true})");
    CHECK(elapsed < 1500ms);
    peer.finish();
    CHECK(peer.requests() == 1);
}
#endif
}  // namespace
}  // namespace watchdog::platform::tests

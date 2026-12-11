#include "../platform/socket_fixture.hpp"
#include "watchdog/platform/broker.hpp"
#include "watchdog/platform/digest.hpp"

#include <algorithm>
#include <cctype>
#include <sys/socket.h>

namespace watchdog::platform::tests {
namespace {

using namespace std::chrono_literals;

core::Result<core::HttpReply, core::RuntimeError> network_once(
    Supervisor supervisor, const core::NetworkRequest& request, std::string_view nonce = "fixture") {
    auto pair = FdChannel::broker_pair();
    REQUIRE(pair);
    REQUIRE(pair->first.set_deadline(10s));
    auto serving = std::async(std::launch::async,
        [broker = std::move(supervisor), channel = std::move(pair->first)]() mutable {
            return broker.serve(std::move(channel));
        });
    core::Result<core::HttpReply, core::RuntimeError> reply = core::RuntimeError::unresolved;
    {
        BrokerRuntime runtime(std::move(pair->second));
        REQUIRE(runtime.bootstrap(std::string(nonce)));
        reply = runtime.network(request);
    }
    CHECK(serving.get());
    return reply;
}

TEST_CASE("worker_network_goes_through_the_finite_closed_broker") {
    constexpr std::string_view store =
        R"({"tokens":{"account_id":"fixture-account","access_token":"fixture-token"}})";
    const TempDir fixture("wd-broker");
    const auto home = fixture.path / "home";
    write(home / ".codex/auth.json", store);
    bool usage_endpoint = false;
    bool account_header = false;
    HttpFixture peer([&](std::string_view request) {
        usage_endpoint = request.starts_with("GET /usage");
        account_header = request.find("chatgpt-account-id: fixture-account") != std::string_view::npos;
        return http_response(200, R"({"ok":true})");
    });
    const auto target = core::ExecutionTarget::remote(core::HostId::vps);
    const auto grant = grant_for_fixture(home, target, PlatformRole::controller,
        verb(core::Verb::inspect), {home / ".codex"}, {});
    const auto expected = sha256_bytes({reinterpret_cast<const std::uint8_t*>(store.data()), store.size()});
    REQUIRE(expected);
    auto supervisor = Supervisor::fixture(grant, fixture_release(fixture.path, target),
        std::make_unique<Transport>(Endpoints::fixture(peer.base()), 10s));
    const auto reply = network_once(std::move(supervisor),
        core::network::Usage{id("primary"), "fixture-token", *expected});
    REQUIRE(reply);
    CHECK(reply->status == 200);
    peer.finish();
    CHECK(peer.requests() == 1);
    CHECK(usage_endpoint);
    CHECK(account_header);
}

TEST_CASE("cycle health crosses the broker as a fixed unauthenticated GET") {
    std::string received;
    HttpFixture peer([&](std::string_view request) {
        received = request;
        return http_response(503, "{}");
    });
    const TempDir fixture("wd-broker-health");
    const auto target = fixture_target();
    const auto grant = grant_for_fixture(fixture.path, target, PlatformRole::helper,
                                          verb(core::Verb::cycle), {}, {});
    auto supervisor = Supervisor::fixture(grant, fixture_release(fixture.path, target),
        std::make_unique<Transport>(Endpoints::fixture(peer.base()), 2s));
    const auto reply = network_once(std::move(supervisor),
        core::network::GatewayRead{core::GatewayReadKind::health});
    peer.finish();
    REQUIRE(reply);
    CHECK(reply->status == 503);
    CHECK(peer.requests() == 1);
    CHECK(received.starts_with("GET /health HTTP/1.1\r\n"));
    std::ranges::transform(received, received.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    CHECK(received.find("authorization:") == std::string::npos);
}

TEST_CASE("oversized_auth_status_reply_is_delivered_under_bounded_reply_limit") {
    constexpr auto model = R"({"id":"fixture-model","object":"model"})";
    std::string body = R"({"data":[)";
    for (int i = 0; i < 3000; ++i) {
        if (i != 0) {
            body += ',';
        }
        body += model;
    }
    body += "]}";
    const auto encoded_bytes = core::serialize_json(core::JsonArray(body.begin(), body.end()));
    REQUIRE(encoded_bytes.size() > MAX_FRAME_BYTES);
    HttpFixture peer([&](std::string_view) { return http_response(200, body); });
    const TempDir fixture("wd-ipc-reply");
    const auto home = fixture.path / "home";
    fs::create_directory(home);
    const auto target = core::ExecutionTarget::remote(core::HostId::vps);
    const auto grant = grant_for_fixture(home, target, PlatformRole::controller, verb(core::Verb::inspect),
                                         {home}, {});
    auto supervisor = Supervisor::fixture(grant, fixture_release("/tmp/ipc-reply-fixture", target),
        std::make_unique<Transport>(Endpoints::fixture(peer.base()), 10s));
    const auto reply = network_once(std::move(supervisor),
        core::network::GatewayRead{core::GatewayReadKind::auth_status});
    peer.finish();
    REQUIRE(reply);
    CHECK(peer.requests() == 1);
    CHECK(reply->status == 200);
    CHECK(std::ranges::equal(reply->body, body));
    CHECK_FALSE(reply->truncated);
    const auto type = reply->headers.find(core::SafeHeader::content_type);
    REQUIRE(type != reply->headers.end());
    CHECK(type->second == "application/json");
}

TEST_CASE("capacity_above_ordinary_limit_roundtrips_through_transport_supervisor_and_runtime") {
    const auto body = core::serialize_json(core::JsonObject{
        {"cache_state", "live"}, {"padding", std::string(core::MAX_NETWORK_BODY_BYTES, 'p')},
        {"sources", core::JsonArray{}}});
    REQUIRE(body.size() > core::MAX_NETWORK_BODY_BYTES);
    REQUIRE(body.size() < core::MAX_ADMIN_CAPACITY_BODY_BYTES);
    HttpFixture peer([&](std::string_view) { return http_response(200, body); });
    const auto port = peer.port();
    const TempDir fixture("wd-ipc-capacity");
    const auto home = fixture.path / "home";
    fs::create_directory(home);
    const auto target = fixture_target();
    const auto grant = grant_for_fixture(home, target, PlatformRole::helper,
                                         verb(core::Verb::gateway_pool), {home}, {});
    auto pin = core::ReleasePin::make(std::string(40, 'c'), std::string(64, 'd'), target.native_target());
    REQUIRE(pin);
    const fs::path root = "/tmp/ipc-reply-platform-fixture";
    auto supervisor = Supervisor::fixture(grant,
        core::NativeRelease{*pin, root, root / "run-controller", root / "run-helper"},
        std::make_unique<Transport>(Endpoints::fixture(peer.base()), 10s));
    const auto reply = network_once(std::move(supervisor),
        core::network::GatewayRead{core::GatewayReadKind::admin_capacity});
    peer.finish();
    REQUIRE(reply);
    CHECK(peer.requests() == 1);
    CHECK(reply->status == 200);
    CHECK(std::ranges::equal(reply->body, body));
    CHECK_FALSE(reply->truncated);

    io::UniqueFd rebound(::socket(AF_INET, SOCK_STREAM, 0));
    REQUIRE(rebound);
    const int reuse = 1;
    REQUIRE(::setsockopt(rebound.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) == 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    CHECK(::bind(rebound.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
}

}  // namespace
}  // namespace watchdog::platform::tests

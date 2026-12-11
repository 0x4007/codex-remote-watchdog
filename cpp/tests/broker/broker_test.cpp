#include "../platform/socket_fixture.hpp"
#include "../../src/broker/dispatch_detail.hpp"
#include "watchdog/platform/broker.hpp"
#include "watchdog/platform/confinement.hpp"
#include "watchdog/platform/digest.hpp"
#include "watchdog/platform/home.hpp"

#include <algorithm>
#include <array>
#include <fcntl.h>
#include <limits>
#include <openssl/evp.h>
#include <set>
#include <unistd.h>

namespace watchdog::platform::tests {
namespace {

using core::HttpReply;
using core::NetworkRequest;
using core::Result;
using core::RuntimeError;
using namespace std::chrono_literals;

constexpr std::string_view snapshot =
    R"({"tokens":{"account_id":"fixture-account","access_token":"fixture-token"}})";

std::string digest(std::string_view data) {
    const auto digest = sha256_bytes(
        {reinterpret_cast<const std::uint8_t*>(data.data()), data.size()});
    REQUIRE(digest);
    return *digest;
}

struct Traffic {
    std::size_t requests = 0;
    bool usage_matches = false;
    std::size_t admin_lookups = 0;
};

class RecordingTransport final : public TransportPort {
public:
    explicit RecordingTransport(std::shared_ptr<Traffic> traffic = std::make_shared<Traffic>(),
                                std::string expected_account = "fixture-account",
                                HttpReply reply = {200, {}, {}, false})
        : traffic_(std::move(traffic)), expected_account_(std::move(expected_account)),
          reply_(std::move(reply)) {}

    Result<HttpReply, RuntimeError> send(const NetworkRequest&) const override {
        ++traffic_->requests;
        return reply_;
    }
    Result<HttpReply, RuntimeError> usage_with_account(
        std::string_view token, std::optional<std::string_view> account) const override {
        ++traffic_->requests;
        traffic_->usage_matches = !token.empty() && account == expected_account_;
        return reply_;
    }
    void set_gateway_admin_token(std::optional<std::string>) override {
        ++traffic_->admin_lookups;
    }

private:
    std::shared_ptr<Traffic> traffic_;
    std::string expected_account_;
    HttpReply reply_;
};

template <class Checks>
void with_broker(Supervisor supervisor, Checks&& checks) {
    auto pair = FdChannel::broker_pair();
    REQUIRE(pair);
    REQUIRE(pair->first.set_deadline(10s));
    auto serving = std::async(std::launch::async,
        [broker = std::move(supervisor), socket = std::move(pair->first)]() mutable {
            return broker.serve(std::move(socket));
        });
    {
        BrokerRuntime runtime(std::move(pair->second));
        std::forward<Checks>(checks)(runtime);
    }
    CHECK(serving.get());
}

template <class T>
void check_error(const Result<T, RuntimeError>& result, RuntimeError want) {
    REQUIRE_FALSE(result);
    CHECK(result.error() == want);
}

template <class T>
bool send_wire(const FdChannel& channel, const T& message, std::optional<int> descriptor = std::nullopt) {
    const auto encoded = wire::encode(message, channel.send_limit());
    return encoded && channel.send_encoded(*encoded, descriptor);
}

TEST_CASE("supervisor_serves_a_bootstrap_response") {
    const auto target = core::ExecutionTarget::remote(core::HostId::vps);
    const auto grant = worker_grant(target, PlatformRole::controller);
    REQUIRE(grant);
    with_broker(Supervisor::fixture(*grant, fixture_release("/tmp/fixture-release", target),
                                   std::make_unique<RecordingTransport>()),
        [](BrokerRuntime& runtime) {
            const auto reply = runtime.bootstrap("fixture");
            REQUIRE(reply);
            CHECK(reply->role == "controller");
            CHECK(reply->target == "linux-arm64");
            CHECK(reply->execution_target == "vps");
            CHECK(reply->git_sha == std::string(40, 'a'));
            CHECK(reply->policy_sha256 == std::string(64, 'b'));
            CHECK(reply->args.empty());
        });
}

TEST_CASE("a_missing_endpoint_grant_is_denied_before_transport") {
    const auto target = core::ExecutionTarget::remote(core::HostId::mac);
    const auto grant = worker_grant(target, PlatformRole::worker, verb(core::Verb::inspect));
    REQUIRE(grant);
    auto traffic = std::make_shared<Traffic>();
    with_broker(Supervisor::fixture(*grant, fixture_release("/tmp/fixture-release", target),
                                   std::make_unique<RecordingTransport>(traffic)),
        [](BrokerRuntime& runtime) {
            REQUIRE(runtime.bootstrap("fixture"));
            check_error(runtime.network(core::network::LatestStableRelease{}), RuntimeError::denied);
        });
    CHECK(traffic->requests == 0);
}

TEST_CASE("other loopback grants cannot send the service health request") {
    for (const auto& [target, helper] : {
             std::pair{fixture_target(), core::Verb::gateway_pool},
             std::pair{core::ExecutionTarget::local_pi(), core::Verb::cycle}}) {
        const auto grant = worker_grant(target, PlatformRole::helper, verb(helper));
        REQUIRE(grant);
        REQUIRE(grant->allows_endpoint(EndpointKind::gateway_read));
        auto traffic = std::make_shared<Traffic>();
        with_broker(Supervisor::fixture(*grant, fixture_release("/tmp/fixture-release", target),
                                        std::make_unique<RecordingTransport>(traffic)),
            [](BrokerRuntime& runtime) {
                REQUIRE(runtime.bootstrap("fixture"));
                check_error(runtime.network(core::network::GatewayRead{core::GatewayReadKind::health}),
                            RuntimeError::denied);
            });
        CHECK(traffic->requests == 0);
        CHECK(traffic->admin_lookups == 0);
    }
}

TEST_CASE("first_request_must_authenticate_with_the_launch_nonce") {
    const auto target = core::ExecutionTarget::remote(core::HostId::vps);
    const auto grant = worker_grant(target, PlatformRole::controller);
    REQUIRE(grant);
    for (const wire::Request& request : {wire::Request(wire::NetworkRelease{}),
                                        wire::Request(wire::Bootstrap{"wrong"})}) {
        auto pair = FdChannel::pair();
        REQUIRE(pair);
        REQUIRE(pair->first.set_deadline(10s));
        REQUIRE(pair->second.set_deadline(10s));
        auto traffic = std::make_shared<Traffic>();
        auto supervisor = Supervisor::fixture(*grant, fixture_release("/tmp/fixture-release", target),
                                              std::make_unique<RecordingTransport>(traffic));
        auto serving = std::async(std::launch::async, [&] { return supervisor.serve(std::move(pair->first)); });
        REQUIRE(send_wire(pair->second, wire::Envelope{1, request}));
        const auto bytes = pair->second.recv_encoded();
        REQUIRE(bytes);
        const auto reply = wire::decode_reply(bytes->value);
        REQUIRE(reply);
        REQUIRE(std::holds_alternative<wire::Error>(reply->response));
        CHECK(std::get<wire::Error>(reply->response).code == "denied");
        check_error(serving.get(), RuntimeError::denied);
        CHECK(traffic->requests == 0);
    }
}

TEST_CASE("out_of_order_worker_request_closes_the_channel") {
    auto pair = FdChannel::pair();
    REQUIRE(pair);
    REQUIRE(pair->first.set_deadline(10s));
    REQUIRE(pair->second.set_deadline(10s));
    const auto target = core::ExecutionTarget::local_pi();
    const auto grant = worker_grant(target, PlatformRole::controller);
    REQUIRE(grant);
    auto supervisor = Supervisor::fixture(*grant, fixture_release("/tmp/fixture-release", target),
                                          std::make_unique<RecordingTransport>());
    auto serving = std::async(std::launch::async, [&] { return supervisor.serve(std::move(pair->first)); });
    REQUIRE(send_wire(pair->second, wire::Envelope{9, wire::NetworkRelease{}}));
    auto bytes = pair->second.recv_encoded();
    REQUIRE(bytes);
    auto reply = wire::decode_reply(bytes->value);
    REQUIRE(reply);
    CHECK(reply->id == 9);
    CHECK(std::get<wire::Error>(reply->response).code == "protocol");
    check_error(serving.get(), RuntimeError::protocol);
    const auto closed = pair->second.recv_encoded();
    REQUIRE_FALSE(closed);
    CHECK(closed.error().is_closed());
}

TEST_CASE("broker_denies_an_unsupported_fixed_operation_before_effect") {
    const TempDir fixture("wd-broker");
    const auto target = core::ExecutionTarget::local_pi();
    const auto grant = grant_for_fixture(fixture.path, target, PlatformRole::helper,
                                         verb(core::Verb::inspect), {}, {});
    with_broker(Supervisor::fixture(grant, fixture_release(fixture.path, target),
                                   std::make_unique<RecordingTransport>()),
        [](BrokerRuntime& runtime) {
            REQUIRE(runtime.bootstrap("fixture"));
            check_error(runtime.fixed_operation(core::fixed::GatewayListenerRead{}), RuntimeError::denied);
        });
}

TEST_CASE("bound_socket_read_and_publish_are_closed_and_pid_bound_in_real_dispatch") {
    const TempDir fixture("wd-bound-broker");
    const auto home = fixture.path / "home";
    const auto target = core::ExecutionTarget::local_pi();
    write(home / ".codex/app-server-daemon/app-server.pid", R"({"pid":431})");
    const auto grant = grant_for_fixture(home, target, PlatformRole::helper,
                                         verb(core::Verb::recover), {home}, {home});
    REQUIRE(grant.allows_fixed(FixedOperationKind::bound_socket_read));
    auto fixture_broker = Supervisor::fixture_with_fixed_effects(
        grant, fixture_release(fixture.path, target), std::make_unique<RecordingTransport>(),
        {{core::fixed::BoundSocketRead{431}, FixedFixturePhase::main, process(1)}});
    REQUIRE(fixture_broker);
    auto& [supervisor, handle] = *fixture_broker;
    with_broker(std::move(supervisor), [](BrokerRuntime& runtime) {
        REQUIRE(runtime.bootstrap("fixture"));
        const auto good = runtime.fixed_operation(core::fixed::BoundSocketRead{431});
        REQUIRE(good);
        CHECK(good->code == 1);
        check_error(runtime.fixed_operation(core::fixed::BoundSocketRead{432}), RuntimeError::denied);
        check_error(runtime.fixed_operation(core::fixed::BoundSocketRead{0}), RuntimeError::invalid_request);
        check_error(runtime.fixed_operation(
            core::fixed::BoundSocketRead{std::numeric_limits<std::uint32_t>::max()}),
            RuntimeError::invalid_request);
        const auto socket = core::VerifiedSocketPath::make("/tmp/codex-daemon-431/0123456789abcdef");
        REQUIRE(socket);
        const auto publication = runtime.fixed_operation(core::fixed::PublishBoundSocket{431, *socket});
        if (publication) {
            CHECK(publication->code != 0);
        } else {
            CHECK(publication.error() != RuntimeError::invalid_request);
        }
        check_error(runtime.fixed_operation(core::fixed::PublishBoundSocket{432, *socket}), RuntimeError::denied);
    });
    CHECK(handle.assert_consumed());
    CHECK(handle.calls().size() == 1);
}

TEST_CASE("rpc_descriptor_is_transferred_once_and_upgrades") {
    const TempDir fixture("wd");
    const auto socket = core::profile_socket(fixture.path, id("primary"));
    fs::create_directories(socket.parent_path());
    auto listener = unix_listener(socket);
    REQUIRE(listener);
    const auto target = core::ExecutionTarget::local_pi();
    const auto grant = grant_for_fixture(fixture.path, target, PlatformRole::controller,
                                         std::nullopt, {fixture.path}, {});
    const auto stream = connect_profile_socket(grant, id("primary"));
    REQUIRE(stream);
    auto pair = FdChannel::pair();
    REQUIRE(pair);
    REQUIRE(send_wire(pair->first, wire::Reply{1, wire::RpcReply{"rpc"}}, stream->get()));
    const auto received = pair->second.recv_encoded();
    REQUIRE(received);
    REQUIRE(received->descriptor);
    CHECK((::fcntl(received->descriptor.get(), F_GETFD) & FD_CLOEXEC) != 0);
    const auto reply = wire::decode_reply(received->value);
    REQUIRE(reply);
    CHECK(std::get<wire::RpcReply>(reply->response).role == "rpc");
}

TEST_CASE("broker_transfers_one_rpc_descriptor_and_runs_the_real_upgrade") {
    const TempDir fixture("wd-broker");
    const auto home = fixture.path / "home";
    const auto socket = core::profile_socket(home, id("primary"));
    fs::create_directories(socket.parent_path());
    bool initialize = false;
    bool initialized = false;
    RpcFixture peer(socket, [&](const core::Json& request) -> core::Json {
        const auto* method_value = request.get("method");
        const auto* method = method_value ? method_value->as_string() : nullptr;
        initialize |= method && *method == "initialize";
        initialized |= method && *method == "initialized";
        return core::JsonObject{{"codexHome", "/fixture/home"}};
    });
    const auto target = core::ExecutionTarget::remote(core::HostId::vps);
    const auto grant = grant_for_fixture(home, target, PlatformRole::controller,
                                         verb(core::Verb::inspect), {home}, {home});
    REQUIRE(grant.allows_rpc(id("primary")));
    with_broker(Supervisor::fixture(grant, fixture_release(fixture.path, target),
                                   std::make_unique<RecordingTransport>()),
        [](BrokerRuntime& runtime) {
            REQUIRE(runtime.bootstrap("fixture"));
            const auto session = runtime.rpc(id("primary"));
            REQUIRE(session);
            const auto result = (*session)->initialize({"broker-fixture", "1", std::nullopt});
            REQUIRE(result);
            CHECK(result->codex_home == "/fixture/home");
            (*session)->close();
        });
    peer.finish();
    CHECK(initialize);
    CHECK(initialized);
}

TEST_CASE("missing_provider_key_roundtrips_without_becoming_permission_denial") {
    using dispatch_detail::error_code;
    using dispatch_detail::error_from_code;
    CHECK(error_from_code(error_code(RuntimeError::missing_api_key)) == RuntimeError::missing_api_key);
    CHECK(error_from_code(error_code(RuntimeError::denied)) == RuntimeError::denied);
}

TEST_CASE("socket_state_refuses_an_attached_descriptor") {
    auto pair = FdChannel::pair();
    REQUIRE(pair);
    REQUIRE(pair->first.set_deadline(10s));
    auto serving = std::async(std::launch::async, [fd = std::move(pair->first)] {
        const auto bootstrap = fd.recv_encoded();
        const auto first = bootstrap ? wire::decode_envelope(bootstrap->value)
                                     : Result<wire::Envelope, IpcError>(bootstrap.error());
        if (!first || !std::holds_alternative<wire::Bootstrap>(first->request)
            || !send_wire(fd, wire::Reply{1, wire::BootstrapReply{
                std::string(40, 'a'), std::string(64, 'b'), "linux-arm64", "vps", "helper", {"probe"}}})) {
            return false;
        }
        const auto state = fd.recv_encoded();
        if (!state) {
            return false;
        }
        const auto request = wire::decode_envelope(state->value);
        io::UniqueFd file(::open("/dev/null", O_RDONLY | O_CLOEXEC));
        return request && std::holds_alternative<wire::SocketState>(request->request) && file
            && send_wire(fd, wire::Reply{2, wire::SocketStateReply{true}}, file.get());
    });
    {
        BrokerRuntime runtime(std::move(pair->second));
        REQUIRE(runtime.bootstrap("fixture"));
        check_error(runtime.socket_state(id("primary")), RuntimeError::protocol);
    }
    CHECK(serving.get());
}

TEST_CASE("round1_usage_generation_and_token_mismatches_refuse_before_http") {
    constexpr std::string_view original =
        R"({"tokens":{"account_id":"snapshot-account","access_token":"snapshot-token"}})";
    constexpr std::string_view other_token =
        R"({"tokens":{"account_id":"snapshot-account","access_token":"replacement-token"}})";
    constexpr std::string_view other_account =
        R"({"tokens":{"account_id":"replacement-account","access_token":"snapshot-token"}})";
    for (const std::string_view name : {"digest", "missing-digest", "token", "rotated-token",
                                        "rotated-account", "symlink", "missing"}) {
        CAPTURE(name);
        const TempDir fixture("wd-broker");
        const auto home = fixture.path / "home";
        const auto profile_home = home / ".codex";
        const auto path = profile_home / "auth.json";
        write(path, original);
        auto expected = digest(original);
        std::string token = "snapshot-token";
        if (name == "digest") {
            expected = std::string(64, 'b');
        } else if (name == "missing-digest") {
            expected.clear();
        } else if (name == "token") {
            token = "caller-token";
        } else if (name == "rotated-token") {
            write(path, other_token);
        } else if (name == "rotated-account") {
            write(path, other_account);
        } else if (name == "symlink") {
            const auto target = fixture.path / "outside-auth.json";
            write(target, original);
            REQUIRE(fs::remove(path));
            fs::create_symlink(target, path);
        } else if (name == "missing") {
            REQUIRE(fs::remove(path));
        }
        const auto target = core::ExecutionTarget::remote(core::HostId::vps);
        const auto grant = grant_for_fixture(home, target, PlatformRole::controller,
            verb(core::Verb::inspect), {profile_home}, {});
        auto traffic = std::make_shared<Traffic>();
        with_broker(Supervisor::fixture(grant, fixture_release(fixture.path, target),
                                       std::make_unique<RecordingTransport>(traffic)),
            [&](BrokerRuntime& runtime) {
                REQUIRE(runtime.bootstrap("fixture"));
                check_error(runtime.network(core::network::Usage{id("primary"), token, expected}),
                            RuntimeError::invalid_request);
            });
        CHECK(traffic->requests == 0);
    }
}

TEST_CASE("validated_usage_snapshot_derives_the_account_inside_the_broker") {
    const TempDir fixture("wd-broker");
    const auto home = fixture.path / "home";
    write(home / ".codex/auth.json", snapshot);
    const auto target = core::ExecutionTarget::remote(core::HostId::vps);
    const auto grant = grant_for_fixture(home, target, PlatformRole::controller,
                                         verb(core::Verb::inspect), {home / ".codex"}, {});
    auto traffic = std::make_shared<Traffic>();
    with_broker(Supervisor::fixture(grant, fixture_release(fixture.path, target),
                                   std::make_unique<RecordingTransport>(traffic)),
        [](BrokerRuntime& runtime) {
            REQUIRE(runtime.bootstrap("fixture"));
            const auto reply = runtime.network(core::network::Usage{
                id("primary"), "fixture-token", digest(snapshot)});
            REQUIRE(reply);
            CHECK(reply->status == 200);
        });
    CHECK(traffic->requests == 1);
    CHECK(traffic->usage_matches);
}

#ifdef __APPLE__
macos::SeatbeltPlan selected_account_seatbelt(const WorkerGrant& grant, const fs::path& fixture) {
    const auto release = fixture / "release";
    const auto policy_root = fixture / "policies";
    const auto worker = release / "run-helper";
    write(worker, {}, 0700);
    write(policy_root / macos::PROFILE_CREDENTIALS_WRITE, {});
    auto plan = macos::plan(grant, worker, release, policy_root);
    REQUIRE(plan);
    return std::move(*plan);
}
#endif

TEST_CASE("helper admission uses the trusted registry for a selected dynamic profile") {
    const TempDir fixture("wd-registry-grant");
    const auto home = fixture.path / "home";
    const auto path = home / ".codex-team";
    const auto target = fixture_target();
    write(path / "auth.json", snapshot);
    write(home / ".codex-pavlovcik/auth.json", snapshot);
    const auto args = std::vector<std::string>{"refresh-profile", "team"};
    auto admitted = admit_helper_for_fixture(home, target, args);
    REQUIRE(admitted);
    CHECK(admitted->invocation()->remote_args() == args);
    CHECK(admitted->profile_auth_path(id("team")) == path / "auth.json");
    CHECK(admitted->allows_rpc(id("team")));
    CHECK_FALSE(admitted->allows_rpc(id("pavlovcik")));
    CHECK(std::set<fs::path>(admitted->write_roots().begin(), admitted->write_roots().end())
          == std::set<fs::path>{path, core::state_root(home)});
    CHECK(std::ranges::find(admitted->read_roots(), home / ".codex-pavlovcik")
          == admitted->read_roots().end());

#ifdef __APPLE__
    const auto sandbox = selected_account_seatbelt(*admitted, fixture.path);
    const auto actual = fs::canonical(path).string();
    const auto empty = fs::canonical("/var/empty").string();
    CHECK(std::ranges::find(sandbox.args, "READ_PAVLOVCIK=" + actual) != sandbox.args.end());
    CHECK(std::ranges::find(sandbox.args, "WRITE_PAVLOVCIK=" + actual) != sandbox.args.end());
    CHECK(std::ranges::find(sandbox.args, "READ_PRIMARY=" + empty) != sandbox.args.end());
#endif

    const auto unknown = std::vector<std::string>{"validate", "unknown"};
    const auto rejected = admit_helper_for_fixture(home, target, unknown);
    REQUIRE_FALSE(rejected);
    CHECK(rejected.error().exit_code() == INVALID_ENTRYPOINT_EXIT_CODE);
    fs::create_directory_symlink(path, home / ".codex-linked");
    const auto linked = admit_helper_for_fixture(home, target, std::vector<std::string>{"validate", "linked"});
    REQUIRE_FALSE(linked);
    CHECK(linked.error().exit_code() == INVALID_ENTRYPOINT_EXIT_CODE);
    write(core::state_root(home) / "retired-accounts/team", {});
    const auto retired = admit_helper_for_fixture(home, target, args);
    REQUIRE_FALSE(retired);
    CHECK(retired.error().exit_code() == INVALID_ENTRYPOINT_EXIT_CODE);
    const auto unscoped = admit_helper_for_fixture(home, target, std::vector<std::string>{"probe"});
    REQUIRE(unscoped);
    CHECK(unscoped->rpc_profiles() == std::set<core::ProfileId>{id("primary")});
    CHECK(std::ranges::find(unscoped->read_roots(), path) == unscoped->read_roots().end());
}

TEST_CASE("selected primary alias owns the socket and credential paths in the broker") {
    const TempDir fixture("wd-registry-alias");
    const auto home = fixture.path / "home";
    const auto alias = home / ".codex-primary";
    const auto primary = id("primary");
    const auto target = fixture_target();
    write(alias / "auth.json", snapshot);
    const auto canonical_socket = core::profile_socket(home, primary);
    fs::create_directories(canonical_socket.parent_path());
    RpcFixture stale(canonical_socket, [](const core::Json&) { return core::JsonObject{}; });
    const auto args =
        std::vector<std::string>{"import", "primary", digest(snapshot), std::string(16, 'a')};
    auto admitted = admit_helper_for_fixture(home, target, args);
    REQUIRE(admitted);
    CHECK(admitted->invocation()->remote_args() == args);
    CHECK(admitted->profile_config_home(primary) == alias);
    CHECK(admitted->profile_auth_path(primary) == alias / "auth.json");
    const auto socket = alias / "app-server-control/app-server-control.sock";
    CHECK(admitted->profile_socket(primary) == socket);
    const auto state = core::state_root(home);
    CHECK(std::set<fs::path>(admitted->read_roots().begin(), admitted->read_roots().end())
          == std::set<fs::path>{alias, alias / "app-server-daemon", state});
    CHECK(std::set<fs::path>(admitted->write_roots().begin(), admitted->write_roots().end())
          == std::set<fs::path>{alias, state});
#ifdef __APPLE__
    const auto sandbox = selected_account_seatbelt(*admitted, fixture.path);
    const auto actual = fs::canonical(alias).string();
    const auto empty = fs::canonical("/var/empty").string();
    CHECK(std::ranges::find(sandbox.args, "READ_PRIMARY=" + actual) != sandbox.args.end());
    CHECK(std::ranges::find(sandbox.args, "WRITE_PRIMARY=" + actual) != sandbox.args.end());
    CHECK(std::ranges::find(sandbox.args, "READ_PAVLOVCIK=" + empty) != sandbox.args.end());
#endif

    auto traffic = std::make_shared<Traffic>();
    with_broker(Supervisor::fixture(*admitted, fixture_release(fixture.path, target),
                                   std::make_unique<RecordingTransport>(traffic)),
        [&](BrokerRuntime& runtime) {
            REQUIRE(runtime.bootstrap("fixture"));
            const auto absent = runtime.socket_state(primary);
            REQUIRE(absent);
            CHECK_FALSE(*absent);
            fs::create_directories(socket.parent_path());
            RpcFixture peer(socket, [&](const core::Json&) {
                return core::JsonObject{{"codexHome", alias.string()}};
            });
            const auto present = runtime.socket_state(primary);
            REQUIRE(present);
            CHECK(*present);
            {
                auto session = runtime.rpc(primary);
                REQUIRE(session);
                const auto result = (*session)->initialize({"broker-fixture", "1", std::nullopt});
                REQUIRE(result);
                CHECK(result->codex_home == alias.string());
                (*session)->close();
            }
            peer.finish();
            CHECK(peer.accepts() == 1);
            const auto reply = runtime.network(core::network::Usage{
                primary, "fixture-token", digest(snapshot)});
            REQUIRE(reply);
            CHECK(reply->status == 200);
        });
    stale.finish();
    CHECK(stale.accepts() == 0);
    CHECK(traffic->requests == 1);
    CHECK(traffic->usage_matches);

    const auto refresh_args = std::vector<std::string>{"refresh-profile", "primary"};
    auto refresh = admit_helper_for_fixture(home, target, refresh_args);
    REQUIRE(refresh);
    with_broker(Supervisor::fixture(std::move(*refresh), fixture_release(fixture.path, target),
                                   std::make_unique<RecordingTransport>()),
        [&](BrokerRuntime& runtime) {
            REQUIRE(runtime.bootstrap("fixture"));
            check_error(runtime.fixed_operation(core::fixed::NativeOwnerDaemonStart{primary}),
                        RuntimeError::denied);
            check_error(runtime.fixed_operation(core::fixed::NativeOwnerDaemonStart{id("pavlovcik")}),
                        RuntimeError::denied);
        });
}

TEST_CASE("only a known absent primary store admits the Import absence sentinel") {
    const TempDir fixture("wd-registry-import");
    const auto home = fixture.path / "home";
    const auto config = home / ".codex";
    const auto target = fixture_target();
    const auto args = std::vector<std::string>{"import", "primary", "-", std::string(16, 'a')};
    const auto reject = [&](const std::vector<std::string>& invocation) {
        const auto denied = admit_helper_for_fixture(home, target, invocation);
        REQUIRE_FALSE(denied);
        CHECK(denied.error().exit_code() == INVALID_ENTRYPOINT_EXIT_CODE);
    };
    fs::create_directories(home);
    auto admitted = admit_helper_for_fixture(home, target, args);
    REQUIRE(admitted);
    CHECK(admitted->profile_auth_path(id("primary")) == config / "auth.json");
    CHECK_FALSE(fs::exists(config / "auth.json"));
    CHECK_FALSE(admitted->invocation()->expected_sha256());
    CHECK(admitted->allows_rpc(id("primary")));

    auto wrong_profile = args;
    wrong_profile[1] = "team";
    reject(wrong_profile);
    auto expected_generation = args;
    expected_generation[2] = std::string(64, 'b');
    reject(expected_generation);
    reject({"validate", "primary"});

    // Retirement is checked even before a profile directory exists.
    const auto marker = core::state_root(home) / "retired-accounts/primary";
    write(marker, {});
    reject(args);
    REQUIRE(fs::remove(marker));
    fs::create_symlink(fixture.path / "dangling", marker);
    reject(args);
    REQUIRE(fs::remove(marker));

    write(config / "config.toml", "cli_auth_credentials_store = \"file\"\n");
    REQUIRE(admit_helper_for_fixture(home, target, args));
    REQUIRE(::chmod(config.c_str(), 0777) == 0);
    reject(args);
    REQUIRE(::chmod(config.c_str(), 0700) == 0);
    fs::create_symlink(fixture.path / "dangling", config / "auth.json");
    reject(args);
    REQUIRE(fs::remove(config / "auth.json"));

    REQUIRE(fs::remove_all(home / ".local") > 0);
    const auto outside = fixture.path / "outside";
    fs::create_directory(outside);
    fs::create_symlink(outside, home / ".local");
    reject(args);
}

std::vector<NetworkRequest> ordinary_network_requests() {
    using core::GatewayReadKind;
    return {
        core::network::Usage{id("primary"), "fixture-access", std::string(64, 'a')},
        core::network::LatestStableRelease{},
        core::network::SystemOne{{{core::HostId::mac, "fixture", {}, {}, {}, {}, {}, {}, 0}}},
        core::network::Notify{{"fixture", "fixture", "fixture", core::NotifyPriority::default_priority, {}}},
        core::network::GatewayRead{GatewayReadKind::models},
        core::network::GatewayRead{GatewayReadKind::auth_status},
        core::network::GatewayRead{GatewayReadKind::admin_identity},
        core::network::GatewayRead{GatewayReadKind::upstream_health}};
}

Result<HttpReply, RuntimeError> injected_http_response(
    const NetworkRequest& request, std::size_t body_len, bool truncated) {
    auto pair = FdChannel::broker_pair();
    REQUIRE(pair);
    REQUIRE(pair->first.set_deadline(10s));
    auto serving = std::async(std::launch::async,
        [channel = std::move(pair->first), body_len, truncated] {
            const auto raw = channel.recv_encoded();
            if (!raw) {
                return false;
            }
            const auto envelope = wire::decode_envelope(raw->value);
            if (!envelope) {
                return false;
            }
            HttpReply reply{200, std::vector<std::uint8_t>(body_len, '0'),
                {{core::SafeHeader::content_type,
                  "application/json; kind=admin-capacity; max-body-bytes=2097152"}}, truncated};
            return send_wire(channel, wire::Reply{envelope->id, wire::Http::from_reply(std::move(reply))});
        });
    BrokerRuntime runtime(std::move(pair->second));
    auto reply = runtime.network(request);
    CHECK(serving.get());
    return reply;
}

TEST_CASE("original_request_controls_http_body_allowance_and_flags_cannot_upgrade_it") {
    for (const auto& request : ordinary_network_requests()) {
        CHECK(core::max_reply_body_bytes(request) == core::MAX_NETWORK_BODY_BYTES);
        for (const bool truncated : {false, true}) {
            check_error(injected_http_response(request, core::MAX_NETWORK_BODY_BYTES + 1, truncated),
                        RuntimeError::truncated);
        }
    }
    const NetworkRequest capacity = core::network::GatewayRead{core::GatewayReadKind::admin_capacity};
    CHECK(core::max_reply_body_bytes(capacity) == core::MAX_ADMIN_CAPACITY_BODY_BYTES);
    const auto exact = injected_http_response(capacity, core::MAX_ADMIN_CAPACITY_BODY_BYTES, false);
    REQUIRE(exact);
    CHECK(exact->body.size() == core::MAX_ADMIN_CAPACITY_BODY_BYTES);
    CHECK_FALSE(exact->truncated);
    for (const bool truncated : {false, true}) {
        check_error(injected_http_response(capacity, core::MAX_ADMIN_CAPACITY_BODY_BYTES + 1, truncated),
                    RuntimeError::truncated);
    }
}

std::string fixture_token() {
    constexpr std::string_view claims =
        R"({"exp":1900086400,"https://api.openai.com/auth":{"chatgpt_account_id":"fabricated-account","chatgpt_user_id":"fabricated-user"}})";
    std::array<unsigned char, 256> encoded{};
    const auto size = ::EVP_EncodeBlock(encoded.data(),
        reinterpret_cast<const unsigned char*>(claims.data()), static_cast<int>(claims.size()));
    REQUIRE(size > 0);
    std::string payload(reinterpret_cast<const char*>(encoded.data()), static_cast<std::size_t>(size));
    for (auto& byte : payload) {
        if (byte == '+') {
            byte = '-';
        } else if (byte == '/') {
            byte = '_';
        }
    }
    while (payload.ends_with('=')) {
        payload.pop_back();
    }
    return "e30." + payload + ".fabricated";
}

TEST_CASE("usage candidate checks generation and derives identity before transport") {
    const TempDir fixture("wd-import");
    const auto home = fixture.path / "home";
    const auto profile_home = home / ".codex";
    const auto profile = id("primary");
    const auto target = core::ExecutionTarget::remote(core::HostId::vps);
    const auto token = fixture_token();
    const auto auth = core::JsonObject{{"auth_mode", "chatgptAuthTokens"}, {"OPENAI_API_KEY", {}},
        {"tokens", core::JsonObject{{"id_token", token}, {"access_token", token}, {"refresh_token", ""},
                                     {"account_id", "fabricated-account"}}}};
    const auto leaf = core::serialize_json(auth);
    const auto account_hash = digest("fabricated-account").substr(0, 16);
    const auto user_hash = digest("fabricated-user").substr(0, 16);
    const core::Json candidate = core::JsonObject{{"ownerHost", "vps"}, {"ownerProfile", "primary"},
        {"sourceSha256", std::string(64, 'a')}, {"leafSha256", digest(leaf)},
        {"accountIdHash", account_hash}, {"userIdHash", user_hash},
        {"sharing", "access-only-v1"}, {"op", "import"}, {"auth", auth}};
    write(profile_home / "config.toml", "cli_auth_credentials_store = \"file\"\n");

    for (const std::string_view scenario : {"missing", "wrong-profile", "wrong-account", "removed-endpoint",
                                            "removed-read", "current", "bad-generation", "wrong-owner",
                                            "malformed-owner"}) {
        CAPTURE(scenario);
        std::optional<std::string> expected;
        if (scenario == "current" || scenario == "bad-generation" || scenario == "wrong-owner"
            || scenario == "malformed-owner") {
            write(profile_home / "auth.json", leaf);
            auto binding = candidate;
            core::set(*binding.as_object(), "op", "export");
            core::set(*binding.as_object(), "ownerHost", scenario == "wrong-owner" ? "mac" : "vps");
            if (scenario == "malformed-owner") {
                core::set(*binding.as_object(), "auth", core::JsonObject{});
            }
            write(core::state_root(home) / "access-primary.json", core::serialize_json(binding));
            expected = scenario == "bad-generation" ? std::string(64, 'b') : digest(leaf);
        }
        const auto invocation = core::HelperInvocation::make_import(profile, expected,
            scenario == "wrong-account" ? std::string(16, 'b') : account_hash);
        REQUIRE(invocation);
        auto grant = grant_for_fixture(home, target, PlatformRole::helper, *invocation,
            scenario == "removed-read" ? std::vector<fs::path>{} : std::vector<fs::path>{profile_home}, {});
        if (scenario == "removed-endpoint") {
            REQUIRE(grant.remove_endpoint_for_fixture(EndpointKind::usage));
            CHECK_FALSE(grant.remove_endpoint_for_fixture(EndpointKind::usage));
        }
        auto traffic = std::make_shared<Traffic>();
        auto supervisor = Supervisor::fixture(grant, fixture_release(fixture.path, target),
            std::make_unique<RecordingTransport>(traffic, "fabricated-account"));
        auto pair = FdChannel::broker_pair();
        REQUIRE(pair);
        REQUIRE(pair->first.set_deadline(10s));
        REQUIRE(pair->second.set_deadline(10s));
        auto serving = std::async(std::launch::async, [&] { return supervisor.serve(std::move(pair->first)); });
        REQUIRE(send_wire(pair->second, wire::Envelope{1, wire::Bootstrap{"fixture"}}));
        REQUIRE(pair->second.recv_encoded());
        REQUIRE(send_wire(pair->second, wire::Envelope{2, wire::NetworkUsageCandidate{
            scenario == "wrong-profile" ? "pavlovcik" : "primary", candidate}}));
        const auto raw = pair->second.recv_encoded();
        REQUIRE(raw);
        const auto response = wire::decode_reply(raw->value);
        REQUIRE(response);
        const bool allowed = scenario == "missing" || scenario == "current";
        if (allowed) {
            REQUIRE(std::holds_alternative<wire::Http>(response->response));
            CHECK(std::get<wire::Http>(response->response).status == 200);
        } else {
            REQUIRE(std::holds_alternative<wire::Error>(response->response));
            CHECK(std::get<wire::Error>(response->response).code == "denied");
        }
        static_cast<void>(std::move(pair->second).into_owned_fd());
        CHECK(serving.get());
        CHECK(traffic->requests == static_cast<std::size_t>(allowed));
        CHECK(traffic->usage_matches == allowed);
        if (scenario == "missing") {
            CHECK_FALSE(fs::exists(profile_home / "auth.json"));
        }
    }
}

}  // namespace
}  // namespace watchdog::platform::tests

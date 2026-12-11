#include "../broker/socket_home_fixture.hpp"
#include "engine_fixture.hpp"
#include "watchdog/platform/confinement.hpp"

namespace watchdog::platform::tests {
namespace {

using namespace std::chrono_literals;
using core::Json;
using core::JsonArray;
using core::JsonObject;

constexpr std::string_view worker_name = "platform_socket_capability";

core::ProcessOutput confined_probe(const SocketHome& fixture, const fs::path& worker,
                                   std::span<const std::string> args,
                                   std::chrono::seconds deadline) {
    const auto grant = grant_for_fixture(fixture.home, fixture_target(), PlatformRole::helper,
                                         verb(core::Verb::probe), {fixture.home}, {});
    REQUIRE(grant.allows_rpc(id("primary")));
    const auto release = fixture.temp.path / "release";
    fs::create_directories(release);
    auto launch = prepare(grant, worker, release, WATCHDOG_MACOS_POLICY_ROOT, args);
    REQUIRE(launch.has_value());
    launch->set_fixture_deadline(deadline);
    auto supervisor = Supervisor::fixture(grant, fixture_release(release), std::make_unique<NoNetwork>());
    auto output = run_confined(std::move(supervisor), std::move(*launch));
    REQUIRE(output.has_value());
    CHECK(output->code == 0);
    CHECK_FALSE(output->timed_out);
    CHECK_FALSE(output->stdout_truncated);
    return std::move(*output);
}

std::string request_method(const Json& request) {
    const auto* field_value = request.get("method");
    if (field_value == nullptr || field_value->as_string() == nullptr) {
        throw std::runtime_error("socket fixture request has no method");
    }
    return *field_value->as_string();
}

#ifdef __linux__
constexpr std::string_view child = "confined_linux_socket_metadata_child";

RpcFixture::Handler linux_responder(fs::path home, std::vector<std::string>& methods) {
    return [home = std::move(home), &methods](const Json& request) -> Json {
        const auto method = request_method(request);
        methods.push_back(method);
        if (method == "initialize") {
            return JsonObject{{"codexHome", (home / ".codex").string()}, {"userAgent", "codex/1.2.3"}};
        }
        if (method == "initialized") {
            return {};
        }
        if (method == "model/list") {
            return JsonObject{{"data", JsonArray{}}, {"nextCursor", nullptr}};
        }
        if (method == "remoteControl/status/read") {
            return JsonObject{{"status", "connected"}, {"environmentId", "fixture"}};
        }
        if (method == "account/read") {
            return JsonObject{{"chatgpt", JsonObject{{"planType", "plus"}}}};
        }
        if (method == "account/rateLimits/read") {
            return JsonObject{{"limitId", "codex"}, {"primary", JsonObject{{"usedPercent", 0}}}};
        }
        if (method == "thread/list") {
            return JsonObject{{"data", JsonArray{}}};
        }
        throw std::runtime_error("unexpected confined probe method");
    };
}

void linux_probe_fixture(bool write_record) {
    REQUIRE(fs::is_regular_file(linux_confinement::BWRAP));
    const SocketHome home;
    const auto primary = id("primary");
    const ExternalSocket external(ExternalSocket::distinct_marker());
    external.link(home, primary);
    if (write_record) {
        home.pid_record(primary, ::getpid());
    }
    std::vector<std::string> methods;
    RpcFixture rpc(external.path, linux_responder(home.home, methods));
    const auto output = confined_probe(home, engine_worker(worker_name), engine_args(child), 15s);
    rpc.finish();
    const std::string text(output.stdout_bytes.begin(), output.stdout_bytes.end());
    CHECK(text.find("seccompInstalled=true") != std::string::npos);
    CHECK(text.find("directSocketVisible=false") != std::string::npos);
    const auto report = parse_fixture_record(text, "helperEnvelope=");
    CHECK(field(report, "op") == "probe");
    CHECK(field(report, "ok") == true);
    CHECK(field(field(report, "report"), "socketPresent") == true);
    CHECK(field(field(report, "report"), "status") == "ok");
    CHECK(methods == std::vector<std::string>{"initialize", "initialized", "model/list",
        "remoteControl/status/read", "account/read", "account/rateLimits/read", "thread/list"});
}

TEST_CASE("confined_linux_socket_metadata_child") {
    unconfined_engine_child(engine_worker(worker_name), child);
}

TEST_CASE("confined_linux_metadata_hides_external_target_but_worker_probe_succeeds") {
    linux_probe_fixture(true);
}

TEST_CASE("confined_linux_missing_record_stays_present_and_probe_succeeds") {
    linux_probe_fixture(false);
}
#endif

#ifdef __APPLE__
constexpr std::string_view child = "confined_mac_fd_ws_child";

void mac_probe_fixture(const fs::path& worker, std::span<const std::string> args) {
    const SocketHome home;
    const auto primary = id("primary");
    const ExternalSocket external(ExternalSocket::distinct_marker());
    external.link(home, primary);
    home.pid_record(primary, ::getpid());
    std::vector<std::string> methods;
    RpcFixture rpc(external.path, [&](const Json& request) -> Json {
        const auto method = request_method(request);
        methods.push_back(method);
        if (method == "initialize") {
            return JsonObject{{"codexHome", "/fixture/socket-capability"}};
        }
        if (method == "initialized") {
            return {};
        }
        throw std::runtime_error("unexpected confined initialization method");
    });
    const auto canonical = fs::canonical(home.socket(primary));
    const auto relative = canonical.lexically_relative(fs::canonical(home.home));
    REQUIRE_FALSE(relative.empty());
    REQUIRE(*relative.begin() == "..");
    const auto output = confined_probe(home, worker, args, 5s);
    rpc.finish();
    const std::string text(output.stdout_bytes.begin(), output.stdout_bytes.end());
    for (const auto marker : {"stage=started", "metadataSocketPresent=true", "requestSent=true",
                             "serverConnected=true", "upgradeObserved=true", "initializeObserved=true",
                             "initializedObserved=true", "mappedRuntimeError=none",
                             "codexHome=/fixture/socket-capability"}) {
        CAPTURE(marker);
        CHECK(text.find(marker) != std::string::npos);
    }
    CHECK(methods == std::vector<std::string>{"initialize", "initialized"});
}

TEST_CASE("confined_mac_fd_ws_child") {
    unconfined_engine_child(engine_worker(worker_name), child);
}

TEST_CASE("confined_mac_fd_to_ws_initializes_under_real_seatbelt") {
    mac_probe_fixture(engine_worker(worker_name), engine_args(child));
}

TEST_CASE("C++ RpcPort initializes over the real Seatbelt descriptor") {
    const std::array args{std::string("socket-rpc")};
    mac_probe_fixture(WATCHDOG_MAINTENANCE_WORKER, args);
}
#endif

}  // namespace
}  // namespace watchdog::platform::tests

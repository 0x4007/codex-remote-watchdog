#if (defined(__linux__) || defined(__APPLE__)) && !defined(NDEBUG)

#include "engine_fixture.hpp"
#include "watchdog/platform/broker.hpp"
#include "watchdog/platform/confinement.hpp"

#include <chrono>
#include <future>

namespace watchdog::platform::tests {
namespace {

using namespace std::chrono_literals;

constexpr std::string_view health_child = "gateway_health_child";
constexpr std::string_view stalled_child = "gateway_health_stalled_child";
constexpr std::string_view worker_name = "platform_gateway_health";
constexpr std::array<std::string_view, 3> paths{
    "/health/upstream", "/admin/providers/capacity", "/admin/providers/codex/overage-usage",
};
constexpr std::string_view upstream =
    R"({"auth":{"account_count":1,"accounts":[{"slot":1,"access_token_expired":false,"native_owner_codex_home":null}]}})";
constexpr std::string_view capacity =
    R"({"cache_state":"live","sources":[{"source":"codex","slot":1,"state":"available","account_cohort_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]})";
constexpr std::string_view identities =
    R"({"data":[{"slot":1,"account_id_hash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","account_cohort_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]})";

enum class Case { healthy, oversized_capacity, missing_direct_target, stalled_worker };

std::string padded_capacity(std::size_t size) {
    auto value = parse_fixture_json(capacity);
    core::set(*value.as_object(), "padding", "");
    const auto empty = core::serialize_json(core::sorted_json(value));
    REQUIRE(empty.size() <= size);
    core::set(*value.as_object(), "padding", std::string(size - empty.size(), 'p'));
    auto encoded = core::serialize_json(core::sorted_json(value));
    REQUIRE(encoded.size() == size);
    return encoded;
}

struct FixtureRun {
    core::Result<core::ProcessOutput, core::RuntimeError> output;
    bool server_completed;
    std::vector<std::string> requests;
};

FixtureRun gateway_fixture(Case which) {
#ifdef __linux__
    REQUIRE_MESSAGE(fs::is_regular_file(linux_confinement::BWRAP),
                    "actual Linux fixture requires rootless bwrap");
#endif
    const TempDir fixture("wd-gateway-health");
    const auto home = fixture.path / "home";
    const auto primary = home / ".codex";
    fs::create_directories(primary);
    const auto release_root = fixture.path / "release";
    fs::create_directories(release_root);
#ifdef __APPLE__
    const fs::path policy_root(WATCHDOG_MACOS_POLICY_ROOT);
#else
    const auto policy_root = release_root;
#endif
    const auto target = fixture_target();
    const auto grant = grant_for_fixture(home, target, PlatformRole::helper,
                                        verb(core::Verb::gateway_pool), {primary}, {});
    const auto worker = engine_worker(worker_name);
    auto launch = prepare(grant, worker, release_root, policy_root,
                          engine_args(which == Case::stalled_worker ? stalled_child : health_child));
    REQUIRE(launch);
    launch->set_fixture_deadline(which == Case::stalled_worker ? 250ms : 15s);
    const auto capacity_body = padded_capacity(core::MAX_ADMIN_CAPACITY_BODY_BYTES +
                                               (which == Case::oversized_capacity ? 1U : 0U));
    const std::array bodies{upstream, std::string_view(capacity_body), identities};
    std::promise<void> served;
    auto settled = served.get_future();
    std::vector<std::string> requests;
    HttpFixture server([&](std::string_view request) {
        const auto index = requests.size();
        if (index >= paths.size() || request.size() > 16 * 1024 ||
            !request.starts_with("GET " + std::string(paths[index]) + " HTTP/1.1\r\n")) {
            throw std::runtime_error("synthetic gateway received an unexpected route");
        }
        if (index != 0 && lowercase(request).find("authorization: bearer fixture-admin") == std::string::npos) {
            throw std::runtime_error("synthetic gateway lacked its fabricated admin authorization");
        }
        requests.emplace_back(paths[index]);
        if (requests.size() == paths.size()) {
            served.set_value();
        }
        const auto body = bodies[index];
        return "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: " +
               std::to_string(body.size()) + "\r\nconnection: close\r\n\r\n" + std::string(body);
    });
    if (which != Case::missing_direct_target) {
        write(primary / ".direct-target", "127.0.0.1:" + std::to_string(server.port()));
    }
    auto supervisor = Supervisor::fixture(grant, fixture_release("/tmp/platform-gateway-health-release", target),
        std::make_unique<Transport>(Endpoints::fixture(server.base())));
    const auto started = std::chrono::steady_clock::now();
    auto output = run_confined(std::move(supervisor), std::move(*launch));
    const auto elapsed = std::chrono::steady_clock::now() - started;
    const bool complete = settled.wait_for(1s) == std::future_status::ready;
    server.finish();
    require_fixture_rebound(server.port());
    CHECK(elapsed < 20s);
    return {std::move(output), complete, std::move(requests)};
}

std::string check_started(const core::ProcessOutput& output) {
    CHECK(output.code == 0);
    CHECK_FALSE(output.timed_out);
    CHECK_FALSE(output.stdout_truncated);
    CHECK_FALSE(output.stderr_truncated);
    std::string stdout_text(output.stdout_bytes.begin(), output.stdout_bytes.end());
    for (const auto* marker : {"directGatewayAttempt=attempted", "directGatewayDenied=true",
                               "directGatewayError=permission_denied"}) {
        CHECK(stdout_text.find(marker) != std::string::npos);
    }
    return stdout_text;
}

TEST_CASE("gateway_health_child") {
    unconfined_engine_child(engine_worker(worker_name), health_child, "directGatewayAttempt=");
}

TEST_CASE("gateway_health_stalled_child") {
    unconfined_engine_child(engine_worker(worker_name), stalled_child, "fixtureWorker=stalled");
}

TEST_CASE("confined_gateway_health_reads_through_broker_and_synthetic_loopback") {
    const auto run = gateway_fixture(Case::healthy);
    REQUIRE(run.output);
    const auto stdout_text = check_started(*run.output);
#ifdef __linux__
    CHECK(stdout_text.find("seccompInstalled=true") != std::string::npos);
#endif
    const auto envelope = parse_fixture_record(stdout_text, "helperEnvelope=");
    CHECK(field(envelope, "op") == core::Json("gateway-pool"));
    CHECK(field(envelope, "ok") == core::Json(true));
    const auto& pool = field(envelope, "pool");
    CHECK(field(pool, "state") == core::Json("ok"));
    CHECK(field(field(pool, "authHealth"), "state") == core::Json("ok"));
    CHECK(run.server_completed);
    CHECK(std::ranges::equal(run.requests, paths));
}

TEST_CASE("confined_gateway_setup_failure_is_not_confinement_and_releases_listener") {
    const auto run = gateway_fixture(Case::missing_direct_target);
    REQUIRE(run.output);
    CHECK(run.output->code == 0);
    CHECK_FALSE(run.output->timed_out);
    const std::string stdout_text(run.output->stdout_bytes.begin(), run.output->stdout_bytes.end());
    CHECK(stdout_text.find("directGatewayAttempt=setup_failure") != std::string::npos);
    CHECK(stdout_text.find("directGatewayError=setup_failure") != std::string::npos);
    CHECK(stdout_text.find("directGatewayDenied=false") != std::string::npos);
    CHECK(stdout_text.find("directGatewayAttempt=attempted") == std::string::npos);
    CHECK(stdout_text.find("directGatewayDenied=true") == std::string::npos);
    CHECK(stdout_text.find("helperEnvelope=") == std::string::npos);
    CHECK(run.requests.empty());
    CHECK_FALSE(run.server_completed);
}

TEST_CASE("confined_gateway_worker_deadline_reaps_worker_and_releases_listener") {
    const auto run = gateway_fixture(Case::stalled_worker);
    REQUIRE(run.output);
    CHECK(run.output->timed_out);
    CHECK(run.output->code != 0);
    const std::string stdout_text(run.output->stdout_bytes.begin(), run.output->stdout_bytes.end());
    CHECK(stdout_text.find("fixtureWorker=stalled") != std::string::npos);
    CHECK(run.requests.empty());
    CHECK_FALSE(run.server_completed);
}

TEST_CASE("confined_gateway_capacity_above_budget_remains_unknown_with_same_three_reads") {
    const auto run = gateway_fixture(Case::oversized_capacity);
    REQUIRE(run.output);
    const auto stdout_text = check_started(*run.output);
    const auto envelope = parse_fixture_record(stdout_text, "helperEnvelope=");
    CHECK(field(envelope, "ok") == core::Json(false));
    const auto& pool = field(envelope, "pool");
    CHECK(field(pool, "state") == core::Json("ok"));
    CHECK(field(field(pool, "authHealth"), "state") == core::Json("unknown"));
    CHECK(run.server_completed);
    CHECK(std::ranges::equal(run.requests, paths));
}

}  // namespace
}  // namespace watchdog::platform::tests
#endif

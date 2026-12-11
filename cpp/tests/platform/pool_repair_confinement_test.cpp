#if defined(__APPLE__) && !defined(NDEBUG)

#include "credential_fixture.hpp"
#include "engine_fixture.hpp"
#include "watchdog/platform/broker.hpp"

#include <chrono>

namespace watchdog::platform::tests {
namespace {

using namespace std::chrono_literals;

constexpr std::string_view child = "pool_repair_child";
constexpr std::int64_t now = 1'900'000'000'000;
constexpr std::string_view account = "fabricated-account";
constexpr std::string_view user = "fabricated-user";

fs::path write_gateway_release(const fs::path& gateway) {
    const std::string source_sha(40, 'a');
    const auto release = gateway / ".data/releases" / source_sha;
    fs::create_directories(release);
    write(gateway / ".data/kv-bun.sqlite3", "synthetic kv");
    fs::create_symlink(fs::path("releases") / source_sha, gateway / ".data/current");
    constexpr std::string_view bun_bytes = "synthetic never-executed Bun";
    const auto bun_sha = fixture_hash(bun_bytes);
    const auto bun = gateway / ".data/runtimes/bun/darwin-arm64" / ("1.4.0-" + bun_sha) / "bun";
    write(bun, bun_bytes);
    write(release / ".uos-release.json", core::serialize_json(core::sorted_json(core::JsonObject{
        {"schema", 3}, {"git_sha", source_sha}, {"platform", "darwin"}, {"architecture", "arm64"},
        {"native_kv", core::JsonObject{}},
        {"runtime", core::JsonObject{{"version", "1.4.0"}, {"binarySha256", bun_sha}}},
    })));
    write(gateway / "ops/runtime-bunfig.toml", "");
    return bun;
}

void confined(const fs::path& worker, bool remove_read) {
    const TempDir fixture("p3");
    const auto home = fixture.path / "h";
    const auto state = core::state_root(home);
    fs::create_directories(state);
    REQUIRE(chmod(state.c_str(), 0700) == 0);
    const auto auth = make_access_fixture(account, user, now);
    const auto primary = id("primary");
    const auto primary_path = core::profile_path(home, primary);
    const auto other_path = core::profile_path(home, id("pavlovcik"));
    write(primary_path, auth.leaf);
    write(other_path, auth.native);
    write(state / "access-primary.json", core::serialize_json(access_envelope(auth.binding, "export")));

    const auto target = core::ExecutionTarget::remote(core::HostId::mac);
    const auto invocation = verb(core::Verb::gateway_pool_repair);
    const auto production = worker_grant(target, PlatformRole::helper, invocation).value();
    auto reads = remap_grant_paths(production.read_roots(), production.home(), home);
    if (remove_read) {
        REQUIRE(std::erase(reads, core::profile_config_home(home, primary)) == 1);
    }
    const auto grant = grant_for_fixture(home, target, PlatformRole::helper, invocation,
        std::move(reads), remap_grant_paths(production.write_roots(), production.home(), home));
    CHECK(grant.needs() == production.needs());
    CHECK(grant.endpoints() == production.endpoints());
    CHECK(grant.fixed_operations() == production.fixed_operations());
    CHECK(grant.rpc_profiles() == production.rpc_profiles());
    write(state / "fixture.json", core::serialize_json(core::JsonObject{
        {"needs", needs_json(production)}, {"envelope", access_envelope(auth.binding, "gateway-pool-repair")},
    }));
    const auto& host = core::host_config(core::HostId::mac);
    const auto gateway = home / fs::path(host.gateway_repo).lexically_relative(host.home);
    const auto bun = write_gateway_release(gateway);
    const auto release_root = fixture.path / "release";
    const auto bridge = release_root / "ops/gateway-repair-bridge.mjs";
    write(bridge, "synthetic immutable bridge");
    const auto pin = core::ReleasePin::make(std::string(40, 'b'), std::string(64, 'c'),
                                            target.native_target()).value();
    const core::NativeRelease release{pin, release_root, release_root / "run-controller",
                                      release_root / "run-helper"};
    HttpFixture server([](std::string_view request) {
        constexpr std::array<std::string_view, 3> allowed{
            "/health/upstream", "/admin/providers/capacity", "/admin/providers/codex/overage-usage",
        };
        const auto start = request.find(' ');
        const auto end = start == std::string_view::npos ? start : request.find(' ', start + 1);
        if (end == std::string_view::npos || request.size() > 8192 ||
            std::ranges::find(allowed, request.substr(start + 1, end - start - 1)) == allowed.end() ||
            lowercase(request).find("authorization: bearer fixture-admin") == std::string::npos) {
            throw std::runtime_error("pool-repair fixture request did not match a closed admin read");
        }
        return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    });
    const core::FixedOperation operation = core::fixed::ExternalOnlyGatewayPoolRepair{primary, 120'000};
    auto setup = Supervisor::fixture_with_fixed_effects(grant, release,
        std::make_unique<Transport>(Endpoints::fixture(server.base())),
        {{operation, FixedFixturePhase::main, process(0, "fixture bridge applied")}});
    REQUIRE(setup);
    auto& [supervisor, calls] = *setup;
    auto launch = prepare(grant, worker, release_root, WATCHDOG_MACOS_POLICY_ROOT, engine_args(child));
    REQUIRE(launch);
    launch->set_fixture_deadline(10s);
    const auto result = run_confined(std::move(supervisor), std::move(*launch));
    server.finish();
    REQUIRE(result);
    REQUIRE(result->code == 0);
    const std::string stdout_text(result->stdout_bytes.begin(), result->stdout_bytes.end());
    for (const auto* marker : {"stage=started", "bootstrap=verified", "otherRead=denied otherWrite=denied"}) {
        CHECK(stdout_text.find(marker) != std::string::npos);
    }
    const auto receipt = state / "fixture-result.json";
    const auto actual = parse_fixture_json(read(receipt));
    const auto& repair = field(actual, "repair");
    CHECK(fixture_file_mode(receipt) == 0600);
    if (remove_read) {
        CHECK(stdout_text.find("primaryReadable=false") != std::string::npos);
        CHECK(field(repair, "attempted") == core::Json(false));
        CHECK(field(actual, "detail") == core::Json("no bound external consumer"));
        CHECK(calls.calls().empty());
        CHECK(calls.remaining() == 1);
    } else {
        CHECK(stdout_text.find("primaryReadable=true") != std::string::npos);
        CHECK(field(repair, "attempted") == core::Json(true));
        CHECK(field(repair, "ok") == core::Json(true));
        CHECK(calls.assert_consumed());
        const auto trace = calls.calls();
        REQUIRE(trace.size() == 1);
        CHECK(trace.front().operation == operation);
        CHECK(trace.front().program == fs::canonical(bun));
        CHECK(std::ranges::find(trace.front().args, primary_path.string()) != trace.front().args.end());
        CHECK(std::ranges::find(trace.front().args, bridge.string()) != trace.front().args.end());
        REQUIRE(trace.front().env);
        CHECK(trace.front().env->at("HOME") == home.string());
    }
    const bool primary_preserved = read(primary_path) == auth.leaf;
    const bool other_preserved = read(other_path) == auth.native;
    CHECK(primary_preserved);
    CHECK(other_preserved);
    require_fixture_rebound(server.port());
}

TEST_CASE("pool_repair_child") {
    unconfined_engine_child(engine_worker("pool_repair_confinement"), child);
}

TEST_CASE("pool_repair_reads_only_the_primary_consumer_under_real_confinement") {
    const auto worker = engine_worker("pool_repair_confinement");
    confined(worker, false);
    confined(worker, true);
}

}  // namespace
}  // namespace watchdog::platform::tests
#endif

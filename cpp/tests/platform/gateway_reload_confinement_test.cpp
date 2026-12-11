#if defined(__APPLE__) && !defined(NDEBUG)

#include "engine_fixture.hpp"
#include "watchdog/platform/broker.hpp"

#include <chrono>
#include <unistd.h>

namespace watchdog::platform::tests {
namespace {

using namespace std::chrono_literals;
using namespace core::fixed;
using Phase = FixedFixturePhase;

constexpr std::int64_t now = 1'800'000'000'000;
constexpr std::string_view plist_relative = "Library/LaunchAgents/com.ubiquity.ai.local.plist";
constexpr std::string_view child = "gateway_reload_child";
constexpr std::string_view config =
    "model_provider = \"uos\"\n[model_providers.uos]\nbase_url = \"http://127.0.0.1:7999/v1\"\n";
constexpr std::string_view auth_canary = "synthetic credential canary";
constexpr std::string_view plist_contents = "<plist><dict><key>ProgramArguments</key><array>"
    "<string>fixture-gateway</string><string>--host</string><string>0.0.0.0</string></array></dict></plist>";

enum class Case {
    success, reload_failure, changed, endpoint_removed, plist_root_removed, plist_rule_removed,
    state_root_removed, state_rule_removed, writable_plist, symlink_plist, cycle_read, cycle_rule_removed,
};

std::string job(bool current, bool changed) {
    const auto host = current ? "0.0.0.0" : (changed ? "127.0.0.2" : "127.0.0.1");
    return "gui/501/com.ubiquity.ai.local = {\npath = " + std::string(GATEWAY_PLIST_PATH) +
           "\nstate = exited\nlast exit code = 1\narguments = {\nfixture-gateway\n--host\n" + host + "\n}\n}\n";
}

std::vector<FixedFixtureStep> script(Case which) {
    const bool failure = which == Case::reload_failure;
    std::vector<FixedFixtureStep> steps{
        {GatewayListenerRead{}, Phase::main, process(1)},
        {GatewayJobRead{}, Phase::main, process(0, job(false, false))},
        {GatewayListenerRead{}, Phase::main, process(1)},
        {GatewayJobRead{}, Phase::main, process(0, job(false, which == Case::changed))},
        {MacGatewayDefinitionReload{}, Phase::gateway_bootout, process(0)},
        {MacGatewayDefinitionReload{}, Phase::gateway_bootstrap, process(failure ? 1 : 0)},
    };
    if (failure) {
        steps.push_back({GatewayListenerRead{}, Phase::main, process(1)});
        steps.push_back({GatewayJobRead{}, Phase::main, process(0, job(false, false))});
    } else {
        steps.push_back({MacGatewayDefinitionReload{}, Phase::gateway_verify, process(0, job(true, false))});
        steps.push_back({GatewayJobRead{}, Phase::main, process(0, job(true, false))});
        steps.push_back({GatewayListenerRead{}, Phase::main,
            process(0, "bun 123 nv 10u IPv4 0x1 0t0 TCP *:7999 (LISTEN)\n")});
    }
    return steps;
}

void fixture_policies(const fs::path& root, Case which, bool cycle) {
    fs::create_directories(root);
    for (const auto& entry : fs::directory_iterator(WATCHDOG_MACOS_POLICY_ROOT)) {
        if (entry.is_regular_file()) {
            fs::copy_file(entry.path(), root / entry.path().filename());
        }
    }
    if (which != Case::plist_rule_removed && which != Case::state_rule_removed &&
        which != Case::cycle_rule_removed) {
        return;
    }
    const auto policy = root / (cycle ? "read.sb" : "state-write.sb");
    auto contents = read(policy);
    const std::string_view anchor = which == Case::state_rule_removed ?
        "(allow file-write* (subpath (param \"WRITE_STATE\")))\n" :
        "  (literal (param \"READ_GATEWAY_PLIST\"))\n";
    const auto position = contents.find(anchor);
    REQUIRE(position != std::string::npos);
    REQUIRE(contents.find(anchor, position + anchor.size()) == std::string::npos);
    contents.erase(position, anchor.size());
    write(policy, contents);
}

void verify_reload_effects(Case which, const std::string& stdout_text, const core::Json& envelope,
                           const FixedFixtureHandle& effects, const fs::path& record,
                           std::size_t request_count) {
    const auto calls = effects.calls();
    std::vector<const FixedFixtureCall*> mutations;
    for (const auto& call : calls) {
        if (std::holds_alternative<MacGatewayDefinitionReload>(call.operation)) {
            mutations.push_back(&call);
        }
    }
    if (which == Case::success || which == Case::reload_failure) {
        CHECK(effects.assert_consumed());
        const auto expected = which == Case::success ? "reloaded" : "reload-failed";
        CHECK(field(envelope, "result") == core::Json(expected));
        REQUIRE(mutations.size() >= 2);
        const auto& before = mutations[0]->state_snapshots.at("gateway-recovery.json");
        CHECK(field(before, "outcome") == core::Json("attempting"));
        CHECK(field(before, "attemptedAtMs") == core::Json(now));
        const auto after = parse_fixture_json(read(record));
        CHECK(field(after, "fingerprint") == field(before, "fingerprint"));
        CHECK(field(after, "outcome") == core::Json(expected));
        CHECK(fixture_file_mode(record) == 0600);
        CHECK(mutations[0]->program == fs::path("/bin/launchctl"));
        CHECK((mutations[0]->args == std::vector<std::string>{"bootout", "gui/501/com.ubiquity.ai.local"}));
        CHECK((mutations[1]->args == std::vector<std::string>{"bootstrap", "gui/501", std::string(GATEWAY_PLIST_PATH)}));
        CHECK(request_count == 3);
        if (which == Case::reload_failure) {
            const auto repeat = parse_fixture_record(stdout_text, "repeatEnvelope=");
            CHECK(field(repeat, "result") == core::Json("already-attempted"));
        }
    } else if (which == Case::changed) {
        CHECK(field(envelope, "result") == core::Json("precondition-changed"));
        CHECK(mutations.empty());
        CHECK(field(parse_fixture_json(read(record)), "outcome") == core::Json("precondition-changed"));
    } else if (which == Case::state_root_removed || which == Case::state_rule_removed) {
        CHECK(field(envelope, "result") == core::Json("record-failed"));
        CHECK_FALSE(fs::exists(record));
        CHECK(mutations.empty());
    } else {
        CHECK(field(envelope, "result") == core::Json("not-eligible"));
        CHECK_FALSE(fs::exists(record));
        CHECK(mutations.empty());
        if (which == Case::endpoint_removed) {
            CHECK(request_count == 0);
        }
    }
}

void confined(const fs::path& worker, Case which) {
    REQUIRE(geteuid() == GATEWAY_JOB_UID);
    const TempDir fixture("g5");
    const auto home = fixture.path / "h";
    const auto state = core::state_root(home);
    const auto plist = home / plist_relative;
    fs::create_directories(state);
    write(home / ".codex/config.toml", config);
    write(home / ".codex/auth.json", auth_canary);
    write(plist.parent_path() / "untrusted.plist", "adjacent canary");
    write(plist, plist_contents, which == Case::writable_plist ? 0666 : 0600);
    if (which == Case::symlink_plist) {
        auto actual = plist;
        actual.replace_extension("real");
        fs::rename(plist, actual);
        fs::create_symlink(actual, plist);
    }
    const auto target = core::ExecutionTarget::remote(core::HostId::mac);
    const bool cycle = which == Case::cycle_read || which == Case::cycle_rule_removed;
    const auto invocation = verb(cycle ? core::Verb::cycle : core::Verb::gateway_reload);
    const auto production = worker_grant(target, PlatformRole::helper, invocation).value();
    auto reads = remap_grant_paths(production.read_roots(), production.home(), home);
    auto writes = remap_grant_paths(production.write_roots(), production.home(), home);
    if (which == Case::plist_root_removed) {
        REQUIRE(std::erase(reads, plist) == 1);
    }
    if (which == Case::state_root_removed) {
        REQUIRE(writes == std::vector{state});
        writes.clear();
    }
    auto grant = grant_for_fixture(home, target, PlatformRole::helper, invocation,
                                   std::move(reads), std::move(writes));
    CHECK(grant.needs() == production.needs());
    CHECK(grant.fixed_operations() == production.fixed_operations());
    CHECK(grant.rpc_profiles() == production.rpc_profiles());
    CHECK(grant.metadata_profiles() == production.metadata_profiles());
    CHECK(grant.endpoints() == production.endpoints());
    if (which == Case::endpoint_removed) {
        REQUIRE(grant.remove_endpoint_for_fixture(EndpointKind::gateway_read));
        REQUIRE_FALSE(grant.remove_endpoint_for_fixture(EndpointKind::gateway_read));
    }
    std::size_t served = 0;
    HttpFixture server([&, which](std::string_view request) {
        if (!request.starts_with("GET /v1/models HTTP/1.1\r\n") || request.size() > 8192 ||
            lowercase(request).find("authorization:") != std::string::npos) {
            throw std::runtime_error("gateway fixture request did not match the public models read");
        }
        if (++served == 3 && which == Case::success) {
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        }
        return "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n{";
    });
    write(state / "fixture.json", core::serialize_json(core::JsonObject{
        {"address", "127.0.0.1:" + std::to_string(server.port())}, {"repeat", which == Case::reload_failure},
        {"needs", needs_json(production)}, {"verb", core::as_str(invocation.verb())}, {"cycle", cycle},
    }));
    const auto release_root = fixture.path / "release";
    fs::create_directories(release_root);
    auto setup = Supervisor::fixture_with_fixed_effects(grant, fixture_release(release_root, target),
        std::make_unique<Transport>(Endpoints::fixture(server.base())),
        cycle ? std::vector<FixedFixtureStep>{} : script(which));
    REQUIRE(setup);
    auto& [supervisor, effects] = *setup;
    const auto policy = fixture.path / "policies";
    fixture_policies(policy, which, cycle);
    auto launch = prepare(grant, worker, release_root, policy, engine_args(child));
    REQUIRE(launch);
    launch->set_fixture_deadline(12s);
    const auto started = std::chrono::steady_clock::now();
    const auto result = run_confined(std::move(supervisor), std::move(*launch));
    CHECK(std::chrono::steady_clock::now() - started < 15s);
    server.finish();
    REQUIRE(result);
    REQUIRE(result->code == 0);
    const std::string stdout_text(result->stdout_bytes.begin(), result->stdout_bytes.end());
    for (const auto* marker : {"stage=started", "bootstrap=verified", "directNetwork=denied",
                              "adjacentLibrary=denied", "credentialWrite=denied"}) {
        CHECK(stdout_text.find(marker) != std::string::npos);
    }
    if (cycle) {
        CHECK(stdout_text.find(which == Case::cycle_read ? "cyclePlistReadable=true" : "cyclePlistReadable=false") != std::string::npos);
        CHECK(effects.assert_consumed());
        CHECK(server.requests() == 0);
    } else {
        CHECK(stdout_text.find("otherGatewayReads=denied") != std::string::npos);
        const auto envelope = parse_fixture_record(stdout_text, "helperEnvelope=");
        verify_reload_effects(which, stdout_text, envelope, effects, state / "gateway-recovery.json",
                              server.requests());
        const bool auth_preserved = read(home / ".codex/auth.json") == auth_canary;
        CHECK(auth_preserved);
    }
    require_fixture_rebound(server.port());
}

TEST_CASE("gateway_reload_child") {
    unconfined_engine_child(engine_worker("gateway_reload_confinement"), child);
}

TEST_CASE("confined_gateway_reload_composes_reads_state_and_narrow_removals") {
    const auto worker = engine_worker("gateway_reload_confinement");
    for (const auto which : {Case::success, Case::reload_failure, Case::changed, Case::endpoint_removed,
              Case::plist_root_removed, Case::plist_rule_removed, Case::state_root_removed,
              Case::state_rule_removed, Case::writable_plist, Case::symlink_plist,
              Case::cycle_read, Case::cycle_rule_removed}) {
        CAPTURE(static_cast<int>(which));
        confined(worker, which);
    }
}

}  // namespace
}  // namespace watchdog::platform::tests
#endif

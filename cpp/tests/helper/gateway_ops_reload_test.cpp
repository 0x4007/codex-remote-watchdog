#if defined(__APPLE__) && !defined(NDEBUG)

#include "access_fixture.hpp"
#include "watchdog/helper/gateway_ops.hpp"
#include "watchdog/helper/support.hpp"

#include <doctest.h>

#include <array>
#include <deque>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

#include <sys/stat.h>

using namespace watchdog;
using namespace watchdog::core;
using namespace watchdog::gateway;
using namespace watchdog::helper;
using namespace watchdog::helper::test;

namespace {

namespace fs = std::filesystem;
constexpr auto plist_relative = "Library/LaunchAgents/com.ubiquity.ai.local.plist";
constexpr auto config =
    "model_provider = \"uos\"\n[model_providers.uos]\nbase_url = \"http://127.0.0.1:7999/v1\"\n";
constexpr auto plist_xml =
    "<plist><dict><key>ProgramArguments</key><array><string>fixture-gateway</string>"
    "<string>--host</string><string>0.0.0.0</string></array></dict></plist>";

enum class ReloadCase {
    success, reload_failure, changed, endpoint_removed, plist_root_removed, plist_rule_removed,
    state_root_removed, state_rule_removed, writable_plist, symlink_plist,
};

std::string job(bool current = false, bool changed = false) {
    const auto* host = current ? "0.0.0.0" : changed ? "127.0.0.2" : "127.0.0.1";
    return "gui/501/com.ubiquity.ai.local = {\npath = " + std::string(GATEWAY_PLIST_PATH)
        + "\nstate = exited\nlast exit code = 1\narguments = {\nfixture-gateway\n--host\n" + host + "\n}\n}\n";
}

struct FixedStep {
    FixedOperation operation;
    ProcessOutput result;
};

class ReloadRuntime final : public FixtureRuntime {
public:
    explicit ReloadRuntime(fs::path record) : record_(std::move(record)) {}
    std::deque<Result<HttpReply, RuntimeError>> reads;
    std::deque<FixedStep> steps;
    unsigned auth_reads = 0;
    std::vector<Json> before_mutations;

    Result<HttpReply, RuntimeError> network(const NetworkRequest& request) override {
        const auto* read = std::get_if<network::GatewayRead>(&request);
        REQUIRE(read);
        REQUIRE(read->kind == GatewayReadKind::auth_status);
        REQUIRE_FALSE(reads.empty());
        ++auth_reads;
        auto reply = std::move(reads.front());
        reads.pop_front();
        return reply;
    }

    Result<std::unique_ptr<RpcPort>, RuntimeError> rpc(const ProfileId&) override {
        return RuntimeError::denied;
    }

    Result<ProcessOutput, RuntimeError> fixed_operation(const FixedOperation& operation) override {
        REQUIRE_FALSE(steps.empty());
        REQUIRE(operation == steps.front().operation);
        if (std::holds_alternative<fixed::MacGatewayDefinitionReload>(operation)) {
            const auto state = read_state_json(record_);
            REQUIRE(state.has_value());
            before_mutations.push_back(*state);
        }
        auto result = std::move(steps.front().result);
        steps.pop_front();
        return result;
    }

private:
    fs::path record_;
};

void stale_read(ReloadRuntime& runtime, bool changed = false) {
    runtime.steps.push_back({fixed::GatewayListenerRead{}, output(1)});
    runtime.steps.push_back({fixed::GatewayJobRead{}, output(0, job(false, changed))});
    runtime.reads.push_back(RuntimeError::transport);
}

void prepare_effects(ReloadCase which, ReloadRuntime& runtime) {
    if (which == ReloadCase::endpoint_removed) {
        runtime.steps.push_back({fixed::GatewayListenerRead{}, output(1)});
        runtime.reads.push_back(RuntimeError::denied);
        return;
    }
    stale_read(runtime);
    if (which == ReloadCase::changed || which == ReloadCase::success || which == ReloadCase::reload_failure) {
        stale_read(runtime, which == ReloadCase::changed);
    }
    if (which == ReloadCase::success) {
        runtime.steps.push_back({fixed::MacGatewayDefinitionReload{}, output(0, job(true))});
        runtime.steps.push_back({fixed::GatewayJobRead{}, output(0, job(true))});
        runtime.steps.push_back({fixed::GatewayListenerRead{},
            output(0, "bun 123 nv 10u IPv4 0x1 0t0 TCP *:7999 (LISTEN)\n")});
        runtime.reads.push_back(HttpReply{200, bytes("{}"), {}, false});
    } else if (which == ReloadCase::reload_failure) {
        runtime.steps.push_back({fixed::MacGatewayDefinitionReload{}, output(1)});
        stale_read(runtime);
    }
}

void run_reload_case(ReloadCase which) {
    const TempHome fixture("g5");
    const auto home = fixture.path() / "h";
    const auto state_directory = state_root(home);
    const auto record = state_directory / "gateway-recovery.json";
    const auto plist = home / plist_relative;
    const auto auth = home / ".codex/auth.json";
    write_fixture(home / ".codex/config.toml", config);
    write_fixture(auth, "synthetic credential canary");
    write_fixture(plist.parent_path() / "untrusted.plist", "adjacent canary");
    write_fixture(plist, plist_xml);
    REQUIRE(::chmod(plist.c_str(), 0600) == 0);
    if (which == ReloadCase::plist_root_removed) {
        REQUIRE(fs::remove(plist));
    } else if (which == ReloadCase::plist_rule_removed) {
        REQUIRE(::chmod(plist.c_str(), 0000) == 0);
    } else if (which == ReloadCase::writable_plist) {
        REQUIRE(::chmod(plist.c_str(), 0666) == 0);
    } else if (which == ReloadCase::symlink_plist) {
        auto actual = plist;
        actual.replace_extension("real");
        fs::rename(plist, actual);
        fs::create_symlink(actual, plist);
    }
    if (which == ReloadCase::state_root_removed) {
        write_fixture(state_directory, "state root fixture");
    } else if (which == ReloadCase::state_rule_removed) {
        REQUIRE(fs::create_directories(state_directory));
        REQUIRE(::chmod(state_directory.c_str(), 0500) == 0);
    }

    const auto invocation = *HelperInvocation::make(Verb::gateway_reload);
    const auto declared = verb_needs(invocation.verb());
    std::vector<VerbNeed> needs(declared.begin(), declared.end());
    // The platform adds this read need to the worker's reload grant.
    REQUIRE(std::ranges::find(needs, VerbNeed::service_read) == needs.end());
    needs.push_back(VerbNeed::service_read);
    auto scope = HelperScope::fixture_gateway_reload(fs::canonical(home), needs);
    REQUIRE(scope.has_value());
    const auto request = *HelperRequest::make(invocation, std::nullopt);
    ReloadRuntime runtime(record);
    const auto ordinary = HelperScope::fixture(ExecutionTarget::remote(HostId::mac), scope->home, invocation, needs);
    CHECK(host_gateway_evaluation(ordinary, runtime).status == GatewayStatus::not_applicable);
    prepare_effects(which, runtime);
    const auto actual = run_scope(*scope, request, runtime, FixtureClock{});
    if (which == ReloadCase::state_rule_removed) {
        REQUIRE(::chmod(state_directory.c_str(), 0700) == 0);
    }
    REQUIRE(actual.has_value());
    const auto& actual_result = field(actual->fields, "result");
    REQUIRE(actual_result.as_string());
    INFO(*actual_result.as_string(), ": ", actual->detail.value_or(""));
    CHECK(actual->op == "gateway-reload");
    if (which == ReloadCase::success || which == ReloadCase::reload_failure) {
        const auto expected = which == ReloadCase::success ? "reloaded" : "reload-failed";
        CHECK(actual_result == Json(expected));
        CHECK(actual->ok == (which == ReloadCase::success));
        REQUIRE(runtime.before_mutations.size() == 1);
        const auto& before = runtime.before_mutations.front();
        CHECK(field(before, "outcome") == Json("attempting"));
        CHECK(field(before, "attemptedAtMs") == Json(FixtureClock{}.wall_ms()));
        const auto after = read_state_json(record);
        REQUIRE(after.has_value());
        CHECK(field(*after, "fingerprint") == field(before, "fingerprint"));
        CHECK(field(*after, "outcome") == Json(expected));
        CHECK(field(actual->fields, "fingerprint") == Json(field(before, "fingerprint").as_string()->substr(0, 16)));
        struct stat stat_result {};
        REQUIRE(::stat(record.c_str(), &stat_result) == 0);
        CHECK((stat_result.st_mode & 0777) == 0600);
        if (which == ReloadCase::reload_failure) {
            const auto repeat = run_scope(*scope, request, runtime, FixtureClock{});
            REQUIRE(repeat.has_value());
            CHECK(field(repeat->fields, "result") == Json("already-attempted"));
        }
        CHECK(runtime.auth_reads == 3);
    } else {
        CHECK(runtime.before_mutations.empty());
        if (which == ReloadCase::changed) {
            CHECK(actual_result == Json("precondition-changed"));
            const auto after = read_state_json(record);
            REQUIRE(after.has_value());
            CHECK(field(*after, "outcome") == Json("precondition-changed"));
        } else if (which == ReloadCase::state_root_removed || which == ReloadCase::state_rule_removed) {
            CHECK(actual_result == Json("record-failed"));
            CHECK_FALSE(read_state_json(record));
        } else {
            CHECK(actual_result == Json("not-eligible"));
            CHECK_FALSE(fs::exists(record));
        }
    }
    CHECK(runtime.reads.empty());
    CHECK(runtime.steps.empty());
    CHECK(read_fixture(auth) == "synthetic credential canary");
}

class MacPoolRuntime final : public FixtureRuntime {
public:
    std::vector<GatewayReadKind> reads;
    std::vector<fixed::ExternalOnlyGatewayPoolRepair> repairs;

    Result<HttpReply, RuntimeError> network(const NetworkRequest& request) override {
        const auto* read = std::get_if<network::GatewayRead>(&request);
        REQUIRE(read);
        reads.push_back(read->kind);
        return HttpReply{200, bytes("{}"), {}, false};
    }

    Result<std::unique_ptr<RpcPort>, RuntimeError> rpc(const ProfileId&) override {
        return RuntimeError::denied;
    }

    Result<ProcessOutput, RuntimeError> fixed_operation(const FixedOperation& operation) override {
        const auto* repair = std::get_if<fixed::ExternalOnlyGatewayPoolRepair>(&operation);
        REQUIRE(repair);
        repairs.push_back(*repair);
        return output(0, "fixture bridge applied");
    }
};

}  // namespace

TEST_CASE("gateway_reload_helper_composes_reads_state_and_narrow_removals") {
    REQUIRE(current_uid() == GATEWAY_JOB_UID);
    const std::array cases{
        ReloadCase::success, ReloadCase::reload_failure, ReloadCase::changed, ReloadCase::endpoint_removed,
        ReloadCase::plist_root_removed, ReloadCase::plist_rule_removed, ReloadCase::state_root_removed,
        ReloadCase::state_rule_removed, ReloadCase::writable_plist, ReloadCase::symlink_plist,
    };
    for (const auto which : cases) {
        CAPTURE(static_cast<int>(which));
        run_reload_case(which);
    }
}

TEST_CASE("gateway_pool_repair_helper_reads_only_the_primary_consumer") {
    for (const bool remove_read : {false, true}) {
        const TempHome fixture("p3");
        const auto home = fixture.path() / "h";
        const auto primary = id("primary");
        const auto other = id("pavlovcik");
        const auto path = profile_path(home, primary);
        const auto other_path = profile_path(home, other);
        auto native = parse(native_store(ACCESS_NOW + 86'400'000));
        REQUIRE(std::erase_if(*native.as_object(), [](const auto& field) {
            return field.first == "last_refresh";
        }) == 1);
        const auto source = json_bytes(native);
        const auto auth = credentials::project_access(bytes(source), ACCESS_NOW);
        REQUIRE(auth.has_value());
        const auto leaf_bytes = credentials::auth_bytes(*auth);
        const std::string leaf(leaf_bytes.begin(), leaf_bytes.end());
        write_fixture(path, leaf);
        write_fixture(other_path, source);
        const credentials::AccessBinding binding{credentials::AccessOwnerHost::vps,
            credentials::SharedProfile::primary, credentials::sha256_hex(source),
            credentials::sha256_hex(leaf), credentials::account_hash("fabricated-account"),
            credentials::user_hash("fabricated-user"), {}};
        REQUIRE(credentials::write_access_binding(home, primary, binding, false).has_value());
        const credentials::AccessEnvelope access{binding, std::string(credentials::ACCESS_SHARING),
            credentials::AccessOperation::gateway_pool_repair, {}};
        const auto invocation = *HelperInvocation::make(Verb::gateway_pool_repair);
        REQUIRE(::chmod(path.c_str(), remove_read ? 0000 : 0600) == 0);
        MacPoolRuntime runtime;
        const auto result = run(home, invocation, runtime, wire(access), ExecutionTarget::remote(HostId::mac));
        REQUIRE(::chmod(path.c_str(), 0600) == 0);
        const auto& repair = field(result.fields, "repair");
        if (remove_read) {
            CHECK(field(repair, "attempted") == Json(false));
            CHECK(result.detail == "no bound external consumer");
            CHECK(runtime.repairs.empty());
        } else {
            CHECK(field(repair, "attempted") == Json(true));
            CHECK(field(repair, "ok") == Json(true));
            CHECK(runtime.repairs == std::vector<fixed::ExternalOnlyGatewayPoolRepair>{{primary, 120'000}});
        }
        const std::vector<GatewayReadKind> expected_reads{
            GatewayReadKind::upstream_health, GatewayReadKind::admin_capacity, GatewayReadKind::admin_identity,
        };
        auto expected = expected_reads;
        if (!remove_read) {
            expected.insert(expected.end(), expected_reads.begin(), expected_reads.end());
        }
        CHECK(runtime.reads == expected);
        const bool leaf_unchanged = read_fixture(path) == leaf;
        const bool native_unchanged = read_fixture(other_path) == source;
        CHECK(leaf_unchanged);
        CHECK(native_unchanged);
    }
}

#endif

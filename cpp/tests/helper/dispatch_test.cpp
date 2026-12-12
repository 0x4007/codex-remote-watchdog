#include "access_fixture.hpp"

#include <array>
#include <doctest.h>
#include <fcntl.h>

namespace watchdog::helper::test {
namespace {

#include "account_snapshot_parity_wire.inc"

class FixtureContext final : public HelperContext {
public:
    FixtureContext(std::filesystem::path root, core::HelperInvocation invocation)
        : root_(std::move(root)), invocation_(std::move(invocation)),
          profiles_(accounts::AccountRegistry::discover(root_, core::state_root(root_)).profiles) {}

    FixtureContext(const std::filesystem::path& root, const core::HelperInvocation& invocation,
                   std::span<const accounts::Profile> profiles, core::ExecutionTarget target)
        : root_(root), invocation_(invocation), profiles_(profiles.begin(), profiles.end()), target_(target) {}

    core::ExecutionTarget target() const override { return target_; }
    const std::filesystem::path& home() const override { return root_; }
    const core::HelperInvocation& invocation() const override { return invocation_; }
    std::span<const accounts::Profile> profiles() const override { return profiles_; }
    bool allows(core::VerbNeed need) const override {
        const auto allowed = core::verb_needs(invocation_.verb());
        return std::ranges::find(allowed, need) != allowed.end();
    }

private:
    std::filesystem::path root_;
    core::HelperInvocation invocation_;
    std::vector<accounts::Profile> profiles_;
    core::ExecutionTarget target_ = core::ExecutionTarget::local_pi();
};

class ParityRuntime final : public AccessRuntime {
public:
    core::JsonArray socket_profiles;
    core::JsonArray usage_profiles;

    core::Result<core::HttpReply, core::RuntimeError> network(const core::NetworkRequest& request) override {
        if (const auto* usage = std::get_if<core::network::Usage>(&request)) {
            usage_profiles.emplace_back(usage->profile.value());
            return AccessRuntime::network(request);
        }
        const auto* gateway = std::get_if<core::network::GatewayRead>(&request);
        CHECK(gateway);
        if (gateway && gateway->kind == core::GatewayReadKind::upstream_health) {
            const core::Json slot = core::JsonObject{{"slot", 1}, {"access_token_expired", false},
                {"refresh_sha256", credentials::sha256_hex("FABRICATED-NONFUNCTIONAL-REFRESH")}};
            const core::Json reply = core::JsonObject{{"auth", core::JsonObject{
                {"account_count", 1}, {"accounts", core::JsonArray{slot}},
            }}};
            return core::HttpReply{200, bytes(json_bytes(reply)), {}, false};
        }
        return core::RuntimeError::denied;
    }

    core::Result<bool, core::RuntimeError> socket_state(const core::ProfileId& profile) override {
        socket_profiles.emplace_back(profile.value());
        return false;
    }

    core::Result<core::ProcessOutput, core::RuntimeError> fixed_operation(const core::FixedOperation& operation) override {
        CHECK(std::holds_alternative<core::fixed::VersionRead>(operation));
        return AccessRuntime::fixed_operation(operation);
    }
};

void write_parity_store(const std::filesystem::path& path, std::string_view auth) {
    write_fixture(path, auth);
    REQUIRE(::chmod(path.c_str(), 0600) == 0);
    constexpr timespec stamp{1'799'999'990, 0};
    const std::array times{stamp, stamp};
    REQUIRE(::utimensat(AT_FDCWD, path.c_str(), times.data(), 0) == 0);
}

TEST_CASE("real_engines_return_documented_degraded_evidence_without_mutations") {
    const TempHome home("wd-real-engine-");
    const auto invocation = *core::HelperInvocation::make(core::Verb::cycle);
    const FixtureContext context(home.path(), invocation);
    const auto request = *core::HelperRequest::make(invocation);
    AccessRuntime runtime;
    runtime.socket_error = core::RuntimeError::denied;
    const auto reply = dispatch(context, request, runtime, AccessClock{});
    REQUIRE(reply.has_value());
    CHECK(reply->op == "cycle");
    CHECK(reply->ok == false);
    CHECK(runtime.rpc_calls == 0);
    CHECK(runtime.usage_calls == 0);
    CHECK(runtime.fixed_calls == 0);
}

TEST_CASE("production dispatch requires the launched invocation and active profile") {
    const TempHome home("wd-dispatch-");
    const auto validate = *core::HelperInvocation::make(core::Verb::validate, id("team"));
    const auto request = *core::HelperRequest::make(validate);
    write_fixture(home.path() / ".codex-team/auth.json", native_store());
    write_fixture(core::state_root(home.path()) / "retired-accounts/team", "");
    AccessRuntime runtime;
    const auto retired = dispatch(FixtureContext(home.path(), validate), request, runtime, AccessClock{});
    REQUIRE_FALSE(retired);
    CHECK(retired.error().kind == HelperErrorKind::invalid_request);
    std::filesystem::remove(core::state_root(home.path()) / "retired-accounts/team");
    const auto inspect = *core::HelperInvocation::make(core::Verb::inspect);
    const auto mismatch = dispatch(FixtureContext(home.path(), inspect), request, runtime, AccessClock{});
    REQUIRE_FALSE(mismatch);
    CHECK(mismatch.error().kind == HelperErrorKind::invalid_request);
    CHECK(runtime.usage_calls == 0);
    CHECK(runtime.fixed_calls == 0);
    const auto active = dispatch(FixtureContext(home.path(), validate), request, runtime, AccessClock{});
    REQUIRE(active);
    CHECK(field(field(active->fields, "result"), "class") == core::Json("valid"));
    CHECK(runtime.usage_calls == 1);
}

TEST_CASE("two-account dispatch matches the pinned Rust paths, wire replies and profile reads") {
    using core::HelperInvocation;
    using core::Verb;
    using credentials::AccessOperation;
    const TempHome home("wd-account-oracle-");
    const auto primary = id("primary");
    const auto pavlovcik = id("pavlovcik");
    const auto sibling_auth = native_store(4'102'444'800'000);
    auto primary_auth = sibling_auth;
    const auto date = primary_auth.find("2027-01-15");
    REQUIRE(date != std::string::npos);
    primary_auth.replace(date, 10, "2027-01-14");
    write_parity_store(home.path() / ".codex/auth.json", primary_auth);
    write_parity_store(home.path() / ".codex-pavlovcik/auth.json", sibling_auth);
    file_backend(home.path());
    const auto cli = home.path() / ".local/bin/codex";
    write_fixture(cli, "fixture CLI file, never executed");

    const auto oracle = parse(rust_account_wire);
    const auto discovery = accounts::AccountRegistry::discover_for_snapshot(home.path(), core::state_root(home.path()));
    const auto captured = accounts::AccountSnapshot::from_discovery(home.path(), discovery);
    REQUIRE(captured);
    const auto snapshot = accounts::AccountSnapshot::decode(home.path(), captured->encode());
    REQUIRE(snapshot);
    core::JsonArray paths;
    for (const auto& profile : snapshot->profiles()) {
        paths.emplace_back(core::JsonArray{profile.id.value(), profile.config_home.lexically_relative(home.path()).string(),
            profile.auth_path.lexically_relative(home.path()).string(), profile.socket_path.lexically_relative(home.path()).string()});
    }
    CHECK(core::Json(std::move(paths)) == field(oracle, "paths"));

    const auto auth = credentials::project_access(bytes(primary_auth), FixtureClock{}.wall_ms());
    REQUIRE(auth);
    const credentials::AccessBinding binding{credentials::AccessOwnerHost::vps, credentials::SharedProfile::primary,
        credentials::sha256_hex(primary_auth), credentials::sha256_hex(credentials::auth_bytes(*auth)),
        credentials::account_hash("fabricated-account"), credentials::user_hash("fabricated-user"), {}};
    struct Case {
        std::string_view name;
        HelperInvocation invocation;
    };
    const Case cases[]{
        {"inspect", *HelperInvocation::make(Verb::inspect)},
        {"probe", *HelperInvocation::make(Verb::probe)},
        {"cycle", *HelperInvocation::make(Verb::cycle)},
        {"validate-primary", *HelperInvocation::make(Verb::validate, primary)},
        {"validate-pavlovcik", *HelperInvocation::make(Verb::validate, pavlovcik)},
        {"validate-all", *HelperInvocation::make(Verb::validate_all)},
        {"refresh-primary", *HelperInvocation::make(Verb::refresh_profile, primary)},
        {"refresh-pavlovcik", *HelperInvocation::make(Verb::refresh_profile, pavlovcik)},
        {"adopt", *HelperInvocation::make(Verb::adopt)},
        {"export", *HelperInvocation::make(Verb::export_profile, primary)},
        {"import", *HelperInvocation::make_import(primary, binding.source_sha256, binding.account_id_hash)},
        {"restart-daemon", *HelperInvocation::make(Verb::restart_daemon)},
        {"gateway-pool-repair", *HelperInvocation::make(Verb::gateway_pool_repair)},
    };
    const auto& records = field(oracle, "records");
    REQUIRE(records.as_object());
    CHECK(std::size(cases) == records.as_object()->size());
    for (const auto& scenario : cases) {
        CAPTURE(scenario.name);
        auto expected = field(field(records, scenario.name), "wire");
        if (auto* report = expected.get("report")) {
            REQUIRE(field(*report, "codexPath") == core::Json("$FIXTURE_HOME/.local/bin/codex"));
            *report->get("codexPath") = cli.string();
        }
        std::optional<std::vector<std::uint8_t>> input;
        if (const auto op = credentials::access_operation_for(scenario.invocation.verb())) {
            const auto includes_auth = *op == AccessOperation::adopt || *op == AccessOperation::import_profile;
            input = wire({binding, std::string(credentials::ACCESS_SHARING), *op, includes_auth ? auth : std::nullopt});
        }
        const auto request = core::HelperRequest::make(scenario.invocation, std::move(input));
        REQUIRE(request);
        for (const auto profiles : {snapshot->profiles(), std::span<const accounts::Profile>(discovery.profiles)}) {
            const FixtureContext context(home.path(), scenario.invocation, profiles,
                                         core::ExecutionTarget::remote(core::HostId::mac));
            ParityRuntime runtime;
            const auto reply = dispatch(context, *request, runtime, FixtureClock{});
            REQUIRE(reply);
            auto observed = core::to_json(*reply);
            CHECK(observed == expected);
            if (auto* report = observed.get("report")) {
                auto* path = report->get("codexPath");
                REQUIRE(path);
                REQUIRE(*path == core::Json(cli.string()));
                *path = "$FIXTURE_HOME/.local/bin/codex";
            }
            const auto line = core::serialize_json(observed) + "\n";
            CHECK(core::Json(credentials::sha256_hex(line)) == field(field(records, scenario.name), "stdoutSha256"));
            CHECK(core::Json(runtime.socket_profiles) == field(field(records, scenario.name), "socketProfiles"));
            CHECK(core::Json(runtime.usage_profiles) == field(field(records, scenario.name), "usageProfiles"));
            CHECK(runtime.rpc_calls == 0);
        }
    }
}

TEST_CASE("a third account reaches dispatch and silence changes on the next snapshot") {
    const TempHome home("wd-dynamic-accounts-");
    for (const auto directory : {".codex", ".codex-pavlovcik"}) {
        write_fixture(home.path() / directory / "auth.json", native_store());
    }
    const auto state = core::state_root(home.path());
    const auto snapshot = [&] {
        const auto discovery = accounts::AccountRegistry::discover_for_snapshot(home.path(), state);
        const auto captured = accounts::AccountSnapshot::from_discovery(home.path(), discovery);
        REQUIRE(captured);
        const auto decoded = accounts::AccountSnapshot::decode(home.path(), captured->encode());
        REQUIRE(decoded);
        return *decoded;
    };
    REQUIRE(snapshot().profiles().size() == 2);
    write_fixture(home.path() / ".codex-audit-team/auth.json", native_store());
    const auto unmarked = snapshot();
    write_fixture(state / "silent-accounts/audit-team", "");
    const auto marked = snapshot();
    const auto target = core::ExecutionTarget::local_pi();
    const auto names = core::JsonArray{"primary", "audit-team", "pavlovcik"};
    const auto check_observed = [&](std::span<const accounts::Profile> profiles, bool quiet) {
        for (const auto verb : {core::Verb::inspect, core::Verb::cycle}) {
            const auto invocation = *core::HelperInvocation::make(verb);
            const auto request = *core::HelperRequest::make(invocation);
            ParityRuntime runtime;
            const auto reply = dispatch(FixtureContext(home.path(), invocation, profiles, target), request,
                                        runtime, FixtureClock{});
            REQUIRE(reply);
            const auto* summaries = field(reply->fields, "profiles").as_array();
            REQUIRE(summaries);
            REQUIRE(summaries->size() == names.size());
            for (std::size_t i = 0; i < names.size(); ++i) {
                CHECK(field((*summaries)[i], "profile") == names[i]);
                CHECK(field((*summaries)[i], "exists") == core::Json(true));
                if (quiet && names[i] == core::Json("audit-team")) {
                    CHECK(field((*summaries)[i], "silent") == core::Json(true));
                } else {
                    CHECK((*summaries)[i].get("silent") == nullptr);
                }
            }
        }
    };
    check_observed(unmarked.profiles(), false);
    check_observed(marked.profiles(), true);
    ParityRuntime runtime;
    const auto validate = *core::HelperInvocation::make(core::Verb::validate, id("audit-team"));
    const auto validated = dispatch(FixtureContext(home.path(), validate, marked.profiles(), target),
                                    *core::HelperRequest::make(validate), runtime, FixtureClock{});
    REQUIRE(validated);
    CHECK(field(field(validated->fields, "result"), "class") == core::Json("valid"));
    CHECK(runtime.usage_profiles == core::JsonArray{"audit-team"});
}

}  // namespace
}  // namespace watchdog::helper::test

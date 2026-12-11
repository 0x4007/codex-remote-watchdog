#include "access_fixture.hpp"

#include <doctest.h>

namespace watchdog::helper::test {
namespace {
namespace fs = std::filesystem;
using core::HelperInvocation;
using core::Verb;

core::HelperEnvelope call(const fs::path& home, Verb verb, AccessRuntime& runtime) {
    return run(home, *HelperInvocation::make(verb), runtime);
}

core::HelperEnvelope adopt(const fs::path& home, const BoundLeaf& bound, AccessRuntime& runtime) {
    return run(home, *HelperInvocation::make(Verb::adopt), runtime, wire(bound.envelope));
}

void check_no_effects(const AccessRuntime& runtime) {
    CHECK(runtime.usage_calls == 0);
    CHECK(runtime.rpc_calls == 0);
    CHECK(runtime.fixed_calls == 0);
}

TEST_CASE("access_only_import_promotes_0600_leaf_and_never_the_refresh_token") {
    const TempHome home("wd-import-");
    file_backend(home.path());
    auto bound = bound_leaf();
    AccessRuntime runtime;
    const auto result = import_leaf(home.path(), bound, runtime);
    REQUIRE(result.ok == true);
    const auto path = home.path() / ".codex/auth.json";
    const auto written = read_fixture(path);
    CHECK(bool(bytes(written) == bound.leaf));
    struct stat info{};
    REQUIRE(::stat(path.c_str(), &info) == 0);
    CHECK((info.st_mode & 0777U) == 0600U);
    const auto value = parse(written);
    CHECK(bool(field(field(value, "tokens"), "refresh_token") == core::Json("")));
    CHECK(bool(written.find("FABRICATED-NONFUNCTIONAL-REFRESH") == std::string::npos));
    const auto state = core::state_root(home.path());
    CHECK(fs::exists(state / "access-primary.pending.json"));
    CHECK(fs::exists(state / "access-primary.json"));
}

TEST_CASE("native_chain_is_preserved_even_when_validation_would_be_invalid") {
    const TempHome home("wd-native-");
    store_native(home.path());
    const auto path = home.path() / ".codex/auth.json";
    const auto before = read_fixture(path);
    const auto mtime = fs::last_write_time(path);
    AccessRuntime runtime;
    runtime.body = parse(R"({"unexpected":true})");
    const auto result = import_leaf(home.path(), bound_leaf(), runtime, credentials::sha256_hex(before));
    CHECK(result.ok == false);
    CHECK(result.detail == "independent managed destination preserved");
    CHECK(runtime.usage_calls == 0);
    CHECK(bool(read_fixture(path) == before));
    CHECK(fs::last_write_time(path) == mtime);
}

TEST_CASE("export_projects_only_the_live_leaf_and_import_request") {
    const TempHome home("wd-export-");
    store_native(home.path());
    auto bound = bound_leaf();
    auto& request = bound.envelope;
    request.op = credentials::AccessOperation::export_profile;
    request.auth.reset();
    AccessRuntime runtime;
    const auto result = run(home.path(), *HelperInvocation::make(Verb::export_profile, id("primary")),
                            runtime, wire(request));
    REQUIRE(result.ok == true);
    const auto& access = field(result.fields, "access");
    CHECK(field(access, "op") == core::Json("import"));
    CHECK(field(access, "sharing") == core::Json(credentials::ACCESS_SHARING));
    const auto& tokens = field(field(access, "auth"), "tokens");
    CHECK(bool(field(tokens, "refresh_token") == core::Json("")));
    CHECK(bool(field(tokens, "id_token") == field(tokens, "access_token")));
    const auto text = core::serialize_json(access);
    CHECK(bool(text.find("FABRICATED-NONFUNCTIONAL-REFRESH") == std::string::npos));

    const auto imported = credentials::parse_access_only_request(bytes(text), credentials::AccessOperation::import_profile);
    REQUIRE(imported.has_value());
    REQUIRE(imported->auth.has_value());
    CHECK(bool(credentials::auth_bytes(*imported->auth) == bound.leaf));
    // The actual helper's exported object is the next helper's typed stdin.
    const TempHome consumer("wd-consumer-");
    file_backend(consumer.path());
    const auto invocation = *HelperInvocation::make_import(id("primary"), {}, imported->binding.account_id_hash);
    const auto promoted = run(consumer.path(), invocation, runtime, bytes(text));
    REQUIRE(promoted.ok == true);
    CHECK(bool(bytes(read_fixture(consumer.path() / ".codex/auth.json")) == bound.leaf));
}

TEST_CASE("all_seventeen_verbs_leave_the_unresolved_foundation_path") {
    const TempHome home("wd-verbs-");
    store_native(home.path());
    write_fixture(published_socket(home.path()), "fixture-not-a-live-socket");
    const auto bound = bound_leaf();
    std::vector<HelperInvocation> invocations;
    for (const auto verb : core::ALL_VERBS) {
        switch (verb) {
            case Verb::validate:
            case Verb::export_profile: invocations.push_back(*HelperInvocation::make(verb, id("primary"))); break;
            case Verb::refresh_profile: invocations.push_back(*HelperInvocation::make(verb, id("pavlovcik"))); break;
            case Verb::import_profile:
                invocations.push_back(*HelperInvocation::make_import(id("primary"),
                    credentials::sha256_hex("missing-generation"), bound.envelope.binding.account_id_hash));
                break;
            case Verb::logs: invocations.push_back(*HelperInvocation::make_logs(40)); break;
            default: invocations.push_back(*HelperInvocation::make(verb)); break;
        }
    }
    REQUIRE(invocations.size() == 17);
    for (const auto& invocation : invocations) {
        const auto verb = invocation.verb();
        CAPTURE(core::as_str(verb));
        std::optional<std::vector<std::uint8_t>> input;
        if (const auto operation = credentials::access_operation_for(verb)) {
            auto access = bound.envelope;
            access.op = *operation;
            if (verb == Verb::export_profile || verb == Verb::gateway_pool_repair) access.auth.reset();
            input = wire(access);
        }
        AccessRuntime runtime;
        const auto result = run(home.path(), invocation, runtime, std::move(input));
        CHECK(result.op == (verb == Verb::validate_all ? "validate" : core::as_str(verb)));
        if (verb == Verb::cycle) {
            CHECK(core::find(result.fields, "authHealthCause") != nullptr);
            CHECK(core::find(result.fields, "capacityRead") != nullptr);
            CHECK(core::find(result.fields, "identityRead") != nullptr);
        }
    }
}

TEST_CASE("legacy_full_token_payloads_are_refused_before_any_usage_or_storage_effect") {
    const TempHome home("wd-legacy-");
    const auto legacy = bytes(R"({"tokens":{"access_token":"secret","refresh_token":"rotating"}})");
    for (const auto& invocation : {*HelperInvocation::make(Verb::adopt),
            *HelperInvocation::make(Verb::export_profile, id("primary")),
            *HelperInvocation::make_import(id("primary"), {}, std::string(16, 'a')),
            *HelperInvocation::make(Verb::gateway_pool_repair)}) {
        AccessRuntime runtime;
        const auto result = run(home.path(), invocation, runtime, legacy);
        CHECK(result.op == core::as_str(invocation.verb()));
        CHECK(result.ok == false);
        CHECK(result.detail == credentials::LEGACY_CREDENTIAL_REFUSAL);
        check_no_effects(runtime);
        CHECK(fs::is_empty(home.path()));
    }
}

TEST_CASE("restart_without_proven_stale_credential_evidence_spawns_no_launcher") {
    const TempHome home("wd-nostale-");
    store_native(home.path());
    AccessRuntime runtime;
    const auto result = call(home.path(), Verb::restart_daemon, runtime);
    CHECK(result.ok == false);
    CHECK(result.detail == "credential-mtime daemon restart requires proven stale evidence");
    CHECK(runtime.fixed_calls == 0);
}

void stale_store(const fs::path& home) {
    store_native(home);
    write_fixture(home / ".codex/app-server-daemon/app-server.pid",
                  R"({"pid":77,"processIdentity":{"startSeconds":1}})");
}

TEST_CASE("restart_with_proven_stale_evidence_uses_only_the_fixed_launcher_port") {
    const TempHome home("wd-stale-");
    stale_store(home.path());
    AccessRuntime runtime;
    const auto result = call(home.path(), Verb::restart_daemon, runtime);
    CHECK(result.ok == false);
    CHECK(runtime.fixed_calls > 0);
    CHECK(field(result.fields, "startedBy") == core::Json("launcher"));
}

TEST_CASE("managed_update_uses_the_selected_package_version_not_a_cli_or_latest_fallback") {
    const TempHome home("wd-update-");
    AccessRuntime runtime;
    const auto result = call(home.path(), Verb::update, runtime);
    REQUIRE(result.ok == true);
    for (const auto key : {"before", "after", "managedBefore", "managedAfter"})
        CHECK(field(result.fields, key) == core::Json("1.2.3"));
    CHECK(field(result.fields, "changed") == core::Json(false));
    CHECK(result.detail == "already current");
}

TEST_CASE("logs_returns_only_the_requested_nonempty_tail") {
    const TempHome home("wd-logs-");
    std::string content;
    for (int i = 0; i < 300; ++i) {
        if (i) content += '\n';
        content += "line " + std::to_string(i);
    }
    write_fixture(home.path() / ".codex/app-server-daemon/app-server.stderr.log", content);
    AccessRuntime runtime;
    const auto result = run(home.path(), *HelperInvocation::make_logs(200), runtime);
    REQUIRE(result.ok == true);
    CHECK(field(result.fields, "lines") == core::Json(200));
    const auto* text = field(result.fields, "text").as_string();
    REQUIRE(text);
    CHECK(text->starts_with("line 100\n"));
    CHECK(text->ends_with("line 299"));
}

TEST_CASE("inspect_keeps_unknown_socket_state_explicit") {
    const TempHome home("wd-inspect-");
    AccessRuntime runtime;
    runtime.socket_error = core::RuntimeError::protocol;
    const auto result = call(home.path(), Verb::inspect, runtime);
    REQUIRE(result.ok == true);
    CHECK(field(result.fields, "socketPresent").is_null());
    CHECK(field(result.fields, "socketState") == core::Json("unknown"));
}

TEST_CASE("unknown_socket_state_never_starts_an_owner_or_counts_idle") {
    const TempHome home("wd-unknown-");
    stale_store(home.path());
    AccessRuntime runtime;
    runtime.socket_error = core::RuntimeError::transport;
    const auto refresh = run(home.path(), *HelperInvocation::make(Verb::refresh_profile, id("primary")), runtime);
    CHECK(refresh.ok == false);
    CHECK(field(refresh.fields, "result") == core::Json("deferred"));
    CHECK(field(refresh.fields, "mode").is_null());
    CHECK(refresh.detail == "control socket state unknown");
    CHECK(runtime.fixed_calls == 0);
    const auto restart = call(home.path(), Verb::restart_daemon, runtime);
    CHECK(restart.ok == false);
    CHECK(restart.detail == "idle gate indeterminate");
    CHECK(runtime.fixed_calls == 0);
}

TEST_CASE("import_unknown_metadata_never_validates_or_promotes") {
    const TempHome home("wd-unknown-import-");
    file_backend(home.path());
    for (const auto error : {core::RuntimeError::denied, core::RuntimeError::io}) {
        AccessRuntime runtime;
        runtime.socket_error = error;
        CHECK(import_leaf(home.path(), bound_leaf(), runtime).ok == false);
        CHECK_FALSE(fs::exists(home.path() / ".codex/auth.json"));
        CHECK_FALSE(fs::exists(core::state_root(home.path()) / "access-primary.json"));
        check_no_effects(runtime);
    }
}

TEST_CASE("import_present_but_local_hidden_requires_destination_identity") {
    const TempHome home("wd-hidden-import-");
    file_backend(home.path());
    AccessRuntime runtime;
    runtime.socket_present = true;
    const auto result = import_leaf(home.path(), bound_leaf(), runtime);
    CHECK(result.ok == false);
    CHECK(result.detail == "running destination identity is unproven");
    CHECK_FALSE(fs::exists(home.path() / ".codex/auth.json"));
    check_no_effects(runtime);
}

TEST_CASE("adopt_unknown_metadata_never_reports_stored_for_startup") {
    const TempHome home("wd-unknown-adopt-");
    const auto bound = store_bound_adopt(home.path());
    const auto path = home.path() / ".codex/auth.json";
    const auto binding = core::state_root(home.path()) / "access-primary.json";
    const auto before = read_fixture(binding);
    REQUIRE(bool(bytes(read_fixture(path)) == bound.leaf));
    for (const auto error : {core::RuntimeError::denied, core::RuntimeError::io}) {
        AccessRuntime runtime;
        runtime.socket_error = error;
        const auto result = adopt(home.path(), bound, runtime);
        CHECK(result.ok == false);
        CHECK(core::find(result.fields, "result") == nullptr);
        CHECK(bool(bytes(read_fixture(path)) == bound.leaf));
        CHECK(bool(read_fixture(binding) == before));
        check_no_effects(runtime);
    }
}

TEST_CASE("adopt_genuine_absence_refuses_the_primary_consumer") {
    const TempHome home("wd-absent-adopt-");
    const auto bound = store_bound_adopt(home.path());
    const auto binding = core::state_root(home.path()) / "access-primary.json";
    const auto before = read_fixture(binding);
    AccessRuntime runtime;
    const auto result = adopt(home.path(), bound, runtime);
    CHECK(result.ok == false);
    CHECK(result.detail == "primary daemon is not running");
    check_no_effects(runtime);
    CHECK(bool(bytes(read_fixture(home.path() / ".codex/auth.json")) == bound.leaf));
    CHECK(bool(read_fixture(binding) == before));
}

TEST_CASE("adopt_present_but_local_hidden_takes_rpc_path") {
    const TempHome home("wd-hidden-adopt-");
    const auto bound = store_bound_adopt(home.path());
    const auto binding = core::state_root(home.path()) / "access-primary.json";
    const auto before = read_fixture(binding);
    AccessRuntime runtime;
    runtime.socket_present = true;
    const auto result = adopt(home.path(), bound, runtime);
    CHECK(result.ok == false);
    CHECK(core::find(result.fields, "result") == nullptr);
    CHECK(runtime.rpc_calls == 1);
    CHECK(runtime.usage_calls == 0);
    CHECK(runtime.fixed_calls == 0);
    CHECK(bool(bytes(read_fixture(home.path() / ".codex/auth.json")) == bound.leaf));
    CHECK(bool(read_fixture(binding) == before));
}

TEST_CASE("missing_record_presence_does_not_start_or_stop_a_native_owner") {
    const TempHome home("wd-owner-");
    store_native(home.path());
    AccessRuntime runtime;
    runtime.socket_present = true;
    const auto result = run(home.path(), *HelperInvocation::make(Verb::refresh_profile, id("primary")), runtime);
    CHECK(result.ok == false);
    CHECK(runtime.rpc_calls == 1);
    CHECK(runtime.fixed_calls == 0);
}

}  // namespace
}  // namespace watchdog::helper::test

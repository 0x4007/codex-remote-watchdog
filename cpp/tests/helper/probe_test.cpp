#include <doctest.h>

#include "support_test.hpp"
#include "watchdog/credentials/credentials.hpp"
#include "watchdog/helper/support.hpp"

#include <algorithm>
#include <array>

using namespace watchdog;
using namespace watchdog::core;
using namespace watchdog::helper;
using namespace watchdog::helper::test;
namespace fs = std::filesystem;

namespace {

struct ProbeRuntime final : FixtureRuntime {
    io::UniqueFd stream;
    bool socket_present = false;
    std::optional<RuntimeError> socket_error;
    std::size_t socket_queries = 0;
    std::size_t rpc_calls = 0;
    std::size_t usage_calls = 0;

    Result<HttpReply, RuntimeError> network(const NetworkRequest& request) override {
        if (std::holds_alternative<network::Usage>(request)) {
            ++usage_calls;
        }
        return FixtureRuntime::network(request);
    }

    Result<std::unique_ptr<RpcPort>, RuntimeError> rpc(const ProfileId&) override {
        ++rpc_calls;
        return open_rpc(std::move(stream));
    }

    Result<bool, RuntimeError> socket_state(const ProfileId&) override {
        ++socket_queries;
        if (socket_error) {
            return *socket_error;
        }
        return socket_present;
    }

    Result<ProcessOutput, RuntimeError> fixed_operation(const FixedOperation& operation) override {
        const auto* version = std::get_if<fixed::VersionRead>(&operation);
        if (!version) {
            return RuntimeError::unresolved;
        }
        if (version->kind == VersionReadKind::cli) {
            return output(0, "codex-cli 1.2.3\n");
        }
        return output(0, R"({"managedCodexVersion":"1.2.3"})");
    }
};

void write_config(const fs::path& home) {
    write_fixture(home / ".local/bin/codex", "fixture");
    write_fixture(home / ".codex/config.toml",
                  "model_provider = \"uos\"\nmodel = \"deepseek-flash\"\n\n"
                  "[model_providers.uos]\nbase_url = \"http://127.0.0.1:7999/v1\"\n"
                  "model_catalog_url = \"http://127.0.0.1:7999/v1/models\"\n\n"
                  "[features]\napi_key_model_discovery = true\n");
}

HelperEnvelope run(const fs::path& home, ExecutionTarget target, const HelperInvocation& invocation,
                   ProbeRuntime& runtime, std::span<const VerbNeed> allowed,
                   std::optional<std::vector<std::uint8_t>> stdin_bytes = std::nullopt) {
    const auto scope = HelperScope::fixture(target, home, invocation, allowed);
    const auto request = HelperRequest::make(invocation, std::move(stdin_bytes));
    REQUIRE(request);
    const auto result = run_scope(scope, *request, runtime, FixtureClock(5));
    REQUIRE(result);
    return *result;
}

std::string claims(std::int64_t expires_ms) {
    const auto payload = JsonObject{
        {"exp", expires_ms / 1000},
        {"https://api.openai.com/auth", JsonObject{{"chatgpt_account_id", "fabricated-account"},
                                                 {"chatgpt_user_id", "fabricated-user"}}},
    };
    auto encoded = encode_base64(bytes(serialize_json(payload)));
    std::ranges::replace(encoded, '+', '-');
    std::ranges::replace(encoded, '/', '_');
    std::erase(encoded, '=');
    return "e30." + encoded + ".fabricated";
}

Json native_store() {
    return sorted_json(JsonObject{
        {"auth_mode", "chatgpt"},
        {"tokens", JsonObject{{"access_token", claims(2'000'000'000'000)},
                              {"account_id", "fabricated-account"},
                              {"refresh_token", "FABRICATED-NONFUNCTIONAL-REFRESH"}}},
        {"last_refresh", "2027-01-15T07:00:00.000Z"},
    });
}

void initialize_peer(Peer& peer, const fs::path& home, bool version = false) {
    const auto initialize = peer.expect_method("initialize");
    expect(field(initialize, "id") == Json(1), "unexpected initialize request ID");
    JsonObject result{{"codexHome", home.string()}};
    if (version) {
        result.emplace_back("userAgent", "codex/1.2.3");
    }
    peer.respond(initialize, std::move(result));
    static_cast<void>(peer.expect_method("initialized"));
}

void probe_server(Peer& peer, const fs::path& home) {
    initialize_peer(peer, home, true);
    peer.respond(peer.expect_method("model/list"),
                 parse(R"({"data":[{"id":"deepseek-flash"},{"model":"other"}],"nextCursor":null})"));
    peer.respond(peer.expect_method("remoteControl/status/read"),
                 parse(R"({"status":"connected","environmentId":"fixture"})"));
    const auto account = peer.expect_method("account/read");
    expect(field(field(account, "params"), "refreshToken") == Json(false), "probe requested refresh");
    peer.respond(account, parse(R"({"chatgpt":{"planType":"plus"}})"));
    peer.respond(peer.expect_method("account/rateLimits/read"),
                 parse(R"({"limitId":"codex","primary":{"usedPercent":12.5}})"));
    peer.respond(peer.expect_method("thread/list"),
                 parse(R"({"data":[{"status":{"type":"active"}},{"status":{"type":"idle"}}]})"));
    peer.expect_close();
}

void adopt_server(Peer& peer, const fs::path& home) {
    initialize_peer(peer, home);
    const auto login = peer.expect_method("account/login/start");
    expect(field(field(login, "params"), "type") == Json("chatgptAuthTokens"), "unexpected login mode");
    peer.respond(login, parse(R"({"type":"chatgptAuthTokens"})"));
    const auto account = peer.expect_method("account/read");
    peer.send(parse(R"({"method":"account/updated","params":{"authMode":"chatgptAuthTokens"}})"));
    peer.respond(account, parse(R"({"chatgpt":{"planType":"plus"}})"));
    const auto limits = peer.expect_method("account/rateLimits/read");
    expect(field(field(limits, "params"), "excludeResetCreditDetails") == Json(true), "unexpected rate limits options");
    peer.respond(limits, parse(R"({"rateLimits":{},"rateLimitsByLimitId":{"codex":{}}})"));
    peer.respond(peer.expect_method("remoteControl/enable"), JsonObject{});
    peer.respond(peer.expect_method("remoteControl/status/read"), parse(R"({"status":"connected"})"));
    peer.expect_close();
}

void refresh_server(Peer& peer, const fs::path& home, const fs::path& auth_path) {
    initialize_peer(peer, home);
    const auto read = peer.expect_method("account/read");
    expect(field(field(read, "params"), "refreshToken") == Json(false), "first owner read requested refresh");
    peer.respond(read, parse(R"({"chatgpt":{"planType":"plus"}})"));
    const auto refresh = peer.expect_method("account/read");
    expect(field(field(refresh, "params"), "refreshToken") == Json(true), "owner did not request refresh");
    auto rotated = native_store();
    *rotated.get("last_refresh") = "2026-01-15T07:00:00.000Z";
    *rotated.get("tokens")->get("refresh_token") = "ROTATED-FABRICATED-REFRESH";
    write_fixture(auth_path, serialize_json(rotated));
    peer.respond(refresh, parse(R"({"chatgpt":{"planType":"plus"}})"));
    peer.expect_close();
}

}  // namespace

TEST_CASE("probe_performs_the_real_upgrade_initialize_read_only_round_trip") {
    const TempHome temp("hp");
    write_config(temp.path());
    auto pair = listen_socket(published_socket(temp.path()), [home = temp.path() / ".codex"](Peer& peer) {
        probe_server(peer, home);
    });
    ProbeRuntime runtime;
    runtime.stream = std::move(pair.client);
    runtime.socket_present = true;
    const std::array allowed{VerbNeed::codex_credentials_read};
    const auto invocation = HelperInvocation::make(Verb::probe).value();
    const auto result = run(temp.path(), ExecutionTarget::local_pi(), invocation, runtime, allowed);
    CHECK(result.ok == true);
    const auto report = probe_report_from_json(field(result.fields, "report"));
    REQUIRE(report);
    CHECK(report->status == ProbeStatus::ok);
    CHECK(report->app_server_version == "1.2.3");
    REQUIRE(report->managed_codex_version);
    CHECK(*report->managed_codex_version == "1.2.3");
    REQUIRE(report->catalog);
    REQUIRE(*report->catalog);
    CHECK((**report->catalog).status == CatalogStatus::ok);
    REQUIRE(report->remote_control);
    CHECK(report->remote_control->status == "connected");
    REQUIRE(report->account);
    CHECK(report->account->plan_type == "plus");
    REQUIRE(report->rate_limits);
    CHECK(report->rate_limits->primary_used_percent == 12.5);
    REQUIRE(report->threads);
    CHECK(report->threads->total == 2);
    CHECK(report->threads->active == 1);
    pair.server.get();
}

TEST_CASE("access_only_adopt_proves_login_account_update_rate_read_and_relay") {
    using namespace watchdog::credentials;
    const TempHome temp("ha");
    write_config(temp.path());
    const auto source = bytes(serialize_json(native_store()));
    const auto auth = project_access(source, 1'900'000'000'000);
    REQUIRE(auth);
    const auto leaf = auth_bytes(*auth);
    const AccessBinding binding{AccessOwnerHost::vps, SharedProfile::primary,
        sha256_hex(source), sha256_hex(leaf), account_hash("fabricated-account"), user_hash("fabricated-user"), {}};
    const auto auth_path = temp.path() / ".codex/auth.json";
    write_fixture(auth_path, std::string_view(reinterpret_cast<const char*>(leaf.data()), leaf.size()));
    REQUIRE(write_access_binding(temp.path(), primary_profile(), binding, false));
    REQUIRE(inspect_access_binding(temp.path(), primary_profile(), leaf));
    const AccessEnvelope access{binding, std::string(ACCESS_SHARING), AccessOperation::adopt, auth};
    auto pair = listen_socket(published_socket(temp.path()), [home = temp.path() / ".codex"](Peer& peer) {
        adopt_server(peer, home);
    });
    ProbeRuntime runtime;
    runtime.stream = std::move(pair.client);
    runtime.socket_present = true;
    const auto invocation = HelperInvocation::make(Verb::adopt).value();
    const auto result = run(temp.path(), ExecutionTarget::remote(HostId::vps), invocation, runtime,
                            verb_needs(Verb::adopt), bytes(serialize_json(to_json(access))));
    CHECK(result.ok == true);
    CHECK(field(result.fields, "result") == Json("external-access"));
    CHECK(field(result.fields, "loginType") == Json("chatgptAuthTokens"));
    CHECK(field(result.fields, "authMode") == Json("chatgptAuthTokens"));
    CHECK(field(result.fields, "nativeAuthenticatedRead") == Json(true));
    CHECK((bytes(read_fixture(auth_path)) == leaf));
    pair.server.get();
}

TEST_CASE("refresh_profile_uses_the_native_owner_and_observes_a_new_generation") {
    const TempHome temp("hr");
    write_config(temp.path());
    const auto auth_path = temp.path() / ".codex/auth.json";
    auto stale = native_store();
    *stale.get("last_refresh") = "2026-01-15T07:00:00.000Z";
    write_fixture(auth_path, serialize_json(stale));
    auto pair = listen_socket(published_socket(temp.path()), [home = temp.path() / ".codex", auth_path](Peer& peer) {
        refresh_server(peer, home, auth_path);
    });
    ProbeRuntime runtime;
    runtime.stream = std::move(pair.client);
    runtime.socket_present = true;
    const auto invocation = HelperInvocation::make(Verb::refresh_profile, primary_profile()).value();
    const auto result = run(temp.path(), ExecutionTarget::remote(HostId::vps), invocation, runtime,
                            verb_needs(Verb::refresh_profile));
    CHECK(result.ok == true);
    CHECK(field(result.fields, "result") == Json("rotated"));
    CHECK(field(result.fields, "mode") == Json("daemon"));
    CHECK(field(result.fields, "before_sha16") != field(result.fields, "after_sha16"));
    pair.server.get();
}

TEST_CASE("probe_metadata_error_is_helper_error_not_daemon_absent") {
    const TempHome temp("hp-state-");
    write_config(temp.path());
    const std::array allowed{VerbNeed::codex_credentials_read};
    const auto invocation = HelperInvocation::make(Verb::probe).value();
    ProbeRuntime runtime;
    runtime.socket_error = RuntimeError::protocol;
    const auto result = run(temp.path(), ExecutionTarget::local_pi(), invocation, runtime, allowed);
    const auto report = probe_report_from_json(field(result.fields, "report"));
    REQUIRE(report);
    CHECK(report->status == ProbeStatus::helper_error);
    CHECK_FALSE(report->socket_present);
    CHECK(report->detail == "control socket state unknown");
    CHECK(field(report->extra, "socketState") == Json("unknown"));
}

TEST_CASE("retired_profile_does_not_validate_or_contact_its_refresh_owner") {
    const TempHome temp("hp-retired-");
    const auto path = temp.path() / ".codex-pavlovcik/auth.json";
    const auto profile = ProfileId::parse("pavlovcik").value();
    auto stale = native_store();
    *stale.get("last_refresh") = "2026-01-15T07:00:00.000Z";
    const auto original = serialize_json(stale);
    write_fixture(path, original);
    write_fixture(state_root(temp.path()) / "retired-accounts/pavlovcik", "");
    ProbeRuntime runtime;
    runtime.socket_present = true;
    const auto validate = HelperInvocation::make(Verb::validate, profile).value();
    const auto validation = run(temp.path(), ExecutionTarget::local_pi(), validate, runtime, verb_needs(Verb::validate));
    const auto result = usage_validation_from_json(field(validation.fields, "result"));
    REQUIRE(result);
    CHECK(result->classification == ValidationClass::invalid);
    CHECK(result->detail == "credential file missing");
    CHECK(runtime.usage_calls == 0);
    const auto refresh = HelperInvocation::make(Verb::refresh_profile, profile).value();
    const auto refreshed = run(temp.path(), ExecutionTarget::local_pi(), refresh, runtime,
                               verb_needs(Verb::refresh_profile));
    CHECK(refreshed.ok == false);
    CHECK(refreshed.detail == "credential file unreadable or account identity missing");
    CHECK(runtime.socket_queries == 0);
    CHECK(runtime.rpc_calls == 0);
    CHECK((read_fixture(path) == original));
}

TEST_CASE("native_owner_refresh_uses_the_discovered_primary_alias") {
    const TempHome temp("hr-alias-");
    const auto config_home = temp.path() / ".codex-primary";
    const auto auth_path = config_home / "auth.json";
    auto stale = native_store();
    *stale.get("last_refresh") = "2026-01-15T07:00:00.000Z";
    write_fixture(auth_path, serialize_json(stale));
    auto pair = listen_socket(config_home / "app-server-control/app-server-control.sock",
        [config_home, auth_path](Peer& peer) { refresh_server(peer, config_home, auth_path); });
    ProbeRuntime runtime;
    runtime.stream = std::move(pair.client);
    runtime.socket_present = true;
    const auto invocation = HelperInvocation::make(Verb::refresh_profile, primary_profile()).value();
    const auto result = run(temp.path(), ExecutionTarget::remote(HostId::vps), invocation, runtime,
                            verb_needs(Verb::refresh_profile));
    CHECK(result.ok == true);
    CHECK(field(result.fields, "result") == Json("rotated"));
    CHECK_FALSE(fs::exists(temp.path() / ".codex"));
    pair.server.get();
}

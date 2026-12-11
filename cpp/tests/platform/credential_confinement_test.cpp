#include "../broker/runtime_fixture.hpp"
#include "credential_fixture.hpp"
#include "engine_fixture.hpp"

#include <array>
#include <memory>
#include <poll.h>
#include <unistd.h>

namespace watchdog::platform::tests {
namespace {

using namespace std::chrono_literals;
constexpr std::string_view worker_name = "credential_confinement";
constexpr std::string_view child = "m04_credential_child";
constexpr std::int64_t now = 1'900'000'000'000;
constexpr std::string_view account = "fabricated-account";
constexpr std::string_view user = "fabricated-user";
std::atomic<std::uint32_t> next_daemon_marker{80'000};

using core::Json;
using core::JsonArray;
using core::JsonObject;

WorkerGrant mapped_grant(const fs::path& home, const core::HelperInvocation& invocation,
                         std::string_view removal) {
    const auto target = fixture_target();
    const auto production = worker_grant(target, PlatformRole::helper, invocation);
    REQUIRE(production.has_value());
    auto reads = remap_grant_paths(production->read_roots(), production->home(), home);
    auto writes = remap_grant_paths(production->write_roots(), production->home(), home);
    const auto primary = id("primary");
    if (removal == "read") {
        REQUIRE(std::erase(reads, core::profile_config_home(home, primary)) == 1);
    }
    auto grant = grant_for_fixture(home, target, PlatformRole::helper, invocation, std::move(reads),
                                   std::move(writes));
    CHECK(grant.target() == production->target());
    CHECK(grant.role() == production->role());
    CHECK(grant.invocation() == production->invocation());
    CHECK(grant.needs() == production->needs());
    CHECK(grant.endpoints() == production->endpoints());
    CHECK(grant.fixed_operations() == production->fixed_operations());
    CHECK(grant.rpc_profiles() == production->rpc_profiles());
    CHECK(grant.metadata_profiles() == production->metadata_profiles());
    const auto before = grant;
    if (removal == "rpc") {
        auto expected = before.rpc_profiles();
        REQUIRE(expected.erase(primary) == 1);
        REQUIRE(grant.remove_rpc_for_fixture(primary));
        CHECK_FALSE(grant.remove_rpc_for_fixture(primary));
        CHECK(grant.rpc_profiles() == expected);
    }
    if (removal == "endpoint") {
        auto expected = before.endpoints();
        REQUIRE(expected.erase(EndpointKind::usage) == 1);
        REQUIRE(grant.remove_endpoint_for_fixture(EndpointKind::usage));
        CHECK_FALSE(grant.remove_endpoint_for_fixture(EndpointKind::usage));
        CHECK(grant.endpoints() == expected);
    }
    CHECK(grant.needs() == before.needs());
    CHECK(grant.invocation() == before.invocation());
    CHECK(grant.fixed_operations() == before.fixed_operations());
    CHECK(grant.metadata_profiles() == before.metadata_profiles());
    CHECK(grant.read_roots() == before.read_roots());
    CHECK(grant.write_roots() == before.write_roots());
    if (removal != "rpc") {
        CHECK(grant.rpc_profiles() == before.rpc_profiles());
    }
    if (removal != "endpoint") {
        CHECK(grant.endpoints() == before.endpoints());
    }
    return grant;
}

RpcFixture::Handler adoption_methods(const fs::path& profile_home, std::vector<std::string>& calls) {
    return [profile_home, &calls](const Json& request) -> Json {
        const auto* value = request.get("method");
        const auto* method = value ? value->as_string() : nullptr;
        if (method == nullptr) {
            throw std::runtime_error("missing adoption RPC method");
        }
        calls.push_back(*method);
        if (*method == "initialized" || *method == "remoteControl/enable") {
            return {};
        }
        if (*method == "initialize") {
            return JsonObject{{"codexHome", profile_home.string()}};
        }
        if (*method == "account/login/start") {
            const auto* params = request.get("params");
            const auto* type = params ? params->get("type") : nullptr;
            if (type == nullptr || *type != "chatgptAuthTokens") {
                throw std::runtime_error("unexpected adoption login type");
            }
            return JsonObject{{"type", "chatgptAuthTokens"}};
        }
        if (*method == "account/read") {
            return JsonObject{{"account", JsonObject{{"type", "chatgpt"}}}};
        }
        if (*method == "account/rateLimits/read") {
            return JsonObject{{"rateLimits", JsonObject{}},
                              {"rateLimitsByLimitId", JsonObject{{"fixture", JsonObject{}}}}};
        }
        if (*method == "remoteControl/status/read") {
            return JsonObject{{"status", "connected"}};
        }
        throw std::runtime_error("unexpected adoption RPC method");
    };
}

std::vector<Json> adoption_notifications(const Json& request) {
    const auto* method = request.get("method");
    if (method != nullptr && *method == "account/login/start") {
        return {JsonObject{{"method", "account/updated"},
                           {"params", JsonObject{{"authMode", "chatgptAuthTokens"}}}}};
    }
    return {};
}

HttpFixture::Handler candidate_usage(const fs::path& auth, const AccessFixture& fixture,
                                     std::string_view mode) {
    return [auth, token = fixture.token, mode](std::string_view request) {
        if (fs::exists(auth) || request.size() >= 8192 || !request.starts_with("GET /usage HTTP/1.1\r\n") ||
            lowercase(request).find("chatgpt-account-id: fabricated-account\r\n") == std::string::npos ||
            request.find("Bearer " + token) == std::string::npos) {
            throw std::runtime_error("candidate usage request did not bind the fabricated identity before creation");
        }
        const auto status = mode == "http-401" ? "401 Unauthorized" :
                            (mode == "http-redirect" ? "302 Found" : "200 OK");
        std::string body = R"({"plan_type":"plus","rate_limit":{}})";
        if (mode == "http-malformed") {
            body = "not-json";
        } else if (mode == "http-truncated") {
            body.assign(262'145, 'x');
        }
        return std::string("HTTP/1.1 ") + status +
               "\r\nContent-Type: application/json\r\nLocation: /forbidden-redirect\r\nContent-Length: " +
               std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
    };
}

std::optional<std::string> read_auth(const fs::path& auth) {
    if (!fs::exists(auth)) {
        return std::nullopt;
    }
    return read(auth);
}

void check_untouched(const fs::path& path, const std::optional<std::string>& before) {
    const bool unchanged = read_auth(path) == before;
    CHECK(unchanged);
}

struct HandoverUsage {
    std::size_t calls = 0;
    bool matched_candidate = false;
    bool preserved_destination_during_use = false;
};

class HandoverTransport final : public TransportPort {
public:
    HandoverTransport(HandoverUsage& usage, fs::path auth, const AccessFixture& previous,
                      const AccessFixture& replacement)
        : usage_(usage), auth_(std::move(auth)), previous_(previous), replacement_(replacement) {}

    core::Result<core::HttpReply, core::RuntimeError> send(const core::NetworkRequest&) const override {
        throw std::logic_error("unexpected transport operation in handover fixture");
    }

    core::Result<core::HttpReply, core::RuntimeError> usage_with_account(
        std::string_view token, std::optional<std::string_view> account_id) const override {
        ++usage_.calls;
        usage_.matched_candidate = token == replacement_.token && token != previous_.token && account_id == account;
        usage_.preserved_destination_during_use = read_auth(auth_) == previous_.native;
        constexpr std::string_view body = R"({"plan_type":"plus","rate_limit":{}})";
        return core::HttpReply{200, {body.begin(), body.end()}, {}, false};
    }

    void set_gateway_admin_token(std::optional<std::string>) override {}

private:
    HandoverUsage& usage_;
    fs::path auth_;
    const AccessFixture& previous_;
    const AccessFixture& replacement_;
};

void confined_handover(std::string_view scenario) {
    CAPTURE(scenario);
    const bool allowed = scenario == "matching";
    const TempDir fixture("m4handover");
    const auto home = fixture.path / "h";
    const auto state = core::state_root(home);
    const auto target = fixture_target();
    const auto target_owner = core::as_str(target);
    const auto other_owner = target_owner == "mac" ? "vps" : "mac";
    const auto primary = id("primary");
    const auto auth = core::profile_path(home, primary);
    const auto previous = make_access_fixture(account, user, now - 1000);
    const auto replacement = make_access_fixture(account, scenario == "different-user" ? "other-user" : user, now);
    const auto previous_sha = fixture_hash(previous.native);
    const auto invocation = core::HelperInvocation::make_import(primary, previous_sha,
                                                                 fixture_hash(account).substr(0, 16));
    REQUIRE(invocation);
    write(core::profile_config_home(home, primary) / "config.toml", "cli_auth_credentials_store = \"file\"\n");
    write(auth, previous.native);
    const auto before_write_time = fs::last_write_time(auth);
    auto envelope = access_envelope(replacement.binding, "import", parse_fixture_json(replacement.leaf));
    *envelope.get("ownerHost") = "pi";
    if (scenario != "missing-handover") {
        envelope.as_object()->emplace_back("handover", JsonObject{
            {"previousOwnerHost", scenario == "different-owner" ? other_owner : target_owner},
            {"previousOwnerProfile", "primary"},
            {"previousSha256", scenario == "wrong-generation" ? std::string(64, 'e') : previous_sha},
        });
    }
    const auto args = invocation->remote_args();
    const auto grant = admit_helper_for_fixture(home, target, args);
    REQUIRE(grant);
    CHECK(grant->profile_auth_path(primary) == auth);
    const auto release = fixture_release(fixture.path / "r", target);
    fs::create_directories(release.root);
    const auto input = core::serialize_json(envelope);
    auto launch = prepare(*grant, WATCHDOG_HANDOVER_WORKER, release.root, WATCHDOG_MACOS_POLICY_ROOT, args,
                          std::vector<std::uint8_t>(input.begin(), input.end()));
    REQUIRE(launch);
    launch->set_fixture_deadline(10s);
    HandoverUsage usage;
    auto fixture_supervisor = Supervisor::fixture_with_fixed_effects(
        *grant, release, std::make_unique<HandoverTransport>(usage, auth, previous, replacement), {});
    REQUIRE(fixture_supervisor);
    auto& [supervisor, fixed] = *fixture_supervisor;
    const auto outcome = run_confined(std::move(supervisor), std::move(*launch));
    REQUIRE(outcome);
    INFO(std::string(outcome->stderr_bytes.begin(), outcome->stderr_bytes.end()));
    REQUIRE(outcome->code == 0);
    CHECK_FALSE(outcome->timed_out);
    CHECK_FALSE(outcome->stdout_truncated);
    const std::string stdout_value(outcome->stdout_bytes.begin(), outcome->stdout_bytes.end());
    CHECK(stdout_value.find("bootstrap=verified") != std::string::npos);
    const auto helper = parse_fixture_record(stdout_value, "helperEnvelope=");
    CHECK(field(helper, "ok") == allowed);
    CHECK(usage.calls == static_cast<std::size_t>(allowed));
    CHECK(fixed.calls().empty());
    REQUIRE(fixed.assert_consumed());
    const auto binding = state / "access-primary.json";
    const auto pending_binding = state / "access-primary.pending.json";
    CHECK(fixture_file_mode(auth) == 0600);
    if (allowed) {
        CHECK(usage.matched_candidate);
        CHECK(usage.preserved_destination_during_use);
        check_untouched(auth, replacement.leaf);
        const auto persisted_text = read(binding);
        CHECK(read(pending_binding) == persisted_text);
        const auto persisted = parse_fixture_json(persisted_text);
        CHECK(field(persisted, "ownerHost") == "pi");
        CHECK(field(persisted, "ownerProfile") == "primary");
        CHECK(field(persisted, "leafSha256") == fixture_hash(replacement.leaf));
        CHECK(field(persisted, "accountIdHash") == field(envelope, "accountIdHash"));
        CHECK(field(persisted, "userIdHash") == field(envelope, "userIdHash"));
        CHECK(persisted.get("handover") == nullptr);
    } else {
        check_untouched(auth, previous.native);
        CHECK(fs::last_write_time(auth) == before_write_time);
        CHECK_FALSE(fs::exists(binding));
        CHECK_FALSE(fs::exists(pending_binding));
        CHECK_FALSE(fs::exists(state / "backups"));
    }
}

void confined(const fs::path& worker, bool adopt, std::string_view removal) {
    CAPTURE(removal);
    const TempDir fixture("m4c");
    const auto home = fixture.path / "h";
    const auto state = core::state_root(home);
    fs::create_directories(state);
    const auto primary = id("primary");
    const auto unrelated = id("pavlovcik");
    const bool positive = removal == "none" || removal == "primary";
    const bool http_failure = removal.starts_with("http-");
    const bool raw_candidate = removal.starts_with("raw-");
    const auto profile_home = core::profile_config_home(home, primary);
    const auto config = profile_home / "config.toml";
    write(config, "cli_auth_credentials_store = \"file\"\n");
    const auto access = make_access_fixture(account, user, now);
    const auto auth = core::profile_path(home, primary);
    auto envelope = access_envelope(access.binding, adopt ? "adopt" : "import", parse_fixture_json(access.leaf));
    auto account_hash = *field(envelope, "accountIdHash").as_string();
    std::optional<std::string> expected_sha256;
    auto verb_kind = adopt ? core::Verb::adopt : core::Verb::import_profile;
    const auto candidate_profile = removal == "raw-profile" ? unrelated : primary;
    if (removal == "raw-verb") {
        verb_kind = core::Verb::validate;
    } else if (removal == "raw-account") {
        account_hash.assign(16, 'e');
    } else if (removal == "raw-sha") {
        expected_sha256 = std::string(64, 'e');
    } else if (removal == "raw-user") {
        *envelope.get("userIdHash") = std::string(16, 'e');
    } else if (removal == "raw-leaf") {
        *envelope.get("leafSha256") = std::string(64, 'e');
    } else if (removal == "raw-refresh") {
        *envelope.get("auth")->get("tokens")->get("refresh_token") = "FORBIDDEN-REFRESH";
    } else if (removal == "raw-id") {
        *envelope.get("auth")->get("tokens")->get("id_token") = "FORBIDDEN-DONOR-ID";
    } else if (removal == "raw-config") {
        write(config, "cli_auth_credentials_store = \"keyring\"\n");
    }
    const auto write_binding = [&] {
        REQUIRE(::chmod(state.c_str(), 0700) == 0);
        write(state / "access-primary.json", core::serialize_json(access_envelope(access.binding, "export")));
    };
    if (removal == "raw-native") {
        const auto native = core::serialize_json(core::sorted_json(JsonObject{
            {"auth_mode", "chatgpt"},
            {"tokens", JsonObject{{"access_token", access.token}, {"account_id", account},
                                  {"refresh_token", "NATIVE-DO-NOT-REPLACE"}}},
        }));
        write(auth, native);
        expected_sha256 = fixture_hash(native);
    } else if (removal == "raw-cas") {
        write(auth, access.leaf);
        expected_sha256 = std::string(64, 'e');
        write_binding();
    }
    const auto invocation = verb_kind == core::Verb::import_profile
        ? core::HelperInvocation::make_import(primary, expected_sha256, account_hash)
        : verb_kind == core::Verb::validate ? core::HelperInvocation::make(verb_kind, primary)
                                           : core::HelperInvocation::make(verb_kind);
    REQUIRE(invocation.has_value());
    const auto before_auth = read_auth(auth);
    const auto other_auth = core::profile_path(home, unrelated);
    write(other_auth, "UNRELATED-SYNTHETIC");
    const auto other_socket = core::profile_socket(home, unrelated);
    fs::create_directories(other_socket.parent_path());
    const auto unrelated_listener = unix_listener(other_socket);
    std::vector<std::string> calls;
    std::optional<DaemonSocketFixture> external;
    std::optional<RpcFixture> server;
    if (adopt) {
        write(auth, access.leaf);
        write_binding();
        const auto pid = static_cast<std::uint32_t>(::getpid());
        write(profile_home / "app-server-daemon/app-server.pid", core::serialize_json(JsonObject{{"pid", pid}}));
        const auto selected = core::profile_socket(home, primary);
        fs::create_directories(selected.parent_path());
        external.emplace(next_daemon_marker);
        REQUIRE(external->directory.filename() != "codex-daemon-" + std::to_string(pid));
        server.emplace(external->socket, adoption_methods(profile_home, calls), adoption_notifications);
        fs::create_symlink(external->socket, selected);
    }

    std::optional<HttpFixture> http;
    std::unique_ptr<TransportPort> transport;
    Json http_address;
    if (adopt) {
        transport = std::make_unique<NoNetwork>();
    } else {
        if (!before_auth) {
            REQUIRE_FALSE(fs::exists(auth));
        }
        http.emplace(candidate_usage(auth, access, removal));
        http_address = "127.0.0.1:" + std::to_string(http->port());
        transport = std::make_unique<Transport>(Endpoints::fixture(http->base()));
    }
    JsonArray args;
    for (const auto& argument : invocation->remote_args()) {
        args.emplace_back(argument);
    }
    write(state / "fixture.json", core::serialize_json(core::sorted_json(JsonObject{
        {"args", std::move(args)}, {"envelope", std::move(envelope)}, {"adopt", adopt},
        {"httpAddress", std::move(http_address)}, {"rawCandidate", raw_candidate},
        {"candidateProfile", candidate_profile.value()}, {"removal", removal},
    })));
    const auto grant = mapped_grant(home, *invocation, removal);
    const auto root = fixture.path / "r";
    fs::create_directories(root);
    auto fixture_supervisor = Supervisor::fixture_with_fixed_effects(grant, fixture_release(root),
                                                                     std::move(transport), {});
    REQUIRE(fixture_supervisor.has_value());
    auto& [supervisor, handle] = *fixture_supervisor;
    auto launch = prepare(grant, worker, root, WATCHDOG_MACOS_POLICY_ROOT, engine_args(child));
    REQUIRE(launch.has_value());
    launch->set_fixture_deadline(10s);
    const auto outcome = run_confined(std::move(supervisor), std::move(*launch));
    if (server) {
        server->finish();
    }
    if (http) {
        http->finish();
    }
    REQUIRE(outcome.has_value());
    CHECK(outcome->code == 0);
    CHECK_FALSE(outcome->timed_out);
    CHECK_FALSE(outcome->stdout_truncated);
    const std::string stdout_value(outcome->stdout_bytes.begin(), outcome->stdout_bytes.end());
    const std::string_view stdout_text(stdout_value);
    CHECK(stdout_text.find("stage=started") != std::string_view::npos);
    CHECK(stdout_text.find("bootstrap=verified") != std::string_view::npos);
    const auto http_attempts = http ? http->accepts() : 0;
    if (raw_candidate) {
        CHECK(stdout_text.find("candidateDenied=true") != std::string_view::npos);
        CHECK(http_attempts == 0);
        check_untouched(auth, before_auth);
        return;
    }
    const auto helper = parse_fixture_record(stdout_text, "helperEnvelope=");
    CHECK(field(helper, "ok") == positive);
    if (removal == "rpc") {
        CHECK(stdout_text.find("selectedMetadataPresent=true") != std::string_view::npos);
    }
    if (removal == "read") {
        CHECK(stdout_text.find("selectedMetadataDenied=true") != std::string_view::npos);
    }
    CHECK(handle.calls().empty());
    REQUIRE(handle.assert_consumed());
    if (adopt && positive) {
        CHECK(field(helper, "nativeAuthenticatedRead") == true);
        check_untouched(auth, access.leaf);
        const std::vector<std::string> expected{
            "initialize", "initialized", "account/login/start", "account/read", "account/rateLimits/read",
            "remoteControl/enable", "remoteControl/status/read",
        };
        CHECK(calls == expected);
        for (const auto marker : {"otherReadDenied=true", "otherWriteDenied=true", "otherMetadataDenied=true",
                                  "otherRpcDenied=true"}) {
            CAPTURE(marker);
            CHECK(stdout_text.find(marker) != std::string_view::npos);
        }
        check_untouched(other_auth, std::string("UNRELATED-SYNTHETIC"));
        REQUIRE(server.has_value());
        CHECK(server->accepts() == 1);
        pollfd pending{unrelated_listener.get(), POLLIN, 0};
        CHECK(::poll(&pending, 1, 25) == 0);
    } else if (!adopt && positive) {
        REQUIRE(http.has_value());
        CHECK(http_attempts == 1);
        CHECK(http->requests() == 1);
        check_untouched(auth, access.leaf);
        CHECK(fixture_file_mode(auth) == 0600);
        CHECK(stdout_text.find("directTcpDenied=true") != std::string_view::npos);
    } else {
        CHECK(calls.empty());
        CHECK((server ? server->accepts() : 0) == 0);
        CHECK(http_attempts == (http_failure ? 1 : 0));
        if (!adopt) {
            CHECK_FALSE(fs::exists(auth));
            CHECK_FALSE(fs::exists(state / "access-primary.json"));
        }
    }
}

TEST_CASE("m04_credential_child") {
    unconfined_engine_child(engine_worker(worker_name), child);
}

TEST_CASE("m04_confined_primary_adoption_and_unrelated_denial") {
    confined(engine_worker(worker_name), true, "none");
}

TEST_CASE("m04_confined_missing_store_import_uses_candidate_identity") {
    confined(engine_worker(worker_name), false, "none");
}

TEST_CASE("m04_confined_managed_owner_handover_uses_candidate_identity") {
    confined_handover("matching");
}

TEST_CASE("m04_confined_managed_owner_handover_refusals_preserve_the_store") {
    for (const auto scenario : {"missing-handover", "different-owner", "wrong-generation", "different-user"}) {
        confined_handover(scenario);
    }
}

TEST_CASE("m04_confined_adoption_rpc_removal") {
    confined(engine_worker(worker_name), true, "rpc");
}

TEST_CASE("m04_confined_import_endpoint_removal") {
    confined(engine_worker(worker_name), false, "endpoint");
}

TEST_CASE("m04_confined_candidate_scope_refusals") {
    const auto worker = engine_worker(worker_name);
    for (const auto mode : {"raw-verb", "raw-profile", "raw-account", "raw-sha", "raw-user", "raw-leaf",
                            "raw-refresh", "raw-id", "raw-config", "raw-native", "raw-cas"}) {
        confined(worker, false, mode);
    }
}

TEST_CASE("m04_confined_candidate_http_uncertainty_never_promotes") {
    const auto worker = engine_worker(worker_name);
    for (const auto mode : {"http-401", "http-redirect", "http-malformed", "http-truncated"}) {
        confined(worker, false, mode);
    }
}

}  // namespace
}  // namespace watchdog::platform::tests

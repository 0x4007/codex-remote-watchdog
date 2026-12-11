#include "fixtures.hpp"
#include "sharing_wire.hpp"
#include "watchdog/controller/sharing.hpp"

#include <doctest.h>
#include <fstream>
#include <iterator>

namespace watchdog::controller::test {
namespace {

using core::HelperInvocation;
using core::Json;
using core::JsonObject;
using core::ProfileId;
using core::Verb;
using state::AccessBinding;

const Json& field(const Json& object, std::string_view key) {
    const auto* value = object.get(key);
    REQUIRE(value);
    return *value;
}

const std::string& serialized(const Json& object, std::string_view key) {
    const auto* value = field(object, key).as_string();
    REQUIRE(value);
    return *value;
}

Json transcript() {
    std::ifstream stream(std::filesystem::path{WATCHDOG_CONTROLLER_FIXTURES_DIR} / "sharing-wire.json",
                         std::ios::binary);
    REQUIRE(stream.good());
    const std::string wire{std::istreambuf_iterator<char>{stream}, std::istreambuf_iterator<char>{}};
    return json(wire);
}

AccessBinding binding_from_transcript(const Json& fixture) {
    const auto request = json(serialized(field(fixture, "export"), "request"));
    JsonObject binding;
    for (const auto& entry : *request.as_object()) {
        if (entry.first != "op" && entry.first != "sharing") {
            binding.push_back(entry);
        }
    }
    const auto decoded = decode_access_binding(binding);
    REQUIRE(decoded);
    return *decoded;
}

class SharingReplay final : public FakeRuntime {
public:
    SharingReplay(const Json& fixture, std::string_view outcome)
        : fixture_(fixture), outcome_(outcome) {}

    RunResult run_helper(core::ExecutionTarget target, const core::HelperRequest& request,
                         std::chrono::milliseconds deadline) override {
        const auto verb = request.invocation().verb();
        CHECK(deadline == std::chrono::milliseconds{core::SSH_DEADLINE_MS});
        REQUIRE((verb == Verb::export_profile || verb == Verb::import_profile));
        CHECK(target == (verb == Verb::export_profile ? vps : mac));
        verbs.push_back(verb);

        const auto& exchange = field(fixture_, core::as_str(verb));
        core::JsonArray actual_args;
        for (const auto& argument : request.invocation().remote_args()) {
            actual_args.emplace_back(argument);
        }
        CHECK(Json{actual_args} == field(exchange, "args"));
        const bool request_matches = request.stdin_bytes() == bytes(serialized(exchange, "request"));
        REQUIRE(request_matches);
        const auto& response = verb == Verb::export_profile ? exchange : field(exchange, outcome_);
        return core::HelperRun::from_process(process_output(0, bytes(serialized(response, "response"))));
    }

    std::vector<Verb> verbs;

private:
    const Json& fixture_;
    std::string_view outcome_;
};

core::HelperRun export_response(std::string_view op, bool ok, std::optional<Json> access,
                               std::vector<std::uint8_t> stdout_bytes = {},
                               std::string_view profile_name = "primary",
                               std::string_view sharing = ACCESS_SHARING) {
    JsonObject fields{{"profile", profile_name}, {"sharing", sharing}};
    if (access) {
        fields.emplace_back("access", std::move(*access));
    }
    return envelope_run(op, ok, std::move(fields), std::move(stdout_bytes));
}

}  // namespace

TEST_CASE("actual_helper_export_is_accepted_then_actual_helper_import_promotes_exact_leaf") {
    const auto fixture = transcript();
    const auto binding = binding_from_transcript(fixture);
    SharingReplay runtime{fixture, "promoted"};
    const auto id = ProfileId::parse("primary").value();
    const auto auth = export_owner(runtime, vps, id, binding);
    REQUIRE(auth);
    const auto imported = invoke(runtime, mac,
                                 HelperInvocation::make_import(id, std::nullopt, binding.account_id_hash),
                                 std::chrono::milliseconds{core::SSH_DEADLINE_MS},
                                 access_request_bytes(binding, AccessOperation::import_access, &*auth));
    REQUIRE(imported);
    REQUIRE(response_ok_true(*imported, Verb::import_profile));
    CHECK(runtime.verbs == std::vector{Verb::export_profile, Verb::import_profile});

    const auto& promoted = field(field(fixture, "import"), "promoted");
    const auto& leaf = serialized(promoted, "leaf");
    const bool leaf_matches = core::serialize_json(encode_external_auth(*auth)) == leaf;
    CHECK(leaf_matches);
    CHECK(field(promoted, "mode").as_u64() == 0600);
    const auto stored = json(leaf);
    const auto& tokens = field(stored, "tokens");
    CHECK_FALSE(serialized(tokens, "access_token").empty());
    CHECK(serialized(tokens, "refresh_token").empty());
}

TEST_CASE("malformed_missing_wrong_op_failed_and_old_raw_wire_are_refused") {
    const auto fixture = transcript();
    const auto binding = binding_from_transcript(fixture);
    const auto& raw = serialized(field(fixture, "import"), "request");
    const auto access = json(raw);
    auto mismatched_account = access;
    *mismatched_account.get("accountIdHash") = std::string(16, '0');
    auto mismatched_leaf = access;
    *mismatched_leaf.get("leafSha256") = std::string(64, '1');
    auto carries_refresh = access;
    *carries_refresh.get("auth")->get("tokens")->get("refresh_token") = "FABRICATED-NONFUNCTIONAL-REFRESH";
    const std::pair<std::string_view, core::HelperRun> cases[]{
        {"missing access", export_response("export", true, std::nullopt)},
        {"malformed access", export_response("export", true, Json{nullptr})},
        {"wrong op", export_response("import", true, access)},
        {"failed helper", export_response("export", false, access)},
        {"old raw stdout only", export_response("export", true, std::nullopt, bytes(raw))},
        {"wrong profile field", export_response("export", true, access, {}, "pavlovcik")},
        {"wrong sharing field", export_response("export", true, access, {}, "primary", "legacy")},
        {"identity mismatch", export_response("export", true, mismatched_account)},
        {"leaf hash mismatch", export_response("export", true, mismatched_leaf)},
        {"refresh material", export_response("export", true, carries_refresh)},
    };
    const auto id = ProfileId::parse("primary").value();
    for (const auto& [name, reply] : cases) {
        CAPTURE(name);
        FakeRuntime runtime;
        runtime.push(vps, "export", reply);
        CHECK_FALSE(export_owner(runtime, vps, id, binding));
        const auto calls = runtime.helper_calls("export");
        REQUIRE(calls.size() == 1);
        CHECK(calls.front().stdin_op == "export");
        CHECK(runtime.helper_calls("import").empty());
    }
}

TEST_CASE("export_checks_the_leaf_digest_and_jwt_identity_after_binding_matches") {
    const auto fixture = transcript();
    const auto original = binding_from_transcript(fixture);
    const auto access = json(serialized(field(fixture, "import"), "request"));
    const auto id = ProfileId::parse("primary").value();
    for (const bool check_leaf : {true, false}) {
        auto binding = original;
        auto echoed = access;
        if (check_leaf) {
            binding.leaf_sha256.assign(64, '1');
            *echoed.get("leafSha256") = binding.leaf_sha256;
        } else {
            binding.user_id_hash.assign(16, '0');
            *echoed.get("userIdHash") = binding.user_id_hash;
        }
        FakeRuntime runtime;
        runtime.push(vps, "export", export_response("export", true, std::move(echoed)));
        CHECK_FALSE(export_owner(runtime, vps, id, binding));
    }
}

TEST_CASE("actual_helper_import_preserves_a_native_destination") {
    const auto fixture = transcript();
    const auto binding = binding_from_transcript(fixture);
    SharingReplay runtime{fixture, "native"};
    const auto id = ProfileId::parse("primary").value();
    const auto auth = export_owner(runtime, vps, id, binding);
    REQUIRE(auth);

    const auto imported = invoke(runtime, mac,
                                 HelperInvocation::make_import(id, std::nullopt, binding.account_id_hash),
                                 std::chrono::milliseconds{core::SSH_DEADLINE_MS},
                                 access_request_bytes(binding, AccessOperation::import_access, &*auth));
    REQUIRE(imported);
    const auto envelope = envelope_of(*imported);
    REQUIRE(envelope);
    CHECK(envelope->ok == false);
    CHECK(envelope->detail == "independent managed destination preserved");
    const auto& result = field(field(fixture, "import"), "native");
    CHECK(serialized(result, "beforeSha256") == serialized(result, "afterSha256"));
    CHECK_FALSE(core::serialize_json(encode_external_auth(*auth)).empty());
}

}  // namespace watchdog::controller::test

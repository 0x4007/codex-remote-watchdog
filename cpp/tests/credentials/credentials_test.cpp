#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "fixtures.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <iterator>
#include <limits>
#include <set>
#include <string>
#include <string_view>

using namespace watchdog::credentials;
using namespace watchdog::core;
using namespace credentials_fixture;

namespace {

ExternalAuth fixture_auth() {
    return {AuthMode::chatgpt_auth_tokens, {}, {"access", "access", {}, "account", {}}, {}, {}};
}

AccessEnvelope fixture_envelope(AccessOperation op, std::optional<ExternalAuth> auth = std::nullopt) {
    return {
        {AccessOwnerHost::vps, SharedProfile::primary, std::string(64, 'a'), std::string(64, 'b'),
         std::string(16, 'c'), std::string(16, 'd'), {}},
        std::string(ACCESS_SHARING), op, std::move(auth),
    };
}

std::vector<std::uint8_t> wire(const AccessEnvelope& envelope) {
    return bytes(serialize_json(to_json(envelope)));
}

const std::string& field_string(const Json& object, std::string_view name) {
    const auto* value = object.get(name);
    REQUIRE(value);
    const auto* string = value->as_string();
    REQUIRE(string);
    return *string;
}

}  // namespace

TEST_CASE("access_only_is_the_positive_control_and_legacy_credentials_are_refused") {
    const auto valid = wire(fixture_envelope(AccessOperation::import_profile, fixture_auth()));
    const auto parsed = parse_access_only_request(valid, AccessOperation::import_profile);
    REQUIRE(parsed.has_value());
    CHECK(classify_credential_request(Verb::import_profile, Bytes(valid)) == CredentialDispatch{*parsed});
    const auto legacy = bytes(R"({"tokens":{"access_token":"secret","refresh_token":"rotating"}})");
    const auto rejected = classify_credential_request(Verb::import_profile, Bytes(legacy));
    REQUIRE(std::holds_alternative<CredentialRefused>(rejected));
    CHECK(std::get<CredentialRefused>(rejected).detail == LEGACY_CREDENTIAL_REFUSAL);
    const auto invalid = bytes("not-json");
    CHECK(std::holds_alternative<CredentialRefused>(
        classify_credential_request(Verb::export_profile, Bytes(invalid))));
    CHECK(classify_credential_request(Verb::cycle, std::nullopt) == CredentialDispatch{LegacyAllowed{}});
    for (const auto verb : {Verb::export_profile, Verb::import_profile, Verb::adopt, Verb::gateway_pool_repair}) {
        CHECK(credential_mutation_blocked(verb));
    }
    CHECK_FALSE(credential_mutation_blocked(Verb::gateway_pool));
}

TEST_CASE("access_only_rejects_a_refresh_capable_or_unknown_auth_shape") {
    auto auth = fixture_auth();
    auth.tokens.refresh_token = "rotating";
    const auto capable = parse_access_only_request(
        wire(fixture_envelope(AccessOperation::import_profile, auth)), AccessOperation::import_profile);
    REQUIRE_FALSE(capable.has_value());
    CHECK(capable.error() == AccessError::invalid_shape);

    const auto missing = parse_access_only_request(
        wire(fixture_envelope(AccessOperation::import_profile)), AccessOperation::import_profile);
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error() == AccessError::invalid_shape);
}

TEST_CASE("h_owned_baseline_cases_match_the_authoritative_typescript_values") {
    std::ifstream file(WATCHDOG_BASELINE_PATH, std::ios::binary);
    REQUIRE(file.good());
    const std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    const auto corpus = parse_json(content);
    REQUIRE(corpus.has_value());
    const auto* cases = corpus->get("cases");
    REQUIRE(cases);
    REQUIRE(cases->as_array());
    std::set<std::string> checked;

    for (const auto& entry : *cases->as_array()) {
        const auto& id = field_string(entry, "id");
        const auto& operation = field_string(entry, "operation");
        CAPTURE(id);
        const auto* input = entry.get("input");
        const auto* expected = entry.get("expected");
        REQUIRE(input);
        REQUIRE(expected);
        Json actual;
        if (operation == "classifyUsageStatus") {
            const auto* status = input->get("status");
            REQUIRE(status);
            REQUIRE(status->as_u64());
            actual = as_str(classify_usage_status(static_cast<std::uint16_t>(*status->as_u64())));
        } else if (operation == "usagePayloadLooksValid") {
            const auto* value = input->get("value");
            REQUIRE(value);
            actual = usage_payload_looks_valid(*value);
        } else if (operation == "credentialMutationBlocked") {
            actual = credential_mutation_blocked(*parse_verb(field_string(*input, "op")));
        } else if (operation == "helperPolicyBlocks") {
            const auto verb = parse_verb(field_string(*input, "op"));
            REQUIRE(verb);
            const auto* policy = input->get("credentialPolicy");
            const auto* policy_text = policy ? policy->as_string() : nullptr;
            const auto* envelope = input->get("envelope");
            const auto request = envelope && !envelope->is_null() ? std::optional{encode(*envelope)} : std::nullopt;
            actual = helper_policy_blocks(*verb, policy_text ? std::optional<std::string_view>{*policy_text}
                                                              : std::nullopt,
                                          request ? std::optional<Bytes>{*request} : std::nullopt);
        } else if (operation == "projectAccess") {
            const auto* credential = input->get("credential");
            const auto* now = input->get("nowMs");
            REQUIRE(credential);
            REQUIRE(now);
            REQUIRE(now->as_i64());
            const auto auth = project_access(encode(*credential), *now->as_i64());
            actual = auth ? to_json(*auth) : Json{};
        } else {
            continue;
        }
        CHECK(actual == *expected);
        checked.insert(id);
    }

    CHECK(checked == std::set<std::string>{
        "usage.200", "usage.401", "usage.429", "usage.challenge-body", "policy.export", "policy.inspect",
        "policy.recover-host-local", "policy.recover-unknown", "policy.access-only-export",
        "policy.access-only-adopt", "access.projection", "access.expired", "access.identity-mismatch",
    });
}

TEST_CASE("access_projection_is_exact_and_never_carries_a_refresh_capable_secret") {
    const auto store = native_store(1'800'000'060'000);
    const auto auth = project_access(store, 1'800'000'000'000);
    REQUIRE(auth);
    CHECK(auth->tokens.refresh_token.empty());
    CHECK(auth->tokens.id_token == auth->tokens.access_token);
    CHECK(auth->tokens.account_id == ACCOUNT);
    const auto identity = access_identity(store);
    REQUIRE(identity);
    CHECK(identity->mode == CredentialMode::chatgpt);
    CHECK(debug_string(*auth).find(REFRESH) == std::string::npos);
    CHECK(debug_string(*auth).find(identity->access) == std::string::npos);
    CHECK(debug_string(*identity).find(identity->access) == std::string::npos);
    CHECK(debug_string(*identity).find(identity->account) == std::string::npos);
    CHECK(debug_string(*identity).find(identity->user) == std::string::npos);

    auto explicit_null = to_json(*auth);
    *explicit_null.get("last_refresh") = Json{};
    CHECK_FALSE(external_auth_from_bytes(encode(explicit_null), NOW));

    const auto good_leaf = auth_bytes(*auth);
    const std::string expected = R"({"auth_mode":"chatgptAuthTokens","OPENAI_API_KEY":null,"tokens":{"id_token":")"
        + identity->access + R"(","access_token":")" + identity->access
        + R"(","refresh_token":"","account_id":"fabricated-account"},"last_refresh":"2027-01-15T07:00:00.000Z"})";
    CHECK(text(good_leaf) == expected);
    CHECK(external_auth_from_bytes(good_leaf, identity->expires_ms - 1));
    CHECK_FALSE(external_auth_from_bytes(good_leaf, identity->expires_ms));
}

TEST_CASE("credential_debug_redacts_tokens_and_envelope_auth") {
    const ExternalAuth auth{
        AuthMode::chatgpt_auth_tokens, {}, {"raw-id-token", "raw-access-token", {}, "raw-account-id", {}},
        {}, {},
    };
    auto envelope = fixture_envelope(AccessOperation::import_profile, auth);
    envelope.binding.extra.emplace_back("private-key-name", "fabricated-private-value");
    for (const auto& debug : {debug_string(auth), debug_string(envelope)}) {
        for (const std::string_view canary : {"raw-id-token", "raw-access-token", "raw-account-id",
                                              "private-key-name", "fabricated-private-value"}) {
            CHECK(debug.find(canary) == std::string::npos);
        }
        CHECK(debug.find("<redacted>") != std::string::npos);
    }
}

TEST_CASE("typed request preserves Rust declared wire order and rejects duplicate known fields") {
    const auto envelope = fixture_envelope(AccessOperation::import_profile, fixture_auth());
    const auto encoded = wire(envelope);
    CHECK(text(encoded) == R"({"ownerHost":"vps","ownerProfile":"primary","sourceSha256":")"
        + std::string(64, 'a') + R"(","leafSha256":")" + std::string(64, 'b')
        + R"(","accountIdHash":")" + std::string(16, 'c') + R"(","userIdHash":")" + std::string(16, 'd')
        + R"(","sharing":"access-only-v1","op":"import","auth":{"auth_mode":"chatgptAuthTokens","OPENAI_API_KEY":null,"tokens":{"id_token":"access","access_token":"access","refresh_token":"","account_id":"account"}}})");
    auto value = to_json(envelope);
    value.as_object()->emplace_back("ownerHost", "vps");
    auto duplicate = parse_access_only_request(bytes(serialize_json(value)), AccessOperation::import_profile);
    REQUIRE_FALSE(duplicate.has_value());
    CHECK(duplicate.error() == AccessError::json);

    const auto empty = parse_access_only_request({}, AccessOperation::import_profile);
    REQUIRE_FALSE(empty.has_value());
    CHECK(empty.error() == AccessError::oversized);
    const std::vector<std::uint8_t> oversized(MAX_ACCESS_REQUEST_BYTES + 1, ' ');
    const auto rejected = parse_access_only_request(oversized, AccessOperation::import_profile);
    REQUIRE_FALSE(rejected.has_value());
    CHECK(rejected.error() == AccessError::oversized);
}

TEST_CASE("claim inspection uses Rust base64url, serde fields and expiration arithmetic") {
    constexpr std::string_view identity =
        R"({"chatgpt_user_id":"fabricated-user","chatgpt_account_id":"fabricated-account"})";
    const auto store = [](std::string jwt) {
        return encode(JsonObject{{"tokens", JsonObject{{"access_token", std::move(jwt)},
                                                        {"account_id", ACCOUNT}}}});
    };
    const auto jwt = fake_jwt(R"({"exp":12.9876,"https://api.openai.com/auth":)" + std::string(identity) + "}");
    const auto claims = access_identity(store(jwt));
    REQUIRE(claims);
    CHECK(claims->expires_ms == 12'987);
    CHECK(claims->mode == CredentialMode::chatgpt);
    auto padded = jwt;
    padded.insert(padded.find('.', 4), "===");
    const auto padded_claims = access_identity(store(padded));
    REQUIRE(padded_claims);
    CHECK(padded_claims->access == padded);
    CHECK(padded_claims->expires_ms == claims->expires_ms);
    CHECK_FALSE(access_identity(store(jwt + ".extra")));
    CHECK_FALSE(access_identity(store(fake_jwt(
        R"({"exp":1,"exp":2,"https://api.openai.com/auth":)" + std::string(identity) + "}"))));
    const auto sequence = access_identity(store(fake_jwt("[5," + std::string(identity) + "]")));
    REQUIRE(sequence);
    CHECK(sequence->expires_ms == 5'000);
    const auto saturated = access_identity(store(fake_jwt("[1e100," + std::string(identity) + "]")));
    REQUIRE(saturated);
    CHECK(saturated->expires_ms == std::numeric_limits<std::int64_t>::max());
}

TEST_CASE("timestamps, usage and version preserve their Rust boundaries") {
    CHECK(parse_rfc3339_ms("1970-01-01T00:00:00.123987654321Z") == 123);
    CHECK(parse_rfc3339_ms("1969-12-31T23:59:59.999Z") == -1);
    CHECK(parse_rfc3339_ms("1970-01-01@00:30:00+00:30") == 0);
    CHECK(parse_rfc3339_ms("1969-12-31T23:30:00-00:30") == 0);
    CHECK(parse_rfc3339_ms("1970-01-01T00:59:60+01:00") == -1);
    CHECK_FALSE(parse_rfc3339_ms("1970-01-02T23:59:60Z"));
    CHECK_FALSE(parse_rfc3339_ms("2026-02-29T00:00:00Z"));
    CHECK_FALSE(parse_rfc3339_ms("1970-01-01T00:00:00+00:60"));
    CHECK_FALSE(parse_rfc3339_ms("1970-01-01T00:00:00.Z"));
    CHECK_FALSE(credential_is_stale(std::nullopt, 9));
    CHECK_FALSE(credential_is_stale(9, std::nullopt));
    CHECK_FALSE(credential_is_stale(9, 9));
    CHECK(credential_is_stale(9, 10));
    CHECK(parse_version_token("tool v0.158.0-alpha.6") == "0.158.0-alpha.6");
    CHECK(parse_version_token("bad 1.2.3.4") == "2.3.4");
    CHECK_FALSE(parse_version_token("no version, 1.2"));
    CHECK(sha256_hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

namespace {

std::vector<std::uint8_t> golden(std::string_view name) {
    const auto repo = fs::path(WATCHDOG_BASELINE_PATH).parent_path().parent_path();
    auto bytes = read_regular_bytes(repo / "cpp/tests/fixtures/handover" / name);
    REQUIRE(bytes);
    return std::move(*bytes);
}

Json golden_handover() {
    const auto json = parse_json(text(golden("import-handover.json")));
    REQUIRE(json);
    return *json;
}

Result<AccessEnvelope, AccessError> parse_import(const Json& value) {
    return parse_access_only_request(bytes(serialize_json(value)), AccessOperation::import_profile);
}

}  // namespace

TEST_CASE("handover_wire_matches_rust_serde_fixtures") {
    // serde_json::to_vec on the Rust AccessEnvelope at 992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1.
    const std::array fixtures{
        std::pair{"import-handover.json", AccessOperation::import_profile},
        std::pair{"import-no-handover.json", AccessOperation::import_profile},
        std::pair{"export-no-handover.json", AccessOperation::export_profile},
    };
    for (const auto& [name, operation] : fixtures) {
        CAPTURE(name);
        const auto expected = golden(name);
        const auto decoded = parse_access_only_request(expected, operation);
        REQUIRE(decoded);
        CHECK(serialize_json(to_json(*decoded)) == text(expected));
        CHECK(decoded->auth.has_value() == (operation == AccessOperation::import_profile));
        if (std::string_view(name) == "import-handover.json") {
            const OwnerHandover witness{AccessOwnerHost::pi, SharedProfile::primary, std::string(64, '4')};
            REQUIRE(decoded->handover);
            CHECK(*decoded->handover == witness);
            CHECK(decoded->binding.extra.size() == 2);
            REQUIRE(decoded->auth);
            CHECK(decoded->auth->last_refresh == "2027-01-15T07:00:00.000Z");
        } else {
            CHECK_FALSE(decoded->handover);
            if (decoded->auth) {
                CHECK_FALSE(decoded->auth->last_refresh);
            }
        }
        if (decoded->auth) {
            CHECK(valid_access_envelope(*decoded, NOW));
            CHECK(sha256_hex(auth_bytes(*decoded->auth)) == decoded->binding.leaf_sha256);
        }
    }
}

TEST_CASE("handover_wire_rejects_invalid_and_duplicate_witness_fields") {
    for (const auto& [field, value] : std::array{
             std::pair{"previousOwnerHost", std::string("other")},
             std::pair{"previousOwnerProfile", std::string("pavlovcik")},
             std::pair{"previousSha256", std::string(63, 'a')},
             std::pair{"previousSha256", std::string(64, 'A')},
             std::pair{"previousSha256", std::string(64, 'g')},
         }) {
        CAPTURE(field);
        auto malformed = golden_handover();
        *malformed.get("handover")->get(field) = value;
        CHECK_FALSE(parse_import(malformed));
    }

    auto duplicate = golden_handover();
    duplicate.get("handover")->as_object()->emplace_back("previousOwnerHost", "mac");
    CHECK_FALSE(parse_import(duplicate));
    auto duplicate_outer = golden_handover();
    duplicate_outer.as_object()->emplace_back("handover", nullptr);
    CHECK_FALSE(parse_import(duplicate_outer));
}

TEST_CASE("handover_wire_canonicalizes_null_and_ignores_unknown_witness_fields") {
    const auto expected = golden("import-handover.json");
    auto extended = golden_handover();
    extended.get("handover")->as_object()->emplace_back("unused", "fixture");
    const auto decoded = parse_import(extended);
    REQUIRE(decoded);
    CHECK(serialize_json(to_json(*decoded)) == text(expected));

    auto absent = golden_handover();
    *absent.get("handover") = Json{};
    const auto decoded_absent = parse_import(absent);
    REQUIRE(decoded_absent);
    CHECK_FALSE(decoded_absent->handover);
    CHECK_FALSE(to_json(*decoded_absent).get("handover"));
}

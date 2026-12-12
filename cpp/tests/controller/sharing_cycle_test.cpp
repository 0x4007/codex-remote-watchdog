#include "digest.hpp"
#include "fixtures.hpp"
#include "sharing_wire.hpp"
#include "watchdog/controller/sharing.hpp"

#include <algorithm>
#include <doctest.h>

namespace watchdog::controller::test {
namespace {

using core::Json;
using core::JsonArray;
using core::JsonObject;
using core::ProfileId;
using state::AccessBinding;
using state::AccessOwnerHost;

constexpr std::int64_t now = 1'800'000'000'000;
constexpr std::string_view fixture_account_id = "fixture-account";
constexpr std::string_view fixture_user_id = "fixture-user";

ExternalAuth fixture_auth() {
    // Unsigned synthetic JWT from native/tests/controller_cycle.rs.
    return {"e30.eyJleHAiOjE5MDAwMDAwMDAsImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6eyJjaGF0Z3B0X2FjY291bnRfaWQiOiJmaXh0dXJlLWFjY291bnQiLCJjaGF0Z3B0X3VzZXJfaWQiOiJmaXh0dXJlLXVzZXIifX0.fabricated", std::string{fixture_account_id}, {}};
}

core::HelperRun export_run(const AccessBinding& binding) {
    const auto auth = fixture_auth();
    const auto wire = access_request_bytes(binding, AccessOperation::import_access, &auth);
    const auto access = json({reinterpret_cast<const char*>(wire.data()), wire.size()});
    return envelope_run("export", true, JsonObject{
        {"profile", "primary"}, {"sharing", ACCESS_SHARING}, {"access", access},
    });
}

core::HelperRun validation_run(std::string_view profile_name, std::string_view classification,
                               std::uint16_t status, std::string_view sha) {
    return envelope_run("validate", true, JsonObject{{"result", JsonObject{
        {"profile", profile_name}, {"class", classification}, {"httpStatus", status},
        {"validatedSha256", sha},
    }}});
}

core::HelperRun native_cycle(std::string_view sha, std::string_view account, std::string_view user,
                            std::optional<std::string_view> leaf) {
    return cycle_run("ok", "connected", {profile("primary", true, "chatgpt", sha, account, user,
                                                 leaf, now + 60'000, now)},
                     {validation("primary", "valid", 200)}, gateway("ok"));
}

core::HelperRun external_inspection(const AccessBinding& binding, std::int64_t inspected_at = now) {
    return envelope_run("inspect", true, JsonObject{{"profiles", JsonArray{profile(
        "primary", true, "chatgptAuthTokens", binding.leaf_sha256, binding.account_id_hash,
        binding.user_id_hash, binding.leaf_sha256, inspected_at + 60'000, inspected_at)}}});
}

void observe_profiles(FakeRuntime& runtime, core::ExecutionTarget target, JsonArray profiles) {
    if (target == pi) {
        runtime.push(pi, "inspect", envelope_run("inspect", true, JsonObject{{"profiles", std::move(profiles)}}));
    } else {
        runtime.push(target, "cycle", cycle_run("ok", "connected", std::move(profiles), {}, gateway("ok")));
    }
}

core::HelperRun refused_refresh() {
    return envelope_run("refresh-profile", true,
                        JsonObject{{"result", "failed"}, {"detail", "refresh refused with 401"}});
}

class HandoverRuntime : public FakeRuntime {
public:
    RunResult run_helper(core::ExecutionTarget target, const core::HelperRequest& request,
                         std::chrono::milliseconds deadline) override {
        if (request.invocation().verb() == core::Verb::import_profile) {
            expected_generation = request.invocation().expected_sha256();
            REQUIRE(request.stdin_bytes());
            const auto& input = *request.stdin_bytes();
            const auto envelope = json({reinterpret_cast<const char*>(input.data()), input.size()});
            if (const auto* witness = envelope.get("handover")) {
                handover = *witness;
            }
        }
        return FakeRuntime::run_helper(target, request, deadline);
    }
    std::optional<std::string> expected_generation;
    std::optional<Json> handover;
};

}  // namespace

TEST_CASE("native_destination_is_never_replaced_even_when_a_valid_owner_exists") {
    constexpr std::string_view account = "1111111111111111";
    constexpr std::string_view user = "cccccccccccccccc";
    const std::string source_sha(64, 'a');
    const std::string leaf_sha(64, 'b');
    const std::string native_sha(64, 'd');
    for (const bool matching_generation : {false, true}) {
        FakeState store{pinned_state(now, account)};
        FakeRuntime runtime;
        runtime.push(vps, "cycle", native_cycle(native_sha, account, user, std::nullopt));
        runtime.push(mac, "cycle", native_cycle(source_sha, account, user, leaf_sha));
        if (matching_generation) {
            runtime.push(mac, "validate", validation_run("primary", "valid", 200, source_sha));
            runtime.push(vps, "validate", validation_run("primary", "valid", 200, native_sha));
        }

        const auto summary = run_cycle(store, runtime, FakeClock{now});
        REQUIRE(summary);
        CHECK(summary->shares_applied == 0);
        CHECK(runtime.helper_calls("export").empty());
        CHECK(runtime.helper_calls("import").empty());
        CHECK(runtime.helper_calls("adopt").empty());
        CHECK_FALSE(store.snapshot().access_owners);
    }
}

TEST_CASE("refused_owner_refresh_hands_over_and_clears_the_login_alert") {
    const auto account = sha256_hex(fixture_account_id).value().substr(0, 16);
    const auto user = sha256_hex(fixture_user_id).value().substr(0, 16);
    const auto leaf = sha256_hex(core::serialize_json(encode_external_auth(fixture_auth()))).value();
    const std::string old_sha(64, 'd');
    const std::string old_leaf(64, 'e');
    const AccessBinding next{AccessOwnerHost::mac, ProfileId::parse("primary").value(),
                             std::string(64, 'a'), leaf, account, user, {}};
    for (const auto target : {vps, pi}) {
        CAPTURE(core::as_str(target));
        const auto sibling = target == vps ? pi : vps;
        const std::string target_name{core::as_str(target)};
        const auto destination_key = target_name + ":primary";
        const auto companion_key = std::string{core::as_str(sibling)} + ":pavlovcik";
        const auto alert_key = target_name + ':' + account;
        auto initial = pinned_state(now, account);
        initial.credential_alerts[alert_key] = now - 2 * core::REFRESH_ATTEMPT_INTERVAL_MS;
        // Keep the Mac donor out of this cycle's single refresh slot.
        initial.refresh_attempts["mac:primary"] = now - 60'000;
        auto old = next;
        old.owner_host = target == vps ? AccessOwnerHost::vps : AccessOwnerHost::pi;
        old.source_sha256 = old_sha;
        old.leaf_sha256 = old_leaf;
        initial.access_owners.emplace().emplace(companion_key, old);
        auto unrelated = old;
        unrelated.user_id_hash = "ffffffffffffffff";
        initial.access_owners->emplace("mac:pavlovcik", unrelated);
        // This stale consumer record conflicts with the observed native destination.
        initial.access_owners->emplace(destination_key, next);
        auto store = FakeState::with_cooldown(std::move(initial));
        HandoverRuntime runtime;
        observe_profiles(runtime, target, {profile("primary", true, "chatgpt", old_sha, account, user,
            {}, now + 60'000, now - 6 * core::REFRESH_ATTEMPT_INTERVAL_MS)});
        observe_profiles(runtime, sibling, {profile("pavlovcik", true, "chatgptAuthTokens", old_leaf,
            account, user, old_leaf, now + 60'000, now)});
        observe_profiles(runtime, mac, {
            profile("primary", true, "chatgpt", next.source_sha256, account, user, leaf, now + 60'000, now),
            profile("pavlovcik", true, "chatgptAuthTokens", std::string(64, 'f'), account,
                    unrelated.user_id_hash, std::string(64, 'f'), now + 60'000, now)});
        runtime.push(mac, "validate", validation_run("primary", "valid", 200, next.source_sha256));
        runtime.push(mac, "validate", validation_run("pavlovcik", "valid", 200, std::string(64, 'f')));
        runtime.push(sibling, "validate", validation_run("pavlovcik", "valid", 200, old_leaf));
        runtime.push(target, "validate", validation_run("primary", "valid", 200, old_sha));
        runtime.push(target, "refresh-profile", refused_refresh());
        runtime.push(mac, "export", export_run(next));
        runtime.push(target, "import", envelope_run("import", true, json(R"({"result":{"code":"promoted"}})")));
        runtime.push(target, "adopt", envelope_run("adopt", true, JsonObject{}));
        runtime.push(target, "inspect", external_inspection(next));
        runtime.push(target, "validate", validation_run("primary", "valid", 200, leaf));
        runtime.push(target, "inspect", external_inspection(next));

        const auto summary = run_cycle(store, runtime, FakeClock{now});
        REQUIRE(summary);
        CHECK(summary->shares_applied == 1);
        CHECK(summary->notifications_sent == 0);
        CHECK(runtime.notify_requests.empty());
        const auto refresh = runtime.helper_calls("refresh-profile");
        REQUIRE(refresh.size() == 1);
        CHECK(refresh.front().target == target);
        REQUIRE(runtime.helper_calls("import").size() == 1);
        CHECK(runtime.helper_calls("adopt").size() == 1);
        CHECK(std::ranges::find(runtime.calls, "refresh-profile", &RecordedCall::verb) <
              std::ranges::find(runtime.calls, "export", &RecordedCall::verb));
        CHECK(runtime.expected_generation == old_sha);
        REQUIRE(runtime.handover);
        CHECK(*runtime.handover == Json{JsonObject{{"previousOwnerHost", target_name},
            {"previousOwnerProfile", "primary"}, {"previousSha256", old_sha}}});
        const auto saved = store.snapshot();
        REQUIRE(saved.access_owners);
        CHECK(saved.access_owners->at(destination_key) == next);
        CHECK(saved.access_owners->at(companion_key) == next);
        CHECK(saved.access_owners->at("mac:pavlovcik") == unrelated);
        CHECK_FALSE(saved.credential_alerts.contains(alert_key));
        CHECK(std::ranges::any_of(summary->events, [&](const CycleEvent& event) {
            return event.action == "shared-access" && event.host == target_name &&
                   event.result == "applied" && event.fields.at("owner") == "mac";
        }));
    }
}

TEST_CASE("refused_owner_refresh_never_copies_a_different_account") {
    constexpr std::string_view account = "1111111111111111";
    constexpr std::string_view other_account = "2222222222222222";
    constexpr std::string_view user = "cccccccccccccccc";
    const std::string old_sha(64, 'd');
    const std::string other_sha(64, 'a');
    for (const bool stale_consumer_binding : {false, true}) {
        auto initial = pinned_state(now, account);
        if (stale_consumer_binding) {
            initial.access_owners.emplace().emplace("vps:primary", AccessBinding{
                AccessOwnerHost::mac, ProfileId::parse("primary").value(), other_sha,
                std::string(64, 'b'), std::string(other_account), std::string(user), {}});
        }
        auto store = FakeState::with_cooldown(std::move(initial));
        FakeRuntime runtime;
        observe_profiles(runtime, vps, {profile("primary", true, "chatgpt", old_sha, account, user,
            {}, now + 60'000, now - 6 * core::REFRESH_ATTEMPT_INTERVAL_MS)});
        runtime.push(mac, "cycle", native_cycle(other_sha, other_account, user, std::string(64, 'b')));
        runtime.push(vps, "validate", validation_run("primary", "valid", 200, old_sha));
        runtime.push(mac, "validate", validation_run("primary", "valid", 200, other_sha));
        runtime.push(vps, "refresh-profile", refused_refresh());

        const auto summary = run_cycle(store, runtime, FakeClock{now});
        REQUIRE(summary);
        CHECK(runtime.helper_calls("refresh-profile").size() == 1);
        CHECK(summary->shares_applied == 0);
        CHECK(runtime.helper_calls("export").empty());
        CHECK(runtime.helper_calls("import").empty());
        CHECK(runtime.helper_calls("adopt").empty());
        const auto saved = store.snapshot();
        CHECK((!saved.access_owners || saved.access_owners->empty()));
        CHECK(saved.credential_alerts.contains("vps:" + std::string(account)));
        CHECK(std::ranges::any_of(runtime.notify_requests, [](const state::NotifyRequest& request) {
            return request.title.find("vps/primary") != std::string::npos &&
                   request.title.find("sign in required") != std::string::npos;
        }));
    }
}

TEST_CASE("unadvanced refresh permits same-account handover on the next cooldown cycle") {
    const auto account = sha256_hex(fixture_account_id).value().substr(0, 16);
    const auto user = sha256_hex(fixture_user_id).value().substr(0, 16);
    const auto leaf = sha256_hex(core::serialize_json(encode_external_auth(fixture_auth()))).value();
    const std::string old_sha(64, 'd');
    const auto old = profile("primary", true, "chatgpt", old_sha, account, user, {},
        now + core::REFRESH_ATTEMPT_INTERVAL_MS, now - 6 * core::REFRESH_ATTEMPT_INTERVAL_MS);
    const AccessBinding next{AccessOwnerHost::mac, ProfileId::parse("primary").value(),
                             std::string(64, 'a'), leaf, account, user, {}};
    auto initial = pinned_state(now, account);
    initial.refresh_attempts["mac:primary"] = now;
    auto store = FakeState::with_cooldown(std::move(initial));
    FakeRuntime first;
    observe_profiles(first, vps, {old});
    first.push(mac, "cycle", healthy_cycle());
    first.push(vps, "validate", validation_run("primary", "valid", 200, old_sha));
    first.push(vps, "refresh-profile", envelope_run("refresh-profile", true, JsonObject{{"result", "fresh"}}));
    first.push(vps, "inspect", envelope_run("inspect", true, JsonObject{{"profiles", JsonArray{old}}}));
    const auto before = run_cycle(store, first, FakeClock{now});
    REQUIRE(before);
    CHECK(first.helper_calls("refresh-profile").size() == 1);
    CHECK(before->shares_applied == 0);
    CHECK(first.notify_requests.empty());
    CHECK(store.snapshot().refresh_attempts.at("vps:primary") == now);

    constexpr auto later = now + 300'000;
    FakeRuntime second;
    observe_profiles(second, vps, {old});
    observe_profiles(second, mac, {profile("primary", true, "chatgpt", next.source_sha256, account,
        user, leaf, later + 60'000, later)});
    second.push(mac, "validate", validation_run("primary", "valid", 200, next.source_sha256));
    second.push(mac, "export", export_run(next));
    second.push(vps, "inspect", external_inspection(next, later));
    second.push(vps, "validate", validation_run("primary", "valid", 200, leaf));
    second.push(vps, "inspect", external_inspection(next, later));
    const auto after = run_cycle(store, second, FakeClock{later});
    REQUIRE(after);
    CHECK(second.helper_calls("refresh-profile").empty());
    REQUIRE(after->shares_applied == 1);
    CHECK(second.notify_requests.empty());
    const auto saved = store.snapshot();
    REQUIRE(saved.access_owners);
    CHECK(saved.access_owners->at("vps:primary") == next);
}

TEST_CASE("successful_share_survives_a_separate_pool_failure") {
    const auto account = sha256_hex(fixture_account_id).value().substr(0, 16);
    const auto user = sha256_hex(fixture_user_id).value().substr(0, 16);
    const std::string source_sha(64, 'a');
    const auto leaf_sha = sha256_hex(core::serialize_json(encode_external_auth(fixture_auth()))).value();
    const AccessBinding binding{AccessOwnerHost::mac, ProfileId::parse("primary").value(),
                                source_sha, leaf_sha, account, user, {}};
    FakeState store{pinned_state(now, account)};
    FakeRuntime runtime;
    runtime.push(vps, "cycle", cycle_run(
        "ok", "connected", {profile("primary", false, {}, {}, {}, {}, {}, {}, {})}, {},
        gateway("ok"), json(R"({"state":"ok","source":"kv","accountCount":1,"deadSlots":[],"slots":[]})")));
    runtime.push(mac, "cycle", native_cycle(source_sha, account, user, leaf_sha));
    runtime.push(mac, "validate", validation_run("primary", "valid", 200, source_sha));
    runtime.push(mac, "export", export_run(binding));
    runtime.push(vps, "import", envelope_run("import", true, json(R"({"result":{"code":"promoted"}})")));
    runtime.push(vps, "adopt", envelope_run("adopt", true, JsonObject{}));
    for (int i = 0; i < 2; ++i) {
        runtime.push(vps, "inspect", external_inspection(binding));
    }
    runtime.push_err(vps, "gateway-pool-repair", core::RuntimeError::transport);

    const auto summary = run_cycle(store, runtime, FakeClock{now});
    REQUIRE(summary);
    CHECK(summary->shares_applied == 1);
    CHECK(summary->pool_failures == 1);
    CHECK_FALSE(std::ranges::any_of(summary->events, [](const CycleEvent& event) {
        return event.action == "shared-access" && event.result == "deferred";
    }));
    CHECK(std::ranges::any_of(summary->events, [](const CycleEvent& event) {
        return event.action == "shared-access" && event.host == "vps" && event.result == "applied";
    }));
    CHECK(std::ranges::any_of(summary->events, [](const CycleEvent& event) {
        return event.action == "shared-access-pool" && event.result == "deferred" &&
               event.fields.at("reason") == "helper_unavailable";
    }));
    const auto saved = store.snapshot();
    REQUIRE(saved.access_owners);
    CHECK(saved.access_owners->contains("vps:primary"));
    REQUIRE(saved.sharing_receipts);
    const auto& receipt = saved.sharing_receipts->at("vps:primary");
    CHECK(receipt.share_outcome == "applied");
    CHECK(receipt.pool_outcome == "deferred");
    CHECK(receipt.pool_reason == "helper_unavailable");
    const auto imports = runtime.helper_calls("import");
    REQUIRE(imports.size() == 1);
    CHECK(imports.front().target == vps);
    CHECK(imports.front().stdin_op == "import");
    const auto adopts = runtime.helper_calls("adopt");
    REQUIRE(adopts.size() == 1);
    CHECK(adopts.front().stdin_op == "adopt");
}

TEST_CASE("validation_cache_reuses_one_generation_without_a_second_helper_probe") {
    FakeClock clock{now};
    auto initial = state::fresh_state(now);
    initial.hosts.mac.next_due_ms = now + 10'000'000;
    FakeState store{initial};
    FakeRuntime runtime;
    constexpr std::string_view account = "1111111111111111";
    const std::string sha(64, 'e');
    const std::string user(16, 'f');
    const std::string leaf(64, '1');
    for (int i = 0; i < 2; ++i) {
        runtime.push(vps, "cycle", cycle_run(
            "ok", "connected", {profile("primary", true, "chatgpt", sha, account, user, leaf,
                                         now + 60'000, now)}, {}, gateway("ok")));
    }
    REQUIRE(run_cycle(store, runtime, clock));
    clock.set(now + 300'000);
    REQUIRE(run_cycle(store, runtime, clock));
    CHECK(runtime.helper_calls("validate").size() == 1);
}

TEST_CASE("m04_validation_uses_the_selected_donor_profile_and_generation_cache") {
    constexpr std::int64_t start = 1'900'000'000'000;
    auto initial = state::fresh_state(start);
    initial.hosts.mac.next_due_ms = start + 10'000'000;
    FakeState store{initial};
    FakeClock clock{start};
    FakeRuntime runtime;
    const std::string same(64, 'e');
    const std::string unrelated(64, 'f');
    const std::string same_leaf(64, '3');
    const std::string unrelated_leaf(64, '6');
    for (int i = 0; i < 2; ++i) {
        runtime.push(vps, "cycle", cycle_run(
            "ok", "connected", {profile("primary", true, "chatgpt", same, "1111111111111111",
                                         "2222222222222222", same_leaf, start + 86'400'000, start)},
            {}, gateway("ok")));
        runtime.push(pi, "inspect", envelope_run("inspect", true, JsonObject{{"profiles", JsonArray{
            profile("pavlovcik", true, "chatgpt", same, "1111111111111111", "2222222222222222",
                    same_leaf, start + 86'400'000, start),
            profile("primary", true, "chatgpt", unrelated, "4444444444444444", "5555555555555555",
                    unrelated_leaf, start + 86'400'000, start),
        }}}));
    }
    runtime.push(pi, "validate", validation_run("pavlovcik", "valid", 200, same));
    runtime.push(pi, "validate", validation_run("primary", "invalid", 401, unrelated));
    REQUIRE(run_cycle(store, runtime, clock));
    clock.set(start + 300'000);
    REQUIRE(run_cycle(store, runtime, clock));
    const auto calls = runtime.helper_calls("validate");
    REQUIRE(calls.size() == 2);
    CHECK(calls[0].target == pi);
    CHECK(calls[0].profile == ProfileId::parse("pavlovcik"));
    CHECK(calls[1].target == pi);
    CHECK(calls[1].profile == ProfileId::parse("primary"));
    REQUIRE(store.cache.contains(same));
    REQUIRE(store.cache.contains(unrelated));
    CHECK(store.cache.at(same).classification == core::ValidationClass::valid);
    CHECK(store.cache.at(unrelated).classification == core::ValidationClass::invalid);
}

TEST_CASE("a_helper_confirmed_owner_binding_replaces_the_prior_sharing_owner") {
    const auto account = sha256_hex(fixture_account_id).value().substr(0, 16);
    const auto user = sha256_hex(fixture_user_id).value().substr(0, 16);
    const std::string source_sha(64, 'a');
    const std::string prior_sha(64, 'b');
    const std::string old_leaf(64, 'c');
    const auto leaf_sha = sha256_hex(core::serialize_json(encode_external_auth(fixture_auth()))).value();
    const auto id = ProfileId::parse("primary").value();
    const AccessBinding prior{AccessOwnerHost::vps, id, prior_sha, old_leaf, account, user, {}};
    const AccessBinding confirmed{AccessOwnerHost::pi, id, source_sha, leaf_sha, account, user, {}};
    auto initial = pinned_state(now, account);
    initial.access_owners.emplace().emplace("mac:primary", prior);
    FakeState store{std::move(initial)};
    class CasRuntime final : public FakeRuntime {
    public:
        RunResult run_helper(core::ExecutionTarget target, const core::HelperRequest& request,
                             std::chrono::milliseconds deadline) override {
            if (request.invocation().verb() == core::Verb::import_profile) {
                imported_expected_sha = request.invocation().expected_sha256();
                imported_account_hash = request.invocation().account_hash();
            }
            return FakeRuntime::run_helper(target, request, deadline);
        }
        std::optional<std::string> imported_expected_sha;
        std::optional<std::string> imported_account_hash;
    } runtime;
    const Json owner = JsonObject{{"ownerHost", "pi"}, {"ownerProfile", "primary"},
                                  {"sourceSha256", std::string(64, 'd')}, {"leafSha256", old_leaf},
                                  {"accountIdHash", account}, {"userIdHash", user}};
    runtime.push(vps, "cycle", native_cycle(prior_sha, account, user, leaf_sha));
    runtime.push(mac, "cycle", cycle_run(
        "ok", "connected", {profile("primary", true, "chatgptAuthTokens", old_leaf, account, user,
                                     old_leaf, now + 60'000, now, owner)}, {}, gateway("ok")));
    runtime.push(pi, "inspect", envelope_run("inspect", true, JsonObject{{"profiles", JsonArray{
        profile("primary", true, "chatgpt", source_sha, account, user, leaf_sha, now + 60'000, now),
    }}}));
    const auto donors = std::vector<std::pair<std::string, core::ExecutionTarget>>{
        {source_sha, pi}, {prior_sha, vps}, {old_leaf, mac},
    };
    for (const auto& [sha, target] : donors) {
        runtime.push(target, "validate", validation_run("primary", "valid", 200, sha));
    }
    runtime.push(pi, "export", export_run(confirmed));
    for (int i = 0; i < 2; ++i) {
        runtime.push(mac, "inspect", external_inspection(confirmed));
    }

    const auto summary = run_cycle(store, runtime, FakeClock{now});
    REQUIRE(summary);
    CHECK(summary->shares_applied == 1);
    const auto exports = runtime.helper_calls("export");
    REQUIRE(exports.size() == 1);
    CHECK(exports.front().target == pi);
    CHECK(runtime.helper_calls("import").size() == 1);
    CHECK(runtime.imported_expected_sha == old_leaf);
    CHECK(runtime.imported_account_hash == account);
    CHECK(runtime.helper_calls("adopt").size() == 1);
    const auto saved = store.snapshot();
    REQUIRE(saved.access_owners);
    CHECK(saved.access_owners->at("mac:primary") == confirmed);
    REQUIRE(saved.sharing_receipts);
    CHECK(saved.sharing_receipts->at("mac:primary").owner == "pi:primary");
}

}  // namespace watchdog::controller::test

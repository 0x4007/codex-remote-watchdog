#include "fixtures.hpp"
#include "sharing_selection.hpp"
#include "watchdog/controller/sharing.hpp"

#include <array>
#include <doctest.h>

namespace watchdog::controller::test {
namespace {

using core::ExecutionTarget;
using core::ProfileId;
using core::ValidationClass;

constexpr std::int64_t now = 1'900'000'000'000;
constexpr auto fresh_window = core::REFRESH_ATTEMPT_INTERVAL_MS;

ProfileSummary summary() {
    return {ProfileId::parse("primary").value(), true, {}, {}, std::string(64, 'a'),
            std::string(16, 'b'), true, now + 60'000, now, ProfileAuthMode::chatgpt,
            std::string(16, 'c'), std::string(64, 'd'), {}, false};
}

Observation observation(ExecutionTarget target, ProfileSummary profile_summary,
                        ValidationClass classification) {
    auto result = failed_observation(target, core::ProbeStatus::ok);
    result.validations.emplace(profile_summary.profile, ValidationVerdict{classification, 200, {}});
    result.profiles.push_back(std::move(profile_summary));
    result.credential_policy = "host-local";
    result.access_sharing = ACCESS_SHARING;
    return result;
}

state::AccessBinding owner() {
    return {state::AccessOwnerHost::vps, ProfileId::parse("primary").value(), std::string(64, 'a'),
            std::string(64, 'd'), std::string(16, 'b'), std::string(16, 'c'), {}};
}

CredentialFailure failed_refresh(ExecutionTarget target) {
    return {target, ProfileId::parse("primary").value(), std::string(16, 'b'),
            "proactive refresh failed: refresh refused with 401", std::nullopt};
}

}  // namespace

TEST_CASE("m04_usable_established_owner_survives_a_fresher_alternate") {
    auto established = summary();
    established.last_refresh_ms = now - 2 * fresh_window;
    const Observations observations{
        {vps, observation(vps, established, ValidationClass::valid)},
        {pi, observation(pi, summary(), ValidationClass::valid)},
    };
    const auto binding = owner();
    const auto selected = select_share_owner(state::fresh_state(now), observations, mac,
                                             summary(), &binding, now);
    REQUIRE(selected);
    CHECK(selected->target == vps);
}

TEST_CASE("m04_refused_refresh_on_the_owner_hands_over_to_a_fresher_same_account_host") {
    auto older = summary();
    older.last_refresh_ms = now - 6 * fresh_window;
    const Observations observations{
        {vps, observation(vps, older, ValidationClass::valid)},
        {pi, observation(pi, summary(), ValidationClass::valid)},
    };
    const auto binding = owner();
    const std::array failures{failed_refresh(vps)};
    const auto selected = select_share_owner(state::fresh_state(now), observations, mac,
                                             summary(), &binding, now, failures);
    REQUIRE(selected);
    CHECK(selected->target == pi);
}

TEST_CASE("m04_unknown_owner_does_not_rebind_without_a_proven_failure") {
    const auto watchdog = state::fresh_state(now);
    const auto binding = owner();
    Observations observations{
        {vps, observation(vps, summary(), ValidationClass::unknown)},
        {pi, observation(pi, summary(), ValidationClass::valid)},
    };
    CHECK_FALSE(select_share_owner(watchdog, observations, mac, summary(), &binding, now));

    observations.erase(vps);
    CHECK_FALSE(select_share_owner(watchdog, observations, mac, summary(), &binding, now));

    observations.emplace(vps, observation(vps, summary(), ValidationClass::invalid));
    const auto selected = select_share_owner(watchdog, observations, mac, summary(), &binding, now);
    REQUIRE(selected);
    CHECK(selected->target == pi);
}

TEST_CASE("m04_different_account_never_receives_the_owner_credential") {
    auto other = summary();
    other.account_id_hash = std::string(16, 'e');
    const Observations observations{
        {vps, observation(vps, summary(), ValidationClass::valid)},
        {pi, observation(pi, other, ValidationClass::valid)},
    };
    const auto binding = owner();
    const std::array failures{failed_refresh(vps)};
    CHECK_FALSE(select_share_owner(state::fresh_state(now), observations, mac, summary(),
                                   &binding, now, failures));

    auto missing = summary();
    missing.exists = false;
    missing.account_id_hash.reset();
    missing.user_id_hash.reset();
    const auto pinned = pinned_state(now, binding.account_id_hash);
    CHECK_FALSE(select_share_owner(pinned, observations, mac, missing, &binding, now, failures));
}

TEST_CASE("m04_failed_attempt_evidence_survives_the_refresh_cooldown") {
    auto older = summary();
    older.last_refresh_ms = now - 6 * fresh_window;
    auto watchdog = state::fresh_state(now);
    watchdog.refresh_attempts.emplace("vps:primary", now - 60'000);
    const Observations observations{
        {vps, observation(vps, older, ValidationClass::valid)},
        {pi, observation(pi, summary(), ValidationClass::valid)},
    };
    const auto binding = owner();
    const auto selected = select_share_owner(watchdog, observations, mac, summary(), &binding, now);
    REQUIRE(selected);
    CHECK(selected->target == pi);
}

TEST_CASE("owner rebinding requires evidence on the established target and profile") {
    auto old = summary();
    auto classification = ValidationClass::valid;
    bool has_profile = true;
    bool can_rebind = true;
    std::vector<CredentialFailure> failures;

    SUBCASE("an observed owner has no summary for the profile") { has_profile = false; }
    SUBCASE("the native credential is missing") {
        old.exists = false;
        old.sha256.reset();
    }
    SUBCASE("the established owner has converted to access-only credentials") {
        old.auth_mode = ProfileAuthMode::chatgpt_auth_tokens;
    }
    SUBCASE("the native credential has no refresh token") { old.has_refresh_token = false; }
    SUBCASE("access expires at the observed time") { old.access_expires_ms = now; }
    SUBCASE("access expiry is unknown") {
        old.access_expires_ms.reset();
        can_rebind = false;
    }
    SUBCASE("the refresh failed on another profile") {
        failures.push_back(failed_refresh(vps));
        failures.back().profile = ProfileId::parse("pavlovcik").value();
        classification = ValidationClass::unknown;
        can_rebind = false;
    }
    SUBCASE("the refresh failed on another target") {
        failures.push_back(failed_refresh(mac));
        classification = ValidationClass::unknown;
        can_rebind = false;
    }

    auto established = observation(vps, old, classification);
    if (!has_profile) {
        established.profiles.clear();
    }
    const Observations observations{
        {vps, std::move(established)},
        {pi, observation(pi, summary(), ValidationClass::valid)},
    };
    const auto binding = owner();
    const auto selected = select_share_owner(state::fresh_state(now), observations, mac,
                                             summary(), &binding, now, failures);
    if (can_rebind) {
        REQUIRE(selected);
        CHECK(selected->target == pi);
    } else {
        CHECK_FALSE(selected);
    }
}

TEST_CASE("persisted refresh failure evidence uses the exact age and advance thresholds") {
    constexpr auto two_attempt_intervals = 2 * core::REFRESH_ATTEMPT_INTERVAL_MS;
    constexpr auto oldest = now - two_attempt_intervals;
    struct TestCase {
        std::optional<std::int64_t> last_refresh;
        std::optional<std::int64_t> attempt;
        ExecutionTarget expected;
    };
    const std::array cases{
        TestCase{oldest, oldest + 60'001, pi},
        TestCase{oldest, oldest + 60'000, vps},
        TestCase{oldest + 1, oldest + 60'002, vps},
        TestCase{std::nullopt, now - 60'000, pi},
        TestCase{std::nullopt, std::nullopt, vps},
    };
    const auto binding = owner();
    for (const auto& [last_refresh, attempt, expected] : cases) {
        CAPTURE(last_refresh.has_value());
        CAPTURE(last_refresh.value_or(0));
        CAPTURE(attempt.value_or(0));
        auto old = summary();
        old.last_refresh_ms = last_refresh;
        auto watchdog = state::fresh_state(now);
        if (attempt) {
            watchdog.refresh_attempts.emplace("vps:primary", *attempt);
        }
        const Observations observations{
            {vps, observation(vps, old, ValidationClass::valid)},
            {pi, observation(pi, summary(), ValidationClass::valid)},
        };
        const auto selected = select_share_owner(watchdog, observations, mac, summary(),
                                                 &binding, now);
        REQUIRE(selected);
        CHECK(selected->target == expected);
    }
}

TEST_CASE("m04_unbound_consumer_retains_fresh_same_account_selection") {
    auto old = summary();
    old.last_refresh_ms = now - fresh_window;
    const Observations observations{
        {vps, observation(vps, old, ValidationClass::valid)},
        {pi, observation(pi, summary(), ValidationClass::valid)},
    };
    const auto selected = select_share_owner(state::fresh_state(now), observations, mac,
                                             summary(), nullptr, now);
    REQUIRE(selected);
    CHECK(selected->target == pi);
}

}  // namespace watchdog::controller::test

#include "fixtures.hpp"
#include "sharing_selection.hpp"
#include "watchdog/controller/sharing.hpp"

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

TEST_CASE("m04_unusable_established_owner_never_rebinds_to_an_alternate") {
    const auto binding = owner();
    for (const auto classification : {ValidationClass::invalid, ValidationClass::unknown}) {
        const Observations observations{
            {vps, observation(vps, summary(), classification)},
            {pi, observation(pi, summary(), ValidationClass::valid)},
        };
        CHECK_FALSE(select_share_owner(state::fresh_state(now), observations, mac, summary(),
                                       &binding, now));
    }
    const Observations observations{{pi, observation(pi, summary(), ValidationClass::valid)}};
    CHECK_FALSE(select_share_owner(state::fresh_state(now), observations, mac, summary(), &binding,
                                   now));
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

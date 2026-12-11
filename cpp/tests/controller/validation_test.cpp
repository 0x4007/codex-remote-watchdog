#include "fixtures.hpp"
#include "validation.hpp"
#include "watchdog/controller/sharing.hpp"

#include <array>
#include <doctest.h>

namespace watchdog::controller::test {
namespace {

using core::Json;
using core::JsonObject;
using core::ProfileId;
using core::ValidationClass;

constexpr std::int64_t now = 1'900'000'000'000;

class CacheState final : public FakeState {
public:
    CacheState() : FakeState(state::fresh_state(now)) {}

    core::Result<void, state::StateError> save_validation_cache(
        const state::ValidationCache& cache_value) const override {
        writes.push_back(cache_value);
        return FakeState::save_validation_cache(cache_value);
    }

    mutable std::vector<state::ValidationCache> writes;
};

Observation observation(core::ExecutionTarget target, std::string_view profile_name,
                        std::string_view sha) {
    const auto id = ProfileId::parse(profile_name).value();
    auto result = failed_observation(target, core::ProbeStatus::ok);
    result.profiles = {{id, true, {}, {}, std::string{sha}, {}, true, {}, {},
                        ProfileAuthMode::chatgpt, {}, {}, {}, false}};
    result.credential_policy = "host-local";
    return result;
}

core::HelperRun validation_run(Json result) {
    return envelope_run("validate", true, JsonObject{{"result", std::move(result)}});
}

void check_exact_donor(const FakeRuntime& runtime, std::string_view profile_name) {
    const auto calls = runtime.helper_calls("validate");
    REQUIRE(calls.size() == 1);
    CHECK(calls.front().target == pi);
    CHECK(calls.front().profile == ProfileId::parse(profile_name));
    CHECK(calls.front().deadline == std::chrono::milliseconds{core::VALIDATE_DEADLINE_MS});
    CHECK(runtime.calls.size() == 1);
    CHECK(runtime.network_labels.empty());
}

}  // namespace

TEST_CASE("m04_preferred_donor_retains_its_own_profile") {
    const auto primary = ProfileId::parse("primary").value();
    const auto pavlovcik = ProfileId::parse("pavlovcik").value();
    for (const auto& id : {pavlovcik, primary}) {
        const std::array donors{ValidationDonor{vps, primary}, ValidationDonor{pi, id}};
        const std::array reversed{donors[1], donors[0]};
        CHECK(validation_donor(donors) == donors[1]);
        CHECK(validation_donor(reversed) == donors[1]);
    }
    CHECK_FALSE(validation_donor({}));
    const std::array mac_donors{ValidationDonor{mac, primary}};
    CHECK(validation_donor(mac_donors) == mac_donors[0]);
}

TEST_CASE("round1_rotated_generation_never_poisoned_old_generation_cache") {
    const std::string old_sha(64, 'a');
    const std::string new_sha(64, 'b');
    for (const auto* classification : {"valid", "invalid"}) {
        CacheState store;
        FakeRuntime runtime;
        runtime.push(pi, "validate", validation_run(JsonObject{
            {"profile", "pavlovcik"}, {"class", classification},
            {"httpStatus", std::string_view{classification} == "valid" ? 200 : 401},
            {"validatedSha256", new_sha},
        }));
        Observations observations{
            {pi, observation(pi, "pavlovcik", old_sha)},
            {vps, observation(vps, "primary", old_sha)},
        };
        state::ValidationCache cache;
        CycleLog log;
        fill_validations(store, runtime, FakeClock{now}, cache, observations, log);
        CHECK(cache.empty());
        CHECK(store.writes.empty());
        for (const auto& [target, entry] : observations) {
            REQUIRE(entry.validations.size() == 1);
            CHECK(entry.validations.begin()->second.classification == ValidationClass::unknown);
        }
        check_exact_donor(runtime, "pavlovcik");
    }
}

TEST_CASE("round1_missing_wrong_profile_or_unknown_digest_stays_uncached") {
    const std::string sha(64, 'a');
    const std::array<Json, 4> results{
        JsonObject{{"profile", "pavlovcik"}, {"class", "valid"}},
        JsonObject{{"profile", "primary"}, {"class", "valid"}, {"validatedSha256", sha}},
        JsonObject{{"profile", "pavlovcik"}, {"class", "unknown"}, {"validatedSha256", sha}},
        JsonObject{{"profile", "pavlovcik"}, {"class", "valid"}, {"validatedSha256", "bad"}},
    };
    for (const auto& result : results) {
        CacheState store;
        FakeRuntime runtime;
        runtime.push(pi, "validate", validation_run(result));
        state::ValidationCache cache;
        Observations observations{{pi, observation(pi, "pavlovcik", sha)}};
        CycleLog log;
        fill_validations(store, runtime, FakeClock{now}, cache, observations, log);
        CHECK(cache.empty());
        CHECK(store.writes.empty());
        const auto id = ProfileId::parse("pavlovcik").value();
        const auto* verdict = observations.at(pi).validation(id);
        REQUIRE(verdict);
        CHECK(verdict->classification == ValidationClass::unknown);
    }
}

TEST_CASE("round1_matching_generation_caches_once_for_exact_donor_profile") {
    const std::string sha(64, 'a');
    for (const auto classification : {ValidationClass::valid, ValidationClass::invalid}) {
        CacheState store;
        FakeRuntime runtime;
        runtime.push(pi, "validate", validation_run(JsonObject{
            {"profile", "pavlovcik"}, {"class", core::as_str(classification)}, {"validatedSha256", sha},
        }));
        state::ValidationCache cache;
        Observations observations{
            {pi, observation(pi, "pavlovcik", sha)},
            {vps, observation(vps, "primary", sha)},
        };
        for (int step = 0; step < 2; ++step) {
            CycleLog log;
            fill_validations(store, runtime, FakeClock{now}, cache, observations, log);
        }
        check_exact_donor(runtime, "pavlovcik");
        REQUIRE(cache.contains(sha));
        CHECK(cache.at(sha).classification == classification);
        CHECK(store.writes.size() == 1);
        for (const auto& [target, entry] : observations) {
            REQUIRE(entry.validations.size() == 1);
            CHECK(entry.validations.begin()->second.classification == classification);
        }
    }
}

}  // namespace watchdog::controller::test

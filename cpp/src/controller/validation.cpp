#include "validation.hpp"

#include "watchdog/controller/ports.hpp"
#include "watchdog/controller/sharing.hpp"

#include <algorithm>
#include <chrono>
#include <utility>

namespace watchdog::controller {
namespace {

using core::ValidationClass;
using core::Verb;

bool cache_is_fresh(const state::ValidationCacheEntry& entry, std::string_view sha,
                    std::int64_t now) {
    return entry.sha256 == sha && entry.classification != ValidationClass::unknown &&
           elapsed_ms(now, entry.checked_ms) < core::VALIDATION_FRESHNESS_MS;
}

}  // namespace

std::optional<ValidationDonor> validation_donor(std::span<const ValidationDonor> donors) {
    if (donors.empty()) {
        return std::nullopt;
    }
    const auto local = std::ranges::find(donors, core::ExecutionTarget::local_pi(),
                                         &ValidationDonor::first);
    return local != donors.end() ? *local : donors.front();
}

std::optional<ProfileSummary> inspect_profile(core::RuntimePort& runtime,
                                              core::ExecutionTarget target,
                                              const core::ProfileId& profile) {
    auto run = invoke(runtime, target, core::HelperInvocation::make(Verb::inspect),
                      std::chrono::milliseconds{core::SSH_DEADLINE_MS});
    if (!run || !response_ok(*run, Verb::inspect)) {
        return std::nullopt;
    }
    auto profiles = inspect_profiles(*run);
    const auto selected = std::ranges::find(profiles, profile, &ProfileSummary::profile);
    return selected != profiles.end() ? std::optional{std::move(*selected)} : std::nullopt;
}

ValidationVerdict validate_profile(core::RuntimePort& runtime, core::ExecutionTarget target,
                                   const core::ProfileId& profile,
                                   std::optional<std::string_view> expected_sha256) {
    const auto run = invoke(runtime, target, core::HelperInvocation::make(Verb::validate, profile),
                            std::chrono::milliseconds{core::VALIDATE_DEADLINE_MS});
    if (run && run->process.timed_out) {
        return ValidationVerdict::unknown("validation timed out");
    }
    if (!run || !response_ok(*run, Verb::validate)) {
        return ValidationVerdict::unknown("validation unreadable");
    }
    const auto envelope = envelope_of(*run);
    if (!envelope) {
        return ValidationVerdict::unknown("validation unreadable");
    }
    if (expected_sha256) {
        const auto* result = core::find(envelope->fields, "result");
        const auto* reported_profile = result ? result->get("profile") : nullptr;
        const auto* reported_sha = result ? result->get("validatedSha256") : nullptr;
        if (!reported_profile || !reported_profile->as_string() ||
            *reported_profile->as_string() != profile.value() || !reported_sha ||
            !reported_sha->as_string() || *reported_sha->as_string() != *expected_sha256) {
            return ValidationVerdict::unknown("validation generation unverified");
        }
    }
    return parse_validation_result(*envelope);
}

void fill_validations(const state::StateStorePort& store, core::RuntimePort& runtime,
                      const core::Clock& clock, state::ValidationCache& cache,
                      Observations& observations, CycleLog& log) {
    const auto now = clock.wall_ms();
    std::map<std::string, std::vector<ValidationDonor>> generations;
    for (auto& [target, observation] : observations) {
        for (const auto& summary : observation.profiles) {
            if (!summary.exists) {
                observation.validations.insert_or_assign(
                    summary.profile, ValidationVerdict::invalid("credential file missing"));
            } else if (summary.sha256) {
                generations[*summary.sha256].emplace_back(target, summary.profile);
            }
        }
    }
    for (const auto& [sha, donors] : generations) {
        const auto [donor, profile] = *validation_donor(donors);
        const auto cached = cache.find(sha);
        auto event = CycleEvent{"validate"}.field("store", std::string_view{sha}.substr(0, 8))
                                             .field("profile", profile.value());
        ValidationVerdict verdict;
        if (cached != cache.end() && cache_is_fresh(cached->second, sha, now)) {
            const auto& entry = cached->second;
            verdict = {entry.classification, entry.http_status, entry.detail};
            log.push(event.with_result("cached").field("class", core::as_str(entry.classification)));
        } else {
            verdict = validate_profile(runtime, donor, profile, sha);
            std::string_view cache_write = "not-stored";
            if (verdict.classification != ValidationClass::unknown) {
                cache.insert_or_assign(sha, state::ValidationCacheEntry{
                    sha, verdict.classification, verdict.http_status, verdict.detail, now});
                cache_write = store.save_validation_cache(cache) ? "ok" : "failed";
            }
            log.push(event.with_result("asked")
                          .field("via", core::as_str(donor))
                          .field("class", core::as_str(verdict.classification))
                          .field("cache", cache_write));
        }
        for (auto& [target, observation] : observations) {
            for (const auto& summary : observation.profiles) {
                if (summary.exists && summary.sha256 == sha) {
                    observation.validations.insert_or_assign(summary.profile, verdict);
                }
            }
        }
    }
}

}  // namespace watchdog::controller

#include "watchdog/controller/sharing.hpp"

#include "validation.hpp"
#include "watchdog/controller/ports.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <utility>

namespace watchdog::controller {
namespace {

using core::ExecutionTarget;
using core::HostId;
using core::ProfileId;
using core::ValidationClass;
using core::Verb;

constexpr std::array targets{ExecutionTarget::remote(HostId::vps),
                            ExecutionTarget::remote(HostId::mac), ExecutionTarget::local_pi()};
constexpr std::string_view dormant_detail =
    "dormant owner refresh deferred: generation-bound shutdown unavailable";

struct Pick {
    ExecutionTarget target;
    ProfileId profile;
    std::optional<std::string> account_id_hash;
    std::int64_t last;
    bool expired_access;
    std::optional<std::string> before_sha;
};

std::string attempt_key(ExecutionTarget target, const ProfileId& profile) {
    return std::string{core::as_str(target)} + ':' + profile.value();
}

std::optional<Pick> select_owner(const Observations& observations,
                                const state::WatchdogState& state, std::int64_t now) {
    std::optional<Pick> pick;
    for (const auto target : targets) {
        const auto found = observations.find(target);
        if (found == observations.end() || found->second.credential_policy != "host-local") {
            continue;
        }
        const auto& observation = found->second;
        if (target != ExecutionTarget::local_pi() &&
            (!observation.verbs ||
             std::ranges::find(*observation.verbs, "refresh-profile") == observation.verbs->end())) {
            continue;
        }
        for (const auto& summary : observation.profiles) {
            if (summary.auth_mode == ProfileAuthMode::chatgpt_auth_tokens ||
                !summary.has_refresh_token || observation.silent_profile(summary.profile) ||
                !summary.exists) {
                continue;
            }
            const auto* validation = observation.validation(summary.profile);
            const bool expired_access = validation &&
                validation->classification == ValidationClass::invalid &&
                validation->http_status == 401 && summary.access_expires_ms &&
                *summary.access_expires_ms > 0 && *summary.access_expires_ms <= now &&
                summary.account_id_hash && !summary.account_id_hash->empty() &&
                summary.sha256 && !summary.sha256->empty();
            if (!validation || (validation->classification != ValidationClass::valid &&
                                !expired_access)) {
                continue;
            }
            const auto pinned = state.pins.find(summary.profile.value());
            if (pinned != state.pins.end() && summary.account_id_hash != pinned->second) {
                continue;
            }
            const auto attempted = state.refresh_attempts.find(attempt_key(target, summary.profile));
            const auto last = attempted == state.refresh_attempts.end() ? 0 : attempted->second;
            const bool due = last == 0 || elapsed_ms(now, last) >= core::REFRESH_ATTEMPT_INTERVAL_MS;
            if (due && (!pick || last < pick->last)) {
                pick = Pick{target, summary.profile, summary.account_id_hash, last, expired_access,
                            summary.sha256};
            }
        }
    }
    return pick;
}

bool update_refreshed_observation(core::RuntimePort& runtime, Observation& observation,
                                  const Pick& pick) {
    const auto next = inspect_profile(runtime, pick.target, pick.profile);
    if (!next || !next->exists || !next->has_refresh_token || next->sha256 == pick.before_sha ||
        next->account_id_hash != pick.account_id_hash) {
        return false;
    }
    auto verdict = validate_profile(runtime, pick.target, pick.profile);
    auto current = inspect_profile(runtime, pick.target, pick.profile);
    if (verdict.classification != ValidationClass::valid || !current ||
        current->sha256 != next->sha256 || current->account_id_hash != pick.account_id_hash) {
        return false;
    }
    const auto existing = std::ranges::find(observation.profiles, pick.profile,
                                            &ProfileSummary::profile);
    if (existing != observation.profiles.end()) {
        *existing = std::move(*current);
    }
    observation.validations.insert_or_assign(pick.profile, std::move(verdict));
    return true;
}

bool has_same_account_fallback(const Observations& observations, const Pick& pick, std::int64_t now) {
    for (const auto& [target, observation] : observations) {
        if (target == pick.target) {
            continue;
        }
        const auto* validation = observation.validation(pick.profile);
        if (!validation || validation->classification != ValidationClass::valid) {
            continue;
        }
        const auto usable = [&](const ProfileSummary& summary) {
            return summary.profile == pick.profile && summary.account_id_hash == pick.account_id_hash &&
                   summary.has_refresh_token && summary.access_expires_ms &&
                   *summary.access_expires_ms > now;
        };
        if (std::ranges::any_of(observation.profiles, usable)) {
            return true;
        }
    }
    return false;
}

}  // namespace

core::Result<std::vector<CredentialFailure>, ControllerError> attempt_proactive_refresh(
    const state::StateStorePort& store, Observations& observations, state::WatchdogState& state,
    core::RuntimePort& runtime, const core::Clock& clock, CycleLog& log) {
    const auto now = clock.wall_ms();
    const auto pick = select_owner(observations, state, now);
    if (!pick) {
        return std::vector<CredentialFailure>{};
    }
    state.refresh_attempts.insert_or_assign(attempt_key(pick->target, pick->profile), now);
    // The attempt window must survive cancellation or a failed final save.
    if (!store.save(state)) {
        return ControllerError::persistence;
    }

    const auto run = invoke(runtime, pick->target,
                            core::HelperInvocation::make(Verb::refresh_profile, pick->profile),
                            std::chrono::milliseconds{core::SSH_DEADLINE_MS});
    const bool timed_out = run && run->process.timed_out;
    const auto facts = run ? parse_refresh_facts(*run) : RefreshFacts{};
    const auto event = [&] {
        return CycleEvent{"refresh-profile"}.with_host(core::as_str(pick->target))
                                            .field("profile", pick->profile.value());
    };
    log.push(event().with_result(facts.result.value_or("unknown"))
                    .field("mode", facts.mode.value_or("unknown"))
                    .with_detail(timed_out ? "helper timed out" : facts.detail.value_or("")));

    auto& observation = observations.at(pick->target);
    auto failure_detail = facts.detail;
    if (run && response_ok(*run, Verb::refresh_profile) &&
        (facts.result == "rotated" || facts.result == "fresh")) {
        const bool advanced = update_refreshed_observation(runtime, observation, *pick);
        if (advanced || !pick->expired_access) {
            return std::vector<CredentialFailure>{};
        }
        failure_detail = "refreshed local generation or access validity was not proven";
    }

    const auto* validation = observation.validation(pick->profile);
    const bool access_valid = validation && validation->classification == ValidationClass::valid;
    if (timed_out && !facts.result && access_valid &&
        has_same_account_fallback(observations, *pick, now)) {
        log.push(event().with_result("unknown").field("fallback", "valid")
                        .with_detail("refresh timed out; a valid same-account owner remains"));
        return std::vector<CredentialFailure>{};
    }

    const bool deferred = facts.result == "deferred";
    const auto kind = (deferred || !facts.result) && access_valid
        ? std::optional{CredentialFailureKind::refresh_unverified} : std::nullopt;
    if (deferred && run && process_success(*run) && kind && failure_detail == dormant_detail) {
        log.push(event().with_result("deferred")
                        .field("outcome", "refresh_unverified_not_actionable")
                        .with_detail(dormant_detail));
        return std::vector<CredentialFailure>{};
    }
    return std::vector<CredentialFailure>{{
        pick->target, pick->profile, pick->account_id_hash,
        std::string{deferred ? "proactive refresh deferred: " : "proactive refresh failed: "} +
            (timed_out ? "the refresh attempt timed out" :
                         failure_detail.value_or("no new credential generation was stored")),
        kind,
    }};
}

}  // namespace watchdog::controller

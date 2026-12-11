#include "watchdog/controller/sharing.hpp"

#include "sharing_selection.hpp"
#include "sharing_wire.hpp"
#include "validation.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <utility>

namespace watchdog::controller {
namespace {

using core::ExecutionTarget;
using core::HelperInvocation;
using core::HostId;
using core::ProfileId;
using core::ValidationClass;
using core::Verb;
using state::AccessBinding;
using state::AccessOwnerHost;
using namespace std::chrono_literals;

constexpr auto ssh_deadline = std::chrono::milliseconds{core::SSH_DEADLINE_MS};
constexpr auto vps = ExecutionTarget::remote(HostId::vps);
constexpr auto mac = ExecutionTarget::remote(HostId::mac);
constexpr auto pi = ExecutionTarget::local_pi();
constexpr auto donors = std::array{vps, pi, mac};
constexpr auto destinations = std::array{vps, mac, pi};
constexpr auto fresh_window_ms = 24 * 60 * 60'000;

std::string profile_key(ExecutionTarget target, const ProfileId& profile) {
    return std::string{core::as_str(target)} + ':' + profile.value();
}

AccessOwnerHost owner_host(ExecutionTarget target) {
    return target == pi ? AccessOwnerHost::pi :
        target.remote_host() == HostId::vps ? AccessOwnerHost::vps : AccessOwnerHost::mac;
}

std::optional<ExecutionTarget> owner_target(AccessOwnerHost owner) {
    switch (owner) {
        case AccessOwnerHost::vps: return vps;
        case AccessOwnerHost::mac: return mac;
        case AccessOwnerHost::pi: return pi;
    }
    return std::nullopt;
}

void remember_owners(state::WatchdogState& state, const Observations& observations) {
    for (const auto& [target, observation] : observations) {
        for (const auto& profile : observation.profiles) {
            if (profile.access_owner) {
                if (!state.access_owners) {
                    state.access_owners.emplace();
                }
                state.access_owners->insert_or_assign(profile_key(target, profile.profile),
                                                     *profile.access_owner);
            }
        }
    }
}

std::optional<AccessBinding> native_binding(ExecutionTarget target, const ProfileSummary& summary) {
    if (!summary.sha256 || !summary.account_id_hash || !summary.user_id_hash) {
        return std::nullopt;
    }
    return AccessBinding{
        owner_host(target), summary.profile, *summary.sha256,
        summary.leaf_sha256.value_or(*summary.sha256), *summary.account_id_hash,
        *summary.user_id_hash, {},
    };
}

std::optional<AccessBinding> established_owner(const state::WatchdogState& state,
                                               const std::string& key,
                                               const ProfileSummary& destination) {
    if (destination.access_owner) {
        return destination.access_owner;
    }
    if (!state.access_owners) {
        return std::nullopt;
    }
    const auto binding = state.access_owners->find(key);
    return binding != state.access_owners->end() ? std::optional{binding->second} : std::nullopt;
}

bool refresh_failed(std::span<const CredentialFailure> refresh_failures,
                    ExecutionTarget target, const ProfileId& profile) {
    return std::ranges::any_of(refresh_failures, [&](const auto& failure) {
        return failure.target == target && failure.profile == profile;
    });
}

bool refresh_attempt_did_not_advance(const state::WatchdogState& state, ExecutionTarget target,
                                     const ProfileSummary& summary, std::int64_t now) {
    const auto attempted = state.refresh_attempts.find(profile_key(target, summary.profile));
    if (attempted == state.refresh_attempts.end()) {
        return false;
    }
    const auto last = summary.last_refresh_ms;
    return !last || (elapsed_ms(now, *last) >= 2 * core::REFRESH_ATTEMPT_INTERVAL_MS &&
                     elapsed_ms(attempted->second, *last) > 60'000);
}

bool owner_needs_rebinding(const state::WatchdogState& state, const Observations& observations,
                           std::span<const CredentialFailure> refresh_failures,
                           ExecutionTarget owner, const ProfileId& profile, std::int64_t now) {
    if (refresh_failed(refresh_failures, owner, profile)) {
        return true;
    }
    const auto found = observations.find(owner);
    if (found == observations.end()) {
        return false;
    }
    const auto* summary = found->second.profile(profile);
    const auto* verdict = found->second.validation(profile);
    return !summary || !summary->exists ||
           refresh_attempt_did_not_advance(state, owner, *summary, now) ||
           summary->auth_mode != ProfileAuthMode::chatgpt || !summary->has_refresh_token ||
           (summary->access_expires_ms && *summary->access_expires_ms <= now) ||
           (verdict && verdict->classification == ValidationClass::invalid);
}

std::optional<std::pair<ExecutionTarget, ProfileId>> owner_key(std::string_view key) {
    const auto separator = key.find(':');
    if (separator == std::string_view::npos) {
        return std::nullopt;
    }
    const auto host = key.substr(0, separator);
    const auto profile = ProfileId::parse(key.substr(separator + 1));
    if (!profile) {
        return std::nullopt;
    }
    if (host == core::as_str(pi)) {
        return std::pair{pi, *profile};
    }
    if (const auto remote = core::parse_host_id(host)) {
        return std::pair{ExecutionTarget::remote(*remote), *profile};
    }
    return std::nullopt;
}

void rebind_owners(state::WatchdogState& state, const Observations& observations,
                   const AccessBinding& previous, const AccessBinding& next) {
    if (!state.access_owners) {
        return;
    }
    for (auto& [key, owner] : *state.access_owners) {
        if (owner.owner_host != previous.owner_host || owner.owner_profile != previous.owner_profile ||
            owner.account_id_hash != previous.account_id_hash || owner.user_id_hash != previous.user_id_hash) {
            continue;
        }
        const auto consumer = owner_key(key);
        if (!consumer) {
            continue;
        }
        const auto observation = observations.find(consumer->first);
        if (observation == observations.end()) {
            continue;
        }
        const auto* profile = observation->second.profile(consumer->second);
        if (profile && profile->auth_mode == ProfileAuthMode::chatgpt_auth_tokens) {
            owner = next;
        }
    }
}

struct ShareApplied {
    ProfileSummary profile;
    ValidationVerdict verdict;
};

std::optional<ShareApplied> apply_share(core::RuntimePort& runtime, ExecutionTarget destination,
                                        const ProfileId& profile, const AccessBinding& binding,
                                        const ExternalAuth& auth,
                                        const std::optional<std::string>& current_sha256,
                                        const OwnerHandover* handover) {
    if (handover || current_sha256 != binding.leaf_sha256) {
        const auto imported = invoke(runtime, destination,
                                     HelperInvocation::make_import(profile, current_sha256,
                                                                   binding.account_id_hash),
                                     ssh_deadline,
                                     access_request_bytes(binding, AccessOperation::import_access,
                                                          &auth, handover));
        if (!imported || !response_ok_true(*imported, Verb::import_profile)) {
            return std::nullopt;
        }
    }
    const auto adopted = invoke(runtime, destination, HelperInvocation::make(Verb::adopt),
                                ssh_deadline, access_request_bytes(binding, AccessOperation::adopt,
                                                                   &auth));
    if (!adopted || !response_ok_true(*adopted, Verb::adopt)) {
        return std::nullopt;
    }

    const auto next = inspect_profile(runtime, destination, profile);
    if (!next) {
        return std::nullopt;
    }
    auto verdict = validate_profile(runtime, destination, profile);
    auto current = inspect_profile(runtime, destination, profile);
    if (!current || next->sha256 != binding.leaf_sha256 || current->sha256 != binding.leaf_sha256 ||
        current->account_id_hash != binding.account_id_hash ||
        current->user_id_hash != binding.user_id_hash ||
        current->auth_mode != ProfileAuthMode::chatgpt_auth_tokens ||
        verdict.classification != ValidationClass::valid) {
        return std::nullopt;
    }
    return ShareApplied{std::move(*current), std::move(verdict)};
}

struct PoolRepair {
    bool verified;
    std::optional<PoolFacts> after;
};

core::Result<PoolRepair, std::string_view> reconcile_pool(core::RuntimePort& runtime,
                                                        ExecutionTarget target,
                                                        const AccessBinding& binding) {
    const auto run = invoke(runtime, target, HelperInvocation::make(Verb::gateway_pool_repair),
                            120s, access_request_bytes(binding, AccessOperation::gateway_pool_repair));
    if (!run) {
        return run.error() == core::RuntimeError::deadline ? std::string_view{"helper_timed_out"} :
            std::string_view{"helper_unavailable"};
    }
    if (run->process.timed_out) {
        return std::string_view{"helper_timed_out"};
    }
    if (run->process.code != 0) {
        return std::string_view{"helper_failed"};
    }
    const auto envelope = envelope_of(*run);
    if (!envelope) {
        return std::string_view{"helper_result_unverified"};
    }
    const auto* repair = core::find(envelope->fields, "repair");
    const auto* repair_ok = repair ? repair->get("ok") : nullptr;
    if (envelope->ok != true || !repair_ok || repair_ok->as_bool() != true) {
        return std::string_view{"external_only_reconciliation_refused"};
    }
    const auto* after_value = core::find(envelope->fields, "after");
    auto after = after_value ? parse_pool(*after_value) : std::nullopt;
    return PoolRepair{after && after->state == PoolState::ok, std::move(after)};
}

void update_destination(Observation& destination, ShareApplied share) {
    const auto& profile = share.profile.profile;
    destination.validations.insert_or_assign(profile, std::move(share.verdict));
    const auto existing = std::ranges::find(destination.profiles, profile, &ProfileSummary::profile);
    if (existing != destination.profiles.end()) {
        *existing = std::move(share.profile);
    } else {
        destination.profiles.push_back(std::move(share.profile));
    }
}

void record_pool_result(Observation& destination, state::SharingReceipt& receipt,
                        ShareReport& report, core::RuntimePort& runtime, const AccessBinding& binding,
                        const core::Clock& clock, CycleLog& log) {
    if (!destination.pool || destination.pool->state == PoolState::unknown) {
        return;
    }
    const auto before = as_str(destination.pool->state);
    auto pool = reconcile_pool(runtime, destination.target, binding);
    const bool verified = pool && pool->verified;
    const auto outcome = verified ? "applied" : "deferred";
    std::string_view reason;
    if (!pool) {
        reason = pool.error();
    } else if (verified) {
        reason = "external_only_reconciliation_verified";
    } else {
        reason = pool->after && pool->after->state != PoolState::ok ?
            "pool_health_unverified" : "helper_result_unverified";
    }
    if (!verified) {
        increment(report.pool_failures);
    }
    if (pool && pool->after) {
        destination.pool = std::move(pool->after);
    }
    receipt.pool_outcome = outcome;
    receipt.pool_ms = clock.wall_ms();
    receipt.pool_reason = reason;
    log.push(CycleEvent{"shared-access-pool"}.with_host(core::as_str(destination.target))
                                             .field("profile", binding.owner_profile.value())
                                             .with_result(outcome)
                                             .field("before", before)
                                             .field("after", as_str(destination.pool->state))
                                             .field("reason", reason));
}

}  // namespace

std::optional<SharingCandidate> select_share_owner(const state::WatchdogState& state,
                                                   const Observations& observations,
                                                   ExecutionTarget destination,
                                                   const ProfileSummary& consumer,
                                                   const AccessBinding* established,
                                                   std::int64_t now,
                                                   std::span<const CredentialFailure> refresh_failures) {
    const auto pinned = state.pins.find(consumer.profile.value());
    const auto* account = pinned != state.pins.end() ? &pinned->second :
        established ? &established->account_id_hash :
        consumer.account_id_hash ? &*consumer.account_id_hash : nullptr;
    if (!account) {
        return std::nullopt;
    }

    const auto owner = established ? owner_target(established->owner_host) : std::nullopt;
    const bool allow_rebind = owner &&
        owner_needs_rebinding(state, observations, refresh_failures, *owner, consumer.profile, now);
    std::optional<SharingCandidate> selected;
    bool preferred_owner = false;
    for (const auto target : donors) {
        if (target == destination) {
            continue;
        }
        const auto found = observations.find(target);
        if (found == observations.end() || found->second.access_sharing != ACCESS_SHARING) {
            continue;
        }
        const auto& observation = found->second;
        const auto* summary = observation.profile(consumer.profile);
        const auto* verdict = observation.validation(consumer.profile);
        if (!summary || !verdict || verdict->classification != ValidationClass::valid ||
            refresh_failed(refresh_failures, target, consumer.profile) ||
            refresh_attempt_did_not_advance(state, target, *summary, now) ||
            summary->auth_mode != ProfileAuthMode::chatgpt || !summary->has_refresh_token ||
            !summary->sha256 || !summary->leaf_sha256 || !summary->user_id_hash ||
            summary->account_id_hash != *account || !summary->access_expires_ms ||
            *summary->access_expires_ms <= now) {
            continue;
        }
        if (consumer.exists && (consumer.account_id_hash != summary->account_id_hash ||
                                consumer.user_id_hash != summary->user_id_hash)) {
            continue;
        }
        const bool is_established = established && owner_host(target) == established->owner_host;
        if (established && !allow_rebind &&
            (!is_established || established->owner_profile != consumer.profile ||
             summary->user_id_hash != established->user_id_hash ||
             summary->account_id_hash != established->account_id_hash)) {
            continue;
        }
        const bool prefer = is_established && summary->last_refresh_ms &&
                            elapsed_ms(now, *summary->last_refresh_ms) <= fresh_window_ms;
        if (!selected || (prefer && !preferred_owner) ||
            (prefer == preferred_owner && summary->last_refresh_ms.value_or(0) >
                                          selected->profile.last_refresh_ms.value_or(0))) {
            selected = SharingCandidate{target, *summary};
            preferred_owner = prefer;
        }
    }
    return selected;
}

ShareReport maintain_shared_access(state::WatchdogState& state, Observations& observations,
                                   std::span<const CredentialFailure> refresh_failures,
                                   core::RuntimePort& runtime, const core::Clock& clock,
                                   CycleLog& log) {
    ShareReport report;
    remember_owners(state, observations);
    const auto now = clock.wall_ms();
    const auto primary = ProfileId::parse("primary").value();
    for (const auto target : destinations) {
        const auto found = observations.find(target);
        if (found == observations.end() || found->second.access_sharing != ACCESS_SHARING) {
            continue;
        }
        auto& destination = found->second;
        const auto* profile = destination.profile(primary);
        if (!profile) {
            continue;
        }
        const auto key = profile_key(target, primary);
        // The native authentication store owns its refresh chain even if older
        // external-consumer metadata still names an owner for this destination.
        const bool native = profile->exists && profile->auth_mode == ProfileAuthMode::chatgpt;
        const auto established = native ? native_binding(target, *profile) :
                                         established_owner(state, key, *profile);
        if (native && state.access_owners) {
            state.access_owners->erase(key);
        }
        const auto selected = select_share_owner(state, observations, target, *profile,
                                                 established ? &*established : nullptr, now,
                                                 refresh_failures);
        if (!selected) {
            continue;
        }
        const auto& summary = selected->profile;
        const AccessBinding binding{owner_host(selected->target), primary, *summary.sha256,
                                    *summary.leaf_sha256, *summary.account_id_hash,
                                    *summary.user_id_hash, {}};
        std::optional<OwnerHandover> handover;
        if (established && established->owner_host != binding.owner_host && profile->sha256) {
            handover = make_owner_handover(*established, *profile->sha256);
        }
        const auto auth = export_owner(runtime, selected->target, primary, binding);
        auto applied = auth ? apply_share(runtime, target, primary, binding, *auth, profile->sha256,
                                          handover ? &*handover : nullptr) : std::nullopt;
        auto event = CycleEvent{"shared-access"}.with_host(core::as_str(target))
                                                .field("profile", primary.value());
        if (!applied) {
            log.push(event.with_result("deferred"));
            const auto* validation = destination.validation(primary);
            if (validation && validation->classification == ValidationClass::invalid) {
                report.failures.push_back(ShareFailure{
                    target, primary, binding.account_id_hash,
                    "access-only owner sharing was not verified"});
            }
            continue;
        }

        increment(report.applied);
        if (handover) {
            report.repaired.emplace_back(target, primary);
        }
        update_destination(destination, std::move(*applied));
        if (established) {
            rebind_owners(state, observations, *established, binding);
        }
        if (!state.access_owners) {
            state.access_owners.emplace();
        }
        state.access_owners->insert_or_assign(key, binding);
        state::SharingReceipt receipt{
            "applied", now, profile_key(selected->target, primary), std::nullopt,
            std::nullopt, std::nullopt, {}};
        log.push(event.field("owner", core::as_str(selected->target)).with_result("applied"));
        record_pool_result(destination, receipt, report, runtime, binding, clock, log);
        if (!state.sharing_receipts) {
            state.sharing_receipts.emplace();
        }
        state.sharing_receipts->insert_or_assign(key, std::move(receipt));
    }
    return report;
}

}  // namespace watchdog::controller

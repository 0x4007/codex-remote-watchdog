#include "watchdog/controller/maintenance.hpp"

#include "digest.hpp"
#include "maintenance_detail.hpp"

#include <algorithm>
#include <map>
#include <set>

namespace watchdog::controller {
namespace {

std::string credential_alert_key(const accounts::ProfileId& profile,
                                 std::optional<std::string_view> account_id_hash,
                                 core::ExecutionTarget target) {
    std::string key(core::as_str(target));
    key += ':';
    if (account_id_hash) {
        key.append(*account_id_hash);
    } else {
        key += "profile:" + profile.value();
    }
    return key;
}

struct FailureGroup {
    std::vector<std::string> profiles;
    std::optional<std::string> account_id_hash;
    std::string reason;
    std::optional<CredentialFailureKind> kind;
};

std::string profile_list(std::vector<std::string> profiles) {
    std::ranges::sort(profiles);
    std::string result;
    for (const auto& profile : profiles) {
        if (!result.empty()) {
            result += ',';
        }
        result += profile;
    }
    return result;
}

std::optional<state::CredentialAlertKind> alert_kind(std::optional<CredentialFailureKind> kind) {
    if (kind == CredentialFailureKind::refresh_unverified) {
        return state::CredentialAlertKind::refresh_unverified;
    }
    if (kind == CredentialFailureKind::sharing_unverified) {
        return state::CredentialAlertKind::sharing_unverified;
    }
    return std::nullopt;
}

void alert_credential_failures(
    core::RuntimePort& runtime, const core::Clock& clock, state::WatchdogState& watchdog,
    const std::vector<CredentialFailure>& failures, const std::set<std::string>& recovered,
    const state::NotificationCooldown* cooldown, CycleLog& log,
    std::uint32_t& sent, std::uint32_t& suppressed) {
    std::map<std::string, FailureGroup> groups;
    for (const auto& failure : failures) {
        auto& group = groups.try_emplace(credential_alert_key(failure.profile, failure.account_id_hash, failure.target),
            FailureGroup{{}, failure.account_id_hash, failure.reason, failure.kind}).first->second;
        if (!failure.kind) {
            group.kind.reset();
            group.reason = failure.reason;
        }
        group.profiles.push_back(std::string(core::as_str(failure.target)) + '/' + failure.profile.value());
    }

    if (cooldown) {
        state::NotificationReceipts seed;
        for (const auto& [key, timestamp] : watchdog.credential_alerts) {
            seed.emplace("credential:" + key, timestamp);
        }
        if (cooldown->seed(seed)) {
            std::erase_if(watchdog.credential_alerts, [&](const auto& receipt) {
                return recovered.contains(receipt.first) && !groups.contains(receipt.first);
            });
        } else {
            log.push(CycleEvent("notification-state").with_result("migration_failed")
                .with_detail("legacy credential receipts could not be seeded"));
        }
    }
    if (groups.empty()) {
        return;
    }

    std::optional<std::string> repair_note;
    if (watchdog.repair_agent) {
        repair_note = "Automated repairs were already attempted (last escalation outcome: " +
            watchdog.repair_agent->outcome + "); no repair verb can mint a login.";
    }
    const auto now = clock.wall_ms();
    for (const auto& [key, group] : groups) {
        auto event = CycleEvent("credential-alert").field("profiles", profile_list(group.profiles));
        const auto last = watchdog.credential_alerts.find(key);
        if (last != watchdog.credential_alerts.end() &&
            elapsed_ms(now, last->second) < state::REPAIR_ATTEMPT_COOLDOWN_MS) {
            log.push(event.with_result("cooldown"));
            continue;
        }
        if (!cooldown) {
            log.push(event.with_result("ledger-unavailable"));
            continue;
        }
        const auto request = state::build_credential_alert(group.profiles, group.account_id_hash, group.reason,
                                                          repair_note, alert_kind(group.kind));
        const auto delivery = maintenance_detail::deliver_and_count(runtime, *cooldown, request, now,
                                                                    sent, suppressed);
        if (delivery == state::NotificationResult::sent) {
            watchdog.credential_alerts.insert_or_assign(key, now);
        }
        log.push(event.with_result(maintenance_detail::delivery_text(delivery)).field("fingerprint", fingerprint(key)));
    }
}

}  // namespace

void report_host_local_credentials(
    core::RuntimePort& runtime, const core::Clock& clock, state::WatchdogState& watchdog,
    const Observations& observations, std::vector<CredentialFailure> failures,
    const state::NotificationCooldown* cooldown, CycleLog& log,
    std::uint32_t& notifications_sent, std::uint32_t& notifications_suppressed) {
    std::erase_if(failures, [&](const CredentialFailure& failure) {
        const auto found = observations.find(failure.target);
        return found != observations.end() && found->second.silent_profile(failure.profile);
    });
    std::set<std::string> recovered;
    for (const auto& [target, observation] : observations) {
        for (const auto& summary : observation.profiles) {
            if (summary.silent) {
                continue;
            }
            const auto* verdict = observation.validation(summary.profile);
            const auto classification = verdict ? verdict->classification : core::ValidationClass::unknown;
            const auto& account = summary.account_id_hash;
            const auto pinned = watchdog.pins.find(summary.profile.value());
            const bool has_pin = pinned != watchdog.pins.end();
            const bool mismatch = has_pin && account && pinned->second != *account;
            auto reason = "host-local access credential is invalid or expired; authorize this host separately";
            if (mismatch) {
                reason = "host-local credential differs from the pinned account identity";
            } else if (!summary.exists) {
                reason = "host-local credential is missing; authorize this host separately";
            }
            const bool configured = account.has_value() || has_pin;
            const bool invalid = configured &&
                (mismatch || classification == core::ValidationClass::invalid || !summary.exists);
            if (invalid && !std::ranges::any_of(failures, [&](const CredentialFailure& failure) {
                    return failure.target == target && failure.profile == summary.profile &&
                           failure.account_id_hash == account;
                })) {
                failures.push_back({target, summary.profile, account, reason, std::nullopt});
            } else if (classification == core::ValidationClass::valid) {
                recovered.insert(credential_alert_key(summary.profile, account, target));
                recovered.insert(credential_alert_key(summary.profile, std::nullopt, target));
            }
            log.push(CycleEvent(invalid ? "needs_login" : "host-local-credential").with_host(core::as_str(target))
                .field("profile", summary.profile.value())
                .field("validation", core::as_str(classification))
                .field("reason", invalid ? reason : "independent host-local generation; refresh validity is not proven by usage"));
        }
        for (const auto& lineage : observation.pool_lineage) {
            if (observation.silent_profile(lineage.profile)) {
                continue;
            }
            const auto* summary = observation.profile(lineage.profile);
            failures.push_back({
                target, lineage.profile, summary ? summary->account_id_hash : std::nullopt,
                "gateway pool slot " + std::to_string(lineage.slot) + " shares this host's " +
                    lineage.profile.value() + " refresh lineage without a native-owner binding",
                std::nullopt,
            });
        }
    }
    alert_credential_failures(runtime, clock, watchdog, failures, recovered, cooldown, log,
                              notifications_sent, notifications_suppressed);
}

std::string fingerprint(std::string_view value) {
    const auto digest = sha256_hex(value);
    return digest ? digest->substr(0, 8) : "unknown";
}

}  // namespace watchdog::controller

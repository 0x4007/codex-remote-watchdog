#include "watchdog/controller/controller.hpp"

#include "diagnostics.hpp"
#include "maintenance_detail.hpp"
#include "watchdog/controller/maintenance.hpp"
#include "watchdog/controller/sharing.hpp"

#include <algorithm>
#include <array>
#include <utility>

namespace watchdog::controller {
namespace {

using core::ExecutionTarget;
using core::HelperInvocation;
using core::HostId;
using core::ProbeStatus;
using core::Verb;
using namespace std::chrono_literals;
using namespace std::literals;

constexpr std::array required_verbs{
    Verb::cycle, Verb::inspect, Verb::probe, Verb::validate, Verb::validate_all,
    Verb::refresh_profile, Verb::recover, Verb::restart_daemon, Verb::logs, Verb::update,
    Verb::config_ensure, Verb::gateway_reload, Verb::gateway_pool, Verb::gateway_ensure, Verb::gateway_restart};

template<typename T>
const T* present(const core::PresentOption<T>& value) {
    return value && *value ? &**value : nullptr;
}

std::string_view host_catalog_label(core::CatalogStatus status) {
    // The host event historically lowercases the Rust Debug spelling.
    switch (status) {
        case core::CatalogStatus::ok: return "ok";
        case core::CatalogStatus::unknown: return "unknown";
        case core::CatalogStatus::not_applicable: return "notapplicable";
        case core::CatalogStatus::catalog_missing_model: return "catalogmissingmodel";
    }
    return "unknown";
}

void log_observation(HostId host, const Observation& observation, CycleLog& log) {
    const auto name = core::as_str(host);
    const auto& report = observation.report;
    const auto* catalog = report ? present(report->catalog) : nullptr;
    const auto* managed = report ? present(report->managed_codex_version) : nullptr;
    const auto* credential = report ? present(report->daemon_credential) : nullptr;
    const auto dead_slots = observation.pool ? maintenance_detail::join_slots(observation.pool->dead_slots) : "";
    log.push(CycleEvent("host").with_host(name).with_result(core::as_str(observation.status))
        .field("cadenceSeconds", std::to_string(core::due_ms(host) / 1000))
        .field("relay", observation.relay_status().value_or("unknown"))
        .field("activeThreads", report && report->threads ? std::to_string(report->threads->active) : "unknown")
        .field("gateway", observation.gateway ? as_str(observation.gateway->status) : "unknown")
        .field("gatewayListener", observation.gateway ? as_str(observation.gateway->listener) : "unknown")
        .field("codexVersion", report ? report->codex_version.value_or("unknown") : "unknown")
        .field("appServerVersion", report ? report->app_server_version.value_or("unknown") : "unknown")
        .field("managedCodexVersion", managed ? *managed : "unknown")
        .field("credentialStale", credential ? (credential->stale ? "true" : "false") : "unknown")
        .field("pool", observation.pool ? as_str(observation.pool->state) : "unknown")
        .field("poolDeadSlots", dead_slots.empty() ? "none" : dead_slots)
        .field("catalog", catalog ? host_catalog_label(catalog->status) : "unknown"));
    if (report) {
        const auto versions = core::codex_version_status(report->codex_version, report->app_server_version);
        if (versions.informational) {
            log.push(CycleEvent("codex-version").with_host(name).with_result("informational")
                .with_detail(*versions.informational));
        }
    }
    if (observation.verbs) {
        std::string missing;
        for (auto required : required_verbs) {
            const auto verb = core::as_str(required);
            if (std::ranges::find(*observation.verbs, verb) != observation.verbs->end()) continue;
            if (!missing.empty()) missing += ", ";
            missing += verb;
        }
        if (!missing.empty()) {
            log.push(CycleEvent("helper-capability").with_host(name).with_result("stale_helper")
                .with_detail("helper lacks " + missing + "; run the host deployment check"));
        }
    }
    if (catalog && catalog->status == core::CatalogStatus::catalog_missing_model) {
        log.push(CycleEvent("catalog-report").with_host(name).with_result("catalog_missing_model")
            .with_detail("the configured model is absent from the gateway catalog"));
    }
    if (core::is_graceful_skip(observation.status)) {
        log.push(CycleEvent("skip").with_host(name).with_result(core::as_str(observation.status)));
    }
}

void maybe_recover(core::RuntimePort& runtime, const core::Clock& clock, HostId host,
                   const Observation& observation, state::HostState& state, CycleLog& log) {
    if (observation.status != ProbeStatus::daemon_down && observation.relay_status() != "disabled") return;
    const auto now = clock.wall_ms();
    CycleEvent event("recover");
    event.with_host(core::as_str(host));
    if (state.last_recovery_ms && elapsed_ms(now, *state.last_recovery_ms) < core::RECOVERY_COOLDOWN_MS) {
        log.push(event.with_result("cooldown"));
        return;
    }
    if (observation.credential_policy != "host-local") {
        log.push(event.with_result("deferred").with_detail("host-local credential policy is not proven"));
        return;
    }
    const auto run = invoke(runtime, ExecutionTarget::remote(host), HelperInvocation::make(Verb::recover), 40s);
    const bool ok = run && response_ok_true(*run, Verb::recover);
    if (ok) state.last_recovery_ms = now;
    log.push(event.with_result(ok ? "ok" : "declined").with_detail(ok ? "" : "recovery helper refused or timed out"));
}

void reload_gateway(const state::StateStorePort& store, core::RuntimePort& runtime, const core::Clock& clock,
                    const GatewayEvaluation& gateway, state::WatchdogState& state, CycleLog& log) {
    if (!gateway.fingerprint) return;
    const auto& key = *gateway.fingerprint;
    auto& host = state.hosts.mac;
    CycleEvent event("gateway-reload");
    event.with_host("mac");
    if (host.gateway_fingerprint == key) {
        log.push(event.with_result("already-recorded").field("fingerprint", fingerprint(key)));
        return;
    }
    host.gateway_fingerprint = key;
    host.gateway_attempt_ms = clock.wall_ms();
    host.gateway_outcome = "attempting";
    state.updated_ms = clock.wall_ms();
    if (!store.save(state)) {
        log.push(event.with_result("deferred").with_detail("attempt could not be persisted before the effect"));
        return;
    }
    const auto run = invoke(runtime, ExecutionTarget::remote(HostId::mac),
                            HelperInvocation::make(Verb::gateway_reload), 90s);
    const bool ok = run && response_ok_true(*run, Verb::gateway_reload);
    std::string outcome = run && run->process.timed_out ? "timeout" : "helper-error";
    const auto envelope = run ? envelope_of(*run) : std::nullopt;
    if (envelope) {
        const auto* result = core::find(envelope->fields, "result");
        if (result && result->as_string()) outcome = *result->as_string();
    }
    host.gateway_outcome = outcome;
    state.updated_ms = clock.wall_ms();
    const bool persisted = store.save(state).has_value();
    log.push(event.with_result(ok ? "applied" : "failed").field("outcome", outcome)
        .field("fingerprint", fingerprint(key)).field("persisted", persisted ? "true" : "false"));
}

void report_unobservable(core::RuntimePort& runtime, HostId host, ProbeStatus status,
                         std::uint32_t failures, const core::Clock& clock,
                         const state::NotificationCooldown* cooldown, CycleLog& log, CycleSummary& summary) {
    CycleEvent event("host-unobservable-alert");
    event.with_host(core::as_str(host));
    if (failures < 2) {
        log.push(event.with_result("pending").field("consecutive", std::to_string(failures))
            .with_detail("waiting for a second consecutive failed probe before alerting"));
        return;
    }
    const auto now = clock.wall_ms();
    std::string_view outcome = "ledger-unavailable";
    if (cooldown) {
        auto request = state::build_host_unobservable_alert(host, core::as_str(status));
        const auto delivered = maintenance_detail::deliver_and_count(
            runtime, *cooldown, request, now, summary.notifications_sent, summary.notifications_suppressed);
        outcome = maintenance_detail::delivery_text(delivered);
    }
    log.push(event.with_result(outcome));
}

Observation inspect_pi(core::RuntimePort& runtime) {
    const auto target = ExecutionTarget::local_pi();
    auto observation = failed_observation(target, ProbeStatus::ok);
    const auto run = invoke(runtime, target, HelperInvocation::make(Verb::inspect),
                            std::chrono::milliseconds(core::SSH_DEADLINE_MS));
    if (run && response_ok(*run, Verb::inspect)) observation.profiles = inspect_profiles(*run);
    observation.credential_policy = "host-local";
    observation.access_sharing = ACCESS_SHARING;
    return observation;
}

}  // namespace

core::Result<CycleSummary, ControllerError> run_cycle(const state::StateStorePort& store,
                                                     core::RuntimePort& runtime, const core::Clock& clock) {
    CycleSummary summary;
    summary.started_ms = clock.wall_ms();
    summary.finished_ms = summary.started_ms;
    auto lock = store.acquire_lock(summary.started_ms);
    if (!lock) return ControllerError::invalid_state;
    if (lock->is_busy()) {
        summary.overall_status = "skipped";
        summary.events.push_back(CycleEvent("cycle").with_result("lock-held"));
        return summary;
    }
    auto loaded = store.load(summary.started_ms);
    if (!loaded) return ControllerError::invalid_state;
    auto& state = *loaded;
    summary.hosts_checked = state::due_hosts(state, summary.started_ms);
    if (summary.hosts_checked.empty()) {
        summary.overall_status = "idle";
        summary.events.push_back(CycleEvent("cycle").with_result("no-due-host"));
        return summary;
    }
    const auto ledger = store.notification_cooldown();
    const auto* cooldown = ledger ? &*ledger : nullptr;
    CycleLog log;
    maybe_check_release(runtime, clock, state, log);
    Observations observations;
    bool degraded = false;
    for (const auto host : summary.hosts_checked) {
        const auto target = ExecutionTarget::remote(host);
        const auto admitted = clock.wall_ms();
        const auto run = invoke(runtime, target, HelperInvocation::make(Verb::cycle),
                                std::chrono::milliseconds(core::SSH_DEADLINE_MS));
        auto parsed = run ? observe_host(*run, host) : CycleObservation{failed_observation(target,
            status_for_runtime_error(run.error())), std::nullopt};
        degraded |= parsed.aggregate_ok == false || parsed.observation.status != ProbeStatus::ok;
        auto observation = observation_for(target, std::move(parsed));
        diagnostics::emit(target, admitted, clock.wall_ms(), run, observation);
        auto& slot = state.hosts.at(host);
        slot = state::advance_host_state(slot, admitted, host, core::as_str(observation.status),
                                         std::optional<std::string>{observation.relay_status()});
        const bool unobservable = observation.status == ProbeStatus::unreachable ||
                                  observation.status == ProbeStatus::timeout;
        if (unobservable) increment(slot.consecutive_unobservable_failures);
        else slot.consecutive_unobservable_failures = 0;
        if (observation.relay_status() == "errored") increment(slot.consecutive_relay_errored);
        else slot.consecutive_relay_errored = 0;

        const auto& gateway = observation.gateway;
        slot.gateway = gateway ? std::optional<std::string>(as_str(gateway->status)) : std::nullopt;
        const auto& report = observation.report;
        if (report && report->codex_version) slot.installed_version = report->codex_version;
        log_observation(host, observation, log);
        if (host == HostId::vps && unobservable) {
            report_unobservable(runtime, host, observation.status, slot.consecutive_unobservable_failures,
                                clock, cooldown, log, summary);
        }
        if (host == HostId::vps && gateway && gateway->status != GatewayStatus::ok &&
            gateway->status != GatewayStatus::not_applicable && gateway->status != GatewayStatus::unknown) {
            log.push(CycleEvent("gateway-report").with_host("vps").with_result(as_str(gateway->status))
                .with_detail(gateway->detail.value_or("")));
        }
        maybe_recover(runtime, clock, host, observation, slot, log);
        const auto* credential = report ? present(report->daemon_credential) : nullptr;
        if (credential && credential->stale) {
            log.push(CycleEvent("daemon-restart").with_host(core::as_str(host)).with_result("host-local-auth")
                .with_detail("native refresh can advance auth mtime without making the daemon stale"));
        }
        if (!core::is_graceful_skip(observation.status)) {
            auto result = maybe_update_host(store, runtime, host, observation, state, clock, cooldown, log,
                                            summary.notifications_sent, summary.notifications_suppressed);
            if (!result) return result.error();
        }
        if (host == HostId::mac && gateway && gateway->recovery_eligible) {
            reload_gateway(store, runtime, clock, *gateway, state, log);
        }
        observations.emplace(target, std::move(observation));
    }
    log_fleet_versions(runtime, state, observations, log);
    auto repairs = escalate_repair_needs(store, state, observations, runtime, clock, cooldown, log,
                                         summary.notifications_sent, summary.notifications_suppressed);
    if (!repairs) return repairs.error();
    summary.repairs_attempted = repairs->attempted;
    summary.repairs_deferred = repairs->deferred;
    observations.emplace(ExecutionTarget::local_pi(), inspect_pi(runtime));

    auto loaded_cache = store.load_validation_cache();
    if (!loaded_cache) {
        log.push(CycleEvent("validate").with_result("cache_unreadable")
            .with_detail("validation cache was not readable; asking live again"));
    }
    auto cache = loaded_cache ? std::move(*loaded_cache) : state::ValidationCache{};
    fill_validations(store, runtime, clock, cache, observations, log);
    auto refresh = attempt_proactive_refresh(store, observations, state, runtime, clock, log);
    if (!refresh) return refresh.error();
    auto sharing = maintain_shared_access(state, observations, *refresh, runtime, clock, log);
    summary.shares_applied = sharing.applied;
    summary.pool_failures = sharing.pool_failures;
    std::vector<CredentialFailure> failures;
    for (auto& failure : sharing.failures) {
        failures.push_back({failure.target, failure.profile, std::move(failure.account_id_hash),
                            std::move(failure.reason), CredentialFailureKind::sharing_unverified});
    }
    for (auto& failure : *refresh) {
        if (std::ranges::find(sharing.repaired, std::pair{failure.target, failure.profile}) ==
            sharing.repaired.end()) {
            failures.push_back(std::move(failure));
        }
    }
    report_host_local_credentials(runtime, clock, state, observations, std::move(failures), cooldown, log,
                                  summary.notifications_sent, summary.notifications_suppressed);
    auto auth = report_gateway_auth(runtime, clock, observations, cooldown, log,
                                    summary.notifications_sent, summary.notifications_suppressed);
    auto outage = report_gateway_outage(store, runtime, clock, state, observations, cooldown, log,
                                        summary.notifications_sent, summary.notifications_suppressed);
    summary.overall_status = degraded || auth == "degraded" || outage == "degraded" ? "degraded" : "ok";
    state.updated_ms = clock.wall_ms();
    if (!store.save(state)) return ControllerError::persistence;
    summary.finished_ms = clock.wall_ms();
    summary.events = std::move(log.events);
    return summary;
}

}  // namespace watchdog::controller

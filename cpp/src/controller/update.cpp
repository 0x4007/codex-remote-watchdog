#include "watchdog/controller/maintenance.hpp"

#include "maintenance_detail.hpp"
#include "text.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <utility>

namespace watchdog::controller {
namespace {

constexpr std::chrono::milliseconds UPDATE_DEADLINE{240'000};
constexpr std::chrono::milliseconds RESTART_DEADLINE{90'000};
constexpr std::int64_t UPDATE_RETRY_INITIAL_MS = 5 * 60'000;

bool ascii_digit(char byte) {
    return byte >= '0' && byte <= '9';
}

bool ascii_alphanumeric(char byte) {
    return ascii_digit(byte) || (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z');
}

bool stable_version(std::string_view value) {
    unsigned dots = 0;
    bool has_digit = false;
    for (const auto byte : value) {
        if (ascii_digit(byte)) {
            has_digit = true;
        } else if (byte == '.' && has_digit && dots < 2) {
            ++dots;
            has_digit = false;
        } else {
            return false;
        }
    }
    return dots == 2 && has_digit;
}

std::optional<std::string_view> version_token(std::string_view text) {
    std::size_t index = 0;
    const auto consume_digits = [&] {
        while (index < text.size() && ascii_digit(text[index])) {
            ++index;
        }
    };
    while (index < text.size()) {
        if (!ascii_digit(text[index])) {
            ++index;
            continue;
        }
        const auto start = index;
        consume_digits();
        if (index == text.size() || text[index] != '.') {
            continue;
        }
        ++index;
        consume_digits();
        if (index == text.size() || text[index] != '.') {
            continue;
        }
        ++index;
        consume_digits();
        const auto base = text.substr(start, index - start);
        if (index < text.size() && (text[index] == '-' || text[index] == '+')) {
            ++index;
            while (index < text.size() &&
                   (ascii_alphanumeric(text[index]) || text[index] == '.' || text[index] == '-')) {
                ++index;
            }
        }
        if (stable_version(base)) {
            return text.substr(start, index - start);
        }
    }
    return std::nullopt;
}

std::array<std::int64_t, 3> version_parts(std::string_view text) {
    std::array<std::int64_t, 3> parts{};
    std::size_t count = 0;
    while (!text.empty() && count < parts.size()) {
        const auto separator = text.find('.');
        auto part = text.substr(0, separator);
        std::int64_t version = 0;
        const auto parsed = std::from_chars(part.data(), part.data() + part.size(), version);
        if (parsed.ec == std::errc{} && parsed.ptr == part.data() + part.size()) {
            parts[count++] = version;
        }
        if (separator == std::string_view::npos) {
            break;
        }
        text.remove_prefix(separator + 1);
    }
    return parts;
}

bool version_behind(std::optional<std::string_view> installed,
                    std::optional<std::string_view> latest) {
    return installed && latest && stable_version(*installed) && stable_version(*latest) &&
           version_parts(*installed) < version_parts(*latest);
}

std::string percent_decode(std::string_view text) {
    std::string decoded;
    decoded.reserve(text.size());
    for (std::size_t index = 0; index < text.size(); ++index) {
        if (text[index] == '%' && text.size() - index >= 3) {
            const auto encoded = text.substr(index + 1, 2);
            const auto* begin = encoded.data() + (encoded.front() == '+' ? 1 : 0);
            const auto* end = encoded.data() + encoded.size();
            unsigned byte = 0;
            const auto result = std::from_chars(begin, end, byte, 16);
            if (result.ec == std::errc{} && result.ptr == end) {
                decoded += static_cast<char>(byte);
                index += 2;
                continue;
            }
        }
        decoded += text[index];
    }
    return decoded;
}

std::optional<std::string_view> managed_version(const core::ProbeReport* report) {
    if (!report || !report->managed_codex_version) {
        return std::nullopt;
    }
    return *report->managed_codex_version;
}

std::optional<std::string_view> latest_release(const state::WatchdogState& watchdog) {
    if (!watchdog.release) {
        return std::nullopt;
    }
    return watchdog.release->latest;
}

std::optional<std::string> local_cli_version(core::RuntimePort& runtime) {
    const auto output = runtime.fixed_operation(core::fixed::VersionRead{core::VersionReadKind::cli});
    if (!output || output->code != 0 || output->timed_out || output->stdout_truncated) {
        return std::nullopt;
    }
    const std::string text(output->stdout_bytes.begin(), output->stdout_bytes.end());
    const auto token = core::valid_utf8(text) ? version_token(text) : std::nullopt;
    if (!token || !stable_version(*token)) {
        return std::nullopt;
    }
    return std::string(*token);
}

std::string_view fixed_update_detail(std::string_view detail) {
    return detail.size() <= 120 ? detail : "helper reported a bounded detail";
}

void alert_update_failure(
    core::RuntimePort& runtime, core::HostId host, std::string_view before,
    std::string_view latest, std::string_view after, state::UpdateFailure failure,
    std::int64_t delay_ms, std::int64_t now_ms, const state::NotificationCooldown* cooldown,
    CycleLog& log, std::uint32_t& sent, std::uint32_t& suppressed) {
    auto event = CycleEvent("host-update-alert").with_host(core::as_str(host));
    if (!cooldown) {
        log.push(event.with_result("ledger-unavailable"));
        return;
    }
    const auto request = state::build_update_failure_alert(host, before, latest, after, failure, delay_ms);
    const auto delivery = maintenance_detail::deliver_and_count(runtime, *cooldown, request, now_ms,
                                                                sent, suppressed);
    log.push(event.with_result(maintenance_detail::delivery_text(delivery)));
}

bool run_cli_update(
    core::RuntimePort& runtime, core::HostId host, std::string_view before,
    std::optional<std::string_view> latest, std::int64_t delay_ms, std::int64_t now_ms,
    const state::NotificationCooldown* cooldown, CycleLog& log,
    std::uint32_t& sent, std::uint32_t& suppressed) {
    const auto run = invoke(runtime, core::ExecutionTarget::remote(host),
                            core::HelperInvocation::make(core::Verb::update), UPDATE_DEADLINE);
    auto event = CycleEvent("host-update").with_host(core::as_str(host))
        .field("retry_at_ms", std::to_string(maintenance_detail::retry_at(now_ms, delay_ms)));
    if (!run) {
        log.push(event.with_result("update-failed").with_detail("update helper was unavailable"));
        alert_update_failure(runtime, host, before, latest.value_or("unknown"), "unknown",
                             {state::UpdateFailureKind::helper_unavailable, std::nullopt},
                             delay_ms, now_ms, cooldown, log, sent, suppressed);
        return false;
    }

    const auto envelope = envelope_of(*run);
    const auto* after_value = envelope ? core::find(envelope->fields, "after") : nullptr;
    const auto* raw_after = after_value ? after_value->as_string() : nullptr;
    const auto after = raw_after ? std::optional<std::string_view>(*raw_after) : std::nullopt;
    const bool helper_ok = response_ok(*run, core::Verb::update);
    const bool succeeded = helper_ok && installed_reaches_release(after, latest);
    const auto detail = envelope && envelope->detail ? fixed_update_detail(*envelope->detail) : "";
    log.push(event.with_result(succeeded ? "updated" : "update-failed")
        .field("from", before)
        .field("to", after.value_or("unknown"))
        .field("latest", latest.value_or("unknown"))
        .field("changed", succeeded ? "true" : "false")
        .with_detail(detail));
    if (succeeded) {
        return true;
    }

    const auto* timed_out_field = envelope ? core::find(envelope->fields, "timedOut") : nullptr;
    const bool timed_out = run->process.timed_out || (timed_out_field && timed_out_field->as_bool() == true);
    const auto* exit_field = envelope ? core::find(envelope->fields, "exitCode") : nullptr;
    const auto exit = exit_field ? exit_field->as_i64() : std::nullopt;
    const auto exit_code = exit && std::in_range<std::int32_t>(*exit)
        ? std::optional(static_cast<std::int32_t>(*exit)) : run->process.code;
    auto failure = state::UpdateFailureKind::non_zero_exit;
    if (timed_out) {
        failure = state::UpdateFailureKind::timed_out;
    } else if (helper_ok) {
        failure = state::UpdateFailureKind::installed_version_behind;
    }
    alert_update_failure(runtime, host, before, latest.value_or("unknown"), after.value_or("unknown"),
                         {failure, exit_code}, delay_ms, now_ms, cooldown, log, sent, suppressed);
    return false;
}

bool probe_reload_needed(core::RuntimePort& runtime, core::HostId host, CycleLog& log) {
    const auto probe = invoke(runtime, core::ExecutionTarget::remote(host),
                              core::HelperInvocation::make(core::Verb::probe),
                              std::chrono::milliseconds{core::PROCESS_DEADLINE_MS});
    std::optional<core::ProbeReport> report;
    if (probe) {
        auto observation = observe_probe(*probe).observation;
        if (observation.status == core::ProbeStatus::ok) {
            report = std::move(observation.report);
        }
    }
    const auto managed = managed_version(report ? &*report : nullptr);
    const auto app = report ? std::optional<std::string_view>(report->app_server_version) : std::nullopt;
    const bool reload = serves_stale_version(managed, app);
    log.push(CycleEvent("host-update").with_host(core::as_str(host)).with_result("reload-checked")
        .field("managedCodexVersion", managed.value_or("unknown"))
        .field("appServerVersion", app.value_or("unknown"))
        .field("reload", reload ? "true" : "false"));
    return reload;
}

void reload_daemon(core::RuntimePort& runtime, core::HostId host, CycleLog& log) {
    const auto restart = invoke(runtime, core::ExecutionTarget::remote(host),
                                core::HelperInvocation::make(core::Verb::restart_daemon),
                                RESTART_DEADLINE);
    auto event = CycleEvent("host-update").with_host(core::as_str(host));
    if (restart && response_ok_true(*restart, core::Verb::restart_daemon)) {
        log.push(event.with_result("reloaded").with_detail("idle gate permitted the managed-package reload"));
        return;
    }
    const auto envelope = restart ? envelope_of(*restart) : std::nullopt;
    const auto fallback = restart ? "helper declined the restart" : "restart helper was unavailable";
    const auto detail = envelope && envelope->detail ? fixed_update_detail(*envelope->detail) : fallback;
    log.push(event.with_result("reload-declined").with_detail(detail));
}

}  // namespace

std::int64_t update_retry_delay_ms(std::uint32_t update_failures) {
    if (!update_failures) {
        return core::UPDATE_COOLDOWN_MS;
    }
    const auto shift = std::min(update_failures - 1, std::uint32_t{4});
    return std::min(UPDATE_RETRY_INITIAL_MS * (std::int64_t{1} << shift), core::UPDATE_COOLDOWN_MS);
}

HostUpdateAction plan_host_update(const HostUpdateFacts& facts) {
    if (!facts.reachable) {
        return {HostUpdateKind::none, "host-not-reachable"};
    }
    if (!facts.latest) {
        return {HostUpdateKind::none, "no-release-known"};
    }
    const bool behind = version_behind(facts.cli_version, facts.latest);
    const bool stale = serves_stale_version(facts.managed_codex_version, facts.app_server_version);
    if (!behind && !stale) {
        return {HostUpdateKind::none, "current"};
    }
    if (facts.last_update_ms &&
        elapsed_ms(facts.now_ms, *facts.last_update_ms) < update_retry_delay_ms(facts.update_failures)) {
        return {HostUpdateKind::none, facts.update_failures == 0 ? "cooldown" : "retry-backoff"};
    }
    if (behind && stale) {
        return {HostUpdateKind::update_reload, "behind-and-serving-older"};
    }
    if (behind) {
        return {HostUpdateKind::update, "behind"};
    }
    return {HostUpdateKind::reload, "serving-older-release"};
}

bool installed_reaches_release(std::optional<std::string_view> installed,
                               std::optional<std::string_view> latest) {
    return installed && latest && stable_version(*installed) && stable_version(*latest) &&
           version_parts(*installed) >= version_parts(*latest);
}

bool serves_stale_version(std::optional<std::string_view> managed_codex_version,
                         std::optional<std::string_view> app_server_version) {
    return managed_codex_version && app_server_version && stable_version(*managed_codex_version) &&
           stable_version(*app_server_version) &&
           version_parts(*managed_codex_version) != version_parts(*app_server_version);
}

std::optional<std::string> stable_version_from_release_location(std::optional<std::string_view> location) {
    if (!location) {
        return std::nullopt;
    }
    constexpr std::string_view marker = "/releases/tag/";
    const auto index = location->find(marker);
    if (index == std::string_view::npos) {
        return std::nullopt;
    }
    const auto tail = location->substr(index + marker.size());
    const auto tag = trim_whitespace(tail.substr(0, tail.find_first_of("?#")));
    const auto decoded = percent_decode(tag);
    const auto token = version_token(decoded);
    if (!token || !stable_version(*token)) {
        return std::nullopt;
    }
    return std::string(*token);
}

void maybe_check_release(core::RuntimePort& runtime, const core::Clock& clock,
                         state::WatchdogState& watchdog, CycleLog& log) {
    const auto now = clock.wall_ms();
    if (watchdog.release && elapsed_ms(now, watchdog.release->checked_ms) < core::RELEASE_CHECK_COOLDOWN_MS) {
        return;
    }
    const auto reply = runtime.network(core::network::LatestStableRelease{});
    std::optional<std::string> latest;
    if (reply && reply->status >= 300 && reply->status < 400 && !reply->truncated) {
        const auto location = reply->headers.find(core::SafeHeader::location);
        if (location != reply->headers.end()) {
            latest = stable_version_from_release_location(location->second);
        }
    }
    watchdog.release = state::ReleaseCheckState{now, latest, {}};
    log.push(CycleEvent("release").with_result(latest ? "checked" : "unreadable")
        .field("latest", latest.value_or("unknown")));
}

void log_fleet_versions(core::RuntimePort& runtime, const state::WatchdogState& watchdog,
                        const Observations& observations, CycleLog& log) {
    const auto latest = latest_release(watchdog);
    auto event = CycleEvent("release").with_result("fleet").field("latest", latest.value_or("unknown"));
    std::string behind;
    const auto record = [&](std::string_view name, std::optional<std::string_view> version) {
        event.field(name, version.value_or("unknown"));
        if (version_behind(version, latest)) {
            if (!behind.empty()) {
                behind += ',';
            }
            behind.append(name);
        }
    };
    for (const auto host : core::HOST_ORDER) {
        const auto found = observations.find(core::ExecutionTarget::remote(host));
        const auto& installed = watchdog.hosts.at(host).installed_version;
        const auto* report = found != observations.end() && found->second.report ? &*found->second.report : nullptr;
        record(core::as_str(host), report && report->codex_version ? report->codex_version : installed);
    }
    record("pi", local_cli_version(runtime));
    if (!behind.empty()) {
        event.field("behind", behind);
    }
    log.push(std::move(event));
}

core::Result<void, ControllerError> maybe_update_host(
    const state::StateStorePort& store, core::RuntimePort& runtime, core::HostId host,
    const Observation& observation, state::WatchdogState& watchdog, const core::Clock& clock,
    const state::NotificationCooldown* cooldown, CycleLog& log,
    std::uint32_t& notifications_sent, std::uint32_t& notifications_suppressed) {
    const auto now = clock.wall_ms();
    const auto latest = latest_release(watchdog);
    const auto* report = observation.report ? &*observation.report : nullptr;
    const auto cli = report ? std::optional<std::string_view>(report->codex_version) : std::nullopt;
    const auto app = report ? std::optional<std::string_view>(report->app_server_version) : std::nullopt;
    auto& host_state = watchdog.hosts.at(host);
    const auto action = plan_host_update({true, latest, cli, app, managed_version(report),
                                          host_state.last_update_ms, host_state.update_failures, now});
    if (action.kind == HostUpdateKind::none) {
        if (action.reason == "current" && host_state.update_failures != 0) {
            host_state.update_failures = 0;
            if (!store.save(watchdog)) {
                return ControllerError::persistence;
            }
        } else if (action.reason == "cooldown" || action.reason == "retry-backoff") {
            log.push(CycleEvent("host-update").with_host(core::as_str(host)).with_result(action.reason));
        }
        return {};
    }

    const bool behind = action.kind == HostUpdateKind::update || action.kind == HostUpdateKind::update_reload;
    host_state.last_update_ms = now;
    if (behind) {
        increment(host_state.update_failures);
    } else {
        host_state.update_failures = 0;
    }
    // An interrupted attempt keeps its failure backoff on the next cycle.
    if (!store.save(watchdog)) {
        return ControllerError::persistence;
    }
    if (behind) {
        if (!run_cli_update(runtime, host, cli.value_or("unknown"), latest,
                            update_retry_delay_ms(host_state.update_failures), now, cooldown, log,
                            notifications_sent, notifications_suppressed)) {
            return {};
        }
        host_state.update_failures = 0;
        if (!store.save(watchdog)) {
            return ControllerError::persistence;
        }
    }
    if (probe_reload_needed(runtime, host, log)) {
        reload_daemon(runtime, host, log);
    }
    return {};
}

}  // namespace watchdog::controller

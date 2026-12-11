#include "watchdog/state/notifications.hpp"

#include "detail.hpp"
#include "watchdog/state/router.hpp"
#include "watchdog/state/state.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <iomanip>
#include <ranges>

namespace watchdog::state {
namespace {

using core::Json;
using core::JsonObject;

constexpr std::array gateway_failure_kinds{
    std::pair{GatewayDecisionFailureKind::missing_key, std::string_view("missing_key")},
    std::pair{GatewayDecisionFailureKind::permission_denied, std::string_view("permission_denied")},
    std::pair{GatewayDecisionFailureKind::timeout, std::string_view("timeout")},
    std::pair{GatewayDecisionFailureKind::transport_error, std::string_view("transport_error")},
    std::pair{GatewayDecisionFailureKind::http_error, std::string_view("http_error")},
    std::pair{GatewayDecisionFailureKind::truncated_response, std::string_view("truncated_response")},
    std::pair{GatewayDecisionFailureKind::invalid_response, std::string_view("invalid_response")},
    std::pair{GatewayDecisionFailureKind::unavailable, std::string_view("unavailable")},
    std::pair{GatewayDecisionFailureKind::invalid_request, std::string_view("invalid_request")},
    std::pair{GatewayDecisionFailureKind::protocol_error, std::string_view("protocol_error")},
    std::pair{GatewayDecisionFailureKind::io_error, std::string_view("io_error")},
};

void set_latest(NotificationReceipts& receipts, const std::string& issue, std::int64_t at) {
    const auto [entry, inserted] = receipts.try_emplace(issue, at);
    if (!inserted && entry->second < at) {
        entry->second = at;
    }
}

core::Result<NotificationReceipts, CooldownError> read_ledger(std::string_view text) {
    const auto value = core::parse_json(text);
    if (!value) {
        return CooldownError{CooldownErrorKind::json};
    }
    const Json* raw_version = nullptr;
    const Json* raw_receipts = nullptr;
    if (const auto* object = value->as_object()) {
        raw_version = detail::unique_field(*object, "version");
        raw_receipts = detail::unique_field(*object, "deliveredAt");
    } else if (const auto* sequence = value->as_array(); sequence && sequence->size() == 2) {
        // The Rust struct deserializer also accepts its two fields in a sequence.
        raw_version = &(*sequence)[0];
        raw_receipts = &(*sequence)[1];
    }
    const auto version = raw_version ? raw_version->as_u64() : std::nullopt;
    const auto* entries = raw_receipts ? raw_receipts->as_object() : nullptr;
    if (!version || !entries) {
        return CooldownError{CooldownErrorKind::json};
    }
    NotificationReceipts receipts;
    for (const auto& [issue, entry] : *entries) {
        const auto at = entry.as_i64();
        if (!at) {
            return CooldownError{CooldownErrorKind::json};
        }
        receipts.insert_or_assign(issue, *at);
    }
    if (*version != 1) {
        return CooldownError{CooldownErrorKind::unsupported_version};
    }
    if (std::ranges::any_of(receipts, [](const auto& entry) { return entry.second <= 0; })) {
        return CooldownError{CooldownErrorKind::invalid_state};
    }
    return receipts;
}

core::Result<void, CooldownError> merge_legacy_alerts(NotificationReceipts& receipts,
                                                    const std::filesystem::path& path) {
    const auto body = detail::read_file(path, true);
    if (!body) {
        if (body.error() == std::errc::no_such_file_or_directory) {
            return {};
        }
        return CooldownError{CooldownErrorKind::io, body.error()};
    }
    const auto value = core::parse_json(*body);
    if (!value) {
        return CooldownError{CooldownErrorKind::json};
    }
    const auto canonical = core::sorted_json(*value);
    if (!canonical.as_object()) {
        return CooldownError{CooldownErrorKind::invalid_state};
    }
    const auto* alerts = canonical.get("credentialAlerts");
    if (!alerts) {
        return {};
    }
    const auto* entries = alerts->as_object();
    if (!entries) {
        return CooldownError{CooldownErrorKind::invalid_state};
    }
    for (const auto& [issue, entry] : *entries) {
        const auto at = entry.as_i64();
        if (!at || *at <= 0) {
            return CooldownError{CooldownErrorKind::invalid_state};
        }
        set_latest(receipts, "credential:" + issue, *at);
    }
    return {};
}

std::string_view trim_unicode_whitespace(std::string_view text) {
    // Unicode White_Space, including the ASCII bytes accepted by str::trim.
    constexpr std::array<std::string_view, 25> spaces{
        "\t", "\n", "\v", "\f", "\r", " ", "\xC2\x85", "\xC2\xA0", "\xE1\x9A\x80",
        "\xE2\x80\x80", "\xE2\x80\x81", "\xE2\x80\x82", "\xE2\x80\x83", "\xE2\x80\x84",
        "\xE2\x80\x85", "\xE2\x80\x86", "\xE2\x80\x87", "\xE2\x80\x88", "\xE2\x80\x89",
        "\xE2\x80\x8A", "\xE2\x80\xA8", "\xE2\x80\xA9", "\xE2\x80\xAF", "\xE2\x81\x9F",
        "\xE3\x80\x80",
    };
    for (;;) {
        const auto start = std::ranges::find_if(spaces, [text](auto whitespace) {
            return text.starts_with(whitespace);
        });
        if (start == spaces.end()) {
            break;
        }
        text.remove_prefix(start->size());
    }
    for (;;) {
        const auto end = std::ranges::find_if(spaces, [text](auto whitespace) {
            return text.ends_with(whitespace);
        });
        if (end == spaces.end()) {
            break;
        }
        text.remove_suffix(end->size());
    }
    return text;
}

std::string join(const std::vector<std::string>& values, std::string_view separator) {
    std::string text;
    bool first = true;
    for (const auto& value : values) {
        if (!first) {
            text.append(separator);
        }
        first = false;
        text += value;
    }
    return text;
}

std::string timestamp_rfc3339(std::int64_t unix_ms) {
    using namespace std::chrono;
    const sys_time<milliseconds> timestamp{milliseconds{unix_ms}};
    constexpr sys_days first = year{0} / January / 1;
    constexpr sys_days limit = year{10'000} / January / 1;
    if (timestamp < first || timestamp >= limit) {
        return "Unix milliseconds " + std::to_string(unix_ms);
    }
    const auto day = floor<days>(timestamp);
    const year_month_day calendar(day);
    const hh_mm_ss clock(timestamp - day);
    std::ostringstream result;
    result.imbue(std::locale::classic());
    result << std::setfill('0') << std::setw(4) << static_cast<int>(calendar.year())
           << '-' << std::setw(2) << static_cast<unsigned>(calendar.month())
           << '-' << std::setw(2) << static_cast<unsigned>(calendar.day())
           << 'T' << std::setw(2) << clock.hours().count()
           << ':' << std::setw(2) << clock.minutes().count()
           << ':' << std::setw(2) << clock.seconds().count();
    const auto fraction = clock.subseconds().count();
    if (fraction != 0) {
        result << '.';
        if (fraction % 100 == 0) {
            result << fraction / 100;
        } else if (fraction % 10 == 0) {
            result << std::setw(2) << fraction / 10;
        } else {
            result << std::setw(3) << fraction;
        }
    }
    result << 'Z';
    return result.str();
}

std::string_view decision_failure_next_step(GatewayDecisionFailure failure) {
    using enum GatewayDecisionFailureKind;
    if (failure.kind == missing_key) {
        return "Configure UOS_AI_TOKEN in the watchdog environment.";
    }
    if (failure.kind == permission_denied) {
        return "Inspect the watchdog's gateway network permission.";
    }
    switch (failure.http_status.value_or(0)) {
        case 401:
        case 403:
            return "Check the configured UOS_AI_TOKEN and gateway account permissions.";
        case 402:
            return "Check the gateway account's available credit.";
        case 429:
            return "Check gateway rate or capacity limits; retain the repair cooldown.";
        case 400:
        case 404:
        case 422:
            return "Check the configured model and gateway decisions request contract.";
        default:
            break;
    }
    if (failure.kind == truncated_response || failure.kind == invalid_response) {
        return "Inspect the bounded provider response handling.";
    }
    return "Inspect ai.ubq.fi availability and watchdog connectivity.";
}

std::string_view update_failure_text(UpdateFailureKind kind) {
    switch (kind) {
        case UpdateFailureKind::timed_out:
            return "the updater timed out";
        case UpdateFailureKind::non_zero_exit:
            return "the updater exited unsuccessfully";
        case UpdateFailureKind::installed_version_behind:
            return "the updater returned success but the installed version remained behind";
        case UpdateFailureKind::helper_unavailable:
            return "the host update helper was unavailable";
    }
    return {};
}

struct CredentialAlertText {
    std::string_view suffix;
    std::string_view tail;
    std::string_view title;
};

CredentialAlertText credential_alert_text(std::optional<CredentialAlertKind> kind) {
    if (kind == CredentialAlertKind::refresh_unverified) {
        return {
            " needs host-local refresh investigation.",
            "The last access check succeeded. The refresh attempt was not verified and needs investigation "
            "before choosing a recovery action.",
            "refresh not verified",
        };
    }
    if (kind == CredentialAlertKind::sharing_unverified) {
        return {
            " has valid owner credentials; access sharing is unverified.",
            "A valid owner credential exists on another host. The watchdog will keep retrying the share. "
            "Do not sign in again; no action is needed unless sharing stays unverified.",
            "access sharing not verified",
        };
    }
    return {
        " needs host-local authentication attention.",
        "Authorize each affected host separately with the SAME existing account. Keep each host's OAuth "
        "session local; the watchdog does not copy or restore rotating credentials. Usage validity alone "
        "does not prove refresh validity.",
        "sign in required",
    };
}

}  // namespace

std::string CooldownError::message() const {
    switch (kind) {
        case CooldownErrorKind::io: return "notification cooldown I/O failed: " + io_error.message();
        case CooldownErrorKind::json: return "notification cooldown JSON failed";
        case CooldownErrorKind::unsupported_version: return "unsupported notification delivery state";
        case CooldownErrorKind::invalid_state: return "invalid notification delivery state";
        case CooldownErrorKind::empty_issue: return "notification issue key is empty";
    }
    return {};
}

NotificationCooldown::NotificationCooldown(std::filesystem::path file,
                                           std::optional<std::filesystem::path> legacy_state_file)
    : file_(std::move(file)), legacy_state_file_(std::move(legacy_state_file)) {}

core::Result<NotificationResult, CooldownError> NotificationCooldown::deliver(
    std::string_view issue, std::int64_t now_ms, const std::function<bool()>& send) const {
    if (issue.empty()) {
        return CooldownError{CooldownErrorKind::empty_issue};
    }
    if (!core::valid_utf8(issue)) {
        return CooldownError{CooldownErrorKind::json};
    }
    const auto lock = detail::lock_ledger(file_);
    if (!lock) {
        return CooldownError{CooldownErrorKind::io, lock.error()};
    }
    auto receipts = load();
    if (!receipts) {
        return receipts.error();
    }
    const auto key = std::string(issue);
    const auto previous = receipts->find(key);
    if (previous != receipts->end() &&
        detail::saturating_sub(now_ms, previous->second) < NOTIFICATION_COOLDOWN_MS) {
        const auto saved = persist(*receipts);
        if (!saved) {
            return saved.error();
        }
        return NotificationResult::cooldown;
    }
    if (!send()) {
        return NotificationResult::failed;
    }
    receipts->insert_or_assign(key, now_ms);
    const auto saved = persist(*receipts);
    if (!saved) {
        return saved.error();
    }
    return NotificationResult::sent;
}

core::Result<void, CooldownError> NotificationCooldown::seed(const NotificationReceipts& seed) const {
    const auto lock = detail::lock_ledger(file_);
    if (!lock) {
        return CooldownError{CooldownErrorKind::io, lock.error()};
    }
    auto receipts = load();
    if (!receipts) {
        return receipts.error();
    }
    for (const auto& [issue, at] : seed) {
        if (at > 0) {
            set_latest(*receipts, issue, at);
        }
    }
    return persist(*receipts);
}

core::Result<NotificationReceipts, CooldownError> NotificationCooldown::load() const {
    NotificationReceipts receipts;
    const auto body = detail::read_file(file_, false);
    if (body) {
        auto ledger = read_ledger(*body);
        if (!ledger) {
            return ledger.error();
        }
        receipts = std::move(*ledger);
    } else if (body.error() != std::errc::no_such_file_or_directory) {
        return CooldownError{CooldownErrorKind::io, body.error()};
    }
    if (legacy_state_file_) {
        const auto merged = merge_legacy_alerts(receipts, *legacy_state_file_);
        if (!merged) {
            return merged.error();
        }
    }
    return receipts;
}

core::Result<void, CooldownError> NotificationCooldown::persist(const NotificationReceipts& receipts) const {
    const auto directory = detail::create_private_directory(detail::parent_directory(file_));
    if (!directory) {
        return CooldownError{CooldownErrorKind::io, directory.error()};
    }
    JsonObject entries;
    entries.reserve(receipts.size());
    for (const auto& [key, at] : receipts) {
        entries.emplace_back(key, at);
    }
    const auto body = core::serialize_json(JsonObject{{"version", 1}, {"deliveredAt", std::move(entries)}});
    if (!core::valid_utf8(body)) {
        return CooldownError{CooldownErrorKind::json};
    }
    const auto result = detail::atomic_write(file_, body + '\n', "notification-cooldowns", false);
    if (!result) {
        return CooldownError{CooldownErrorKind::io, result.error()};
    }
    return {};
}

std::string fault_issue_key(core::HostId host, std::string_view reason) {
    const auto trimmed = trim_unicode_whitespace(reason);
    const auto category = trimmed.substr(0, trimmed.find_first_of("=: \t\n"));
    std::string issue = "fault:";
    issue.append(core::as_str(host));
    issue += ':';
    issue.append(category.empty() ? "unknown" : category);
    return issue;
}

std::string credential_issue_key(std::span<const std::string> profiles,
                                 std::optional<std::string_view> account_id_hash) {
    std::vector<std::string> hosts;
    std::vector<std::string> names;
    for (const auto& profile : profiles) {
        const auto first_slash = profile.find('/');
        if (first_slash != std::string::npos) {
            hosts.push_back(profile.substr(0, first_slash));
        }
        if (!account_id_hash) {
            const auto last_slash = profile.rfind('/');
            names.push_back(last_slash == std::string::npos ? profile : profile.substr(last_slash + 1));
        }
    }
    std::ranges::sort(hosts);
    const auto duplicates = std::ranges::unique(hosts);
    hosts.erase(duplicates.begin(), duplicates.end());

    std::string issue = "credential:";
    if (!hosts.empty()) {
        issue += join(hosts, ",") + ':';
    }
    if (account_id_hash) {
        issue.append(*account_id_hash);
    } else {
        std::ranges::sort(names);
        issue += "profile:" + join(names, ",");
    }
    return issue;
}

std::string_view as_str(GatewayDecisionFailureKind kind) {
    const auto found = std::ranges::find_if(gateway_failure_kinds, [kind](const auto& entry) {
        return entry.first == kind;
    });
    return found != gateway_failure_kinds.end() ? found->second : std::string_view{};
}

std::optional<GatewayDecisionFailureKind> parse_gateway_decision_failure_kind(std::string_view value) {
    const auto found = std::ranges::find_if(gateway_failure_kinds, [value](const auto& entry) {
        return entry.second == value;
    });
    return found != gateway_failure_kinds.end() ? std::optional(found->first) : std::nullopt;
}

GatewayDecisionFailure GatewayDecisionFailure::from_runtime(core::RuntimeError error) {
    using Kind = GatewayDecisionFailureKind;
    Kind kind = Kind::unavailable;
    switch (error) {
        case core::RuntimeError::missing_api_key: kind = Kind::missing_key; break;
        case core::RuntimeError::denied: kind = Kind::permission_denied; break;
        case core::RuntimeError::deadline: kind = Kind::timeout; break;
        case core::RuntimeError::transport: kind = Kind::transport_error; break;
        case core::RuntimeError::unresolved: kind = Kind::unavailable; break;
        case core::RuntimeError::invalid_request: kind = Kind::invalid_request; break;
        case core::RuntimeError::protocol: kind = Kind::protocol_error; break;
        case core::RuntimeError::truncated: kind = Kind::truncated_response; break;
        case core::RuntimeError::io: kind = Kind::io_error; break;
    }
    return {kind, std::nullopt, error == core::RuntimeError::truncated};
}

NotifyRequest build_gateway_decision_failure_alert(core::HostId host, GatewayDecisionFailure failure,
                                                   std::int64_t attempt_ms) {
    const auto name = std::string(core::as_str(host));
    const auto retry = timestamp_rfc3339(detail::add_nonnegative(attempt_ms, REPAIR_ATTEMPT_COOLDOWN_MS));
    const auto status = failure.http_status ? std::to_string(*failure.http_status) : "not observed";
    std::string message = "Host: " + name + "\nModel: ";
    message.append(REPAIR_DECISION_MODEL);
    message += "\nFailure: ";
    message.append(as_str(failure.kind));
    message += "\nHTTP status: " + status + "\nTruncated: ";
    message += failure.truncated ? "true" : "false";
    message += "\nOutcome: repair routing deferred; no repair verb executed for this attempt."
               "\nNext routing attempt eligible: " + retry + ", if the fault persists.\n";
    message.append(decision_failure_next_step(failure));
    return {
        "gateway-decision:" + name + ":" + std::to_string(attempt_ms),
        "codex watchdog: gateway decision failed for " + name,
        std::move(message),
        NotifyPriority::high,
        {"warning", "codex"},
    };
}

NotifyRequest build_update_failure_alert(core::HostId host, std::string_view before,
                                         std::string_view latest, std::string_view after,
                                         UpdateFailure failure, std::int64_t retry_delay_ms) {
    const auto name = std::string(core::as_str(host));
    const auto minutes = detail::add_nonnegative(std::max<std::int64_t>(0, retry_delay_ms), 59'999) / 60'000;
    const auto exit = failure.exit_code ? std::to_string(*failure.exit_code) : "not observed";
    std::string message = "Host: " + name + "\nInstalled before: ";
    message.append(before);
    message += "\nLatest stable: ";
    message.append(latest);
    message += "\nObserved after: ";
    message.append(after);
    message += "\nFailure: ";
    message.append(update_failure_text(failure.kind));
    message += "\nExit code: " + exit +
        "\nOutcome: the failed attempt does not consume a successful hourly update window."
        "\nNext automatic attempt: about " + std::to_string(minutes) + " minute(s), with bounded retry backoff."
        "\nIf it keeps failing, inspect `codex update` on the host and the watchdog journal.";
    return {
        "update:" + name,
        "codex watchdog: " + name + " Codex update failed",
        std::move(message),
        NotifyPriority::high,
        {"warning", "codex", "update"},
    };
}

NotifyRequest build_host_unobservable_alert(core::HostId host, std::string_view status) {
    const auto name = std::string(core::as_str(host));
    std::string message = "Host: " + name + "\nProbe result: ";
    message.append(status);
    message += "\nThe watchdog could not open its bounded SSH probe, so it is not monitoring this host: "
               "no health check, credential check, update or repair ran this cycle."
               "\nCheck that the host is up and that its name still resolves to an address that accepts "
               "SSH from the Pi.";
    return {
        "unobservable:" + name,
        "codex watchdog: cannot reach " + name,
        std::move(message),
        NotifyPriority::high,
        {"warning", "codex"},
    };
}

NotifyRequest build_repair_alert(core::HostId host, std::string_view reason, std::string_view detail,
                                std::optional<double> confidence) {
    const auto name = std::string(core::as_str(host));
    std::string message = "Host " + name + " has a fault the watchdog cannot repair by rule.\nRecorded reason: ";
    message.append(reason);
    if (!detail.empty()) {
        message += "\nRouting: ";
        message.append(detail);
    }
    if (confidence) {
        message += "\nModel confidence: " + watchdog::state::detail::fixed_decimal(*confidence, 2);
    }
    message += "\n\nNo automated action was taken. Recover this host by hand, then confirm the next "
               "watchdog cycle reports it healthy.";
    return {
        fault_issue_key(host, reason),
        "codex watchdog: " + name + " needs a person",
        std::move(message),
        NotifyPriority::high,
        {"warning", "codex"},
    };
}

NotifyRequest build_credential_alert(std::span<const std::string> profiles,
                                    std::optional<std::string_view> account_id_hash,
                                    std::string_view reason, std::optional<std::string_view> repair_note,
                                    std::optional<CredentialAlertKind> kind) {
    std::vector<std::string> sorted(profiles.begin(), profiles.end());
    std::ranges::sort(sorted);
    const auto joined = join(sorted, ", ");
    const auto [suffix, tail, title] = credential_alert_text(kind);
    std::string message = "Credential profile(s) " + joined;
    if (account_id_hash) {
        message += " (account hash ";
        message.append(*account_id_hash);
        message += ")";
    }
    message.append(suffix);
    message += "\nRecorded reason: ";
    message.append(reason);
    if (!kind && repair_note && !repair_note->empty()) {
        message += "\n";
        message.append(*repair_note);
    }
    message += "\n\n";
    message.append(tail);
    std::vector<std::string> tags{"warning", "codex"};
    if (!kind) {
        tags.emplace_back("login");
    }
    return {
        credential_issue_key(profiles, account_id_hash),
        "codex watchdog: " + std::string(title) + " (" + joined + ")",
        std::move(message),
        NotifyPriority::high,
        std::move(tags),
    };
}

core::Result<NotificationResult, CooldownError> deliver_notification(
    core::RuntimePort& runtime, const NotificationCooldown& cooldown, const NotifyRequest& request,
    std::int64_t now_ms) {
    const auto outcome = cooldown.deliver_with_cooldown(
        request.issue_key, now_ms, [&]() -> core::Result<void, core::RuntimeError> {
            const auto reply = runtime.network(core::network::Notify{request});
            if (!reply) {
                return reply.error();
            }
            if (reply->status < 200 || reply->status >= 300) {
                return core::RuntimeError::protocol;
            }
            return {};
        });
    if (!outcome) {
        return outcome.error();
    }
    return outcome->status;
}

}  // namespace watchdog::state

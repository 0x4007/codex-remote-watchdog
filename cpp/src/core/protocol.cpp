#include "watchdog/core/runtime.hpp"

#include <algorithm>
#include <array>
#include <concepts>
#include <cstdint>
#include <iterator>
#include <type_traits>
#include <utility>

namespace watchdog::core {
namespace {

using namespace std::string_view_literals;

constexpr std::array probe_status_tokens{
    std::pair{ProbeStatus::ok, "ok"sv},
    std::pair{ProbeStatus::daemon_down, "daemon_down"sv},
    std::pair{ProbeStatus::codex_missing, "codex_missing"sv},
    std::pair{ProbeStatus::framing_error, "framing_error"sv},
    std::pair{ProbeStatus::rpc_error, "rpc_error"sv},
    std::pair{ProbeStatus::helper_error, "helper_error"sv},
    std::pair{ProbeStatus::unreachable, "unreachable"sv},
    std::pair{ProbeStatus::timeout, "timeout"sv},
};
constexpr std::array catalog_status_tokens{
    std::pair{CatalogStatus::ok, "ok"sv},
    std::pair{CatalogStatus::not_applicable, "not_applicable"sv},
    std::pair{CatalogStatus::unknown, "unknown"sv},
    std::pair{CatalogStatus::catalog_missing_model, "catalog_missing_model"sv},
};
constexpr std::array validation_class_tokens{
    std::pair{ValidationClass::valid, "valid"sv},
    std::pair{ValidationClass::invalid, "invalid"sv},
    std::pair{ValidationClass::unknown, "unknown"sv},
};
constexpr std::array credential_policy_tokens{
    std::pair{CredentialPolicy::host_local, "host-local"sv},
};
constexpr std::array notify_priority_tokens{
    std::pair{NotifyPriority::default_priority, "default"sv},
    std::pair{NotifyPriority::high, "high"sv},
    std::pair{NotifyPriority::urgent, "urgent"sv},
};

template <typename T, std::size_t N>
std::string_view enum_string(const std::array<std::pair<T, std::string_view>, N>& names,
                             T item) noexcept {
    for (const auto& [value, token] : names) {
        if (item == value) {
            return token;
        }
    }
    return {};
}

template <typename T, std::size_t N>
std::optional<T> parse_enum(const std::array<std::pair<T, std::string_view>, N>& names,
                            std::string_view text) noexcept {
    for (const auto& [value, token] : names) {
        if (text == token) {
            return value;
        }
    }
    return std::nullopt;
}

template <typename T>
std::optional<T> copy_optional(const T* value) {
    if (value) {
        return *value;
    }
    return std::nullopt;
}

template <typename T, typename Converter>
std::optional<T> convert(const Json& value, Converter converter) {
    auto result = converter(value);
    if (result) {
        return std::move(*result);
    }
    return std::nullopt;
}

template <typename T>
std::optional<T> parse_token(const Json& value, std::optional<T> (*parse)(std::string_view)) {
    const auto* text = value.as_string();
    return text ? parse(*text) : std::nullopt;
}

template <typename T>
std::optional<T> wire_value(const Json& value) {
    if constexpr (std::same_as<T, std::string>) {
        return copy_optional(value.as_string());
    } else if constexpr (std::same_as<T, bool>) {
        return value.as_bool();
    } else if constexpr (std::same_as<T, std::int64_t>) {
        return value.as_i64();
    } else if constexpr (std::same_as<T, std::uint64_t>) {
        return value.as_u64();
    } else if constexpr (std::same_as<T, std::uint16_t>) {
        if (const auto number = value.as_u64(); number && std::in_range<std::uint16_t>(*number)) {
            return static_cast<std::uint16_t>(*number);
        }
        return std::nullopt;
    } else if constexpr (std::same_as<T, double>) {
        return value.as_f64();
    } else if constexpr (std::same_as<T, ProbeStatus>) {
        return parse_token(value, parse_probe_status);
    } else if constexpr (std::same_as<T, CatalogStatus>) {
        return parse_token(value, parse_catalog_status);
    } else if constexpr (std::same_as<T, ValidationClass>) {
        return parse_token(value, parse_validation_class);
    } else if constexpr (std::same_as<T, NotifyPriority>) {
        return parse_token(value, parse_notify_priority);
    } else if constexpr (std::same_as<T, HostId>) {
        return parse_token(value, parse_host_id);
    } else if constexpr (std::same_as<T, ProfileId>) {
        return parse_token(value, ProfileId::parse);
    } else if constexpr (std::same_as<T, std::vector<std::string>>) {
        const auto* array = value.as_array();
        if (!array) {
            return std::nullopt;
        }
        std::vector<std::string> strings;
        strings.reserve(array->size());
        for (const auto& item : *array) {
            const auto* text = item.as_string();
            if (!text) {
                return std::nullopt;
            }
            strings.push_back(*text);
        }
        return strings;
    } else if constexpr (std::same_as<T, DaemonCredentialReport>) {
        return convert<T>(value, daemon_credential_report_from_json);
    } else if constexpr (std::same_as<T, RemoteControlFacts>) {
        return convert<T>(value, remote_control_facts_from_json);
    } else if constexpr (std::same_as<T, AccountFacts>) {
        return convert<T>(value, account_facts_from_json);
    } else if constexpr (std::same_as<T, RateLimitFacts>) {
        return convert<T>(value, rate_limit_facts_from_json);
    } else if constexpr (std::same_as<T, ThreadFacts>) {
        return convert<T>(value, thread_facts_from_json);
    } else if constexpr (std::same_as<T, CatalogReport>) {
        return convert<T>(value, catalog_report_from_json);
    }
}

// Struct fields are read by name. A duplicate known field is a data error;
// flattened values are generic JSON maps and use serde's last value.
class ObjectReader {
public:
    explicit ObjectReader(const Json& value) : object_(value.as_object()) {
        if (!object_) {
            error_ = ProtocolError{ProtocolErrorKind::expected_object};
        }
    }

    template <typename T>
    std::optional<T> required(std::string_view key) {
        const auto* value = member(key);
        if (!value) {
            fail(ProtocolErrorKind::missing_field, key);
            return std::nullopt;
        }
        return decode<T>(*value, key);
    }

    template <typename T>
    std::optional<T> optional(std::string_view key) {
        const auto* value = member(key);
        return !value || value->is_null() ? std::nullopt : decode<T>(*value, key);
    }

    template <typename T>
    PresentOption<T> present(std::string_view key) {
        const auto* value = member(key);
        if (!value) {
            return std::nullopt;
        }
        return PresentOption<T>{std::in_place, value->is_null() ? std::nullopt : decode<T>(*value, key)};
    }

    [[nodiscard]] JsonObject extra() const {
        JsonObject extra;
        if (object_) {
            for (const auto& entry : *object_) {
                if (std::ranges::find(known_, entry.first) == known_.end()) {
                    extra.push_back(entry);
                }
            }
        }
        auto sorted = sorted_json(Json(std::move(extra)));
        return std::move(*sorted.as_object());
    }

    [[nodiscard]] const std::optional<ProtocolError>& error() const noexcept { return error_; }

    template <typename T>
    Result<T, ProtocolError> finish(T value) const {
        if (error_) {
            return *error_;
        }
        return value;
    }

private:
    const Json* member(std::string_view key) {
        known_.push_back(key);
        if (!object_) {
            return nullptr;
        }
        const Json* value = nullptr;
        for (const auto& [name, item] : *object_) {
            if (key == name) {
                if (value) {
                    fail(ProtocolErrorKind::duplicate_field, key);
                    break;
                }
                value = &item;
            }
        }
        return value;
    }

    template <typename T>
    std::optional<T> decode(const Json& value, std::string_view key) {
        auto result = wire_value<T>(value);
        if (!result) {
            fail(ProtocolErrorKind::invalid_field, key);
        }
        return result;
    }

    void fail(ProtocolErrorKind kind, std::string_view key) {
        if (!error_) {
            error_ = ProtocolError{kind, key};
        }
    }

    const JsonObject* object_;
    std::vector<std::string_view> known_;
    std::optional<ProtocolError> error_;
};

template <typename T>
Json nullable(const std::optional<T>& value) {
    if (!value) {
        return nullptr;
    }
    if constexpr (std::constructible_from<Json, const T&>) {
        return Json(*value);
    } else {
        return to_json(*value);
    }
}

template <typename T>
void append_if_present(JsonObject& object, std::string name, const std::optional<T>& value) {
    if (value) {
        object.emplace_back(std::move(name), nullable(value));
    }
}

template <typename T>
void append_tri_state(JsonObject& object, std::string name, const PresentOption<T>& value) {
    if (value) {
        object.emplace_back(std::move(name), nullable(*value));
    }
}

Json with_extra(JsonObject object, const JsonObject& extra) {
    auto sorted = sorted_json(Json(extra));
    auto* entries = sorted.as_object();
    object.insert(object.end(), std::make_move_iterator(entries->begin()),
                  std::make_move_iterator(entries->end()));
    return Json(std::move(object));
}

}  // namespace

std::string_view as_str(ProbeStatus status) noexcept {
    return enum_string(probe_status_tokens, status);
}

std::string_view as_str(CatalogStatus status) noexcept {
    return enum_string(catalog_status_tokens, status);
}

std::string_view as_str(ValidationClass validation) noexcept {
    return enum_string(validation_class_tokens, validation);
}

std::string_view as_str(CredentialPolicy policy) noexcept {
    return enum_string(credential_policy_tokens, policy);
}

std::string_view as_str(NotifyPriority priority) noexcept {
    return enum_string(notify_priority_tokens, priority);
}

std::optional<ProbeStatus> parse_probe_status(std::string_view value) noexcept {
    return parse_enum(probe_status_tokens, value);
}

std::optional<CatalogStatus> parse_catalog_status(std::string_view value) noexcept {
    return parse_enum(catalog_status_tokens, value);
}

std::optional<ValidationClass> parse_validation_class(std::string_view value) noexcept {
    return parse_enum(validation_class_tokens, value);
}

std::optional<CredentialPolicy> parse_credential_policy(std::string_view value) noexcept {
    return parse_enum(credential_policy_tokens, value);
}

std::optional<NotifyPriority> parse_notify_priority(std::string_view value) noexcept {
    return parse_enum(notify_priority_tokens, value);
}

bool ProbeReport::is_success() const noexcept {
    return status == ProbeStatus::ok && remote_control.has_value();
}

ProbeStatus classify_probe(const ProbeInput& input) noexcept {
    if (input.timed_out) {
        return ProbeStatus::timeout;
    }
    if (input.ssh_exit_code == 255) {
        return ProbeStatus::unreachable;
    }
    return input.report ? input.report->status : ProbeStatus::helper_error;
}

bool is_graceful_skip(ProbeStatus status) noexcept {
    return status == ProbeStatus::unreachable || status == ProbeStatus::timeout
        || status == ProbeStatus::daemon_down || status == ProbeStatus::codex_missing;
}

CodexVersionStatus codex_version_status(std::optional<std::string_view> cli_version,
                                        std::optional<std::string_view> app_server_version) {
    CodexVersionStatus result;
    result.cli_version = cli_version;
    result.app_server_version = app_server_version;
    if (cli_version && app_server_version) {
        result.skew = *cli_version != *app_server_version;
        if (*result.skew) {
            result.informational = "codex CLI " + std::string(*cli_version) + " and app-server "
                + std::string(*app_server_version) + " differ; informational only, the managed "
                "Codex update path follows its independently selected daemon package";
        }
    }
    return result;
}

std::string debug_string(const HelperEnvelope& envelope, DebugFormat format) {
    const auto verb = envelope.op && parse_verb(*envelope.op) ? *envelope.op : "<unrecognized>";
    const auto ok = envelope.ok ? (*envelope.ok ? "Some(true)" : "Some(false)") : "None";
    const bool pretty = format == DebugFormat::pretty;
    const auto open = pretty ? "HelperEnvelope {\n    " : "HelperEnvelope { ";
    const auto separator = pretty ? ",\n    " : ", ";
    const auto close = pretty ? ",\n}" : " }";
    return std::string(open) + "operation: " + verb + separator + "ok: " + ok
        + separator + "detail_present: " + (envelope.detail ? "true" : "false")
        + separator + "field_count: " + std::to_string(envelope.fields.size()) + close;
}

Json to_json(const DaemonCredentialReport& report) {
    return JsonObject{
        {"daemonStartedMs", nullable(report.daemon_started_ms)},
        {"credentialMtimeMs", nullable(report.credential_mtime_ms)},
        {"stale", report.stale},
    };
}

Json to_json(const RemoteControlFacts& facts) {
    return with_extra({
        {"status", facts.status},
        {"environmentId", nullable(facts.environment_id)},
    }, facts.extra);
}

Json to_json(const AccountFacts& facts) {
    return with_extra({
        {"planType", nullable(facts.plan_type)},
        {"accountIdHash", nullable(facts.account_id_hash)},
    }, facts.extra);
}

Json to_json(const RateLimitFacts& facts) {
    return with_extra({
        {"limitId", nullable(facts.limit_id)},
        {"primaryUsedPercent", nullable(facts.primary_used_percent)},
    }, facts.extra);
}

Json to_json(const ThreadFacts& facts) {
    return with_extra({{"total", facts.total}, {"active", facts.active}}, facts.extra);
}

Json to_json(const CatalogReport& report) {
    return with_extra({
        {"status", as_str(report.status)},
        {"activeProvider", nullable(report.active_provider)},
        {"configuredModel", nullable(report.configured_model)},
        {"configuredModelPresent", nullable(report.configured_model_present)},
        {"modelCount", nullable(report.model_count)},
        {"providerCatalogUrlSet", nullable(report.provider_catalog_url_set)},
        {"providerCatalogUrlIsGateway", nullable(report.provider_catalog_url_is_gateway)},
        {"apiKeyModelDiscovery", nullable(report.api_key_model_discovery)},
        {"detail", nullable(report.detail)},
    }, report.extra);
}

Json to_json(const ProbeReport& report) {
    JsonObject object{
        {"status", as_str(report.status)},
        {"socketPresent", report.socket_present},
        {"codexPath", nullable(report.codex_path)},
        {"codexVersion", nullable(report.codex_version)},
        {"appServerVersion", nullable(report.app_server_version)},
    };
    append_tri_state(object, "managedCodexVersion", report.managed_codex_version);
    object.emplace_back("initializeMs", nullable(report.initialize_ms));
    object.emplace_back("remoteControl", nullable(report.remote_control));
    object.emplace_back("account", nullable(report.account));
    object.emplace_back("rateLimits", nullable(report.rate_limits));
    object.emplace_back("threads", nullable(report.threads));
    append_tri_state(object, "daemonCredential", report.daemon_credential);
    append_tri_state(object, "catalog", report.catalog);
    object.emplace_back("detail", nullable(report.detail));
    return with_extra(std::move(object), report.extra);
}

Json to_json(const UsageValidation& validation) {
    return with_extra({
        {"profile", validation.profile.value()},
        {"class", as_str(validation.classification)},
        {"httpStatus", nullable(validation.http_status)},
        {"detail", nullable(validation.detail)},
    }, validation.extra);
}

Json to_json(const CodexVersionStatus& status) {
    return with_extra({
        {"cliVersion", nullable(status.cli_version)},
        {"appServerVersion", nullable(status.app_server_version)},
        {"skew", nullable(status.skew)},
        {"restart", status.restart},
        {"informational", nullable(status.informational)},
    }, status.extra);
}

Json to_json(const HelperEnvelope& envelope) {
    JsonObject object{{"op", nullable(envelope.op)}};
    append_if_present(object, "ok", envelope.ok);
    append_if_present(object, "detail", envelope.detail);
    return with_extra(std::move(object), envelope.fields);
}

Json to_json(const NotifyRequest& request) {
    return JsonObject{
        {"issueKey", request.issue_key},
        {"title", request.title},
        {"message", request.message},
        {"priority", as_str(request.priority)},
        {"tags", JsonArray(request.tags.begin(), request.tags.end())},
    };
}

Json to_json(const RepairStateFacts& facts) {
    return JsonObject{
        {"host", as_str(facts.host)},
        {"reason", facts.reason},
        {"relayStatus", nullable(facts.relay_status)},
        {"daemonCredentialStale", nullable(facts.daemon_credential_stale)},
        {"appServerVersion", nullable(facts.app_server_version)},
        {"codexVersion", nullable(facts.codex_version)},
        {"daemonLogTail", nullable(facts.daemon_log_tail)},
        {"poolState", nullable(facts.pool_state)},
        {"recoveryAttempts", facts.recovery_attempts},
    };
}

Result<DaemonCredentialReport, ProtocolError> daemon_credential_report_from_json(const Json& value) {
    ObjectReader object(value);
    return object.finish(DaemonCredentialReport{
        .daemon_started_ms = object.optional<std::int64_t>("daemonStartedMs"),
        .credential_mtime_ms = object.optional<std::int64_t>("credentialMtimeMs"),
        .stale = object.required<bool>("stale").value_or(false),
    });
}

Result<RemoteControlFacts, ProtocolError> remote_control_facts_from_json(const Json& value) {
    ObjectReader object(value);
    return object.finish(RemoteControlFacts{
        .status = object.required<std::string>("status").value_or(""),
        .environment_id = object.optional<std::string>("environmentId"),
        .extra = object.extra(),
    });
}

Result<AccountFacts, ProtocolError> account_facts_from_json(const Json& value) {
    ObjectReader object(value);
    return object.finish(AccountFacts{
        .plan_type = object.optional<std::string>("planType"),
        .account_id_hash = object.optional<std::string>("accountIdHash"),
        .extra = object.extra(),
    });
}

Result<RateLimitFacts, ProtocolError> rate_limit_facts_from_json(const Json& value) {
    ObjectReader object(value);
    return object.finish(RateLimitFacts{
        .limit_id = object.optional<std::string>("limitId"),
        .primary_used_percent = object.optional<double>("primaryUsedPercent"),
        .extra = object.extra(),
    });
}

Result<ThreadFacts, ProtocolError> thread_facts_from_json(const Json& value) {
    ObjectReader object(value);
    return object.finish(ThreadFacts{
        .total = object.required<std::uint64_t>("total").value_or(0),
        .active = object.required<std::uint64_t>("active").value_or(0),
        .extra = object.extra(),
    });
}

Result<CatalogReport, ProtocolError> catalog_report_from_json(const Json& value) {
    ObjectReader object(value);
    return object.finish(CatalogReport{
        .status = object.required<CatalogStatus>("status").value_or(CatalogStatus::unknown),
        .active_provider = object.optional<std::string>("activeProvider"),
        .configured_model = object.optional<std::string>("configuredModel"),
        .configured_model_present = object.optional<bool>("configuredModelPresent"),
        .model_count = object.optional<std::uint64_t>("modelCount"),
        .provider_catalog_url_set = object.optional<bool>("providerCatalogUrlSet"),
        .provider_catalog_url_is_gateway = object.optional<bool>("providerCatalogUrlIsGateway"),
        .api_key_model_discovery = object.optional<bool>("apiKeyModelDiscovery"),
        .detail = object.optional<std::string>("detail"),
        .extra = object.extra(),
    });
}

Result<ProbeReport, ProtocolError> probe_report_from_json(const Json& value) {
    ObjectReader object(value);
    return object.finish(ProbeReport{
        .status = object.required<ProbeStatus>("status").value_or(ProbeStatus::helper_error),
        .socket_present = object.required<bool>("socketPresent").value_or(false),
        .codex_path = object.optional<std::string>("codexPath"),
        .codex_version = object.optional<std::string>("codexVersion"),
        .app_server_version = object.optional<std::string>("appServerVersion"),
        .managed_codex_version = object.present<std::string>("managedCodexVersion"),
        .initialize_ms = object.optional<std::int64_t>("initializeMs"),
        .remote_control = object.optional<RemoteControlFacts>("remoteControl"),
        .account = object.optional<AccountFacts>("account"),
        .rate_limits = object.optional<RateLimitFacts>("rateLimits"),
        .threads = object.optional<ThreadFacts>("threads"),
        .daemon_credential = object.present<DaemonCredentialReport>("daemonCredential"),
        .catalog = object.present<CatalogReport>("catalog"),
        .detail = object.optional<std::string>("detail"),
        .extra = object.extra(),
    });
}

Result<UsageValidation, ProtocolError> usage_validation_from_json(const Json& value) {
    ObjectReader object(value);
    auto profile = object.required<ProfileId>("profile");
    const auto classification = object.required<ValidationClass>("class");
    auto http_status = object.optional<std::uint16_t>("httpStatus");
    auto detail = object.optional<std::string>("detail");
    if (object.error()) {
        return *object.error();
    }
    return UsageValidation{
        .profile = std::move(*profile),
        .classification = *classification,
        .http_status = http_status,
        .detail = std::move(detail),
        .extra = object.extra(),
    };
}

Result<CodexVersionStatus, ProtocolError> codex_version_status_from_json(const Json& value) {
    ObjectReader object(value);
    return object.finish(CodexVersionStatus{
        .cli_version = object.optional<std::string>("cliVersion"),
        .app_server_version = object.optional<std::string>("appServerVersion"),
        .skew = object.optional<bool>("skew"),
        .restart = object.required<bool>("restart").value_or(false),
        .informational = object.optional<std::string>("informational"),
        .extra = object.extra(),
    });
}

Result<HelperEnvelope, ProtocolError> helper_envelope_from_json(const Json& value) {
    ObjectReader object(value);
    return object.finish(HelperEnvelope{
        .op = object.optional<std::string>("op"),
        .ok = object.optional<bool>("ok"),
        .detail = object.optional<std::string>("detail"),
        .fields = object.extra(),
    });
}

Result<NotifyRequest, ProtocolError> notify_request_from_json(const Json& value) {
    ObjectReader object(value);
    return object.finish(NotifyRequest{
        .issue_key = object.required<std::string>("issueKey").value_or(""),
        .title = object.required<std::string>("title").value_or(""),
        .message = object.required<std::string>("message").value_or(""),
        .priority = object.required<NotifyPriority>("priority").value_or(NotifyPriority::default_priority),
        .tags = object.required<std::vector<std::string>>("tags").value_or(std::vector<std::string>{}),
    });
}

Result<RepairStateFacts, ProtocolError> repair_state_facts_from_json(const Json& value) {
    ObjectReader object(value);
    return object.finish(RepairStateFacts{
        .host = object.required<HostId>("host").value_or(HostId::vps),
        .reason = object.required<std::string>("reason").value_or(""),
        .relay_status = object.optional<std::string>("relayStatus"),
        .daemon_credential_stale = object.optional<bool>("daemonCredentialStale"),
        .app_server_version = object.optional<std::string>("appServerVersion"),
        .codex_version = object.optional<std::string>("codexVersion"),
        .daemon_log_tail = object.optional<std::string>("daemonLogTail"),
        .pool_state = object.optional<std::string>("poolState"),
        .recovery_attempts = object.required<std::uint64_t>("recoveryAttempts").value_or(0),
    });
}

HelperRequest::HelperRequest(HelperInvocation invocation,
                             std::optional<std::vector<std::uint8_t>> bytes)
    : invocation_(std::move(invocation)), stdin_(std::move(bytes)) {}

Result<HelperRequest, HelperRequestError> HelperRequest::make(
    HelperInvocation invocation, std::optional<std::vector<std::uint8_t>> bytes) {
    if (bytes && (bytes->size() > MAX_HELPER_STDIN_BYTES ||
                  (!bytes->empty() && is_gateway_service_verb(invocation.verb())))) {
        return HelperRequestError::invalid_request;
    }
    return HelperRequest{std::move(invocation), std::move(bytes)};
}

std::string debug_string(const HelperRequest& request) {
    const auto count = request.stdin_bytes() ? std::to_string(request.stdin_bytes()->size()) : "none";
    return "HelperRequest { invocation: " + std::string(as_str(request.invocation().verb()))
        + ", stdin_bytes: " + count + " }";
}

}  // namespace watchdog::core

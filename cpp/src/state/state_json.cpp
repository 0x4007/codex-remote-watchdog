#include "watchdog/state/state.hpp"

#include "detail.hpp"

#include <algorithm>
#include <concepts>
#include <limits>
#include <utility>

namespace watchdog::state {
namespace {

using core::Json;
using core::JsonObject;

struct InvalidStateJson {};

const JsonObject& expect_object(const Json& value) {
    const auto* object = value.as_object();
    if (!object) {
        throw InvalidStateJson{};
    }
    return *object;
}

template <typename T>
T read_scalar(const Json& value) {
    if constexpr (std::same_as<T, std::string>) {
        if (const auto* text = value.as_string()) {
            return *text;
        }
    } else if constexpr (std::same_as<T, bool>) {
        if (const auto result = value.as_bool()) {
            return *result;
        }
    } else if constexpr (std::same_as<T, std::int64_t>) {
        if (const auto result = value.as_i64()) {
            return *result;
        }
    } else if constexpr (std::unsigned_integral<T>) {
        if (const auto result = value.as_u64(); result && *result <= std::numeric_limits<T>::max()) {
            return static_cast<T>(*result);
        }
    }
    throw InvalidStateJson{};
}

class ObjectReader {
public:
    explicit ObjectReader(const Json& value) : object_(expect_object(value)) {}

    const Json* field(std::string_view key) {
        known_.push_back(key);
        return core::find(object_, key);
    }

    const Json* present(std::string_view key) {
        const auto* value = field(key);
        return value && !value->is_null() ? value : nullptr;
    }

    template <typename T>
    T required(std::string_view key) {
        if (const auto* value = field(key)) {
            return read_scalar<T>(*value);
        }
        throw InvalidStateJson{};
    }

    template <typename T>
    T with_default(std::string_view key, T fallback) {
        const auto* value = field(key);
        return value ? read_scalar<T>(*value) : std::move(fallback);
    }

    template <typename T>
    std::optional<T> optional(std::string_view key) {
        if (const auto* value = present(key)) {
            return read_scalar<T>(*value);
        }
        return std::nullopt;
    }

    [[nodiscard]] JsonObject extra() const {
        JsonObject extra;
        for (const auto& [key, value] : object_) {
            if (std::ranges::find(known_, key) == known_.end()) {
                extra.emplace_back(key, value);
            }
        }
        return extra;
    }

private:
    const JsonObject& object_;
    std::vector<std::string_view> known_;
};

template <typename T, typename Decode>
std::map<std::string, T> read_map(const Json& value, Decode decode) {
    std::map<std::string, T> result;
    for (const auto& [key, item] : expect_object(value)) {
        result.emplace(key, decode(item));
    }
    return result;
}

template <typename T>
Json nullable_scalar(const std::optional<T>& value) {
    return value ? Json(*value) : Json();
}

template <typename Map, typename Encode>
JsonObject json_map(const Map& value, Encode encode) {
    JsonObject result;
    result.reserve(value.size());
    for (const auto& [key, item] : value) {
        result.emplace_back(key, encode(item));
    }
    return result;
}

template <typename Map>
JsonObject json_scalar_map(const Map& value) {
    return json_map(value, [](const auto& entry) { return Json(entry); });
}

void append_extra(JsonObject& object, const JsonObject& extra) {
    auto sorted = core::sorted_json(Json(extra));
    for (auto& [key, value] : *sorted.as_object()) {
        object.emplace_back(std::move(key), std::move(value));
    }
}

HostState read_host(const Json& value, std::int64_t now_ms) {
    // Legacy states can omit either host or store a non-object placeholder.
    if (!value.as_object()) {
        return fresh_host_state(now_ms);
    }
    ObjectReader host(value);
    return {
        .next_due_ms = host.with_default("nextDueMs", now_ms),
        .last_check_ms = host.optional<std::int64_t>("lastCheckMs"),
        .last_status = host.with_default("lastStatus", std::string("pending")),
        .relay = host.optional<std::string>("relay"),
        .consecutive_failures = host.with_default<std::uint64_t>("consecutiveFailures", 0),
        .consecutive_unobservable_failures =
            host.with_default<std::uint32_t>("consecutiveUnobservableFailures", 0),
        .consecutive_relay_errored = host.with_default<std::uint32_t>("consecutiveRelayErrored", 0),
        .last_recovery_ms = host.optional<std::int64_t>("lastRecoveryMs"),
        .last_daemon_restart_ms = host.optional<std::int64_t>("lastDaemonRestartMs"),
        .last_update_ms = host.optional<std::int64_t>("lastUpdateMs"),
        .update_failures = host.with_default<std::uint32_t>("updateFailures", 0),
        .installed_version = host.optional<std::string>("installedVersion"),
        .gateway = host.optional<std::string>("gateway"),
        .gateway_fingerprint = host.optional<std::string>("gatewayFingerprint"),
        .gateway_attempt_ms = host.optional<std::int64_t>("gatewayAttemptMs"),
        .gateway_outcome = host.optional<std::string>("gatewayOutcome"),
        .gateway_outage_since_ms = host.optional<std::int64_t>("gatewayOutageSinceMs"),
        .gateway_outage_alerted = host.optional<bool>("gatewayOutageAlerted"),
        .gateway_unhealthy_cycles = host.with_default<std::uint32_t>("gatewayUnhealthyCycles", 0),
        .gateway_ensure_attempt_ms = host.optional<std::int64_t>("gatewayEnsureAttemptMs"),
        .gateway_restart_attempt_ms = host.optional<std::int64_t>("gatewayRestartAttemptMs"),
        .gateway_ensure_pending = host.optional<std::string>("gatewayEnsurePending"),
        .gateway_ensure_detail = host.optional<std::string>("gatewayEnsureDetail"),
        .gateway_unit_state = host.optional<std::string>("gatewayUnitState"),
        .extra = host.extra(),
    };
}

Json encode_host(const HostState& host) {
    JsonObject object{
        {"nextDueMs", host.next_due_ms},
        {"lastCheckMs", nullable_scalar(host.last_check_ms)},
        {"lastStatus", host.last_status},
        {"relay", nullable_scalar(host.relay)},
        {"consecutiveFailures", host.consecutive_failures},
    };
    if (host.consecutive_unobservable_failures != 0) {
        object.emplace_back("consecutiveUnobservableFailures", host.consecutive_unobservable_failures);
    }
    if (host.consecutive_relay_errored != 0) {
        object.emplace_back("consecutiveRelayErrored", host.consecutive_relay_errored);
    }
    object.emplace_back("lastRecoveryMs", nullable_scalar(host.last_recovery_ms));
    object.emplace_back("lastDaemonRestartMs", nullable_scalar(host.last_daemon_restart_ms));
    object.emplace_back("lastUpdateMs", nullable_scalar(host.last_update_ms));
    object.emplace_back("updateFailures", host.update_failures);
    object.emplace_back("installedVersion", nullable_scalar(host.installed_version));
    object.emplace_back("gateway", nullable_scalar(host.gateway));
    object.emplace_back("gatewayFingerprint", nullable_scalar(host.gateway_fingerprint));
    object.emplace_back("gatewayAttemptMs", nullable_scalar(host.gateway_attempt_ms));
    object.emplace_back("gatewayOutcome", nullable_scalar(host.gateway_outcome));
    if (host.gateway_outage_since_ms) {
        object.emplace_back("gatewayOutageSinceMs", *host.gateway_outage_since_ms);
    }
    if (host.gateway_outage_alerted) {
        object.emplace_back("gatewayOutageAlerted", *host.gateway_outage_alerted);
    }
    if (host.gateway_unhealthy_cycles != 0) {
        object.emplace_back("gatewayUnhealthyCycles", host.gateway_unhealthy_cycles);
    }
    if (host.gateway_ensure_attempt_ms) {
        object.emplace_back("gatewayEnsureAttemptMs", *host.gateway_ensure_attempt_ms);
    }
    if (host.gateway_restart_attempt_ms) {
        object.emplace_back("gatewayRestartAttemptMs", *host.gateway_restart_attempt_ms);
    }
    if (host.gateway_ensure_pending) {
        object.emplace_back("gatewayEnsurePending", *host.gateway_ensure_pending);
    }
    if (host.gateway_ensure_detail) {
        object.emplace_back("gatewayEnsureDetail", *host.gateway_ensure_detail);
    }
    if (host.gateway_unit_state) {
        object.emplace_back("gatewayUnitState", *host.gateway_unit_state);
    }
    append_extra(object, host.extra);
    return object;
}

RepairAgentState read_repair_agent(const Json& value) {
    ObjectReader agent(value);
    return {
        agent.required<std::int64_t>("lastMs"),
        agent.required<std::string>("runner"),
        agent.required<std::string>("outcome"),
        agent.extra(),
    };
}

Json encode_repair_agent(const RepairAgentState& agent) {
    JsonObject object{{"lastMs", agent.last_ms}, {"runner", agent.runner}, {"outcome", agent.outcome}};
    append_extra(object, agent.extra);
    return object;
}

RepairAttemptState read_repair_attempt(const Json& value) {
    ObjectReader attempt(value);
    return {
        attempt.required<std::int64_t>("lastMs"),
        attempt.required<std::string>("runner"),
        attempt.required<std::string>("outcome"),
        attempt.with_default<std::uint32_t>("consecutiveDecisionFailures", 0),
        attempt.with_default("decisionFailureAlerted", false),
        attempt.extra(),
    };
}

Json encode_repair_attempt(const RepairAttemptState& attempt) {
    JsonObject object{{"lastMs", attempt.last_ms}, {"runner", attempt.runner}, {"outcome", attempt.outcome}};
    if (attempt.consecutive_decision_failures != 0) {
        object.emplace_back("consecutiveDecisionFailures", attempt.consecutive_decision_failures);
    }
    if (attempt.decision_failure_alerted) {
        object.emplace_back("decisionFailureAlerted", true);
    }
    append_extra(object, attempt.extra);
    return object;
}

ReleaseCheckState read_release(const Json& value) {
    ObjectReader release(value);
    return {
        release.required<std::int64_t>("checkedMs"),
        release.optional<std::string>("latest"),
        release.extra(),
    };
}

Json encode_release(const ReleaseCheckState& release) {
    JsonObject object{{"checkedMs", release.checked_ms}, {"latest", nullable_scalar(release.latest)}};
    append_extra(object, release.extra);
    return object;
}

AccessOwnerHost read_access_owner_host(const std::string& value) {
    for (const auto host : {AccessOwnerHost::vps, AccessOwnerHost::mac, AccessOwnerHost::pi}) {
        if (as_str(host) == value) {
            return host;
        }
    }
    throw InvalidStateJson{};
}

AccessBinding read_access_binding(const Json& value) {
    ObjectReader binding(value);
    const auto host = read_access_owner_host(binding.required<std::string>("ownerHost"));
    const auto profile = accounts::ProfileId::parse(binding.required<std::string>("ownerProfile"));
    if (!profile || profile->value() != "primary") {
        throw InvalidStateJson{};
    }
    return {
        host,
        *profile,
        binding.required<std::string>("sourceSha256"),
        binding.required<std::string>("leafSha256"),
        binding.required<std::string>("accountIdHash"),
        binding.required<std::string>("userIdHash"),
        binding.extra(),
    };
}

Json encode_access_binding(const AccessBinding& binding) {
    JsonObject object{
        {"ownerHost", as_str(binding.owner_host)},
        {"ownerProfile", binding.owner_profile.value()},
        {"sourceSha256", binding.source_sha256},
        {"leafSha256", binding.leaf_sha256},
        {"accountIdHash", binding.account_id_hash},
        {"userIdHash", binding.user_id_hash},
    };
    append_extra(object, binding.extra);
    return object;
}

std::optional<std::map<std::string, AccessBinding>> read_access_owners(const Json* value) {
    if (!value || !value->as_object()) {
        return std::nullopt;
    }
    std::map<std::string, AccessBinding> kept;
    for (const auto& [key, item] : *value->as_object()) {
        if (key != "vps:primary" && key != "mac:primary" && key != "pi:primary") {
            continue;
        }
        try {
            auto binding = read_access_binding(item);
            if (binding.has_valid_shape()) {
                kept.emplace(key, std::move(binding));
            }
        } catch (const InvalidStateJson&) {
            // Invalid owner bindings are discarded independently.
        }
    }
    return kept;
}

SharingReceipt read_sharing_receipt(const Json& value) {
    ObjectReader receipt(value);
    return {
        receipt.required<std::string>("shareOutcome"),
        receipt.required<std::int64_t>("shareMs"),
        receipt.optional<std::string>("owner"),
        receipt.optional<std::string>("poolOutcome"),
        receipt.optional<std::int64_t>("poolMs"),
        receipt.optional<std::string>("poolReason"),
        receipt.extra(),
    };
}

Json encode_sharing_receipt(const SharingReceipt& receipt) {
    JsonObject object{
        {"shareOutcome", receipt.share_outcome},
        {"shareMs", receipt.share_ms},
        {"owner", nullable_scalar(receipt.owner)},
        {"poolOutcome", nullable_scalar(receipt.pool_outcome)},
        {"poolMs", nullable_scalar(receipt.pool_ms)},
        {"poolReason", nullable_scalar(receipt.pool_reason)},
    };
    append_extra(object, receipt.extra);
    return object;
}

std::map<std::string, std::int64_t> read_timestamp_map(const Json* value) {
    std::map<std::string, std::int64_t> kept;
    if (value && value->as_object()) {
        for (const auto& [key, item] : *value->as_object()) {
            if (const auto at = item.as_i64(); at && *at > 0) {
                kept.emplace(key, *at);
            }
        }
    }
    return kept;
}

void migrate_repair_attempts(WatchdogState& state) {
    if (state.repair_attempts) {
        return;
    }
    auto& attempts = state.repair_attempts.emplace();
    if (state.repair_agent && state.repair_agent->last_ms > 0) {
        const auto& agent = *state.repair_agent;
        for (const auto host : core::HOST_ORDER) {
            for (const auto fault : FIXED_REPAIR_FAULTS) {
                attempts.emplace(repair_attempt_key(host, fault),
                                 RepairAttemptState{agent.last_ms, agent.runner, agent.outcome, 0, false, {}});
            }
        }
    }
}

Json encode_validation(const ValidationCacheEntry& entry) {
    return JsonObject{
        {"sha256", entry.sha256},
        {"class", core::as_str(entry.classification)},
        {"httpStatus", nullable_scalar(entry.http_status)},
        {"detail", nullable_scalar(entry.detail)},
        {"checkedMs", entry.checked_ms},
    };
}

std::optional<ValidationCacheEntry> read_validation(const Json& value) {
    const auto* sha = value.get("sha256");
    const auto* classification = value.get("class");
    const auto* time = value.get("checkedMs");
    const auto* sha_text = sha ? sha->as_string() : nullptr;
    const auto* class_text = classification ? classification->as_string() : nullptr;
    const auto checked_ms = time ? time->as_i64() : std::nullopt;
    const auto parsed_class = class_text ? core::parse_validation_class(*class_text) : std::nullopt;
    if (!sha_text || !checked_ms || !parsed_class) {
        return std::nullopt;
    }

    std::optional<std::uint16_t> http_status;
    if (const auto* http = value.get("httpStatus")) {
        if (const auto number = http->as_u64(); number && std::in_range<std::uint16_t>(*number)) {
            http_status = static_cast<std::uint16_t>(*number);
        }
    }
    const auto* detail = value.get("detail");
    const auto* text = detail ? detail->as_string() : nullptr;
    return ValidationCacheEntry{
        *sha_text,
        *parsed_class,
        http_status,
        text ? std::optional(*text) : std::nullopt,
        *checked_ms,
    };
}

}  // namespace

core::Json to_json(const WatchdogState& state) {
    JsonObject hosts{{"vps", encode_host(state.hosts.vps)}, {"mac", encode_host(state.hosts.mac)}};
    append_extra(hosts, state.hosts.extra);

    JsonObject object{
        {"version", state.version},
        {"updatedMs", state.updated_ms},
        {"hosts", std::move(hosts)},
        {"pins", json_scalar_map(state.pins)},
    };
    if (state.access_owners) {
        object.emplace_back("accessOwners", json_map(*state.access_owners, encode_access_binding));
    }
    object.emplace_back("repairAgent", state.repair_agent ? encode_repair_agent(*state.repair_agent) : Json());
    if (state.repair_attempts) {
        object.emplace_back("repairAttempts", json_map(*state.repair_attempts, encode_repair_attempt));
    }
    object.emplace_back("credentialAlerts", json_scalar_map(state.credential_alerts));
    object.emplace_back("refreshAttempts", json_scalar_map(state.refresh_attempts));
    object.emplace_back("release", state.release ? encode_release(*state.release) : Json());
    if (state.sharing_receipts) {
        object.emplace_back("sharingReceipts", json_map(*state.sharing_receipts, encode_sharing_receipt));
    }
    append_extra(object, state.extra);
    return object;
}

core::Result<WatchdogState, StateError> decode_watchdog_state(const Json& root, std::int64_t now_ms) {
    const auto canonical = core::sorted_json(root);
    const auto* raw_version = canonical.get("version");
    const auto version = raw_version ? raw_version->as_u64().value_or(0) : 0;
    if (version != STATE_VERSION) {
        return StateError{StateErrorKind::unsupported_version, {}, version};
    }
    ObjectReader object(canonical);
    static_cast<void>(object.field("version"));
    const auto* raw_hosts = object.field("hosts");
    if (!raw_hosts || !raw_hosts->as_object()) {
        return StateError{StateErrorKind::missing_hosts};
    }
    try {
        auto state = fresh_state(now_ms);
        state.updated_ms = object.with_default("updatedMs", now_ms);
        ObjectReader hosts(*raw_hosts);
        for (const auto host : core::HOST_ORDER) {
            if (const auto* entry = hosts.field(core::as_str(host))) {
                state.hosts.at(host) = read_host(*entry, now_ms);
            }
        }
        state.hosts.extra = hosts.extra();
        if (const auto* raw = object.field("pins")) {
            state.pins = read_map<std::string>(*raw, read_scalar<std::string>);
        }
        state.access_owners = read_access_owners(object.field("accessOwners"));
        if (const auto* raw = object.present("repairAgent")) {
            state.repair_agent = read_repair_agent(*raw);
        }
        if (const auto* raw = object.present("repairAttempts")) {
            state.repair_attempts = read_map<RepairAttemptState>(*raw, read_repair_attempt);
        }
        state.credential_alerts = read_timestamp_map(object.field("credentialAlerts"));
        state.refresh_attempts = read_timestamp_map(object.field("refreshAttempts"));
        if (const auto* raw = object.present("release")) {
            state.release = read_release(*raw);
        }
        if (const auto* raw = object.present("sharingReceipts")) {
            state.sharing_receipts = read_map<SharingReceipt>(*raw, read_sharing_receipt);
        }
        state.extra = object.extra();
        migrate_repair_attempts(state);
        return state;
    } catch (const InvalidStateJson&) {
        return StateError{StateErrorKind::json};
    }
}

core::Result<ValidationCache, StateError> read_validation_cache(const std::filesystem::path& root) {
    const auto body = detail::read_file(root / "validation.json", true);
    if (!body) {
        if (body.error() == std::errc::no_such_file_or_directory) {
            return ValidationCache{};
        }
        return StateError{StateErrorKind::io, body.error()};
    }
    const auto value = core::parse_json(*body);
    if (!value || !value->as_object()) {
        return ValidationCache{};
    }
    auto entries = core::sorted_json(*value);
    ValidationCache cache;
    for (auto& [key, raw] : *entries.as_object()) {
        if (auto entry = read_validation(raw)) {
            cache.emplace(std::move(key), std::move(*entry));
        }
    }
    return cache;
}

core::Result<void, StateError> write_validation_cache(const std::filesystem::path& root,
                                                      const ValidationCache& cache) {
    const auto directory = detail::create_private_directory(root);
    if (!directory) {
        return StateError{StateErrorKind::io, directory.error()};
    }
    std::vector<ValidationCache::const_iterator> ranked;
    ranked.reserve(cache.size());
    for (auto entry = cache.begin(); entry != cache.end(); ++entry) {
        ranked.push_back(entry);
    }
    std::stable_sort(ranked.begin(), ranked.end(), [](auto left, auto right) {
        return left->second.checked_ms > right->second.checked_ms;
    });
    ranked.resize(std::min(ranked.size(), VALIDATION_CACHE_ENTRIES));
    std::ranges::sort(ranked, {}, [](auto entry) -> const std::string& { return entry->first; });
    JsonObject object;
    for (const auto entry : ranked) {
        object.emplace_back(entry->first, encode_validation(entry->second));
    }
    const auto body = core::serialize_json(object);
    if (!core::valid_utf8(body)) {
        return StateError{StateErrorKind::json};
    }
    const auto write = detail::atomic_write(root / "validation.json", body, "validation.json", true);
    if (!write) {
        return StateError{StateErrorKind::io, write.error()};
    }
    return {};
}

}  // namespace watchdog::state

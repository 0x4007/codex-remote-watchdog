#include "watchdog/controller/model.hpp"
#include "text.hpp"

#include <algorithm>
#include <array>

namespace watchdog::controller {
namespace {

using core::Json;
using core::JsonArray;
using core::JsonObject;
using namespace std::literals;

std::optional<std::string> text(const Json* value) {
    if (value && value->as_string()) return *value->as_string();
    return std::nullopt;
}

std::optional<std::string> text(const Json& object, std::string_view key) {
    return text(object.get(key));
}

std::optional<std::uint64_t> number(const Json& object, std::string_view key) {
    const auto* value = object.get(key);
    return value ? value->as_u64() : std::nullopt;
}

std::optional<std::int64_t> timestamp(const Json& object, std::string_view key) {
    const auto* value = object.get(key);
    return value ? value->as_i64() : std::nullopt;
}

std::optional<bool> boolean(const Json& object, std::string_view key) {
    const auto* value = object.get(key);
    return value ? value->as_bool() : std::nullopt;
}

std::optional<std::uint16_t> http_status(const Json& object, std::string_view key) {
    const auto n = number(object, key);
    if (!n || *n > UINT16_MAX) return std::nullopt;
    return static_cast<std::uint16_t>(*n);
}

std::optional<std::string> hex(const Json& object, std::string_view key, std::size_t length) {
    auto s = text(object, key);
    if (!s || s->size() != length || s->find_first_not_of("0123456789abcdef") != s->npos) {
        return std::nullopt;
    }
    return s;
}

std::optional<std::string> owner_home(const Json& value) {
    auto s = text(value, "nativeOwnerCodexHome");
    return s && s->starts_with('/') ? s : std::nullopt;
}

JsonObject extras(const Json& value, std::initializer_list<std::string_view> known) {
    JsonObject extra;
    for (const auto& [key, item] : *value.as_object()) {
        if (std::find(known.begin(), known.end(), key) == known.end()) extra.emplace_back(key, item);
    }
    return *core::sorted_json(extra).as_object();
}

std::vector<std::uint64_t> numbers(const Json* value) {
    std::vector<std::uint64_t> result;
    if (value && value->as_array()) {
        for (const auto& entry : *value->as_array()) {
            if (auto n = entry.as_u64()) result.push_back(*n);
        }
    }
    return result;
}

constexpr std::array gateway_names{
    "ok"sv, "not_applicable"sv, "unknown"sv, "unavailable"sv, "loopback_only"sv,
    "auth_mismatch"sv, "stale_definition"sv, "unsafe_plist"sv, "job_unknown"sv,
};
constexpr std::array listener_names{"ok"sv, "loopback_only"sv, "absent"sv, "unreachable"sv, "unknown"sv};

template<typename Enum, std::size_t N>
std::optional<Enum> enum_field(const Json& value, std::string_view key,
                               const std::array<std::string_view, N>& names) {
    const auto* field = value.get(key);
    if (!field || !field->as_string()) return std::nullopt;
    const auto found = std::ranges::find(names, *field->as_string());
    if (found == names.end()) return std::nullopt;
    return static_cast<Enum>(found - names.begin());
}

std::optional<GatewayAuthFacts> gateway_auth_facts(const Json& value) {
    const auto expected = enum_field<GatewayAuthExpectation>(
        value, "expected", std::array{"local_no_auth"sv, "auth_required"sv});
    const auto state = enum_field<GatewayAuthState>(
        value, "state", std::array{"ok"sv, "mismatch"sv, "unknown"sv});
    if (!expected || !state) return std::nullopt;
    return GatewayAuthFacts{*expected, *state, http_status(value, "status"), text(value, "detail"),
                            extras(value, {"expected", "state", "status", "detail"})};
}

std::optional<GatewayAccountHealth> account_health(const Json& value) {
    const auto* slots = value.get("slots");
    if (!slots || !slots->as_array()) return std::nullopt;
    GatewayAccountHealth result{
        enum_field<AccountHealthState>(value, "state", std::array{"ok"sv, "auth_failed"sv})
            .value_or(AccountHealthState::unknown),
        {}, text(value, "detail")};
    for (const auto& entry : *slots->as_array()) {
        const auto slot = number(entry, "slot");
        if (!slot) continue;
        result.slots.push_back({
            *slot, hex(entry, "accountIdHash", 16),
            enum_field<AccountSlotState>(entry, "state", std::array{"available"sv, "unauthorized"sv})
                .value_or(AccountSlotState::unknown),
            boolean(entry, "nativeOwnerKnown").value_or(false), owner_home(entry)});
    }
    return result;
}

std::optional<core::ProfileId> profile_id(const Json& value) {
    auto name = text(value, "profile");
    return name ? core::ProfileId::parse(*name) : std::nullopt;
}

ValidationVerdict verdict(const Json& value) {
    const auto name = text(value, "class");
    const auto classification = name ? core::parse_validation_class(*name) : std::nullopt;
    return {classification.value_or(core::ValidationClass::unknown),
            http_status(value, "httpStatus"), text(value, "detail")};
}

CycleObservation observe_operation(const core::HelperRun& run, core::Verb expected,
                                   std::optional<core::HostId> host = {}) {
    CycleObservation parsed;
    auto& observed = parsed.observation;
    if (run.process.code == 255) {
        observed.status = core::ProbeStatus::unreachable;
        return parsed;
    }
    if (!process_success(run)) return parsed;
    const auto envelope = envelope_of(run);
    if (!envelope || envelope->op != core::as_str(expected) || !envelope->ok.has_value()) return parsed;
    const auto& fields = envelope->fields;
    const auto* version = core::find(fields, "protocolVersion");
    if (version && version->as_u64() != core::NATIVE_PROTOCOL_VERSION) return parsed;
    const auto* raw = core::find(fields, "report");
    if (!raw) return parsed;
    auto report = core::probe_report_from_json(*raw);
    if (!report) return parsed;

    parsed.aggregate_ok = envelope->ok;
    observed.report = std::move(*report);
    observed.status = core::classify_probe({run.process.code, run.process.timed_out, observed.report});
    observed.profiles = parse_profiles(core::find(fields, "profiles"));
    if (const auto* list = core::find(fields, "validations"); list && list->as_array()) {
        for (const auto& item : *list->as_array()) {
            if (auto id = profile_id(item)) observed.validations.insert_or_assign(*id, verdict(item));
        }
    }
    const auto* reported_host = core::find(fields, "host");
    if (const auto* gateway = core::find(fields, "gateway");
        gateway && (!host || !reported_host || text(reported_host) == core::as_str(*host))) {
        observed.gateway = parse_gateway(*gateway);
    }
    if (const auto* pool = core::find(fields, "pool")) observed.pool = parse_pool(*pool);
    if (const auto* list = core::find(fields, "poolLineage"); list && list->as_array()) {
        for (const auto& item : *list->as_array()) {
            const auto slot = number(item, "slot");
            const auto id = profile_id(item);
            if (slot && id) observed.pool_lineage.push_back({*slot, *id});
        }
    }
    if (const auto* verbs = core::find(fields, "verbs"); verbs && verbs->as_array()) {
        observed.verbs.emplace();
        for (const auto& v : *verbs->as_array()) {
            if (v.as_string()) observed.verbs->push_back(*v.as_string());
        }
    }
    observed.credential_policy = text(core::find(fields, "credentialPolicy"));
    observed.access_sharing = text(core::find(fields, "accessSharing"));
    if (const auto* auth = core::find(fields, "gatewayAuth")) {
        if (auto s = text(*auth, "state")) {
            observed.gateway_auth = GatewayAuthDiagnostic{
                std::move(*s), numbers(auth->get("failedSlots")), numbers(auth->get("driftSlots")),
                text(*auth, "detail")};
        }
    }
    return parsed;
}

}  // namespace

ValidationVerdict ValidationVerdict::unknown(std::string detail) {
    return {core::ValidationClass::unknown, std::nullopt, std::move(detail)};
}
ValidationVerdict ValidationVerdict::invalid(std::string detail) {
    return {core::ValidationClass::invalid, std::nullopt, std::move(detail)};
}

const ProfileSummary* Observation::profile(const core::ProfileId& id) const {
    const auto found = std::ranges::find(profiles, id, &ProfileSummary::profile);
    return found == profiles.end() ? nullptr : &*found;
}
const ValidationVerdict* Observation::validation(const core::ProfileId& id) const {
    const auto found = validations.find(id);
    return found == validations.end() ? nullptr : &found->second;
}
bool Observation::silent_profile(const core::ProfileId& id) const {
    const auto* entry = profile(id);
    return entry ? entry->silent : id.value() == "pavlovcik";
}
std::optional<std::string_view> Observation::relay_status() const {
    if (!report || !report->remote_control) return std::nullopt;
    return report->remote_control->status;
}

std::string_view as_str(PoolState value) {
    switch (value) {
        case PoolState::ok: return "ok";
        case PoolState::dead_slot: return "dead_slot";
        case PoolState::unknown: return "unknown";
    }
    return "unknown";
}
std::string_view as_str(GatewayStatus value) { return gateway_names.at(static_cast<std::size_t>(value)); }
std::string_view as_str(GatewayListenerState value) { return listener_names.at(static_cast<std::size_t>(value)); }

CycleObservation observe_host(const core::HelperRun& run, std::optional<core::HostId> host) {
    return observe_operation(run, core::Verb::cycle, host);
}
CycleObservation observe_probe(const core::HelperRun& run) { return observe_operation(run, core::Verb::probe); }
Observation observation_for(core::ExecutionTarget target, CycleObservation parsed) {
    parsed.observation.target = target;
    auto& gateway = parsed.observation.gateway;
    // Helpers predating the lsof fix can still report an outage alongside a successful /health.
    if (target.remote_host() == core::HostId::vps && gateway && gateway->health == 200 &&
        gateway->status == GatewayStatus::unavailable && gateway->listener == GatewayListenerState::absent) {
        gateway->status = GatewayStatus::ok;
    }
    return std::move(parsed.observation);
}
Observation failed_observation(core::ExecutionTarget target, core::ProbeStatus status) {
    Observation observation;
    observation.target = target;
    observation.status = status;
    return observation;
}
core::ProbeStatus status_for_runtime_error(core::RuntimeError error) {
    if (error == core::RuntimeError::deadline) return core::ProbeStatus::timeout;
    if (error == core::RuntimeError::transport) return core::ProbeStatus::unreachable;
    return core::ProbeStatus::helper_error;
}
std::vector<ProfileSummary> inspect_profiles(const core::HelperRun& run) {
    auto envelope = envelope_of(run);
    return parse_profiles(envelope ? core::find(envelope->fields, "profiles") : nullptr);
}

std::optional<core::HelperEnvelope> envelope_of(const core::HelperRun& run) {
    if (run.envelope) return run.envelope;
    auto value = last_json_value(run.process.stdout_bytes);
    if (!value) return std::nullopt;
    auto envelope = core::helper_envelope_from_json(*value);
    if (!envelope) return std::nullopt;
    return std::move(*envelope);
}

std::optional<Json> last_json_value(std::span<const std::uint8_t> bytes) {
    if (bytes.empty()) return std::nullopt;
    std::string_view input(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    if (!core::valid_utf8(input)) return std::nullopt;
    input = trim_whitespace(input);
    const auto pos = input.rfind('\n');
    const auto line = trim_whitespace(pos == input.npos ? input : input.substr(pos + 1));
    const auto value = core::parse_json(line);
    if (!value) return std::nullopt;
    return core::sorted_json(*value);
}

bool process_success(const core::HelperRun& run) {
    return run.process.code == 0 && !run.process.timed_out && !run.process.stdout_truncated;
}

bool response_ok(const core::HelperRun& run, core::Verb verb) {
    if (!process_success(run)) return false;
    const auto envelope = envelope_of(run);
    return envelope && (!envelope->op || *envelope->op == core::as_str(verb)) && envelope->ok != false;
}

bool response_ok_true(const core::HelperRun& run, core::Verb verb) {
    if (!process_success(run)) return false;
    const auto envelope = envelope_of(run);
    return envelope && (!envelope->op || *envelope->op == core::as_str(verb)) && envelope->ok == true;
}

std::optional<GatewayEvaluation> parse_gateway(const Json& value) {
    const auto status = enum_field<GatewayStatus>(value, "status", gateway_names);
    if (!status) return std::nullopt;
    const auto* auth = value.get("auth");
    return GatewayEvaluation{*status, boolean(value, "applicable"), boolean(value, "reachable"),
        enum_field<GatewayListenerState>(value, "listener", listener_names).value_or(GatewayListenerState::unknown),
        http_status(value, "health"), text(value, "unitState"),
        auth ? gateway_auth_facts(*auth) : std::nullopt,
        boolean(value, "plistTrusted"), boolean(value, "jobFailedOrNotRunning"),
        boolean(value, "staleDefinition"), boolean(value, "recoveryEligible").value_or(false),
        text(value, "fingerprint"), text(value, "detail"),
        extras(value, {"status", "applicable", "reachable", "listener", "health", "unitState", "auth", "plistTrusted",
                       "jobFailedOrNotRunning", "staleDefinition", "recoveryEligible", "fingerprint", "detail"})};
}

std::optional<PoolFacts> parse_pool(const Json& value) {
    if (!value.as_object()) return std::nullopt;
    const auto* auth = value.get("authHealth");
    PoolFacts pool{enum_field<PoolState>(value, "state", std::array{"ok"sv, "dead_slot"sv}).value_or(PoolState::unknown),
                   text(value, "source"), number(value, "accountCount"), numbers(value.get("deadSlots")), {},
                   boolean(value, "empty").value_or(false), text(value, "detail"),
                   auth ? account_health(*auth) : std::nullopt};
    std::ranges::sort(pool.dead_slots);
    if (const auto* slots = value.get("slots"); slots && slots->as_array()) {
        for (const auto& entry : *slots->as_array()) {
            if (!entry.as_object()) continue;
            pool.slots.push_back({number(entry, "slot"), boolean(entry, "expired"),
                boolean(entry, "refreshRecommended"), hex(entry, "refreshSha256", 64), owner_home(entry)});
        }
    }
    return pool;
}

std::optional<state::AccessBinding> decode_access_binding(const Json& value) {
    const auto host = text(value, "ownerHost");
    auto profile = text(value, "ownerProfile");
    auto source = hex(value, "sourceSha256", 64);
    auto leaf = hex(value, "leafSha256", 64);
    auto account = hex(value, "accountIdHash", 16);
    auto user = hex(value, "userIdHash", 16);
    if (!host || profile != "primary" || !source || !leaf || !account || !user) return std::nullopt;
    for (auto owner : {state::AccessOwnerHost::vps, state::AccessOwnerHost::mac, state::AccessOwnerHost::pi}) {
        if (*host != state::as_str(owner)) continue;
        state::AccessBinding binding{owner, *core::ProfileId::parse(*profile), std::move(*source),
            std::move(*leaf), std::move(*account), std::move(*user),
            extras(value, {"ownerHost", "ownerProfile", "sourceSha256", "leafSha256", "accountIdHash", "userIdHash"})};
        if (binding.has_valid_shape()) return binding;
    }
    return std::nullopt;
}

std::vector<ProfileSummary> parse_profiles(const Json* value) {
    std::vector<ProfileSummary> profiles;
    if (!value || !value->as_array()) return profiles;
    for (const auto& entry : *value->as_array()) {
        const auto id = profile_id(entry);
        if (!id) continue;
        const auto* owner = entry.get("accessOwner");
        profiles.push_back({*id, boolean(entry, "exists").value_or(false), text(entry, "mode"),
            number(entry, "sizeBytes"), hex(entry, "sha256", 64), hex(entry, "accountIdHash", 16),
            boolean(entry, "hasRefreshToken").value_or(false), timestamp(entry, "accessExpiresMs"),
            timestamp(entry, "lastRefreshMs"),
            enum_field<ProfileAuthMode>(entry, "authMode", std::array{"chatgpt"sv, "chatgptAuthTokens"sv}),
            hex(entry, "userIdHash", 16), hex(entry, "leafSha256", 64),
            owner ? decode_access_binding(*owner) : std::nullopt,
            boolean(entry, "silent").value_or(id->value() == "pavlovcik")});
    }
    return profiles;
}

ValidationVerdict parse_validation_result(const core::HelperEnvelope& envelope) {
    const auto* raw = core::find(envelope.fields, "result");
    if (!raw || !raw->as_object()) return ValidationVerdict::unknown("validation unreadable");
    return verdict(*raw);
}

RefreshFacts parse_refresh_facts(const core::HelperRun& run) {
    const auto envelope = envelope_of(run);
    if (!envelope || envelope->op != "refresh-profile") return {};
    auto result = text(core::find(envelope->fields, "result"));
    if (result != "rotated" && result != "fresh" && result != "failed" && result != "deferred") {
        result.reset();
    }
    return {result, text(core::find(envelope->fields, "mode")),
            envelope->detail ? envelope->detail : text(core::find(envelope->fields, "detail"))};
}

std::optional<Json> reply_json(const core::HttpReply& reply) {
    if (reply.truncated || reply.body.empty()) return std::nullopt;
    auto value = core::parse_json({reinterpret_cast<const char*>(reply.body.data()), reply.body.size()});
    if (!value) return std::nullopt;
    return core::sorted_json(*value);
}

}  // namespace watchdog::controller

#include "watchdog/gateway/health.hpp"

#include "detail.hpp"

#include <algorithm>
#include <set>

namespace watchdog::gateway {
namespace {

using core::Json;
using core::JsonArray;
using core::JsonObject;
using detail::nullable;
using detail::text_is;

std::optional<bool> read_bool(const Json* value) {
    return value ? value->as_bool() : std::nullopt;
}

std::optional<std::int64_t> read_int(const Json* value) {
    return value ? value->as_i64() : std::nullopt;
}

std::optional<std::uint64_t> read_nonnegative(const Json* value) {
    const auto number = read_int(value);
    return number && *number >= 0 ? std::optional(static_cast<std::uint64_t>(*number)) : std::nullopt;
}

std::optional<std::string> read_text(const Json* value) {
    const auto* text = detail::string_at(value);
    return text && !detail::trim(*text).empty() ? std::optional(*text) : std::nullopt;
}

std::optional<std::string> read_digest(const Json* value, std::size_t length = 64) {
    const auto* digest = detail::string_at(value);
    return digest && digest->size() == length && detail::lower_hex(*digest)
        ? std::optional(*digest) : std::nullopt;
}

std::optional<std::string> read_home(const Json* value) {
    auto home = read_text(value);
    return home && home->starts_with('/') ? std::move(home) : std::nullopt;
}

const JsonArray* array_at(const Json* value) {
    return value ? value->as_array() : nullptr;
}

template <typename Predicate>
const Json* unique_match(const JsonArray& entries, Predicate predicate) {
    const Json* match = nullptr;
    for (const auto& entry : entries) {
        if (predicate(entry)) {
            if (match) {
                return nullptr;
            }
            match = &entry;
        }
    }
    return match;
}

bool consistent_slots(const std::vector<GatewayAccountHealthSlot>& slots, std::size_t raw_size) {
    if (slots.size() != raw_size) {
        return false;
    }
    std::set<std::uint64_t> unique;
    for (const auto& slot : slots) {
        if (!unique.insert(slot.slot).second) {
            return false;
        }
    }
    return true;
}

GatewayAccountHealth account_health_from_slots(std::vector<GatewayAccountHealthSlot> slots) {
    if (std::ranges::any_of(slots, [](const auto& slot) {
            return slot.state == GatewayAccountSlotState::unauthorized;
        })) {
        return {GatewayAccountHealthState::auth_failed, std::move(slots),
                "gateway account usage returned HTTP 401"};
    }
    if (!slots.empty() && std::ranges::all_of(slots, [](const auto& slot) {
            return slot.state == GatewayAccountSlotState::available;
        })) {
        return {GatewayAccountHealthState::ok, std::move(slots), std::nullopt};
    }
    return {GatewayAccountHealthState::unknown, std::move(slots),
            "gateway account usage was not fully verified"};
}

GatewayAccountSlotState read_slot_state(const Json* value) {
    if (text_is(value, "available")) {
        return GatewayAccountSlotState::available;
    }
    if (text_is(value, "unauthorized")) {
        return GatewayAccountSlotState::unauthorized;
    }
    return GatewayAccountSlotState::unknown;
}

GatewayPoolState read_pool_state(const Json* value) {
    if (text_is(value, "ok")) {
        return GatewayPoolState::ok;
    }
    if (text_is(value, "dead_slot")) {
        return GatewayPoolState::dead_slot;
    }
    return GatewayPoolState::unknown;
}

std::vector<GatewayPoolSlotFacts> read_pool_slots(const JsonArray* values, bool upstream) {
    std::vector<GatewayPoolSlotFacts> slots;
    if (values) {
        for (const auto& entry : *values) {
            if (entry.as_object()) {
                slots.push_back({
                    read_nonnegative(entry.get("slot")),
                    read_bool(entry.get(upstream ? "access_token_expired" : "expired")),
                    read_bool(entry.get(upstream ? "refresh_recommended" : "refreshRecommended")),
                    read_digest(entry.get(upstream ? "refresh_sha256" : "refreshSha256")),
                    read_home(entry.get(upstream ? "native_owner_codex_home" : "nativeOwnerCodexHome")),
                });
            }
        }
    }
    return slots;
}

}  // namespace

std::string_view as_str(GatewayPoolState state) noexcept {
    switch (state) {
    case GatewayPoolState::ok: return "ok";
    case GatewayPoolState::dead_slot: return "dead_slot";
    case GatewayPoolState::unknown: return "unknown";
    }
    return {};
}

std::string_view as_str(GatewayAccountSlotState state) noexcept {
    switch (state) {
    case GatewayAccountSlotState::available: return "available";
    case GatewayAccountSlotState::unauthorized: return "unauthorized";
    case GatewayAccountSlotState::unknown: return "unknown";
    }
    return {};
}

std::string_view as_str(GatewayAccountHealthState state) noexcept {
    switch (state) {
    case GatewayAccountHealthState::ok: return "ok";
    case GatewayAccountHealthState::auth_failed: return "auth_failed";
    case GatewayAccountHealthState::unknown: return "unknown";
    }
    return {};
}

std::string_view as_str(GatewayAuthDiagnosisState state) noexcept {
    switch (state) {
    case GatewayAuthDiagnosisState::ok: return "ok";
    case GatewayAuthDiagnosisState::auth_drift: return "auth_drift";
    case GatewayAuthDiagnosisState::auth_failed: return "auth_failed";
    case GatewayAuthDiagnosisState::unknown: return "unknown";
    }
    return {};
}

Json to_json(const GatewayPoolSlotFacts& facts) {
    return JsonObject{
        {"slot", nullable(facts.slot)},
        {"expired", nullable(facts.expired)},
        {"refreshRecommended", nullable(facts.refresh_recommended)},
        {"refreshSha256", nullable(facts.refresh_sha256)},
        {"nativeOwnerCodexHome", nullable(facts.native_owner_codex_home)},
    };
}

Json to_json(const GatewayPoolFacts& facts) {
    JsonObject fields{
        {"state", as_str(facts.state)},
        {"source", nullable(facts.source)},
        {"accountCount", nullable(facts.account_count)},
        {"deadSlots", detail::json_array(facts.dead_slots, [](auto slot) { return Json(slot); })},
        {"slots", detail::json_array(facts.slots, [](const auto& slot) { return to_json(slot); })},
        {"empty", facts.empty},
        {"detail", nullable(facts.detail)},
    };
    if (facts.auth_health) {
        fields.emplace_back("authHealth", to_json(*facts.auth_health));
    }
    return fields;
}

Json to_json(const GatewayAccountHealthSlot& facts) {
    return JsonObject{
        {"slot", facts.slot},
        {"accountIdHash", nullable(facts.account_id_hash)},
        {"state", as_str(facts.state)},
        {"nativeOwnerKnown", facts.native_owner_known},
        {"nativeOwnerCodexHome", nullable(facts.native_owner_codex_home)},
    };
}

Json to_json(const GatewayAccountHealth& facts) {
    return JsonObject{
        {"state", as_str(facts.state)},
        {"slots", detail::json_array(facts.slots, [](const auto& slot) { return to_json(slot); })},
        {"detail", nullable(facts.detail)},
    };
}

Json to_json(const GatewayAuthDiagnostic& diagnostic) {
    return JsonObject{
        {"state", as_str(diagnostic.state)},
        {"failedSlots", detail::json_array(diagnostic.failed_slots, [](auto slot) { return Json(slot); })},
        {"driftSlots", detail::json_array(diagnostic.drift_slots, [](auto slot) { return Json(slot); })},
        {"detail", nullable(diagnostic.detail)},
    };
}

Json to_json(const PoolLineageMatch& match) {
    return JsonObject{{"slot", match.slot}, {"profile", match.profile.value()}};
}

Json to_json(const GatewayPoolRepairFacts& facts) {
    return JsonObject{{"attempted", facts.attempted}, {"ok", facts.ok}, {"detail", facts.detail}};
}

GatewayAccountHealth unknown_gateway_account_health(std::string detail) {
    return {GatewayAccountHealthState::unknown, {}, std::move(detail)};
}

GatewayAccountHealth parse_gateway_account_health(
    const Json& upstream, const Json& capacity, const Json& identities, std::int64_t now_ms) {
    const auto* auth = upstream.get("auth");
    const auto* accounts = auth ? array_at(auth->get("accounts")) : nullptr;
    const auto* sources = array_at(capacity.get("sources"));
    const auto* identity_data = array_at(identities.get("data"));
    if (!accounts || !sources || !identity_data) {
        return unknown_gateway_account_health("gateway account health metadata was unavailable");
    }
    const bool persisted = text_is(capacity.get("cache_state"), "persisted");
    const auto snapshot_at = read_int(capacity.get("snapshot_at_ms"));
    const auto stale_after = read_int(capacity.get("stale_after_ms"));
    const bool persisted_fresh = persisted && snapshot_at && *snapshot_at > 0
        && *snapshot_at <= now_ms && stale_after
        && now_ms - *snapshot_at < GATEWAY_CAPACITY_READ_FRESH_MS
        && now_ms - *snapshot_at < *stale_after;
    if (!text_is(capacity.get("cache_state"), "live") && !persisted_fresh) {
        return unknown_gateway_account_health("gateway account capacity snapshot was not fresh");
    }
    std::vector<GatewayAccountHealthSlot> slots;
    for (const auto& raw : *accounts) {
        const auto slot = read_nonnegative(raw.get("slot"));
        if (!slot || *slot == 0) {
            continue;
        }
        const auto* source = unique_match(*sources, [slot](const Json& entry) {
            return text_is(entry.get("source"), "codex") && read_nonnegative(entry.get("slot")) == slot;
        });
        const auto* account = unique_match(*identity_data, [slot](const Json& entry) {
            return read_nonnegative(entry.get("slot")) == slot;
        });
        const bool source_fresh = !persisted || (source
            && read_int(source->get("snapshot_at_ms")) == snapshot_at
            && read_int(source->get("source_observed_at_ms")) == snapshot_at);
        const auto cohort = source ? read_digest(source->get("account_cohort_id")) : std::nullopt;
        const bool same_account = cohort && account
            && read_digest(account->get("account_cohort_id")) == cohort;
        auto identity = same_account ? read_digest(account->get("account_id_hash")) : std::nullopt;
        if (identity) {
            identity->resize(16);
        }
        auto state = GatewayAccountSlotState::unknown;
        if (source && source_fresh) {
            if (text_is(source->get("state"), "unavailable") && read_int(source->get("failure_status")) == 401) {
                state = GatewayAccountSlotState::unauthorized;
            } else if (same_account && text_is(source->get("state"), "available")) {
                state = GatewayAccountSlotState::available;
            }
        }
        const auto* owner_value = raw.get("native_owner_codex_home");
        auto owner_home = read_home(owner_value);
        const bool owner_known = (owner_value && owner_value->is_null()) || owner_home.has_value();
        slots.push_back({*slot, std::move(identity), state, owner_known, std::move(owner_home)});
    }
    const auto count = read_nonnegative(auth->get("account_count"));
    if (!consistent_slots(slots, accounts->size()) || !count || *count != slots.size()) {
        return unknown_gateway_account_health("gateway account slot metadata was inconsistent");
    }
    return account_health_from_slots(std::move(slots));
}

GatewayAccountHealth read_gateway_account_health(const Json& value) {
    const auto* raw_slots = array_at(value.get("slots"));
    if (!raw_slots) {
        return unknown_gateway_account_health("gateway account health was not reported");
    }
    std::vector<GatewayAccountHealthSlot> slots;
    for (const auto& entry : *raw_slots) {
        const auto slot = read_nonnegative(entry.get("slot"));
        if (!slot || *slot == 0) {
            continue;
        }
        slots.push_back({
            *slot,
            read_digest(entry.get("accountIdHash"), 16),
            read_slot_state(entry.get("state")),
            read_bool(entry.get("nativeOwnerKnown")) == true,
            read_home(entry.get("nativeOwnerCodexHome")),
        });
    }
    if (!consistent_slots(slots, raw_slots->size())) {
        return unknown_gateway_account_health("gateway account health report was malformed");
    }
    return account_health_from_slots(std::move(slots));
}

GatewayAuthDiagnostic diagnose_gateway_auth(const GatewayAccountHealth* health,
                                             std::span<const GatewayNativeAuth> native_auth) {
    GatewayAuthDiagnostic diagnostic{GatewayAuthDiagnosisState::unknown, {}, {}, {}};
    if (health) {
        for (const auto& slot : health->slots) {
            if (slot.state != GatewayAccountSlotState::unauthorized) {
                continue;
            }
            diagnostic.failed_slots.push_back(slot.slot);
            if (slot.native_owner_known && !slot.native_owner_codex_home && slot.account_id_hash
                && std::ranges::any_of(native_auth, [&slot](const auto& entry) {
                    return entry.native && entry.valid && entry.account_id_hash == slot.account_id_hash;
                })) {
                diagnostic.drift_slots.push_back(slot.slot);
            }
        }
    }
    if (!diagnostic.drift_slots.empty()) {
        diagnostic.state = GatewayAuthDiagnosisState::auth_drift;
        diagnostic.detail = "gateway account returned HTTP 401 despite a valid same-account host-local "
                            "native login; verify the gateway native-owner binding on this host";
    } else if (!diagnostic.failed_slots.empty() || (health && health->state == GatewayAccountHealthState::auth_failed)) {
        diagnostic.state = GatewayAuthDiagnosisState::auth_failed;
        diagnostic.detail = "gateway account returned HTTP 401; inspect this host's gateway "
                            "account authorization and native-owner binding";
    } else if (health && health->state == GatewayAccountHealthState::ok) {
        diagnostic.state = GatewayAuthDiagnosisState::ok;
    } else {
        diagnostic.detail = "gateway account health is unverified; native login and Remote "
                            "connectivity do not prove gateway authorization";
    }
    return diagnostic;
}

GatewayPoolFacts parse_gateway_pool_facts(const Json& value) {
    const auto* auth = value.get("auth");
    if (!auth || !auth->as_object()) {
        return {GatewayPoolState::unknown, {}, {}, {}, {}, false, "gateway pool health was not readable", {}};
    }
    auto slots = read_pool_slots(array_at(auth->get("accounts")), true);
    std::vector<std::uint64_t> dead_slots;
    for (const auto& slot : slots) {
        if (slot.expired == true && slot.slot) {
            dead_slots.push_back(*slot.slot);
        }
    }
    std::ranges::sort(dead_slots);
    const auto account_count = read_nonnegative(auth->get("account_count")).value_or(slots.size());
    const bool empty = account_count == 0 || slots.empty();
    GatewayPoolFacts result{GatewayPoolState::ok, read_text(auth->get("source")), account_count,
        std::move(dead_slots), std::move(slots), empty, {}, {}};
    if (empty) {
        result.state = GatewayPoolState::dead_slot;
        result.detail = "the gateway holds no Codex account";
    } else if (!result.dead_slots.empty()) {
        result.state = GatewayPoolState::dead_slot;
        result.detail = std::to_string(result.dead_slots.size()) + " of "
            + std::to_string(result.slots.size()) + " Codex pool slot(s) hold an expired access token";
    } else if (std::ranges::none_of(result.slots, [](const auto& slot) { return slot.expired.has_value(); })) {
        result.state = GatewayPoolState::unknown;
        result.detail = "no slot reported an access-token expiry";
    }
    return result;
}

std::optional<GatewayPoolFacts> read_gateway_pool_facts(const Json& value) {
    if (!value.as_object()) {
        return std::nullopt;
    }
    std::vector<std::uint64_t> dead_slots;
    if (const auto* raw = array_at(value.get("deadSlots"))) {
        for (const auto& entry : *raw) {
            if (const auto slot = read_nonnegative(&entry)) {
                dead_slots.push_back(*slot);
            }
        }
    }
    std::ranges::sort(dead_slots);
    const auto* auth_health = value.get("authHealth");
    return GatewayPoolFacts{
        read_pool_state(value.get("state")),
        read_text(value.get("source")),
        read_nonnegative(value.get("accountCount")),
        std::move(dead_slots),
        read_pool_slots(array_at(value.get("slots")), false),
        read_bool(value.get("empty")) == true,
        read_text(value.get("detail")),
        auth_health ? std::optional(read_gateway_account_health(*auth_health)) : std::nullopt,
    };
}

std::vector<PoolLineageMatch> shared_pool_lineage(
    std::span<const GatewayPoolSlotFacts> slots,
    std::span<const std::pair<core::ProfileId, std::string>> digests,
    std::span<const std::pair<core::ProfileId, std::string>> homes) {
    std::vector<PoolLineageMatch> matches;
    for (const auto& slot : slots) {
        if (!slot.slot || !slot.refresh_sha256) {
            continue;
        }
        for (const auto& [profile, digest] : digests) {
            if (digest != *slot.refresh_sha256) {
                continue;
            }
            const auto home = std::ranges::find_if(homes, [&profile](const auto& entry) {
                return entry.first == profile;
            });
            if (home == homes.end() || slot.native_owner_codex_home != home->second) {
                matches.push_back({*slot.slot, profile});
            }
        }
    }
    return matches;
}

}  // namespace watchdog::gateway

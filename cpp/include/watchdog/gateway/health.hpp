#pragma once

#include "watchdog/core/host.hpp"
#include "watchdog/core/json.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace watchdog::gateway {

inline constexpr std::int64_t GATEWAY_CAPACITY_READ_FRESH_MS = 30'000;

enum class GatewayPoolState { ok, dead_slot, unknown };
enum class GatewayAccountSlotState { available, unauthorized, unknown };
enum class GatewayAccountHealthState { ok, auth_failed, unknown };
enum class GatewayAuthDiagnosisState { ok, auth_drift, auth_failed, unknown };

struct GatewayPoolSlotFacts {
    std::optional<std::uint64_t> slot;
    std::optional<bool> expired;
    std::optional<bool> refresh_recommended;
    std::optional<std::string> refresh_sha256;
    std::optional<std::string> native_owner_codex_home;
    bool operator==(const GatewayPoolSlotFacts&) const = default;
};

struct GatewayAccountHealthSlot {
    std::uint64_t slot;
    std::optional<std::string> account_id_hash;
    GatewayAccountSlotState state;
    bool native_owner_known;
    std::optional<std::string> native_owner_codex_home;
    bool operator==(const GatewayAccountHealthSlot&) const = default;
};

struct GatewayAccountHealth {
    GatewayAccountHealthState state;
    std::vector<GatewayAccountHealthSlot> slots;
    std::optional<std::string> detail;
    bool operator==(const GatewayAccountHealth&) const = default;
};

struct GatewayPoolFacts {
    GatewayPoolState state;
    std::optional<std::string> source;
    std::optional<std::uint64_t> account_count;
    std::vector<std::uint64_t> dead_slots;
    std::vector<GatewayPoolSlotFacts> slots;
    bool empty;
    std::optional<std::string> detail;
    std::optional<GatewayAccountHealth> auth_health;
    bool operator==(const GatewayPoolFacts&) const = default;
};

struct GatewayNativeAuth {
    std::optional<std::string> account_id_hash;
    bool valid;
    bool native;
    bool operator==(const GatewayNativeAuth&) const = default;
};

struct GatewayAuthDiagnostic {
    GatewayAuthDiagnosisState state;
    std::vector<std::uint64_t> failed_slots;
    std::vector<std::uint64_t> drift_slots;
    std::optional<std::string> detail;
    bool operator==(const GatewayAuthDiagnostic&) const = default;
};

struct PoolLineageMatch {
    std::uint64_t slot;
    core::ProfileId profile;
    bool operator==(const PoolLineageMatch&) const = default;
};

struct GatewayPoolRepairFacts {
    bool attempted;
    bool ok;
    std::string detail;
    bool operator==(const GatewayPoolRepairFacts&) const = default;
};

[[nodiscard]] std::string_view as_str(GatewayPoolState state) noexcept;
[[nodiscard]] std::string_view as_str(GatewayAccountSlotState state) noexcept;
[[nodiscard]] std::string_view as_str(GatewayAccountHealthState state) noexcept;
[[nodiscard]] std::string_view as_str(GatewayAuthDiagnosisState state) noexcept;

[[nodiscard]] core::Json to_json(const GatewayPoolSlotFacts& facts);
[[nodiscard]] core::Json to_json(const GatewayPoolFacts& facts);
[[nodiscard]] core::Json to_json(const GatewayAccountHealthSlot& facts);
[[nodiscard]] core::Json to_json(const GatewayAccountHealth& facts);
[[nodiscard]] core::Json to_json(const GatewayAuthDiagnostic& diagnostic);
[[nodiscard]] core::Json to_json(const PoolLineageMatch& match);
[[nodiscard]] core::Json to_json(const GatewayPoolRepairFacts& facts);

[[nodiscard]] GatewayAccountHealth unknown_gateway_account_health(std::string detail);
[[nodiscard]] GatewayAccountHealth parse_gateway_account_health(
    const core::Json& upstream, const core::Json& capacity, const core::Json& identities,
    std::int64_t now_ms);
[[nodiscard]] GatewayAccountHealth read_gateway_account_health(const core::Json& value);
[[nodiscard]] GatewayAuthDiagnostic diagnose_gateway_auth(
    const GatewayAccountHealth* health, std::span<const GatewayNativeAuth> native_auth);
[[nodiscard]] GatewayPoolFacts parse_gateway_pool_facts(const core::Json& value);
[[nodiscard]] std::optional<GatewayPoolFacts> read_gateway_pool_facts(const core::Json& value);
[[nodiscard]] std::vector<PoolLineageMatch> shared_pool_lineage(
    std::span<const GatewayPoolSlotFacts> slots,
    std::span<const std::pair<core::ProfileId, std::string>> digests,
    std::span<const std::pair<core::ProfileId, std::string>> homes);

}  // namespace watchdog::gateway

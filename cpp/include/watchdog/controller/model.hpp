#pragma once

#include "watchdog/controller/controller.hpp"

#include <span>

namespace watchdog::controller {

enum class ProfileAuthMode { chatgpt, chatgpt_auth_tokens };
struct ProfileSummary {
    core::ProfileId profile;
    bool exists = false;
    std::optional<std::string> mode;
    std::optional<std::uint64_t> size_bytes;
    std::optional<std::string> sha256;
    std::optional<std::string> account_id_hash;
    bool has_refresh_token = false;
    std::optional<std::int64_t> access_expires_ms;
    std::optional<std::int64_t> last_refresh_ms;
    std::optional<ProfileAuthMode> auth_mode;
    std::optional<std::string> user_id_hash;
    std::optional<std::string> leaf_sha256;
    std::optional<state::AccessBinding> access_owner;
    bool silent = false;
};

struct ValidationVerdict {
    core::ValidationClass classification = core::ValidationClass::unknown;
    std::optional<std::uint16_t> http_status;
    std::optional<std::string> detail;

    [[nodiscard]] static ValidationVerdict unknown(std::string detail);
    [[nodiscard]] static ValidationVerdict invalid(std::string detail);
};

enum class CredentialFailureKind { refresh_unverified, sharing_unverified };

struct CredentialFailure {
    core::ExecutionTarget target;
    accounts::ProfileId profile;
    std::optional<std::string> account_id_hash;
    std::string reason;
    std::optional<CredentialFailureKind> kind;

    bool operator==(const CredentialFailure&) const = default;
};

enum class GatewayStatus {
    ok, not_applicable, unknown, unavailable, loopback_only, auth_mismatch, stale_definition,
    unsafe_plist, job_unknown,
};
enum class GatewayListenerState { ok, loopback_only, absent, unreachable, unknown };
enum class GatewayAuthExpectation { local_no_auth, auth_required };
enum class GatewayAuthState { ok, mismatch, unknown };
struct GatewayAuthFacts {
    GatewayAuthExpectation expected;
    GatewayAuthState state;
    std::optional<std::uint16_t> status;
    std::optional<std::string> detail;
    core::JsonObject extra;
};
struct GatewayEvaluation {
    GatewayStatus status;
    std::optional<bool> applicable;
    std::optional<bool> reachable;
    GatewayListenerState listener;
    std::optional<std::uint16_t> health;
    std::optional<std::string> unit_state;
    std::optional<GatewayAuthFacts> auth;
    std::optional<bool> plist_trusted;
    std::optional<bool> job_failed_or_not_running;
    std::optional<bool> stale_definition;
    bool recovery_eligible = false;
    std::optional<std::string> fingerprint;
    std::optional<std::string> detail;
    core::JsonObject extra;
};

enum class PoolState { ok, dead_slot, unknown };
enum class AccountHealthState { ok, auth_failed, unknown };
enum class AccountSlotState { available, unauthorized, unknown };
struct PoolSlot {
    std::optional<std::uint64_t> slot;
    std::optional<bool> expired;
    std::optional<bool> refresh_recommended;
    std::optional<std::string> refresh_sha256;
    std::optional<std::string> native_owner_codex_home;
};
struct AccountHealthSlot {
    std::uint64_t slot;
    std::optional<std::string> account_id_hash;
    AccountSlotState state;
    bool native_owner_known;
    std::optional<std::string> native_owner_codex_home;
};
struct GatewayAccountHealth {
    AccountHealthState state;
    std::vector<AccountHealthSlot> slots;
    std::optional<std::string> detail;
};
struct PoolFacts {
    PoolState state;
    std::optional<std::string> source;
    std::optional<std::uint64_t> account_count;
    std::vector<std::uint64_t> dead_slots;
    std::vector<PoolSlot> slots;
    bool empty = false;
    std::optional<std::string> detail;
    std::optional<GatewayAccountHealth> auth_health;
};
struct PoolLineageMatch {
    std::uint64_t slot;
    core::ProfileId profile;
};
struct GatewayAuthDiagnostic {
    std::string state;
    std::vector<std::uint64_t> failed_slots;
    std::vector<std::uint64_t> drift_slots;
    std::optional<std::string> detail;
};
struct Observation {
    core::ExecutionTarget target = core::ExecutionTarget::local_pi();
    core::ProbeStatus status = core::ProbeStatus::helper_error;
    std::optional<core::ProbeReport> report;
    std::vector<ProfileSummary> profiles;
    std::map<core::ProfileId, ValidationVerdict> validations;
    std::optional<GatewayEvaluation> gateway;
    std::optional<PoolFacts> pool;
    std::vector<PoolLineageMatch> pool_lineage;
    std::optional<std::vector<std::string>> verbs;
    std::optional<std::string> credential_policy;
    std::optional<std::string> access_sharing;
    std::optional<GatewayAuthDiagnostic> gateway_auth;

    [[nodiscard]] const ProfileSummary* profile(const core::ProfileId& id) const;
    [[nodiscard]] const ValidationVerdict* validation(const core::ProfileId& id) const;
    [[nodiscard]] bool silent_profile(const core::ProfileId& id) const;
    [[nodiscard]] std::optional<std::string_view> relay_status() const;
};
struct TargetLess {
    bool operator()(core::ExecutionTarget left, core::ExecutionTarget right) const noexcept {
        return left.remote_host() < right.remote_host();
    }
};
using Observations = std::map<core::ExecutionTarget, Observation, TargetLess>;
struct CycleObservation {
    Observation observation;
    std::optional<bool> aggregate_ok;
};
struct RefreshFacts {
    std::optional<std::string> result;
    std::optional<std::string> mode;
    std::optional<std::string> detail;
};

[[nodiscard]] std::string_view as_str(PoolState state);
[[nodiscard]] std::string_view as_str(GatewayStatus status);
[[nodiscard]] std::string_view as_str(GatewayListenerState listener);
[[nodiscard]] CycleObservation observe_host(const core::HelperRun& run, std::optional<core::HostId> host = {});
[[nodiscard]] CycleObservation observe_probe(const core::HelperRun& run);
[[nodiscard]] Observation observation_for(core::ExecutionTarget target, CycleObservation parsed);
[[nodiscard]] Observation failed_observation(core::ExecutionTarget target, core::ProbeStatus status);
[[nodiscard]] core::ProbeStatus status_for_runtime_error(core::RuntimeError error);
[[nodiscard]] std::vector<ProfileSummary> inspect_profiles(const core::HelperRun& run);
[[nodiscard]] std::vector<ProfileSummary> parse_profiles(const core::Json* value);
[[nodiscard]] std::optional<core::HelperEnvelope> envelope_of(const core::HelperRun& run);
[[nodiscard]] std::optional<core::Json> last_json_value(std::span<const std::uint8_t> bytes);
[[nodiscard]] bool process_success(const core::HelperRun& run);
[[nodiscard]] bool response_ok(const core::HelperRun& run, core::Verb verb);
[[nodiscard]] bool response_ok_true(const core::HelperRun& run, core::Verb verb);
[[nodiscard]] std::optional<state::AccessBinding> decode_access_binding(const core::Json& value);
[[nodiscard]] std::optional<GatewayEvaluation> parse_gateway(const core::Json& value);
[[nodiscard]] std::optional<PoolFacts> parse_pool(const core::Json& value);
[[nodiscard]] ValidationVerdict parse_validation_result(const core::HelperEnvelope& envelope);
[[nodiscard]] RefreshFacts parse_refresh_facts(const core::HelperRun& run);
[[nodiscard]] std::optional<core::Json> reply_json(const core::HttpReply& reply);

}  // namespace watchdog::controller

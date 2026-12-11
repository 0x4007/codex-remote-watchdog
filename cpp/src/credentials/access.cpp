#include "watchdog/credentials/access.hpp"
#include "config_toml.hpp"

#include "detail.hpp"

#include <algorithm>
#include <memory>

namespace watchdog::credentials {
namespace {

namespace fs = std::filesystem;
using core::Json;
using core::JsonObject;

SharedAccessError detail_error(std::string_view detail) {
    return {SharedAccessErrorKind::detail, detail};
}

SharedAccessError runtime_error(core::RuntimeError error) {
    return {SharedAccessErrorKind::runtime, {}, error};
}

SharedAccessError io_error(std::error_code error) {
    return {SharedAccessErrorKind::io, {}, {}, error};
}

const SharedAccessError protocol_error{SharedAccessErrorKind::protocol};

bool same_real_path(const fs::path& left, const fs::path& right) {
    std::error_code error;
    const auto first = fs::canonical(left, error);
    if (error) {
        return false;
    }
    const auto second = fs::canonical(right, error);
    return !error && first == second;
}

bool config_file_backend_is_file(const accounts::Profile& profile) {
    const auto text = read_config_text(profile);
    const auto document = text ? parse_toml(*text) : std::nullopt;
    return document && (*document)["cli_auth_credentials_store"].value<std::string_view>() == "file";
}

core::UsageValidation unknown_usage(const core::ProfileId& profile,
                                     std::optional<std::uint16_t> status, std::string_view detail) {
    return {profile, core::ValidationClass::unknown, status, std::string(detail), {}};
}

core::UsageValidation classify_usage_reply(const core::ProfileId& profile, const core::HttpReply& reply) {
    if (reply.status != 200) {
        const auto message = 300 <= reply.status && reply.status < 400
            ? "redirect refused; credentials never follow a redirect" : "deferred classification";
        return {profile, classify_usage_status(reply.status), reply.status, message, {}};
    }
    if (reply.truncated) {
        return unknown_usage(profile, 200, "usage 200 body missing or oversized");
    }
    const auto value = core::parse_json(detail::as_text(reply.body));
    if (!value) {
        return unknown_usage(profile, 200, "usage 200 body is not JSON");
    }
    if (!usage_payload_looks_valid(*value)) {
        return unknown_usage(profile, 200, "usage 200 body lacks plan_type/rate_limit");
    }
    return {profile, core::ValidationClass::valid, 200, std::nullopt, {}};
}

bool account_update_acknowledged(const core::RpcPort& session) {
    const auto notifications = session.notifications();
    const auto latest = std::find_if(notifications.rbegin(), notifications.rend(), [](const auto& entry) {
        return entry.method == "account/updated";
    });
    if (latest == notifications.rend()) {
        return false;
    }
    const auto* mode = detail::string_field(latest->params, "authMode");
    return mode && *mode == "chatgptAuthTokens";
}

bool live_rate_limits(const Json& limits) {
    const auto* rate_limits = limits.get("rateLimits");
    const auto* by_id = limits.get("rateLimitsByLimitId");
    return rate_limits && rate_limits->as_object() && by_id && by_id->as_object()
        && !by_id->as_object()->empty();
}

std::optional<accounts::Profile> import_profile(const fs::path& home, const core::ProfileId& profile) {
    auto selected = detail::active_profile(home, profile);
    if (!selected && shared_profile(profile) && detail::primary_creation_allowed(home)) {
        selected = detail::canonical_profile(home, profile);
    }
    return selected;
}

AccessOwnerHost owner_host_of_target(core::ExecutionTarget target) {
    const auto host = target.remote_host();
    if (!host) {
        return AccessOwnerHost::pi;
    }
    return *host == core::HostId::vps ? AccessOwnerHost::vps : AccessOwnerHost::mac;
}

SharedAccessResult<void> check_destination_owner(const fs::path& home, core::ExecutionTarget target,
    const core::ProfileId& profile, Bytes current, const AccessEnvelope& envelope) {
    const auto& expected = envelope.binding;
    const auto identity = access_identity(current);
    if (!identity || account_hash(identity->account) != expected.account_id_hash
        || user_hash(identity->user) != expected.user_id_hash) {
        return detail_error("destination identity is unknown or differs");
    }
    const auto& handover = envelope.handover;
    if (identity->mode == CredentialMode::chatgpt) {
        if (!handover) {
            return detail_error("independent managed destination preserved");
        }
        if (handover->previous_owner_host != owner_host_of_target(target)
            || handover->previous_owner_profile != expected.owner_profile
            || handover->previous_sha256 != sha256_hex(current)
            || expected.owner_host == handover->previous_owner_host) {
            return detail_error("owner handover precondition failed");
        }
        return {};
    }
    const auto previous = inspect_access_binding(home, profile, current);
    if (!previous) {
        return detail_error("external destination owner is unproven or differs");
    }
    const bool same_owner = previous->owner_host == expected.owner_host
        && previous->owner_profile == expected.owner_profile;
    const bool handed_over = !same_owner && handover && handover->previous_owner_host == previous->owner_host
        && handover->previous_owner_profile == previous->owner_profile
        && handover->previous_sha256 == sha256_hex(current);
    if (!same_owner && !handed_over) {
        return detail_error("external destination owner is unproven or differs");
    }
    return {};
}

}  // namespace

Json to_json(const ImportResult& result) {
    JsonObject fields{
        {"op", result.op}, {"ok", result.ok}, {"profile", result.profile.value()},
        {"result", to_json(result.result)},
    };
    if (result.sharing) {
        fields.emplace_back("sharing", *result.sharing);
    }
    return fields;
}

Json to_json(const AdoptResult& result) {
    JsonObject fields{
        {"op", result.op}, {"ok", result.ok}, {"profile", result.profile.value()}, {"result", result.result},
    };
    if (result.login_type) {
        fields.emplace_back("loginType", *result.login_type);
    }
    if (result.auth_mode) {
        fields.emplace_back("authMode", *result.auth_mode);
    }
    if (result.native_authenticated_read) {
        fields.emplace_back("nativeAuthenticatedRead", *result.native_authenticated_read);
    }
    return fields;
}

core::UsageValidation validate_credential_with_runtime(Bytes bytes, const core::ProfileId& profile,
                                                       core::RuntimePort& runtime) {
    auto [account, access] = credential_tokens(bytes);
    if (!account) {
        return {profile, core::ValidationClass::invalid, std::nullopt,
                "credential store has no account id", {}};
    }
    if (!access) {
        return unknown_usage(profile, std::nullopt, "no access token to validate");
    }

    const auto reply = runtime.network(core::network::Usage{profile, std::move(*access), sha256_hex(bytes)});
    if (reply) {
        return classify_usage_reply(profile, *reply);
    }
    switch (reply.error()) {
        case core::RuntimeError::deadline:
            return unknown_usage(profile, std::nullopt, "usage validation timed out");
        case core::RuntimeError::truncated:
            return unknown_usage(profile, std::nullopt, "usage response was truncated");
        default:
            return unknown_usage(profile, std::nullopt, "usage validation was inconclusive");
    }
}

SharedAccessResult<void> migration_idle(const accounts::Profile& profile, bool identity_known,
                                         core::RuntimePort& runtime) {
    const auto present = runtime.socket_state(profile.id);
    if (!present) {
        return runtime_error(present.error());
    }
    if (!*present) {
        return {};
    }
    if (!identity_known) {
        return detail_error("running destination identity is unproven");
    }
    auto session = runtime.rpc(profile.id);
    if (!session) {
        return runtime_error(session.error());
    }
    const auto initialized = (*session)->initialize({"codex-watchdog-migration", "1.0.0", std::nullopt});
    if (!initialized) {
        return protocol_error;
    }
    if (!initialized->codex_home || !same_real_path(*initialized->codex_home, profile.config_home)) {
        return detail_error("migration daemon home is unproven");
    }

    const auto threads = (*session)->request("thread/list", JsonObject{});
    if (!threads) {
        return protocol_error;
    }
    const auto* data = threads->get("data");
    if (!data || !data->as_array() || std::ranges::any_of(*data->as_array(), [](const auto& entry) {
        const auto* status = entry.get("status");
        const auto* type = status ? detail::string_field(*status, "type") : nullptr;
        return type && *type == "active";
    })) {
        return detail_error("managed consumer migration requires a proven idle daemon");
    }
    (*session)->close();
    return {};
}

SharedAccessResult<void> migration_idle(const fs::path& home, const core::ProfileId& profile,
                                         bool identity_known, core::RuntimePort& runtime) {
    auto selected = detail::active_profile(home, profile);
    return migration_idle(selected.value_or(detail::canonical_profile(home, profile)),
                          identity_known, runtime);
}

SharedAccessResult<std::vector<std::uint8_t>> export_shared_access(
    const fs::path& home, const core::ProfileId& profile, const AccessEnvelope& request,
    core::RuntimePort& runtime, std::int64_t now_ms) {
    if (shared_profile(profile) != request.binding.owner_profile) {
        return detail_error("owner profile differs");
    }
    const auto selected = detail::active_profile(home, profile);
    if (!selected) {
        return detail_error("credential is not a regular file");
    }
    return export_shared_access(*selected, request, runtime, now_ms);
}

SharedAccessResult<std::vector<std::uint8_t>> export_shared_access(
    const accounts::Profile& profile, const AccessEnvelope& request, core::RuntimePort& runtime,
    std::int64_t now_ms) {
    if (shared_profile(profile.id) != request.binding.owner_profile) {
        return detail_error("owner profile differs");
    }
    if (profile.retired) {
        return detail_error("credential is not a regular file");
    }
    const auto source = read_regular_bytes(profile.auth_path);
    if (!source) {
        return detail_error("credential is not a regular file");
    }
    if (sha256_hex(*source) != request.binding.source_sha256) {
        return detail_error("source generation changed");
    }
    auto auth = project_access(*source, now_ms);
    if (!auth) {
        return detail_error("source identity or generation unproven");
    }
    auto output = request;
    output.op = AccessOperation::import_profile;
    output.auth = std::move(auth);
    if (!valid_access_envelope(output, now_ms)) {
        return detail_error("source identity or generation unproven");
    }
    if (validate_credential_with_runtime(*source, profile.id, runtime).classification
        != core::ValidationClass::valid) {
        return detail_error("source access is not proven valid");
    }
    if (detail::file_sha256_or_none(profile.auth_path) != request.binding.source_sha256) {
        return detail_error("source changed during validation");
    }
    const auto text = core::serialize_json(to_json(output));
    const auto bytes = detail::as_bytes(text);
    return std::vector<std::uint8_t>{bytes.begin(), bytes.end()};
}

SharedAccessResult<ImportResult> import_shared_access(
    const fs::path& home, core::ExecutionTarget target, const core::ProfileId& profile,
    std::optional<std::string_view> expected_sha, std::string_view expected_account_hash,
    const AccessEnvelope& envelope, core::RuntimePort& runtime, std::int64_t now_ms) {
    if (shared_profile(profile) != envelope.binding.owner_profile
        || expected_account_hash != envelope.binding.account_id_hash
        || !envelope.has_valid_shape(AccessOperation::import_profile)
        || !valid_access_envelope(envelope, now_ms)) {
        return detail_error("access-only identity or generation mismatch");
    }
    const auto selected = import_profile(home, profile);
    if (!selected) {
        return detail_error("native file credential backend is unproven");
    }
    return import_shared_access(home, target, *selected, expected_sha, expected_account_hash,
                                envelope, runtime, now_ms);
}

SharedAccessResult<ImportResult> import_shared_access(
    const fs::path& home, core::ExecutionTarget target, const accounts::Profile& profile,
    std::optional<std::string_view> expected_sha, std::string_view expected_account_hash,
    const AccessEnvelope& envelope, core::RuntimePort& runtime, std::int64_t now_ms) {
    if (shared_profile(profile.id) != envelope.binding.owner_profile
        || expected_account_hash != envelope.binding.account_id_hash
        || !envelope.has_valid_shape(AccessOperation::import_profile)
        || !valid_access_envelope(envelope, now_ms)) {
        return detail_error("access-only identity or generation mismatch");
    }
    if (profile.retired || !config_file_backend_is_file(profile)) {
        return detail_error("native file credential backend is unproven");
    }
    const auto current = read_regular_optional(profile.auth_path);
    if (!current) {
        return detail_error("destination credential is not a regular file");
    }
    const auto guard = *current ? check_destination_owner(home, target, profile.id, **current, envelope)
                                : migration_idle(profile, false, runtime);
    if (!guard) {
        return guard.error();
    }
    const auto bytes = auth_bytes(*envelope.auth);
    const auto candidate = core::network::UsageCandidate::make(
        profile.id, std::make_shared<const AccessEnvelope>(envelope));
    if (!candidate) {
        return runtime_error(candidate.error());
    }
    const auto reply = runtime.network(*candidate);
    if (!reply || classify_usage_reply(profile.id, *reply).classification != core::ValidationClass::valid) {
        return detail_error("leaf access is not proven valid");
    }

    // Serialize the credential and both of its binding updates under the
    // destination directory inode. Publication uses the same descriptor.
    const auto directory = detail::destination_directory(profile.auth_path);
    const auto lock = detail::lock_destination_directory(directory);
    if (!lock) {
        return io_error(lock.error());
    }
    if (!detail::destination_directory_matches(lock->get(), directory)) {
        return detail_error("destination changed before commit");
    }
    const auto snapshot = detail::read_regular_optional_at(lock->get(), profile.auth_path.filename());
    if (!snapshot) {
        return detail_error("destination credential is not a regular file");
    }
    auto current_sha = detail::snapshot_sha256(*snapshot);
    if (auto mismatch = detail::promotion_precondition(expected_sha, current_sha)) {
        return ImportResult{"import", false, profile.id, std::move(*mismatch), std::nullopt};
    }
    if (*snapshot) {
        const auto latest = check_destination_owner(home, target, profile.id, **snapshot, envelope);
        if (!latest) {
            return latest.error();
        }
    }
    auto binding = write_access_binding(home, profile.id, envelope.binding, true);
    if (!binding) {
        return io_error(binding.error());
    }
    auto result = detail::publish_locked_promotion(core::state_root(home), profile.id, profile.auth_path,
                                                   *lock, *snapshot, std::move(current_sha), bytes);
    if (result.code != PromoteCode::promoted) {
        return ImportResult{"import", false, profile.id, std::move(result), std::nullopt};
    }
    binding = write_access_binding(home, profile.id, envelope.binding, false);
    if (!binding) {
        return io_error(binding.error());
    }
    if (detail::file_sha256_or_none(profile.auth_path) != envelope.binding.leaf_sha256) {
        return detail_error("consumer changed after import");
    }
    return ImportResult{"import", true, profile.id, std::move(result), std::string(ACCESS_SHARING)};
}

SharedAccessResult<AdoptResult> adopt_shared_access(const fs::path& home, const AccessEnvelope& envelope,
                                                    core::RuntimePort& runtime, std::int64_t now_ms) {
    constexpr std::string_view precondition = "consumer adoption precondition failed";
    if (!envelope.has_valid_shape(AccessOperation::adopt) || !valid_access_envelope(envelope, now_ms)) {
        return detail_error(precondition);
    }
    const auto profile = detail::active_profile(home, *core::ProfileId::parse("primary"));
    return profile ? adopt_shared_access(home, *profile, envelope, runtime, now_ms)
                   : SharedAccessResult<AdoptResult>{detail_error(precondition)};
}

SharedAccessResult<AdoptResult> adopt_shared_access(
    const fs::path& home, const accounts::Profile& profile, const AccessEnvelope& envelope,
    core::RuntimePort& runtime, std::int64_t now_ms) {
    constexpr std::string_view precondition = "consumer adoption precondition failed";
    if (profile.retired || shared_profile(profile.id) != envelope.binding.owner_profile
        || !envelope.has_valid_shape(AccessOperation::adopt) || !valid_access_envelope(envelope, now_ms)) {
        return detail_error(precondition);
    }
    const auto bytes = read_regular_bytes(profile.auth_path);
    if (!bytes) {
        return detail_error(precondition);
    }
    const auto binding = inspect_access_binding(home, profile.id, *bytes);
    if (!binding || binding->owner_host != envelope.binding.owner_host
        || sha256_hex(*bytes) != envelope.binding.leaf_sha256 || !external_auth_from_bytes(*bytes, now_ms)) {
        return detail_error(precondition);
    }

    const auto present = runtime.socket_state(profile.id);
    if (!present) {
        return runtime_error(present.error());
    }
    if (!*present) {
        return detail_error("primary daemon is not running");
    }
    auto session = runtime.rpc(profile.id);
    if (!session) {
        return runtime_error(session.error());
    }
    const auto initialized = (*session)->initialize({"codex-watchdog-access", "1.0.0", std::nullopt});
    if (!initialized) {
        return protocol_error;
    }
    if (!initialized->codex_home || !same_real_path(*initialized->codex_home, profile.config_home)) {
        return detail_error("daemon serves an unproven credential home");
    }
    if (detail::file_sha256_or_none(profile.auth_path) != envelope.binding.leaf_sha256) {
        return detail_error("consumer changed before injection");
    }

    auto identity = access_identity(*bytes);
    if (!identity) {
        return detail_error(precondition);
    }
    JsonObject login_params{
        {"accessToken", std::move(identity->access)}, {"chatgptAccountId", std::move(identity->account)},
    };
    if (identity->plan) {
        login_params.emplace_back("chatgptPlanType", std::move(*identity->plan));
    }
    login_params.emplace_back("type", "chatgptAuthTokens");
    const auto login = (*session)->request("account/login/start", std::move(login_params));
    if (!login) {
        return protocol_error;
    }
    const auto* type = detail::string_field(*login, "type");
    if (!type || *type != "chatgptAuthTokens") {
        return detail_error("external login was not acknowledged");
    }
    const auto account = (*session)->request("account/read", JsonObject{{"refreshToken", false}});
    if (!account) {
        return protocol_error;
    }
    if (account->is_null() || !account_update_acknowledged(**session)) {
        return detail_error("external account update was not acknowledged");
    }

    const auto limits = (*session)->request("account/rateLimits/read",
                                            JsonObject{{"excludeResetCreditDetails", true}});
    if (!limits) {
        return protocol_error;
    }
    if (!live_rate_limits(*limits)) {
        return detail_error("native consumer authenticated read was not proven");
    }
    if (!(*session)->request("remoteControl/enable", Json{})) {
        return protocol_error;
    }
    const auto relay = (*session)->request("remoteControl/status/read", Json{});
    if (!relay) {
        return protocol_error;
    }
    const auto* status = detail::string_field(*relay, "status");
    if (!status || *status != "connected") {
        return detail_error("consumer relay is not connected");
    }
    if (detail::file_sha256_or_none(profile.auth_path) != envelope.binding.leaf_sha256) {
        return detail_error("consumer changed during adoption");
    }
    (*session)->close();
    return AdoptResult{"adopt", true, profile.id, "external-access", "chatgptAuthTokens",
                       "chatgptAuthTokens", true};
}

}  // namespace watchdog::credentials

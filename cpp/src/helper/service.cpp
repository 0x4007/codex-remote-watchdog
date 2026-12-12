#include "watchdog/helper/service.hpp"

#include "watchdog/credentials/access.hpp"
#include "watchdog/gateway/health.hpp"
#include "watchdog/helper/gateway_ops.hpp"
#include "watchdog/helper/helper.hpp"
#include "watchdog/helper/probe.hpp"
#include "watchdog/helper/support.hpp"

#include <algorithm>
#include <fstream>

namespace watchdog::helper {
namespace {

using core::Json;
using core::JsonArray;
using core::JsonObject;
using core::RuntimePort;
namespace fs = std::filesystem;

JsonArray verb_names() {
    JsonArray verbs;
    verbs.reserve(core::ALL_VERBS.size());
    for (const auto verb : core::ALL_VERBS) {
        verbs.emplace_back(core::as_str(verb));
    }
    return verbs;
}

JsonArray profile_summaries(const HelperScope& scope) {
    JsonArray profiles;
    profiles.reserve(scope.profiles.size());
    for (const auto& profile : scope.profiles) {
        auto summary = credentials::to_json(credentials::inspect_profile(scope.home, profile));
        // Omit the field when no marker applies so the controller keeps its legacy default.
        if (profile.silent) {
            core::set(*summary.as_object(), "silent", true);
        }
        profiles.push_back(std::move(summary));
    }
    return profiles;
}

JsonArray pool_lineage(const HelperScope& scope, const gateway::GatewayPoolFacts& pool) {
    std::vector<std::pair<core::ProfileId, std::string>> digests;
    std::vector<std::pair<core::ProfileId, std::string>> homes;
    for (const auto& profile : scope.profiles) {
        if (auto digest = refresh_digest_for(profile.auth_path)) {
            digests.emplace_back(profile.id, std::move(*digest));
        }
        homes.emplace_back(profile.id, utf8_lossy(profile.config_home.native()));
    }
    JsonArray lineage;
    for (const auto& entry : gateway::shared_pool_lineage(pool.slots, digests, homes)) {
        lineage.push_back(gateway::to_json(entry));
    }
    return lineage;
}

core::UsageValidation validate_profile(const HelperScope& scope, const core::ProfileId& profile,
                                        RuntimePort& runtime) {
    const auto* record = scope.profile(profile);
    if (!record || record->retired) {
        return {profile, core::ValidationClass::invalid, std::nullopt, "credential file missing", {}};
    }
    const auto& path = record->auth_path;
    const auto bytes = credentials::read_regular_bytes(path);
    if (!bytes) {
        const auto detail = bytes.error() == std::errc::no_such_file_or_directory
                                ? "credential file missing"
                                : "credential file is not a regular file";
        return {profile, core::ValidationClass::invalid, std::nullopt, detail, {}};
    }
    auto sha = credentials::sha256_hex(*bytes);
    auto result = credentials::validate_credential_with_runtime(*bytes, profile, runtime);
    const auto current = credentials::read_regular_bytes(path);
    if (!current || credentials::sha256_hex(*current) != sha) {
        return {profile, core::ValidationClass::unknown, std::nullopt,
                "credential generation changed during validation", {}};
    }
    core::set(result.extra, "validatedSha256", std::move(sha));
    return result;
}

std::optional<std::string> owner_refresh(const accounts::Profile& profile, RuntimePort& runtime) {
    auto session = runtime.rpc(profile.id);
    if (!session) {
        return "control socket unavailable";
    }
    const auto init = (*session)->initialize({"codex-remote-watchdog-refresh", "1.0.0", std::nullopt});
    if (!init) {
        return "daemon did not initialize";
    }
    if (!init->codex_home) {
        return "daemon credential home is unproven";
    }
    std::error_code error;
    const auto served = fs::canonical(*init->codex_home, error);
    if (error) {
        return "daemon credential home is unproven";
    }
    const auto expected = fs::canonical(profile.config_home, error);
    if (error) {
        return "daemon credential home is unproven";
    }
    if (served != expected) {
        return "daemon serves a different credential home";
    }
    if (!rpc_or_null(**session, "account/read", JsonObject{{"refreshToken", false}})) {
        return "daemon account read failed";
    }
    if (!rpc_or_null(**session, "account/read", JsonObject{{"refreshToken", true}})) {
        return "daemon refresh request failed";
    }
    (*session)->close();
    return std::nullopt;
}

bool within_fresh_window(std::int64_t last, std::int64_t now) {
    return last > now || static_cast<std::uint64_t>(now) - static_cast<std::uint64_t>(last) <
                             static_cast<std::uint64_t>(core::REFRESH_FRESH_WINDOW_MS);
}

Json digest_prefix(const std::optional<std::string>& digest) {
    return digest ? Json(digest->substr(0, 16)) : Json{};
}

std::optional<std::string> read_log_window(const fs::path& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    const auto size = file.tellg();
    if (size < 0) {
        return std::nullopt;
    }
    const auto window = std::min<std::streamoff>(size, 65'536);
    file.seekg(static_cast<std::streamoff>(size) - window);
    if (!file) {
        return std::nullopt;
    }
    std::string bytes(static_cast<std::size_t>(window), '\0');
    file.read(bytes.data(), window);
    if (file.bad() || (file.fail() && !file.eof())) {
        return std::nullopt;
    }
    bytes.resize(static_cast<std::size_t>(file.gcount()));
    return utf8_lossy(bytes);
}

std::vector<std::string_view> nonempty_lines(std::string_view text) {
    std::vector<std::string_view> lines;
    while (!text.empty()) {
        const auto newline = text.find('\n');
        auto line = text.substr(0, newline);
        if (newline != std::string_view::npos && line.ends_with('\r')) {
            line.remove_suffix(1);
        }
        if (!split_whitespace(line).empty()) {
            lines.push_back(line);
        }
        if (newline == std::string_view::npos) {
            break;
        }
        text.remove_prefix(newline + 1);
    }
    return lines;
}

}  // namespace

core::HelperEnvelope inspect(const HelperScope& scope, RuntimePort& runtime) {
    auto profiles = profile_summaries(scope);
    const auto present = runtime.socket_state(primary_profile());
    JsonObject fields{
        {"host", scope.host_name()},
        {"socketPresent", present ? Json(*present) : Json{}},
        {"verbs", verb_names()},
        {"profiles", std::move(profiles)},
        {"accessSharing", credentials::ACCESS_SHARING},
    };
    if (!present) {
        fields.emplace_back("socketState", "unknown");
    }
    return envelope("inspect", true, std::nullopt, std::move(fields));
}

core::HelperEnvelope cycle(const HelperScope& scope, RuntimePort& runtime, const core::Clock& clock) {
    auto [host, report] = probe_report(scope, runtime, clock);
    auto profiles = profile_summaries(scope);
    const auto gateway_evaluation = host_gateway_evaluation(scope, runtime);
    const auto pool = scope.target.remote_host()
                          ? std::optional{gateway_pool_result(scope, runtime, clock)} : std::nullopt;
    const auto pool_ok = !pool || (pool->facts.state == gateway::GatewayPoolState::ok &&
                                  pool->facts.auth_health &&
                                  pool->facts.auth_health->state == gateway::GatewayAccountHealthState::ok);
    JsonObject fields{
        {"credentialPolicy", credentials::AUTH_POLICY},
        {"accessSharing", credentials::ACCESS_SHARING},
        {"host", std::move(host)},
        {"verbs", verb_names()},
        {"report", core::to_json(report)},
        {"profiles", std::move(profiles)},
        {"validations", JsonArray{}},
        {"gateway", gateway::to_json(gateway_evaluation)},
        {"pool", pool ? gateway::to_json(pool->facts) : Json{}},
    };
    if (pool) {
        pool->append_to(fields);
    } else {
        GatewayPoolDiagnostics::not_attempted().append_to(fields);
    }
    fields.emplace_back("poolLineage", pool ? pool_lineage(scope, pool->facts) : JsonArray{});
    return envelope("cycle", report.status == core::ProbeStatus::ok && pool_ok, std::nullopt, std::move(fields));
}

core::HelperEnvelope validate(const HelperScope& scope, const core::ProfileId& profile,
                               RuntimePort& runtime, const core::Clock&) {
    return envelope("validate", true, std::nullopt, {{"result", core::to_json(validate_profile(scope, profile, runtime))}});
}

core::HelperEnvelope validate_all(const HelperScope& scope, RuntimePort& runtime, const core::Clock&) {
    JsonArray results;
    results.reserve(scope.profiles.size());
    for (const auto& profile : scope.profiles) {
        results.push_back(core::to_json(validate_profile(scope, profile.id, runtime)));
    }
    return envelope("validate", true, std::nullopt, {{"results", std::move(results)}});
}

core::HelperEnvelope refresh_profile(const HelperScope& scope, const core::ProfileId& profile,
                                      RuntimePort& runtime, const core::Clock& clock) {
    JsonObject fields{{"profile", profile.value()}};
    const auto unavailable = [&] {
        fields.emplace_back("mode", Json{});
        fields.emplace_back("result", "failed");
        return envelope("refresh-profile", false, "credential file unreadable or account identity missing",
                        std::move(fields));
    };
    const auto* record = scope.profile(profile);
    if (!record || record->retired) {
        return unavailable();
    }
    const auto& path = record->auth_path;
    if (const auto bytes = credentials::read_regular_bytes(path);
        bytes && credentials::auth_mode_of(*bytes) == "chatgptAuthTokens") {
        fields.emplace_back("result", "deferred");
        return envelope("refresh-profile", false, "external consumer never owns OAuth refresh", std::move(fields));
    }
    const auto before = read_refresh_info(path);
    if (!before.ok || !before.account_id || before.account_id->empty()) {
        return unavailable();
    }
    const auto now = clock.wall_ms();
    if (before.last_refresh_ms && within_fresh_window(*before.last_refresh_ms, now) &&
        (!before.access_expires_ms || *before.access_expires_ms > now)) {
        fields.emplace_back("mode", Json{});
        fields.emplace_back("result", "fresh");
        return envelope("refresh-profile", true, "rotated within the freshness window", std::move(fields));
    }
    const auto present = runtime.socket_state(profile);
    if (!present || !*present) {
        fields.emplace_back("mode", Json{});
        fields.emplace_back("result", "deferred");
        return envelope("refresh-profile", false, present
                       ? "dormant owner refresh deferred: generation-bound shutdown unavailable"
                       : "control socket state unknown", std::move(fields));
    }
    const auto owner_error = owner_refresh(*record, runtime);
    const auto after = read_refresh_info(path);
    const bool rotated = after.ok && after.digest != before.digest && after.account_id == before.account_id;
    fields.emplace_back("mode", "daemon");
    fields.emplace_back("result", rotated ? "rotated" : "failed");
    fields.emplace_back("before_sha16", digest_prefix(before.digest));
    fields.emplace_back("after_sha16", digest_prefix(after.digest));
    fields.emplace_back("start_exit", Json{});
    fields.emplace_back("stop_exit", Json{});
    const auto detail = rotated ? std::nullopt : std::optional{owner_error.value_or("credential generation did not advance")};
    return envelope("refresh-profile", rotated, detail, std::move(fields));
}

core::HelperEnvelope logs(const HelperScope& scope, std::uint16_t lines) {
    JsonObject fields{{"host", scope.host_name()}};
    const auto path = profile_home_for(scope, primary_profile()) / "app-server-daemon/app-server.stderr.log";
    const auto text = read_log_window(path);
    if (!text) {
        return envelope("logs", false, "daemon log is unreadable", std::move(fields));
    }
    const auto tail = nonempty_lines(*text);
    const auto keep = std::min(tail.size(), static_cast<std::size_t>(std::clamp<std::uint16_t>(lines, 1, 200)));
    std::string joined;
    for (const auto line : std::span(tail).last(keep)) {
        if (!joined.empty()) {
            joined += '\n';
        }
        joined += line;
    }
    fields.emplace_back("lines", keep);
    fields.emplace_back("text", std::move(joined));
    return envelope("logs", true, std::nullopt, std::move(fields));
}

core::HelperEnvelope update(const HelperScope& scope, RuntimePort& runtime, const core::Clock&) {
    const auto before = cli_version(runtime);
    const auto managed_before = managed_codex_version(runtime);
    const auto output = runtime.fixed_operation(core::fixed::CodexUpdate{});
    const auto after = cli_version(runtime);
    const auto managed_after = managed_codex_version(runtime);
    JsonObject fields{
        {"host", scope.host_name()},
        {"before", nullable(before)},
        {"after", nullable(after)},
        {"managedBefore", nullable(managed_before)},
        {"managedAfter", nullable(managed_after)},
        {"changed", before && after && before != after},
    };
    if (!output) {
        return envelope("update", false, std::string(runtime_detail(output.error())), std::move(fields));
    }
    fields.emplace_back("exitCode", output->code ? Json(*output->code) : Json{});
    fields.emplace_back("timedOut", output->timed_out);
    const bool ok = output->code == 0 && !output->timed_out;
    auto detail = ok ? std::string(before == after ? "already current"
                                  : "CLI updated; daemon package requires an independent version check")
                     : truncate_detail(utf8_lossy(output->stderr_bytes), 200);
    return envelope("update", ok, std::move(detail), std::move(fields));
}

}  // namespace watchdog::helper

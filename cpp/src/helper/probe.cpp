#include "watchdog/helper/probe.hpp"

#include "watchdog/credentials/credentials.hpp"
#include "watchdog/helper/config.hpp"
#include "watchdog/helper/helper.hpp"
#include "watchdog/helper/support.hpp"

#include <algorithm>
#include <limits>

namespace watchdog::helper {
namespace {

using core::Json;
using core::JsonObject;
using core::ProbeStatus;

std::pair<ProbeStatus, std::string> rpc_failure(const core::RpcError& error) {
    const auto kind = core::error_message(error.kind);
    const auto source = error.kind == core::RpcErrorKind::io && error.io_error
                            ? error.io_error.message() : error.response_message;
    if (kind.find("timeout") != std::string_view::npos || source.find("timeout") != std::string::npos) {
        return {ProbeStatus::timeout, "control socket request timed out"};
    }
    if (kind.find("framing") != std::string_view::npos || kind.find("websocket") != std::string_view::npos ||
        source.find("framing") != std::string::npos || source.find("websocket") != std::string::npos) {
        return {ProbeStatus::framing_error, "control socket framing failed"};
    }
    return {ProbeStatus::rpc_error, "control socket request failed"};
}

core::CatalogReport catalog_report(const HelperScope& scope, core::RpcPort& session) {
    const auto config = read_catalog_config_facts_for(scope);
    const auto result = rpc_or_null(session, "model/list", JsonObject{});
    const auto ids = result ? catalog_model_ids(*result) : std::nullopt;
    return classify_provider_catalog(config ? &*config : nullptr, ids ? &*ids : nullptr);
}

std::optional<core::RemoteControlFacts> remote_control_facts(core::RpcPort& session) {
    const auto value = rpc_or_null(session, "remoteControl/status/read", Json{});
    if (!value || !value->as_object()) {
        return std::nullopt;
    }
    return core::RemoteControlFacts{
        pick_string(&*value, "status").value_or("unknown"),
        pick_string(&*value, "environmentId") ? std::optional<std::string>{"present"} : std::nullopt,
        {},
    };
}

std::optional<core::AccountFacts> account_facts(core::RpcPort& session) {
    const auto value = rpc_or_null(session, "account/read", JsonObject{{"refreshToken", false}});
    if (!value || !value->as_object()) {
        return std::nullopt;
    }
    const auto* chatgpt = value->get("chatgpt");
    return core::AccountFacts{pick_string(chatgpt && chatgpt->as_object() ? chatgpt : &*value, "planType"),
                              std::nullopt, {}};
}

std::optional<core::RateLimitFacts> rate_limit_facts(core::RpcPort& session) {
    auto value = rpc_or_null(session, "account/rateLimits/read", Json{});
    if (!value) {
        value = rpc_or_null(session, "account/rateLimits/read", JsonObject{});
    }
    if (!value || !value->as_object()) {
        return std::nullopt;
    }
    const auto* primary = value->get("primary");
    if (!primary || !primary->as_object()) {
        primary = value->get("rateLimits");
    }
    if (!primary || !primary->as_object()) {
        primary = &*value;
    }
    auto id = pick_string(&*value, "limitId");
    if (!id) {
        id = pick_string(&*value, "limitName");
    }
    auto used = pick_number(primary, "usedPercent");
    if (!used) {
        used = pick_number(primary, "used_percent");
    }
    return core::RateLimitFacts{std::move(id), used, {}};
}

std::optional<core::ThreadFacts> thread_facts(core::RpcPort& session) {
    const auto value = rpc_or_null(session, "thread/list", JsonObject{});
    const auto* data = value ? value->get("data") : nullptr;
    const auto* threads = data ? data->as_array() : nullptr;
    if (!threads) {
        return std::nullopt;
    }
    const auto active = std::ranges::count_if(*threads, [](const Json& thread) {
        return pick_string(thread.get("status"), "type") == "active";
    });
    return core::ThreadFacts{static_cast<std::uint64_t>(threads->size()), static_cast<std::uint64_t>(active), {}};
}

core::ProbeReport read_probe(const HelperScope& scope, core::RuntimePort& runtime, const core::Clock& clock) {
    core::ProbeReport report;
    report.status = ProbeStatus::rpc_error;
    report.managed_codex_version.emplace();
    if (const auto codex = resolve_codex_path(scope)) {
        report.codex_path = utf8_lossy(codex->native());
        report.codex_version = cli_version(runtime);
        report.managed_codex_version.emplace(managed_codex_version(runtime));
    }
    report.daemon_credential.emplace(daemon_credential_report(scope));
    report.catalog.emplace();
    const auto state = runtime.socket_state(primary_profile());
    if (!state) {
        report.status = ProbeStatus::helper_error;
        report.detail = "control socket state unknown";
        report.extra.emplace_back("socketState", "unknown");
        return report;
    }
    if (!*state) {
        report.status = ProbeStatus::daemon_down;
        report.detail = "control socket absent";
        return report;
    }
    report.socket_present = true;
    auto session = runtime.rpc(primary_profile());
    if (!session) {
        const bool timed_out = session.error() == core::RuntimeError::deadline;
        report.status = timed_out ? ProbeStatus::timeout : ProbeStatus::daemon_down;
        report.detail = timed_out ? "control socket connect timed out" : "control socket unavailable";
        return report;
    }
    const auto started = clock.monotonic_ms();
    const auto initialized = (*session)->initialize({"codex-remote-watchdog", "1.0.0", std::nullopt});
    if (!initialized) {
        auto [status, detail] = rpc_failure(initialized.error());
        report.status = status;
        report.detail = std::move(detail);
        (*session)->close();
        return report;
    }
    const auto finished = clock.monotonic_ms();
    const auto elapsed = finished >= started ? finished - started : 0;
    if (elapsed <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        report.initialize_ms = static_cast<std::int64_t>(elapsed);
    }
    const auto* user_agent = core::find(initialized->extra, "userAgent");
    if (user_agent && user_agent->as_string()) {
        report.app_server_version = credentials::parse_version_token(*user_agent->as_string());
    }
    report.catalog.emplace(catalog_report(scope, **session));
    report.remote_control = remote_control_facts(**session);
    report.account = account_facts(**session);
    report.rate_limits = rate_limit_facts(**session);
    report.threads = thread_facts(**session);
    if (report.remote_control) {
        report.status = ProbeStatus::ok;
    } else {
        report.detail = "remoteControl/status/read returned no result";
    }
    (*session)->close();
    return report;
}

}  // namespace

std::pair<std::string, core::ProbeReport> probe_report(const HelperScope& scope,
                                                        core::RuntimePort& runtime,
                                                        const core::Clock& clock) {
    return {std::string(scope.host_name()), read_probe(scope, runtime, clock)};
}

core::HelperEnvelope probe_envelope(const HelperScope& scope, core::RuntimePort& runtime,
                                    const core::Clock& clock) {
    auto [host, report] = probe_report(scope, runtime, clock);
    return envelope("probe", report.status == ProbeStatus::ok, std::nullopt,
                    {{"host", std::move(host)}, {"report", core::to_json(report)}});
}

}  // namespace watchdog::helper

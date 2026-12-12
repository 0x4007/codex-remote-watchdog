#include "watchdog/helper/helper.hpp"

#include "credential_ops.hpp"
#include "watchdog/gateway/health.hpp"
#include "watchdog/helper/config.hpp"
#include "watchdog/helper/gateway_ops.hpp"
#include "watchdog/helper/probe.hpp"
#include "watchdog/helper/service.hpp"

#include <algorithm>
#include <set>

namespace watchdog::helper {
namespace fs = std::filesystem;

std::string error_message(const HelperError& error) {
    switch (error.kind) {
        case HelperErrorKind::unresolved: return "helper engine is unresolved in the shared foundation";
        case HelperErrorKind::invalid_request: return "helper request is invalid";
        case HelperErrorKind::denied: return "helper operation was denied";
        case HelperErrorKind::runtime:
            return "helper runtime failed: " +
                   std::string(core::error_message(error.source.value_or(core::RuntimeError::unresolved)));
    }
    return "helper request is invalid";
}

HelperScope::HelperScope(core::ExecutionTarget target_arg, fs::path home_arg,
        core::HelperInvocation invocation_arg, std::vector<accounts::Profile> profiles_arg,
        std::vector<core::VerbNeed> allowed)
    : target(target_arg), home(std::move(home_arg)), invocation(std::move(invocation_arg)),
      profiles(std::move(profiles_arg)), allowed_(std::move(allowed)) {
    // The canonical Rust profile comes first. Legacy aliases keep registry order.
    std::ranges::sort(profiles, {}, [](const accounts::Profile& profile) {
        const std::string_view name = profile.id.value();
        const bool canonical_primary = name == "primary" && profile.config_home.filename() == ".codex";
        return std::pair{!canonical_primary, name};
    });
}

HelperScope HelperScope::from_context(const HelperContext& context) {
    std::set<core::VerbNeed> allowed;
    for (const auto verb : core::ALL_VERBS)
        for (const auto need : core::verb_needs(verb))
            if (context.allows(need)) allowed.insert(need);
    const auto profiles = context.profiles();
    return {context.target(), context.home(), context.invocation(),
            {profiles.begin(), profiles.end()}, {allowed.begin(), allowed.end()}};
}

HelperScope HelperScope::fixture(core::ExecutionTarget target, fs::path home,
        core::HelperInvocation invocation, std::span<const core::VerbNeed> allowed) {
    auto registry = accounts::AccountRegistry::discover(home, core::state_root(home));
    return {target, std::move(home), std::move(invocation), std::move(registry.profiles),
            {allowed.begin(), allowed.end()}};
}

#ifndef NDEBUG
core::Result<HelperScope, HelperError> HelperScope::fixture_gateway_reload(
        fs::path home, std::span<const core::VerbNeed> allowed) {
#ifdef __APPLE__
    if (!home.is_absolute()) return HelperError{HelperErrorKind::invalid_request};
    std::error_code error;
    home = fs::canonical(home, error);
    if (error || home == core::host_config(core::HostId::mac).home) return HelperError{HelperErrorKind::invalid_request};
    auto scope = fixture(core::ExecutionTarget::remote(core::HostId::mac), std::move(home),
                         *core::HelperInvocation::make(core::Verb::gateway_reload), allowed);
    scope.gateway_fixture_ = true;
    return scope;
#else
    (void)home;
    (void)allowed;
    return HelperError{HelperErrorKind::invalid_request};
#endif
}
#endif

bool HelperScope::gateway_fixture() const {
    return gateway_fixture_;
}

bool HelperScope::allows(core::VerbNeed need) const {
    return std::ranges::find(allowed_, need) != allowed_.end();
}

const accounts::Profile* HelperScope::profile(const core::ProfileId& id) const {
    const auto it = std::ranges::find(profiles, id, &accounts::Profile::id);
    return it == profiles.end() ? nullptr : &*it;
}

core::HelperEnvelope envelope(std::string_view op, bool ok,
        std::optional<std::string> detail, core::JsonObject fields) {
    return {std::string(op), ok, std::move(detail), std::move(fields)};
}

gateway::GatewayPoolFacts gateway_unknown_pool(std::string detail) {
    return {gateway::GatewayPoolState::unknown, {}, {}, {}, {}, false, std::move(detail), {}};
}

HelperResult dispatch(const HelperContext& context, const core::HelperRequest& request,
                      core::RuntimePort& runtime, const core::Clock& clock) {
    const auto& invocation = request.invocation();
    if (invocation != context.invocation()) return HelperError{HelperErrorKind::invalid_request};
    auto scope = HelperScope::from_context(context);
    if (const auto& id = invocation.profile(); id) {
        const auto* selected = scope.profile(*id);
        // First import has a typed absence precondition and performs its own
        // directory and retirement checks before creating a primary store.
        const bool first_import = invocation.verb() == core::Verb::import_profile &&
            !invocation.expected_sha256() && id->value() == "primary";
        if (selected ? selected->retired : !first_import) return HelperError{HelperErrorKind::invalid_request};
    }
    return run_scope(scope, request, runtime, clock);
}

HelperResult run_scope(const HelperScope& scope, const core::HelperRequest& request,
                       core::RuntimePort& runtime, const core::Clock& clock) {
    const auto& invocation = request.invocation();
    if (invocation != scope.invocation) return HelperError{HelperErrorKind::invalid_request};
    using enum core::Verb;
    switch (invocation.verb()) {
        case inspect: return helper::inspect(scope, runtime);
        case probe: return probe_envelope(scope, runtime, clock);
        case cycle: return helper::cycle(scope, runtime, clock);
        case validate: return helper::validate(scope, *invocation.profile(), runtime, clock);
        case validate_all: return helper::validate_all(scope, runtime, clock);
        case refresh_profile: return helper::refresh_profile(scope, *invocation.profile(), runtime, clock);
        case adopt:
        case export_profile:
        case import_profile:
        case gateway_pool_repair:
            return credential_operation(scope, request, runtime, clock);
        case recover: return helper::recover(scope, runtime, clock);
        case restart_daemon: return helper::restart_daemon(scope, runtime, clock);
        case logs: return helper::logs(scope, *invocation.lines());
        case update: return helper::update(scope, runtime, clock);
        case config_ensure: return helper::config_ensure(scope, clock);
        case gateway_reload: return helper::gateway_reload(scope, runtime, clock);
        case gateway_pool: return helper::gateway_pool(scope, runtime, clock);
        case gateway_ensure: return helper::gateway_ensure(scope, runtime);
        case gateway_restart: return helper::gateway_restart(scope, runtime);
    }
    return HelperError{HelperErrorKind::invalid_request};
}

}  // namespace watchdog::helper

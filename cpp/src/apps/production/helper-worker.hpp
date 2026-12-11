#pragma once

#include "watchdog/credentials/credentials.hpp"
#include "watchdog/helper/helper.hpp"
#include "watchdog/platform/platform.hpp"

#include <algorithm>
#include <cstdio>
#include <ostream>
#include <utility>

namespace watchdog::apps {

inline constexpr std::string_view retired_profile = "ubiquity";

class DiscoveredHelperContext final : public helper::HelperContext {
public:
    DiscoveredHelperContext(const platform::HelperContext& context,
                            std::vector<accounts::Profile> profiles)
        : context_(context), profiles_(std::move(profiles)) {}

    core::ExecutionTarget target() const override { return context_.target(); }
    const std::filesystem::path& home() const override { return context_.home(); }
    const core::HelperInvocation& invocation() const override { return context_.invocation(); }
    std::span<const accounts::Profile> profiles() const override { return profiles_; }
    bool allows(core::VerbNeed need) const override { return context_.capabilities().allows(need); }

private:
    const platform::HelperContext& context_;
    std::vector<accounts::Profile> profiles_;
};

inline core::Result<core::Json, core::RuntimeError> encode_access_candidate(
    const credentials::AccessEnvelope& envelope) {
    return credentials::to_json(envelope);
}

inline bool needs_account_discovery(core::Verb verb) {
    using enum core::Verb;
    switch (verb) {
        case logs:
        case update:
        case recover:
        case config_ensure:
        case gateway_reload:
        case gateway_pool:
        case gateway_ensure:
        case gateway_restart:
            // These unscoped grants use fixed paths and do not consume account identity.
            return false;
        default:
            return true;
    }
}

inline int dispatch_helper_request(const platform::HelperContext& context,
                                  const core::HelperRequest& request, core::RuntimePort& runtime,
                                  const core::Clock& clock, std::ostream& output) {
    if (context.invocation() != request.invocation()) {
        return 65;
    }
    const auto verb = request.invocation().verb();
    if (context.target() == core::ExecutionTarget::local_pi() && verb == core::Verb::update) {
        return platform::UNRESOLVED_BACKEND_EXIT_CODE;
    }
    auto discovery = needs_account_discovery(verb)
        ? accounts::AccountRegistry::discover(context.home(), core::state_root(context.home()))
        : accounts::DiscoveryResult{};
    const auto home_unreadable = std::ranges::any_of(discovery.diagnostics,
        [&](const auto& diagnostic) {
            return diagnostic.path == context.home()
                && diagnostic.error != std::errc::no_such_file_or_directory;
        });
    if (home_unreadable) {
        std::fputs("platform=unresolved stage=account-discovery\n", stderr);
        return platform::UNRESOLVED_BACKEND_EXIT_CODE;
    }
    std::erase_if(discovery.profiles, [](const accounts::Profile& profile) {
        return profile.id.value() == retired_profile;
    });
    const DiscoveredHelperContext helper_context(context, std::move(discovery.profiles));
    const auto response = helper::dispatch(helper_context, request, runtime, clock);
    if (!response) {
        using enum helper::HelperErrorKind;
        switch (response.error().kind) {
            case unresolved:
            case denied: return platform::UNRESOLVED_BACKEND_EXIT_CODE;
            case invalid_request: return 65;
            case runtime: return 1;
        }
        return 1;
    }
    output << core::serialize_json(core::to_json(*response)) << '\n';
    return output.flush() ? 0 : 1;
}

}  // namespace watchdog::apps

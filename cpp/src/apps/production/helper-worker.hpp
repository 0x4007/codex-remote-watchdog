#pragma once

#include "watchdog/credentials/credentials.hpp"
#include "watchdog/helper/helper.hpp"
#include "watchdog/platform/launch.hpp"

#include <algorithm>
#include <cstdio>
#include <ostream>
#include <utility>

namespace watchdog::apps {

inline constexpr std::string_view retired_profile = "ubiquity";

class DiscoveredHelperContext final : public helper::HelperContext {
public:
    DiscoveredHelperContext(const platform::HelperContext& context,
                            std::span<const accounts::Profile> profiles)
        : context_(context), profiles_(profiles) {}

    core::ExecutionTarget target() const override { return context_.target(); }
    const std::filesystem::path& home() const override { return context_.home(); }
    const core::HelperInvocation& invocation() const override { return context_.invocation(); }
    std::span<const accounts::Profile> profiles() const override { return profiles_; }
    bool allows(core::VerbNeed need) const override { return context_.capabilities().allows(need); }

private:
    const platform::HelperContext& context_;
    std::span<const accounts::Profile> profiles_;
};

inline core::Result<core::Json, core::RuntimeError> encode_access_candidate(
    const credentials::AccessEnvelope& envelope) {
    return credentials::to_json(envelope);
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
    accounts::DiscoveryResult discovery;
    std::span<const accounts::Profile> profiles;
    if (const auto& snapshot = context.account_snapshot()) {
        profiles = snapshot->profiles();
        const auto& call = context.invocation();
        if (verb == core::Verb::import_profile && !call.expected_sha256() &&
            call.profile()->value() == "primary" && !accounts::AccountSnapshot::primary_creation_allowed(
                context.home(), core::state_root(context.home()))) {
            return platform::UNRESOLVED_BACKEND_EXIT_CODE;
        }
    } else if (platform::uses_account_snapshot(verb)) {
        if (context.target().remote_host() == core::HostId::mac &&
            (context.home().native() == context.target().home() || platform::is_worker_process())) {
            return platform::UNRESOLVED_BACKEND_EXIT_CODE;
        }
        discovery = accounts::AccountRegistry::discover(context.home(), core::state_root(context.home()));
        if (std::ranges::any_of(discovery.diagnostics, [&](const auto& diagnostic) {
                return diagnostic.path == context.home()
                    && diagnostic.error != std::errc::no_such_file_or_directory;
            })) {
            std::fputs("platform=unresolved stage=account-discovery\n", stderr);
            return platform::UNRESOLVED_BACKEND_EXIT_CODE;
        }
        std::erase_if(discovery.profiles, [](const accounts::Profile& profile) {
            return profile.id.value() == retired_profile;
        });
        profiles = discovery.profiles;
    }
    const DiscoveredHelperContext helper_context(context, profiles);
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

#include "../../src/apps/production/helper-worker.hpp"
#include "../../src/platform/launch_internal.hpp"
#include "watchdog/platform/confinement.hpp"

#include <cstdlib>
#include <iostream>

namespace {

struct FixtureClock final : watchdog::core::Clock {
    std::int64_t wall_ms() const override { return 1'900'000'000'000; }
    std::uint64_t monotonic_ms() const override { return 0; }
};

}  // namespace

int main(int argc, char** argv) {
    using namespace watchdog;
    if (!platform::is_worker_process()) {
        return 78;
    }
#ifdef __linux__
    if (!platform::linux_confinement::install_worker_seccomp()) {
        return 78;
    }
#endif
    const std::vector<std::string> args(argv + 1, argv + argc);
    const auto invocation = core::HelperInvocation::parse(args);
    const auto primary = *core::ProfileId::parse("primary");
    if (!invocation || invocation->verb() != core::Verb::import_profile || invocation->profile() != primary) {
        return 65;
    }
    auto input = platform::detail::read_helper_stdin();
    auto channel = platform::inherited_channel();
    if (!input || !channel) {
        return 78;
    }
    platform::BrokerRuntime runtime(std::move(*channel), apps::encode_access_candidate);
    const auto bootstrap = platform::bootstrap_worker(runtime, platform::PlatformRole::helper, args);
    const char* fixture_home = std::getenv("HOME");
    if (!bootstrap || !fixture_home) {
        return 78;
    }
    const auto target = bootstrap->second;
    const std::filesystem::path home(fixture_home);
    if (!home.is_absolute() || home == target.home()) {
        return 78;
    }
    std::cout << "bootstrap=verified\n";
    const auto request = core::HelperRequest::make(*invocation, std::move(*input));
    if (!request) {
        return 65;
    }
    // The fixture supervisor admits this exact primary before launch. Supply
    // the same account snapshot inside the worker, where Seatbelt can deny
    // enumerating the synthetic home directory.
    auto scope = helper::HelperScope::fixture(target, home, *invocation, core::verb_needs(invocation->verb()));
    scope.profiles = {{primary, core::profile_path(home, primary),
                       core::profile_config_home(home, primary), core::profile_socket(home, primary)}};
    const auto result = helper::run_scope(scope, *request, runtime, FixtureClock{});
    if (!result) {
        return 65;
    }
    std::cout << "helperEnvelope=" << core::serialize_json(core::to_json(*result)) << '\n';
    return 0;
}

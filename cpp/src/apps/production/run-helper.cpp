#include "helper-worker.hpp"
#include "worker-entry.hpp"

#include "../../platform/launch_internal.hpp"

#include <iostream>

namespace {

int run_worker(const watchdog::platform::HelperContext& context,
               const watchdog::core::HelperRequest& request, watchdog::core::RuntimePort& runtime) {
    const watchdog::core::SystemClock clock;
    return watchdog::apps::dispatch_helper_request(context, request, runtime, clock, std::cout);
}

}  // namespace

int main(int argc, char* argv[]) {
    namespace apps = watchdog::apps;
    namespace core = watchdog::core;
    namespace platform = watchdog::platform;
    const std::vector<std::string> args(argv + 1, argv + argc);
    const auto invocation = platform::helper_entry_arguments(args);
    if (!invocation || (invocation->profile() && invocation->profile()->value() == apps::retired_profile)) {
        return platform::INVALID_ENTRYPOINT_EXIT_CODE;
    }
    if (!apps::valid_worker_configuration()) {
        return platform::UNRESOLVED_BACKEND_EXIT_CODE;
    }
    if (!platform::is_worker_process()) {
        if (const char* target = std::getenv("WATCHDOG_EXECUTION_TARGET")) {
            const auto host = core::parse_host_id(target);
            const auto selected_platform = platform::platform_target();
            const bool local_pi = std::string_view(target) == "pi"
                && selected_platform == core::NativeTarget::linux_arm64;
            if (!local_pi && (!host || core::native_target(*host) != selected_platform)) {
                return platform::INVALID_ENTRYPOINT_EXIT_CODE;
            }
        }
        const auto target = platform::execution_target_from_environment();
        const bool pi_update = target == core::ExecutionTarget::local_pi()
            && invocation->verb() == core::Verb::update;
        if (pi_update || !apps::supervisor_release_matches(core::HELPER_PROGRAM)) {
            // Retain the platform's admission and stdin exit codes on early refusal.
            if (const auto admitted = platform::admit_helper(target, args); !admitted) {
                return admitted.error().exit_code();
            }
            if (!platform::detail::read_helper_stdin()) {
                return 65;
            }
            return pi_update ? platform::UNRESOLVED_BACKEND_EXIT_CODE : apps::release_identity_failure();
        }
    }
    return apps::ignore_broken_pipe()
        ? platform::run_helper_entry(args, run_worker, apps::encode_access_candidate) : 1;
}

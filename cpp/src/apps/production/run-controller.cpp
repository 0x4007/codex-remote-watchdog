#include "controller-worker.hpp"
#include "worker-entry.hpp"

#include <iostream>

namespace {

int run_worker(watchdog::core::ExecutionTarget target, watchdog::core::RuntimePort& runtime) {
    if (target != watchdog::core::ExecutionTarget::local_pi()) {
        return watchdog::platform::UNRESOLVED_BACKEND_EXIT_CODE;
    }
    const watchdog::core::SystemClock clock;
    return watchdog::apps::run_controller_cycle(target.home(), runtime, clock, std::cout);
}

}  // namespace

int main(int argc, char* argv[]) {
    namespace apps = watchdog::apps;
    namespace core = watchdog::core;
    namespace platform = watchdog::platform;
    const std::vector<std::string> args(argv + 1, argv + argc);
    if (const auto valid = platform::controller_entry_arguments(args); !valid) {
        return valid.error().exit_code();
    }
    if (!apps::valid_worker_configuration()) {
        return platform::UNRESOLVED_BACKEND_EXIT_CODE;
    }
    if (!platform::is_worker_process() && !apps::supervisor_release_matches(core::CONTROLLER_PROGRAM)) {
        return apps::release_identity_failure();
    }
    return apps::ignore_broken_pipe() ? platform::run_controller_entry(args, run_worker) : 1;
}

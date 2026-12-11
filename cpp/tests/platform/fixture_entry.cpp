#include "watchdog/platform/entry.hpp"

#include <cstdio>
#include <string>
#include <vector>

namespace {

#ifdef WATCHDOG_CONTROLLER_ENTRY
int dispatch_fixture(watchdog::core::ExecutionTarget, watchdog::core::RuntimePort&) {
#else
int dispatch_fixture(const watchdog::platform::HelperContext&, const watchdog::core::HelperRequest&,
                     watchdog::core::RuntimePort&) {
#endif
    (void)std::fputs("fixture engine reached\n", stdout);
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    const std::vector<std::string> args(argv + 1, argv + argc);
#ifdef WATCHDOG_CONTROLLER_ENTRY
    return watchdog::platform::run_controller_entry(args, dispatch_fixture);
#else
    return watchdog::platform::run_helper_entry(args, dispatch_fixture);
#endif
}

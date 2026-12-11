#include "watchdog/platform/launch.hpp"

#include <cstdio>
#include <string>
#include <vector>

namespace {

int dispatch_fixture(const watchdog::platform::HelperContext&, const watchdog::core::HelperRequest&,
                     watchdog::core::RuntimePort&) {
    // Reaching the engine would invalidate the bootstrap-refusal tests.
    (void)std::fputs("fixture helper context reached\n", stdout);
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    return watchdog::platform::run_helper_worker(std::vector<std::string>(argv + 1, argv + argc),
                                                  dispatch_fixture);
}

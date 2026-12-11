#define DOCTEST_CONFIG_IMPLEMENT
#include "fixtures.hpp"

#include <exception>
#include <string_view>

std::filesystem::path watchdog::state::tests::executable_path;

int main(int argc, char** argv) {
    using namespace watchdog::state::tests;
    if (argc == 4 && std::string_view(argv[1]) == "--cycle-lock-fixture-child") {
        try {
            return cycle_lock_fixture_child(argv[2], argv[3]);
        } catch (const std::exception&) {
            return 1;
        }
    }
    executable_path = std::filesystem::absolute(argv[0]);
    doctest::Context context(argc, argv);
    return context.run();
}

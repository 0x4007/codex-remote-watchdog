#include "watchdog/io/process.hpp"

#include <doctest.h>

namespace watchdog::platform {
namespace {

using namespace std::chrono_literals;

core::ProcessOutput run(const std::filesystem::path& program, std::vector<std::string> args) {
    const std::map<std::string, std::string> env;
    auto result = io::run_bounded({program, std::move(args), 5s, std::nullopt, 4096, env});
    REQUIRE(result);
    return std::move(*result);
}

TEST_CASE("dev_binaries_fail_closed_without_an_immutable_release_manifest") {
    const auto controller = run(WATCHDOG_CONTROLLER_ENTRYPOINT, {});
    CHECK(controller.code == 78);
    CHECK(controller.stdout_bytes.empty());
    const auto helper = run(WATCHDOG_HELPER_ENTRYPOINT, {"inspect"});
    CHECK(helper.code == 78);
    CHECK(helper.stdout_bytes.empty());
}

TEST_CASE("helper_entrypoint_rejects_an_eighteenth_verb_before_launch") {
    const auto helper = run(WATCHDOG_HELPER_ENTRYPOINT, {"shell"});
    CHECK(helper.code == 64);
    CHECK(helper.stdout_bytes.empty());
}

TEST_CASE("controller_entrypoint_rejects_flags_before_launch") {
    const auto controller = run(WATCHDOG_CONTROLLER_ENTRYPOINT, {"--help"});
    CHECK(controller.code == 64);
    CHECK(controller.stdout_bytes.empty());
}

}  // namespace
}  // namespace watchdog::platform

#include "platform_fixture.hpp"
#include "watchdog/platform/resource.hpp"

#include <doctest.h>

#include <algorithm>

namespace watchdog::platform::resource {
namespace {

TEST_CASE("fabricated_scope_reads_actual_limits_and_leaves_missing_values_explicit") {
    const test::TempDirectory fixture("wd-resource-");
    const auto scope = fixture.path() / "user.slice/app.slice/watchdog.scope";
    std::filesystem::create_directories(scope);
    test::write(scope / "memory.high", "100663296\n");
    test::write(scope / "memory.max", "167772160\n");
    test::write(scope / "memory.swap.max", "67108864\n");
    test::write(scope / "cpu.max", "25000 100000\n");
    test::write(scope / "pids.max", "64\n");
    test::write(scope / "memory.current", "1011712\n");
    test::write(scope / "memory.peak", "1765376\n");
    test::write(scope / "cpu.stat", "usage_usec 122329\nuser_usec 41941\nsystem_usec 80388\n");
    const auto snapshot = read_scope(fixture.path(), "/user.slice/app.slice/watchdog.scope");
    CHECK(memory_peak_bytes(snapshot) == 1'765'376);
    CHECK(cpu_usage_usec(snapshot) == 122'329);
    CHECK(snapshot.values.at("memory.high") == "100663296");
    CHECK(std::ranges::find(snapshot.unavailable, "pids.current") != snapshot.unavailable.end());
    CHECK(format_report(snapshot) == "cgroup=" + scope.string() +
        "\ncpu.max=25000 100000\ncpu.stat=usage_usec 122329\nuser_usec 41941\nsystem_usec 80388"
        "\nmemory.current=1011712\nmemory.high=100663296\nmemory.max=167772160\nmemory.peak=1765376"
        "\nmemory.swap.max=67108864\npids.max=64\nunavailable=memory.swap.current,pids.current");
}

TEST_CASE("cgroup_escape_is_rejected") {
    const auto snapshot = read_scope("/tmp/fixture", "/../../outside");
    CHECK(snapshot.cgroup == "<invalid>");
    CHECK(snapshot.values.empty());
    CHECK(snapshot.unavailable == std::vector<std::string>{"cgroup"});
}

}  // namespace
}  // namespace watchdog::platform::resource

#define DOCTEST_CONFIG_IMPLEMENT
#include <doctest.h>

#include "watchdog/io/process.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>

namespace {

std::array<std::filesystem::path, 4> programs;

void expect(const std::filesystem::path& program, std::vector<std::string> args,
            int code, std::string_view out = {}, std::string_view err = {}) {
    CAPTURE(program.string());
    const watchdog::core::ProcessSpec process{
        .program = program,
        .args = std::move(args),
        .timeout = std::chrono::seconds(4),
        .stdin_bytes = std::nullopt,
        .max_output_bytes = 4096,
        .env = std::map<std::string, std::string>{},
    };
    const auto result = watchdog::io::run_bounded(process);
    REQUIRE(result);
    CHECK_FALSE(result->timed_out);
    CHECK_FALSE(result->stdout_truncated);
    CHECK_FALSE(result->stderr_truncated);
    CHECK(result->code == code);
    CHECK(std::string(result->stdout_bytes.begin(), result->stdout_bytes.end()) == out);
    CHECK(std::string(result->stderr_bytes.begin(), result->stderr_bytes.end()) == err);
}

TEST_CASE("bare supervisors distinguish invalid argv from an unresolved release") {
    constexpr auto unresolved = "platform=unresolved stage=release-identity\n";
    expect(programs[0], {}, 78, {}, unresolved);
    expect(programs[0], {"--version"}, 64);
    expect(programs[1], {}, 64);
    expect(programs[1], {"cycle"}, 78, {}, unresolved);
    expect(programs[1], {"cycle", "extra"}, 64);
    expect(programs[1], {"gateway-ensure"}, 78, {}, unresolved);
    expect(programs[1], {"gateway-restart"}, 78, {}, unresolved);
}

TEST_CASE("operator and canary binaries dispatch their own fixed grammars") {
    expect(programs[2], {"abi"}, 64, {}, "missing path\n");
    expect(programs[2], {"abi", "unused", "other"}, 64, {}, "invalid target\n");
    expect(programs[3], {}, 64);
    expect(programs[3], {"exec", "/bin/sh"}, 64);
    expect(programs[3], {"exec", "/usr/bin/true"}, 0, "started=1 operation=exec result=0 errno=0\n");
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc != 5) {
        std::fputs("smoke tests require four executable paths\n", stderr);
        return 1;
    }
    std::copy_n(argv + 1, programs.size(), programs.begin());
    return doctest::Context{}.run();
}

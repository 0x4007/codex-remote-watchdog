#define DOCTEST_CONFIG_IMPLEMENT
#include <doctest.h>

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <span>
#include <spawn.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

namespace {

std::span<char*> executable_paths;

class CapturedStream {
public:
    explicit CapturedStream(const std::filesystem::path& directory) {
        auto path = (directory / "phase0-smoke.XXXXXX").string();
        descriptor_ = ::mkstemp(path.data());
        REQUIRE(descriptor_ >= 0);

        // Keep captures local to the build directory with no persistent output files.
        if (::unlink(path.c_str()) != 0) {
            ::close(descriptor_);
            FAIL("could not unlink the smoke test capture file");
        }
    }

    ~CapturedStream() { ::close(descriptor_); }

    CapturedStream(const CapturedStream&) = delete;
    CapturedStream& operator=(const CapturedStream&) = delete;

    int descriptor() const { return descriptor_; }

    std::string contents() const {
        std::array<char, 64> buffer{};
        ssize_t count;
        do {
            count = ::pread(descriptor_, buffer.data(), buffer.size(), 0);
        } while (count < 0 && errno == EINTR);
        REQUIRE(count >= 0);
        REQUIRE(static_cast<std::size_t>(count) < buffer.size());
        return {buffer.data(), static_cast<std::size_t>(count)};
    }

private:
    int descriptor_;
};

struct Result {
    int exit_code;
    std::string standard_output;
    std::string standard_error;
};

Result invoke(char* executable, char* first_argument = nullptr, char* second_argument = nullptr) {
    const auto directory = std::filesystem::path(executable).parent_path();
    const CapturedStream standard_output(directory);
    const CapturedStream standard_error(directory);

    posix_spawn_file_actions_t actions;
    REQUIRE(::posix_spawn_file_actions_init(&actions) == 0);
    const auto destroy_actions = [](posix_spawn_file_actions_t* active_actions) {
        ::posix_spawn_file_actions_destroy(active_actions);
    };
    const std::unique_ptr<posix_spawn_file_actions_t, decltype(destroy_actions)>
        actions_cleanup(&actions, destroy_actions);
    REQUIRE(::posix_spawn_file_actions_adddup2(&actions, standard_output.descriptor(), STDOUT_FILENO) == 0);
    REQUIRE(::posix_spawn_file_actions_adddup2(&actions, standard_error.descriptor(), STDERR_FILENO) == 0);
    REQUIRE(::posix_spawn_file_actions_addclose(&actions, standard_output.descriptor()) == 0);
    REQUIRE(::posix_spawn_file_actions_addclose(&actions, standard_error.descriptor()) == 0);

    pid_t child{};
    char* arguments[]{executable, first_argument, second_argument, nullptr};
    char* environment[]{nullptr};
    REQUIRE(::posix_spawn(&child, executable, &actions, nullptr, arguments, environment) == 0);

    int status{};
    pid_t waited;
    do {
        waited = ::waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    REQUIRE(waited == child);
    REQUIRE(WIFEXITED(status));
    return {WEXITSTATUS(status), standard_output.contents(), standard_error.contents()};
}

void check_unresolved(const Result& result) {
    CHECK(result.exit_code == 78);
    CHECK(result.standard_output.empty());
    CHECK((result.standard_error == "phase0 unresolved\n"));
}

TEST_CASE("Phase 0 executables refuse unresolved work") {
    for (auto* executable : executable_paths) {
        CAPTURE(std::filesystem::path(executable).filename().string());
        check_unresolved(invoke(executable));
    }
}

TEST_CASE("Phase 0 executables return a version") {
    char version_argument[] = "--version";
    for (auto* executable : executable_paths) {
        CAPTURE(std::filesystem::path(executable).filename().string());
        const auto result = invoke(executable, version_argument);
        CHECK(result.exit_code == 0);
        CHECK((result.standard_output == "watchdog-cpp phase0\n"));
        CHECK(result.standard_error.empty());
    }
}

TEST_CASE("Phase 0 executables refuse extra version arguments") {
    char version_argument[] = "--version";
    char extra_argument[] = "extra";
    for (auto* executable : executable_paths) {
        CAPTURE(std::filesystem::path(executable).filename().string());
        check_unresolved(invoke(executable, version_argument, extra_argument));
    }
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc != 5) {
        std::fputs("smoke tests require paths to all four Phase 0 executables\n", stderr);
        return EXIT_FAILURE;
    }
    executable_paths = std::span(argv + 1, 4);
    doctest::Context context;
    return context.run();
}

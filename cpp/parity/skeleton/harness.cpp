#include "json.hpp"
#include "process.hpp"

#include <exception>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

#include <sys/wait.h>

namespace {

struct Options {
    char* fixture{};
    char* rust_command{};
    char* cpp_command{};
};

Options parse_options(int argc, char** argv) {
    if (argc != 7) {
        return {};
    }
    Options options;
    for (int index = 1; index < argc; index += 2) {
        const std::string_view flag(argv[index]);
        char** destination;
        if (flag == "--fixture") {
            destination = &options.fixture;
        } else if (flag == "--rust-command") {
            destination = &options.rust_command;
        } else if (flag == "--cpp-command") {
            destination = &options.cpp_command;
        } else {
            return {};
        }
        if (*destination != nullptr || argv[index + 1][0] == '\0') {
            return {};
        }
        *destination = argv[index + 1];
    }
    return options;
}

std::optional<parity::ProcessOutput> run(std::string_view side, char* command, char* fixture) {
    try {
        auto output = parity::run_fixture(command, fixture);
        if (WIFSIGNALED(output.status)) {
            throw std::runtime_error("fixture terminated by signal " + std::to_string(WTERMSIG(output.status)));
        }
        if (!WIFEXITED(output.status)) {
            throw std::runtime_error("fixture did not exit normally");
        }
        if (const int status = WEXITSTATUS(output.status); status != 0) {
            throw std::runtime_error("fixture exited with status " + std::to_string(status));
        }
        return output;
    } catch (const std::exception& error) {
        // Captured stderr is intentionally omitted from diagnostics.
        std::cerr << side << ": " << error.what() << '\n';
        return std::nullopt;
    }
}

}  // namespace

int main(int argc, char** argv) {
    const auto options = parse_options(argc, argv);
    if (options.fixture == nullptr || options.rust_command == nullptr || options.cpp_command == nullptr) {
        std::cerr << "Usage: watchdog-parity --fixture <path> --rust-command <path> --cpp-command <path>\n";
        return 2;
    }

    const auto rust = run("Rust command", options.rust_command, options.fixture);
    const auto cpp = run("C++ command", options.cpp_command, options.fixture);
    if (!rust || !cpp) {
        return 2;
    }
    try {
        return parity::compare_json(rust->standard_output, cpp->standard_output, std::cerr) ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 2;
    }
}

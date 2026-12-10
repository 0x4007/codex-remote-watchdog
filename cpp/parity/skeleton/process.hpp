#pragma once

#include <string>

namespace parity {

struct ProcessOutput {
    std::string standard_output;
    std::string standard_error;
    int status{};
};

ProcessOutput run_fixture(char* command, char* fixture);

}  // namespace parity

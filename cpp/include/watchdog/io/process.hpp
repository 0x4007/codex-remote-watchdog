#pragma once

#include "watchdog/core/process.hpp"
#include "watchdog/io/fd.hpp"

namespace watchdog::io {

[[nodiscard]] core::Result<core::ProcessOutput, core::ProcessError>
run_bounded(const core::ProcessSpec& spec);

// Consumes the private worker descriptor and installs it at target_fd in the
// spawned child. The parent copy is closed once spawn completes.
[[nodiscard]] core::Result<core::ProcessOutput, core::ProcessError>
run_bounded_with_fd(const core::ProcessSpec& spec, UniqueFd descriptor, int target_fd);

class PosixProcessRunner final : public core::ProcessRunner {
public:
    [[nodiscard]] core::Result<core::ProcessOutput, core::ProcessError>
    run(const core::ProcessSpec& spec) override;
};

}  // namespace watchdog::io

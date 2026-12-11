#pragma once

#include "watchdog/controller/controller.hpp"

#include <iosfwd>
#include <string>

namespace watchdog::controller {

// Render one worker journal line, including its terminating newline.
[[nodiscard]] std::string render_journal_event(const CycleEvent& event);

// The confined platform worker supplies the completed cycle and its output stream.
[[nodiscard]] int finish_worker_cycle(
    const core::Result<CycleSummary, ControllerError>& cycle, std::ostream& output);

}  // namespace watchdog::controller

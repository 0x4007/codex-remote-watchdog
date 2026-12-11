#pragma once

#include "watchdog/controller/journal.hpp"
#include "watchdog/state/state.hpp"

namespace watchdog::apps {

inline int run_controller_cycle(const std::filesystem::path& home, core::RuntimePort& runtime,
                                const core::Clock& clock, std::ostream& output) {
    const state::FileStateStore store(state::watchdog_paths(home));
    return controller::finish_worker_cycle(controller::run_cycle(store, runtime, clock), output);
}

}  // namespace watchdog::apps

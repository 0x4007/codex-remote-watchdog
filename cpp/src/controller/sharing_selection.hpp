#pragma once

#include "watchdog/controller/model.hpp"

namespace watchdog::controller {

struct SharingCandidate {
    core::ExecutionTarget target;
    ProfileSummary profile;
};

[[nodiscard]] std::optional<SharingCandidate> select_share_owner(
    const state::WatchdogState& state, const Observations& observations,
    core::ExecutionTarget destination, const ProfileSummary& consumer,
    const state::AccessBinding* established, std::int64_t now);

}  // namespace watchdog::controller

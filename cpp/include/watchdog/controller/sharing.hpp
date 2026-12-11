#pragma once

#include "watchdog/controller/model.hpp"

#include <span>
#include <utility>

namespace watchdog::controller {

inline constexpr std::string_view ACCESS_SHARING = "access-only-v1";

struct ShareFailure {
    core::ExecutionTarget target;
    core::ProfileId profile;
    std::optional<std::string> account_id_hash;
    std::string reason;
};

struct ShareReport {
    std::vector<ShareFailure> failures;
    std::vector<std::pair<core::ExecutionTarget, core::ProfileId>> repaired;
    std::uint32_t applied = 0;
    std::uint32_t pool_failures = 0;
};

[[nodiscard]] ShareReport maintain_shared_access(state::WatchdogState& state,
                                                 Observations& observations,
                                                 std::span<const CredentialFailure> refresh_failures,
                                                 core::RuntimePort& runtime,
                                                 const core::Clock& clock, CycleLog& log);

[[nodiscard]] core::Result<std::vector<CredentialFailure>, ControllerError>
attempt_proactive_refresh(const state::StateStorePort& store, Observations& observations,
                          state::WatchdogState& state, core::RuntimePort& runtime,
                          const core::Clock& clock, CycleLog& log);

void fill_validations(const state::StateStorePort& store, core::RuntimePort& runtime,
                      const core::Clock& clock, state::ValidationCache& cache,
                      Observations& observations, CycleLog& log);

}  // namespace watchdog::controller

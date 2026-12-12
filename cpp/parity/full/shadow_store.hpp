#pragma once

#include "watchdog/state/state.hpp"

namespace shadow {

// The shadow peer runs one record at a time. Each virtual leaf retains its
// exact presence and JSON across all the record's cycles.
class MemoryStore final : public watchdog::state::StateStorePort {
public:
    explicit MemoryStore(const watchdog::core::Json& initial);
    ~MemoryStore() override;
    MemoryStore(const MemoryStore&) = delete;
    MemoryStore& operator=(const MemoryStore&) = delete;

    void set_lock(bool busy);
    void finish_lock() const;
    [[nodiscard]] watchdog::core::Json sidecars() const;

    watchdog::core::Result<watchdog::state::WatchdogState, watchdog::state::StateError>
        load(std::int64_t now_ms) const override;
    watchdog::core::Result<void, watchdog::state::StateError>
        save(const watchdog::state::WatchdogState& state) const override;
    watchdog::core::Result<watchdog::state::WatchdogLock, watchdog::state::StateError>
        acquire_lock(std::int64_t now_ms) const override;
    watchdog::core::Result<watchdog::state::ValidationCache, watchdog::state::StateError>
        load_validation_cache() const override;
    watchdog::core::Result<void, watchdog::state::StateError>
        save_validation_cache(const watchdog::state::ValidationCache& cache) const override;
    std::optional<watchdog::state::NotificationCooldown> notification_cooldown() const override;

private:
    mutable std::optional<bool> busy_;
    std::array<std::optional<std::string>, 3> files_;
};

}  // namespace shadow

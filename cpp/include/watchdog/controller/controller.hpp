#pragma once

#include "watchdog/controller/ports.hpp"
#include "watchdog/state/state.hpp"

namespace watchdog::controller {

struct CycleEvent {
    std::string action;
    std::optional<std::string> host;
    std::optional<std::string> result;
    std::optional<std::string> detail;
    std::map<std::string, std::string> fields;

    explicit CycleEvent(std::string_view name) : action(name) {}
    CycleEvent& with_host(std::string_view value) { host = value; return *this; }
    CycleEvent& with_result(std::string_view value) { result = value; return *this; }
    CycleEvent& with_detail(std::string_view value) { detail = value; return *this; }
    CycleEvent& field(std::string_view key, std::string_view value) {
        fields.insert_or_assign(std::string(key), std::string(value));
        return *this;
    }
    bool operator==(const CycleEvent&) const = default;
};

[[nodiscard]] core::Json to_json(const CycleEvent& event);

struct CycleLog {
    std::vector<CycleEvent> events;
    void push(CycleEvent event) { events.push_back(std::move(event)); }
};

struct CycleSummary {
    std::int64_t started_ms = 0;
    std::int64_t finished_ms = 0;
    std::vector<core::HostId> hosts_checked;
    std::string overall_status;
    std::uint32_t notifications_sent = 0;
    std::uint32_t notifications_suppressed = 0;
    std::uint32_t repairs_attempted = 0;
    std::uint32_t repairs_deferred = 0;
    std::uint32_t shares_applied = 0;
    std::uint32_t pool_failures = 0;
    std::vector<CycleEvent> events;
    bool operator==(const CycleSummary&) const = default;
};

class ControllerError {
public:
    enum class Kind { unresolved, invalid_state, persistence, denied, runtime };
    static const ControllerError unresolved;
    static const ControllerError invalid_state;
    static const ControllerError persistence;
    static const ControllerError denied;

    constexpr explicit ControllerError(core::RuntimeError cause) : kind_(Kind::runtime), cause_(cause) {}
    [[nodiscard]] constexpr Kind kind() const noexcept { return kind_; }
    [[nodiscard]] constexpr std::optional<core::RuntimeError> runtime_cause() const noexcept { return cause_; }
    bool operator==(const ControllerError&) const = default;

private:
    constexpr explicit ControllerError(Kind kind) : kind_(kind) {}
    Kind kind_;
    std::optional<core::RuntimeError> cause_;
};

inline constexpr ControllerError ControllerError::unresolved(Kind::unresolved);
inline constexpr ControllerError ControllerError::invalid_state(Kind::invalid_state);
inline constexpr ControllerError ControllerError::persistence(Kind::persistence);
inline constexpr ControllerError ControllerError::denied(Kind::denied);

[[nodiscard]] std::string error_message(ControllerError error);

[[nodiscard]] core::Result<CycleSummary, ControllerError> run_cycle(
    const state::StateStorePort& state, core::RuntimePort& runtime, const core::Clock& clock);
[[nodiscard]] core::Result<CycleSummary, ControllerError> run_cycle(
    const state::StateStorePort& state, ControllerServices& services, const core::Clock& clock);

}  // namespace watchdog::controller

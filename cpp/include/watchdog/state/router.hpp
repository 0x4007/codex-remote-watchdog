#pragma once

#include "watchdog/core/runtime.hpp"

#include <array>
#include <map>
#include <optional>
#include <string>
#include <string_view>

namespace watchdog::state {

using core::RepairStateFacts;

enum class RepairAction {
    host_repair_pool,
    host_restart_daemon,
    host_adopt_credential,
    host_ensure_config,
    host_recover,
    needs_human,
};

inline constexpr std::array REPAIR_ACTIONS{
    RepairAction::host_repair_pool,
    RepairAction::host_restart_daemon,
    RepairAction::host_adopt_credential,
    RepairAction::host_ensure_config,
    RepairAction::host_recover,
    RepairAction::needs_human,
};

inline constexpr double MODEL_ACTION_CONFIDENCE = 0.6;
inline constexpr std::string_view GATEWAY_DECISION_ENDPOINT = "https://ai.ubq.fi/v1/decisions";
inline constexpr std::string_view REPAIR_DECISION_MODEL = "~liquid/d1-ultra-latest";
inline constexpr std::string_view REPAIR_DECISION_RESOLVED_MODEL = "liquid/d1.3-ultra-20261130";

enum class RepairDecisionSource { rule, model, defer };

struct RepairDecision {
    RepairAction action;
    double confidence;
    std::map<std::string, double> probabilities;
    RepairDecisionSource source;
    std::string detail;

    bool operator==(const RepairDecision&) const = default;
};

[[nodiscard]] std::string_view as_str(RepairAction action);
[[nodiscard]] std::optional<RepairAction> parse_repair_action(std::string_view value);
[[nodiscard]] std::string_view as_str(RepairDecisionSource source);
[[nodiscard]] std::optional<RepairAction> rule_action(std::string_view reason);
[[nodiscard]] std::string build_repair_state(const RepairStateFacts& facts);
[[nodiscard]] core::Json build_request(const RepairStateFacts& facts);
[[nodiscard]] std::optional<RepairDecision> parse_model_decision(const core::Json& reply);
[[nodiscard]] core::Json to_json(const RepairDecision& decision);
[[nodiscard]] core::Result<RepairDecision, core::JsonError> repair_decision_from_json(
    const core::Json& value);

// Pure selection over an already-authorized reply. Fixed reasons ignore it.
[[nodiscard]] RepairDecision resolve_repair(const RepairStateFacts& facts,
                                            const core::Json* model_response = nullptr);

class RepairModelPort {
public:
    virtual ~RepairModelPort() = default;
    [[nodiscard]] virtual core::Result<core::Json, core::RuntimeError> decide(
        const RepairStateFacts& facts) = 0;
};

}  // namespace watchdog::state

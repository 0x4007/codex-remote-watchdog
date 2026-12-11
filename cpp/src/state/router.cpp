#include "watchdog/state/router.hpp"

#include "detail.hpp"

#include <algorithm>
#include <utility>

namespace watchdog::state {
namespace {

using core::JsonObject;

constexpr std::array repair_rules{
    std::pair{std::string_view("catalog_missing_model"), RepairAction::host_ensure_config},
    std::pair{std::string_view("codexPool=dead_slot"), RepairAction::host_repair_pool},
    std::pair{std::string_view("helper_error"), RepairAction::host_recover},
    std::pair{std::string_view("consecutiveFailures="), RepairAction::host_restart_daemon},
};

JsonObject option_criteria() {
    return {
        {"host_adopt_credential",
         "ask the already-running daemon to reload a credential store that was replaced underneath it, "
         "without a restart; correct when the credential file changed while the daemon kept running"},
        {"host_recover",
         "the general recovery path, for a host whose daemon cannot be restarted cleanly"},
        {"host_restart_daemon",
         "restart the host Codex daemon so it releases and reclaims its control socket; correct when the "
         "daemon log shows the control socket already in use, or the process predates an in-place CLI update"},
        {"needs_human",
         "no automated action applies; a person must resolve this, for example a superseded login or a "
         "session that must not be interrupted"},
    };
}

}  // namespace

std::string_view as_str(RepairAction action) {
    switch (action) {
        case RepairAction::host_repair_pool: return "host_repair_pool";
        case RepairAction::host_restart_daemon: return "host_restart_daemon";
        case RepairAction::host_adopt_credential: return "host_adopt_credential";
        case RepairAction::host_ensure_config: return "host_ensure_config";
        case RepairAction::host_recover: return "host_recover";
        case RepairAction::needs_human: return "needs_human";
    }
    return {};
}

std::optional<RepairAction> parse_repair_action(std::string_view value) {
    const auto found = std::ranges::find_if(REPAIR_ACTIONS, [value](auto action) {
        return as_str(action) == value;
    });
    return found != REPAIR_ACTIONS.end() ? std::optional(*found) : std::nullopt;
}

std::string_view as_str(RepairDecisionSource source) {
    switch (source) {
        case RepairDecisionSource::rule: return "rule";
        case RepairDecisionSource::model: return "model";
        case RepairDecisionSource::defer: return "defer";
    }
    return {};
}

std::optional<RepairAction> rule_action(std::string_view reason) {
    for (const auto& [label, action] : repair_rules) {
        if (reason.find(label) != std::string_view::npos) {
            return action;
        }
    }
    return std::nullopt;
}

std::string build_repair_state(const RepairStateFacts& facts) {
    std::string state = "Codex remote watchdog: a monitored host has a fault the watchdog cannot fix by rule.";
    const auto add = [&state](std::string_view label, std::optional<std::string_view> value) {
        if (value) {
            state += '\n';
            state.append(label);
            state += ": ";
            state.append(*value);
        }
    };
    add("Host", core::as_str(facts.host));
    add("Recorded reason", std::string_view(facts.reason));
    add("remoteControl status", facts.relay_status);
    if (facts.daemon_credential_stale) {
        add("daemon credential stale", *facts.daemon_credential_stale ? "true" : "false");
    }
    add("app-server version", facts.app_server_version);
    add("codex CLI version", facts.codex_version);
    add("gateway pool state", facts.pool_state);
    const auto attempts = std::to_string(facts.recovery_attempts);
    add("recovery attempts already made", std::string_view(attempts));
    add("daemon log tail", facts.daemon_log_tail);
    return state;
}

core::Json build_request(const RepairStateFacts& facts) {
    return JsonObject{
        {"model", REPAIR_DECISION_MODEL},
        {"questions", JsonObject{
            {"repair_action", JsonObject{
                {"criteria", option_criteria()},
                {"instructions",
                 "Which single repair action should the watchdog take for this host? Choose the least "
                 "invasive action that addresses the recorded fault."},
                {"type", "choice"},
            }},
        }},
        {"state", build_repair_state(facts)},
    };
}

std::optional<RepairDecision> parse_model_decision(const core::Json& reply) {
    const auto* answers = reply.get("answers");
    const auto* answer = answers ? answers->get("repair_action") : nullptr;
    if (!answer) {
        return std::nullopt;
    }
    const auto* choice = answer->get("choice");
    const auto* choice_name = choice ? choice->as_string() : nullptr;
    const auto action = choice_name ? parse_repair_action(*choice_name) : std::nullopt;
    const auto* score = answer->get("confidence");
    const auto confidence = score ? score->as_f64() : std::nullopt;
    if (!action || !confidence || !(*confidence >= 0.0 && *confidence <= 1.0)) {
        return std::nullopt;
    }
    std::map<std::string, double> probabilities;
    if (const auto* values = answer->get("probabilities")) {
        for (const auto option : REPAIR_ACTIONS) {
            if (const auto* value = values->get(as_str(option))) {
                if (const auto probability = value->as_f64()) {
                    probabilities.emplace(as_str(option), *probability);
                }
            }
        }
    }
    return RepairDecision{
        *action,
        *confidence,
        std::move(probabilities),
        RepairDecisionSource::model,
        "model chose " + std::string(as_str(*action)) + " at confidence " + detail::fixed_decimal(*confidence, 2),
    };
}

core::Json to_json(const RepairDecision& decision) {
    JsonObject probabilities;
    probabilities.reserve(decision.probabilities.size());
    for (const auto& [action, value] : decision.probabilities) {
        probabilities.emplace_back(action, value);
    }
    return JsonObject{
        {"action", as_str(decision.action)},
        {"confidence", decision.confidence},
        {"probabilities", std::move(probabilities)},
        {"source", as_str(decision.source)},
        {"detail", decision.detail},
    };
}

core::Result<RepairDecision, core::JsonError> repair_decision_from_json(const core::Json& value) {
    const auto* object = value.as_object();
    if (!object) {
        return core::JsonError::invalid_syntax;
    }
    const auto string_field = [object](std::string_view key) {
        const auto* field = detail::unique_field(*object, key);
        return field ? field->as_string() : nullptr;
    };
    const auto* action_name = string_field("action");
    const auto action = action_name ? parse_repair_action(*action_name) : std::nullopt;
    const auto* raw_confidence = detail::unique_field(*object, "confidence");
    const auto confidence = raw_confidence ? raw_confidence->as_f64() : std::nullopt;
    const auto* raw_probabilities = detail::unique_field(*object, "probabilities");
    const auto* entries = raw_probabilities ? raw_probabilities->as_object() : nullptr;
    const auto* source_name = string_field("source");
    constexpr std::array sources{RepairDecisionSource::rule, RepairDecisionSource::model,
                                 RepairDecisionSource::defer};
    const auto source = std::ranges::find_if(sources, [source_name](auto item) {
        return source_name && *source_name == as_str(item);
    });
    const auto* detail_text = string_field("detail");
    if (!action || !confidence || !entries || source == sources.end() || !detail_text) {
        return core::JsonError::invalid_syntax;
    }

    std::map<std::string, double> probabilities;
    for (const auto& [name, entry] : *entries) {
        const auto probability = entry.as_f64();
        if (!probability) {
            return core::JsonError::invalid_syntax;
        }
        probabilities.insert_or_assign(name, *probability);
    }
    return RepairDecision{*action, *confidence, std::move(probabilities), *source, *detail_text};
}

RepairDecision resolve_repair(const RepairStateFacts& facts, const core::Json* model_response) {
    if (const auto action = rule_action(facts.reason)) {
        return {*action, 1.0, {}, RepairDecisionSource::rule, "fixed mapping for " + facts.reason};
    }
    auto decision = model_response ? parse_model_decision(*model_response) : std::nullopt;
    if (!decision) {
        return {RepairAction::needs_human, 0.0, {}, RepairDecisionSource::defer,
                "the open case could not be routed"};
    }
    if (decision->confidence < MODEL_ACTION_CONFIDENCE) {
        decision->detail = "model confidence " + detail::fixed_decimal(decision->confidence, 2) +
            " is below the " + detail::fixed_decimal(MODEL_ACTION_CONFIDENCE, 1) + " action threshold";
        decision->action = RepairAction::needs_human;
        decision->source = RepairDecisionSource::defer;
    }
    return std::move(*decision);
}

}  // namespace watchdog::state

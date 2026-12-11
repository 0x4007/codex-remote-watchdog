#include "watchdog/controller/controller.hpp"
#include "watchdog/helper/gateway_ops.hpp"
#include "watchdog/helper/helper.hpp"

#include <cerrno>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <spawn.h>
#include <sys/wait.h>

namespace {

using namespace watchdog;
using core::Json;
using core::JsonArray;
using core::JsonObject;

void require(bool condition, std::string_view message) {
    if (!condition) throw std::runtime_error(std::string(message));
}

void guard_absolute_exec() {
    char program[] = "/usr/bin/true";
    char* const arguments[] = {program, nullptr};
    char* const environment[] = {nullptr};
    pid_t child = 0;
    const int result = ::posix_spawn(&child, program, nullptr, nullptr, arguments, environment);
    if (result == 0) {
        int status = 0;
        while (::waitpid(child, &status, 0) == -1 && errno == EINTR) {}
        throw std::runtime_error("offline guard allowed an absolute-path exec");
    }
    require(result == ENOENT || result == EACCES || result == EPERM, "unexpected exec guard result");
}

std::string_view text(const Json& value) {
    return *value.as_string();
}

class Clock : public core::Clock {
public:
    explicit Clock(std::int64_t now) : now_(now) {}
    std::int64_t wall_ms() const override { return now_; }
    std::uint64_t monotonic_ms() const override { return 0; }

private:
    std::int64_t now_;
};

core::ProcessOutput output(int code, std::string_view bytes) {
    return {code, false, {bytes.begin(), bytes.end()}, {}, false, false, 0};
}

core::HelperRun run_from(const Json& value) {
    return core::HelperRun::from_process(output(0, core::serialize_json(value)));
}

Json reservation(const state::HostState& host) {
    const auto optional = [](const auto& value) { return value ? Json(*value) : Json(nullptr); };
    return JsonObject{
        {"start", optional(host.gateway_ensure_attempt_ms)}, {"restart", optional(host.gateway_restart_attempt_ms)},
        {"pending", optional(host.gateway_ensure_pending)}, {"detail", optional(host.gateway_ensure_detail)},
        {"cycles", host.gateway_unhealthy_cycles}, {"unit", optional(host.gateway_unit_state)},
        {"since", optional(host.gateway_outage_since_ms)}, {"alerted", optional(host.gateway_outage_alerted)},
    };
}

Json notification_receipts(const state::WatchdogPaths& paths) {
    const auto path = paths.root / "notification-cooldowns.json";
    if (!std::filesystem::exists(path)) return nullptr;
    std::ifstream input(path);
    const std::string bytes{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    const auto ledger = core::parse_json(bytes);
    require(ledger.has_value(), "notification receipt readback failed");
    return *ledger;
}

Json project_gateway(const Json& evaluation) {
    JsonObject fields;
    for (const auto key : {"status", "listener", "health", "unitState"}) {
        const auto* value = evaluation.get(key);
        require(value != nullptr, "gateway observation is missing a required field");
        fields.emplace_back(key, *value);
    }
    return fields;
}

class FakeTransport : public core::RuntimePort {
public:
    FakeTransport(const Json& fixtures, const Json& cycle, const state::FileStateStore& store,
                  const std::filesystem::path& home, const Clock& clock)
        : fixtures_(fixtures), cycle_(cycle), store_(store), home_(home), clock_(clock) {}

    core::Result<core::HelperRun, core::RuntimeError> run_helper(
        core::ExecutionTarget target, const core::HelperRequest& request,
        std::chrono::milliseconds deadline) override {
        require(!request.stdin_bytes(), "unexpected helper stdin");
        const auto verb = request.invocation().verb();
        if (verb == core::Verb::inspect && !target.remote_host()) {
            return run_from(JsonObject{{"op", "inspect"}, {"ok", true}, {"profiles", JsonArray{}}});
        }
        const auto host = core::as_str(target);
        require(target.remote_host().has_value(), "unexpected local invocation");
        const auto* older = cycle_.get("olderHelper");
        const bool older_helper = older && text(*older) == host;
        if (verb == core::Verb::cycle) {
            Json envelope = *cycle_.get("cycleEnvelope");
            core::set(*envelope.as_object(), "host", host);
            if (older_helper) core::set(*envelope.as_object(), "verbs", *cycle_.get("olderHelperVerbs"));
            Json evaluation = *cycle_.get("gateway")->get(host);
            if (host == "vps" && cycle_.get("vpsObservation")) {
                const auto scope = helper::HelperScope::fixture(target, home_, request.invocation(),
                                                                core::verb_needs(verb));
                arm(host, "vpsObservation");
                evaluation = gateway::to_json(helper::host_gateway_evaluation(scope, *this));
                observation = project_gateway(evaluation);
                require(observation == project_gateway(*cycle_.get("gateway")->get(host)),
                        "the passive VPS observation differs from the scripted facts");
                disarm();
            }
            core::set(*envelope.as_object(), "gateway", std::move(evaluation));
            return run_from(envelope);
        }
        require(verb == core::Verb::gateway_ensure || verb == core::Verb::gateway_restart,
                "unexpected helper invocation");
        const auto persisted = store_.load(clock_.wall_ms());
        require(persisted.has_value(), "reservation state readback failed");
        const auto& state = persisted->hosts.at(*target.remote_host());
        const auto timestamp = verb == core::Verb::gateway_ensure
            ? state.gateway_ensure_attempt_ms : state.gateway_restart_attempt_ms;
        require(timestamp == clock_.wall_ms(), "helper ran before the reservation was persisted");
        // At 26daf19a, run-helper returned 64 with empty output on an unknown verb.
        const int exit_code = older_helper ? 64 : 0;
        operations.emplace_back(JsonObject{{"host", host}, {"helper", core::as_str(verb)},
                                           {"deadlineMs", deadline.count()}, {"exitCode", exit_code}});
        if (older_helper) return core::HelperRun::from_process(output(exit_code, {}));

        const auto scope = helper::HelperScope::fixture(target, home_, request.invocation(), core::verb_needs(verb));
        arm(host, std::string(host) + "Fixed");
        auto response = helper::run_scope(scope, request, *this, clock_);
        disarm();
        require(response.has_value(), "gateway helper dispatch failed");
        return run_from(core::to_json(*response));
    }

    core::Result<core::HttpReply, core::RuntimeError> network(const core::NetworkRequest& request) override {
        if (const auto* read = std::get_if<core::network::GatewayRead>(&request)) {
            require(queue_name_ == "vpsObservation", "unexpected gateway network read");
            if (read->kind == core::GatewayReadKind::auth_status) {
                operations.emplace_back(JsonObject{{"host", host_}, {"gatewayRead", "auth-status"}});
                return core::HttpReply{401, {}, {}, false};
            }
            if (read->kind == core::GatewayReadKind::health) {
                operations.emplace_back(JsonObject{{"host", host_}, {"gatewayRead", "health"}});
                const auto health = *cycle_.get("gateway")->get(host_)->get("health")->as_i64();
                return core::HttpReply{static_cast<std::uint16_t>(health), {}, {}, false};
            }
        }
        if (const auto* notify = std::get_if<core::network::Notify>(&request)) {
            alerts.push_back(core::to_json(notify->request));
            return core::HttpReply{200, {}, {}, false};
        }
        if (std::holds_alternative<core::network::LatestStableRelease>(request)) {
            return core::RuntimeError::denied;
        }
        throw std::runtime_error("unexpected network request");
    }

    core::Result<std::unique_ptr<core::RpcPort>, core::RuntimeError> rpc(const core::ProfileId&) override {
        throw std::runtime_error("unexpected RPC request");
    }

    core::Result<core::ProcessOutput, core::RuntimeError> fixed_operation(const core::FixedOperation& op) override {
        const auto* version = std::get_if<core::fixed::VersionRead>(&op);
        if (version && version->kind == core::VersionReadKind::cli && !queue_) {
            return core::RuntimeError::denied;
        }
        std::string_view label;
        if (std::holds_alternative<core::fixed::GatewayUnitRead>(op)) label = "unit";
        else if (std::holds_alternative<core::fixed::GatewayJobRead>(op)) label = "job";
        else if (std::holds_alternative<core::fixed::GatewayListenerRead>(op)) label = "listener";
        else if (std::holds_alternative<core::fixed::GatewayEnsureStart>(op)) label = "start";
        else if (std::holds_alternative<core::fixed::GatewayRestart>(op)) label = "restart";
        require(!label.empty() && queue_ && next_ < queue_->size(), "unexpected typed fixed operation");
        const auto& operation = *(*queue_)[next_++].as_array();
        require(text(operation[0]) == label, "typed fixed operation out of order");
        operations.emplace_back(JsonObject{{"host", host_}, {"fixed", label}});
        if (label == "start" || label == "restart") {
            effects.emplace_back(host_ + ":" + std::string(label));
        }
        const auto& result = *fixtures_.get(text(operation[1]))->as_array();
        return output(static_cast<int>(*result[0].as_i64()), text(result[1]));
    }

    JsonArray alerts;
    JsonArray effects;
    JsonArray operations;
    Json observation;

private:
    void arm(std::string_view host, std::string queue_name) {
        host_ = host;
        queue_name_ = std::move(queue_name);
        const auto* entry = cycle_.get(queue_name_);
        require(entry && entry->as_array(), "unexpected helper execution");
        queue_ = entry->as_array();
        next_ = 0;
    }

    void disarm() {
        require(next_ == queue_->size(), "missing typed fixed operation");
        queue_ = nullptr;
        queue_name_.clear();
    }

    const Json& fixtures_;
    const Json& cycle_;
    const state::FileStateStore& store_;
    std::filesystem::path home_;
    const Clock& clock_;
    std::string host_;
    std::string queue_name_;
    const JsonArray* queue_ = nullptr;
    std::size_t next_ = 0;
};

Json decisions(const controller::CycleSummary& summary) {
    JsonArray result;
    for (const auto& event : summary.events) {
        if (event.action.starts_with("gateway-ensure") || event.action.starts_with("gateway-restart") ||
            event.action.starts_with("gateway-outage") || event.action == "helper-capability") {
            result.push_back(controller::to_json(event));
        }
    }
    return result;
}

}  // namespace

int main() try {
    guard_absolute_exec();
    const std::string input{std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>()};
    const auto script = core::parse_json(input);
    require(script.has_value(), "invalid fixture JSON");
    const auto home = std::filesystem::current_path() / "fixture-home";
    require(std::filesystem::create_directory(home), "fixture home already exists");
    const auto start = *script->get("startMs")->as_i64();
    state::FileStateStore store(state::watchdog_paths(home));
    std::filesystem::create_directories(store.paths().root);
    std::ofstream(store.paths().state_file) << core::serialize_json(*script->get("legacy"));
    const auto loaded = store.load(start);
    require(loaded && store.save(*loaded), "schema-1 state did not load and save");
    const auto legacy = store.load(start);
    require(legacy && *legacy == *loaded && legacy->version == 1
            && core::find(legacy->hosts.vps.extra, "fixtureLegacyField")
            && legacy->hosts.vps.gateway_unhealthy_cycles == 0 && !legacy->hosts.vps.gateway_ensure_attempt_ms,
            "schema-1 state did not round-trip");

    JsonArray traces;
    for (const auto& cycle : *script->get("cycles")->as_array()) {
        const Clock clock(start + 1000 * *cycle.get("seconds")->as_i64());
        FakeTransport transport(*script->get("states"), cycle, store, home, clock);
        const auto summary = controller::run_cycle(store, transport, clock);
        require(summary && summary->hosts_checked.size() == 2, "controller did not check both hosts");
        const auto persisted = store.load(clock.wall_ms());
        require(persisted.has_value(), "cycle state readback failed");
        traces.emplace_back(JsonObject{
            {"name", *cycle.get("name")}, {"decisions", decisions(*summary)}, {"effects", std::move(transport.effects)},
            {"operations", std::move(transport.operations)}, {"overall", summary->overall_status},
            {"alerts", std::move(transport.alerts)}, {"suppressed", summary->notifications_suppressed},
            {"receipts", notification_receipts(store.paths())},
            {"vpsObservation", std::move(transport.observation)},
            {"vps", reservation(persisted->hosts.vps)}, {"mac", reservation(persisted->hosts.mac)},
        });
    }
    std::cout << core::serialize_json(JsonObject{{"legacyRoundTrip", true}, {"cycles", std::move(traces)}}) << '\n';
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}

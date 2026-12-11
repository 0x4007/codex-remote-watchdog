#include "fixtures.hpp"
#include "watchdog/controller/controller.hpp"
#include "watchdog/io/fd.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

using namespace watchdog;
using core::Json;
using core::JsonArray;
using core::JsonObject;
using core::RuntimeError;
namespace fixture = watchdog::controller::test;

constexpr std::size_t max_fixture_bytes = 8'192;
constexpr std::size_t max_state_bytes = 32 * 1024;
constexpr std::size_t max_trace_bytes = 1024 * 1024;
constexpr std::size_t max_cycles = 12;
constexpr std::int64_t first_fixture_ms = 1'800'000'000'000;
constexpr std::int64_t last_fixture_ms = 1'800'100'000'000;

struct ReplayError {
    const char* label;
};

Json read_object(const std::filesystem::path& path, std::size_t limit, const char* error,
                 bool optional = false) {
    const io::UniqueFd file(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    if (!file && optional && errno == ENOENT) return {};
    struct stat metadata {};
    if (!file || ::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode)) {
        throw ReplayError{error};
    }
    std::string bytes(limit + 1, '\0');
    std::size_t used = 0;
    while (used < bytes.size()) {
        const auto count = ::read(file.get(), bytes.data() + used, bytes.size() - used);
        if (count == 0) break;
        if (count > 0) {
            used += static_cast<std::size_t>(count);
        } else if (errno != EINTR) {
            throw ReplayError{error};
        }
    }
    if (used > limit) throw ReplayError{error};
    auto value = core::parse_json(std::string_view(bytes.data(), used));
    if (!value || !value->as_object()) throw ReplayError{error};
    return std::move(*value);
}

bool exact_fields(const Json& value, std::initializer_list<std::string_view> names) {
    const auto* fields = value.as_object();
    return fields && fields->size() == names.size() &&
        std::ranges::all_of(names, [&value](const auto name) { return value.get(name) != nullptr; });
}

enum class Call { release, vps_cycle, mac_cycle, cli_version, pi_inspect, notify };
constexpr std::array call_names{
    std::string_view("release"), std::string_view("vps-cycle"), std::string_view("mac-cycle"),
    std::string_view("cli-version"), std::string_view("pi-inspect"), std::string_view("notify"),
};

enum class Reply { stable, healthy, gateway_active, unreachable, timeout, empty, accepted };
using Observations = std::array<std::optional<Reply>, call_names.size()>;

std::optional<Reply> parse_reply(Call call, std::string_view reply) {
    switch (call) {
    case Call::release:
    case Call::cli_version:
        if (reply == "stable") return Reply::stable;
        break;
    case Call::vps_cycle:
    case Call::mac_cycle:
        if (reply == "healthy") return Reply::healthy;
        if (reply == "gateway-active") return Reply::gateway_active;
        if (reply == "unreachable") return Reply::unreachable;
        if (reply == "timeout") return Reply::timeout;
        break;
    case Call::pi_inspect:
        if (reply == "empty") return Reply::empty;
        break;
    case Call::notify:
        if (reply == "accepted") return Reply::accepted;
        break;
    }
    return std::nullopt;
}

struct CycleInput {
    std::int64_t at_ms;
    Observations observations;
};

std::vector<CycleInput> read_sequence() {
    constexpr auto error = "invalid-sequence";
    const auto sequence = read_object("sequence.json", max_fixture_bytes, error);
    if (!exact_fields(sequence, {"version", "cycles"}) || sequence.get("version")->as_u64() != 1) {
        throw ReplayError{error};
    }
    const auto* cycles = sequence.get("cycles")->as_array();
    if (!cycles || cycles->empty() || cycles->size() > max_cycles) throw ReplayError{error};

    std::vector<CycleInput> input;
    auto previous_ms = first_fixture_ms - 1;
    for (const auto& cycle : *cycles) {
        if (!exact_fields(cycle, {"atMs", "observations"})) throw ReplayError{error};
        const auto at_ms = cycle.get("atMs")->as_i64();
        const auto* facts = cycle.get("observations")->as_object();
        if (!at_ms || *at_ms <= previous_ms || *at_ms > last_fixture_ms || !facts ||
            facts->size() > call_names.size()) {
            throw ReplayError{error};
        }
        CycleInput step{*at_ms, {}};
        for (const auto& [name, value] : *facts) {
            const auto call = std::ranges::find(call_names, name);
            const auto* reply = value.as_string();
            if (call == call_names.end() || !reply) throw ReplayError{error};
            const auto index = static_cast<std::size_t>(call - call_names.begin());
            auto& slot = step.observations.at(index);
            if (slot) throw ReplayError{error};
            slot = parse_reply(static_cast<Call>(index), *reply);
            if (!slot) throw ReplayError{error};
        }
        input.push_back(std::move(step));
        previous_ms = *at_ms;
    }
    return input;
}

struct HelperWire {
    std::vector<std::uint8_t> healthy;
    std::vector<std::uint8_t> active_gateway;
};

HelperWire read_wire() {
    constexpr auto error = "invalid-wire";
    const auto wire = read_object("wire.json", max_fixture_bytes, error);
    if (!exact_fields(wire, {"cycle", "activeGateway"})) throw ReplayError{error};
    auto cycle = *wire.get("cycle");
    const auto& active = *wire.get("activeGateway");
    if (!cycle.as_object() || !cycle.get("gateway") || !active.as_object()) throw ReplayError{error};
    auto healthy = fixture::bytes(core::serialize_json(cycle));
    core::set(*cycle.as_object(), "gateway", active);
    return {std::move(healthy), fixture::bytes(core::serialize_json(cycle))};
}

class RecordingRuntime final : public core::RuntimePort {
public:
    RecordingRuntime(const Observations& observations, const HelperWire& wire)
        : observations_(observations), wire_(wire) {}

    fixture::RunResult run_helper(core::ExecutionTarget target, const core::HelperRequest& request,
                                  std::chrono::milliseconds deadline) override {
        const auto verb = request.invocation().verb();
        const auto call = helper_call(target, verb);
        if (!call || request.stdin_bytes() || request.invocation().profile() ||
            request.invocation().expected_sha256() || request.invocation().account_hash() ||
            request.invocation().lines()) {
            return deny({{"op", "unsupported-helper"}, {"target", core::as_str(target)},
                        {"verb", core::as_str(verb)}, {"deadlineMs", deadline.count()}});
        }
        const auto reply = consume(*call, {{"deadlineMs", deadline.count()}});
        if (!reply) return RuntimeError::denied;
        if (*reply == Reply::unreachable) return RuntimeError::transport;
        if (*reply == Reply::timeout) return RuntimeError::deadline;
        if (*reply == Reply::empty) {
            return core::HelperRun{fixture::process_output(0, fixture::bytes(
                R"({"op":"inspect","ok":true,"profiles":[]})")), std::nullopt};
        }
        const auto& observation = *reply == Reply::healthy ? wire_.healthy : wire_.active_gateway;
        return core::HelperRun{fixture::process_output(0, observation), std::nullopt};
    }

    fixture::HttpResult network(const core::NetworkRequest& request) override {
        if (std::holds_alternative<core::network::LatestStableRelease>(request)) {
            if (!consume(Call::release)) return RuntimeError::denied;
            return core::HttpReply{302, fixture::bytes(
                R"({"tag_name":"rust-v0.163.0","name":"0.163.0","prerelease":false,"draft":false})"),
                {{core::SafeHeader::location, "https://github.com/openai/codex/releases/tag/0.163.0"}}, false};
        }
        if (const auto* notify = std::get_if<core::network::Notify>(&request)) {
            auto fields = core::to_json(notify->request);
            if (!consume(Call::notify, std::move(*fields.as_object()))) return RuntimeError::denied;
            return core::HttpReply{200, {}, {}, false};
        }
        return deny({{"op", "unsupported-network"}, {"kind", request.index()}});
    }

    core::Result<core::ProcessOutput, RuntimeError> fixed_operation(const core::FixedOperation& operation) override {
        const auto* version = std::get_if<core::fixed::VersionRead>(&operation);
        if (!version || version->kind != core::VersionReadKind::cli) {
            return deny({{"op", "unsupported-fixed-operation"}, {"kind", operation.index()}});
        }
        if (!consume(Call::cli_version)) return RuntimeError::denied;
        return fixture::process_output(0, fixture::bytes("codex-cli 0.163.0\n"));
    }

    core::Result<std::unique_ptr<core::RpcPort>, RuntimeError> rpc(const core::ProfileId&) override {
        return deny({{"op", "unsupported-rpc"}});
    }

    core::Result<bool, RuntimeError> socket_state(const core::ProfileId&) override {
        return deny({{"op", "unsupported-socket"}});
    }

    bool complete() const {
        return !missing_ && !unsupported_ &&
            std::ranges::none_of(observations_, [](const auto& reply) { return reply.has_value(); });
    }

    bool unsupported() const { return unsupported_; }
    JsonArray take_calls() { return std::move(calls_); }

private:
    static std::optional<Call> helper_call(core::ExecutionTarget target, core::Verb verb) {
        if (verb == core::Verb::cycle) {
            if (target == fixture::vps) return Call::vps_cycle;
            if (target == fixture::mac) return Call::mac_cycle;
        }
        if (verb == core::Verb::inspect && target == fixture::pi) return Call::pi_inspect;
        return std::nullopt;
    }

    void record(JsonObject call) {
        constexpr std::size_t max_calls = 32;
        if (calls_.size() == max_calls) {
            unsupported_ = true;
            return;
        }
        calls_.emplace_back(std::move(call));
    }

    std::optional<Reply> consume(Call call, JsonObject fields = {}) {
        const auto index = static_cast<std::size_t>(call);
        fields.emplace_back("op", call_names.at(index));
        record(std::move(fields));
        if (unsupported_) return std::nullopt;
        auto reply = std::exchange(observations_.at(index), std::nullopt);
        if (!reply) missing_ = true;
        return reply;
    }

    RuntimeError deny(JsonObject call) {
        record(std::move(call));
        unsupported_ = true;
        return RuntimeError::denied;
    }

    Observations observations_;
    const HelperWire& wire_;
    JsonArray calls_;
    bool missing_ = false;
    bool unsupported_ = false;
};

Json summarize(const controller::CycleSummary& summary) {
    JsonArray hosts;
    for (const auto host : summary.hosts_checked) hosts.emplace_back(core::as_str(host));
    JsonArray events;
    for (const auto& event : summary.events) events.push_back(controller::to_json(event));
    return JsonObject{
        {"startedMs", summary.started_ms},
        {"finishedMs", summary.finished_ms},
        {"hostsChecked", std::move(hosts)},
        {"overallStatus", summary.overall_status},
        {"notificationsSent", summary.notifications_sent},
        {"notificationsSuppressed", summary.notifications_suppressed},
        {"repairsAttempted", summary.repairs_attempted},
        {"repairsDeferred", summary.repairs_deferred},
        {"sharesApplied", summary.shares_applied},
        {"poolFailures", summary.pool_failures},
        {"events", std::move(events)},
    };
}

struct Trace {
    JsonArray cycles;
    bool unsupported = false;
};

Trace run_sequence(const std::vector<CycleInput>& sequence, const HelperWire& wire,
                   const std::filesystem::path& home) {
    const auto paths = state::watchdog_paths(home);
    const state::FileStateStore store(paths);
    fixture::FakeClock clock(sequence.front().at_ms);
    Trace trace;
    for (const auto& cycle : sequence) {
        clock.set(cycle.at_ms);
        RecordingRuntime runtime(cycle.observations, wire);
        const auto summary = controller::run_cycle(store, runtime, clock);
        if (!summary) throw ReplayError{runtime.unsupported() ? "unsupported-call" : "cycle-failed"};
        const bool complete = runtime.complete();
        constexpr auto error = "state-readback-failed";
        trace.cycles.emplace_back(JsonObject{
            {"complete", complete},
            {"calls", runtime.take_calls()},
            {"summary", summarize(*summary)},
            {"state", read_object(paths.state_file, max_state_bytes, error)},
            {"ledger", read_object(paths.root / "notification-cooldowns.json", max_state_bytes, error, true)},
            {"validation", read_object(paths.root / "validation.json", max_state_bytes, error, true)},
        });
        trace.unsupported = runtime.unsupported();
        if (!complete) break;
    }
    return trace;
}

void write_trace(JsonArray cycles) {
    constexpr auto error = "trace-write-failed";
    const auto bytes = core::serialize_json(JsonObject{{"version", 1}, {"cycles", std::move(cycles)}});
    if (bytes.size() > max_trace_bytes) throw ReplayError{error};
    const io::UniqueFd file(::open("trace.json", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    if (!file) throw ReplayError{error};
    std::string_view remaining(bytes);
    while (!remaining.empty()) {
        const auto count = ::write(file.get(), remaining.data(), remaining.size());
        if (count > 0) {
            remaining.remove_prefix(static_cast<std::size_t>(count));
        } else if (count == 0 || errno != EINTR) {
            throw ReplayError{error};
        }
    }
}

}  // namespace

int main(int argc, char**) {
    try {
        if (argc != 1) throw ReplayError{"invalid-arguments"};
        // The engine emits helper diagnostics on stderr independently of the cycle trace.
        if (!std::freopen("/dev/null", "w", stderr)) throw ReplayError{"diagnostics-unavailable"};
        const auto sequence = read_sequence();
        const auto wire = read_wire();
        const fixture::TempDir home;
        auto trace = run_sequence(sequence, wire, home.path());
        write_trace(std::move(trace.cycles));
        if (trace.unsupported) throw ReplayError{"unsupported-call"};
        return 0;
    } catch (const ReplayError& error) {
        std::puts(error.label);
    } catch (...) {
        std::puts("replay-failed");
    }
    return 2;
}

#include "replay_summary.hpp"
#include "shadow_runtime.hpp"
#include "shadow_store.hpp"
#include "watchdog/io/fd.hpp"

#include <simdjson.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <initializer_list>
#include <limits>
#include <map>
#include <optional>
#include <sys/stat.h>
#include <unistd.h>

namespace {

using namespace watchdog;
using core::Json;
using core::JsonArray;
using core::JsonObject;

constexpr std::size_t max_record_bytes = 8 * 1024 * 1024;
constexpr std::size_t max_cycle_bytes = 1024 * 1024;
constexpr std::size_t max_projection_bytes = 256 * 1024;
constexpr std::size_t max_cycles = 24;
constexpr std::size_t max_clock_reads = 256;
constexpr std::size_t max_events = 256;
constexpr std::size_t max_depth = 32;
constexpr std::size_t max_members = 2'048;
constexpr std::size_t max_nodes = 262'144;
constexpr std::size_t max_path_bytes = 512;

enum class Status { mismatch = 1, incomplete, invalid };

struct Failure {
    Status status;
    std::string path;
    std::string_view reason;
};

[[noreturn]] void invalid(const std::string& path, std::string_view reason = {}) {
    throw Failure{Status::invalid, path, reason};
}

[[noreturn]] void incomplete(const std::string& path, std::string_view reason) {
    throw Failure{Status::incomplete, path, reason};
}

std::string child(const std::string& path, std::string_view name) {
    auto result = path;
    result += '/';
    result += name;
    return result;
}

std::string index_path(const std::string& path, std::size_t index) {
    return child(path, std::to_string(index));
}

bool one_of(std::string_view value, std::initializer_list<std::string_view> choices) {
    return std::ranges::find(choices, value) != choices.end();
}

// The scope identifies which member names can be disclosed at this position.
// A dynamic member uses its rank in sorted key order. Its bytes never enter a path.
enum class Scope {
    opaque, record, cycles, cycle, calls, call, rust, summary, events, event, event_fields,
    sidecars, state, hosts, host, ledger, validation, validation_entry,
    access_owners, access_owner, repair, repair_attempts, release, receipts, receipt,
};

std::optional<Scope> known_member(Scope scope, std::string_view name) {
    using enum Scope;
    switch (scope) {
    case record:
        if (name == "initial") return sidecars;
        if (name == "cycles") return cycles;
        if (one_of(name, {"format", "version", "rustRevision"})) return opaque;
        break;
    case cycle:
        if (name == "calls") return calls;
        if (name == "rust") return rust;
        if (one_of(name, {"wallMs", "monotonicMs", "monotonicReads", "lock"})) return opaque;
        break;
    case call:
        if (one_of(name, {"request", "result"})) return opaque;
        break;
    case rust:
        if (name == "summary") return summary;
        if (name == "sidecars") return sidecars;
        if (name == "attemptedEffects") return opaque;
        break;
    case summary:
        if (name == "events") return events;
        if (one_of(name, {"startedMs", "finishedMs", "hostsChecked", "overallStatus",
                          "notificationsSent", "notificationsSuppressed", "repairsAttempted",
                          "repairsDeferred", "sharesApplied", "poolFailures"})) return opaque;
        break;
    case event:
        if (name == "fields") return event_fields;
        if (one_of(name, {"action", "host", "result", "detail"})) return opaque;
        break;
    case event_fields:
        if (one_of(name, {"action", "activeState", "activeThreads", "after", "appServerVersion",
                          "before", "behind", "cache", "cadenceSeconds", "catalog", "changed",
                          "chosen", "class", "codexVersion", "confidence", "consecutive",
                          "credentialStale", "driftSlots", "failure", "fallback", "fingerprint",
                          "from", "gateway", "gatewayListener", "http_status", "latest",
                          "managedCodexVersion", "mode", "model", "op", "outcome", "owner",
                          "persisted", "pool", "poolDeadSlots", "profile", "profiles", "reason",
                          "relay", "reload", "retry_at_ms", "slots", "source", "status", "store",
                          "to", "truncated", "validation", "via"})) return opaque;
        break;
    case sidecars:
        if (name == "state") return state;
        if (name == "ledger") return ledger;
        if (name == "validation") return validation;
        break;
    case state:
        if (name == "hosts") return hosts;
        if (name == "accessOwners") return access_owners;
        if (name == "repairAttempts") return repair_attempts;
        if (name == "repairAgent") return repair;
        if (name == "release") return release;
        if (name == "sharingReceipts") return receipts;
        if (one_of(name, {"version", "updatedMs", "pins", "credentialAlerts", "refreshAttempts"}))
            return opaque;
        break;
    case hosts:
        if (one_of(name, {"vps", "mac"})) return host;
        break;
    case host:
        if (one_of(name, {"nextDueMs", "lastCheckMs", "lastStatus", "relay", "consecutiveFailures",
                          "consecutiveUnobservableFailures", "consecutiveRelayErrored", "lastRecoveryMs",
                          "lastDaemonRestartMs", "lastUpdateMs", "updateFailures", "installedVersion",
                          "gateway", "gatewayFingerprint", "gatewayAttemptMs", "gatewayOutcome",
                          "gatewayOutageSinceMs", "gatewayOutageAlerted", "gatewayUnhealthyCycles",
                          "gatewayEnsureAttemptMs", "gatewayRestartAttemptMs", "gatewayEnsurePending",
                          "gatewayEnsureDetail", "gatewayUnitState"})) return opaque;
        break;
    case ledger:
        if (one_of(name, {"version", "deliveredAt"})) return opaque;
        break;
    case validation_entry:
        if (one_of(name, {"sha256", "class", "httpStatus", "detail", "checkedMs"})) return opaque;
        break;
    case access_owner:
        if (one_of(name, {"ownerHost", "ownerProfile", "sourceSha256", "leafSha256",
                          "accountIdHash", "userIdHash"})) return opaque;
        break;
    case repair:
        if (one_of(name, {"lastMs", "runner", "outcome", "consecutiveDecisionFailures",
                          "decisionFailureAlerted"})) return opaque;
        break;
    case release:
        if (one_of(name, {"checkedMs", "latest"})) return opaque;
        break;
    case receipt:
        if (one_of(name, {"shareOutcome", "shareMs", "owner", "poolOutcome", "poolMs", "poolReason"}))
            return opaque;
        break;
    default:
        break;
    }
    return std::nullopt;
}

Scope dynamic_child(Scope scope) {
    switch (scope) {
    case Scope::validation: return Scope::validation_entry;
    case Scope::access_owners: return Scope::access_owner;
    case Scope::repair_attempts: return Scope::repair;
    case Scope::receipts: return Scope::receipt;
    default: return Scope::opaque;
    }
}

Scope array_item(Scope scope) {
    switch (scope) {
    case Scope::cycles: return Scope::cycle;
    case Scope::calls: return Scope::call;
    case Scope::events: return Scope::event;
    default: return Scope::opaque;
    }
}

struct Position {
    std::string path;
    Scope scope = Scope::opaque;

    Position member(std::string_view name, std::size_t rank) const {
        if (const auto known = known_member(scope, name)) return {child(path, name), *known};
        return {child(path, "@" + std::to_string(rank)), dynamic_child(scope)};
    }

    Position item(std::size_t index) const {
        return {index_path(path, index), array_item(scope)};
    }
};

void validate_tree(const Json& value, const Position& position, std::size_t depth, std::size_t& nodes) {
    if (depth > max_depth || ++nodes > max_nodes) invalid(position.path, "record-limit");
    if (const auto* object = value.as_object()) {
        if (object->size() > max_members) invalid(position.path, "record-limit");
        std::map<std::string_view, const Json*> members;
        for (const auto& [key, item] : *object) {
            if (!members.emplace(key, &item).second) invalid(position.path, "duplicate-field");
        }
        std::size_t rank = 0;
        for (const auto& [key, item] : members) {
            validate_tree(*item, position.member(key, rank++), depth + 1, nodes);
        }
    } else if (const auto* array = value.as_array()) {
        if (array->size() > max_members) invalid(position.path, "record-limit");
        for (std::size_t i = 0; i < array->size(); ++i) {
            validate_tree((*array)[i], position.item(i), depth + 1, nodes);
        }
    }
}

void compare(const Json& expected, const Json& actual, const Position& position) {
    const auto* expected_object = expected.as_object();
    const auto* actual_object = actual.as_object();
    const auto* expected_array = expected.as_array();
    const auto* actual_array = actual.as_array();
    if (expected_object && actual_object) {
        std::map<std::string_view, std::array<const Json*, 2>> keys;
        for (const auto& [key, value] : *expected_object) keys[key][0] = &value;
        for (const auto& [key, value] : *actual_object) keys[key][1] = &value;
        std::size_t rank = 0;
        for (const auto& [key, values] : keys) {
            const auto member = position.member(key, rank++);
            if (!values[0] || !values[1]) throw Failure{Status::mismatch, member.path, {}};
            compare(*values[0], *values[1], member);
        }
    } else if (expected_array && actual_array) {
        const auto shared = std::min(expected_array->size(), actual_array->size());
        for (std::size_t i = 0; i < shared; ++i) compare((*expected_array)[i], (*actual_array)[i], position.item(i));
        if (expected_array->size() != actual_array->size()) {
            throw Failure{Status::mismatch, position.item(shared).path, {}};
        }
    } else if (expected != actual) {
        throw Failure{Status::mismatch, position.path, {}};
    }
}

std::string read_record() {
    struct stat metadata {};
    if (::fstat(STDIN_FILENO, &metadata) != 0 || !S_ISREG(metadata.st_mode) || metadata.st_size < 0) {
        invalid({}, "invalid-file");
    }
    if (static_cast<std::uintmax_t>(metadata.st_size) > max_record_bytes) invalid({}, "record-limit");

    std::string bytes;
    bytes.reserve(static_cast<std::size_t>(metadata.st_size));
    std::array<char, 16 * 1024> buffer{};
    for (;;) {
        const auto remaining = max_record_bytes + 1 - bytes.size();
        const auto count = ::read(STDIN_FILENO, buffer.data(), std::min(buffer.size(), remaining));
        if (count == 0) return bytes;
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) invalid({}, "invalid-file");
        const auto length = static_cast<std::size_t>(count);
        if (length > max_record_bytes - bytes.size()) invalid({}, "record-limit");
        bytes.append(buffer.data(), length);
    }
}

const Json& field(const Json& object, std::string_view name, const std::string& path) {
    const auto* value = object.get(name);
    if (!value) invalid(child(path, name), "invalid-record");
    return *value;
}

void exact_fields(const Json& value, const std::string& path, std::initializer_list<std::string_view> names) {
    const auto* object = value.as_object();
    if (!object) invalid(path, "invalid-record");
    for (const auto name : names) static_cast<void>(field(value, name, path));
    if (object->size() != names.size()) invalid(path, "invalid-record");
}

const JsonArray& bounded_array(const Json& value, const std::string& path, std::size_t limit) {
    const auto* array = value.as_array();
    if (!array) invalid(path, "invalid-record");
    if (array->size() > limit) invalid(path, "record-limit");
    return *array;
}

void validate_sidecars(const Json& value, const std::string& path) {
    exact_fields(value, path, {"state", "ledger", "validation"});
    for (const auto& [name, item] : *value.as_object()) {
        if (!item.is_null() && !item.as_object()) invalid(child(path, name), "invalid-record");
    }
}

void validate_event(const Json& event, const std::string& path) {
    exact_fields(event, path, {"action", "host", "result", "detail", "fields"});
    if (!event.get("action")->as_string()) invalid(child(path, "action"), "invalid-record");
    for (const auto name : {"host", "result", "detail"}) {
        const auto& value = *event.get(name);
        if (!value.is_null() && !value.as_string()) invalid(child(path, name), "invalid-record");
    }
    const auto* fields = event.get("fields")->as_object();
    if (!fields || !std::ranges::all_of(*fields, [](const auto& item) { return item.second.as_string(); })) {
        invalid(child(path, "fields"), "invalid-record");
    }
}

void validate_summary(const Json& summary, const std::string& path) {
    exact_fields(summary, path, {"startedMs", "finishedMs", "hostsChecked", "overallStatus",
                                 "notificationsSent", "notificationsSuppressed", "repairsAttempted",
                                 "repairsDeferred", "sharesApplied", "poolFailures", "events"});
    for (const auto name : {"startedMs", "finishedMs"}) {
        if (!summary.get(name)->as_i64()) invalid(child(path, name), "invalid-record");
    }
    for (const auto name : {"notificationsSent", "notificationsSuppressed", "repairsAttempted",
                            "repairsDeferred", "sharesApplied", "poolFailures"}) {
        const auto counter = summary.get(name)->as_u64();
        if (!counter || *counter > std::numeric_limits<std::uint32_t>::max()) {
            invalid(child(path, name), "invalid-record");
        }
    }
    const auto* status = summary.get("overallStatus")->as_string();
    if (!status || !one_of(*status, {"ok", "degraded", "idle", "skipped"})) {
        invalid(child(path, "overallStatus"), "invalid-record");
    }
    const auto hosts_path = child(path, "hostsChecked");
    const auto& hosts = bounded_array(*summary.get("hostsChecked"), hosts_path, 2);
    for (std::size_t i = 0; i < hosts.size(); ++i) {
        const auto* host = hosts[i].as_string();
        if (!host || !one_of(*host, {"vps", "mac"}) || (i != 0 && hosts[i] == hosts[0])) {
            invalid(index_path(hosts_path, i), "invalid-record");
        }
    }
    const auto events_path = child(path, "events");
    const auto& events = bounded_array(*summary.get("events"), events_path, max_events);
    for (std::size_t i = 0; i < events.size(); ++i) validate_event(events[i], index_path(events_path, i));
}

struct Cycle {
    std::vector<std::int64_t> wall;
    std::vector<std::uint64_t> monotonic;
    bool lock_busy;
    const JsonArray& calls;
    const JsonArray& effects;
    const Json& summary;
    const Json& sidecars;
};

Cycle validate_cycle(const Json& value, const std::string& path) {
    exact_fields(value, path, {"wallMs", "monotonicMs", "monotonicReads", "lock", "calls", "rust"});
    const auto wall_path = child(path, "wallMs");
    const auto& wall_reads = bounded_array(*value.get("wallMs"), wall_path, max_clock_reads);
    if (wall_reads.empty()) invalid(wall_path, "invalid-record");
    std::vector<std::int64_t> wall;
    for (std::size_t i = 0; i < wall_reads.size(); ++i) {
        const auto number = wall_reads[i].as_i64();
        if (!number) invalid(index_path(wall_path, i), "invalid-record");
        wall.push_back(*number);
    }

    const auto baseline = value.get("monotonicMs")->as_u64();
    if (!baseline) invalid(child(path, "monotonicMs"), "invalid-record");
    const auto monotonic_path = child(path, "monotonicReads");
    const auto& monotonic_reads = bounded_array(*value.get("monotonicReads"), monotonic_path, max_clock_reads);
    std::vector<std::uint64_t> monotonic;
    auto previous = *baseline;
    for (std::size_t i = 0; i < monotonic_reads.size(); ++i) {
        const auto number = monotonic_reads[i].as_u64();
        if (!number || *number < previous) invalid(index_path(monotonic_path, i), "invalid-record");
        monotonic.push_back(*number);
        previous = *number;
    }

    const auto* lock = value.get("lock")->as_string();
    if (!lock || !one_of(*lock, {"acquired", "busy"})) invalid(child(path, "lock"), "invalid-record");
    const auto calls_path = child(path, "calls");
    const auto& calls = bounded_array(*value.get("calls"), calls_path, shadow::max_calls_per_cycle);
    const auto& rust = *value.get("rust");
    const auto rust_path = child(path, "rust");
    exact_fields(rust, rust_path, {"summary", "sidecars", "attemptedEffects"});
    const auto& summary = *rust.get("summary");
    validate_summary(summary, child(rust_path, "summary"));
    const auto& sidecars = *rust.get("sidecars");
    validate_sidecars(sidecars, child(rust_path, "sidecars"));
    const auto effects_path = child(rust_path, "attemptedEffects");
    const auto& effects = bounded_array(*rust.get("attemptedEffects"), effects_path, shadow::max_calls_per_cycle);
    try {
        shadow::validate_runtime_record(calls, effects);
    } catch (const shadow::Divergence& error) {
        invalid(path + error.path(), error.reason());
    }
    return {std::move(wall), std::move(monotonic), *lock == "busy", calls, effects, summary, sidecars};
}

std::vector<Cycle> validate_record(const Json& value) {
    std::size_t nodes = 0;
    validate_tree(value, {{}, Scope::record}, 0, nodes);
    exact_fields(value, {}, {"format", "version", "rustRevision", "initial", "cycles"});
    const auto* format = value.get("format")->as_string();
    if (!format || *format != "shadow-record") invalid("/format", "invalid-record");
    if (value.get("version")->as_u64() != 1) invalid("/version", "invalid-record");
    const auto* revision = value.get("rustRevision")->as_string();
    if (!revision || revision->size() != 40 || !std::ranges::all_of(*revision, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    })) invalid("/rustRevision", "invalid-record");
    validate_sidecars(*value.get("initial"), "/initial");
    const std::string cycles_path = "/cycles";
    const auto& cycles = bounded_array(*value.get("cycles"), cycles_path, max_cycles);
    if (cycles.empty()) invalid(cycles_path, "invalid-record");
    std::vector<Cycle> decoded;
    decoded.reserve(cycles.size());
    for (std::size_t i = 0; i < cycles.size(); ++i) {
        decoded.push_back(validate_cycle(cycles[i], index_path(cycles_path, i)));
    }
    return decoded;
}

// The owning JSON representation does not retain source lengths. Inspect the
// already admitted spans so whitespace also counts towards each byte limit.
std::string_view checked_span(simdjson::ondemand::value value, const std::string& path, std::size_t limit) {
    const auto raw = value.raw_json().value();
    const auto span = raw.substr(0, raw.find_last_not_of(" \t\r\n") + 1);
    if (span.size() > limit) invalid(path, "record-limit");
    return span;
}

void check_sidecar_spans(simdjson::ondemand::object object, const std::string& path) {
    for (auto member : object) {
        const auto name = member.unescaped_key().value();
        static_cast<void>(checked_span(member.value().value(), child(path, name), max_projection_bytes));
    }
}

void check_frame_spans(const std::string& bytes) {
    const simdjson::padded_string padded(bytes);
    simdjson::ondemand::parser parser;
    simdjson::ondemand::parser frames;
    simdjson::ondemand::parser projections;
    auto root = parser.iterate(padded).value();
    auto object = root.get_object().value();
    for (auto member : object) {
        const auto name = member.unescaped_key().value();
        if (name == "initial") {
            check_sidecar_spans(member.value().get_object().value(), "/initial");
        } else if (name == "cycles") {
            std::size_t index = 0;
            auto array = member.value().get_array().value();
            for (auto cycle : array) {
                const auto path = index_path("/cycles", index++);
                const simdjson::padded_string cycle_source(checked_span(cycle.value(), path, max_cycle_bytes));
                auto frame = frames.iterate(cycle_source).value();
                const auto rust_path = child(path, "rust");
                auto output = frame.find_field_unordered("rust").value();
                const simdjson::padded_string output_source(checked_span(output, rust_path, max_projection_bytes));
                auto projection = projections.iterate(output_source).value();
                check_sidecar_spans(projection.find_field_unordered("sidecars").get_object().value(),
                                    child(rust_path, "sidecars"));
            }
        }
    }
}

class RecordedClock final : public core::Clock {
public:
    RecordedClock(const Cycle& cycle, const std::string& path) : cycle_(cycle), path_(path) {}

    std::int64_t wall_ms() const override { return consume(cycle_.wall, wall_index_, "wallMs"); }
    std::uint64_t monotonic_ms() const override { return consume(cycle_.monotonic, mono_index_, "monotonicReads"); }

    void finish() const {
        if (failure_) throw *failure_;
        if (wall_index_ != cycle_.wall.size()) {
            incomplete(index_path(child(path_, "wallMs"), wall_index_), "unconsumed-clock");
        }
        if (mono_index_ != cycle_.monotonic.size()) {
            incomplete(index_path(child(path_, "monotonicReads"), mono_index_), "unconsumed-clock");
        }
    }

private:
    template <typename T>
    T consume(const std::vector<T>& readings, std::size_t& index, std::string_view key) const {
        if (failure_) throw *failure_;
        if (index == readings.size()) {
            failure_ = Failure{Status::incomplete, index_path(child(path_, key), index), "missing-clock"};
            throw *failure_;
        }
        return readings[index++];
    }

    const Cycle& cycle_;
    const std::string& path_;
    mutable std::size_t wall_index_ = 0;
    mutable std::size_t mono_index_ = 0;
    mutable std::optional<Failure> failure_;
};

void replay(const Json& initial, const std::vector<Cycle>& cycles) {
    shadow::MemoryStore state(initial);
    for (std::size_t i = 0; i < cycles.size(); ++i) {
        const auto& cycle = cycles[i];
        const auto path = index_path("/cycles", i);
        state.set_lock(cycle.lock_busy);
        RecordedClock clock(cycle, path);
        const auto runtime = shadow::make_runtime(cycle.calls, cycle.effects);
        try {
            const auto result = controller::run_cycle(state, *runtime, clock);
            shadow::finish_runtime(*runtime);
            state.finish_lock();
            clock.finish();
            if (!result) incomplete(path, "cycle-failed");

            const auto rust = child(path, "rust");
            const auto summary = parity::summarize(*result);
            const auto sidecars = state.sidecars();
            if (result->events.size() > max_events ||
                core::serialize_json(JsonObject{{"summary", summary}, {"sidecars", sidecars},
                                                {"attemptedEffects", JsonArray{}}}).size() > max_projection_bytes) {
                incomplete(rust, "record-limit");
            }
            compare(cycle.summary, summary, {child(rust, "summary"), Scope::summary});
            compare(cycle.sidecars, sidecars, {child(rust, "sidecars"), Scope::sidecars});
            compare(Json(cycle.effects), JsonArray{}, {child(rust, "attemptedEffects"), Scope::opaque});
        } catch (const shadow::Divergence& error) {
            const auto reason = error.reason();
            const auto status = reason.starts_with("effect-") || one_of(reason, {"request-mismatch", "unsupported-call"})
                ? Status::mismatch : Status::incomplete;
            throw Failure{status, path + error.path(), reason};
        }
    }
}

int report(Failure failure) {
    const char* label = "invalid";
    if (failure.status == Status::mismatch) label = "mismatch";
    if (failure.status == Status::incomplete) label = "incomplete";
    if (failure.path.size() > max_path_bytes) failure.path.resize(failure.path.rfind('/', max_path_bytes));
    if (failure.path.empty()) failure.path = "/";
    if (failure.reason.empty()) {
        std::printf("%s %s\n", label, failure.path.c_str());
    } else {
        std::printf("%s %s %.*s\n", label, failure.path.c_str(), static_cast<int>(failure.reason.size()),
                    failure.reason.data());
    }
    return static_cast<int>(failure.status);
}

}  // namespace

int main(int argc, char**) {
    try {
        if (argc != 1) invalid({}, "invalid-request");
        // Controller diagnostics run independently of the returned event vector.
        const watchdog::io::UniqueFd sink(::open("/dev/null", O_WRONLY | O_CLOEXEC | O_NOFOLLOW));
        if (!sink || ::dup2(sink.get(), STDERR_FILENO) < 0) invalid({}, "diagnostics-unavailable");

        const auto bytes = read_record();
        const auto value = watchdog::core::parse_json(bytes);
        if (!value) invalid({}, "invalid-record");
        const auto cycles = validate_record(*value);
        check_frame_spans(bytes);
        replay(*value->get("initial"), cycles);
        std::printf("match cycles=%zu\n", cycles.size());
        return 0;
    } catch (const Failure& failure) {
        return report(failure);
    } catch (...) {
        return report({Status::invalid, {}, "invalid-record"});
    }
}

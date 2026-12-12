#include "shadow_runtime.hpp"

#include "digest.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <optional>
#include <vector>

namespace shadow {
namespace {

using core::Json;
using core::JsonArray;
using core::JsonObject;
using core::RuntimeError;

constexpr std::size_t max_process_stream_bytes = 256 * 1024;
constexpr std::size_t max_header_bytes = 8 * 1024;
constexpr std::string_view invalid_record = "invalid-record";
constexpr std::string_view unsupported_call = "unsupported-call";
constexpr std::string_view effect_identity_mismatch = "effect-identity-mismatch";
constexpr std::initializer_list<std::string_view> effect_keys{
    "target", "verb", "profile", "requestSha256",
};

std::string child_path(const std::string& parent, std::string_view field) {
    return parent + "/" + std::string(field);
}

std::string call_path(std::size_t index) {
    return "/calls/" + std::to_string(index);
}

std::string effect_path(std::size_t index) {
    return "/rust/attemptedEffects/" + std::to_string(index);
}

struct View {
    const Json& value;
    std::string path;

    [[noreturn]] void fail(std::string_view reason = invalid_record) const {
        throw Divergence(path, reason);
    }

    [[nodiscard]] View field(std::string_view name) const {
        const auto* member = value.get(name);
        auto location = child_path(path, name);
        if (!member) throw Divergence(std::move(location), invalid_record);
        return {*member, std::move(location)};
    }

    void require_fields(std::initializer_list<std::string_view> names) const {
        const auto* object = value.as_object();
        if (!object) fail();
        for (const auto name : names) {
            if (std::ranges::count(*object, name, &JsonObject::value_type::first) != 1) {
                throw Divergence(child_path(path, name), invalid_record);
            }
        }
        if (object->size() != names.size()) fail();
    }

    [[nodiscard]] std::string_view string() const {
        const auto* text = value.as_string();
        if (!text) fail();
        return *text;
    }

    [[nodiscard]] std::uint64_t unsigned_integer() const {
        const auto number = value.as_u64();
        if (!number) fail();
        return *number;
    }

    [[nodiscard]] bool boolean() const {
        const auto flag = value.as_bool();
        if (!flag) fail();
        return *flag;
    }
};

std::optional<std::string> difference(const View& recorded, const Json& actual,
                                      std::initializer_list<std::string_view> keys) {
    for (const auto name : keys) {
        const auto* expected = recorded.value.get(name);
        const auto* provided = actual.get(name);
        if (!expected || !provided) {
            if (expected != provided) return child_path(recorded.path, name);
            continue;
        }
        if (*expected == *provided) continue;
        auto path = child_path(recorded.path, name);
        if (name == "args") {
            const auto* left = expected->as_array();
            const auto* right = provided->as_array();
            if (left && right) {
                const auto [first, second] = std::ranges::mismatch(*left, *right);
                if (first != left->end() || second != right->end()) {
                    path += "/" + std::to_string(first - left->begin());
                }
            }
        }
        return path;
    }
    return std::nullopt;
}

std::optional<std::int32_t> read_code(const View& view) {
    if (view.value.is_null()) return std::nullopt;
    const auto code = view.value.as_i64();
    if (!code || !std::in_range<std::int32_t>(*code)) view.fail();
    return static_cast<std::int32_t>(*code);
}

unsigned nibble(char digit) {
    if (digit >= '0' && digit <= '9') return static_cast<unsigned>(digit - '0');
    if (digit >= 'a' && digit <= 'f') return static_cast<unsigned>(digit - 'a') + 10u;
    return 16u;
}

std::vector<std::uint8_t> read_bytes(const View& view, std::size_t byte_cap) {
    const auto text = view.string();
    if (text.size() > byte_cap * 2) view.fail("record-limit");
    if (text.size() % 2 != 0) view.fail();
    std::vector<std::uint8_t> bytes;
    bytes.reserve(text.size() / 2);
    for (std::size_t index = 0; index < text.size(); index += 2) {
        const auto high = nibble(text[index]);
        const auto low = nibble(text[index + 1]);
        if (high >= 16 || low >= 16) view.fail();
        bytes.push_back(static_cast<std::uint8_t>(high * 16 + low));
    }
    return bytes;
}

void require_digest(const View& view) {
    const auto text = view.string();
    if (text.size() != 64 || std::ranges::any_of(text, [](char c) { return nibble(c) >= 16; })) view.fail();
}

RuntimeError read_error(const View& view) {
    using namespace std::string_view_literals;
    constexpr std::array errors{
        std::pair{"unresolved"sv, RuntimeError::unresolved},
        std::pair{"deadline"sv, RuntimeError::deadline},
        std::pair{"denied"sv, RuntimeError::denied},
        std::pair{"missing-api-key"sv, RuntimeError::missing_api_key},
        std::pair{"invalid-request"sv, RuntimeError::invalid_request},
        std::pair{"transport"sv, RuntimeError::transport},
        std::pair{"protocol"sv, RuntimeError::protocol},
        std::pair{"truncated"sv, RuntimeError::truncated},
        std::pair{"io"sv, RuntimeError::io},
    };
    const auto error = std::ranges::find(errors, view.string(), &decltype(errors)::value_type::first);
    if (error == errors.end()) view.fail();
    return error->second;
}

core::ProcessOutput read_process(const View& view) {
    view.require_fields({"code", "timedOut", "stdoutHex", "stderrHex", "stdoutTruncated",
                         "stderrTruncated", "durationMs"});
    return {
        .code = read_code(view.field("code")),
        .timed_out = view.field("timedOut").boolean(),
        .stdout_bytes = read_bytes(view.field("stdoutHex"), max_process_stream_bytes),
        .stderr_bytes = read_bytes(view.field("stderrHex"), max_process_stream_bytes),
        .stdout_truncated = view.field("stdoutTruncated").boolean(),
        .stderr_truncated = view.field("stderrTruncated").boolean(),
        .duration_ms = view.field("durationMs").unsigned_integer(),
    };
}

core::HttpReply read_http(const View& view) {
    view.require_fields({"status", "bodyHex", "headers", "truncated"});
    const auto status_view = view.field("status");
    const auto status = status_view.unsigned_integer();
    if (!std::in_range<std::uint16_t>(status)) status_view.fail();

    const auto headers_view = view.field("headers");
    const auto* members = headers_view.value.as_object();
    if (!members || members->size() > 2) headers_view.fail();
    std::map<core::SafeHeader, std::string> headers;
    for (const auto& [key, value] : *members) {
        if (key != "location" && key != "content-type") headers_view.fail();
        const auto header = key == "location" ? core::SafeHeader::location : core::SafeHeader::content_type;
        const View member{value, child_path(headers_view.path, key)};
        const auto text = member.string();
        if (text.size() > max_header_bytes) member.fail("record-limit");
        if (!headers.emplace(header, text).second) member.fail();
    }
    return {
        .status = static_cast<std::uint16_t>(status),
        .body = read_bytes(view.field("bodyHex"), core::MAX_NETWORK_BODY_BYTES),
        .headers = std::move(headers),
        .truncated = view.field("truncated").boolean(),
    };
}

enum class HelperAdmission { passive, effect, unsupported };

HelperAdmission helper_admission(core::Verb verb) {
    using enum core::Verb;
    switch (verb) {
    case cycle:
    case inspect:
    case probe:
    case validate:
        return HelperAdmission::passive;
    case adopt:
    case config_ensure:
    case export_profile:
    case gateway_ensure:
    case gateway_pool_repair:
    case gateway_reload:
    case gateway_restart:
    case import_profile:
    case recover:
    case refresh_profile:
    case restart_daemon:
    case update:
        return HelperAdmission::effect;
    case gateway_pool:
    case logs:
    case validate_all:
        return HelperAdmission::unsupported;
    }
    return HelperAdmission::unsupported;
}

enum class ResultKind { process, http, effect_process, effect_http };

bool is_effect(ResultKind kind) {
    return kind == ResultKind::effect_process || kind == ResultKind::effect_http;
}

Json profile_value(const std::optional<core::ProfileId>& profile) {
    return profile ? Json(profile->value()) : Json(nullptr);
}

void validate_helper_projection(const View& request, core::Verb verb) {
    const auto target = request.field("target");
    const auto target_name = target.string();
    if (target_name != "pi" && !core::parse_host_id(target_name)) target.fail();

    // The Rust reference has two closed profile IDs. Its canonical argv is
    // reconstructed with typed profile, hash and count arguments only.
    const auto args_view = request.field("args");
    const auto* args = args_view.value.as_array();
    if (!args || args->empty() || args->size() > 4) args_view.fail();
    std::vector<std::string> argv;
    for (std::size_t i = 0; i < args->size(); ++i) {
        const View entry{(*args)[i], child_path(args_view.path, std::to_string(i))};
        const auto text = entry.string();
        if (text.size() > 64) entry.fail("record-limit");
        argv.emplace_back(text);
    }
    if (argv.front() != core::as_str(verb)) {
        throw Divergence(child_path(args_view.path, "0"), invalid_record);
    }
    const auto invocation = core::HelperInvocation::parse(argv);
    if (!invocation || invocation->remote_args() != argv) args_view.fail();

    const auto profile = request.field("profile");
    if (profile.value != profile_value(invocation->profile())) profile.fail();
    if (invocation->profile()) {
        const auto name = profile.string();
        if (name != "primary" && name != "pavlovcik") profile.fail();
    }
    const auto deadline = request.field("deadlineMs");
    if (!std::in_range<std::int64_t>(deadline.unsigned_integer())) deadline.fail();
    const auto stdin_digest = request.field("stdinSha256");
    if (!stdin_digest.value.is_null()) require_digest(stdin_digest);
}

ResultKind validate_request(const View& request) {
    const auto kind_view = request.field("kind");
    const auto kind = kind_view.string();
    if (kind == "helper") {
        request.require_fields({"kind", "target", "verb", "profile", "requestSha256", "args",
                                "deadlineMs", "stdinSha256"});
    } else if (kind == "fixed" || kind == "network") {
        request.require_fields({"kind", "target", "verb", "profile", "requestSha256"});
    } else {
        kind_view.fail(unsupported_call);
    }
    const auto verb_view = request.field("verb");
    const auto verb_name = verb_view.string();
    require_digest(request.field("requestSha256"));
    if (kind == "helper") {
        const auto verb = core::parse_verb(verb_name);
        const auto admission = verb ? helper_admission(*verb) : HelperAdmission::unsupported;
        if (admission == HelperAdmission::unsupported) verb_view.fail(unsupported_call);
        validate_helper_projection(request, *verb);
        return admission == HelperAdmission::effect ? ResultKind::effect_process : ResultKind::process;
    }

    const auto profile = request.field("profile");
    if (!profile.value.is_null()) profile.fail();
    const auto target = request.field("target");
    if (kind == "fixed") {
        if (verb_name != "cli-version") verb_view.fail(unsupported_call);
        if (target.string() != "pi") target.fail();
        return ResultKind::process;
    }
    if (verb_name == "system-one") {
        if (!core::parse_host_id(target.string())) target.fail();
        return ResultKind::effect_http;
    }
    if (verb_name != "latest-stable-release" && verb_name != "notify") verb_view.fail(unsupported_call);
    if (!target.value.is_null()) target.fail();
    return verb_name == "notify" ? ResultKind::effect_http : ResultKind::http;
}

void validate_result(const View& result, ResultKind kind) {
    if (result.value.get("error")) {
        result.require_fields({"error"});
        static_cast<void>(read_error(result.field("error")));
        return;
    }
    switch (kind) {
    case ResultKind::process:
        result.require_fields({"process"});
        static_cast<void>(read_process(result.field("process")));
        break;
    case ResultKind::http:
        result.require_fields({"http"});
        static_cast<void>(read_http(result.field("http")));
        break;
    case ResultKind::effect_process:
        result.require_fields({"effectOutcomeSha256", "code", "timedOut"});
        static_cast<void>(read_code(result.field("code")));
        static_cast<void>(result.field("timedOut").boolean());
        require_digest(result.field("effectOutcomeSha256"));
        break;
    case ResultKind::effect_http:
        result.require_fields({"effectOutcomeSha256"});
        require_digest(result.field("effectOutcomeSha256"));
        break;
    }
}

JsonObject request_identity(std::string_view kind, Json target, std::string_view verb, Json profile = {}) {
    return {{"kind", kind}, {"target", std::move(target)}, {"verb", verb}, {"profile", std::move(profile)}};
}

class Runtime final : public core::RuntimePort {
public:
    Runtime(const JsonArray& calls, const JsonArray& effects) : calls_(calls), effects_(effects) {}

    core::Result<core::HelperRun, RuntimeError> run_helper(
        core::ExecutionTarget target, const core::HelperRequest& request,
        std::chrono::milliseconds deadline) override {
        const auto& invocation = request.invocation();
        const auto admission = helper_admission(invocation.verb());
        if (admission == HelperAdmission::unsupported) stop_request("verb", unsupported_call);

        auto fields = request_identity("helper", core::as_str(target), core::as_str(invocation.verb()),
                                       profile_value(invocation.profile()));
        const auto argv = invocation.remote_args();
        fields.emplace_back("args", JsonArray(argv.begin(), argv.end()));
        fields.emplace_back("deadlineMs", deadline.count());
        const auto& stdin_bytes = request.stdin_bytes();
        Json stdin_digest;
        if (stdin_bytes) {
            const auto bytes = stdin_bytes->empty() ? std::string_view("") : std::string_view(
                reinterpret_cast<const char*>(stdin_bytes->data()), stdin_bytes->size());
            stdin_digest = digest(bytes, "stdinSha256");
        }
        fields.emplace_back("stdinSha256", std::move(stdin_digest));
        const auto actual = with_digest(std::move(fields));
        if (admission == HelperAdmission::effect) block_effect(actual);

        auto result = process_result(consume(actual));
        if (!result) return result.error();
        return core::HelperRun::from_process(std::move(*result));
    }

    core::Result<core::HttpReply, RuntimeError> network(const core::NetworkRequest& request) override {
        if (const auto* notify = std::get_if<core::network::Notify>(&request)) {
            block_effect(with_digest(request_identity("network", nullptr, "notify"),
                                     {{"request", core::to_json(notify->request)}}));
        }
        if (const auto* decision = std::get_if<core::network::SystemOne>(&request)) {
            const auto& facts = decision->typed_request.facts;
            block_effect(with_digest(request_identity("network", core::as_str(facts.host), "system-one"),
                                     {{"facts", core::to_json(facts)}}));
        }
        if (!std::holds_alternative<core::network::LatestStableRelease>(request)) {
            stop_request("verb", unsupported_call);
        }
        const auto result = consume(with_digest(request_identity("network", nullptr, "latest-stable-release")));
        if (result.value.get("error")) return read_error(result.field("error"));
        return read_http(result.field("http"));
    }

    core::Result<std::unique_ptr<core::RpcPort>, RuntimeError> rpc(const core::ProfileId&) override {
        stop_request("kind", unsupported_call);
    }

    core::Result<bool, RuntimeError> socket_state(const core::ProfileId&) override {
        stop_request("kind", unsupported_call);
    }

    core::Result<core::ProcessOutput, RuntimeError> fixed_operation(const core::FixedOperation& operation) override {
        const auto* version = std::get_if<core::fixed::VersionRead>(&operation);
        if (!version || version->kind != core::VersionReadKind::cli) stop_request("verb", unsupported_call);
        return process_result(consume(with_digest(request_identity("fixed", "pi", "cli-version"))));
    }

    void finish() const {
        if (failure_) throw *failure_;
        if (next_call_ == calls_.size()) return;
        const auto& next_request = *calls_[next_call_].get("request");
        if (!effects_.empty() &&
            !difference({effects_.front(), effect_path(0)}, next_request, effect_keys)) {
            throw Divergence(effect_path(0), "effect-not-attempted");
        }
        throw Divergence(call_path(next_call_), "unconsumed-observation");
    }

private:
    std::string digest(std::string_view bytes, std::string_view field) {
        auto value = watchdog::controller::sha256_hex(bytes);
        if (!value) stop_request(field, "digest-unavailable");
        return std::move(*value);
    }

    Json with_digest(JsonObject request, JsonObject private_details = {}) {
        auto projection = request;
        // Typed decision facts and notification content participate in the
        // identity only through the canonical digest.
        for (auto& detail : private_details) projection.push_back(std::move(detail));
        const auto bytes = core::serialize_json(core::sorted_json(Json(std::move(projection))));
        request.emplace_back("requestSha256", digest(bytes, "requestSha256"));
        return request;
    }

    static core::Result<core::ProcessOutput, RuntimeError> process_result(const View& result) {
        if (result.value.get("error")) return read_error(result.field("error"));
        return read_process(result.field("process"));
    }

    [[noreturn]] void stop(std::string path, std::string_view reason) {
        // Preserve the first divergence if an engine branch tries to recover.
        if (!failure_) failure_.emplace(std::move(path), reason);
        throw *failure_;
    }

    [[noreturn]] void stop_request(std::string_view name, std::string_view reason) {
        stop(child_path(child_path(call_path(next_call_), "request"), name), reason);
    }

    View check_call(const Json& actual, std::string_view missing, std::string_view mismatch) {
        if (failure_) throw *failure_;
        if (next_call_ >= calls_.size()) stop(call_path(next_call_), missing);
        const View frame{calls_[next_call_], call_path(next_call_)};
        const auto request = frame.field("request");
        if (auto path = difference(request, actual, {"kind", "target", "verb", "profile", "args",
                                                    "deadlineMs", "stdinSha256", "requestSha256"})) {
            stop(std::move(*path), mismatch);
        }
        return frame;
    }

    View consume(const Json& actual) {
        const auto frame = check_call(actual, "missing-observation", "request-mismatch");
        ++next_call_;
        return frame.field("result");
    }

    [[noreturn]] void block_effect(const Json& actual) {
        if (failure_) throw *failure_;
        // No effect can be consumed, so an actual attempt must be the first
        // recorded effect and occur at precisely the next call frame.
        if (effects_.empty()) stop(effect_path(0), "effect-unrecorded");
        if (auto path = difference(View{effects_.front(), effect_path(0)}, actual, effect_keys)) {
            stop(std::move(*path), effect_identity_mismatch);
        }
        const auto frame = check_call(actual, "effect-order-mismatch", "effect-order-mismatch");
        stop(frame.field("request").path, "effect-denied");
    }

    const JsonArray& calls_;
    const JsonArray& effects_;
    std::size_t next_call_ = 0;
    std::optional<Divergence> failure_;
};

}  // namespace

void validate_runtime_record(const JsonArray& calls, const JsonArray& attempted_effects) {
    if (calls.size() > max_calls_per_cycle) throw Divergence("/calls", "record-limit");
    if (attempted_effects.size() > max_calls_per_cycle) throw Divergence("/rust/attemptedEffects", "record-limit");
    std::size_t effect_index = 0;
    for (std::size_t index = 0; index < calls.size(); ++index) {
        const View call{calls[index], call_path(index)};
        call.require_fields({"request", "result"});
        const auto request = call.field("request");
        const auto kind = validate_request(request);
        validate_result(call.field("result"), kind);
        if (!is_effect(kind)) continue;

        if (effect_index >= attempted_effects.size()) {
            throw Divergence(effect_path(effect_index), effect_identity_mismatch);
        }
        const View effect{attempted_effects[effect_index], effect_path(effect_index)};
        effect.require_fields(effect_keys);
        if (const auto path = difference(effect, request.value, effect_keys)) {
            throw Divergence(*path, effect_identity_mismatch);
        }
        ++effect_index;
    }
    if (effect_index != attempted_effects.size()) {
        throw Divergence(effect_path(effect_index), effect_identity_mismatch);
    }
}

std::unique_ptr<core::RuntimePort> make_runtime(const JsonArray& calls, const JsonArray& attempted_effects) {
    validate_runtime_record(calls, attempted_effects);
    return std::make_unique<Runtime>(calls, attempted_effects);
}

void finish_runtime(const core::RuntimePort& runtime) {
    const auto* replay = dynamic_cast<const Runtime*>(&runtime);
    if (!replay) throw Divergence("/calls", invalid_record);
    replay->finish();
}

}  // namespace shadow

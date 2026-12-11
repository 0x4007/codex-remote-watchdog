#include "watchdog/core/helper_call.hpp"

#include <algorithm>
#include <array>
#include <limits>

namespace watchdog::core {
namespace {

Result<HelperInvocation, ProtocolError> read_invocation(const Json& value) {
    const auto* array = value.as_array();
    if (!array) {
        return ProtocolError{ProtocolErrorKind::invalid_field, "args"};
    }
    std::vector<std::string> args;
    for (const auto& arg : *array) {
        const auto* text = arg.as_string();
        if (!text) {
            return ProtocolError{ProtocolErrorKind::invalid_field, "args"};
        }
        args.push_back(*text);
    }
    auto invocation = HelperInvocation::parse(args);
    if (!invocation || invocation->remote_args() != args) {
        return ProtocolError{ProtocolErrorKind::invalid_field, "args"};
    }
    return std::move(*invocation);
}

using Input = std::optional<std::vector<std::uint8_t>>;

Result<Input, ProtocolError> read_input(const Json* field) {
    if (!field || field->is_null()) {
        return Input{};
    }
    const auto* array = field->as_array();
    if (!array || array->size() > MAX_HELPER_STDIN_BYTES) {
        return ProtocolError{ProtocolErrorKind::invalid_field, "stdin"};
    }
    std::vector<std::uint8_t> bytes;
    bytes.reserve(array->size());
    for (const auto& item : *array) {
        const auto byte = item.as_u64();
        if (!byte || *byte > std::numeric_limits<std::uint8_t>::max()) {
            return ProtocolError{ProtocolErrorKind::invalid_field, "stdin"};
        }
        bytes.push_back(static_cast<std::uint8_t>(*byte));
    }
    return Input{std::move(bytes)};
}

}  // namespace

Json to_json(const HelperCall& call) {
    JsonArray args;
    for (auto& arg : call.request.invocation().remote_args()) {
        args.emplace_back(std::move(arg));
    }
    Json input;
    if (const auto& bytes = call.request.stdin_bytes()) {
        input = JsonArray(bytes->begin(), bytes->end());
    }
    return JsonObject{
        {"id", call.id}, {"op", "run-helper"}, {"target", as_str(call.target)},
        {"args", std::move(args)}, {"stdin", std::move(input)}, {"deadline_ms", call.deadline_ms},
    };
}

Result<HelperCall, ProtocolError> helper_call_from_json(const Json& value) {
    const auto* object = value.as_object();
    if (!object) {
        return ProtocolError{ProtocolErrorKind::expected_object, {}};
    }
    static constexpr std::array<std::string_view, 6> fields{
        "id", "op", "target", "args", "deadline_ms", "stdin"};
    for (const auto& member : *object) {
        if (std::ranges::find(fields, member.first) == fields.end()) {
            return ProtocolError{ProtocolErrorKind::invalid_field, "run-helper"};
        }
    }
    for (const auto name : fields) {
        if (name != "stdin" && !value.get(name)) {
            return ProtocolError{ProtocolErrorKind::missing_field, name};
        }
    }
    const auto id = value.get("id")->as_u64();
    if (!id) {
        return ProtocolError{ProtocolErrorKind::invalid_field, "id"};
    }
    const auto* op = value.get("op")->as_string();
    if (!op || *op != "run-helper") {
        return ProtocolError{ProtocolErrorKind::invalid_field, "op"};
    }
    const auto* name = value.get("target")->as_string();
    auto target = ExecutionTarget::local_pi();
    if (!name || *name != "pi") {
        const auto host = name ? parse_host_id(*name) : std::nullopt;
        if (!host) {
            return ProtocolError{ProtocolErrorKind::invalid_field, "target"};
        }
        target = ExecutionTarget::remote(*host);
    }
    const auto deadline_ms = value.get("deadline_ms")->as_u64();
    if (!deadline_ms) {
        return ProtocolError{ProtocolErrorKind::invalid_field, "deadline_ms"};
    }
    auto invocation = read_invocation(*value.get("args"));
    if (!invocation) {
        return invocation.error();
    }
    auto bytes = read_input(value.get("stdin"));
    if (!bytes) {
        return bytes.error();
    }
    auto request = HelperRequest::make(std::move(*invocation), std::move(*bytes));
    if (!request) {
        return ProtocolError{ProtocolErrorKind::invalid_field, "stdin"};
    }
    return HelperCall{*id, target, std::move(*request), *deadline_ms};
}

}  // namespace watchdog::core

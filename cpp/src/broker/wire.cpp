#include "watchdog/platform/wire.hpp"

#include "wire_detail.hpp"

#include <simdjson.h>

#include <algorithm>
#include <charconv>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <type_traits>

namespace watchdog::platform::wire {
namespace {

using core::Json;
using core::JsonArray;
using core::JsonObject;

template <class... Visitors>
struct Overload : Visitors... { using Visitors::operator()...; };
template <class... Visitors>
Overload(Visitors...) -> Overload<Visitors...>;

struct InvalidJson {};
struct FrameTooLarge {};

const auto json_error = IpcError{IpcErrorKind::json};
const auto frame_too_large = IpcError{IpcErrorKind::frame_too_large};

Json strings(const std::vector<std::string>& values) {
    return JsonArray(values.begin(), values.end());
}

template <class T>
Json nullable(const std::optional<T>& value) {
    return value ? Json(*value) : Json();
}

JsonObject ordered_members(const Json& input, std::initializer_list<std::string_view> required) {
    JsonObject result;
    for (const auto name : required) {
        const auto* member = input.get(name);
        if (!member) {
            throw InvalidJson{};
        }
        result.emplace_back(name, *member);
    }
    return result;
}

std::string_view required_string(const Json& input, std::string_view key) {
    const auto* member = input.get(key);
    const auto* text = member ? member->as_string() : nullptr;
    if (!text) {
        throw InvalidJson{};
    }
    return *text;
}

void append_extra(JsonObject& to, const Json& from,
                  std::initializer_list<std::string_view> typed_names) {
    for (const auto& [key, member] : *from.as_object()) {
        if (std::ranges::find(typed_names, key) == typed_names.end()) {
            to.emplace_back(key, member);
        }
    }
}

Json canonical_access_candidate(const Json& value) {
    const auto access = core::sorted_json(value);
    const auto host = required_string(access, "ownerHost");
    const auto op = required_string(access, "op");
    if ((host != "pi" && !core::parse_host_id(host))
        || required_string(access, "ownerProfile") != "primary"
        || (op != "export" && op != "import" && op != "adopt" && op != "gateway-pool-repair")) {
        throw InvalidJson{};
    }
    for (const auto key : {"sourceSha256", "leafSha256", "accountIdHash", "userIdHash", "sharing"}) {
        static_cast<void>(required_string(access, key));
    }
    auto result = ordered_members(access, {"ownerHost", "ownerProfile", "sourceSha256",
                                           "leafSha256", "accountIdHash", "userIdHash"});
    append_extra(result, access, {"ownerHost", "ownerProfile", "sourceSha256", "leafSha256",
                                  "accountIdHash", "userIdHash", "sharing", "op", "auth"});
    auto tags = ordered_members(access, {"sharing", "op"});
    result.insert(result.end(), std::make_move_iterator(tags.begin()), std::make_move_iterator(tags.end()));
    if (const auto* input = access.get("auth"); input && !input->is_null()) {
        if (required_string(*input, "auth_mode") != "chatgptAuthTokens") {
            throw InvalidJson{};
        }
        auto auth = ordered_members(*input, {"auth_mode", "OPENAI_API_KEY", "tokens"});
        const auto& input_tokens = auth.back().second;
        for (const auto key : {"id_token", "access_token", "refresh_token", "account_id"}) {
            static_cast<void>(required_string(input_tokens, key));
        }
        auto tokens = ordered_members(input_tokens, {"id_token", "access_token", "refresh_token", "account_id"});
        append_extra(tokens, input_tokens, {"id_token", "access_token", "refresh_token", "account_id"});
        auth.back().second = std::move(tokens);
        if (const auto* refresh = input->get("last_refresh"); refresh && !refresh->is_null()) {
            static_cast<void>(required_string(*input, "last_refresh"));
            auth.emplace_back("last_refresh", *refresh);
        }
        append_extra(auth, *input, {"auth_mode", "OPENAI_API_KEY", "tokens", "last_refresh"});
        result.emplace_back("auth", std::move(auth));
    }
    return result;
}

Json to_json(const Facts& facts) {
    return JsonObject{{"host", facts.host}, {"reason", facts.reason},
                      {"relay_status", nullable(facts.relay_status)},
                      {"daemon_credential_stale", nullable(facts.daemon_credential_stale)},
                      {"app_server_version", nullable(facts.app_server_version)},
                      {"codex_version", nullable(facts.codex_version)},
                      {"daemon_log_tail", nullable(facts.daemon_log_tail)},
                      {"pool_state", nullable(facts.pool_state)},
                      {"recovery_attempts", facts.recovery_attempts}};
}

JsonObject request_fields(const Request& request) {
    return std::visit(Overload{
        [](const Bootstrap& value) -> JsonObject {
            return {{"op", "bootstrap"}, {"nonce", value.nonce}};
        },
        [](const RunHelper& value) -> JsonObject {
            Json input;
            if (value.stdin_bytes) {
                input = JsonArray(value.stdin_bytes->begin(), value.stdin_bytes->end());
            }
            return {{"op", "run-helper"}, {"target", core::as_str(value.target)},
                    {"args", strings(value.args)}, {"stdin", std::move(input)},
                    {"deadline_ms", value.deadline_ms}};
        },
        [](const NetworkUsage& value) -> JsonObject {
            return {{"op", "network-usage"}, {"profile", value.profile},
                    {"access_token", value.access_token}, {"expected_sha256", value.expected_sha256}};
        },
        [](const NetworkUsageCandidate& value) -> JsonObject {
            return {{"op", "network-usage-candidate"}, {"profile", value.profile},
                    {"envelope", canonical_access_candidate(value.envelope)}};
        },
        [](NetworkRelease) -> JsonObject { return {{"op", "network-release"}}; },
        [](const NetworkSystemOne& value) -> JsonObject {
            return {{"op", "network-system-one"}, {"facts", to_json(value.facts)}};
        },
        [](const NetworkNotify& value) -> JsonObject {
            const auto& notify = value.request;
            return {{"op", "network-notify"}, {"issue_key", notify.issue_key},
                    {"title", notify.title}, {"message", notify.message},
                    {"priority", core::as_str(notify.priority)}, {"tags", strings(notify.tags)}};
        },
        [](const NetworkGatewayRead& value) -> JsonObject {
            return {{"op", "network-gateway-read"}, {"kind", value.kind}};
        },
        [](const Rpc& value) -> JsonObject { return {{"op", "rpc"}, {"profile", value.profile}}; },
        [](const SocketState& value) -> JsonObject {
            return {{"op", "socket-state"}, {"profile", value.profile}};
        },
        [](FixedVersion value) -> JsonObject {
            return {{"op", "fixed-version"}, {"managed", value.managed}};
        },
        [](const FixedNativeOwner& value) -> JsonObject {
            return {{"op", "fixed-native-owner"}, {"start", value.start}, {"profile", value.profile}};
        },
        [](const FixedNativeRemote& value) -> JsonObject {
            return {{"op", "fixed-native-remote"}, {"mode", value.mode}, {"profile", value.profile}};
        },
        [](FixedCodexUpdate) -> JsonObject { return {{"op", "fixed-codex-update"}}; },
        [](const FixedDaemonLauncher& value) -> JsonObject {
            return {{"op", "fixed-daemon-launcher"}, {"action", value.action}};
        },
        [](FixedGatewayListenerRead) -> JsonObject { return {{"op", "fixed-gateway-listener-read"}}; },
        [](FixedGatewayJobRead) -> JsonObject { return {{"op", "fixed-gateway-job-read"}}; },
        [](FixedBoundSocketRead value) -> JsonObject {
            return {{"op", "fixed-bound-socket-read"}, {"daemon_pid", value.daemon_pid}};
        },
        [](const FixedPublishBoundSocket& value) -> JsonObject {
            return {{"op", "fixed-publish-bound-socket"}, {"daemon_pid", value.daemon_pid},
                    {"socket", value.socket}};
        },
        [](FixedClearStalePrimarySocket) -> JsonObject { return {{"op", "fixed-clear-stale-primary-socket"}}; },
        [](FixedMacGatewayDefinitionReload) -> JsonObject {
            return {{"op", "fixed-mac-gateway-definition-reload"}};
        },
        [](const FixedExternalOnlyGatewayPoolRepair& value) -> JsonObject {
            return {{"op", "fixed-external-only-gateway-pool-repair"}, {"profile", value.profile},
                    {"timeout_ms", value.timeout_ms}};
        },
    }, request);
}

class ReplyReader {
public:
    explicit ReplyReader(simdjson::dom::element element) : object_(element.get_object().value()) {}

    [[nodiscard]] simdjson::dom::element get(std::string_view name) const {
        const auto member = optional(name);
        if (!member) {
            throw InvalidJson{};
        }
        return *member;
    }

    [[nodiscard]] std::optional<simdjson::dom::element> optional(std::string_view name) const {
        // The Rust decoder reads an untyped serde_json::Value before dispatch.
        // Its map uses the last occurrence of a repeated key.
        std::optional<simdjson::dom::element> member;
        for (const auto field : object_) {
            if (field.key == name) {
                member = field.value;
            }
        }
        return member;
    }

    void fields(std::initializer_list<std::string_view> allowed,
                std::string_view tag = {}) const {
        for (const auto field : object_) {
            if ((!tag.empty() && (field.key == tag || field.key == "id"))
                || std::ranges::find(allowed, field.key) != allowed.end()) {
                continue;
            }
            throw InvalidJson{};
        }
    }

    [[nodiscard]] std::string str(std::string_view name) const {
        return std::string(get(name).get_string().value());
    }

    [[nodiscard]] bool boolean(std::string_view name) const { return get(name).get_bool().value(); }

    template <class T>
    [[nodiscard]] T number(std::string_view name) const {
        if constexpr (std::is_signed_v<T>) {
            const auto value = get(name).get_int64().value();
            if (value < std::numeric_limits<T>::min() || value > std::numeric_limits<T>::max()) {
                throw InvalidJson{};
            }
            return static_cast<T>(value);
        } else {
            const auto value = get(name).get_uint64().value();
            if (value > std::numeric_limits<T>::max()) {
                throw InvalidJson{};
            }
            return static_cast<T>(value);
        }
    }

private:
    simdjson::dom::object object_;
};

class RequestReader {
public:
    explicit RequestReader(const Json& value) : value_(value) {
        if (!value_.as_object()) {
            throw InvalidJson{};
        }
    }

    [[nodiscard]] const Json& get(std::string_view name) const {
        const auto* member = optional(name);
        if (!member) {
            throw InvalidJson{};
        }
        return *member;
    }

    [[nodiscard]] const Json* optional(std::string_view name) const { return value_.get(name); }

    void fields(std::initializer_list<std::string_view> allowed, std::string_view tag = {}) const {
        for (const auto& [key, member] : *value_.as_object()) {
            if ((!tag.empty() && (key == tag || key == "id"))
                || std::ranges::find(allowed, key) != allowed.end()) {
                continue;
            }
            throw InvalidJson{};
        }
    }

    [[nodiscard]] std::string str(std::string_view name) const {
        return std::string(required_string(value_, name));
    }

    [[nodiscard]] std::optional<std::string> optional_string(std::string_view name) const {
        const auto* member = optional(name);
        if (!member || member->is_null()) {
            return std::nullopt;
        }
        return str(name);
    }

    [[nodiscard]] bool boolean(std::string_view name) const {
        const auto value = get(name).as_bool();
        if (!value) {
            throw InvalidJson{};
        }
        return *value;
    }

    template <class T>
    [[nodiscard]] T number(std::string_view name) const {
        const auto value = get(name).as_u64();
        if (!value || *value > std::numeric_limits<T>::max()) {
            throw InvalidJson{};
        }
        return static_cast<T>(*value);
    }

private:
    const Json& value_;
};

std::vector<std::string> read_strings(simdjson::dom::element member) {
    std::vector<std::string> result;
    const auto array = member.get_array().value();
    result.reserve(array.size());
    for (const auto value : array) {
        result.emplace_back(value.get_string().value());
    }
    return result;
}

std::vector<std::uint8_t> read_bytes(simdjson::dom::element member) {
    std::vector<std::uint8_t> result;
    const auto array = member.get_array().value();
    result.reserve(array.size());
    for (const auto value : array) {
        const auto byte = value.get_uint64().value();
        if (byte > 255) {
            throw InvalidJson{};
        }
        result.push_back(static_cast<std::uint8_t>(byte));
    }
    return result;
}

std::vector<std::string> read_strings(const Json& member) {
    const auto* array = member.as_array();
    if (!array) {
        throw InvalidJson{};
    }
    std::vector<std::string> result;
    result.reserve(array->size());
    for (const auto& item : *array) {
        const auto* text = item.as_string();
        if (!text) {
            throw InvalidJson{};
        }
        result.push_back(*text);
    }
    return result;
}

std::vector<std::uint8_t> read_bytes(const Json& member) {
    const auto* array = member.as_array();
    if (!array) {
        throw InvalidJson{};
    }
    std::vector<std::uint8_t> result;
    result.reserve(array->size());
    for (const auto& item : *array) {
        const auto byte = item.as_u64();
        if (!byte || *byte > 255) {
            throw InvalidJson{};
        }
        result.push_back(static_cast<std::uint8_t>(*byte));
    }
    return result;
}

Facts read_facts(const RequestReader& fields) {
    fields.fields({"host", "reason", "relay_status", "daemon_credential_stale", "app_server_version",
                   "codex_version", "daemon_log_tail", "pool_state", "recovery_attempts"});
    std::optional<bool> stale;
    const auto* stale_member = fields.optional("daemon_credential_stale");
    if (stale_member && !stale_member->is_null()) {
        stale = fields.boolean("daemon_credential_stale");
    }
    return Facts{fields.str("host"), fields.str("reason"), fields.optional_string("relay_status"),
                 stale, fields.optional_string("app_server_version"), fields.optional_string("codex_version"),
                 fields.optional_string("daemon_log_tail"), fields.optional_string("pool_state"),
                 fields.number<std::uint64_t>("recovery_attempts")};
}

core::ExecutionTarget read_target(std::string_view name) {
    if (name == "pi") {
        return core::ExecutionTarget::local_pi();
    }
    if (const auto host = core::parse_host_id(name)) {
        return core::ExecutionTarget::remote(*host);
    }
    throw InvalidJson{};
}

Request read_request(const RequestReader& fields) {
    const auto op = fields.str("op");
    const auto allow = [&](std::initializer_list<std::string_view> keys) { fields.fields(keys, "op"); };
    if (op == "bootstrap") {
        allow({"nonce"});
        return Bootstrap{fields.str("nonce")};
    }
    if (op == "run-helper") {
        allow({"target", "args", "stdin", "deadline_ms"});
        std::optional<std::vector<std::uint8_t>> input;
        const auto* member = fields.optional("stdin");
        if (member && !member->is_null()) {
            input = read_bytes(*member);
        }
        return RunHelper{read_target(fields.str("target")), read_strings(fields.get("args")),
                         std::move(input), fields.number<std::uint64_t>("deadline_ms")};
    }
    if (op == "network-usage") {
        allow({"profile", "access_token", "expected_sha256"});
        return NetworkUsage{fields.str("profile"), fields.str("access_token"),
                            fields.str("expected_sha256")};
    }
    if (op == "network-usage-candidate") {
        allow({"profile", "envelope"});
        return NetworkUsageCandidate{fields.str("profile"), canonical_access_candidate(fields.get("envelope"))};
    }
    if (op == "network-release") {
        allow({});
        return NetworkRelease{};
    }
    if (op == "network-system-one") {
        allow({"facts"});
        return NetworkSystemOne{read_facts(RequestReader(fields.get("facts")))};
    }
    if (op == "network-notify") {
        allow({"issue_key", "title", "message", "priority", "tags"});
        const auto priority = core::parse_notify_priority(fields.str("priority"));
        if (!priority) {
            throw InvalidJson{};
        }
        return NetworkNotify{{fields.str("issue_key"), fields.str("title"), fields.str("message"),
                              *priority, read_strings(fields.get("tags"))}};
    }
    if (op == "network-gateway-read") {
        allow({"kind"});
        return NetworkGatewayRead{fields.str("kind")};
    }
    if (op == "rpc") {
        allow({"profile"});
        return Rpc{fields.str("profile")};
    }
    if (op == "socket-state") {
        allow({"profile"});
        return SocketState{fields.str("profile")};
    }
    if (op == "fixed-version") {
        allow({"managed"});
        return FixedVersion{fields.boolean("managed")};
    }
    if (op == "fixed-native-owner") {
        allow({"start", "profile"});
        return FixedNativeOwner{fields.boolean("start"), fields.str("profile")};
    }
    if (op == "fixed-native-remote") {
        allow({"mode", "profile"});
        return FixedNativeRemote{fields.str("mode"), fields.str("profile")};
    }
    if (op == "fixed-codex-update") {
        allow({});
        return FixedCodexUpdate{};
    }
    if (op == "fixed-daemon-launcher") {
        allow({"action"});
        return FixedDaemonLauncher{fields.str("action")};
    }
    if (op == "fixed-gateway-listener-read") {
        allow({});
        return FixedGatewayListenerRead{};
    }
    if (op == "fixed-gateway-job-read") {
        allow({});
        return FixedGatewayJobRead{};
    }
    if (op == "fixed-bound-socket-read") {
        allow({"daemon_pid"});
        return FixedBoundSocketRead{fields.number<std::uint32_t>("daemon_pid")};
    }
    if (op == "fixed-publish-bound-socket") {
        allow({"daemon_pid", "socket"});
        return FixedPublishBoundSocket{fields.number<std::uint32_t>("daemon_pid"), fields.str("socket")};
    }
    if (op == "fixed-clear-stale-primary-socket") {
        allow({});
        return FixedClearStalePrimarySocket{};
    }
    if (op == "fixed-mac-gateway-definition-reload") {
        allow({});
        return FixedMacGatewayDefinitionReload{};
    }
    if (op == "fixed-external-only-gateway-pool-repair") {
        allow({"profile", "timeout_ms"});
        return FixedExternalOnlyGatewayPoolRepair{fields.str("profile"),
                                                   fields.number<std::uint64_t>("timeout_ms")};
    }
    throw InvalidJson{};
}

// Byte arrays dominate process and HTTP frames. Serialize them directly to the
// bounded frame rather than allocating an owning JSON node for each byte.
class Writer {
public:
    explicit Writer(std::size_t limit) : limit_(limit) {}

    void add(std::string_view part) {
        if (part.size() > limit_ - bytes_.size()) {
            throw FrameTooLarge{};
        }
        bytes_ += part;
    }

    template <class T>
    void number(T value) {
        char buffer[32];
        const auto end = std::to_chars(buffer, buffer + sizeof(buffer), value).ptr;
        add({buffer, static_cast<std::size_t>(end - buffer)});
    }

    void byte_array(const std::vector<std::uint8_t>& values) {
        add("[");
        bool first = true;
        for (const auto value : values) {
            if (!first) {
                add(",");
            }
            number(value);
            first = false;
        }
        add("]");
    }

    void boolean(bool value) { add(value ? "true" : "false"); }
    void json(const Json& value) { add(core::serialize_json(value)); }
    [[nodiscard]] std::string finish() && { return std::move(bytes_); }

private:
    std::size_t limit_;
    std::string bytes_;
};

void write_process(Writer& writer, const core::ProcessOutput& val) {
    writer.add(R"(,"status":"process","output":{"code":)");
    if (val.code) {
        writer.number(*val.code);
    } else {
        writer.add("null");
    }
    writer.add(R"(,"timed_out":)");
    writer.boolean(val.timed_out);
    writer.add(R"(,"stdout":)");
    writer.byte_array(val.stdout_bytes);
    writer.add(R"(,"stderr":)");
    writer.byte_array(val.stderr_bytes);
    writer.add(R"(,"stdout_truncated":)");
    writer.boolean(val.stdout_truncated);
    writer.add(R"(,"stderr_truncated":)");
    writer.boolean(val.stderr_truncated);
    writer.add(R"(,"duration_ms":)");
    writer.number(val.duration_ms);
    writer.add("}");
}

void write_http(Writer& writer, const Http& val) {
    writer.add(R"(,"status":"http","reply":{"status":)");
    writer.number(val.status);
    writer.add(R"(,"body":)");
    writer.byte_array(val.body);
    writer.add(R"(,"truncated":)");
    writer.boolean(val.truncated);
    writer.add(R"(},"headers":[)");
    bool first = true;
    for (const auto& [key, value] : val.headers) {
        if (!first) {
            writer.add(",");
        }
        writer.json(JsonArray{key, value});
        first = false;
    }
    writer.add("]");
}

Response read_response(const ReplyReader& fields) {
    const auto status = fields.str("status");
    const auto allow = [&](std::initializer_list<std::string_view> keys) {
        fields.fields(keys, "status");
    };
    if (status == "bootstrap") {
        allow({"git_sha", "policy_sha256", "target", "execution_target", "role", "args"});
        return BootstrapReply{fields.str("git_sha"), fields.str("policy_sha256"), fields.str("target"),
                              fields.str("execution_target"), fields.str("role"),
                              read_strings(fields.get("args"))};
    }
    if (status == "process") {
        allow({"output"});
        const ReplyReader output(fields.get("output"));
        output.fields({"code", "timed_out", "stdout", "stderr", "stdout_truncated",
                       "stderr_truncated", "duration_ms"});
        std::optional<std::int32_t> code;
        const auto code_member = output.optional("code");
        if (code_member && !code_member->is_null()) {
            code = output.number<std::int32_t>("code");
        }
        return Process{core::ProcessOutput{code, output.boolean("timed_out"),
                       read_bytes(output.get("stdout")), read_bytes(output.get("stderr")),
                       output.boolean("stdout_truncated"), output.boolean("stderr_truncated"),
                       output.number<std::uint64_t>("duration_ms")}};
    }
    if (status == "http") {
        allow({"reply", "headers"});
        const ReplyReader value(fields.get("reply"));
        value.fields({"status", "body", "truncated"});
        std::vector<std::pair<std::string, std::string>> headers;
        const auto pairs = fields.get("headers").get_array().value();
        for (const auto pair : pairs) {
            auto values = read_strings(pair);
            if (values.size() != 2) {
                throw InvalidJson{};
            }
            headers.emplace_back(std::move(values[0]), std::move(values[1]));
        }
        return Http{value.number<std::uint16_t>("status"), read_bytes(value.get("body")),
                    value.boolean("truncated"), std::move(headers)};
    }
    if (status == "rpc") {
        allow({"role"});
        return RpcReply{fields.str("role")};
    }
    if (status == "socket-state") {
        allow({"present"});
        return SocketStateReply{fields.boolean("present")};
    }
    if (status == "error") {
        allow({"code"});
        return Error{fields.str("code")};
    }
    throw InvalidJson{};
}

std::optional<std::string> signed_zero_tokens(std::string_view bytes) {
    if (bytes.find("-0") == std::string_view::npos) {
        return std::nullopt;
    }
    const auto token_end = [](char byte) {
        return std::string_view(",]} \t\r\n").find(byte) != std::string_view::npos;
    };
    const auto token_start = [](char byte) {
        return std::string_view(":,[ \t\r\n").find(byte) != std::string_view::npos;
    };
    // The DOM parser normalizes -0 to an integer. serde_json's Value retains
    // it as floating-point negative zero, so typed integer fields refuse it.
    std::optional<std::string> normalized;
    std::size_t copied = 0;
    bool in_string = false;
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        if (in_string && bytes[index] == '\\') {
            ++index;
        } else if (bytes[index] == '"') {
            in_string = !in_string;
        } else if (!in_string && bytes[index] == '-' && index + 1 < bytes.size()
                   && bytes[index + 1] == '0'
                   && (index == 0 || token_start(bytes[index - 1]))
                   && (index + 2 == bytes.size() || token_end(bytes[index + 2]))) {
            if (!normalized) {
                normalized.emplace();
                normalized->reserve(bytes.size());
            }
            normalized->append(bytes.substr(copied, index + 2 - copied));
            normalized->append(".0");
            copied = index + 2;
            ++index;
        }
    }
    if (normalized) {
        normalized->append(bytes.substr(copied));
    }
    return normalized;
}

}  // namespace

Http Http::from_reply(core::HttpReply reply) {
    std::vector<std::pair<std::string, std::string>> headers;
    for (auto& [key, value] : reply.headers) {
        headers.emplace_back(key == core::SafeHeader::location ? "location" : "content-type",
                             std::move(value));
    }
    return Http{reply.status, std::move(reply.body), reply.truncated, std::move(headers)};
}

core::Result<core::HttpReply, core::RuntimeError> Http::into_reply(std::size_t body_limit) && {
    if (body.size() > body_limit) {
        return core::RuntimeError::truncated;
    }
    std::map<core::SafeHeader, std::string> safe;
    for (auto& [key, value] : headers) {
        if (key == "location") {
            safe.insert_or_assign(core::SafeHeader::location, std::move(value));
        } else if (key == "content-type") {
            safe.insert_or_assign(core::SafeHeader::content_type, std::move(value));
        } else {
            return core::RuntimeError::protocol;
        }
    }
    return core::HttpReply{status, std::move(body), std::move(safe), truncated};
}

core::Result<std::string, IpcError> encode(const Envelope& envelope, std::size_t limit) {
    const auto* helper = std::get_if<RunHelper>(&envelope.request);
    if (helper && helper->stdin_bytes && helper->stdin_bytes->size() > limit / 2) {
        return frame_too_large;
    }
    try {
        auto fields = request_fields(envelope.request);
        fields.emplace(fields.begin(), "id", envelope.id);
        auto bytes = core::serialize_json(std::move(fields));
        if (bytes.size() > limit) {
            return frame_too_large;
        }
        return bytes;
    } catch (const InvalidJson&) {
        return json_error;
    }
}

core::Result<std::string, IpcError> encode(const Reply& reply, std::size_t limit) {
    try {
        Writer writer(limit);
        writer.add(R"({"id":)");
        writer.number(reply.id);
        std::visit(Overload{
            [&](const BootstrapReply& val) {
                writer.add(R"(,"status":"bootstrap","git_sha":)");
                writer.json(val.git_sha);
                writer.add(R"(,"policy_sha256":)");
                writer.json(val.policy_sha256);
                writer.add(R"(,"target":)");
                writer.json(val.target);
                writer.add(R"(,"execution_target":)");
                writer.json(val.execution_target);
                writer.add(R"(,"role":)");
                writer.json(val.role);
                writer.add(R"(,"args":)");
                writer.json(strings(val.args));
            },
            [&](const Process& val) { write_process(writer, val.output); },
            [&](const Http& val) { write_http(writer, val); },
            [&](const RpcReply& val) {
                writer.add(R"(,"status":"rpc","role":)");
                writer.json(val.role);
            },
            [&](SocketStateReply val) {
                writer.add(R"(,"status":"socket-state","present":)");
                writer.boolean(val.present);
            },
            [&](const Error& val) {
                writer.add(R"(,"status":"error","code":)");
                writer.json(val.code);
            },
        }, reply.response);
        writer.add("}");
        return std::move(writer).finish();
    } catch (const FrameTooLarge&) {
        return frame_too_large;
    }
}

core::Result<Envelope, IpcError> decode_envelope(std::string_view bytes) {
    if (bytes.size() > MAX_FRAME_BYTES) {
        return frame_too_large;
    }
    const auto parsed = core::parse_json(bytes);
    if (!parsed) {
        return json_error;
    }
    try {
        const RequestReader reader(*parsed);
        return Envelope{reader.number<std::uint64_t>("id"), read_request(reader)};
    } catch (const InvalidJson&) {
        return json_error;
    }
}

core::Result<Reply, IpcError> decode_reply(std::string_view bytes) {
    if (bytes.size() > MAX_SUPERVISOR_REPLY_FRAME_BYTES) {
        return frame_too_large;
    }
    try {
        const auto zeroes = signed_zero_tokens(bytes);
        const auto input = zeroes ? std::string_view(*zeroes) : bytes;
        simdjson::dom::parser parser;
        if (input.starts_with("\xef\xbb\xbf") || parser.allocate(input.size(), 128)) {
            return json_error;
        }
        const ReplyReader reader(parser.parse(input.data(), input.size()).value());
        return Reply{reader.number<std::uint64_t>("id"), read_response(reader)};
    } catch (const simdjson::simdjson_error&) {
        return json_error;
    } catch (const InvalidJson&) {
        return json_error;
    }
}

}  // namespace watchdog::platform::wire

namespace watchdog::platform::wire_detail {

core::Result<core::Json, IpcError> access_envelope(const core::Json& value) {
    try {
        return wire::canonical_access_candidate(value);
    } catch (const wire::InvalidJson&) {
        return wire::json_error;
    }
}

}  // namespace watchdog::platform::wire_detail

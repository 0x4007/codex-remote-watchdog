#pragma once

#include "support_test.hpp"
#include "watchdog/credentials/access.hpp"

#include <algorithm>
#include <sys/stat.h>

namespace watchdog::helper::test {

inline constexpr std::int64_t ACCESS_NOW = 1'900'000'000'000;

struct AccessClock final : core::Clock {
    std::int64_t wall_ms() const override { return ACCESS_NOW; }
    std::uint64_t monotonic_ms() const override { return 0; }
};

inline core::ProfileId id(std::string_view name) { return *core::ProfileId::parse(name); }
inline std::string json_bytes(const core::Json& value) {
    return core::serialize_json(core::sorted_json(value));
}

class AccessRuntime : public FixtureRuntime {
public:
    unsigned network_calls = 0;
    unsigned usage_calls = 0;
    unsigned socket_calls = 0;
    unsigned rpc_calls = 0;
    unsigned fixed_calls = 0;
    std::optional<credentials::AccessEnvelope> usage_candidate;
    bool socket_present = false;
    std::optional<core::RuntimeError> socket_error;
    core::Json body = parse(R"({"plan_type":"plus","rate_limit":{}})");

    core::Result<core::HttpReply, core::RuntimeError> network(const core::NetworkRequest& request) override {
        ++network_calls;
        if (const auto* candidate = std::get_if<core::network::UsageCandidate>(&request)) {
            usage_candidate = candidate->envelope();
        }
        if (std::holds_alternative<core::network::Usage>(request) ||
            std::holds_alternative<core::network::UsageCandidate>(request)) {
            ++usage_calls;
            return core::HttpReply{200, bytes(json_bytes(body)), {}, false};
        }
        if (std::holds_alternative<core::network::GatewayRead>(request)) {
            return core::HttpReply{200, bytes(R"({"auth":{"account_count":1,"accounts":[{"slot":1,"native_owner_codex_home":null,"access_token_expired":false}]}})"), {}, false};
        }
        return core::RuntimeError::denied;
    }
    core::Result<std::unique_ptr<core::RpcPort>, core::RuntimeError> rpc(const core::ProfileId&) override {
        ++rpc_calls;
        return core::RuntimeError::unresolved;
    }
    core::Result<bool, core::RuntimeError> socket_state(const core::ProfileId&) override {
        ++socket_calls;
        if (socket_error) return *socket_error;
        return socket_present;
    }
    core::Result<core::ProcessOutput, core::RuntimeError> fixed_operation(const core::FixedOperation& operation) override {
        ++fixed_calls;
        if (const auto* version = std::get_if<core::fixed::VersionRead>(&operation)) {
            if (version->kind == core::VersionReadKind::cli) return output(0, "codex-cli 1.2.3\n");
            return output(0, R"({"managedCodexVersion":"1.2.3"})");
        }
        if (std::holds_alternative<core::fixed::GatewayListenerRead>(operation))
            return output(0, "COMMAND PID USER FD TYPE NAME\nx 1 nv 8u IPv4 127.0.0.1:7999 (LISTEN)\n");
        if (std::holds_alternative<core::fixed::GatewayUnitRead>(operation))
            return output(0, "active\n");
        if (std::holds_alternative<core::fixed::GatewayJobRead>(operation))
            return output(0, "state = running\npath = /Users/nv/Library/LaunchAgents/com.ubiquity.ai.local.plist\nlast exit code = 0\narguments = {\n/usr/bin/x\n}\n");
        return output(0);
    }
};

inline std::string native_store(std::int64_t expires = ACCESS_NOW + 3'600'000,
        std::string_view account = "fabricated-account", std::string_view user = "fabricated-user") {
    const core::Json claims(core::JsonObject{
        {"exp", expires / 1000}, {"https://api.openai.com/auth", core::JsonObject{
            {"chatgpt_account_id", account}, {"chatgpt_user_id", user}}}
    });
    auto encoded = encode_base64(bytes(json_bytes(claims)));
    std::replace(encoded.begin(), encoded.end(), '+', '-');
    std::replace(encoded.begin(), encoded.end(), '/', '_');
    while (encoded.ends_with('=')) encoded.pop_back();
    return json_bytes(core::JsonObject{
        {"auth_mode", "chatgpt"}, {"tokens", core::JsonObject{
            {"access_token", "e30." + encoded + ".fabricated"}, {"account_id", account},
            {"refresh_token", "FABRICATED-NONFUNCTIONAL-REFRESH"}}}, {"last_refresh", "2027-01-15T07:00:00.000Z"}});
}

struct BoundLeaf {
    credentials::AccessEnvelope envelope;
    std::string source;
    std::vector<std::uint8_t> leaf;
};

inline BoundLeaf bound_leaf(std::int64_t expires = ACCESS_NOW + 3'600'000,
        credentials::AccessOwnerHost owner = credentials::AccessOwnerHost::vps) {
    auto source = native_store(expires);
    const auto auth = credentials::project_access(bytes(source), ACCESS_NOW);
    expect(auth.has_value(), "project synthetic owner");
    auto leaf = credentials::auth_bytes(*auth);
    credentials::AccessBinding binding{owner, credentials::SharedProfile::primary,
        credentials::sha256_hex(source), credentials::sha256_hex(leaf),
        credentials::account_hash("fabricated-account"), credentials::user_hash("fabricated-user"), {}};
    return {{std::move(binding), std::string(credentials::ACCESS_SHARING),
             credentials::AccessOperation::import_profile, auth}, std::move(source), std::move(leaf)};
}

inline void file_backend(const std::filesystem::path& home) {
    write_fixture(home / ".codex/config.toml", "cli_auth_credentials_store = \"file\"\n");
}

inline void store_native(const std::filesystem::path& home, std::string_view store = native_store()) {
    file_backend(home);
    const auto path = home / ".codex/auth.json";
    write_fixture(path, store);
    expect(::chmod(path.c_str(), 0600) == 0, "set synthetic store mode");
}

inline core::HelperEnvelope run(const std::filesystem::path& home, const core::HelperInvocation& invocation,
        core::RuntimePort& runtime, std::optional<std::vector<std::uint8_t>> stdin_bytes = {},
        core::ExecutionTarget target = core::ExecutionTarget::remote(core::HostId::vps)) {
    const auto scope = HelperScope::fixture(target, home, invocation, core::verb_needs(invocation.verb()));
    const auto request = core::HelperRequest::make(invocation, std::move(stdin_bytes));
    expect(request.has_value(), "make bounded fixture request");
    auto result = run_scope(scope, *request, runtime, AccessClock{});
    expect(result.has_value(), "dispatch fixture request");
    return std::move(*result);
}

inline std::vector<std::uint8_t> wire(const credentials::AccessEnvelope& envelope) {
    return bytes(core::serialize_json(credentials::to_json(envelope)));
}

inline core::HelperEnvelope import_leaf(const std::filesystem::path& home, const BoundLeaf& bound,
        AccessRuntime& runtime, std::optional<std::string> expected = {},
        core::ExecutionTarget target = core::ExecutionTarget::remote(core::HostId::vps)) {
    const auto invocation = core::HelperInvocation::make_import(id("primary"), std::move(expected),
                                                                bound.envelope.binding.account_id_hash);
    return run(home, *invocation, runtime, wire(bound.envelope), target);
}

inline BoundLeaf store_bound_adopt(const std::filesystem::path& home) {
    auto bound = bound_leaf();
    bound.envelope.op = credentials::AccessOperation::adopt;
    const auto path = home / ".codex/auth.json";
    write_fixture(path, std::string(bound.leaf.begin(), bound.leaf.end()));
    expect(::chmod(path.c_str(), 0600) == 0, "set synthetic leaf mode");
    expect(credentials::write_access_binding(home, id("primary"), bound.envelope.binding, false).has_value(),
           "write synthetic binding");
    return bound;
}

}  // namespace watchdog::helper::test

#include "watchdog/core/runtime.hpp"

#include "detail.hpp"

#include <algorithm>
#include <type_traits>
#include <utility>

namespace watchdog::core {
namespace {

std::string_view gateway_read_name(GatewayReadKind kind) noexcept {
    switch (kind) {
    case GatewayReadKind::models: return "Models";
    case GatewayReadKind::auth_status: return "AuthStatus";
    case GatewayReadKind::admin_identity: return "AdminIdentity";
    case GatewayReadKind::admin_capacity: return "AdminCapacity";
    case GatewayReadKind::upstream_health: return "UpstreamHealth";
    case GatewayReadKind::health: return "Health";
    }
    return {};
}

}  // namespace

std::string_view error_message(RuntimeError error) noexcept {
    switch (error) {
    case RuntimeError::unresolved: return "runtime implementation is unresolved";
    case RuntimeError::deadline: return "runtime deadline exceeded";
    case RuntimeError::denied: return "runtime operation denied";
    case RuntimeError::missing_api_key: return "OpenRouter API key is missing";
    case RuntimeError::invalid_request: return "runtime request is invalid";
    case RuntimeError::transport: return "runtime transport failed";
    case RuntimeError::protocol: return "runtime protocol failed";
    case RuntimeError::truncated: return "runtime output was truncated";
    case RuntimeError::io: return "runtime I/O failed";
    }
    return {};
}

SystemClock::SystemClock() : origin_(std::chrono::steady_clock::now()) {}

std::int64_t SystemClock::wall_ms() const {
    const auto since_epoch = std::chrono::system_clock::now().time_since_epoch();
    const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(since_epoch);
    return std::max(milliseconds, std::chrono::milliseconds::zero()).count();
}

std::uint64_t SystemClock::monotonic_ms() const {
    const auto elapsed = std::chrono::steady_clock::now() - origin_;
    const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(elapsed);
    return static_cast<std::uint64_t>(milliseconds.count());
}

HelperRun HelperRun::from_process(ProcessOutput process) {
    std::optional<HelperEnvelope> envelope;
    if (!process.timed_out && !process.stdout_truncated && !process.stdout_bytes.empty()) {
        const auto text = std::string_view(reinterpret_cast<const char*>(process.stdout_bytes.data()),
                                           process.stdout_bytes.size());
        if (const auto value = parse_json(text)) {
            auto decoded = helper_envelope_from_json(*value);
            if (decoded) {
                envelope = std::move(*decoded);
            }
        }
    }
    return HelperRun{std::move(process), std::move(envelope)};
}

std::string debug_string(const HelperRun& run) {
    std::string_view operation = "none";
    if (run.envelope && run.envelope->op) {
        operation = parse_verb(*run.envelope->op) ? std::string_view(*run.envelope->op) : "<unrecognized>";
    }
    return "HelperRun { process: " + debug_string(run.process)
        + ", envelope_present: " + (run.envelope ? "true" : "false")
        + ", envelope_op: " + std::string(operation) + " }";
}

network::UsageCandidate::UsageCandidate(ProfileId profile,
                                        std::shared_ptr<const credentials::AccessEnvelope> envelope)
    : profile_(std::move(profile)), envelope_(std::move(envelope)) {}

Result<network::UsageCandidate, RuntimeError> network::UsageCandidate::make(
    ProfileId profile, std::shared_ptr<const credentials::AccessEnvelope> envelope) {
    if (!envelope) {
        return RuntimeError::invalid_request;
    }
    return UsageCandidate{std::move(profile), std::move(envelope)};
}

std::size_t max_reply_body_bytes(const NetworkRequest& request) noexcept {
    const auto* gateway = std::get_if<network::GatewayRead>(&request);
    if (gateway && gateway->kind == GatewayReadKind::admin_capacity) {
        return MAX_ADMIN_CAPACITY_BODY_BYTES;
    }
    return MAX_NETWORK_BODY_BYTES;
}

std::string debug_string(const SystemOneRequest& request) {
    return "SystemOneRequest { host: " + std::string(as_str(request.facts.host))
        + ", reason_present: " + (request.facts.reason.empty() ? "false" : "true") + " }";
}

std::string debug_string(const NetworkRequest& request) {
    return std::visit([](const auto& value) -> std::string {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, network::Usage>) {
            return "Usage { profile: " + value.profile.value() + ", access_token: <redacted> }";
        } else if constexpr (std::is_same_v<T, network::UsageCandidate>) {
            return "UsageCandidate { profile: " + value.profile().value() + ", envelope: <redacted> }";
        } else if constexpr (std::is_same_v<T, network::LatestStableRelease>) {
            return "LatestStableRelease";
        } else if constexpr (std::is_same_v<T, network::SystemOne>) {
            return "SystemOne { typed_request: " + debug_string(value.typed_request) + " }";
        } else if constexpr (std::is_same_v<T, network::Notify>) {
            return std::string("Notify { issue_key_present: ")
                + (value.request.issue_key.empty() ? "false" : "true") + " }";
        } else {
            return "GatewayRead { kind: " + std::string(gateway_read_name(value.kind)) + " }";
        }
    }, request);
}

std::string debug_string(const HttpReply& reply) {
    return "HttpReply { status: " + std::to_string(reply.status)
        + ", body_bytes: " + std::to_string(reply.body.size())
        + ", header_count: " + std::to_string(reply.headers.size())
        + ", truncated: " + (reply.truncated ? "true" : "false") + " }";
}

Result<VerifiedSocketPath, RuntimeError> VerifiedSocketPath::make(std::filesystem::path path) {
    auto text = std::string_view(path.native());
    constexpr std::string_view linux_prefix = "/tmp/codex-daemon-";
    constexpr std::string_view mac_prefix = "/private/tmp/codex-daemon-";
    if (text.starts_with(linux_prefix)) {
        text.remove_prefix(linux_prefix.size());
    } else if (text.starts_with(mac_prefix)) {
        text.remove_prefix(mac_prefix.size());
    } else {
        return RuntimeError::invalid_request;
    }
    const auto slash = text.find('/');
    if (slash == std::string_view::npos || slash == 0) {
        return RuntimeError::invalid_request;
    }
    const auto pid = text.substr(0, slash);
    const auto socket = text.substr(slash + 1);
    if (!std::ranges::all_of(pid, [](char byte) { return byte >= '0' && byte <= '9'; })
        || socket.size() < 16 || !detail::is_lower_hex(socket)) {
        return RuntimeError::invalid_request;
    }
    return VerifiedSocketPath(std::move(path));
}

Result<bool, RuntimeError> RuntimePort::socket_state(const ProfileId&) {
    return RuntimeError::unresolved;
}

bool NativeIdentity::compatible_with(const ReleasePin& expected) const noexcept {
    return protocol_version == NATIVE_PROTOCOL_VERSION && release == expected;
}

}  // namespace watchdog::core

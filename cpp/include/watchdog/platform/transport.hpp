#pragma once

#include "watchdog/state/router.hpp"

namespace watchdog::platform {

// Trusted supervisor-side port. The worker selects only a NetworkRequest.
class TransportPort {
public:
    virtual ~TransportPort() = default;
    [[nodiscard]] virtual core::Result<core::HttpReply, core::RuntimeError>
    send(const core::NetworkRequest& request) const = 0;
    [[nodiscard]] virtual core::Result<core::HttpReply, core::RuntimeError> usage_with_account(
        std::string_view access_token, std::optional<std::string_view> account) const = 0;
    virtual void set_gateway_admin_token(std::optional<std::string> value) = 0;
};

inline constexpr std::string_view USAGE_URL = "https://chatgpt.com/backend-api/wham/usage";
inline constexpr std::string_view RELEASE_URL = "https://github.com/openai/codex/releases/latest";
inline constexpr std::string_view DEFAULT_NOTIFY_TOPIC = "https://ntfy.sh/codex-update";
inline constexpr std::string_view GATEWAY_BASE = "http://127.0.0.1:7999";

inline constexpr std::string_view GATEWAY_DECISION_URL = state::GATEWAY_DECISION_ENDPOINT;
[[nodiscard]] core::Json system_one_body(const core::RepairStateFacts& facts);

struct Endpoints {
    std::string usage;
    std::string release;
    std::string system_one;
    std::optional<std::string> notify;
    std::string gateway;
    std::optional<std::string> gateway_admin_token;

    [[nodiscard]] static Endpoints production();
#ifndef NDEBUG
    [[nodiscard]] static Endpoints fixture(std::string base);
#endif
};

class Transport final : public TransportPort {
public:
    explicit Transport(Endpoints endpoints, std::chrono::milliseconds deadline = core::NETWORK_DEADLINE);
    [[nodiscard]] static core::Result<Transport, core::RuntimeError> production();
    [[nodiscard]] core::Result<core::HttpReply, core::RuntimeError>
    send(const core::NetworkRequest& request) const override;
    [[nodiscard]] core::Result<core::HttpReply, core::RuntimeError> usage_with_account(
        std::string_view access_token, std::optional<std::string_view> account) const override;
    void set_gateway_admin_token(std::optional<std::string> value) override;

private:
    Endpoints endpoints_;
    std::chrono::milliseconds deadline_;
};

}  // namespace watchdog::platform

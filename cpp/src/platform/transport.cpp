#include "transport_internal.hpp"

#include <ada.h>
#include <algorithm>
#include <cstdlib>

namespace watchdog::platform {
namespace {
using namespace http_detail;
namespace net = core::network;

std::optional<std::string> environment(const char* name) {
    const char* value = std::getenv(name);
    if (!value || !core::valid_utf8(value)) return std::nullopt;
    return std::string(value);
}

std::optional<std::string> decode_payload(std::string_view encoded) {
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (encoded.size() % 4 == 1) return std::nullopt;
    std::string result;
    unsigned bits = 0;
    unsigned count = 0;
    for (char c : encoded) {
        const auto digit = alphabet.find(c);
        if (digit == std::string_view::npos) return std::nullopt;
        bits = (bits << 6U) | static_cast<unsigned>(digit);
        count += 6;
        if (count >= 8) {
            count -= 8;
            result.push_back(static_cast<char>((bits >> count) & 255U));
        }
    }
    if ((bits & ((1U << count) - 1U)) != 0) return std::nullopt;
    return result;
}

std::optional<std::string> usage_account_id(std::string_view token) {
    auto dot = token.find('.');
    if (dot == std::string_view::npos) return std::nullopt;
    token.remove_prefix(dot + 1);
    const auto payload = decode_payload(token.substr(0, token.find('.')));
    if (!payload) return std::nullopt;
    const auto claims = core::parse_json(*payload);
    auto* auth = claims ? claims->get("https://api.openai.com/auth") : nullptr;
    auto* member = auth ? auth->get("chatgpt_account_id") : nullptr;
    const auto* account = member ? member->as_string() : nullptr;
    if (!account || account->empty() || std::ranges::any_of(*account, [](unsigned char c) {
        return c < 32 || c == 127;
    })) return std::nullopt;
    return *account;
}

Result<Request> gateway_read(const Endpoints& endpoints, core::GatewayReadKind kind) {
    using K = core::GatewayReadKind;
    auto url = ada::parse(endpoints.gateway);
    if (!url || url->get_protocol() != "http:" || url->get_hostname() != "127.0.0.1") {
        return Error::invalid_request;
    }
    std::string_view path;
    switch (kind) {
    case K::models:
    case K::auth_status: path = "/v1/models"; break;
    case K::health: path = "/health"; break;
    case K::admin_identity: path = "/admin/providers/codex/overage-usage"; break;
    case K::admin_capacity: path = "/admin/providers/capacity"; break;
    case K::upstream_health: path = "/health/upstream"; break;
    }
    if (!url->set_pathname(path)) return Error::invalid_request;
    Request request{"GET", std::string(url->get_href()), {{"accept", "application/json"}}, {}};
    if (kind != K::models && kind != K::auth_status && kind != K::health) {
        if (!endpoints.gateway_admin_token || endpoints.gateway_admin_token->empty()) return Error::denied;
        request.headers.emplace_back("authorization", "Bearer " + *endpoints.gateway_admin_token);
    }
    return request;
}

}  // namespace

http_detail::Result<std::string> http_detail::gateway_api_token(
    const std::function<std::optional<std::string>(const char*)>& read) {
    auto key = read("UOS_AI_TOKEN");
    if (!key || key->empty()) return Error::missing_api_key;
    return std::move(*key);
}

core::Json system_one_body(const core::RepairStateFacts& facts) {
    return state::build_request(facts);
}

Endpoints Endpoints::production() {
    auto topic = environment("WATCHDOG_NOTIFY_TOPIC");
    if (topic && (topic->empty() || *topic == DEFAULT_NOTIFY_TOPIC)) topic.reset();
    return {std::string(USAGE_URL), std::string(RELEASE_URL), std::string(GATEWAY_DECISION_URL),
            std::move(topic), std::string(GATEWAY_BASE), std::nullopt};
}

#ifndef NDEBUG
Endpoints Endpoints::fixture(std::string base) {
    return {base + "/usage", base + "/release", base + "/systemone", base + "/notify",
            std::move(base), std::string("fixture-admin")};
}
#endif

Transport::Transport(Endpoints endpoints, std::chrono::milliseconds deadline)
    : endpoints_(std::move(endpoints)), deadline_(deadline) {}

core::Result<Transport, core::RuntimeError> Transport::production() {
    return Transport(Endpoints::production());
}

void Transport::set_gateway_admin_token(std::optional<std::string> value) {
    endpoints_.gateway_admin_token = std::move(value);
}

core::Result<core::HttpReply, core::RuntimeError> Transport::usage_with_account(
    std::string_view token, std::optional<std::string_view> account) const {
    if (token.empty()) return core::RuntimeError::invalid_request;
    http_detail::Request request{"GET", endpoints_.usage, {{"accept", "application/json"},
                                 {"authorization", "Bearer " + std::string(token)}}, {}};
    if (account) request.headers.emplace_back("chatgpt-account-id", *account);
    return http_detail::exchange(request, core::MAX_NETWORK_BODY_BYTES, deadline_);
}

core::Result<core::HttpReply, core::RuntimeError> Transport::send(const core::NetworkRequest& action) const {
    using namespace http_detail;
    if (const auto* usage = std::get_if<net::Usage>(&action)) {
        const auto account = usage_account_id(usage->access_token);
        return usage_with_account(usage->access_token, account);
    }
    if (std::holds_alternative<net::UsageCandidate>(action)) return Error::denied;
    Request request{"GET", endpoints_.release, {}, {}};
    if (const auto* decision = std::get_if<net::SystemOne>(&action)) {
        const auto key = gateway_api_token(environment);
        if (!key) return key.error();
        request = {"POST", endpoints_.system_one,
                   {{"authorization", "Bearer " + *key}, {"content-type", "application/json"}},
                   core::serialize_json(system_one_body(decision->typed_request.facts))};
    } else if (const auto* notify = std::get_if<net::Notify>(&action)) {
        if (!endpoints_.notify || endpoints_.notify->empty() || *endpoints_.notify == DEFAULT_NOTIFY_TOPIC) {
            return Error::denied;
        }
        const auto& item = notify->request;
        std::string tags;
        for (std::size_t n = 0; n < item.tags.size(); ++n) {
            if (n) tags += ',';
            tags += item.tags[n];
        }
        request = {"POST", *endpoints_.notify,
                   {{"title", item.title}, {"priority", std::string(core::as_str(item.priority))},
                    {"tags", std::move(tags)}}, item.message};
    } else if (const auto* gateway = std::get_if<net::GatewayRead>(&action)) {
        auto read = gateway_read(endpoints_, gateway->kind);
        if (!read) return read.error();
        request = std::move(*read);
    }
    return exchange(request, core::max_reply_body_bytes(action), deadline_);
}
}  // namespace watchdog::platform

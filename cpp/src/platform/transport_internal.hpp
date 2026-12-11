#pragma once

#include "watchdog/platform/transport.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <sys/socket.h>
#include <vector>

namespace watchdog::platform::http_detail {

using Error = core::RuntimeError;
template<class T> using Result = core::Result<T, Error>;
using Clock = std::chrono::steady_clock;
using Now = std::function<Clock::time_point()>;

struct Request {
    std::string method;
    std::string url;
    std::vector<std::pair<std::string, std::string>> headers;
    std::optional<std::string> body;
};

struct Address {
    sockaddr_storage storage{};
    socklen_t size{};
};

using Resolver = std::function<Result<std::vector<Address>>(
    const std::string&, std::uint16_t, Clock::time_point)>;

[[nodiscard]] Result<std::string> gateway_api_token(
    const std::function<std::optional<std::string>(const char*)>& read);
[[nodiscard]] Result<core::HttpReply> exchange(
    const Request& request, std::size_t body_limit, std::chrono::milliseconds timeout);
// A fixture clock accompanies a fixture resolver. Native DNS waits on steady_clock.
[[nodiscard]] Result<core::HttpReply> exchange_with_resolver(
    const Request& request, std::size_t body_limit, std::chrono::milliseconds timeout,
    const Resolver& resolver, Now now = Clock::now);

}  // namespace watchdog::platform::http_detail

#pragma once

#include "watchdog/platform/transport.hpp"

#include <functional>

namespace watchdog::platform::http_detail {

using Error = core::RuntimeError;
template<class T> using Result = core::Result<T, Error>;

struct Request {
    std::string method;
    std::string url;
    std::vector<std::pair<std::string, std::string>> headers;
    std::optional<std::string> body;
};

[[nodiscard]] Result<std::string> gateway_api_token(
    const std::function<std::optional<std::string>(const char*)>& read);
[[nodiscard]] Result<core::HttpReply> exchange(
    const Request& request, std::size_t body_limit, std::chrono::milliseconds timeout);

}  // namespace watchdog::platform::http_detail

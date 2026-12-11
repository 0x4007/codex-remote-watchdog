#pragma once

#include "transport_internal.hpp"
#include "watchdog/io/fd.hpp"

#include <memory>
#include <openssl/ssl.h>
#include <span>

namespace watchdog::platform::http_detail {
using Deadline = std::chrono::steady_clock::time_point;

// Each request owns one nonblocking connection. Every stage observes the same
// monotonic deadline, including name resolution, TCP, TLS and response reads.
class Stream {
public:
    [[nodiscard]] static Result<Stream> connect(std::string host, std::uint16_t port, bool tls, Deadline end,
                                                const Resolver& resolver = {});
    [[nodiscard]] Result<void> write_all(std::string_view bytes);
    [[nodiscard]] Result<std::size_t> read(std::span<char> buffer);

private:
    Stream(io::UniqueFd descriptor, Deadline end) : fd_(std::move(descriptor)), end_(end) {}
    [[nodiscard]] Result<void> enable_tls(const std::string& host);
    [[nodiscard]] Result<void> retry_tls(int ssl_error) const;

    io::UniqueFd fd_;
    Deadline end_;
    std::unique_ptr<SSL, decltype(&SSL_free)> ssl_{nullptr, SSL_free};
};
}  // namespace watchdog::platform::http_detail

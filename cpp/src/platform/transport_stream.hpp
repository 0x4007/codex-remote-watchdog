#pragma once

#include "transport_internal.hpp"
#include "watchdog/io/fd.hpp"

#include <memory>
#include <openssl/ssl.h>
#include <span>

namespace watchdog::platform::http_detail {
struct Deadline {
    Clock::time_point expires_at;
    Now now;

    [[nodiscard]] bool expired() const { return now() >= expires_at; }
};

// Each request owns one nonblocking connection. Every stage observes the same
// monotonic deadline, including name resolution, TCP, TLS and response reads.
class Stream {
public:
    [[nodiscard]] static Result<Stream> connect(std::string host, std::uint16_t port, bool tls, Deadline deadline,
                                                const Resolver& resolver = {});
    [[nodiscard]] Result<void> write_all(std::string_view bytes);
    [[nodiscard]] Result<std::size_t> read(std::span<char> buffer);

private:
    Stream(io::UniqueFd descriptor, Deadline deadline)
        : fd_(std::move(descriptor)), deadline_(std::move(deadline)) {}
    [[nodiscard]] Result<void> enable_tls(const std::string& host);
    [[nodiscard]] Result<void> retry_tls(int ssl_error) const;

    io::UniqueFd fd_;
    Deadline deadline_;
    std::unique_ptr<SSL, decltype(&SSL_free)> ssl_{nullptr, SSL_free};
};
}  // namespace watchdog::platform::http_detail

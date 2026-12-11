#include "transport_stream.hpp"

#include <arpa/inet.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <future>
#include <netdb.h>
#include <limits>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore>
#include <signal.h>
#include <sys/socket.h>
#include <thread>

#ifdef WATCHDOG_PLATFORM_ASIO
#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>
#endif

namespace watchdog::platform::http_detail {
namespace {

std::optional<Address> numeric_address(const std::string& name, std::uint16_t port) {
    Address result;
    sockaddr_in v4{};
    if (::inet_pton(AF_INET, name.c_str(), &v4.sin_addr) == 1) {
        v4.sin_family = AF_INET;
        v4.sin_port = htons(port);
        result.size = sizeof(v4);
        std::memcpy(&result.storage, &v4, sizeof(v4));
        return result;
    }
    sockaddr_in6 v6{};
    if (::inet_pton(AF_INET6, name.c_str(), &v6.sin6_addr) == 1) {
        v6.sin6_family = AF_INET6;
        v6.sin6_port = htons(port);
        result.size = sizeof(v6);
        std::memcpy(&result.storage, &v6, sizeof(v6));
        return result;
    }
    return std::nullopt;
}

std::vector<Address> resolve_system(const std::string& name, std::uint16_t port) {
    std::vector<Address> results;
    auto append = [&](const sockaddr* address, std::size_t len) {
        if (len > sizeof(sockaddr_storage)) return;
        Address value;
        value.size = static_cast<socklen_t>(len);
        std::memcpy(&value.storage, address, len);
        results.push_back(value);
    };
#ifdef WATCHDOG_PLATFORM_ASIO
    asio::io_context context;
    asio::ip::tcp::resolver resolver(context);
    asio::error_code error;
    const auto resolved = resolver.resolve(name, std::to_string(port),
                                          asio::ip::tcp::resolver::numeric_service, error);
    if (!error) {
        for (const auto& entry : resolved) {
            const auto endpoint = entry.endpoint();
            append(endpoint.data(), endpoint.size());
        }
    }
#else
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_NUMERICSERV;
    addrinfo* raw = nullptr;
    if (::getaddrinfo(name.c_str(), std::to_string(port).c_str(), &hints, &raw) == 0) {
        std::unique_ptr<addrinfo, decltype(&::freeaddrinfo)> guard(raw, ::freeaddrinfo);
        for (auto* entry = raw; entry; entry = entry->ai_next) append(entry->ai_addr, entry->ai_addrlen);
    }
#endif
    return results;
}

Result<std::vector<Address>> resolve(const std::string& name, std::uint16_t port, Clock::time_point end) {
    if (auto address = numeric_address(name, port)) return std::vector<Address>{*address};

    // A platform resolver can block inside NSS. Limit outstanding lookups even
    // when an NSS backend does not support cancellation. A timed-out lookup
    // retains only its hostname and never starts a connection.
    using Slots = std::counting_semaphore<8>;
    static const auto lookup_slots = std::make_shared<Slots>(8);
    if (!lookup_slots->try_acquire_until(end)) return Error::deadline;
    std::promise<std::vector<Address>> promise;
    auto future = promise.get_future();
    try {
        std::thread([name, port, slots = lookup_slots, done = std::move(promise)]() mutable {
            try {
                done.set_value(resolve_system(name, port));
            } catch (...) {
                done.set_exception(std::current_exception());
            }
            slots->release();
        }).detach();
    } catch (const std::system_error&) {
        lookup_slots->release();
        return Error::transport;
    }
    if (future.wait_until(end) != std::future_status::ready) return Error::deadline;
    try {
        auto result = future.get();
        if (!result.empty()) return result;
    } catch (const std::exception&) {}
    return Error::transport;
}

Result<void> ready(int fd, short events, const Deadline& deadline) {
    for (;;) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
            deadline.expires_at - deadline.now()).count();
        if (remaining <= 0) return Error::deadline;
        const auto timeout = static_cast<int>(std::min<std::chrono::milliseconds::rep>(
            remaining, std::numeric_limits<int>::max()));
        pollfd event{fd, events, 0};
        const auto count = ::poll(&event, 1, timeout);
        if (count > 0) return {};
        if (count == 0) return Error::deadline;
        if (errno != EINTR) return Error::transport;
    }
}

struct Attempt {
    io::UniqueFd fd;
    bool pending = false;
};

Result<Attempt> begin_connect(const Address& address) {
#ifdef SOCK_CLOEXEC
    constexpr int flags = SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK;
#else
    constexpr int flags = SOCK_STREAM;
#endif
    io::UniqueFd fd(::socket(address.storage.ss_family, flags, IPPROTO_TCP));
    if (!fd) return Error::transport;
#ifndef SOCK_CLOEXEC
    if (::fcntl(fd.get(), F_SETFD, FD_CLOEXEC) == -1 || ::fcntl(fd.get(), F_SETFL, O_NONBLOCK) == -1) {
        return Error::transport;
    }
#endif
    for (;;) {
        const auto rc = ::connect(fd.get(), reinterpret_cast<const sockaddr*>(&address.storage), address.size);
        if (rc == 0) return Attempt{std::move(fd), false};
        if (errno == EINTR) continue;
        if (errno == EINPROGRESS || errno == EWOULDBLOCK || errno == EALREADY) {
            return Attempt{std::move(fd), true};
        }
        return Error::transport;
    }
}

// The Rust reqwest client starts an alternate address after a short delay while
// the first attempt is still pending. A single address must never consume the
// whole request deadline when a later resolver result could connect.
constexpr auto kFallbackDelay = std::chrono::milliseconds(250);

Result<io::UniqueFd> connect_any(const std::vector<Address>& addresses, const Deadline& deadline) {
    std::vector<io::UniqueFd> pending;
    pending.reserve(addresses.size());
    std::size_t next = 0;
    auto next_start = deadline.now();
    while (next < addresses.size() || !pending.empty()) {
        const auto now = deadline.now();
        if (now >= deadline.expires_at) return Error::deadline;
        if (next < addresses.size() && (pending.empty() || now >= next_start)) {
            auto attempt = begin_connect(addresses[next++]);
            if (!attempt) {
                next_start = deadline.now();
                continue;
            }
            if (!attempt->pending) return std::move(attempt->fd);
            pending.push_back(std::move(attempt->fd));
            next_start = deadline.now() + kFallbackDelay;
            continue;
        }
        auto wait_until = deadline.expires_at;
        if (next < addresses.size() && next_start < wait_until) wait_until = next_start;
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
            wait_until - deadline.now()).count();
        if (remaining <= 0) continue;
        std::vector<pollfd> events;
        events.reserve(pending.size());
        for (const auto& fd : pending) events.push_back(pollfd{fd.get(), POLLOUT, 0});
        const auto timeout = static_cast<int>(std::min<std::chrono::milliseconds::rep>(
            remaining, std::numeric_limits<int>::max()));
        const auto ready_count = ::poll(events.data(), static_cast<nfds_t>(events.size()), timeout);
        if (ready_count < 0) {
            if (errno == EINTR) continue;
            return Error::transport;
        }
        if (ready_count == 0) continue;
        for (std::size_t index = 0; index < events.size();) {
            if ((events[index].revents & (POLLOUT | POLLERR | POLLHUP)) == 0) {
                ++index;
                continue;
            }
            int error = 0;
            socklen_t len = sizeof(error);
            if (::getsockopt(pending[index].get(), SOL_SOCKET, SO_ERROR, &error, &len) == 0 && error == 0) {
                return std::move(pending[index]);
            }
            pending.erase(pending.begin() + static_cast<std::ptrdiff_t>(index));
            events.erase(events.begin() + static_cast<std::ptrdiff_t>(index));
        }
    }
    return Error::transport;
}

// OpenSSL's socket BIO may write during connect, read or write. Suppress only
// SIGPIPE generated on this thread, retaining the caller's mask and pending signal.
class BlockSigpipe {
public:
    BlockSigpipe() {
        sigemptyset(&mask_);
        sigaddset(&mask_, SIGPIPE);
        active_ = ::pthread_sigmask(SIG_BLOCK, &mask_, &previous_) == 0;
        pending_before_ = pending();
    }
    ~BlockSigpipe() {
        if (!active_) return;
        if (!pending_before_ && pending()) {
            int consumed = 0;
            (void)::sigwait(&mask_, &consumed);
        }
        (void)::pthread_sigmask(SIG_SETMASK, &previous_, nullptr);
    }
    bool active() const { return active_; }
private:
    static bool pending() {
        sigset_t pending_set;
        return ::sigpending(&pending_set) == 0 && sigismember(&pending_set, SIGPIPE) == 1;
    }
    sigset_t mask_{}, previous_{};
    bool pending_before_ = false, active_ = false;
};
}  // namespace

Result<Stream> Stream::connect(std::string host, std::uint16_t port, bool tls, Deadline deadline,
                               const Resolver& resolver) {
    auto addresses = resolver ? resolver(host, port, deadline.expires_at)
                              : resolve(host, port, deadline.expires_at);
    if (!addresses) return addresses.error();
    auto fd = connect_any(*addresses, deadline);
    if (!fd) return fd.error();
    Stream stream(std::move(*fd), std::move(deadline));
    if (tls) {
        const auto verified = stream.enable_tls(host);
        if (!verified) return verified.error();
    }
    return stream;
}

Result<void> Stream::retry_tls(int ssl_error) const {
    if (ssl_error == SSL_ERROR_WANT_READ) return ready(fd_.get(), POLLIN, deadline_);
    if (ssl_error == SSL_ERROR_WANT_WRITE) return ready(fd_.get(), POLLOUT, deadline_);
    return Error::transport;
}

Result<void> Stream::enable_tls(const std::string& host) {
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    if (!ctx || SSL_CTX_set_default_verify_paths(ctx.get()) != 1 ||
        SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION) != 1) return Error::transport;
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
    ssl_.reset(SSL_new(ctx.get()));
    if (!ssl_ || SSL_set_fd(ssl_.get(), fd_.get()) != 1) return Error::transport;
    if (numeric_address(host, 0)) {
        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl_.get()), host.c_str()) != 1) return Error::transport;
    } else {
        auto* param = SSL_get0_param(ssl_.get());
        X509_VERIFY_PARAM_set_hostflags(param,
            X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
        if (X509_VERIFY_PARAM_set1_host(param, host.c_str(), 0) != 1 ||
            SSL_set_tlsext_host_name(ssl_.get(), host.c_str()) != 1) return Error::transport;
    }
    const BlockSigpipe guard;
    if (!guard.active()) return Error::transport;
    while (!deadline_.expired()) {
        ERR_clear_error();
        const auto rc = SSL_connect(ssl_.get());
        if (rc == 1) return {};
        const auto retry = retry_tls(SSL_get_error(ssl_.get(), rc));
        if (!retry) return retry.error();
    }
    return Error::deadline;
}

Result<void> Stream::write_all(std::string_view bytes) {
    const BlockSigpipe guard;
    if (!guard.active()) return Error::transport;
    while (!bytes.empty()) {
        if (deadline_.expired()) return Error::deadline;
        if (ssl_) {
            std::size_t written = 0;
            ERR_clear_error();
            const auto rc = SSL_write_ex(ssl_.get(), bytes.data(), bytes.size(), &written);
            if (rc == 1 && written > 0) bytes.remove_prefix(written);
            else {
                const auto retry = retry_tls(SSL_get_error(ssl_.get(), rc));
                if (!retry) return retry.error();
            }
        } else {
#if defined(__APPLE__)
            constexpr int send_flags = 0;  // BlockSigpipe holds SIGPIPE for this thread.
#else
            constexpr int send_flags = MSG_NOSIGNAL;
#endif
            const auto n = ::send(fd_.get(), bytes.data(), bytes.size(), send_flags);
            if (n > 0) bytes.remove_prefix(static_cast<std::size_t>(n));
            else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                const auto retry = ready(fd_.get(), POLLOUT, deadline_);
                if (!retry) return retry.error();
            } else if (n == 0 || errno != EINTR) return Error::transport;
        }
    }
    return {};
}

Result<std::size_t> Stream::read(std::span<char> buffer) {
    const BlockSigpipe guard;
    if (!guard.active()) return Error::transport;
    while (!deadline_.expired()) {
        if (ssl_) {
            std::size_t received = 0;
            ERR_clear_error();
            const auto rc = SSL_read_ex(ssl_.get(), buffer.data(), buffer.size(), &received);
            if (rc == 1) return received;
            const auto ssl_error = SSL_get_error(ssl_.get(), rc);
            if (ssl_error == SSL_ERROR_ZERO_RETURN) return std::size_t{0};
            const auto retry = retry_tls(ssl_error);
            if (!retry) return retry.error();
        } else {
            const auto n = ::recv(fd_.get(), buffer.data(), buffer.size(), 0);
            if (n >= 0) return static_cast<std::size_t>(n);
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                const auto retry = ready(fd_.get(), POLLIN, deadline_);
                if (!retry) return retry.error();
            } else if (errno != EINTR) return Error::transport;
        }
    }
    return Error::deadline;
}
}  // namespace watchdog::platform::http_detail

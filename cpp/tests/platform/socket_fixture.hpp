#pragma once

#include "fixtures.hpp"
#include "watchdog/io/fd.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <netinet/in.h>
#include <thread>

namespace watchdog::platform::tests {

[[nodiscard]] io::UniqueFd unix_listener(const fs::path& path);

// Private synthetic daemon directory. Cleanup is limited to the inode it created.
class DaemonSocketFixture {
public:
    explicit DaemonSocketFixture(std::atomic<std::uint32_t>& next_marker);
    ~DaemonSocketFixture();
    DaemonSocketFixture(const DaemonSocketFixture&) = delete;
    DaemonSocketFixture& operator=(const DaemonSocketFixture&) = delete;

    fs::path directory;
    fs::path socket;

private:
    dev_t device_{};
    ino_t inode_{};
};

class RpcFixture {
public:
    using Handler = std::function<core::Json(const core::Json&)>;
    using Notifications = std::function<std::vector<core::Json>(const core::Json&)>;
    RpcFixture(const fs::path& path, Handler result_for_request, Notifications notifications = {});
    ~RpcFixture();
    void finish();
    [[nodiscard]] std::size_t accepts() const { return accepts_.load(); }

private:
    void serve(const Handler& handler, const Notifications& notifications);
    io::UniqueFd listener_;
    std::atomic_bool stopping_{false};
    std::atomic_size_t accepts_{0};
    std::future<void> server_;
};

// The fixture is the only local HTTP peer. Its ephemeral port is never taken
// from process configuration. An empty response closes the accepted connection.
class HttpFixture {
public:
    using Handler = std::function<std::string(std::string_view)>;
    explicit HttpFixture(Handler response);
    ~HttpFixture();
    [[nodiscard]] std::string base() const;
    [[nodiscard]] std::uint16_t port() const { return port_; }
    void finish();
    [[nodiscard]] std::size_t requests() const { return requests_.load(); }
    [[nodiscard]] std::size_t accepts() const { return accepts_.load(); }
private:
    void serve(const Handler& response);
    io::UniqueFd listener_;
    std::uint16_t port_ = 0;
    std::atomic_bool stopping_{false};
    std::atomic_size_t requests_{0};
    std::atomic_size_t accepts_{0};
    std::future<void> server_;
};

[[nodiscard]] std::string http_response(unsigned status, std::string_view body, bool chunked = false);

}  // namespace watchdog::platform::tests

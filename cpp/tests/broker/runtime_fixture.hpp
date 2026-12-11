#pragma once

#include "../platform/fixtures.hpp"
#include "watchdog/platform/broker.hpp"

#include <future>

namespace watchdog::platform::tests {

// These fixtures exercise fixed effects or Unix sockets. Any HTTP call is a
// test failure, including one attempted on an otherwise valid grant.
class NoNetwork final : public TransportPort {
public:
    core::Result<core::HttpReply, core::RuntimeError> send(const core::NetworkRequest&) const override {
        throw std::logic_error("unexpected HTTP request from local-effect fixture");
    }
    core::Result<core::HttpReply, core::RuntimeError> usage_with_account(
        std::string_view, std::optional<std::string_view>) const override {
        throw std::logic_error("unexpected usage request from local-effect fixture");
    }
    void set_gateway_admin_token(std::optional<std::string>) override {}
};

inline WorkerGrant local_grant(const fs::path& home, const core::HelperInvocation& invocation,
                               std::vector<fs::path> writable = {}) {
    return grant_for_fixture(home, fixture_target(), PlatformRole::helper, invocation, {home}, std::move(writable));
}

template<class Fn>
void local_broker(const WorkerGrant& grant, Fn check) {
    auto pair = FdChannel::broker_pair();
    REQUIRE(pair);
    auto serving = std::async(std::launch::async, [&] {
        auto supervisor = Supervisor::fixture(grant, fixture_release(grant.home().parent_path() / "release"),
                                              std::make_unique<NoNetwork>());
        return supervisor.serve(std::move(pair->first));
    });
    {
        BrokerRuntime runtime(std::move(pair->second));
        REQUIRE(runtime.bootstrap("fixture"));
        check(runtime);
    }
    REQUIRE(serving.get());
}

template<class T>
void require_error(const core::Result<T, core::RuntimeError>& result, core::RuntimeError expected) {
    REQUIRE_FALSE(result);
    CHECK(result.error() == expected);
}

}  // namespace watchdog::platform::tests

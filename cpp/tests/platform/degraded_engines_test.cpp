#include "engine_fixture.hpp"
#include "platform_fixture.hpp"
#include "../../src/broker/dispatch_detail.hpp"

#include <algorithm>
#include <chrono>
#include <future>
#include <map>
#include <stdexcept>
#include <type_traits>

namespace watchdog::platform::tests {
namespace {

using namespace std::chrono_literals;

struct Recorded {
    std::vector<core::Verb> helpers;
    std::vector<EndpointKind> endpoints;
    std::vector<FixedOperationKind> fixed;
    std::size_t rpc_requests = 0;

    wire::Response answer(const wire::Request& request) {
        return std::visit([&](const auto& operation) -> wire::Response {
            using Op = std::remove_cvref_t<decltype(operation)>;
            if constexpr (std::is_same_v<Op, wire::RunHelper>) {
                const auto invocation = core::HelperInvocation::parse(operation.args);
                if (!invocation) {
                    throw std::runtime_error("engine sent an invalid fixture helper invocation");
                }
                helpers.push_back(invocation->verb());
            } else if constexpr (std::is_same_v<Op, wire::SocketState>) {
                return wire::SocketStateReply{false};
            } else if constexpr (std::is_same_v<Op, wire::Rpc>) {
                ++rpc_requests;
            } else if constexpr (std::is_same_v<Op, wire::NetworkUsage> ||
                                 std::is_same_v<Op, wire::NetworkUsageCandidate>) {
                endpoints.push_back(EndpointKind::usage);
            } else if constexpr (std::is_same_v<Op, wire::NetworkRelease>) {
                endpoints.push_back(EndpointKind::latest_stable_release);
            } else if constexpr (std::is_same_v<Op, wire::NetworkSystemOne>) {
                endpoints.push_back(EndpointKind::gateway_decision);
            } else if constexpr (std::is_same_v<Op, wire::NetworkNotify>) {
                endpoints.push_back(EndpointKind::notify);
            } else if constexpr (std::is_same_v<Op, wire::NetworkGatewayRead>) {
                endpoints.push_back(EndpointKind::gateway_read);
            } else {
                const auto decoded = dispatch_detail::parse_fixed(request);
                if (!decoded) {
                    throw std::runtime_error("engine sent an invalid fixture fixed operation");
                }
                fixed.push_back(fixed_operation_kind(*decoded));
            }
            return wire::Error{"denied"};
        }, request);
    }
};

Recorded record_effects(FdChannel channel) {
    Recorded recorded;
    std::uint64_t expected_id = 1;
    for (;;) {
        const auto incoming = channel.recv_encoded();
        if (!incoming) {
            if (incoming.error().is_closed()) {
                return recorded;
            }
            throw std::runtime_error("engine fixture channel could not receive a request");
        }
        const auto request = wire::decode_envelope(incoming->value);
        if (incoming->descriptor || !request || request->id != expected_id++) {
            throw std::runtime_error("engine fixture sent an invalid request frame");
        }
        const auto reply = wire::encode(wire::Reply{request->id, recorded.answer(request->request)},
                                         channel.send_limit());
        if (!reply || !channel.send_encoded(*reply)) {
            throw std::runtime_error("engine fixture channel could not send its reply");
        }
    }
}

std::pair<core::Json, Recorded> run_engine(const fs::path& worker, const fs::path& home,
                                         std::string_view mode) {
    auto channels = FdChannel::broker_pair();
    REQUIRE(channels.has_value());
    REQUIRE(channels->first.set_deadline(5s));
    auto recording = std::async(std::launch::async, record_effects, std::move(channels->first));
    const core::ProcessSpec spec{
        worker, {std::string(mode)}, 10s, std::nullopt, 32 * 1024,
        std::map<std::string, std::string>{{"HOME", home.string()}, {"LANG", "C"}},
    };
    const auto result = io::run_bounded_with_fd(spec, std::move(channels->second).into_owned_fd(),
                                                WORKER_CHANNEL_FD);
    auto effects = recording.get();
    REQUIRE(result.has_value());
    REQUIRE(result->code == 0);
    REQUIRE_FALSE(result->timed_out);
    REQUIRE_FALSE(result->stdout_truncated);
    const std::string text(result->stdout_bytes.begin(), result->stdout_bytes.end());
    return {parse_fixture_json(text), std::move(effects)};
}

TEST_CASE("real_engines_return_documented_degraded_evidence_without_mutations") {
    const auto worker = engine_worker("degraded_engines_peer");
    const TempDir fixture("wd-real-engine");
    const auto home = fixture.path / "helper-home";
    fs::create_directories(home);
    const auto invocation = verb(core::Verb::cycle);
    const auto needs = core::verb_needs(core::Verb::cycle);
    const auto pin = core::ReleasePin::make(std::string(40, 'a'), std::string(64, 'b'),
                                            core::NativeTarget::linux_arm64);
    REQUIRE(pin.has_value());
    const auto context = PlatformTestAccess::context(
        core::ExecutionTarget::local_pi(), home, {*pin, core::NATIVE_PROTOCOL_VERSION},
        PlatformTestAccess::capabilities(needs), invocation);
    REQUIRE(context.has_value());
    CHECK(context->home() == home);
    CHECK(context->invocation() == invocation);
    CHECK(context->identity().compatible_with(*pin));
    CHECK(context->capabilities().allows(core::VerbNeed::service_read));
    CHECK(context->capabilities().missing(needs).empty());
    CHECK_FALSE(context->capabilities().assert_operation(core::fixed::MacGatewayDefinitionReload{}));

    const auto [helper, helper_effects] = run_engine(worker, home, "helper");
    CHECK(field(helper, "op") == "cycle");
    CHECK(field(helper, "ok") == false);
    CHECK(helper_effects.rpc_requests == 0);

    const auto [controller, controller_effects] = run_engine(worker, fixture.path / "controller-home", "controller");
    CHECK(field(controller, "overallStatus") == "degraded");
    CHECK(field(controller, "sharesApplied") == 0);
    CHECK(field(controller, "repairsAttempted") == 0);
    CHECK(field(controller, "notificationsSent") == 0);
    CHECK_FALSE(std::ranges::any_of(controller_effects.helpers, [](core::Verb operation) {
        return operation == core::Verb::export_profile || operation == core::Verb::import_profile ||
               operation == core::Verb::adopt || operation == core::Verb::gateway_pool_repair;
    }));
    CHECK_FALSE(std::ranges::any_of(controller_effects.fixed, [](FixedOperationKind operation) {
        return operation == FixedOperationKind::native_owner_daemon_start ||
               operation == FixedOperationKind::native_owner_daemon_stop ||
               operation == FixedOperationKind::publish_bound_socket || operation == FixedOperationKind::codex_update ||
               operation == FixedOperationKind::daemon_launcher ||
               operation == FixedOperationKind::mac_gateway_definition_reload ||
               operation == FixedOperationKind::external_only_gateway_pool_repair;
    }));
    CHECK(std::ranges::find(controller_effects.endpoints, EndpointKind::notify) == controller_effects.endpoints.end());
    CHECK(std::ranges::find(controller_effects.endpoints, EndpointKind::gateway_decision) ==
          controller_effects.endpoints.end());
}

}  // namespace
}  // namespace watchdog::platform::tests

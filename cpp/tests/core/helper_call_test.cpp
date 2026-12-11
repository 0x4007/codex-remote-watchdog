#include <doctest.h>

#include "watchdog/core/core.hpp"

namespace {
using namespace watchdog::core;

TEST_CASE("helper call envelope retains the broker field order and optional stdin") {
    const auto invocation = HelperInvocation::make(Verb::probe);
    REQUIRE(invocation);
    const auto request = HelperRequest::make(*invocation, std::vector<std::uint8_t>{0, 126, 255});
    REQUIRE(request);
    const HelperCall call{42, ExecutionTarget::remote(HostId::mac), *request, 45'000};
    const std::string expected =
        R"({"id":42,"op":"run-helper","target":"mac","args":["probe"],"stdin":[0,126,255],"deadline_ms":45000})";
    CHECK(serialize_json(to_json(call)) == expected);
    const auto frame = parse_json(expected);
    REQUIRE(frame);
    auto read = helper_call_from_json(*frame);
    REQUIRE(read);
    CHECK(serialize_json(to_json(*read)) == expected);

    for (const auto& fields : {std::string{}, std::string{R"("stdin":null,)"}}) {
        const auto pi = parse_json(R"({"target":"pi","args":["inspect"],)" + fields
                                   + R"("deadline_ms":10,"op":"run-helper","id":0})");
        REQUIRE(pi);
        const auto local = helper_call_from_json(*pi);
        REQUIRE(local);
        CHECK(local->target == ExecutionTarget::local_pi());
        CHECK_FALSE(local->request.stdin_bytes().has_value());
    }
}

TEST_CASE("helper call decoding requires canonical argv, bounded bytes and the closed shape") {
    const auto parsed = parse_json(
        R"({"id":1,"op":"run-helper","args":["inspect"],"target":"vps","deadline_ms":1000})");
    REQUIRE(parsed);
    REQUIRE(parsed->as_object());
    for (const auto& [field, replacement] : JsonObject{
             {"id", -1}, {"deadline_ms", 0.5}, {"target", "remote"}, {"op", "unknown"},
             {"unexpected", nullptr}, {"args", JsonArray{"logs"}}, {"args", JsonArray{"validate", "primary", "extra"}},
             {"stdin", JsonArray{256}}, {"stdin", JsonArray{-1}}, {"stdin", JsonArray{"0"}},
             {"stdin", JsonArray(MAX_HELPER_STDIN_BYTES + 1, Json{0})}}) {
        auto bad = *parsed;
        set(*bad.as_object(), field, replacement);
        CHECK_FALSE(helper_call_from_json(bad));
    }
    auto empty = *parsed;
    set(*empty.as_object(), "stdin", JsonArray{});
    const auto call = helper_call_from_json(empty);
    REQUIRE(call);
    REQUIRE(call->request.stdin_bytes());
    CHECK(call->request.stdin_bytes()->empty());
}

TEST_CASE("gateway service helper calls accept only the fixed verb") {
    for (const auto verb : {Verb::gateway_ensure, Verb::gateway_restart}) {
        const auto invocation = HelperInvocation::make(verb);
        REQUIRE(invocation);
        const auto request = HelperRequest::make(*invocation);
        REQUIRE(request);
        const HelperCall call{1, ExecutionTarget::remote(HostId::vps), *request, 45'000};
        auto frame = to_json(call);
        const auto decoded = helper_call_from_json(frame);
        REQUIRE(decoded);
        CHECK(decoded->request.invocation() == *invocation);

        auto with_input = frame;
        set(*with_input.as_object(), "stdin", JsonArray{65});
        CHECK_FALSE(helper_call_from_json(with_input));
        for (const auto extra : {"different.service", "--force", "https://fixture.invalid"}) {
            set(*frame.as_object(), "args", JsonArray{as_str(verb), extra});
            CHECK_FALSE(helper_call_from_json(frame));
        }
    }
}
}  // namespace

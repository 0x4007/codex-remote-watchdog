#include "watchdog/platform/wire.hpp"

#include <doctest.h>

#include <algorithm>
#include <chrono>
#include <limits>
#include <future>

namespace watchdog::platform {
namespace {

TEST_CASE("fixed gateway service messages are exact and parameterless") {
    for (const std::string op : {"fixed-gateway-unit-read", "fixed-gateway-job-read",
                                 "fixed-gateway-ensure-start", "fixed-gateway-restart"}) {
        CAPTURE(op);
        const auto expected = "{\"id\":1,\"op\":\"" + op + "\"}";
        const auto decoded = wire::decode_envelope(expected);
        REQUIRE(decoded);
        const auto encoded = wire::encode(*decoded);
        REQUIRE(encoded);
        CHECK(*encoded == expected);
        for (const auto field : {"unit", "target", "command", "args", "url"}) {
            auto extended = core::parse_json(expected).value();
            core::set(*extended.as_object(), field, "fixture");
            CHECK_FALSE(wire::decode_envelope(core::serialize_json(extended)));
        }
    }
}

TEST_CASE("socket_state_wire_is_exact") {
    const auto request = wire::decode_envelope(
        R"({"id":1,"op":"socket-state","profile":"primary"})");
    REQUIRE(request);
    CHECK(std::get<wire::SocketState>(request->request).profile == "primary");
    CHECK_FALSE(wire::decode_envelope(
        R"({"id":1,"op":"socket-state","profile":"primary","path":"/tmp/x"})"));
    CHECK_FALSE(wire::decode_reply(
        R"({"id":1,"status":"socket-state","present":true,"socket":1})"));
    const auto reply = wire::decode_reply(R"({"id":1,"status":"socket-state","present":false})");
    REQUIRE(reply);
    CHECK_FALSE(std::get<wire::SocketStateReply>(reply->response).present);
}

wire::Reply maximum_http_reply(std::size_t header_padding) {
    core::HttpReply reply{std::numeric_limits<std::uint16_t>::max(),
        std::vector<std::uint8_t>(core::MAX_ADMIN_CAPACITY_BODY_BYTES, 255),
        {{core::SafeHeader::content_type, "application/json"}}, false};
    if (header_padding != 0) {
        reply.headers.emplace(core::SafeHeader::location, std::string(header_padding, 'h'));
    }
    return {std::numeric_limits<std::uint64_t>::max(), wire::Http::from_reply(std::move(reply))};
}

TEST_CASE("maximum_capacity_http_serialization_fits_and_roundtrips_without_raising_frame_limit") {
    auto encoded = wire::encode(maximum_http_reply(0));
    REQUIRE(encoded);
    CHECK(encoded->size() == 8'388'751);
    CHECK(encoded->size() < MAX_SUPERVISOR_REPLY_FRAME_BYTES);
    auto pair = FdChannel::broker_pair();
    REQUIRE(pair);
    REQUIRE(pair->first.set_deadline(std::chrono::seconds(10)));
    REQUIRE(pair->second.set_deadline(std::chrono::seconds(10)));
    auto reader = std::async(std::launch::async, [&]() -> core::Result<wire::Reply, IpcError> {
        const auto frame = pair->second.recv_encoded();
        if (!frame) {
            return frame.error();
        }
        return wire::decode_reply(frame->value);
    });
    CHECK(pair->first.send_encoded(*encoded));
    auto decoded = reader.get();
    REQUIRE(decoded);
    CHECK(decoded->id == std::numeric_limits<std::uint64_t>::max());
    auto reply = std::move(std::get<wire::Http>(decoded->response)).into_reply(
        core::MAX_ADMIN_CAPACITY_BODY_BYTES);
    REQUIRE(reply);
    CHECK(reply->body.size() == core::MAX_ADMIN_CAPACITY_BODY_BYTES);
    CHECK(std::ranges::all_of(reply->body, [](auto byte) { return byte == 255; }));
    CHECK_FALSE(reply->truncated);
}

TEST_CASE("capacity_headers_cannot_exceed_the_existing_encoded_frame_guard") {
    const auto reply = maximum_http_reply(64 * 1024);
    auto encoded = wire::encode(reply, MAX_SUPERVISOR_REPLY_FRAME_BYTES + 64 * 1024);
    REQUIRE(encoded);
    CHECK(encoded->size() > MAX_SUPERVISOR_REPLY_FRAME_BYTES);
    auto pair = FdChannel::broker_pair();
    REQUIRE(pair);
    const auto result = pair->first.send_encoded(*encoded);
    REQUIRE_FALSE(result);
    CHECK(result.error().kind == IpcErrorKind::frame_too_large);
    const auto bounded = wire::encode(reply);
    REQUIRE_FALSE(bounded);
    CHECK(bounded.error().kind == IpcErrorKind::frame_too_large);
}

TEST_CASE("typed_request_and_reply_count_escaped_fields_against_the_exact_frame_limit") {
    const auto text = std::string(255, 'x') + "\xe2\x98\x83\"\\\n\x01";
    const auto request = wire::Envelope{17, wire::RunHelper{core::ExecutionTarget::local_pi(),
        {text, "inspect"}, std::vector<std::uint8_t>{0, 9, 127, 255}, 2'000}};
    const auto expected_request = core::serialize_json(core::JsonObject{
        {"id", 17}, {"op", "run-helper"}, {"target", "pi"},
        {"args", core::JsonArray{text, "inspect"}},
        {"stdin", core::JsonArray{0, 9, 127, 255}}, {"deadline_ms", 2'000},
    });
    const auto encoded_request = wire::encode(request, expected_request.size());
    REQUIRE(encoded_request);
    CHECK(*encoded_request == expected_request);
    const auto refused_request = wire::encode(request, expected_request.size() - 1);
    REQUIRE_FALSE(refused_request);
    CHECK(refused_request.error().kind == IpcErrorKind::frame_too_large);

    const auto reply = wire::Reply{17, wire::Http{200, {}, false, {{"location", text}}}};
    const auto expected_reply = core::serialize_json(core::JsonObject{
        {"id", 17}, {"status", "http"},
        {"reply", core::JsonObject{{"status", 200}, {"body", core::JsonArray{}}, {"truncated", false}}},
        {"headers", core::JsonArray{core::Json(core::JsonArray{"location", text})}},
    });
    const auto encoded_reply = wire::encode(reply, expected_reply.size());
    REQUIRE(encoded_reply);
    CHECK(*encoded_reply == expected_reply);
    const auto refused_reply = wire::encode(reply, expected_reply.size() - 1);
    REQUIRE_FALSE(refused_reply);
    CHECK(refused_reply.error().kind == IpcErrorKind::frame_too_large);

    const wire::Reply oversized{18, wire::Error{std::string(MAX_SUPERVISOR_REPLY_FRAME_BYTES + 1, 'x')}};
    const auto refused_status = wire::encode(oversized);
    REQUIRE_FALSE(refused_status);
    CHECK(refused_status.error().kind == IpcErrorKind::frame_too_large);
}

TEST_CASE("access_candidate_budget_applies_after_last_value_wins_normalization") {
    const wire::Envelope envelope{19, wire::NetworkUsageCandidate{"primary", core::JsonObject{
        {"ownerHost", "pi"}, {"ownerProfile", "primary"}, {"sourceSha256", "fixture-source"},
        {"leafSha256", "fixture-leaf"}, {"accountIdHash", "fixture-account"}, {"userIdHash", "fixture-user"},
        {"sharing", "access-only-v1"}, {"op", "import"},
        {"extra", std::string(MAX_FRAME_BYTES + 1, 'x')},
        {"extra", core::JsonObject{{"z", 1}, {"a", -0.0}, {"z", 2}}},
    }}};
    const auto encoded = wire::encode(envelope);
    REQUIRE(encoded);
    CHECK(encoded->find(R"("extra":{"a":-0.0,"z":2},"sharing":)") != std::string::npos);
    const auto exact = wire::encode(envelope, encoded->size());
    REQUIRE(exact);
    CHECK(*exact == *encoded);
    const auto refused = wire::encode(envelope, encoded->size() - 1);
    REQUIRE_FALSE(refused);
    CHECK(refused.error().kind == IpcErrorKind::frame_too_large);
}

TEST_CASE("access_candidate_typed_fields_use_the_last_duplicate") {
    const auto value = core::parse_json(R"({"ownerHost":"ignored-host","ownerHost":"pi","ownerProfile":"primary","sourceSha256":"fixture-source","leafSha256":"fixture-leaf","accountIdHash":"fixture-account","userIdHash":"fixture-user","sharing":"access-only-v1","op":false,"op":"import","auth":{"auth_mode":false,"auth_mode":"chatgptAuthTokens","OPENAI_API_KEY":null,"tokens":{"id_token":false,"id_token":"fixture-id","access_token":"fixture-access","refresh_token":"","account_id":"fixture-account"},"last_refresh":"ignored","last_refresh":null}})");
    REQUIRE(value);
    const auto encoded = wire::encode(wire::Envelope{23, wire::NetworkUsageCandidate{"primary", *value}});
    REQUIRE(encoded);
    CHECK(*encoded == R"({"id":23,"op":"network-usage-candidate","profile":"primary","envelope":{"ownerHost":"pi","ownerProfile":"primary","sourceSha256":"fixture-source","leafSha256":"fixture-leaf","accountIdHash":"fixture-account","userIdHash":"fixture-user","sharing":"access-only-v1","op":"import","auth":{"auth_mode":"chatgptAuthTokens","OPENAI_API_KEY":null,"tokens":{"id_token":"fixture-id","access_token":"fixture-access","refresh_token":"","account_id":"fixture-account"}}}})");
    const auto decoded = wire::decode_envelope(*encoded);
    REQUIRE(decoded);
    const auto recoded = wire::encode(*decoded);
    REQUIRE(recoded);
    CHECK(*recoded == *encoded);
}

TEST_CASE("http_reply_metadata_cannot_select_a_capacity_allowance") {
    using core::Json;
    for (const auto field : {"kind", "body_limit", "max_body_bytes"}) {
        auto reply = core::parse_json(
            R"({"id":1,"status":"http","reply":{"status":200,"body":[],"truncated":false},"headers":[]})");
        REQUIRE(reply);
        auto* object = reply->get("reply")->as_object();
        REQUIRE(object);
        core::set(*object, field, Json("admin-capacity"));
        CHECK_FALSE(wire::decode_reply(core::serialize_json(*reply)));
    }
    auto reply = wire::Http::from_reply(
        core::HttpReply{200, std::vector<std::uint8_t>(core::MAX_NETWORK_BODY_BYTES + 1), {}, false});
    auto ordinary = std::move(reply).into_reply();
    REQUIRE_FALSE(ordinary);
    CHECK(ordinary.error() == core::RuntimeError::truncated);
}

TEST_CASE("closed_reply_round_trips_through_the_channel") {
    auto pair = FdChannel::pair();
    REQUIRE(pair);
    const auto encoded = wire::encode(wire::Reply{1, wire::Error{"denied"}});
    REQUIRE(encoded);
    REQUIRE(pair->first.send_encoded(*encoded));
    auto received = pair->second.recv_encoded();
    REQUIRE(received);
    const auto reply = wire::decode_reply(received->value);
    REQUIRE(reply);
    CHECK(reply->id == 1);
    CHECK(std::holds_alternative<wire::Error>(reply->response));
}

TEST_CASE("malformed_worker_frames_reject_unknown_fields_and_operations") {
    for (const auto text : {
             R"({"id":1,"op":"network-release","url":"https://evil.invalid"})",
             R"({"id":1,"op":"shell","argv":["/bin/sh"]})",
             R"({"id":1,"op":"fixed-native-owner","start":true,"profile":"primary","extra":true})",
             R"({"id":1,"op":"fixed-bound-socket-read","daemon_pid":431,"path":"/tmp/escape"})"}) {
        CHECK_FALSE(wire::decode_envelope(text));
    }
}

TEST_CASE("closed_reply_round_trips_through_json") {
    const auto reply = wire::encode(wire::Reply{3, wire::Error{"denied"}});
    REQUIRE(reply);
    CHECK(*reply == R"({"id":3,"status":"error","code":"denied"})");
    const auto decoded = wire::decode_reply(*reply);
    REQUIRE(decoded);
    CHECK(decoded->id == 3);
    CHECK(std::holds_alternative<wire::Error>(decoded->response));

    const auto request = wire::encode(
        wire::Envelope{1, wire::NetworkUsage{"primary", "fixture-token", std::string(64, 'a')}});
    REQUIRE(request);
    const auto decoded_request = wire::decode_envelope(*request);
    REQUIRE(decoded_request);
    CHECK(decoded_request->id == 1);
    CHECK(request->find("url") == std::string::npos);

    const auto pid_request = wire::encode(wire::Envelope{2, wire::FixedBoundSocketRead{431}});
    REQUIRE(pid_request);
    CHECK(*pid_request == R"({"id":2,"op":"fixed-bound-socket-read","daemon_pid":431})");
    const auto decoded_pid = wire::decode_envelope(*pid_request);
    REQUIRE(decoded_pid);
    CHECK(std::get<wire::FixedBoundSocketRead>(decoded_pid->request).daemon_pid == 431);
}

TEST_CASE("m04_candidate_wire_refuses_caller_supplied_account_headers") {
    const core::Json envelope = core::JsonObject{
        {"sharing", "access-only-v1"}, {"op", "import"}, {"ownerHost", "vps"},
        {"ownerProfile", "primary"}, {"sourceSha256", std::string(64, 'a')},
        {"leafSha256", std::string(64, 'b')}, {"accountIdHash", std::string(16, 'c')},
        {"userIdHash", std::string(16, 'd')}};
    const auto request = wire::encode(
        wire::Envelope{1, wire::NetworkUsageCandidate{"pavlovcik", envelope}});
    REQUIRE(request);
    CHECK(wire::decode_envelope(*request));
    for (const auto field : {"account_id", "headers", "url"}) {
        auto extra = core::parse_json(*request);
        REQUIRE(extra);
        core::set(*extra->as_object(), field, core::Json("untrusted"));
        CHECK_FALSE(wire::decode_envelope(core::serialize_json(*extra)));
    }
}

TEST_CASE("round1_usage_wire_requires_digest_and_never_accepts_account_headers") {
    const auto valid = wire::encode(
        wire::Envelope{1, wire::NetworkUsage{"primary", "fixture-token", std::string(64, 'a')}});
    REQUIRE(valid);
    CHECK(wire::decode_envelope(*valid));
    CHECK_FALSE(wire::decode_envelope(
        R"({"id":1,"op":"network-usage","profile":"primary","access_token":"fixture-token"})"));
    for (const auto field : {"account_id", "headers", "url"}) {
        auto extra = core::parse_json(*valid);
        REQUIRE(extra);
        core::set(*extra->as_object(), field, core::Json("caller-controlled"));
        CHECK_FALSE(wire::decode_envelope(core::serialize_json(*extra)));
    }
}

TEST_CASE("access_candidate_roundtrips_with_rust_field_order") {
    constexpr auto input =
        R"({"id":1,"op":"network-usage-candidate","profile":"primary","envelope":{"op":"import","auth":{"tokens":{"refresh_token":"","zExtra":{"z":9,"a":2},"access_token":"fixture-token","id_token":"fixture-token","account_id":"fixture-account","aExtra":false},"OPENAI_API_KEY":null,"last_refresh":null,"zAuth":33,"auth_mode":"chatgptAuthTokens","aAuth":true},"ownerProfile":"primary","ownerHost":"pi","userIdHash":"user-fixture","sourceSha256":"source-fixture","leafSha256":"leaf-fixture","accountIdHash":"account-fixture","zExtra":true,"aExtra":{"zero":-0,"a":3},"sharing":"access-only-v1"}})";
    constexpr auto expected =
        R"({"id":1,"op":"network-usage-candidate","profile":"primary","envelope":{"ownerHost":"pi","ownerProfile":"primary","sourceSha256":"source-fixture","leafSha256":"leaf-fixture","accountIdHash":"account-fixture","userIdHash":"user-fixture","aExtra":{"a":3,"zero":-0.0},"zExtra":true,"sharing":"access-only-v1","op":"import","auth":{"auth_mode":"chatgptAuthTokens","OPENAI_API_KEY":null,"tokens":{"id_token":"fixture-token","access_token":"fixture-token","refresh_token":"","account_id":"fixture-account","aExtra":false,"zExtra":{"a":2,"z":9}},"aAuth":true,"zAuth":33}}})";
    const auto decoded = wire::decode_envelope(input);
    REQUIRE(decoded);
    const auto encoded = wire::encode(*decoded);
    REQUIRE(encoded);
    CHECK(*encoded == expected);
}

TEST_CASE("integer_fields_use_serde_number_types") {
    CHECK_FALSE(wire::decode_envelope(R"({"id":-0,"op":"network-release"})"));
    CHECK_FALSE(wire::decode_envelope(R"({"id":1.0,"op":"network-release"})"));
    CHECK_FALSE(wire::decode_reply(
        R"({"id":1,"status":"http","reply":{"status":200,"body":[-0],"truncated":false},"headers":[]})"));
    CHECK_FALSE(wire::decode_reply(
        R"({"id":1,"status":"process","output":{"code":-0,"timed_out":false,"stdout":[],"stderr":[],"stdout_truncated":false,"stderr_truncated":false,"duration_ms":0}})"));
    CHECK(wire::decode_reply(R"({"id":1,"status":"error","code":"-0"})"));
}

TEST_CASE("candidate accepts a floating representation of a large generic number") {
    constexpr auto input =
        R"({"id":1,"op":"network-usage-candidate","profile":"primary","envelope":{"ownerHost":"vps","ownerProfile":"primary","sourceSha256":"fixture","leafSha256":"fixture","accountIdHash":"fixture","userIdHash":"fixture","large":18446744073709551616,"sharing":"access-only-v1","op":"import"}})";
    const auto decoded = wire::decode_envelope(input);
    REQUIRE(decoded);
    const auto& envelope = std::get<wire::NetworkUsageCandidate>(decoded->request).envelope;
    const auto* large = envelope.get("large");
    REQUIRE(large);
    CHECK_FALSE(large->as_u64());
    CHECK(large->as_f64() == 18446744073709551616.0);
}

}  // namespace
}  // namespace watchdog::platform

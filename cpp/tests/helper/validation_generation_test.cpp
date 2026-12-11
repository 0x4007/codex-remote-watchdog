#include "access_fixture.hpp"

#include <doctest.h>

namespace watchdog::helper::test {
namespace {

TEST_CASE("round1_validate_only_reports_digest_after_same_snapshot_readback") {
    class Runtime final : public AccessRuntime {
    public:
        std::filesystem::path path;
        std::string original;
        std::optional<std::string> replacement;
        std::uint16_t status = 200;
        core::Result<core::HttpReply, core::RuntimeError> network(const core::NetworkRequest& request) override {
            const auto* usage = std::get_if<core::network::Usage>(&request);
            REQUIRE(usage);
            CHECK(usage->profile == id("pavlovcik"));
            CHECK(usage->expected_sha256 == credentials::sha256_hex(original));
            CHECK(bool(usage->access_token == "snapshot-token"));
            if (replacement) write_fixture(path, *replacement);
            ++usage_calls;
            return core::HttpReply{status, bytes(R"({"plan_type":"plus","rate_limit":{}})"), {}, false};
        }
    };
    for (const std::uint16_t status : {std::uint16_t{200}, std::uint16_t{401}}) {
        for (const bool rotate : {false, true}) {
            const TempHome home("wd-generation-");
            Runtime runtime;
            runtime.path = core::profile_path(home.path(), id("pavlovcik"));
            runtime.original = json_bytes(parse(R"({"tokens":{"account_id":"snapshot-account","access_token":"snapshot-token"}})"));
            runtime.status = status;
            if (rotate) runtime.replacement = json_bytes(parse(R"({"tokens":{"account_id":"replacement-account","access_token":"replacement-token"}})"));
            write_fixture(runtime.path, runtime.original);
            const auto invocation = *core::HelperInvocation::make(core::Verb::validate, id("pavlovcik"));
            const auto reply = run(home.path(), invocation, runtime, {}, core::ExecutionTarget::local_pi());
            const auto& value = field(reply.fields, "result");
            CHECK(runtime.usage_calls == 1);
            CHECK(field(value, "profile") == core::Json("pavlovcik"));
            if (rotate) {
                CHECK(field(value, "class") == core::Json("unknown"));
                CHECK(value.get("validatedSha256") == nullptr);
            } else {
                CHECK(field(value, "class") == core::Json(status == 200 ? "valid" : "invalid"));
                CHECK(field(value, "validatedSha256") == core::Json(credentials::sha256_hex(runtime.original)));
            }
            const auto wire_text = core::serialize_json(core::to_json(reply));
            CHECK(bool(wire_text.find("snapshot-token") == std::string::npos));
            CHECK(bool(wire_text.find("snapshot-account") == std::string::npos));
            CHECK(runtime.rpc_calls == 0);
            CHECK(runtime.fixed_calls == 0);
        }
    }
}

}  // namespace
}  // namespace watchdog::helper::test

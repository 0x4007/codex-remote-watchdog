#include "fixtures.hpp"
#include "sharing_wire.hpp"
#include "watchdog/controller/sharing.hpp"

#include <array>
#include <doctest.h>
#include <fstream>
#include <iterator>

namespace watchdog::controller::test {
namespace {

using core::ExecutionTarget;
using core::Json;
using core::JsonArray;
using core::JsonObject;
using core::ValidationClass;
using core::Verb;
using state::AccessBinding;

constexpr std::int64_t now = 1'800'000'000'000;

struct ExportFixture {
    AccessBinding binding;
    core::HelperRun reply;
};

ExportFixture synthetic_export() {
    std::ifstream stream(std::filesystem::path{WATCHDOG_CONTROLLER_FIXTURES_DIR} / "sharing-wire.json",
                         std::ios::binary);
    REQUIRE(stream.good());
    const auto fixture = json(std::string{std::istreambuf_iterator<char>{stream}, {}});
    const auto* exchange = fixture.get("export");
    REQUIRE(exchange);
    const auto* request = exchange->get("request");
    const auto* response = exchange->get("response");
    REQUIRE(request);
    REQUIRE(request->as_string());
    REQUIRE(response);
    REQUIRE(response->as_string());
    auto binding = decode_access_binding(json(*request->as_string()));
    REQUIRE(binding);
    binding->extra.clear();
    auto reply = core::HelperRun::from_process(process_output(0, bytes(*response->as_string())));
    REQUIRE(reply.envelope);
    return {std::move(*binding), std::move(reply)};
}

Json store(const AccessBinding& binding, bool native) {
    return profile(binding.owner_profile.value(), true, native ? "chatgpt" : "chatgptAuthTokens",
                   native ? binding.source_sha256 : binding.leaf_sha256, binding.account_id_hash,
                   binding.user_id_hash, binding.leaf_sha256, now + 60'000, now);
}

Observation observed_store(ExecutionTarget target, const AccessBinding& binding, bool native,
                           ValidationClass classification) {
    auto observation = failed_observation(target, core::ProbeStatus::ok);
    const Json profiles = JsonArray{store(binding, native)};
    observation.profiles = parse_profiles(&profiles);
    REQUIRE(observation.profiles.size() == 1);
    observation.credential_policy = "host-local";
    observation.access_sharing = ACCESS_SHARING;
    observation.validations.emplace(binding.owner_profile, ValidationVerdict{classification, {}, {}});
    return observation;
}

class HandoverRuntime final : public FakeRuntime {
public:
    RunResult run_helper(ExecutionTarget target, const core::HelperRequest& request,
                         std::chrono::milliseconds deadline) override {
        const auto& invocation = request.invocation();
        if (invocation.verb() == Verb::import_profile || invocation.verb() == Verb::adopt) {
            const auto& bytes = request.stdin_bytes();
            REQUIRE(bytes);
            const auto wire = json({reinterpret_cast<const char*>(bytes->data()), bytes->size()});
            if (invocation.verb() == Verb::import_profile) {
                expected_sha = invocation.expected_sha256();
                imported = wire;
            } else {
                adopted = wire;
            }
        }
        return FakeRuntime::run_helper(target, request, deadline);
    }

    std::optional<std::string> expected_sha;
    std::optional<Json> imported;
    std::optional<Json> adopted;
};

}  // namespace

TEST_CASE("owner change imports the exact destination generation even when the access leaf matches") {
    auto fixture = synthetic_export();
    const auto& binding = fixture.binding;
    auto previous = binding;
    previous.owner_host = state::AccessOwnerHost::mac;
    previous.source_sha256 = std::string(64, 'b');
    auto destination = observed_store(pi, binding, false, ValidationClass::valid);
    destination.profiles.front().access_owner = previous;
    Observations observations{
        {vps, observed_store(vps, binding, true, ValidationClass::valid)},
        {pi, std::move(destination)},
    };
    const std::array failures{CredentialFailure{
        mac, binding.owner_profile, binding.account_id_hash, "fixture refresh failure", {},
    }};
    auto watchdog = state::fresh_state(now);
    HandoverRuntime runtime;
    CycleLog log;
    runtime.push(vps, "export", std::move(fixture.reply));
    for (int read = 0; read < 2; ++read) {
        runtime.push(pi, "inspect", envelope_run("inspect", true,
            JsonObject{{"profiles", JsonArray{store(binding, false)}}}));
    }
    const auto report = maintain_shared_access(watchdog, observations, failures, runtime, FakeClock{now}, log);
    CHECK(report.applied == 1);
    REQUIRE(report.repaired.size() == 1);
    CHECK(report.repaired.front().first == pi);
    CHECK(report.repaired.front().second == binding.owner_profile);
    REQUIRE(runtime.helper_calls("import").size() == 1);
    CHECK(runtime.helper_calls("import").front().target == pi);
    CHECK(runtime.expected_sha == binding.leaf_sha256);
    REQUIRE(runtime.imported);
    const Json witness = JsonObject{
        {"previousOwnerHost", "mac"},
        {"previousOwnerProfile", "primary"},
        {"previousSha256", binding.leaf_sha256},
    };
    REQUIRE(runtime.imported->get("handover"));
    CHECK(*runtime.imported->get("handover") == witness);
    REQUIRE(runtime.adopted);
    CHECK_FALSE(runtime.adopted->get("handover"));
    REQUIRE(watchdog.access_owners);
    CHECK(watchdog.access_owners->at("pi:primary") == binding);
    REQUIRE(watchdog.sharing_receipts);
    CHECK(watchdog.sharing_receipts->at("pi:primary").owner == "vps:primary");
}

TEST_CASE("donor export validates the optional import handover in the access envelope") {
    auto fixture = synthetic_export();
    auto* access = core::find(fixture.reply.envelope->fields, "access");
    REQUIRE(access);
    auto* fields = access->as_object();
    REQUIRE(fields);

    const Json valid = JsonObject{
        {"previousOwnerHost", "pi"}, {"previousOwnerProfile", "primary"},
        {"previousSha256", std::string(64, 'a')},
    };
    auto invalid = valid;
    *invalid.get("previousSha256") = std::string(64, 'z');
    const auto& binding = fixture.binding;
    FakeRuntime runtime;
    core::set(*fields, "handover", valid);
    runtime.push(vps, "export", fixture.reply);
    CHECK(export_owner(runtime, vps, binding.owner_profile, binding));
    core::set(*fields, "handover", std::move(invalid));
    runtime.push(vps, "export", std::move(fixture.reply));
    CHECK_FALSE(export_owner(runtime, vps, binding.owner_profile, binding));
    CHECK(runtime.helper_calls("import").empty());
}

TEST_CASE("controller import bytes match the Rust handover golden") {
    const auto tests = std::filesystem::path{WATCHDOG_CONTROLLER_FIXTURES_DIR}.parent_path().parent_path();
    std::ifstream stream(tests / "fixtures/handover/import-handover.json", std::ios::binary);
    REQUIRE(stream.good());
    const std::string golden{std::istreambuf_iterator<char>{stream}, {}};
    const auto access = json(golden);
    auto binding = decode_access_binding(access);
    REQUIRE(binding);
    std::erase_if(binding->extra, [](const auto& entry) {
        const auto& key = entry.first;
        return key == "op" || key == "sharing" || key == "auth" || key == "handover";
    });
    FakeRuntime runtime;
    runtime.push(mac, "export", envelope_run("export", true, JsonObject{
        {"profile", "primary"}, {"sharing", ACCESS_SHARING}, {"access", access}}));
    const auto auth = export_owner(runtime, mac, binding->owner_profile, *binding);
    REQUIRE(auth);
    const auto* witness = access.get("handover");
    REQUIRE(witness);
    const auto handover = credentials::decode_owner_handover(*witness);
    REQUIRE(handover);
    const auto wire = access_request_bytes(*binding, AccessOperation::import_access, &*auth, &*handover);
    CHECK(bool(wire == bytes(golden)));
}

}  // namespace watchdog::controller::test

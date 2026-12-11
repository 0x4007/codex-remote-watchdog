#include "access_fixture.hpp"

#include <doctest.h>

namespace watchdog::helper::test {
namespace {

class FixtureContext final : public HelperContext {
public:
    FixtureContext(std::filesystem::path root, core::HelperInvocation invocation)
        : root_(std::move(root)), invocation_(std::move(invocation)),
          profiles_(accounts::AccountRegistry::discover(root_, core::state_root(root_)).profiles) {}

    core::ExecutionTarget target() const override { return core::ExecutionTarget::local_pi(); }
    const std::filesystem::path& home() const override { return root_; }
    const core::HelperInvocation& invocation() const override { return invocation_; }
    std::span<const accounts::Profile> profiles() const override { return profiles_; }
    bool allows(core::VerbNeed need) const override {
        const auto allowed = core::verb_needs(invocation_.verb());
        return std::ranges::find(allowed, need) != allowed.end();
    }

private:
    std::filesystem::path root_;
    core::HelperInvocation invocation_;
    std::vector<accounts::Profile> profiles_;
};

TEST_CASE("real_engines_return_documented_degraded_evidence_without_mutations") {
    const TempHome home("wd-real-engine-");
    const auto invocation = *core::HelperInvocation::make(core::Verb::cycle);
    const FixtureContext context(home.path(), invocation);
    const auto request = *core::HelperRequest::make(invocation);
    AccessRuntime runtime;
    runtime.socket_error = core::RuntimeError::denied;
    const auto reply = dispatch(context, request, runtime, AccessClock{});
    REQUIRE(reply.has_value());
    CHECK(reply->op == "cycle");
    CHECK(reply->ok == false);
    CHECK(runtime.rpc_calls == 0);
    CHECK(runtime.usage_calls == 0);
    CHECK(runtime.fixed_calls == 0);
}

TEST_CASE("production dispatch requires the launched invocation and active profile") {
    const TempHome home("wd-dispatch-");
    const auto validate = *core::HelperInvocation::make(core::Verb::validate, id("team"));
    const auto request = *core::HelperRequest::make(validate);
    write_fixture(home.path() / ".codex-team/auth.json", native_store());
    write_fixture(core::state_root(home.path()) / "retired-accounts/team", "");
    AccessRuntime runtime;
    const auto retired = dispatch(FixtureContext(home.path(), validate), request, runtime, AccessClock{});
    REQUIRE_FALSE(retired);
    CHECK(retired.error().kind == HelperErrorKind::invalid_request);
    std::filesystem::remove(core::state_root(home.path()) / "retired-accounts/team");
    const auto inspect = *core::HelperInvocation::make(core::Verb::inspect);
    const auto mismatch = dispatch(FixtureContext(home.path(), inspect), request, runtime, AccessClock{});
    REQUIRE_FALSE(mismatch);
    CHECK(mismatch.error().kind == HelperErrorKind::invalid_request);
    CHECK(runtime.usage_calls == 0);
    CHECK(runtime.fixed_calls == 0);
    const auto active = dispatch(FixtureContext(home.path(), validate), request, runtime, AccessClock{});
    REQUIRE(active);
    CHECK(field(field(active->fields, "result"), "class") == core::Json("valid"));
    CHECK(runtime.usage_calls == 1);
}

}  // namespace
}  // namespace watchdog::helper::test

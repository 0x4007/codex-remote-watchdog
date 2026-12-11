#include "platform_fixture.hpp"

#include <doctest.h>

#include <algorithm>

namespace watchdog::platform {
namespace {

namespace fs = std::filesystem;
using core::ExecutionTarget;
using core::HelperInvocation;
using core::HostId;
using core::ProfileId;
using core::Verb;
using core::VerbNeed;
using Kind = FixedOperationKind;

const auto primary = ProfileId::parse("primary").value();
const auto pavlovcik = ProfileId::parse("pavlovcik").value();

HelperInvocation invocation(Verb verb) {
    switch (verb) {
        case Verb::validate:
        case Verb::refresh_profile:
        case Verb::export_profile:
            return HelperInvocation::make(verb, primary).value();
        case Verb::import_profile:
            return HelperInvocation::make_import(primary, std::nullopt, std::string(16, 'f')).value();
        case Verb::logs:
            return HelperInvocation::make_logs(40).value();
        default:
            return HelperInvocation::make(verb).value();
    }
}

WorkerGrant helper_grant(Verb verb, HostId host = HostId::vps) {
    return worker_grant(ExecutionTarget::remote(host), PlatformRole::helper, invocation(verb)).value();
}

bool has(auto&& values, const auto& value) {
    return std::ranges::find(values, value) != values.end();
}

std::vector<VerbNeed> needs_of(const core::FixedOperation& operation) {
    const auto needs = fixed_operation_needs(operation);
    return {needs.begin(), needs.end()};
}

core::VerifiedSocketPath fixed_socket() {
    return core::VerifiedSocketPath::make("/tmp/codex-daemon-431/0123456789abcdef").value();
}

TEST_CASE("all_verbs_get_only_their_declared_endpoint_and_fixed_families") {
    for (const auto verb : core::ALL_VERBS) {
        CAPTURE(core::as_str(verb));
        const auto grant = helper_grant(verb);
        const auto needs = core::verb_needs(verb);
        CHECK(grant.allows_endpoint(EndpointKind::usage) == has(needs, VerbNeed::chatgpt));
        CHECK(grant.allows_endpoint(EndpointKind::gateway_read) == has(needs, VerbNeed::loopback));
        CHECK_FALSE(grant.allows_endpoint(EndpointKind::gateway_decision));
        CHECK_FALSE(grant.allows_endpoint(EndpointKind::notify));
        CHECK((!grant.allows_fixed(Kind::codex_update) || verb == Verb::update));
        CHECK((!grant.allows_fixed(Kind::mac_gateway_definition_reload) || verb == Verb::gateway_reload));
        CHECK(grant.allows_fixed(Kind::gateway_ensure_start) == (verb == Verb::gateway_ensure));
        CHECK(grant.allows_fixed(Kind::gateway_restart) == (verb == Verb::gateway_restart));
        CHECK(grant.allows_fixed(Kind::gateway_unit_read) ==
              (verb == Verb::cycle || verb == Verb::gateway_ensure || verb == Verb::gateway_restart));
        CHECK((!grant.allows_fixed(Kind::external_only_gateway_pool_repair) || verb == Verb::gateway_pool_repair));
        CHECK((!grant.allows_fixed(Kind::publish_bound_socket) || verb == Verb::recover));
        CHECK((!grant.allows_fixed(Kind::bound_socket_read) || verb == Verb::recover));
    }
}

TEST_CASE("write_scope_is_the_exact_profile_and_state_for_mutating_verbs") {
    const fs::path home("/home/codex");
    const std::vector expected{core::profile_config_home(home, primary), core::state_root(home)};
    for (const auto verb : {Verb::config_ensure, Verb::refresh_profile, Verb::import_profile}) {
        CAPTURE(core::as_str(verb));
        CHECK(helper_grant(verb).write_roots() == expected);
    }
    for (const auto verb : {Verb::inspect, Verb::probe, Verb::logs, Verb::gateway_pool}) {
        CAPTURE(core::as_str(verb));
        CHECK(helper_grant(verb).write_roots().empty());
    }
    const auto logs = helper_grant(Verb::logs);
    CHECK_FALSE(has(logs.read_roots(), core::profile_config_home(home, primary)));
    CHECK(has(logs.read_roots(), home / ".codex/app-server-daemon"));
}

TEST_CASE("controller_has_closed_effects_and_writes_only_its_state_root") {
    const auto grant = worker_grant(ExecutionTarget::local_pi(), PlatformRole::controller).value();
    for (const auto endpoint : {EndpointKind::usage, EndpointKind::latest_stable_release,
                                EndpointKind::gateway_decision, EndpointKind::notify,
                                EndpointKind::gateway_read}) {
        CHECK(grant.allows_endpoint(endpoint));
    }
    CHECK(grant.write_roots() == std::vector{core::state_root("/home/pi")});
    CHECK(has(grant.read_roots(), core::profile_config_home("/home/pi", primary)));
    CHECK(grant.fixed_operations().contains(Kind::version_cli));
    CHECK(has(grant.needs(), VerbNeed::codex_binary));
    CHECK(grant.rpc_profiles().size() == 2);
}

TEST_CASE("removing_gateway_read_from_cycle_changes_the_grant_predicate") {
    const auto grant = helper_grant(Verb::cycle);
    CHECK(grant.allows_endpoint(EndpointKind::gateway_read));
    CHECK(has(grant.needs(), VerbNeed::service_read));
    auto removed = grant.needs();
    REQUIRE(std::erase(removed, VerbNeed::service_read) == 1);
    CHECK_FALSE(has(removed, VerbNeed::service_read));
    CHECK(removed.size() != grant.needs().size());
}

TEST_CASE("inspect_has_primary_metadata_visibility_but_no_rpc_permission") {
    const auto inspect = helper_grant(Verb::inspect);
    CHECK(inspect.allows_socket_metadata(primary));
    CHECK_FALSE(inspect.allows_socket_metadata(pavlovcik));
    CHECK_FALSE(inspect.allows_rpc(primary));
    CHECK(inspect.rpc_profiles().empty());
    const auto probe = helper_grant(Verb::probe);
    CHECK(probe.metadata_profiles() == probe.rpc_profiles());
    CHECK(probe.allows_socket_metadata(primary));
}

TEST_CASE("mac_account_admission_preserves_rust_profile_grants") {
    const test::TempDirectory fixture("wd-account-grants-");
    const auto home = fs::canonical(fixture.path());
    const auto main = home / ".codex";
    const auto alternate = home / ".codex-pavlovcik";
    const auto daemon_log = main / "app-server-daemon";
    const auto state = home / ".local/state/codex-remote-watchdog";
    const auto gateway = home / "repos/ubiquity/ai.ubq.fi";
    const auto plist = home / "Library/LaunchAgents/com.ubiquity.ai.local.plist";
    for (const auto& config : {main, alternate}) {
        fs::create_directory(config);
        test::write(config / "auth.json", "{}");
    }

    // Rust read_profiles_for, finish_grant and rpc_profiles_for, with the
    // exact inspect metadata exception pinned by platform_grants.rs.
    struct Case {
        HelperInvocation call;
        std::vector<fs::path> reads;
        std::vector<fs::path> writes;
        std::set<ProfileId> rpc;
        std::set<ProfileId> metadata;
    };
    const std::array cases{
        Case{invocation(Verb::inspect), {main, alternate}, {}, {}, {primary}},
        Case{invocation(Verb::probe), {main, alternate}, {}, {primary}, {primary}},
        Case{invocation(Verb::cycle), {main, alternate, plist}, {}, {primary}, {primary}},
        Case{invocation(Verb::validate_all), {main, alternate}, {}, {}, {}},
        Case{HelperInvocation::make(Verb::validate, pavlovcik).value(), {alternate}, {}, {}, {}},
        Case{HelperInvocation::make(Verb::export_profile, pavlovcik).value(), {alternate}, {}, {}, {}},
        Case{HelperInvocation::make(Verb::refresh_profile, pavlovcik).value(),
             {alternate}, {alternate, state}, {pavlovcik}, {pavlovcik}},
        Case{HelperInvocation::make_import(pavlovcik, std::nullopt, std::string(16, 'f')).value(),
             {alternate}, {alternate, state}, {pavlovcik}, {pavlovcik}},
        Case{invocation(Verb::adopt), {main}, {main, state}, {primary}, {primary}},
        Case{invocation(Verb::restart_daemon), {main}, {state}, {primary}, {primary}},
        Case{invocation(Verb::gateway_pool_repair), {main, gateway}, {main, state, gateway}, {}, {}},
    };
    for (const auto& sample : cases) {
        CAPTURE(core::as_str(sample.call.verb()));
        const auto grant = admit_helper_snapshot_for_fixture(home, ExecutionTarget::remote(HostId::mac),
                                                             sample.call.remote_args());
        REQUIRE(grant);
        auto reads = sample.reads;
        reads.insert(reads.end(), {daemon_log, state});
        std::ranges::sort(reads);
        CHECK(grant->read_roots() == reads);
        CHECK(grant->write_roots() == sample.writes);
        CHECK(grant->rpc_profiles() == sample.rpc);
        CHECK(grant->metadata_profiles() == sample.metadata);
        CHECK(grant->profile_auth_path(primary) == main / "auth.json");
        CHECK(grant->profile_auth_path(pavlovcik) == alternate / "auth.json");
        CHECK(grant->profile_socket(pavlovcik) == alternate / "app-server-control/app-server-control.sock");
    }
}

TEST_CASE("mac_account_admission_grants_dynamic_profiles_only_for_the_verb_that_uses_them") {
    const test::TempDirectory fixture("wd-account-grants-");
    const auto home = fs::canonical(fixture.path());
    const auto main = home / ".codex";
    const auto alternate = home / ".codex-pavlovcik";
    const auto team = home / ".codex-team";
    const auto state = home / ".local/state/codex-remote-watchdog";
    for (const auto& config : {main, alternate, team}) {
        fs::create_directory(config);
        test::write(config / "auth.json", "{}");
    }
    const auto target = ExecutionTarget::remote(HostId::mac);
    const auto inspect = admit_helper_snapshot_for_fixture(home, target, std::array{std::string("inspect")});
    REQUIRE(inspect);
    CHECK(inspect->read_roots() == std::vector{main, main / "app-server-daemon", alternate, team, state});
    CHECK(inspect->write_roots().empty());
    CHECK(inspect->rpc_profiles().empty());
    CHECK(inspect->metadata_profiles() == std::set{primary});

    const auto refresh = admit_helper_snapshot_for_fixture(home, target,
        std::array{std::string("refresh-profile"), std::string("team")});
    REQUIRE(refresh);
    CHECK(refresh->read_roots() == std::vector{main / "app-server-daemon", team, state});
    CHECK(refresh->write_roots() == std::vector{team, state});
    const auto profile = ProfileId::parse("team").value();
    CHECK(refresh->rpc_profiles() == std::set{profile});
    CHECK(refresh->metadata_profiles() == std::set{profile});
    CHECK(refresh->profile_auth_path(profile) == team / "auth.json");
    CHECK(refresh->profile_socket(profile) == team / "app-server-control/app-server-control.sock");
}

TEST_CASE("mac_account_admission_keeps_only_the_proven_first_primary_import_exception") {
    const test::TempDirectory fixture("wd-account-import-");
    const auto home = fs::canonical(fixture.path());
    const auto target = ExecutionTarget::remote(HostId::mac);
    const auto state = home / ".local/state/codex-remote-watchdog";
    const std::array inspect{std::string("inspect")};
    const auto empty = admit_helper_snapshot_for_fixture(home, target, inspect);
    REQUIRE_FALSE(empty);
    CHECK(empty.error().exit_code() == UNRESOLVED_BACKEND_EXIT_CODE);

    const auto first = HelperInvocation::make_import(primary, std::nullopt, std::string(16, 'f')).value();
    CHECK_FALSE(admit_helper_snapshot_for_fixture(home, target, first.remote_args()));
    fs::create_directory(home / ".codex");
    const auto imported = admit_helper_snapshot_for_fixture(home, target, first.remote_args());
    REQUIRE(imported);
    REQUIRE(imported->account_snapshot());
    const auto profiles = imported->account_snapshot()->profiles();
    REQUIRE(profiles.size() == 1);
    CHECK(profiles.front().id == primary);
    CHECK(profiles.front().auth_path == home / ".codex/auth.json");
    CHECK(imported->write_roots() == std::vector{home / ".codex", state});
    CHECK_FALSE(fs::exists(profiles.front().auth_path));

    const auto replace = HelperInvocation::make_import(primary, std::string(64, 'a'), std::string(16, 'f')).value();
    CHECK_FALSE(admit_helper_snapshot_for_fixture(home, target, replace.remote_args()));
    fs::create_directories(state / "retired-accounts");
    test::write(state / "retired-accounts/primary", "");
    CHECK_FALSE(admit_helper_snapshot_for_fixture(home, target, first.remote_args()));
}

TEST_CASE("cycle_and_inspect_do_not_receive_bound_socket_repairs") {
    for (const auto verb : {Verb::cycle, Verb::inspect}) {
        const auto grant = helper_grant(verb);
        CHECK_FALSE(grant.allows_fixed(Kind::bound_socket_read));
        CHECK_FALSE(grant.allows_fixed(Kind::publish_bound_socket));
    }
    const auto recover = helper_grant(Verb::recover);
    CHECK(recover.allows_fixed(Kind::bound_socket_read));
    CHECK(recover.allows_fixed(Kind::publish_bound_socket));
    CHECK(recover.allows_fixed(Kind::clear_stale_primary_socket));
}

TEST_CASE("retained_call_families_and_owner_capabilities_are_exact") {
    using namespace core::fixed;
    const auto refresh = helper_grant(Verb::refresh_profile);
    CHECK_FALSE(refresh.allows_fixed(Kind::native_owner_daemon_start));
    CHECK_FALSE(refresh.allows_fixed(Kind::native_owner_daemon_stop));
    CHECK_FALSE(refresh.allows_fixed(Kind::daemon_launcher));
    CHECK((needs_of(NativeOwnerDaemonStart{primary}) ==
           std::vector{VerbNeed::codex_credentials_read, VerbNeed::socket, VerbNeed::codex_binary}));
    const auto restart = helper_grant(Verb::restart_daemon);
    CHECK(restart.allows_fixed(Kind::native_remote_stop));
    CHECK(restart.allows_fixed(Kind::daemon_launcher));
    CHECK_FALSE(restart.allows_fixed(Kind::native_owner_daemon_stop));
    const auto reload = helper_grant(Verb::gateway_reload);
    CHECK(reload.allows_fixed(Kind::gateway_listener_read));
    CHECK(reload.allows_fixed(Kind::gateway_job_read));
    CHECK(has(reload.needs(), VerbNeed::service_read));
}

TEST_CASE("fixed_operation_needs_remain_exhaustive_and_narrow") {
    using namespace core::fixed;
    CHECK(needs_of(GatewayListenerRead{}) == std::vector{VerbNeed::service_read});
    CHECK(needs_of(GatewayJobRead{}) == std::vector{VerbNeed::service_read});
    CHECK(needs_of(GatewayUnitRead{}) == std::vector{VerbNeed::service_read});
    CHECK(needs_of(GatewayEnsureStart{}) == std::vector{VerbNeed::service_tools});
    CHECK(needs_of(GatewayRestart{}) == std::vector{VerbNeed::service_tools});
    CHECK(needs_of(MacGatewayDefinitionReload{}) == std::vector{VerbNeed::service_tools});
    CHECK(needs_of(BoundSocketRead{431}) == std::vector{VerbNeed::process_table});
    const std::vector socket_needs{VerbNeed::socket, VerbNeed::process_table};
    CHECK(needs_of((PublishBoundSocket{431, fixed_socket()})) == socket_needs);
    CHECK(needs_of(ClearStalePrimarySocket{}) == socket_needs);
    CHECK(core::GatewayReadKind::models != core::GatewayReadKind::admin_capacity);
}

TEST_CASE("gateway service verbs receive only their host read and one effect") {
    for (const auto verb : {Verb::gateway_ensure, Verb::gateway_restart}) {
        const auto operation = verb == Verb::gateway_ensure ? Kind::gateway_ensure_start : Kind::gateway_restart;
        for (const auto host : core::HOST_ORDER) {
            CAPTURE(core::as_str(verb));
            CAPTURE(core::as_str(host));
            const auto grant = helper_grant(verb, host);
            const auto read = host == HostId::mac ? Kind::gateway_job_read : Kind::gateway_unit_read;
            CHECK(grant.fixed_operations() == std::set<Kind>{read, operation});
            CHECK(grant.needs() == std::vector<VerbNeed>{VerbNeed::service_read, VerbNeed::service_tools});
            CHECK(grant.endpoints().empty());
            CHECK(grant.read_roots().empty());
            CHECK(grant.write_roots().empty());
            CHECK(grant.rpc_profiles().empty());
        }
        const auto pi = worker_grant(ExecutionTarget::local_pi(), PlatformRole::helper, invocation(verb));
        REQUIRE(pi);
        CHECK(pi->fixed_operations().empty());
    }
}

TEST_CASE("bound_socket_pid_range_is_platform_bounded") {
    CHECK_FALSE(valid_platform_pid(0));
    CHECK(valid_platform_pid(1));
    CHECK(valid_platform_pid(MAX_PLATFORM_PID));
    CHECK_FALSE(valid_platform_pid(MAX_PLATFORM_PID + 1));
}

TEST_CASE("gateway_reload_receives_passive_read_and_only_the_fixed_mac_plist") {
    const fs::path plist(GATEWAY_PLIST_PATH);
    for (const auto verb : core::ALL_VERBS) {
        CAPTURE(core::as_str(verb));
        const auto grant = helper_grant(verb, HostId::mac);
        CHECK((has(grant.read_roots(), plist) == (verb == Verb::cycle || verb == Verb::gateway_reload)));
        if (verb == Verb::gateway_reload) {
            CHECK(has(grant.needs(), VerbNeed::loopback));
            CHECK(grant.allows_endpoint(EndpointKind::gateway_read));
            CHECK(grant.write_roots() == std::vector{core::state_root(grant.home())});
            CHECK_FALSE(has(grant.needs(), VerbNeed::codex_credentials_write));
        }
        CHECK_FALSE(has(helper_grant(verb).read_roots(), plist));
    }
}

TEST_CASE("gateway_pool_repair_uses_only_the_primary_consumer") {
    for (const auto host : {HostId::mac, HostId::vps}) {
        const auto grant = helper_grant(Verb::gateway_pool_repair, host);
        const auto config = core::profile_config_home(grant.home(), primary);
        CHECK(has(grant.read_roots(), config));
        CHECK(has(grant.write_roots(), config));
        const auto other = core::profile_config_home(grant.home(), pavlovcik);
        CHECK_FALSE(has(grant.read_roots(), other));
        CHECK_FALSE(has(grant.write_roots(), other));
    }
}

TEST_CASE("grant_roots_cannot_escape_home_through_a_symlink") {
    const test::TempDirectory fixture("wd-grant-");
    const auto home = fixture.path() / "home";
    const auto outside = fixture.path() / "outside";
    fs::create_directories(home);
    fs::create_directories(outside);
    fs::create_directory_symlink(outside, home / ".codex");
    const auto grant = PlatformTestAccess::grant(home, ExecutionTarget::local_pi(),
        PlatformRole::helper, invocation(Verb::inspect), {home / ".codex"}, {});
    CHECK_FALSE(validate_grant_paths(grant));
}

TEST_CASE("bound_socket_effects_require_the_exact_process_and_socket_capabilities") {
    using namespace core::fixed;
    const BoundSocketRead read{431};
    const PublishBoundSocket publish{431, fixed_socket()};
    const auto process_only = PlatformTestAccess::capabilities(std::array{VerbNeed::process_table});
    CHECK(process_only.assert_operation(read));
    CHECK_FALSE(process_only.assert_operation(publish));
    const auto socket_only = PlatformTestAccess::capabilities(std::array{VerbNeed::socket});
    CHECK_FALSE(socket_only.assert_operation(publish));
    const auto both = PlatformTestAccess::capabilities(std::array{VerbNeed::socket, VerbNeed::process_table});
    CHECK(both.assert_operation(publish));
    const auto none = PlatformTestAccess::capabilities({});
    CHECK_FALSE(none.assert_operation(read));
}

TEST_CASE("cycle_listener_capability_has_a_removable_negative_control") {
    using namespace core::fixed;
    const auto read_only = PlatformTestAccess::capabilities(std::array{VerbNeed::service_read});
    CHECK(read_only.assert_operation(GatewayListenerRead{}));
    CHECK(read_only.assert_operation(GatewayJobRead{}));
    CHECK_FALSE(read_only.assert_operation(MacGatewayDefinitionReload{}));
    const auto removed = PlatformTestAccess::capabilities({});
    CHECK_FALSE(removed.assert_operation(GatewayListenerRead{}));
}

TEST_CASE("helper_context_requires_the_exact_cycle_read_capability") {
    const auto pin = core::ReleasePin::make(std::string(40, 'a'), std::string(64, 'b'),
                                           core::NativeTarget::linux_arm64).value();
    const auto target = ExecutionTarget::local_pi();
    const fs::path home("/tmp/watchdog-fixture-home");
    const core::NativeIdentity identity{pin, core::NATIVE_PROTOCOL_VERSION};
    const auto needs = core::verb_needs(Verb::cycle);
    const auto positive = PlatformTestAccess::context(target, home, identity,
        PlatformTestAccess::capabilities(needs), invocation(Verb::cycle));
    REQUIRE(positive);
    CHECK(positive->capabilities().allows(VerbNeed::service_read));

    std::vector removed(needs.begin(), needs.end());
    REQUIRE(std::erase(removed, VerbNeed::service_read) == 1);
    const auto negative = PlatformTestAccess::context(target, home, identity,
        PlatformTestAccess::capabilities(removed), invocation(Verb::cycle));
    REQUIRE_FALSE(negative);
    CHECK(negative.error().kind == PlatformErrorKind::capability);
}

TEST_CASE("platform_entrypoints_are_no_arg_and_exact_helper_verbs") {
    CHECK(controller_entry_arguments({}));
    const std::array option{std::string("--help")};
    const auto invalid = controller_entry_arguments(option);
    REQUIRE_FALSE(invalid);
    CHECK(invalid.error().kind == PlatformErrorKind::invalid_entrypoint);
    const std::vector<std::vector<std::string>> helpers{
        {"inspect"}, {"probe"}, {"cycle"}, {"validate", "primary"}, {"validate-all"},
        {"refresh-profile", "pavlovcik"}, {"adopt"}, {"export", "primary"},
        {"import", "primary", "-", std::string(16, 'f')}, {"recover"}, {"restart-daemon"},
        {"logs", "40"}, {"update"}, {"config-ensure"}, {"gateway-reload"},
        {"gateway-pool"}, {"gateway-pool-repair"}, {"gateway-ensure"}, {"gateway-restart"},
    };
    REQUIRE(helpers.size() == core::ALL_VERBS.size());
    for (const auto& args : helpers) {
        const auto parsed = helper_entry_arguments(args);
        REQUIRE(parsed);
        CHECK(core::as_str(parsed->verb()) == args.front());
    }
    CHECK_FALSE(helper_entry_arguments(std::array{std::string("unknown")}));
    CHECK_FALSE(helper_entry_arguments(std::array{std::string("cycle"), std::string("extra")}));
    CHECK(PlatformError{PlatformErrorKind::unresolved}.exit_code() == UNRESOLVED_BACKEND_EXIT_CODE);
}

TEST_CASE("cycle_listener_reads_map_only_to_read_capability") {
    using namespace core::fixed;
    CHECK(has(core::verb_needs(Verb::cycle), VerbNeed::service_read));
    CHECK(core::permissions_for(Verb::cycle).service_read);
    CHECK(needs_of(GatewayListenerRead{}) == std::vector{VerbNeed::service_read});
    CHECK(needs_of(GatewayJobRead{}) == std::vector{VerbNeed::service_read});
    CHECK(needs_of(MacGatewayDefinitionReload{}) == std::vector{VerbNeed::service_tools});
    const auto reads = cycle_read_operations();
    CHECK(std::holds_alternative<GatewayListenerRead>(reads[0]));
    CHECK(std::holds_alternative<GatewayJobRead>(reads[1]));
    CHECK(std::holds_alternative<GatewayUnitRead>(reads[2]));
    for (const auto& read : reads) {
        CHECK(fixed_operation_name(read).find("reload") == std::string_view::npos);
    }
}

TEST_CASE("platform_handshake_rejects_mixed_protocol_identity") {
    const auto release = core::ReleasePin::make(std::string(40, 'a'), std::string(64, 'b'),
                                                 core::NativeTarget::linux_arm64).value();
    const auto other = core::ReleasePin::make(std::string(40, 'a'), std::string(64, 'b'),
                                               core::NativeTarget::macos_arm64).value();
    const auto handshake = PlatformHandshake::make(PlatformRole::controller, release,
                                                     core::NATIVE_PROTOCOL_VERSION);
    REQUIRE(handshake);
    CHECK(handshake->role == PlatformRole::controller);
    CHECK(handshake->identity.compatible_with(release));
    CHECK_FALSE(handshake->identity.compatible_with(other));
    const auto mixed = PlatformHandshake::make(PlatformRole::helper, release,
                                                core::NATIVE_PROTOCOL_VERSION + 1);
    REQUIRE_FALSE(mixed);
    CHECK(mixed.error().kind == PlatformErrorKind::mixed_protocol_identity);
}

}  // namespace
}  // namespace watchdog::platform

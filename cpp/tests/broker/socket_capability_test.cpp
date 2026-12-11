#include "socket_home_fixture.hpp"

namespace watchdog::platform::tests {
namespace {
const auto primary = id("primary");
const auto secondary = id("pavlovcik");
using Error = core::RuntimeError;

void check_rpc_refused(const SocketHome& home, const core::ProfileId& profile, Error error) {
    local_broker(local_grant(home.home, refresh_socket(profile)), [&](BrokerRuntime& runtime) {
        require_error(runtime.rpc(profile), error);
    });
}

void initialize(const SocketHome& home, const fs::path& socket) {
    std::vector<std::string> observed;
    RpcFixture peer(socket, [&](const core::Json& request) -> core::Json {
        observed.push_back(*request.get("method")->as_string());
        return core::JsonObject{{"codexHome", "/fixture/socket-capability"}};
    });
    local_broker(local_grant(home.home, refresh_socket(primary)), [](BrokerRuntime& runtime) {
        auto session = runtime.rpc(primary);
        REQUIRE(session);
        const auto result = (*session)->initialize({"socket-capability-fixture", "1", {}});
        REQUIRE(result);
        CHECK(result->codex_home == "/fixture/socket-capability");
        (*session)->close();
    });
    peer.finish();
    CHECK(observed == std::vector<std::string>{"initialize", "initialized"});
}

TEST_CASE("broker_socket_metadata_is_profile_only_and_fail_closed") {
    const SocketHome home;
    local_broker(local_grant(home.home, verb(core::Verb::inspect)), [&](BrokerRuntime& runtime) {
        REQUIRE(runtime.socket_state(primary).value() == false);
        require_error(runtime.socket_state(secondary), Error::denied);
        const auto socket = home.socket(primary);
        fs::create_symlink("/tmp/codex-daemon-1/0000000000000000", socket);
        CHECK(runtime.socket_state(primary).value() == false);
        fs::remove(socket);
        write(socket, "not a socket");
        CHECK(runtime.socket_state(primary).value() == false);
    });
}

TEST_CASE("inspect_metadata_succeeds_but_never_grants_rpc") {
    const SocketHome home;
    const ExternalSocket target(::getpid());
    target.link(home, primary);
    home.pid_record(primary, ::getpid());
    const auto listener = unix_listener(target.path);
    local_broker(local_grant(home.home, verb(core::Verb::inspect)), [](BrokerRuntime& runtime) {
        CHECK(runtime.socket_state(primary).value());
        require_error(runtime.rpc(primary), Error::denied);
    });
}

TEST_CASE("external_metadata_is_presence_only_for_a_valid_wrong_peer_record") {
    const SocketHome home;
    const ExternalSocket target(ExternalSocket::distinct_marker());
    target.link(home, primary);
    home.pid_record(primary, ::getpid() + 1);
    const auto listener = unix_listener(target.path);
    local_broker(local_grant(home.home, refresh_socket(primary)), [](BrokerRuntime& runtime) {
        CHECK(runtime.socket_state(primary).value());
        require_error(runtime.rpc(primary), Error::denied);
    });
}

TEST_CASE("external_metadata_refuses_unsafe_directory") {
    const SocketHome home;
    const ExternalSocket target(ExternalSocket::distinct_marker());
    target.link(home, primary);
    home.pid_record(primary, ::getpid());
    REQUIRE(::chmod(target.directory.c_str(), 0777) == 0);
    const auto listener = unix_listener(target.path);
    local_broker(local_grant(home.home, verb(core::Verb::inspect)), [](BrokerRuntime& runtime) {
        require_error(runtime.socket_state(primary), Error::denied);
    });
}

#ifdef __APPLE__
TEST_CASE("missing_pid_record_is_denied_on_macos") {
    const SocketHome home;
    const ExternalSocket target(ExternalSocket::distinct_marker());
    target.link(home, primary);
    const auto listener = unix_listener(target.path);
    local_broker(local_grant(home.home, verb(core::Verb::inspect)), [](BrokerRuntime& runtime) {
        require_error(runtime.socket_state(primary), Error::denied);
    });
}
#endif

TEST_CASE("direct_in_home_socket_still_initializes") {
    const SocketHome home;
    initialize(home, home.socket(primary));
}

TEST_CASE("in_home_symlink_still_initializes") {
    const SocketHome home;
    const auto socket = home.socket(primary);
    const auto real = socket.parent_path() / "in-home-real.sock";
    fs::create_symlink(real, socket);
    initialize(home, real);
}

TEST_CASE("selected_outside_home_symlink_initializes_after_peer_and_record_checks") {
    const SocketHome home;
    const ExternalSocket target(ExternalSocket::distinct_marker());
    target.link(home, primary);
    home.pid_record(primary, ::getpid());
    initialize(home, target.path);
    const auto canonical = fs::canonical(home.socket(primary));
    CHECK(canonical.lexically_relative(fs::canonical(home.home)).begin()->string() == "..");
    CHECK(canonical == fs::canonical("/tmp") / target.directory.filename() / target.path.filename());
}

TEST_CASE("wrong_peer_pid_is_refused") {
    const SocketHome home;
    const ExternalSocket target(::getpid() + 1);
    target.link(home, primary);
    home.pid_record(primary, ::getpid() + 1);
    const auto listener = unix_listener(target.path);
    check_rpc_refused(home, primary, Error::denied);
}

TEST_CASE("wrong_path_pid_against_the_pid_record_is_refused") {
    const SocketHome home;
    const ExternalSocket target(::getpid());
    target.link(home, primary);
    home.pid_record(primary, ::getpid() + 1);
    const auto listener = unix_listener(target.path);
    check_rpc_refused(home, primary, Error::denied);
}

TEST_CASE("unexpected_external_symlink_target_is_refused") {
    const SocketHome home;
    const TempDir folder("wd-socket-wrong");
    const auto wrong = folder.path / "0123456789abcdef";
    const auto listener = unix_listener(wrong);
    fs::create_symlink(wrong, home.socket(primary));
    home.pid_record(primary, ::getpid());
    check_rpc_refused(home, primary, Error::denied);
}

TEST_CASE("regular_file_at_the_fixed_socket_path_is_refused") {
    const SocketHome home;
    write(home.socket(primary), "not a socket");
    check_rpc_refused(home, primary, Error::invalid_request);
}

TEST_CASE("another_profiles_pid_record_does_not_authorize_the_selected_profile") {
    const SocketHome home;
    const ExternalSocket target(::getpid());
    target.link(home, secondary);
    home.pid_record(primary, ::getpid());
    home.pid_record(secondary, ::getpid() + 1);
    const auto listener = unix_listener(target.path);
    check_rpc_refused(home, secondary, Error::denied);
}

TEST_CASE("attacker_writable_target_directory_is_refused") {
    const SocketHome home;
    const ExternalSocket target(::getpid());
    REQUIRE(::chmod(target.directory.c_str(), 0777) == 0);
    target.link(home, primary);
    home.pid_record(primary, ::getpid());
    const auto listener = unix_listener(target.path);
    check_rpc_refused(home, primary, Error::denied);
}
}  // namespace
}  // namespace watchdog::platform::tests

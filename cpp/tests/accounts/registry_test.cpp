#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>

#include <watchdog/accounts/registry.hpp>

#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

namespace {

namespace fs = std::filesystem;
using watchdog::accounts::AccountRegistry;
using watchdog::accounts::Diagnostic;
using watchdog::accounts::DiagnosticKind;
using watchdog::accounts::Profile;
using watchdog::accounts::ProfileId;

fs::path temp_root() {
    auto name = (fs::current_path() / "accounts-XXXXXX").string();
    REQUIRE(mkdtemp(name.data()) != nullptr);
    return name;
}

void write_fixture(const fs::path& path) {
    fs::create_directories(path.parent_path());
    std::ofstream file(path, std::ios::binary);
    file << "fixture\n";
    file.close();
    REQUIRE(file.good());
}

class ScopedUmask {
public:
    ScopedUmask() : previous_(umask(S_IRWXG | S_IRWXO)) {}
    ScopedUmask(const ScopedUmask&) = delete;
    ScopedUmask& operator=(const ScopedUmask&) = delete;
    ~ScopedUmask() { umask(previous_); }

private:
    mode_t previous_;
};

struct Fixture {
    const ScopedUmask private_modes;
    const fs::path root = temp_root();
    const fs::path home = root / "home";
    const fs::path state = root / "state";

    Fixture() { fs::create_directory(home); }
    ~Fixture() {
        std::error_code error;
        fs::remove_all(root, error);
    }

    void account(const fs::path& directory) const { write_fixture(home / directory / "auth.json"); }
    void marker(const fs::path& category, const fs::path& id) const { write_fixture(state / category / id); }
};

void check_profile(const Profile& profile, std::string_view id, const fs::path& config_home,
                   bool silent = false) {
    CHECK(profile.id.value() == id);
    CHECK(profile.auth_path == config_home / "auth.json");
    CHECK(profile.config_home == config_home);
    CHECK(profile.socket_path == config_home / "app-server-control" / "app-server-control.sock");
    CHECK(profile.silent == silent);
    CHECK_FALSE(profile.retired);
}

void check_diagnostic(const Diagnostic& diagnostic, DiagnosticKind kind, const fs::path& path) {
    CHECK(diagnostic.kind == kind);
    CHECK(diagnostic.path == path);
}

struct FileSnapshot {
    fs::file_type type;
    fs::perms permissions;
    fs::file_time_type modified;
    std::string bytes;

    bool operator==(const FileSnapshot&) const = default;
};

FileSnapshot snapshot_entry(const fs::path& path) {
    const auto status = fs::symlink_status(path);
    std::string bytes;
    if (fs::is_regular_file(status)) {
        std::ifstream file(path, std::ios::binary);
        REQUIRE(file.good());
        bytes.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
    }
    return {status.type(), status.permissions(), fs::last_write_time(path), bytes};
}

std::map<fs::path, FileSnapshot> snapshot_tree(const fs::path& root) {
    std::map<fs::path, FileSnapshot> result;
    result.emplace(root, snapshot_entry(root));
    for (const auto& entry : fs::recursive_directory_iterator(root)) {
        result.emplace(entry.path(), snapshot_entry(entry.path()));
    }
    return result;
}

}  // namespace

TEST_CASE("legacy and newly added accounts use the same discovery rules") {
    const Fixture fixture;
    fixture.account(".codex-ubiquity");
    fixture.account(".codex");
    fixture.account(".codex-pavlovcik");

    const auto first = AccountRegistry::discover(fixture.home, fixture.state);
    REQUIRE(first.profiles.size() == 3);
    CHECK(first.diagnostics.empty());
    check_profile(first.profiles[0], "pavlovcik", fixture.home / ".codex-pavlovcik");
    check_profile(first.profiles[1], "primary", fixture.home / ".codex");
    check_profile(first.profiles[2], "ubiquity", fixture.home / ".codex-ubiquity");
    CHECK_FALSE(fs::exists(fixture.state));

    fixture.account(".codex-team");
    const auto second = AccountRegistry::discover(fixture.home, fixture.state);
    REQUIRE(second.profiles.size() == 4);
    CHECK(second.diagnostics.empty());
    check_profile(second.profiles[2], "team", fixture.home / ".codex-team");
}

TEST_CASE("profile IDs must be single safe path components") {
    CHECK(ProfileId::parse("a").has_value());
    CHECK(ProfileId::parse("7").has_value());
    CHECK(ProfileId::parse("team-2_prod").has_value());
    CHECK(ProfileId::parse("team.eu").has_value());
    CHECK(ProfileId::parse(std::string(32, 'a')).has_value());
    const std::string too_long(33, 'b');

    const std::string_view invalid[] = {
        "", ".", "..", "../team", "team/other", R"(team\other)", "/team", R"(C:\team)",
        "UPPER", "with space", "_leading", "-leading", std::string_view("team\0escape", 11),
        too_long,
    };
    for (const auto value : invalid) {
        CHECK_FALSE(ProfileId::parse(value).has_value());
    }

    const Fixture fixture;
    fixture.account(".codex-Bad");
    fixture.account(".codex-..");
    fixture.account(".codex-");
    fixture.account(R"(.codex-back\slash)");
    fixture.account("ordinary/.codex-nested");
    fixture.account(".codex-team");

    const auto result = AccountRegistry::discover(fixture.home, fixture.state);
    REQUIRE(result.profiles.size() == 1);
    check_profile(result.profiles[0], "team", fixture.home / ".codex-team");
    REQUIRE(result.diagnostics.size() == 4);
    check_diagnostic(result.diagnostics[0], DiagnosticKind::invalid_id, fixture.home / ".codex-");
    check_diagnostic(result.diagnostics[1], DiagnosticKind::invalid_id, fixture.home / ".codex-..");
    check_diagnostic(result.diagnostics[2], DiagnosticKind::invalid_id, fixture.home / ".codex-Bad");
    check_diagnostic(result.diagnostics[3], DiagnosticKind::invalid_id, fixture.home / R"(.codex-back\slash)");
}

TEST_CASE("dotted and maximum-length IDs require no recompilation") {
    const Fixture fixture;
    const std::string maximum(32, 'a');
    fixture.account(".codex");
    fixture.account(".codex-team.eu");
    fixture.account(".codex-" + maximum);
    fixture.account(".codex-" + std::string(33, 'b'));

    const auto result = AccountRegistry::discover(fixture.home, fixture.state);
    REQUIRE(result.profiles.size() == 3);
    check_profile(result.profiles[0], maximum, fixture.home / (".codex-" + maximum));
    check_profile(result.profiles[1], "primary", fixture.home / ".codex");
    check_profile(result.profiles[2], "team.eu", fixture.home / ".codex-team.eu");
    REQUIRE(result.diagnostics.size() == 1);
    check_diagnostic(result.diagnostics[0], DiagnosticKind::invalid_id,
                     fixture.home / (".codex-" + std::string(33, 'b')));
}

TEST_CASE("malformed profiles and symlinked auth cannot hide a valid profile") {
    const Fixture fixture;
    fixture.account(".codex");
    fs::create_directory(fixture.home / ".codex-missing");
    fs::create_directories(fixture.home / ".codex-auth-type" / "auth.json");
    fs::create_directory(fixture.home / ".codex-auth-link");
    write_fixture(fixture.home / ".codex-profile-type");
    write_fixture(fixture.root / "outside" / "auth.json");
    fs::create_symlink(fixture.root / "outside" / "auth.json",
                       fixture.home / ".codex-auth-link" / "auth.json");
    fs::create_directory_symlink(fixture.root / "outside", fixture.home / ".codex-profile-link");

    const auto result = AccountRegistry::discover(fixture.home, fixture.state);
    REQUIRE(result.profiles.size() == 1);
    check_profile(result.profiles[0], "primary", fixture.home / ".codex");
    REQUIRE(result.diagnostics.size() == 4);
    check_diagnostic(result.diagnostics[0], DiagnosticKind::invalid_auth,
                     fixture.home / ".codex-auth-link" / "auth.json");
    check_diagnostic(result.diagnostics[1], DiagnosticKind::invalid_auth,
                     fixture.home / ".codex-auth-type" / "auth.json");
    check_diagnostic(result.diagnostics[2], DiagnosticKind::invalid_directory,
                     fixture.home / ".codex-profile-link");
    check_diagnostic(result.diagnostics[3], DiagnosticKind::invalid_directory,
                     fixture.home / ".codex-profile-type");
}

TEST_CASE("profile directories must be owner-controlled") {
    const Fixture fixture;
    fixture.account(".codex");
    fixture.account(".codex-group");
    fixture.account(".codex-other");
    fs::permissions(fixture.home / ".codex-group", fs::perms::group_write, fs::perm_options::add);
    fs::permissions(fixture.home / ".codex-other", fs::perms::others_write, fs::perm_options::add);

    const auto result = AccountRegistry::discover(fixture.home, fixture.state);
    REQUIRE(result.profiles.size() == 1);
    check_profile(result.profiles[0], "primary", fixture.home / ".codex");
    REQUIRE(result.diagnostics.size() == 2);
    check_diagnostic(result.diagnostics[0], DiagnosticKind::unsafe_directory, fixture.home / ".codex-group");
    check_diagnostic(result.diagnostics[1], DiagnosticKind::unsafe_directory, fixture.home / ".codex-other");
}

TEST_CASE("unreadable directories produce a diagnostic while readable siblings remain discoverable") {
    const Fixture fixture;
    fixture.account(".codex");
    fixture.account(".codex-unreadable");
    const auto unreadable = fixture.home / ".codex-unreadable";
    fs::permissions(unreadable, fs::perms::owner_write | fs::perms::owner_exec);
    const bool can_read = faccessat(AT_FDCWD, unreadable.c_str(), R_OK, AT_EACCESS) == 0;

    const auto result = AccountRegistry::discover(fixture.home, fixture.state);
    fs::permissions(unreadable, fs::perms::owner_all);

    REQUIRE_FALSE(result.profiles.empty());
    check_profile(result.profiles[0], "primary", fixture.home / ".codex");
    if (can_read) {
        // Privileged callers can retain access after the mode change.
        REQUIRE(result.profiles.size() == 2);
        check_profile(result.profiles[1], "unreadable", unreadable);
        CHECK(result.diagnostics.empty());
    } else {
        CHECK(result.profiles.size() == 1);
        REQUIRE(result.diagnostics.size() == 1);
        check_diagnostic(result.diagnostics[0], DiagnosticKind::directory_unreadable, unreadable);
        CHECK(result.diagnostics[0].error == std::errc::permission_denied);
    }
}

TEST_CASE("primary alias collisions always keep the canonical directory") {
    for (const bool alias_first : {true, false}) {
        const Fixture fixture;
        fixture.account(alias_first ? ".codex-primary" : ".codex");
        fixture.account(alias_first ? ".codex" : ".codex-primary");
        fixture.account(".codex-team");

        const auto result = AccountRegistry::discover(fixture.home, fixture.state);
        REQUIRE(result.profiles.size() == 2);
        check_profile(result.profiles[0], "primary", fixture.home / ".codex");
        check_profile(result.profiles[1], "team", fixture.home / ".codex-team");
        REQUIRE(result.diagnostics.size() == 1);
        check_diagnostic(result.diagnostics[0], DiagnosticKind::duplicate_id, fixture.home / ".codex-primary");
    }
}

TEST_CASE("the primary suffix can be discovered by itself") {
    const Fixture fixture;
    fixture.account(".codex-primary");

    const auto result = AccountRegistry::discover(fixture.home, fixture.state);
    REQUIRE(result.profiles.size() == 1);
    CHECK(result.diagnostics.empty());
    check_profile(result.profiles[0], "primary", fixture.home / ".codex-primary");
}

TEST_CASE("retirement and silence come from marker files without mutating either root") {
    const Fixture fixture;
    fixture.account(".codex-pavlovcik");
    fixture.account(".codex-team");
    fixture.account(".codex");
    fixture.marker("retired-accounts", "team");
    fixture.marker("silent-accounts", "team");
    fixture.marker("silent-accounts", "pavlovcik");
    write_fixture(fixture.state / "historical-state");
    const auto before = snapshot_tree(fixture.root);

    const auto result = AccountRegistry::discover(fixture.home, fixture.state);
    REQUIRE(result.profiles.size() == 2);
    CHECK(result.diagnostics.empty());
    check_profile(result.profiles[0], "pavlovcik", fixture.home / ".codex-pavlovcik", true);
    check_profile(result.profiles[1], "primary", fixture.home / ".codex");
    CHECK(snapshot_tree(fixture.root) == before);
}

TEST_CASE("retired entries are omitted before account metadata and duplicate checks") {
    const Fixture fixture;
    fixture.account(".codex");
    fixture.account(".codex-primary");
    fs::create_directories(fixture.home / ".codex-team" / "auth.json");
    fixture.marker("retired-accounts", "primary");
    fixture.marker("retired-accounts", "team");
    fixture.account(".codex-ubiquity");

    const auto result = AccountRegistry::discover(fixture.home, fixture.state);
    REQUIRE(result.profiles.size() == 1);
    check_profile(result.profiles[0], "ubiquity", fixture.home / ".codex-ubiquity");
    CHECK(result.diagnostics.empty());
}

TEST_CASE("a retirement marker problem is diagnosed once across primary aliases") {
    const Fixture fixture;
    fixture.account(".codex");
    fixture.account(".codex-primary");
    fs::create_directories(fixture.state / "retired-accounts" / "primary");
    fixture.account(".codex-team");

    const auto result = AccountRegistry::discover(fixture.home, fixture.state);
    REQUIRE(result.profiles.size() == 1);
    check_profile(result.profiles[0], "team", fixture.home / ".codex-team");
    REQUIRE(result.diagnostics.size() == 1);
    check_diagnostic(result.diagnostics[0], DiagnosticKind::invalid_marker,
                     fixture.state / "retired-accounts" / "primary");
}

TEST_CASE("unverified retirement and silence do not become active alerts") {
    const Fixture fixture;
    fixture.account(".codex");
    fixture.account(".codex-team");
    fixture.account(".codex-ubiquity");
    fs::create_directories(fixture.state / "retired-accounts");
    fs::create_symlink(fixture.root / "missing", fixture.state / "retired-accounts" / "team");
    fs::create_directories(fixture.state / "silent-accounts" / "primary");

    const auto result = AccountRegistry::discover(fixture.home, fixture.state);
    REQUIRE(result.profiles.size() == 2);
    check_profile(result.profiles[0], "primary", fixture.home / ".codex", true);
    check_profile(result.profiles[1], "ubiquity", fixture.home / ".codex-ubiquity");
    REQUIRE(result.diagnostics.size() == 2);
    check_diagnostic(result.diagnostics[0], DiagnosticKind::invalid_marker,
                     fixture.state / "retired-accounts" / "team");
    check_diagnostic(result.diagnostics[1], DiagnosticKind::invalid_marker,
                     fixture.state / "silent-accounts" / "primary");
}

TEST_CASE("an unavailable home returns an I/O diagnostic") {
    const Fixture fixture;
    const auto missing = fixture.root / "missing";

    const auto result = AccountRegistry::discover(missing, fixture.state);
    CHECK(result.profiles.empty());
    REQUIRE(result.diagnostics.size() == 1);
    check_diagnostic(result.diagnostics[0], DiagnosticKind::directory_unreadable, missing);
    CHECK(result.diagnostics[0].error == std::errc::no_such_file_or_directory);
}

TEST_CASE("supplied roots refuse symlinks even with a trailing separator") {
    const Fixture fixture;
    fixture.account(".codex");
    fs::create_directory(fixture.state);
    const auto home_link = fixture.root / "home-link";
    const auto state_link = fixture.root / "state-link";
    fs::create_directory_symlink(fixture.home, home_link);
    fs::create_directory_symlink(fixture.state, state_link);

    const auto unsafe_home = AccountRegistry::discover(home_link / "", fixture.state);
    CHECK(unsafe_home.profiles.empty());
    REQUIRE(unsafe_home.diagnostics.size() == 1);
    check_diagnostic(unsafe_home.diagnostics[0], DiagnosticKind::invalid_directory, home_link / "");

    const auto unsafe_state = AccountRegistry::discover(fixture.home, state_link / "");
    CHECK(unsafe_state.profiles.empty());
    REQUIRE(unsafe_state.diagnostics.size() == 1);
    check_diagnostic(unsafe_state.diagnostics[0], DiagnosticKind::invalid_directory, state_link / "");

    const auto unsafe_home_dot = AccountRegistry::discover(home_link / ".", fixture.state);
    CHECK(unsafe_home_dot.profiles.empty());
    REQUIRE(unsafe_home_dot.diagnostics.size() == 1);
    check_diagnostic(unsafe_home_dot.diagnostics[0], DiagnosticKind::invalid_directory, home_link / ".");

    const auto unsafe_state_dot = AccountRegistry::discover(fixture.home, state_link / ".");
    CHECK(unsafe_state_dot.profiles.empty());
    REQUIRE(unsafe_state_dot.diagnostics.size() == 1);
    check_diagnostic(unsafe_state_dot.diagnostics[0], DiagnosticKind::invalid_directory, state_link / ".");
}

TEST_CASE("callers can supply roots reached through a symlink in trusted ancestry") {
    const Fixture fixture;
    fixture.account(".codex");
    fixture.marker("silent-accounts", "primary");
    const auto alias = fixture.root / "alias";
    fs::create_directory_symlink(fixture.root, alias);

    const auto result = AccountRegistry::discover(alias / "home", alias / "state");
    REQUIRE(result.profiles.size() == 1);
    CHECK(result.diagnostics.empty());
    check_profile(result.profiles[0], "primary", alias / "home" / ".codex", true);
}

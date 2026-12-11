#include "fixtures.hpp"
#include "watchdog/state/state.hpp"

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <optional>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <spawn.h>
#if defined(__APPLE__)
#include <crt_externs.h>
#endif
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__APPLE__)
extern char** environ;
#endif

namespace {
char** process_environment() {
#if defined(__APPLE__)
    return *_NSGetEnviron();
#else
    return environ;
#endif
}
}  // namespace

using namespace watchdog;
using namespace watchdog::state;
using namespace watchdog::state::tests;
using watchdog::core::HostId;
using watchdog::core::Json;
using watchdog::core::ValidationClass;

namespace {

constexpr std::string_view account_hash = "9af211329b2fc82e";

AccessBinding binding() {
    // The Rust fixture uses the digests of "source", "leaf", "account" and "user".
    return {
        AccessOwnerHost::mac,
        *accounts::ProfileId::parse("primary"),
        "41cf6794ba4200b839c53531555f0f3998df4cbb01a4d5cb0b94e3ca5e23947d",
        "9f91161f43433e49a6de6db680d79f60159f2e4ac9172621a12846428158440b",
        std::string(account_hash),
        "04f8996da763b7a9",
        {},
    };
}

class LockChildren {
public:
    explicit LockChildren(const std::filesystem::path& root) : root_(root) {}
    ~LockChildren() {
        for (const auto child : children_) {
            if (child > 0) {
                static_cast<void>(::kill(child, SIGKILL));
                int status = 0;
                while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
                }
            }
        }
    }

    void spawn(std::size_t number) {
        auto program = executable_path.string();
        std::string child_flag = "--cycle-lock-fixture-child";
        auto root = root_.string();
        auto id = std::to_string(number);
        std::array<char*, 5> argv{program.data(), child_flag.data(), root.data(), id.data(), nullptr};
        pid_t child = -1;
        const auto result = ::posix_spawn(&child, program.c_str(), nullptr, nullptr, argv.data(), process_environment());
        REQUIRE(result == 0);
        children_.push_back(child);
    }

    void kill_and_reap(std::size_t index) {
        const auto child = children_.at(index);
        REQUIRE(::kill(child, SIGKILL) == 0);
        int status = 0;
        pid_t result = -1;
        do {
            result = ::waitpid(child, &status, 0);
        } while (result < 0 && errno == EINTR);
        REQUIRE(result == child);
        children_.at(index) = -1;
        CHECK(WIFSIGNALED(status));
        CHECK(WTERMSIG(status) == SIGKILL);
    }

private:
    std::filesystem::path root_;
    std::vector<pid_t> children_;
};

void wait_for_fixture_files(const std::filesystem::path& root, std::string_view prefix,
                            std::size_t count) {
    wait_for_fixture([&] {
        std::size_t found = 0;
        for (const auto& entry : std::filesystem::directory_iterator(root)) {
            if (entry.path().filename().string().starts_with(prefix) &&
                std::filesystem::file_size(entry.path()) > 0) {
                ++found;
            }
        }
        return found == count;
    });
}

}  // namespace

TEST_CASE("schema1_roundtrip_preserves_counters_identity_and_unknown_fields") {
    const TempDir dir;
    const auto paths = watchdog_paths(dir.path());
    auto state = fresh_state(1'000);
    state.updated_ms = 2'000;
    state.hosts.vps.consecutive_failures = 7;
    state.hosts.vps.consecutive_unobservable_failures = 2;
    state.hosts.vps.consecutive_relay_errored = 3;
    state.hosts.vps.gateway_outcome = "deferred";
    state.hosts.vps.gateway_unhealthy_cycles = 2;
    state.hosts.vps.gateway_ensure_attempt_ms = 1'100;
    state.hosts.vps.gateway_restart_attempt_ms = 1'200;
    state.hosts.vps.gateway_ensure_pending = "start-failed";
    state.hosts.vps.gateway_ensure_detail = "service command exit 1";
    state.hosts.vps.gateway_unit_state = "inactive";
    state.hosts.mac.extra.emplace_back("futureCounter", 42);
    state.pins.emplace("primary", account_hash);
    state.access_owners.emplace().emplace("mac:primary", binding());
    state.credential_alerts.emplace("credential:primary:abc", 3'000);
    state.refresh_attempts.emplace("vps:primary", 4'000);
    state.release = ReleaseCheckState{5'000, "1.2.3", {}};
    state.extra.emplace_back("futureRoot", "preserve-me");

    REQUIRE(save_watchdog_state(paths, state).has_value());
    const auto loaded = load_watchdog_state(paths, 9'999);
    REQUIRE(loaded.has_value());
    CHECK(loaded->updated_ms == 2'000);
    CHECK(loaded->hosts.vps.consecutive_failures == 7);
    CHECK(loaded->hosts.vps.consecutive_unobservable_failures == 2);
    CHECK(loaded->hosts.vps.consecutive_relay_errored == 3);
    CHECK(loaded->hosts.vps.gateway_outcome == "deferred");
    CHECK(loaded->hosts.vps.gateway_unhealthy_cycles == 2);
    CHECK(loaded->hosts.vps.gateway_ensure_attempt_ms == 1'100);
    CHECK(loaded->hosts.vps.gateway_restart_attempt_ms == 1'200);
    CHECK(loaded->hosts.vps.gateway_ensure_pending == "start-failed");
    CHECK(loaded->hosts.vps.gateway_ensure_detail == "service command exit 1");
    CHECK(loaded->hosts.vps.gateway_unit_state == "inactive");
    REQUIRE(core::find(loaded->hosts.mac.extra, "futureCounter") != nullptr);
    CHECK(*core::find(loaded->hosts.mac.extra, "futureCounter") == Json(42));
    REQUIRE(core::find(loaded->extra, "futureRoot") != nullptr);
    CHECK(*core::find(loaded->extra, "futureRoot") == Json("preserve-me"));
    REQUIRE(loaded->access_owners.has_value());
    CHECK(loaded->access_owners->at("mac:primary") == binding());
    CHECK(loaded->credential_alerts.at("credential:primary:abc") == 3'000);
    CHECK(loaded->refresh_attempts.at("vps:primary") == 4'000);
    REQUIRE(loaded->release.has_value());
    CHECK(loaded->release->latest == "1.2.3");
    CHECK((metadata(paths.root).st_mode & 0777) == 0700);
    CHECK((metadata(paths.state_file).st_mode & 0777) == 0600);
}

TEST_CASE("older_host_objects_gain_defaults_without_losing_unknown_data") {
    const TempDir dir;
    const auto paths = watchdog_paths(dir.path());
    std::filesystem::create_directories(paths.root);
    std::filesystem::copy_file(fixture_path("older-hosts.json"), paths.state_file);
    const auto loaded = load_watchdog_state(paths, 500);
    REQUIRE(loaded.has_value());
    CHECK(loaded->hosts.vps.next_due_ms == 10);
    CHECK(loaded->hosts.vps.last_status == "pending");
    CHECK(loaded->hosts.vps.gateway_unhealthy_cycles == 0);
    CHECK_FALSE(loaded->hosts.vps.gateway_ensure_attempt_ms);
    CHECK_FALSE(loaded->hosts.vps.gateway_restart_attempt_ms);
    CHECK_FALSE(loaded->hosts.vps.gateway_ensure_pending);
    CHECK_FALSE(loaded->hosts.vps.gateway_ensure_detail);
    CHECK_FALSE(loaded->hosts.vps.gateway_unit_state);
    const auto* host_extra = core::find(loaded->hosts.vps.extra, "futureHostField");
    REQUIRE(host_extra != nullptr);
    REQUIRE(host_extra->get("kept") != nullptr);
    CHECK(*host_extra->get("kept") == Json(true));
    CHECK(loaded->hosts.mac.next_due_ms == 500);
    REQUIRE(core::find(loaded->extra, "futureRoot") != nullptr);
    CHECK(*core::find(loaded->extra, "futureRoot") == parse("[1, 2, 3]"));
    REQUIRE(save_watchdog_state(paths, *loaded));
    const auto reloaded = load_watchdog_state(paths, 500);
    REQUIRE(reloaded);
    CHECK(*reloaded == *loaded);
}

TEST_CASE("due_and_next_slot_advance_are_wall_clock_bounded") {
    auto state = fresh_state(0);
    state.hosts.vps.next_due_ms = 300'000;
    state.hosts.mac.next_due_ms = 600'000;
    CHECK(due_hosts(state, 300'000) == std::vector{HostId::vps});
    CHECK(due_hosts(state, 299'999).empty());

    const auto advanced = advance_host_state(state.hosts.vps, 300'001, HostId::vps, "ok", "connected");
    CHECK(advanced.next_due_ms == 600'000);
    CHECK(advanced.last_check_ms == 300'001);
    CHECK(advanced.consecutive_failures == 0);
}

TEST_CASE("fresh_state_serializes_explicit_empty_ledger_maps") {
    const auto json = to_json(fresh_state(10));
    REQUIRE(json.get("credentialAlerts") != nullptr);
    REQUIRE(json.get("refreshAttempts") != nullptr);
    CHECK(*json.get("credentialAlerts") == parse("{}"));
    CHECK(*json.get("refreshAttempts") == parse("{}"));
    CHECK(json.get("repairAttempts") == nullptr);
}

TEST_CASE("legacy_repair_agent_seeds_each_fixed_key_once_then_keys_are_isolated") {
    const TempDir dir;
    const auto paths = watchdog_paths(dir.path());
    std::filesystem::create_directories(paths.root);
    std::filesystem::copy_file(fixture_path("legacy-repair-agent.json"), paths.state_file);

    const auto now = 1'000 + REPAIR_ATTEMPT_COOLDOWN_MS - 1;
    auto loaded = load_watchdog_state(paths, now);
    REQUIRE(loaded.has_value());
    REQUIRE(loaded->repair_attempts.has_value());
    const auto& attempts = *loaded->repair_attempts;
    CHECK(attempts.size() == 10);
    for (const auto host : {HostId::vps, HostId::mac}) {
        for (const auto fault : FIXED_REPAIR_FAULTS) {
            const auto& entry = attempts.at(repair_attempt_key(host, fault));
            CHECK(entry.last_ms == 1'000);
            CHECK(entry.runner == "mac");
            CHECK(entry.outcome == "deferred");
            CHECK_FALSE(repair_attempt_due(*loaded, host, fault, now));
        }
    }

    const auto later = now + 2;
    record_repair_attempt(*loaded, HostId::vps, FixedRepairFault::relay_errored, later, "vps", "applied");
    CHECK_FALSE(repair_attempt_due(*loaded, HostId::vps, FixedRepairFault::relay_errored, later + 1));
    CHECK(repair_attempt_due(*loaded, HostId::vps, FixedRepairFault::helper_error, later + 1));
    CHECK(repair_attempt_due(*loaded, HostId::mac, FixedRepairFault::relay_errored, later + 1));
    const auto mac_key = repair_attempt_key(HostId::mac, FixedRepairFault::relay_errored);
    const auto vps_key = repair_attempt_key(HostId::vps, FixedRepairFault::relay_errored);
    CHECK(attempts.at(mac_key).last_ms == 1'000);
    CHECK(loaded->repair_agent.has_value());

    REQUIRE(save_watchdog_state(paths, *loaded).has_value());
    const auto reloaded = load_watchdog_state(paths, later + 2);
    REQUIRE(reloaded.has_value());
    REQUIRE(reloaded->repair_attempts.has_value());
    CHECK(reloaded->repair_attempts->at(vps_key).last_ms == later);
    CHECK(reloaded->repair_attempts->at(mac_key).last_ms == 1'000);
}

TEST_CASE("decision_failure_run_roundtrips_with_the_repair_attempt") {
    const TempDir dir;
    const auto paths = watchdog_paths(dir.path());
    auto state = fresh_state(1'000);
    CHECK(record_decision_failure(state, HostId::vps, FixedRepairFault::relay_errored) == 1);
    CHECK(record_decision_failure(state, HostId::vps, FixedRepairFault::relay_errored) == 2);
    mark_decision_failure_alerted(state, HostId::vps, FixedRepairFault::relay_errored);

    REQUIRE(save_watchdog_state(paths, state).has_value());
    const auto loaded = load_watchdog_state(paths, 2'000);
    REQUIRE(loaded.has_value());
    REQUIRE(loaded->repair_attempts.has_value());
    const auto key = repair_attempt_key(HostId::vps, FixedRepairFault::relay_errored);
    const auto& attempt = loaded->repair_attempts->at(key);
    CHECK(attempt.consecutive_decision_failures == 2);
    CHECK(attempt.decision_failure_alerted);
}

TEST_CASE("present_repair_attempts_map_is_not_reseeded_or_extended") {
    const TempDir dir;
    const auto paths = watchdog_paths(dir.path());
    std::filesystem::create_directories(paths.root);
    std::filesystem::copy_file(fixture_path("existing-repair-attempts.json"), paths.state_file);
    const auto loaded = load_watchdog_state(paths, 3'000);
    REQUIRE(loaded.has_value());
    REQUIRE(loaded->repair_attempts.has_value());
    CHECK(loaded->repair_attempts->size() == 1);
    CHECK(loaded->repair_attempts->at("vps:relay-errored").last_ms == 2'000);
}

TEST_CASE("gateway_grace_and_sharing_receipts_are_additive_optional_state") {
    const TempDir dir;
    const auto paths = watchdog_paths(dir.path());
    auto state = fresh_state(1'000);
    state.hosts.vps.gateway_outage_since_ms = 1'500;
    state.hosts.vps.gateway_outage_alerted = true;
    state.sharing_receipts.emplace().emplace(
        "vps:primary", SharingReceipt{"applied", 2'000, "mac:primary", "deferred", 2'100,
                                      "helper_unavailable", {}});
    REQUIRE(save_watchdog_state(paths, state).has_value());
    const auto loaded = load_watchdog_state(paths, 3'000);
    REQUIRE(loaded.has_value());
    CHECK(loaded->hosts.vps.gateway_outage_since_ms == 1'500);
    CHECK(loaded->hosts.vps.gateway_outage_alerted == true);
    REQUIRE(loaded->sharing_receipts.has_value());
    const auto& receipt = loaded->sharing_receipts->at("vps:primary");
    CHECK(receipt.share_outcome == "applied");
    CHECK(receipt.pool_outcome == "deferred");

    const auto fresh = to_json(fresh_state(10));
    REQUIRE(fresh.get("hosts") != nullptr);
    const auto* vps = fresh.get("hosts")->get("vps");
    REQUIRE(vps != nullptr);
    CHECK(vps->get("gatewayOutageSinceMs") == nullptr);
    CHECK(vps->get("gatewayOutageAlerted") == nullptr);
    CHECK(fresh.get("sharingReceipts") == nullptr);
}

TEST_CASE("exclusive_lock_rejects_a_second_owner_and_releases_its_descriptor") {
    const TempDir dir;
    const FileStateStore store(watchdog_paths(dir.path()));
    {
        const auto first = store.acquire_lock(10'000);
        REQUIRE(first.has_value());
        CHECK(first->status() == WatchdogLockStatus::held);
        const auto second = store.acquire_lock(10'000);
        REQUIRE(second.has_value());
        CHECK(second->is_busy());
    }
    const auto third = store.acquire_lock(10'000);
    REQUIRE(third.has_value());
    CHECK(third->status() == WatchdogLockStatus::held);
    CHECK_FALSE(std::filesystem::exists(store.paths().lock_dir));
}

TEST_CASE("validation_cache_keeps_only_the_newest_eight_generations") {
    const TempDir dir;
    ValidationCache cache;
    for (std::int64_t index = 0; index < 10; ++index) {
        const auto sha = "sha-" + std::to_string(index);
        cache.emplace(sha, ValidationCacheEntry{sha, ValidationClass::valid, 200, std::nullopt, index});
    }
    REQUIRE(write_validation_cache(dir.path(), cache).has_value());
    const auto loaded = read_validation_cache(dir.path());
    REQUIRE(loaded.has_value());
    CHECK(loaded->size() == 8);
    CHECK_FALSE(loaded->contains("sha-0"));
    CHECK_FALSE(loaded->contains("sha-1"));
    CHECK(loaded->contains("sha-9"));
    CHECK((metadata(dir.path() / "validation.json").st_mode & 0777) == 0600);
}

TEST_CASE("desired_cooldown_admission_is_true_true_true_false_at_one_wall_time") {
    constexpr auto now = 1'800'000'000'000LL;
    auto state = fresh_state(now);
    CHECK(repair_attempt_due(state, HostId::vps, FixedRepairFault::helper_error, now));
    record_repair_attempt(state, HostId::vps, FixedRepairFault::helper_error, now, "vps", "applied");
    CHECK(repair_attempt_due(state, HostId::mac, FixedRepairFault::helper_error, now));
    record_repair_attempt(state, HostId::mac, FixedRepairFault::helper_error, now, "mac", "applied");
    CHECK(repair_attempt_due(state, HostId::vps, FixedRepairFault::relay_errored, now));
    record_repair_attempt(state, HostId::vps, FixedRepairFault::relay_errored, now, "vps", "deferred");
    CHECK_FALSE(repair_attempt_due(state, HostId::vps, FixedRepairFault::helper_error, now));
}

int watchdog::state::tests::cycle_lock_fixture_child(const std::filesystem::path& root,
                                                     std::string_view id) {
    write_file(root / ("ready-" + std::string(id)), "ready");
    wait_for_fixture([&] { return std::filesystem::exists(root / "go"); });
    const FileStateStore store(watchdog_paths(root));
    const auto lock = store.acquire_lock(1'800'000'000'000);
    if (!lock) {
        return 1;
    }
    write_file(root / ("result-" + std::string(id)), lock->is_busy() ? "busy" : "held");
    if (!lock->is_busy()) {
        wait_for_fixture([&] { return std::filesystem::exists(root / "release"); });
    }
    return 0;
}

TEST_CASE("cycle_lock_real_process_contenders_share_one_admission_and_release_on_exit") {
    const TempDir dir;
    LockChildren children(dir.path());
    for (std::size_t id = 0; id < 4; ++id) {
        children.spawn(id);
    }
    wait_for_fixture_files(dir.path(), "ready-", 4);
    write_file(dir.path() / "go", "go");
    wait_for_fixture_files(dir.path(), "result-", 4);

    std::vector<std::size_t> winners;
    for (std::size_t id = 0; id < 4; ++id) {
        if (read_file(dir.path() / ("result-" + std::to_string(id))) == "held") {
            winners.push_back(id);
        }
    }
    REQUIRE(winners.size() == 1);
    const FileStateStore store(watchdog_paths(dir.path()));
    const auto blocked = store.acquire_lock(1'800'000'000'000);
    REQUIRE(blocked.has_value());
    CHECK(blocked->is_busy());

    children.kill_and_reap(winners.front());
    {
        const auto next = store.acquire_lock(1'800'000'000'000);
        REQUIRE(next.has_value());
        CHECK_FALSE(next->is_busy());
    }
    CHECK(std::filesystem::is_regular_file(store.paths().root / "cycle.lock"));
    write_file(dir.path() / "release", "release");
}

TEST_CASE("cycle_lock_legacy_marker_is_never_reclaimed_even_when_old") {
    const TempDir dir;
    const FileStateStore store(watchdog_paths(dir.path()));
    const auto legacy = store.paths().lock_dir;
    std::filesystem::create_directories(legacy);
    write_file(legacy / "pid", "legacy-namespace-pid");
    const std::array<timespec, 2> old{{{1, 0}, {1, 0}}};
    REQUIRE(::utimensat(AT_FDCWD, legacy.c_str(), old.data(), 0) == 0);
    const auto inode = metadata(legacy).st_ino;
    const auto lock = store.acquire_lock(1'800'000'000'000);
    REQUIRE(lock.has_value());
    CHECK(lock->is_busy());
    CHECK(metadata(legacy).st_ino == inode);
    CHECK(read_file(legacy / "pid") == "legacy-namespace-pid");
}

TEST_CASE("cycle_lock_old_guard_never_deletes_a_replacement_inode") {
    const TempDir dir;
    const FileStateStore store(watchdog_paths(dir.path()));
    auto first_result = store.acquire_lock(1'800'000'000'000);
    REQUIRE(first_result.has_value());
    auto first = std::move(first_result).value();
    const auto path = store.paths().root / "cycle.lock";
    std::filesystem::rename(path, store.paths().root / "old-generation");
    const auto replacement = store.acquire_lock(1'800'000'000'000);
    REQUIRE(replacement.has_value());
    const auto inode = metadata(path).st_ino;
    first = WatchdogLock::unlocked();
    CHECK(metadata(path).st_ino == inode);
    const auto repeated = store.acquire_lock(1'800'000'000'000);
    REQUIRE(repeated.has_value());
    CHECK(repeated->is_busy());
}

TEST_CASE("cycle_lock_refuses_symlinks_nonregular_and_nonprivate_files") {
    const TempDir dir;
    const FileStateStore store(watchdog_paths(dir.path()));
    std::filesystem::create_directories(store.paths().root);
    const auto path = store.paths().root / "cycle.lock";
    const auto other = dir.path() / "other";
    write_file(other, "other");
    std::filesystem::create_symlink(other, path);
    CHECK_FALSE(store.acquire_lock(0).has_value());
    std::filesystem::remove(path);
    std::filesystem::create_directory(path);
    CHECK_FALSE(store.acquire_lock(0).has_value());
    std::filesystem::remove(path);
    write_file(path, "lock");
    REQUIRE(::chmod(path.c_str(), 0644) == 0);
    CHECK_FALSE(store.acquire_lock(0).has_value());
}

TEST_CASE("unknown_host_entries_and_updated_attempt_fields_survive_state_writes") {
    const TempDir dir;
    const FileStateStore store(watchdog_paths(dir.path()));
    const auto fixture = parse(R"({
        "version":1,
        "hosts":{"vps":0,"future":{"z":1,"a":[true,null]}},
        "pins":{"team":"fixture-site"},
        "repairAttempts":{"vps:relay-errored":{"lastMs":2000,"runner":"vps","outcome":"failed",
            "consecutiveDecisionFailures":5,"decisionFailureAlerted":true,"future":42}},
        "credentialAlerts":{"valid":1000,"zero":0,"negative":-1,"bad":"1000"},
        "refreshAttempts":[]
    })");
    auto state = decode_watchdog_state(fixture, 3'000);
    REQUIRE(state.has_value());
    CHECK(state->hosts.vps.last_status == "pending");
    CHECK(state->hosts.mac.next_due_ms == 3'000);
    CHECK(state->pins.at("team") == "fixture-site");
    CHECK(state->credential_alerts == std::map<std::string, std::int64_t>{{"valid", 1'000}});
    CHECK(state->refresh_attempts.empty());
    record_repair_attempt(*state, HostId::vps, FixedRepairFault::relay_errored, 4'000, "vps", "deferred");
    REQUIRE(store.save(*state).has_value());
    const auto loaded = store.load(5'000);
    REQUIRE(loaded.has_value());
    CHECK(loaded->hosts.extra == state->hosts.extra);
    REQUIRE(loaded->repair_attempts.has_value());
    const auto& attempt = loaded->repair_attempts->at("vps:relay-errored");
    CHECK(attempt.last_ms == 4'000);
    CHECK(attempt.consecutive_decision_failures == 5);
    CHECK(attempt.decision_failure_alerted);
    REQUIRE(core::find(attempt.extra, "future") != nullptr);
    CHECK(*core::find(attempt.extra, "future") == Json(42));
}

TEST_CASE("state_and_validation_schema_errors_are_classified_independently") {
    const TempDir dir;
    const auto paths = watchdog_paths(dir.path());
    REQUIRE(fresh_state(1'000) == load_watchdog_state(paths, 1'000).value());
    const auto unsupported = decode_watchdog_state(parse(R"({"version":2})"), 1'000);
    REQUIRE_FALSE(unsupported.has_value());
    CHECK(unsupported.error().kind == StateErrorKind::unsupported_version);
    CHECK(unsupported.error().version == 2);
    const auto missing_hosts = decode_watchdog_state(parse(R"({"version":1,"hosts":[]})"), 1'000);
    REQUIRE_FALSE(missing_hosts.has_value());
    CHECK(missing_hosts.error().kind == StateErrorKind::missing_hosts);
    const auto bad_field = decode_watchdog_state(
        parse(R"({"version":1,"hosts":{"mac":{"updateFailures":4294967296}}})"), 1'000);
    REQUIRE_FALSE(bad_field.has_value());
    CHECK(bad_field.error().kind == StateErrorKind::json);

    std::filesystem::create_directories(paths.root);
    write_file(paths.state_file, "{ broken");
    const auto bad_state = load_watchdog_state(paths, 1'000);
    REQUIRE_FALSE(bad_state.has_value());
    CHECK(bad_state.error().kind == StateErrorKind::json);
    write_file(paths.state_file, "\xFF");
    const auto bad_encoding = load_watchdog_state(paths, 1'000);
    REQUIRE_FALSE(bad_encoding.has_value());
    CHECK(bad_encoding.error().kind == StateErrorKind::io);
    CHECK(bad_encoding.error().io_error == std::errc::illegal_byte_sequence);

    write_file(paths.root / "validation.json", "{ broken");
    const auto bad_cache = read_validation_cache(paths.root);
    REQUIRE(bad_cache.has_value());
    CHECK(bad_cache->empty());
    write_file(paths.root / "validation.json", R"({
        "valid":{"sha256":"generation","class":"unknown","checkedMs":0,"httpStatus":65536},
        "invalid":{"sha256":"generation","class":"unrecognized","checkedMs":1},
        "bad-time":{"sha256":"generation","class":"valid","checkedMs":"now"}
    })");
    const auto cache = read_validation_cache(paths.root);
    REQUIRE(cache.has_value());
    CHECK(cache->size() == 1);
    const auto& entry = cache->at("valid");
    CHECK(entry.checked_ms == 0);
    CHECK(entry.classification == ValidationClass::unknown);
    CHECK_FALSE(entry.http_status.has_value());
}

TEST_CASE("atomic_state_save_refuses_a_symlink_without_rewriting_its_target") {
    const TempDir dir;
    const auto paths = watchdog_paths(dir.path());
    const auto target = dir.path() / "target.json";
    write_file(target, "unchanged");
    std::filesystem::create_directories(paths.root);
    std::filesystem::create_symlink(target, paths.state_file);
    const auto result = save_watchdog_state(paths, fresh_state(1'000));
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().kind == StateErrorKind::symlink_state);
    CHECK(std::filesystem::is_symlink(paths.state_file));
    CHECK(read_file(target) == "unchanged");
}

TEST_CASE("access_bindings_keep_the_primary_owner_and_discard_invalid_entries") {
    auto primary = binding();
    CHECK(primary.has_valid_shape());
    primary.owner_profile = *accounts::ProfileId::parse("team");
    CHECK_FALSE(primary.has_valid_shape());

    auto state = fresh_state(1'000);
    auto& owners = state.access_owners.emplace();
    owners.emplace("mac:primary", binding());
    owners.emplace("vps:primary", primary);
    owners.emplace("pi:team", binding());
    const auto reloaded = decode_watchdog_state(to_json(state), 2'000);
    REQUIRE(reloaded.has_value());
    REQUIRE(reloaded->access_owners.has_value());
    CHECK(reloaded->access_owners->size() == 1);
    CHECK(reloaded->access_owners->at("mac:primary") == binding());
}

TEST_CASE("invalid_utf8_cannot_replace_a_valid_state_or_cache") {
    const TempDir dir;
    const FileStateStore store(watchdog_paths(dir.path()));
    auto state = fresh_state(1'000);
    REQUIRE(store.save(state).has_value());
    auto cache = ValidationCache{
        {"cached", ValidationCacheEntry{"cached", ValidationClass::valid, 200, std::nullopt, 1'000}},
    };
    REQUIRE(store.save_validation_cache(cache).has_value());
    const auto state_before = read_file(store.paths().state_file);
    const auto cache_path = store.paths().root / "validation.json";
    const auto cache_before = read_file(cache_path);

    state.hosts.vps.last_status = "\xFF";
    const auto bad_state = store.save(state);
    REQUIRE_FALSE(bad_state.has_value());
    CHECK(bad_state.error().kind == StateErrorKind::json);
    CHECK(read_file(store.paths().state_file) == state_before);

    cache.at("cached").detail = "\xFF";
    const auto bad_cache = store.save_validation_cache(cache);
    REQUIRE_FALSE(bad_cache.has_value());
    CHECK(bad_cache.error().kind == StateErrorKind::json);
    CHECK(read_file(cache_path) == cache_before);
}

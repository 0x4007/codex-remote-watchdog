#include "fixtures.hpp"

#include "watchdog/credentials/access.hpp"
#include "watchdog/io/fd.hpp"

#include <chrono>
#include <fcntl.h>
#include <functional>
#include <future>
#include <memory>
#include <sys/file.h>
#include <sys/stat.h>

using namespace watchdog::credentials;
using namespace watchdog::core;
using namespace credentials_fixture;

namespace {

constexpr auto destination_target = ExecutionTarget::local_pi();

class CandidateRuntime final : public RuntimePort {
public:
    Result<HelperRun, RuntimeError> run_helper(ExecutionTarget, const HelperRequest&,
                                             std::chrono::milliseconds) override {
        FAIL("credential fixture must not spawn a helper");
        return RuntimeError::denied;
    }

    Result<HttpReply, RuntimeError> network(const NetworkRequest& request) override {
        const auto* candidate = std::get_if<network::UsageCandidate>(&request);
        REQUIRE(candidate);
        CHECK(candidate->profile() == profile());
        envelope = candidate->envelope();
        ++validation_calls;
        if (validated) {
            validated->set_value();
        }
        if (before_reply) {
            before_reply();
        }
        return HttpReply{200, bytes(R"({"plan_type":"plus","rate_limit":{}})"), {}, false};
    }

    Result<std::unique_ptr<RpcPort>, RuntimeError> rpc(const ProfileId&) override {
        FAIL("import fixture must not contact a daemon");
        return RuntimeError::denied;
    }

    Result<bool, RuntimeError> socket_state(const ProfileId& id) override {
        CHECK(id == profile());
        ++socket_calls;
        return false;
    }

    Result<ProcessOutput, RuntimeError> fixed_operation(const FixedOperation&) override {
        FAIL("credential fixture must not launch a process");
        return RuntimeError::denied;
    }

    std::optional<AccessEnvelope> envelope;
    std::size_t validation_calls = 0;
    std::size_t socket_calls = 0;
    std::promise<void>* validated = nullptr;
    std::function<void()> before_reply;
};

std::string file_text(const fs::path& path) {
    const auto file = read_regular_bytes(path);
    REQUIRE(file);
    return std::string(text(*file));
}

mode_t file_mode(const fs::path& path) {
    struct stat metadata {};
    REQUIRE(lstat(path.c_str(), &metadata) == 0);
    return metadata.st_mode & 0777U;
}

void add_file_backend(const fs::path& directory) {
    fs::create_directory(directory);
    write(directory / "config.toml", "cli_auth_credentials_store = \"file\"\n");
}

}  // namespace

TEST_CASE("promotion_refuses_symlink_and_cas_changes_without_writing") {
    const TempDir fixture;
    const auto destination = fixture.path / "auth.json";
    const auto target = fixture.path / "target.json";
    write(target, "original");
    fs::create_symlink(target, destination);
    const auto auth = project_access(native_store(NOW + 3'600'000), NOW);
    REQUIRE(auth);
    const auto leaf = auth_bytes(*auth);
    const auto account = account_hash(ACCOUNT);
    const auto symlink_result = promote_bytes(fixture.path, profile(), destination, {}, account, leaf);
    CHECK(symlink_result.code == PromoteCode::symlink_rejected);
    CHECK(file_text(target) == "original");

    const auto real = fixture.path / "real.json";
    write(real, "original");
    const auto cas = promote_bytes(fixture.path, profile(), real, std::string(64, '0'), account, leaf);
    CHECK(cas.code == PromoteCode::cas_mismatch);
    CHECK(file_text(real) == "original");
}

TEST_CASE("expected absence cannot replace a nonregular credential destination") {
    const TempDir fixture;
    const auto destination = fixture.path / "auth.json";
    REQUIRE(mkfifo(destination.c_str(), 0600) == 0);
    const auto auth = project_access(native_store(NOW + 3'600'000), NOW);
    REQUIRE(auth);
    const auto result = promote_bytes(fixture.path, profile(), destination, {}, account_hash(ACCOUNT),
                                      auth_bytes(*auth));
    CHECK(result.code == PromoteCode::write_failed);
    CHECK(result.detail == "destination credential is not a regular file");
    CHECK(fs::is_fifo(fs::symlink_status(destination)));
    CHECK_FALSE(fs::exists(fixture.path / "backups"));
}

TEST_CASE("the file backend requires valid TOML including Unicode string syntax") {
    const auto candidate = binding_for(native_store(NOW + 3'600'000));
    for (const bool valid : {false, true}) {
        const TempDir fixture;
        const auto directory = fixture.path / ".codex";
        add_file_backend(directory);
        const std::string fragment = valid ? "name = \"\"\"short\\\n  café\"\"\"\n" : "è = 1\n";
        write(directory / "config.toml", "cli_auth_credentials_store = \"file\"\n" + fragment);
        CandidateRuntime runtime;
        const auto result = import_shared_access(fixture.path, destination_target, profile(), std::nullopt,
                                                 candidate.binding.account_id_hash, candidate, runtime, NOW);
        REQUIRE(result.has_value() == valid);
        CHECK(runtime.validation_calls == (valid ? 1U : 0U));
        if (valid) CHECK(result->ok);
        else CHECK(result.error().detail == "native file credential backend is unproven");
    }
}

TEST_CASE("a bound external consumer accepts a new leaf only from its established owner") {
    const TempDir fixture;
    const auto path = fixture.path / ".codex-primary";
    add_file_backend(path);
    const auto auth_file = path / "auth.json";
    const auto id = profile();
    const auto original = binding_for(native_store(NOW + 3'600'000));
    const auto old_leaf = auth_bytes(*original.auth);
    write(auth_file, old_leaf);
    REQUIRE(write_access_binding(fixture.path, id, original.binding, false));

    const auto next = binding_for(native_store(NOW + 7'200'000));
    auto alternate = next;
    alternate.binding.owner_host = AccessOwnerHost::mac;
    CandidateRuntime runtime;
    const auto refused = import_shared_access(fixture.path, destination_target, id, original.binding.leaf_sha256,
        alternate.binding.account_id_hash, alternate, runtime, NOW);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().detail == "external destination owner is unproven or differs");
    CHECK(runtime.validation_calls == 0);
    CHECK(file_text(auth_file) == text(old_leaf));
    CHECK_FALSE(fs::exists(state_root(fixture.path) / "access-primary.pending.json"));

    const auto result = import_shared_access(fixture.path, destination_target, id, original.binding.leaf_sha256,
        next.binding.account_id_hash, next, runtime, NOW);
    REQUIRE(result.has_value());
    CHECK(result->ok);
    CHECK(result->result.code == PromoteCode::promoted);
    CHECK(result->result.previous_sha256 == original.binding.leaf_sha256);
    CHECK(result->result.sha256 == next.binding.leaf_sha256);
    REQUIRE(result->result.backup);
    CHECK(file_text(*result->result.backup) == text(old_leaf));
    CHECK(file_mode(*result->result.backup) == 0600U);
    CHECK(file_mode(auth_file) == 0600U);
    CHECK(runtime.validation_calls == 1);
    CHECK(runtime.socket_calls == 0);
    CHECK(runtime.envelope == next);
    CHECK_FALSE(fs::exists(fixture.path / ".codex"));
    CHECK(file_text(auth_file) == text(auth_bytes(*next.auth)));
    const auto inspected = inspect_profile(fixture.path, id);
    CHECK(inspected.exists);
    CHECK(inspected.auth_mode == "chatgptAuthTokens");
    CHECK(inspected.access_owner == next.binding);
}

TEST_CASE("concurrent imports preserve a single winning generation and owner binding") {
    using namespace std::chrono_literals;

    const TempDir fixture;
    const auto id = profile();
    const auto directory = fixture.path / ".codex";
    add_file_backend(directory);
    const auto first = binding_for(native_store(NOW + 3'600'000), AccessOwnerHost::vps);
    const auto second = binding_for(native_store(NOW + 7'200'000), AccessOwnerHost::mac);
    watchdog::io::UniqueFd held(open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    REQUIRE(held);
    REQUIRE(flock(held.get(), LOCK_EX) == 0);

    const auto run = [&](const AccessEnvelope& request, std::promise<void>& validated) {
        CandidateRuntime runtime;
        runtime.validated = &validated;
        return import_shared_access(fixture.path, destination_target, id, {}, request.binding.account_id_hash,
                                    request, runtime, NOW);
    };
    std::promise<void> first_validated;
    std::promise<void> second_validated;
    auto first_arrived = first_validated.get_future();
    auto second_arrived = second_validated.get_future();
    auto first_effect = std::async(std::launch::async, run, std::cref(first), std::ref(first_validated));
    auto second_effect = std::async(std::launch::async, run, std::cref(second), std::ref(second_validated));
    CHECK(first_arrived.wait_for(2s) == std::future_status::ready);
    CHECK(second_arrived.wait_for(2s) == std::future_status::ready);
    CHECK(first_effect.wait_for(150ms) == std::future_status::timeout);
    CHECK(second_effect.wait_for(150ms) == std::future_status::timeout);
    CHECK_FALSE(fs::exists(state_root(fixture.path) / "access-primary.pending.json"));
    held.reset();

    const auto first_result = first_effect.get();
    const auto second_result = second_effect.get();
    REQUIRE(first_result);
    REQUIRE(second_result);
    REQUIRE(first_result->ok != second_result->ok);
    const auto& winner = first_result->ok ? first : second;
    const auto& loser = first_result->ok ? *second_result : *first_result;
    CHECK(loser.result.code == PromoteCode::cas_mismatch);
    CHECK(loser.result.detail == "destination appeared after observation");
    CHECK(file_text(profile_path(fixture.path, id)) == text(auth_bytes(*winner.auth)));
    CHECK(read_access_binding(fixture.path, id, false) == winner.binding);
    CHECK(read_access_binding(fixture.path, id, true) == winner.binding);
}

TEST_CASE("import rechecks the established owner after candidate validation") {
    const TempDir fixture;
    const auto id = profile();
    const auto directory = fixture.path / ".codex";
    add_file_backend(directory);
    const auto original = binding_for(native_store(NOW + 3'600'000));
    const auto leaf = auth_bytes(*original.auth);
    write(directory / "auth.json", leaf);
    REQUIRE(write_access_binding(fixture.path, id, original.binding, false));

    auto alternate = original.binding;
    alternate.owner_host = AccessOwnerHost::mac;
    CandidateRuntime runtime;
    runtime.before_reply = [&] {
        REQUIRE(write_access_binding(fixture.path, id, alternate, false));
    };
    const auto request = binding_for(native_store(NOW + 7'200'000));
    const auto result = import_shared_access(fixture.path, destination_target, id, original.binding.leaf_sha256,
        request.binding.account_id_hash, request, runtime, NOW);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().detail == "external destination owner is unproven or differs");
    CHECK(runtime.validation_calls == 1);
    CHECK_FALSE(read_access_binding(fixture.path, id, true));
    CHECK(read_access_binding(fixture.path, id, false) == alternate);
    CHECK(file_text(directory / "auth.json") == text(leaf));
}

TEST_CASE("a missing primary requires an admissible registry directory and matching candidate") {
    const TempDir fixture;
    const auto id = profile();
    add_file_backend(fixture.path / ".codex");
    const auto retired_directory = state_root(fixture.path) / "retired-accounts";
    fs::create_directories(retired_directory);
    const auto marker = retired_directory / id.value();
    write(marker, "retired");
    const auto request = binding_for(native_store(NOW + 3'600'000));
    CandidateRuntime runtime;

    const auto retired = import_shared_access(fixture.path, destination_target, id, {}, request.binding.account_id_hash,
                                               request, runtime, NOW);
    REQUIRE_FALSE(retired.has_value());
    CHECK(runtime.validation_calls == 0);
    CHECK(runtime.socket_calls == 0);
    CHECK_FALSE(fs::exists(profile_path(fixture.path, id)));

    fs::remove(marker);
    const auto result = import_shared_access(fixture.path, destination_target, id, {}, request.binding.account_id_hash,
                                              request, runtime, NOW);
    REQUIRE(result);
    CHECK(result->ok);
    CHECK(runtime.validation_calls == 1);
    CHECK(runtime.socket_calls == 1);
    CHECK(runtime.envelope == request);
    CHECK(file_mode(profile_path(fixture.path, id)) == 0600U);
    CHECK(file_mode(state_root(fixture.path) / "access-primary.pending.json") == 0600U);
    CHECK(file_mode(state_root(fixture.path) / "access-primary.json") == 0600U);
    CHECK(read_access_binding(fixture.path, id, false) == request.binding);
    CHECK(read_access_binding(fixture.path, id, true) == request.binding);
}

TEST_CASE("promotion retains at most five private backups per profile") {
    const TempDir fixture;
    const auto id = profile();
    const auto path = fixture.path / "auth.json";
    std::optional<std::string> previous;
    for (int generation = 0; generation < 7; ++generation) {
        const auto store = native_store(NOW + 3'600'000 + generation * 1'000);
        const auto auth = project_access(store, NOW);
        REQUIRE(auth);
        const auto leaf = auth_bytes(*auth);
        const auto result = promote_bytes(fixture.path, id, path, previous, account_hash(ACCOUNT), leaf);
        REQUIRE(result.code == PromoteCode::promoted);
        CHECK(result.previous_sha256 == previous);
        CHECK(result.sha256 == sha256_hex(leaf));
        REQUIRE(result.backup.has_value() == previous.has_value());
        CHECK(file_mode(path) == 0600U);
        previous = result.sha256;
    }
    std::size_t count = 0;
    for (const auto& backup : fs::directory_iterator(fixture.path / "backups")) {
        CHECK(file_mode(backup.path()) == 0600U);
        CHECK(backup.path().filename().string().starts_with("primary-"));
        CHECK(backup.path().extension() == ".json");
        ++count;
    }
    CHECK(count == 5);
}

TEST_CASE("inspect uses discovered profiles and keeps the missing summary field set") {
    const TempDir fixture;
    const auto id = profile("team");
    const auto empty = inspect_profile(fixture.path, id);
    CHECK(serialize_json(to_json(empty)) ==
        R"({"profile":"team","exists":false,"mode":null,"sizeBytes":null,"sha256":null,"accountIdHash":null,"hasRefreshToken":false,"accessExpiresMs":null,"lastRefreshMs":null})");
    const auto store = native_store(NOW + 3'600'000);
    fs::create_directory(fixture.path / ".codex-team");
    const auto auth_file = profile_path(fixture.path, id);
    write(auth_file, store);
    REQUIRE(chmod(auth_file.c_str(), 0600) == 0);
    const auto present = inspect_profile(fixture.path, id);
    CHECK(present.exists);
    CHECK(present.mode == "600");
    CHECK(present.size_bytes == store.size());
    CHECK(present.sha256 == sha256_hex(store));
    CHECK(present.account_id_hash == account_hash(ACCOUNT));
    CHECK(present.user_id_hash == user_hash(USER));
    CHECK(present.has_refresh_token);
    CHECK(present.access_expires_ms == NOW + 3'600'000);
    CHECK(present.last_refresh_ms == parse_rfc3339_ms("2027-01-15T07:00:00.000Z"));
    CHECK(present.auth_mode == "chatgpt");
    CHECK_FALSE(present.access_owner);
    CHECK_FALSE(shared_profile(id));
}

TEST_CASE("a matching pending binding is recognized with an older committed binding") {
    const TempDir fixture;
    const auto id = profile();
    const auto original = binding_for(native_store(NOW + 3'600'000));
    const auto next = binding_for(native_store(NOW + 7'200'000));
    REQUIRE(write_access_binding(fixture.path, id, original.binding, false));
    REQUIRE(write_access_binding(fixture.path, id, next.binding, true));
    CHECK(inspect_access_binding(fixture.path, id, auth_bytes(*original.auth)) == original.binding);
    CHECK(inspect_access_binding(fixture.path, id, auth_bytes(*next.auth)) == next.binding);
    CHECK_FALSE(inspect_access_binding(fixture.path, profile("pavlovcik"), auth_bytes(*next.auth)));
}

#include "../platform/fixtures.hpp"
#include "../../src/broker/fixed_internal.hpp"
#include "watchdog/platform/digest.hpp"

namespace watchdog::platform::tests {
namespace {
namespace fx = core::fixed;
constexpr auto runtime_script = R"(#!/bin/sh
printf '%s\n' "$WATCHDOG_GATEWAY_RELEASE" > "$HOME/bridge-release.log"
printf '%s\n' "$@" > "$HOME/bridge-args.log"
exit 0
)";

struct Gateway {
    TempDir tmp;
    fs::path home = tmp.path / "home";
    fs::path repo = tmp.path / "gateway";
    std::string sha = std::string(40, 'a');
    fs::path selected = repo / ".data/releases" / sha;
    fs::path runtime;
    fs::path current = repo / ".data/current";
    fs::path leaf = core::profile_path(home, id("primary"));
    core::NativeRelease release = fixture_release(tmp.path / "watchdog-release");
    WorkerGrant grant = grant_for_fixture(home, fixture_target(), PlatformRole::helper,
        verb(core::Verb::gateway_pool_repair), {home}, {home});
    fixed_detail::Executor executor{grant, release};

    Gateway() {
        write(leaf, R"({"tokens":{"account_id":"fixture"}})");
#ifdef __APPLE__
        const std::string os = "darwin";
#else
        const std::string os = "linux";
#endif
        write(repo / "ops/runtime-bunfig.toml", "", 0644);
        auto parent = repo / ".data/runtimes/bun" / (os + "-arm64");
        const auto initial = parent / "1.4.0-runtimehash/bun";
        write(initial, runtime_script, 0755);
        const auto hash = sha256_path(initial);
        REQUIRE(hash);
        runtime = parent / ("1.4.0-" + *hash) / "bun";
        fs::create_directories(runtime.parent_path());
        fs::rename(initial, runtime);
        const core::Json manifest = core::JsonObject{
            {"schema", 3}, {"git_sha", sha}, {"platform", os}, {"architecture", "arm64"},
            {"native_kv", core::JsonObject{}}, {"runtime", core::JsonObject{
                {"version", "1.4.0"}, {"platform", os}, {"arch", "arm64"}, {"binarySha256", *hash}}}};
        write(selected / ".uos-release.json", core::serialize_json(manifest));
        fs::create_symlink(selected, current);
        write(repo / ".data/kv-bun.sqlite3", "fixture-database", 0644);
        write(release.root / "ops/gateway-repair-bridge.mjs", "fixture-bridge", 0644);
    }
};

TEST_CASE("external_repair_uses_pinned_bun_fixed_leaf_and_bridge") {
    Gateway f;
    const auto out = f.executor.repair_gateway({id("primary"), 120'000}, f.repo);
    REQUIRE(out);
    CHECK(out->code == 0);
    const auto args = read(f.home / "bridge-args.log");
    for (const std::string& value : std::vector<std::string>{
             "--auth-json", f.leaf.string(), "--kv", "kv-bun.sqlite3", "--apply", "--json"}) {
        CHECK(args.find(value) != std::string::npos);
    }
    CHECK(read(f.home / "bridge-release.log").find(".data/releases/") != std::string::npos);
}

TEST_CASE("external_repair_refuses_non_external_profiles") {
    Gateway f;
    auto out = f.executor.repair_gateway({id("pavlovcik"), 120'000}, f.repo);
    REQUIRE_FALSE(out);
    CHECK(out.error() == core::RuntimeError::invalid_request);
}

TEST_CASE("selector_escape_is_refused") {
    TempDir tmp;
    fs::create_directories(tmp.path / ".data/releases");
    fs::create_symlink("/tmp", tmp.path / ".data/current");
    CHECK_FALSE(fixed_detail::gateway_release(tmp.path));
}

TEST_CASE("relative_selector_reaches_only_the_pinned_external_bridge") {
    Gateway f;
    fs::remove(f.current);
    fs::create_symlink(fs::path("releases") / f.sha, f.current);
    auto out = f.executor.repair_gateway({id("primary"), 120'000}, f.repo);
    REQUIRE(out);
    CHECK(out->code == 0);
    CHECK(read(f.home / "bridge-release.log") == fs::canonical(f.selected).string() + "\n");
    write(f.runtime, "tampered runtime", 0755);
    out = f.executor.repair_gateway({id("primary"), 120'000}, f.repo);
    REQUIRE_FALSE(out);
    CHECK(out.error() == core::RuntimeError::invalid_request);
    fs::create_directories(f.repo / "outside");
    fs::create_directories(f.selected / "nested");
    fs::create_symlink(f.repo / "outside", f.repo / ".data/releases/escaped");
    for (const auto& target : std::vector<fs::path>{
             "/tmp", "../outside", "releases/escaped", fs::path("releases") / f.sha / "nested"}) {
        fs::remove(f.current);
        fs::create_symlink(target, f.current);
        CHECK_FALSE(fixed_detail::gateway_release(f.repo));
    }
}
}  // namespace
}  // namespace watchdog::platform::tests

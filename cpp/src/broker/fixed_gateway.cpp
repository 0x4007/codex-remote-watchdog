#include "fixed_internal.hpp"
#include "watchdog/platform/digest.hpp"

#include <algorithm>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>

namespace watchdog::platform::fixed_detail {
namespace {

bool regular_owned(const fs::path& path) {
    struct stat info{};
    return ::lstat(path.c_str(), &info) == 0 && S_ISREG(info.st_mode) &&
           info.st_uid == ::geteuid() && (info.st_mode & 0022) == 0;
}

bool lower_hex(std::string_view text, std::size_t size) {
    return text.size() == size && std::ranges::all_of(text, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

const std::string* string_field(const core::Json& object, std::string_view key) {
    auto* field = object.get(key);
    return field ? field->as_string() : nullptr;
}
}  // namespace

Result<fs::path> gateway_release(const fs::path& root) {
    const auto current = root / ".data/current";
    std::error_code ec;
    const auto target = fs::read_symlink(current, ec);
    if (ec) return Error::invalid_request;
    const auto selected = fs::canonical(current.parent_path() / target, ec);
    if (ec) return Error::invalid_request;
    const auto releases = fs::canonical(root / ".data/releases", ec);
    if (ec || selected.parent_path() != releases) return Error::invalid_request;
    return selected;
}

Result<Output> Executor::repair_gateway(const core::fixed::ExternalOnlyGatewayPoolRepair& op,
                                        const fs::path& repo) const {
    if (op.profile.value() != "primary") return Error::invalid_request;
    std::error_code ec;
    const auto root = fs::canonical(repo, ec);
    if (ec) return Error::invalid_request;
    const auto leaf = core::profile_path(grant.home(), op.profile);
    const auto database = root / ".data/kv-bun.sqlite3";
    if (!regular_owned(leaf) || !regular_owned(database)) return Error::invalid_request;
    auto selected = gateway_release(root);
    if (!selected) return selected.error();
    std::ifstream file(*selected / ".uos-release.json", std::ios::binary);
    if (!file) return Error::invalid_request;
    auto manifest = core::parse_json(std::string{std::istreambuf_iterator<char>(file), {}});
    if (!manifest) return Error::invalid_request;
#ifdef __APPLE__
    constexpr std::string_view platform_name = "darwin";
#else
    constexpr std::string_view platform_name = "linux";
#endif
    const auto sha = selected->filename().string();
    const auto* git_sha = string_field(*manifest, "git_sha");
    const auto* platform = string_field(*manifest, "platform");
    const auto* architecture = string_field(*manifest, "architecture");
    const auto* schema = manifest->get("schema");
    const auto* kv = manifest->get("native_kv");
    if (!lower_hex(sha, 40) || !git_sha || *git_sha != sha || !platform ||
        *platform != platform_name || !architecture || *architecture != "arm64" ||
        !schema || schema->as_u64() != 3 || !kv || !kv->as_object()) return Error::invalid_request;
    const auto* runtime = manifest->get("runtime");
    if (!runtime || !runtime->as_object()) return Error::invalid_request;
    const auto* version = string_field(*runtime, "version");
    const auto* runtime_sha = string_field(*runtime, "binarySha256");
    if (!version || !runtime_sha || !lower_hex(*runtime_sha, 64)) return Error::invalid_request;
    const auto binary = root / ".data/runtimes/bun" / (std::string(platform_name) + "-arm64") /
                        (*version + "-" + *runtime_sha) / "bun";
    if (!regular_owned(binary)) return Error::invalid_request;
    const auto actual = sha256_path(binary);
    if (!actual || *actual != *runtime_sha) return Error::invalid_request;
    const auto config = root / "ops/runtime-bunfig.toml";
    const auto bridge = release.root / "ops/gateway-repair-bridge.mjs";
    if (!regular_owned(config) || !regular_owned(bridge)) return Error::invalid_request;
    Env env{{"HOME", grant.home().string()}, {"TMPDIR", "/tmp"}, {"LANG", "C"},
            {"WATCHDOG_GATEWAY_RELEASE", selected->string()}};
    Spec child{binary, {"--config=" + config.string(), "--no-env-file", "--no-install",
                        bridge.string(), "--apply", "--json", "--auth-json", leaf.string(),
                        "--kv", database.string()}, fixed_timeout(op), std::nullopt, output_limit,
               std::move(env)};
    return run_phase(op, Phase::main, child);
}

}  // namespace watchdog::platform::fixed_detail

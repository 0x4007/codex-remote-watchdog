#include "watchdog/platform/confinement.hpp"

#include "confinement_path.hpp"

#include <algorithm>
#include <utility>
#ifdef __APPLE__
#include <sys/stat.h>
#endif

namespace watchdog::platform::macos {

std::string_view profile_name(const WorkerGrant& grant) {
    using core::Verb;
    using core::VerbNeed;
    const auto has = [&](VerbNeed need) {
        return std::ranges::find(grant.needs(), need) != grant.needs().end();
    };
    const auto verb = grant.invocation() ? std::optional(grant.invocation()->verb()) : std::nullopt;
    if (grant.role() == PlatformRole::controller || has(VerbNeed::interpreter)) {
        return PROFILE_CREDENTIALS_WRITE;
    }
    if (verb == Verb::recover || verb == Verb::restart_daemon || verb == Verb::gateway_reload) {
        return PROFILE_STATE_WRITE;
    }
    if (has(VerbNeed::script_write)) {
        return PROFILE_GATEWAY_WRITE;
    }
    if (has(VerbNeed::script_root)) {
        return PROFILE_GATEWAY_READ;
    }
    if (has(VerbNeed::codex_credentials_write)) {
        return verb == Verb::config_ensure ? PROFILE_CONFIG_WRITE : PROFILE_CREDENTIALS_WRITE;
    }
    return PROFILE_READ;
}

#ifdef __APPLE__
namespace {

namespace fs = std::filesystem;

// The fixed launch agent is relevant only after the exact grant admitted it.
// A local metadata adapter keeps the same trust rule until the gateway module is ported.
bool trusted_gateway_plist(const fs::path& path) {
    struct stat info {};
    return lstat(path.c_str(), &info) == 0 && S_ISREG(info.st_mode) &&
           info.st_uid == GATEWAY_JOB_UID && (info.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

bool safe_parameter(std::string_view value) {
    return !value.empty() && std::ranges::none_of(value, [](unsigned char byte) {
        return byte < 0x20 || byte == 0x7f || byte == '"' || byte == '\\';
    });
}

}  // namespace

core::Result<SeatbeltPlan, std::string> plan(const WorkerGrant& grant, const fs::path& worker_path,
                                           const fs::path& release_path, const fs::path& policy_path) {
    constexpr std::string_view bad_file = "worker/profile is not a regular non-symlink file";
    constexpr std::string_view bad_directory = "policy/release root is not a regular non-symlink directory";
    auto worker = detail::canonical_object(worker_path, fs::file_type::regular, bad_file);
    if (!worker) {
        return worker.error();
    }
    auto release = detail::canonical_object(release_path, fs::file_type::directory, bad_directory);
    if (!release) {
        return release.error();
    }
    auto policy = detail::canonical_object(policy_path, fs::file_type::directory, bad_directory);
    if (!policy) {
        return policy.error();
    }
    auto profile = detail::canonical_object(*policy / profile_name(grant), fs::file_type::regular,
                                             bad_file);
    if (!profile) {
        return profile.error();
    }
    const auto& home = grant.home();
    const fs::path empty("/var/empty");
    const auto read = [&](const fs::path& path) {
        return std::ranges::find(grant.read_roots(), path) != grant.read_roots().end() ? path : empty;
    };
    const auto write = [&](const fs::path& path) {
        return std::ranges::find(grant.write_roots(), path) != grant.write_roots().end() ? path : empty;
    };
    const auto primary_profile = core::ProfileId::parse("primary").value();
    auto secondary_profile = core::ProfileId::parse("pavlovcik").value();
    if (const auto& call = grant.invocation(); grant.role() != PlatformRole::controller && call
        && call->profile() && call->profile() != primary_profile) {
        secondary_profile = *call->profile();
    }
    // The existing policy has one secondary-account slot. A selected command
    // uses it for that account while the all-profile grants retain Pavlovcik.
    const auto primary = grant.profile_config_home(primary_profile);
    const auto secondary = grant.profile_config_home(secondary_profile);
    const auto state = core::state_root(home);
    const auto daemon_log = primary / "app-server-daemon";
    auto gateway = empty;
    const bool on_mac = grant.target().remote_host() == core::HostId::mac;
    if (on_mac) {
        const auto& host = core::host_config(core::HostId::mac);
        const fs::path gateway_root(host.gateway_repo);
        const fs::path host_root(host.home);
        if (std::ranges::mismatch(gateway_root, host_root).in2 != host_root.end()) {
            return std::string("fixed gateway root is outside its host home");
        }
        gateway = home / gateway_root.lexically_relative(host_root);
    }
    const auto gateway_plist = home / "Library/LaunchAgents/com.ubiquity.ai.local.plist";
    using Parameter = std::pair<std::string_view, fs::path>;
    const std::array params{
        Parameter{"WORKER", *worker},
        Parameter{"RELEASE", *release},
        Parameter{"READ_PRIMARY", read(primary)},
        Parameter{"READ_PAVLOVCIK", read(secondary)},
        Parameter{"READ_STATE", read(state)},
        Parameter{"READ_DAEMON_LOG", read(daemon_log)},
        Parameter{"READ_GATEWAY", read(gateway)},
        Parameter{"READ_GATEWAY_PLIST", on_mac && read(gateway_plist) == gateway_plist &&
            trusted_gateway_plist(gateway_plist) ? gateway_plist : empty},
        Parameter{"WRITE_PRIMARY", write(primary)},
        Parameter{"WRITE_PAVLOVCIK", write(secondary)},
        Parameter{"WRITE_STATE", write(state)},
        Parameter{"WRITE_GATEWAY", write(gateway)},
    };
    std::vector<std::string> args{"-f", profile->string()};
    args.reserve(2 + params.size() * 2 + 1);
    for (const auto& [key, path] : params) {
        std::error_code error;
        const auto canonical = fs::canonical(path, error);
        if (error && !path.is_absolute()) {
            return std::string("sandbox parameter is not absolute");
        }
        const auto value = (error ? path : canonical).string();
        if (!safe_parameter(value)) {
            return std::string("unsafe Seatbelt parameter");
        }
        args.emplace_back("-D");
        args.emplace_back(std::string(key) + "=" + value);
    }
    args.push_back(worker->string());
    return SeatbeltPlan{fs::path(SANDBOX_EXEC), std::move(args), std::move(*profile)};
}
#else
core::Result<SeatbeltPlan, std::string> plan(const WorkerGrant&, const std::filesystem::path&,
                                           const std::filesystem::path&, const std::filesystem::path&) {
    return std::string("Seatbelt is unavailable on this target");
}
#endif

}  // namespace watchdog::platform::macos

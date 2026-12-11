#include "watchdog/io/ssh.hpp"

#include <algorithm>
#include <iterator>

namespace watchdog::io {
namespace {

using core::Verb;

bool safe_remote_token(std::string_view token, bool allow_slash) {
    return !token.empty() && token.front() != '-' &&
           std::ranges::all_of(token, [allow_slash](char byte) {
               return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
                      (byte >= '0' && byte <= '9') || byte == '@' || byte == '.' ||
                      byte == '_' || byte == '-' || (allow_slash && byte == '/');
           });
}

void append_vps_wrapper(std::vector<std::string>& argv, std::string_view home, Verb verb) {
    argv.insert(argv.end(), {
        "systemd-run", "--user", "--wait", "--pipe", "--collect",
        "--property=PrivateUsers=yes", "--property=ProtectSystem=strict",
        "--property=ProtectHome=read-only",
    });
    for (const auto& path : vps_wrapper_write_paths(home, verb)) {
        argv.push_back("--property=ReadWritePaths=-" + path);
    }
    argv.push_back("--setenv=HOME=" + std::string(home));
    argv.emplace_back("--");
}

}  // namespace

std::string_view message(SshError error) noexcept {
    switch (error) {
    case SshError::unsafe_target: return "SSH target contains unsafe characters";
    case SshError::unsafe_helper: return "helper path contains unsafe characters";
    case SshError::unsafe_argument: return "remote helper argument contains unsafe characters";
    case SshError::mixed_release_target: return "release target does not match the SSH host";
    }
    return {};
}

core::Result<std::vector<std::string>, SshError>
ssh_argv(core::HostId host, const core::ReleasePin& release,
         const core::HelperInvocation& invocation) {
    if (host != core::HostId::vps && host != core::HostId::mac) {
        return SshError::unsafe_target;
    }
    const auto& config = core::host_config(host);
    if (release.target() != core::native_target(host)) {
        return SshError::mixed_release_target;
    }
    if (!safe_remote_token(config.ssh_target, false)) {
        return SshError::unsafe_target;
    }
    auto helper = (core::release_root(config.home, release) / core::HELPER_PROGRAM).string();
    if (!safe_remote_token(helper, true)) {
        return SshError::unsafe_helper;
    }

    std::vector<std::string> argv;
    argv.emplace_back(SSH_PROGRAM);
    for (const auto arg : SSH_COMMON_ARGS) {
        argv.emplace_back(arg);
    }
    argv.emplace_back(config.ssh_target);
    if (host == core::HostId::vps && vps_wrapped(invocation.verb())) {
        append_vps_wrapper(argv, config.home, invocation.verb());
    }
    argv.push_back(std::move(helper));

    auto args = invocation.remote_args();
    for (std::size_t index = 0; index < args.size(); ++index) {
        const auto& arg = args[index];
        const bool absence_sentinel = index == 2 && arg == "-" &&
            invocation.verb() == Verb::import_profile && !invocation.expected_sha256();
        if (!absence_sentinel && !safe_remote_token(arg, false)) {
            return SshError::unsafe_argument;
        }
    }
    argv.insert(argv.end(), std::make_move_iterator(args.begin()), std::make_move_iterator(args.end()));
    return argv;
}

bool vps_wrapped(Verb verb) noexcept {
    switch (verb) {
    case Verb::inspect:
    case Verb::probe:
    case Verb::cycle:
    case Verb::validate:
    case Verb::validate_all:
    case Verb::export_profile:
    case Verb::logs:
    case Verb::gateway_pool_repair:
        return true;
    default:
        return false;
    }
}

std::vector<std::string> vps_wrapper_write_paths(std::string_view home, Verb verb) {
    const std::string root(home);
    switch (verb) {
    case Verb::probe:
    case Verb::cycle:
        return {root + "/.codex/app-server-control/app-server-control.sock"};
    case Verb::gateway_pool_repair:
        return {root + "/repos/ubiquity/ai.ubq.fi/.data", root + "/.codex",
                root + "/.codex-pavlovcik", root + "/.local/state/codex-remote-watchdog"};
    default:
        return {};
    }
}

}  // namespace watchdog::io

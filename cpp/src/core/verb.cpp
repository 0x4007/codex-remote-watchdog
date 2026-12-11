#include "watchdog/core/verb.hpp"

#include "detail.hpp"

#include <algorithm>
#include <charconv>
#include <system_error>
#include <utility>

namespace watchdog::core {
namespace {

using namespace std::string_view_literals;

constexpr std::array need_tokens{
    std::pair{VerbNeed::codex_credentials_read, "codexCredentialsRead"sv},
    std::pair{VerbNeed::codex_credentials_write, "codexCredentialsWrite"sv},
    std::pair{VerbNeed::socket, "socket"sv},
    std::pair{VerbNeed::profile_sockets, "profileSockets"sv},
    std::pair{VerbNeed::loopback, "loopback"sv},
    std::pair{VerbNeed::codex_binary, "codexBinary"sv},
    std::pair{VerbNeed::interpreter, "interpreter"sv},
    std::pair{VerbNeed::ssh, "ssh"sv},
    std::pair{VerbNeed::chatgpt, "chatgpt"sv},
    std::pair{VerbNeed::script_root, "scriptRoot"sv},
    std::pair{VerbNeed::script_write, "scriptWrite"sv},
    std::pair{VerbNeed::service_tools, "serviceTools"sv},
    std::pair{VerbNeed::service_read, "serviceRead"sv},
    std::pair{VerbNeed::process_table, "processTable"sv},
    std::pair{VerbNeed::launcher, "launcher"sv},
};

bool uses_only_profile(Verb verb) noexcept {
    return verb == Verb::validate || verb == Verb::refresh_profile || verb == Verb::export_profile;
}

std::optional<std::uint16_t> parse_lines(std::string_view text) {
    if (text.starts_with('+')) {
        text.remove_prefix(1);
    }
    std::uint16_t lines = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), lines);
    if (error != std::errc{} || end != text.data() + text.size()) {
        return std::nullopt;
    }
    return lines;
}

}  // namespace

std::string_view as_str(Verb verb) noexcept {
    switch (verb) {
    case Verb::inspect: return "inspect";
    case Verb::probe: return "probe";
    case Verb::cycle: return "cycle";
    case Verb::validate: return "validate";
    case Verb::validate_all: return "validate-all";
    case Verb::refresh_profile: return "refresh-profile";
    case Verb::adopt: return "adopt";
    case Verb::export_profile: return "export";
    case Verb::import_profile: return "import";
    case Verb::recover: return "recover";
    case Verb::restart_daemon: return "restart-daemon";
    case Verb::logs: return "logs";
    case Verb::update: return "update";
    case Verb::config_ensure: return "config-ensure";
    case Verb::gateway_reload: return "gateway-reload";
    case Verb::gateway_pool: return "gateway-pool";
    case Verb::gateway_pool_repair: return "gateway-pool-repair";
    case Verb::gateway_ensure: return "gateway-ensure";
    case Verb::gateway_restart: return "gateway-restart";
    }
    return {};
}

std::string_view as_str(VerbNeed need) noexcept {
    for (const auto& [kind, token] : need_tokens) {
        if (kind == need) {
            return token;
        }
    }
    return {};
}

std::optional<Verb> parse_verb(std::string_view text) noexcept {
    for (const auto verb : ALL_VERBS) {
        if (as_str(verb) == text) {
            return verb;
        }
    }
    return std::nullopt;
}

std::optional<VerbNeed> parse_verb_need(std::string_view text) noexcept {
    for (const auto& [kind, token] : need_tokens) {
        if (token == text) {
            return kind;
        }
    }
    return std::nullopt;
}

std::span<const VerbNeed> verb_needs(Verb verb) noexcept {
    using enum VerbNeed;
    static constexpr std::array read_needs{codex_credentials_read};
    static constexpr std::array usage_needs{codex_credentials_read, chatgpt};
    static constexpr std::array probe_needs{
        codex_credentials_read, socket, loopback, chatgpt, codex_binary,
    };
    static constexpr std::array cycle_needs{
        codex_credentials_read, socket, loopback, codex_binary, service_read,
    };
    static constexpr std::array refresh_needs{
        codex_credentials_read, codex_credentials_write, socket, profile_sockets, codex_binary,
    };
    static constexpr std::array adopt_needs{
        codex_credentials_read, codex_credentials_write, socket, profile_sockets,
    };
    static constexpr std::array import_needs{
        codex_credentials_read, codex_credentials_write, chatgpt, socket, profile_sockets,
    };
    static constexpr std::array config_needs{codex_credentials_read, codex_credentials_write};
    static constexpr std::array restart_needs{
        codex_credentials_read, socket, codex_binary, process_table, launcher,
    };
    static constexpr std::array recover_needs{
        codex_credentials_read, socket, codex_binary, process_table, service_tools, launcher,
    };
    static constexpr std::array update_needs{codex_credentials_read, codex_binary, chatgpt};
    static constexpr std::array reload_needs{codex_credentials_read, loopback, script_root, service_tools};
    static constexpr std::array pool_needs{codex_credentials_read, loopback, script_root};
    static constexpr std::array pool_repair_needs{
        codex_credentials_read, codex_credentials_write, script_root, script_write, interpreter,
        loopback, chatgpt,
    };
    static constexpr std::array gateway_service_needs{service_read, service_tools};

    switch (verb) {
    case Verb::inspect:
    case Verb::logs: return read_needs;
    case Verb::export_profile:
    case Verb::validate:
    case Verb::validate_all: return usage_needs;
    case Verb::probe: return probe_needs;
    case Verb::cycle: return cycle_needs;
    case Verb::refresh_profile: return refresh_needs;
    case Verb::adopt: return adopt_needs;
    case Verb::import_profile: return import_needs;
    case Verb::config_ensure: return config_needs;
    case Verb::restart_daemon: return restart_needs;
    case Verb::recover: return recover_needs;
    case Verb::update: return update_needs;
    case Verb::gateway_reload: return reload_needs;
    case Verb::gateway_pool: return pool_needs;
    case Verb::gateway_pool_repair: return pool_repair_needs;
    case Verb::gateway_ensure:
    case Verb::gateway_restart: return gateway_service_needs;
    }
    return {};
}

Permissions permissions_for(Verb verb) noexcept {
    using enum VerbNeed;
    const auto needs = verb_needs(verb);
    const auto has = [&](VerbNeed need) { return std::ranges::find(needs, need) != needs.end(); };
    return {
        .read = has(codex_credentials_read),
        .write = has(codex_credentials_write),
        .net = has(chatgpt),
        .run = has(codex_binary),
        .profile_sockets = has(profile_sockets),
        .interpreter = has(interpreter),
        .ssh = has(ssh),
        .socket = has(socket),
        .loopback = has(loopback),
        .service_tools = has(service_tools),
        .service_read = has(service_read),
        .process_table = has(process_table),
        .launcher = has(launcher),
        .gateway_pool_repair = verb == Verb::gateway_pool_repair,
        .script_root = has(script_root),
        .script_write = has(script_write),
    };
}

std::string error_message(const InvocationError& error) {
    const auto verb = error.verb ? std::string(as_str(*error.verb)) : std::string{};
    switch (error.kind) {
    case InvocationErrorKind::unsupported_verb: return "unsupported helper operation";
    case InvocationErrorKind::unexpected_arguments: return "helper operation " + verb + " takes no arguments";
    case InvocationErrorKind::missing_arguments: return "helper operation " + verb + " is missing required arguments";
    case InvocationErrorKind::unknown_profile: return "unknown profile";
    case InvocationErrorKind::bad_expected_hash: return "bad expected hash";
    case InvocationErrorKind::bad_account_hash: return "bad account hash";
    case InvocationErrorKind::bad_log_count: return "invalid log line count";
    }
    return {};
}

namespace {

Result<HelperInvocation, InvocationError> parse_invocation(
    std::span<const std::string> argv,
    std::optional<std::span<const accounts::Profile>> active_profiles) {
    if (argv.empty()) {
        return InvocationError{InvocationErrorKind::unsupported_verb};
    }
    const auto verb = parse_verb(argv.front());
    if (!verb) {
        return InvocationError{InvocationErrorKind::unsupported_verb};
    }
    const auto args = argv.subspan(1);
    if (uses_only_profile(*verb) || *verb == Verb::import_profile) {
        const auto profile = args.empty() ? std::nullopt : ProfileId::parse(args.front());
        if (!profile) {
            return InvocationError{InvocationErrorKind::unknown_profile};
        }
        if (active_profiles && std::ranges::none_of(*active_profiles, [&](const auto& entry) {
                return !entry.retired && entry.id == *profile;
            })) {
            return InvocationError{InvocationErrorKind::unknown_profile};
        }
        // The Rust parser consumes only the first argument for these three
        // verbs. Canonical invocation argv contains that profile alone.
        if (*verb != Verb::import_profile) {
            return HelperInvocation::make(*verb, *profile);
        }
        if (args.size() < 2) {
            return InvocationError{InvocationErrorKind::missing_arguments, verb};
        }
        const auto expected = args[1] == "-" ? std::nullopt : std::optional{args[1]};
        if (expected && !detail::is_lower_hex(*expected, 64)) {
            return InvocationError{InvocationErrorKind::bad_expected_hash};
        }
        if (args.size() < 3) {
            return InvocationError{InvocationErrorKind::missing_arguments, verb};
        }
        auto invocation = HelperInvocation::make_import(*profile, expected, args[2]);
        if (invocation && args.size() != 3) {
            return InvocationError{InvocationErrorKind::unexpected_arguments, verb};
        }
        return invocation;
    }
    if (*verb == Verb::logs && args.size() == 1) {
        if (const auto lines = parse_lines(args.front())) {
            return HelperInvocation::make_logs(*lines);
        }
        return InvocationError{InvocationErrorKind::bad_log_count};
    }
    if (!args.empty()) {
        return InvocationError{InvocationErrorKind::unexpected_arguments, verb};
    }
    return HelperInvocation::make(*verb);
}

}  // namespace

Result<HelperInvocation, InvocationError> HelperInvocation::parse(std::span<const std::string> argv) {
    return parse_invocation(argv, std::nullopt);
}

Result<HelperInvocation, InvocationError> HelperInvocation::parse(
    std::span<const std::string> argv, std::span<const accounts::Profile> active_profiles) {
    return parse_invocation(argv, active_profiles);
}

Result<HelperInvocation, InvocationError> HelperInvocation::make(Verb verb) {
    if (as_str(verb).empty()) {
        return InvocationError{InvocationErrorKind::unsupported_verb};
    }
    if (uses_only_profile(verb) || verb == Verb::import_profile) {
        return InvocationError{InvocationErrorKind::unknown_profile};
    }
    if (verb == Verb::logs) {
        return make_logs(40);
    }
    return HelperInvocation{verb};
}

Result<HelperInvocation, InvocationError> HelperInvocation::make(Verb verb, ProfileId profile) {
    if (!uses_only_profile(verb)) {
        return InvocationError{InvocationErrorKind::unexpected_arguments, verb};
    }
    HelperInvocation invocation{verb};
    invocation.profile_.emplace(std::move(profile));
    return invocation;
}

Result<HelperInvocation, InvocationError> HelperInvocation::make_import(
    ProfileId profile, std::optional<std::string> expected_sha256, std::string account_hash) {
    if (expected_sha256 && !detail::is_lower_hex(*expected_sha256, 64)) {
        return InvocationError{InvocationErrorKind::bad_expected_hash};
    }
    if (!detail::is_lower_hex(account_hash, 16)) {
        return InvocationError{InvocationErrorKind::bad_account_hash};
    }
    HelperInvocation invocation{Verb::import_profile};
    invocation.profile_.emplace(std::move(profile));
    invocation.expected_sha256_ = std::move(expected_sha256);
    invocation.account_hash_ = std::move(account_hash);
    return invocation;
}

Result<HelperInvocation, InvocationError> HelperInvocation::make_logs(std::uint16_t lines) {
    if (lines < 1 || lines > 200) {
        return InvocationError{InvocationErrorKind::bad_log_count};
    }
    HelperInvocation invocation{Verb::logs};
    invocation.lines_ = lines;
    return invocation;
}

std::vector<std::string> HelperInvocation::remote_args() const {
    std::vector<std::string> args{std::string(as_str(verb_))};
    if (profile_) {
        args.push_back(profile_->value());
    }
    if (verb_ == Verb::import_profile) {
        args.push_back(expected_sha256_.value_or("-"));
        args.push_back(account_hash_.value());
    }
    if (lines_) {
        args.push_back(std::to_string(*lines_));
    }
    return args;
}

}  // namespace watchdog::core

#include "watchdog/gateway/listener.hpp"

#include "detail.hpp"
#include "watchdog/credentials/credentials.hpp"

#include <algorithm>
#include <sys/stat.h>

namespace watchdog::gateway {
namespace {

using detail::first_word;
using detail::next_line;
using detail::parse_integer;
using detail::trim;

std::optional<bool> listener_reachable(GatewayListenerState listener) {
    if (listener == GatewayListenerState::unknown) {
        return std::nullopt;
    }
    return listener == GatewayListenerState::ok;
}

GatewayEvaluation listener_ok(GatewayEvaluation evaluation) {
    evaluation.status = GatewayStatus::ok;
    evaluation.detail.reset();
    if (evaluation.auth) {
        const auto& auth = *evaluation.auth;
        if (auth.state == GatewayAuthState::mismatch) {
            evaluation.status = GatewayStatus::auth_mismatch;
            evaluation.detail = auth.detail;
        } else if (auth.state == GatewayAuthState::unknown) {
            evaluation.detail = auth.detail.value_or("gateway auth status read was inconclusive");
        }
    }
    return evaluation;
}

bool loopback_address(std::string_view address) {
    while (address.starts_with('[')) {
        address.remove_prefix(1);
    }
    while (address.ends_with(']')) {
        address.remove_suffix(1);
    }
    return address.starts_with("127.") || address == "::1" || address == "localhost";
}

std::optional<std::string_view> daemon_socket_relative(std::string_view path) {
    for (const std::string_view prefix : {"/tmp/codex-daemon-", "/private/tmp/codex-daemon-"}) {
        if (path.starts_with(prefix)) {
            return path.substr(prefix.size());
        }
    }
    return std::nullopt;
}

void append_utf8(std::string& out, std::uint32_t codepoint) {
    if (codepoint <= 0x7f) {
        out.push_back(static_cast<char>(codepoint));
    } else if (codepoint <= 0x7ff) {
        out.push_back(static_cast<char>(0xc0 | (codepoint >> 6)));
        out.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
    } else if (codepoint <= 0xffff) {
        out.push_back(static_cast<char>(0xe0 | (codepoint >> 12)));
        out.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
    } else {
        out.push_back(static_cast<char>(0xf0 | (codepoint >> 18)));
        out.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
    }
}

std::optional<std::uint32_t> xml_entity(std::string_view entity) {
    if (entity == "amp") { return '&'; }
    if (entity == "lt") { return '<'; }
    if (entity == "gt") { return '>'; }
    if (entity == "quot") { return '"'; }
    if (entity == "apos") { return '\''; }
    if (entity.starts_with("#x") || entity.starts_with("#X")) {
        return parse_integer<std::uint32_t>(entity.substr(2), 16);
    }
    if (entity.starts_with('#')) {
        return parse_integer<std::uint32_t>(entity.substr(1));
    }
    return std::nullopt;
}

std::string xml_unescape(std::string_view value) {
    std::string result;
    result.reserve(value.size());
    for (auto start = value.find('&'); start != std::string_view::npos; start = value.find('&')) {
        result.append(value.substr(0, start));
        const auto end = value.find(';', start + 1);
        if (end == std::string_view::npos) {
            result.push_back('&');
            value.remove_prefix(start + 1);
            continue;
        }
        const auto decoded = xml_entity(value.substr(start + 1, end - start - 1));
        if (decoded && *decoded <= 0x10ffff && (*decoded < 0xd800 || *decoded > 0xdfff)) {
            append_utf8(result, *decoded);
        } else {
            result.append(value.substr(start, end - start + 1));
        }
        value.remove_prefix(end + 1);
    }
    result.append(value);
    return result;
}

std::string_view strip_toml_comment(std::string_view line) {
    bool in_string = false;
    bool escaped = false;
    for (std::size_t index = 0; index < line.size(); ++index) {
        const auto byte = line[index];
        if (escaped) {
            escaped = false;
        } else if (byte == '\\' && in_string) {
            escaped = true;
        } else if (byte == '"') {
            in_string = !in_string;
        } else if (byte == '#' && !in_string) {
            return line.substr(0, index);
        }
    }
    return line;
}

void replace_text(std::string& value, std::string_view needle, std::string_view replacement) {
    auto index = value.find(needle);
    while (index != std::string::npos) {
        value.replace(index, needle.size(), replacement);
        index = value.find(needle, index + replacement.size());
    }
}

std::optional<std::string> toml_scalar(std::string_view value) {
    value = trim(value);
    if (value.size() < 2) {
        return std::nullopt;
    }
    const auto quote = value.front();
    if ((quote != '"' && quote != '\'') || value.back() != quote) {
        return std::nullopt;
    }
    std::string inner(value.substr(1, value.size() - 2));
    if (quote == '"') {
        replace_text(inner, "\\\"", "\"");
        replace_text(inner, "\\\\", "\\");
    }
    return inner;
}

}  // namespace

GatewayAuthFacts classify_gateway_auth(std::optional<std::uint16_t> status,
                                       GatewayAuthExpectation expected) {
    GatewayAuthFacts result{expected, GatewayAuthState::unknown, status, {}, {}};
    if (!status) {
        result.detail = "gateway auth status read was inconclusive";
    } else if (*status == 401 || *status == 403) {
        if (expected == GatewayAuthExpectation::auth_required) {
            result.state = GatewayAuthState::ok;
        } else {
            result.state = GatewayAuthState::mismatch;
            result.detail = "loopback request required a credential; local no-auth was expected";
        }
    } else if (*status == 200) {
        if (expected == GatewayAuthExpectation::local_no_auth) {
            result.state = GatewayAuthState::ok;
        } else {
            result.state = GatewayAuthState::mismatch;
            result.detail = "loopback request answered without a credential; authentication was expected";
        }
    } else {
        result.detail = "gateway auth status read returned HTTP " + std::to_string(*status);
    }
    return result;
}

std::pair<GatewayListenerState, std::optional<std::string>> classify_gateway_listener(
    const GatewayListenerFacts& facts, bool requires_lan_bind) {
    if (!facts.reachable) {
        return {GatewayListenerState::unknown, "gateway connect inconclusive"};
    }
    if (*facts.reachable) {
        if (!requires_lan_bind || facts.bind == GatewayBindScope::lan) {
            return {GatewayListenerState::ok, std::nullopt};
        }
        if (facts.bind == GatewayBindScope::loopback) {
            return {GatewayListenerState::loopback_only,
                    "listener is loopback-only; the Mac gateway must be LAN-facing"};
        }
        return {GatewayListenerState::unknown, "listener answers but the bind scope is not provable"};
    }
    if (facts.bind == GatewayBindScope::absent) {
        return {GatewayListenerState::absent, facts.refused
            ? "no listener on the gateway port (connection refused)" : "no listener on the gateway port"};
    }
    return {GatewayListenerState::unreachable, facts.refused
        ? "gateway port refused the connection" : "gateway port did not accept a connection"};
}

bool arguments_equal(std::span<const std::string> left, std::span<const std::string> right) {
    return std::ranges::equal(left, right);
}

bool job_failed_or_not_running(std::string_view state, std::optional<std::int64_t> last_exit_code) {
    return state != "running" || (last_exit_code && *last_exit_code != 0);
}

std::string gateway_fingerprint(std::span<const std::string> loaded,
                                std::span<const std::string> on_disk) {
    const auto string_json = [](const auto& value) { return core::Json(value); };
    const core::Json record = core::JsonObject{
        {"endpoint", GATEWAY_ENDPOINT},
        {"plistPath", GATEWAY_PLIST_PATH},
        {"loadedArguments", detail::json_array(loaded, string_json)},
        {"onDiskArguments", detail::json_array(on_disk, string_json)},
    };
    return credentials::sha256_hex(core::serialize_json(record));
}

GatewayEvaluation evaluate_gateway(GatewayInput input) {
    GatewayEvaluation result{GatewayStatus::unknown, input.applicable, listener_reachable(input.listener),
        input.listener, std::move(input.auth), input.plist_trusted, {}, {}, false, {}, {}, {}, input.health};
    if (!input.host_match || !input.uid_match) {
        result.status = GatewayStatus::not_applicable;
        result.applicable = false;
        result.detail = input.host_match ? "helper uid mismatch" : "not the Mac host";
    } else if (!input.applicable) {
        result.detail = "active provider not determinable";
    } else if (!*input.applicable) {
        result.status = GatewayStatus::not_applicable;
        result.detail = "active provider is not the local uos gateway";
    } else if (input.listener == GatewayListenerState::ok) {
        return listener_ok(std::move(result));
    } else if (input.listener == GatewayListenerState::unknown) {
        result.detail = "gateway listener evidence inconclusive";
    } else if (input.listener == GatewayListenerState::loopback_only) {
        result.status = GatewayStatus::loopback_only;
        result.detail = "listener is loopback-only; the Mac gateway must be LAN-facing";
    } else if (input.plist_trusted != true || !input.on_disk_arguments) {
        result.status = GatewayStatus::unsafe_plist;
        result.detail = input.plist_detail.value_or("trusted on-disk definition unreadable");
    } else if (!input.loaded || !input.loaded->known || !input.loaded->arguments || !input.loaded->state) {
        result.status = GatewayStatus::job_unknown;
        result.detail = "loaded launchd definition not readable";
    } else if (input.loaded->plist_path != GATEWAY_PLIST_PATH) {
        result.status = GatewayStatus::job_unknown;
        result.detail = "loaded definition path mismatch";
    } else {
        const auto& loaded = *input.loaded;
        const auto& disk = *input.on_disk_arguments;
        const bool stale = !arguments_equal(*loaded.arguments, disk);
        const bool failed = job_failed_or_not_running(*loaded.state, loaded.last_exit_code);
        result.job_failed_or_not_running = failed;
        result.stale_definition = stale;
        result.recovery_eligible = stale && failed;
        if (result.recovery_eligible) {
            result.status = GatewayStatus::stale_definition;
            result.fingerprint = gateway_fingerprint(*loaded.arguments, disk);
            result.detail = "loaded arguments differ from the trusted on-disk plist";
        } else {
            result.status = GatewayStatus::unavailable;
            result.detail = stale ? "stale definition but the job is running"
                                  : "loaded definition matches the trusted on-disk plist";
        }
    }
    return result;
}

GatewayEvaluation evaluate_vps_gateway(GatewayListenerState listener,
                                      std::optional<GatewayAuthFacts> auth) {
    GatewayEvaluation result{GatewayStatus::unknown, true, listener_reachable(listener), listener,
        std::move(auth), {}, {}, {}, false, {}, {}, {}};
    if (listener == GatewayListenerState::ok) {
        return listener_ok(std::move(result));
    }
    if (listener == GatewayListenerState::unknown) {
        result.detail = "VPS gateway listener evidence inconclusive";
    } else {
        result.status = GatewayStatus::unavailable;
        result.detail = "VPS gateway listener is not reachable (report only; never restarted)";
    }
    return result;
}

GatewayEvaluation not_applicable_gateway() {
    return {GatewayStatus::not_applicable, false, {}, GatewayListenerState::unknown,
        {}, {}, {}, {}, false, {}, "no gateway target on this host", {}};
}

GatewayBindScope parse_listener_bind_scope(std::string_view text, std::uint16_t port) {
    constexpr std::string_view suffix = " (LISTEN)";
    auto scope = GatewayBindScope::absent;
    while (const auto line = next_line(text)) {
        const auto cleaned = trim(*line);
        const auto colon = cleaned.rfind(':');
        if (colon == std::string_view::npos || !cleaned.ends_with(suffix)) {
            continue;
        }
        auto port_text = cleaned.substr(colon + 1);
        if (!port_text.ends_with(suffix)) {
            continue;
        }
        port_text.remove_suffix(suffix.size());
        if (parse_integer<std::uint16_t>(trim(port_text)) != port) {
            continue;
        }
        if (!loopback_address(detail::last_word(cleaned.substr(0, colon)))) {
            return GatewayBindScope::lan;
        }
        scope = GatewayBindScope::loopback;
    }
    return scope;
}

GatewayJobFacts parse_launchctl_print(std::string_view text) {
    constexpr std::string_view state_prefix = "state = ";
    constexpr std::string_view path_prefix = "path = ";
    constexpr std::string_view exit_prefix = "last exit code = ";
    GatewayJobFacts facts{false, {}, {}, {}, {}};
    while (const auto line = next_line(text)) {
        const auto field = trim(*line);
        if (!facts.state && field.starts_with(state_prefix)) {
            facts.state = std::string(trim(field.substr(state_prefix.size())));
        }
        if (!facts.plist_path && field.starts_with(path_prefix)) {
            const auto path = trim(field.substr(path_prefix.size()));
            if (path.ends_with(".plist")) {
                facts.plist_path = std::string(path);
            }
        }
        if (!facts.last_exit_code && field.starts_with(exit_prefix)) {
            facts.last_exit_code = parse_integer<std::int64_t>(trim(field.substr(exit_prefix.size())));
        }
        if (!facts.arguments && field == "arguments = {") {
            std::vector<std::string> arguments;
            while (const auto argument = next_line(text)) {
                const auto value = trim(*argument);
                if (value == "}") {
                    facts.arguments = std::move(arguments);
                    break;
                }
                arguments.emplace_back(value);
            }
        }
    }
    facts.known = facts.state.has_value() && facts.arguments.has_value();
    return facts;
}

std::optional<std::vector<std::string>> parse_plist_program_arguments(std::string_view xml) {
    constexpr std::string_view key = "<key>ProgramArguments</key>";
    constexpr std::string_view array_open = "<array>";
    constexpr std::string_view string_open = "<string>";
    constexpr std::string_view string_close = "</string>";
    const auto key_at = xml.find(key);
    if (key_at == std::string_view::npos) {
        return std::nullopt;
    }
    const auto open_at = xml.find(array_open, key_at);
    if (open_at == std::string_view::npos) {
        return std::nullopt;
    }
    const auto body_start = open_at + array_open.size();
    const auto close_at = xml.find("</array>", body_start);
    if (close_at == std::string_view::npos) {
        return std::nullopt;
    }
    auto body = xml.substr(body_start, close_at - body_start);
    std::vector<std::string> args;
    for (auto start = body.find(string_open); start != std::string_view::npos;
         start = body.find(string_open)) {
        const auto value_start = start + string_open.size();
        const auto end = body.find(string_close, value_start);
        if (end == std::string_view::npos) {
            break;
        }
        args.push_back(xml_unescape(body.substr(value_start, end - value_start)));
        body.remove_prefix(end + string_close.size());
    }
    return args.empty() ? std::nullopt : std::optional(std::move(args));
}

PlistTrust inspect_trusted_plist(const std::filesystem::path& path, std::uint32_t owner_uid) {
    struct stat metadata {};
    if (::lstat(path.c_str(), &metadata) != 0) {
        return {false, "plist not readable"};
    }
    if (S_ISLNK(metadata.st_mode)) {
        return {false, "plist is a symlink"};
    }
    if (!S_ISREG(metadata.st_mode)) {
        return {false, "plist is not a regular file"};
    }
    if (metadata.st_uid != owner_uid) {
        return {false, "plist owner uid mismatch"};
    }
    if ((metadata.st_mode & 0022) != 0) {
        return {false, "plist is group/world-writable"};
    }
    return {true, std::nullopt};
}

std::optional<std::string> bound_socket_from_lsof(std::string_view output) {
    while (const auto line = next_line(output)) {
        if (line->starts_with('n')) {
            const auto path = first_word(line->substr(1));
            if (core::VerifiedSocketPath::make(std::filesystem::path(path))) {
                return std::string(path);
            }
        }
    }
    return std::nullopt;
}

bool valid_platform_pid(std::uint32_t pid) noexcept {
#if defined(__APPLE__)
    constexpr std::uint32_t max_pid = 99'999;
#else
    constexpr std::uint32_t max_pid = 4'194'304;
#endif
    return pid > 0 && pid <= max_pid;
}

std::optional<std::string> bound_socket_for_pid(std::string_view output, std::uint32_t expected_pid) {
    if (expected_pid == 0 || !core::valid_utf8(output)) {
        return std::nullopt;
    }
    std::optional<std::uint32_t> current_pid;
    std::optional<std::string> candidate;
    while (const auto line = next_line(output)) {
        if (line->starts_with('p')) {
            current_pid = parse_integer<std::uint32_t>(line->substr(1));
            continue;
        }
        if (!line->starts_with('n') || current_pid != expected_pid) {
            continue;
        }
        const auto path = first_word(line->substr(1));
        const auto suffix = daemon_socket_relative(path);
        if (!suffix) {
            continue;
        }
        const auto slash = suffix->find('/');
        const auto pid = parse_integer<std::uint32_t>(suffix->substr(0, slash));
        if (!pid || !valid_platform_pid(*pid) || !core::VerifiedSocketPath::make(std::filesystem::path(path))) {
            return std::nullopt;
        }
        if (candidate && *candidate != path) {
            return std::nullopt;
        }
        candidate = std::string(path);
    }
    return candidate;
}

std::optional<std::string> bound_socket_for_pid(
    std::span<const std::uint8_t> output, std::uint32_t expected_pid) {
    const auto text = output.empty()
        ? std::string_view{} : std::string_view(reinterpret_cast<const char*>(output.data()), output.size());
    return bound_socket_for_pid(text, expected_pid);
}

SocketRepairDecision socket_repair_target(
    bool published_serving, std::optional<std::string_view> published_target,
    std::optional<std::uint32_t> daemon_pid, std::optional<std::string_view> bound_socket) {
    if (published_serving) {
        return SocketRepairNoop{"published socket answers"};
    }
    if (!daemon_pid) {
        return SocketRepairNoop{"no daemon pid recorded"};
    }
    if (!bound_socket) {
        return SocketRepairNoop{"no bound control socket found for pid " + std::to_string(*daemon_pid)};
    }
    if (bound_socket == published_target) {
        return SocketRepairNoop{"the published socket already points at the running daemon"};
    }
    return SocketRepair{*daemon_pid, std::string(*bound_socket)};
}

std::optional<bool> active_provider_is_local_gateway(std::string_view text) {
    std::string_view section;
    std::optional<std::string> provider;
    std::optional<std::string> base_url;
    while (const auto raw = next_line(text)) {
        const auto line = trim(strip_toml_comment(*raw));
        if (line.starts_with('[')) {
            const auto end = line.find(']');
            section = end == std::string_view::npos ? std::string_view{} : line.substr(0, end);
            while (section.starts_with('[')) {
                section.remove_prefix(1);
            }
            section = trim(section);
            continue;
        }
        const auto equals = line.find('=');
        if (equals == std::string_view::npos) {
            continue;
        }
        auto value = toml_scalar(line.substr(equals + 1));
        if (!value) {
            continue;
        }
        const auto key = trim(line.substr(0, equals));
        if (section.empty() && key == "model_provider") {
            provider = std::move(value);
        } else if (section == "model_providers.uos" && key == "base_url") {
            base_url = std::move(value);
        }
    }
    if (!provider) {
        return std::nullopt;
    }
    if (*provider != "uos") {
        return false;
    }
    if (!base_url) {
        return std::nullopt;
    }
    auto endpoint = trim(*base_url);
    while (endpoint.ends_with('/')) {
        endpoint.remove_suffix(1);
    }
    return endpoint == GATEWAY_ENDPOINT;
}

}  // namespace watchdog::gateway

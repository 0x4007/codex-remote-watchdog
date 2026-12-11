#include "watchdog/helper/support.hpp"

#include "watchdog/credentials/credentials.hpp"
#include "watchdog/helper/helper.hpp"
#include "watchdog/io/fd.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <limits>
#include <thread>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace watchdog::helper {
namespace {

using namespace std::chrono_literals;
namespace fs = std::filesystem;

std::string_view bytes_view(std::span<const std::uint8_t> bytes) {
    return bytes.empty() ? std::string_view{}
                         : std::string_view{reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

std::optional<std::string> read_file(const fs::path& path) {
    io::UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd) {
        return std::nullopt;
    }
    std::string result;
    std::array<char, 4096> buffer{};
    for (;;) {
        const auto count = ::read(fd.get(), buffer.data(), buffer.size());
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return std::nullopt;
        }
        if (count == 0) {
            return result;
        }
        result.append(buffer.data(), static_cast<std::size_t>(count));
    }
}

fs::path daemon_pid_path(const HelperScope& scope) {
    return profile_home_for(scope, primary_profile()) / "app-server-daemon/app-server.pid";
}

std::optional<core::ProcessOutput> version_read(core::RuntimePort& runtime, core::VersionReadKind kind) {
    auto output = runtime.fixed_operation(core::fixed::VersionRead{kind});
    if (!output || output->timed_out || output->code != 0) {
        return std::nullopt;
    }
    return std::move(*output);
}

std::optional<std::int64_t> daemon_start_ms(const fs::path& pid_path) {
    if (const auto value = read_state_json(pid_path)) {
        const auto* identity = value->get("processIdentity");
        const auto seconds = pick_number(identity, "startSeconds");
        if (seconds && std::isfinite(*seconds) && *seconds > 0.0) {
            const auto ms = std::round(*seconds * 1'000.0);
            constexpr auto max = std::numeric_limits<std::int64_t>::max();
            return ms >= static_cast<double>(max) ? max : static_cast<std::int64_t>(ms);
        }
    }
    return credentials::file_mtime_ms(pid_path);
}

struct Utf8Character {
    char32_t value;
    std::size_t width;
    bool valid;
};

Utf8Character utf8_character(std::string_view input) {
    const auto lead = static_cast<unsigned char>(input.front());
    if (lead < 0x80U) {
        return {lead, 1, true};
    }
    if (lead < 0xc2U || lead > 0xf4U) {
        return {0xfffd, 1, false};
    }
    const std::size_t width = lead < 0xe0U ? 2U : (lead < 0xf0U ? 3U : 4U);
    char32_t value = lead & (0x7fU >> width);
    for (std::size_t index = 1; index < width; ++index) {
        if (index >= input.size()) {
            return {0xfffd, index, false};
        }
        const auto next = static_cast<unsigned char>(input[index]);
        if (next < 0x80U || next > 0xbfU ||
            (index == 1 && ((lead == 0xe0U && next < 0xa0U) || (lead == 0xedU && next >= 0xa0U) ||
                            (lead == 0xf0U && next < 0x90U) || (lead == 0xf4U && next >= 0x90U)))) {
            return {0xfffd, index, false};
        }
        value = (value << 6U) | (next & 0x3fU);
    }
    return {value, width, true};
}

bool unicode_whitespace(char32_t value) {
    return (value >= 0x09 && value <= 0x0d) || (value >= 0x2000 && value <= 0x200a) ||
           value == 0x20 || value == 0x85 || value == 0xa0 || value == 0x1680 || value == 0x2028 ||
           value == 0x2029 || value == 0x202f || value == 0x205f || value == 0x3000;
}

std::string unique_suffix() {
    static std::atomic<std::uint64_t> next{0};
    const auto since_epoch = std::chrono::system_clock::now().time_since_epoch();
    const auto nanos = std::max(std::chrono::nanoseconds::rep{0},
                                std::chrono::duration_cast<std::chrono::nanoseconds>(since_epoch).count());
    auto digits = std::to_string(nanos);
    auto carry = static_cast<unsigned int>(next.fetch_add(1, std::memory_order_relaxed) & 0xffffU);
    // Render the Rust 128-bit suffix as decimal using only standard integer types.
    for (auto digit = digits.rbegin(); digit != digits.rend(); ++digit) {
        carry += static_cast<unsigned int>(*digit - '0') << 16U;
        *digit = static_cast<char>('0' + carry % 10U);
        carry /= 10U;
    }
    return carry == 0 ? digits : std::to_string(carry) + digits;
}

std::error_code io_error() {
    return {errno, std::generic_category()};
}

const std::string* token_field(const core::Json& auth, std::string_view name) {
    const auto* tokens = auth.get("tokens");
    const auto* field = tokens ? tokens->get(name) : nullptr;
    return field ? field->as_string() : nullptr;
}

std::optional<std::string> refresh_digest(const core::Json& auth) {
    const auto* refresh = token_field(auth, "refresh_token");
    return refresh && !refresh->empty() ? std::optional{credentials::sha256_hex(*refresh)} : std::nullopt;
}

std::optional<std::uint64_t> complete_active_count(const core::Json& result) {
    const auto* cursor = result.get("nextCursor");
    if (cursor && !cursor->is_null()) {
        return std::nullopt;
    }
    const auto* data = result.get("data");
    const auto* threads = data ? data->as_array() : nullptr;
    if (!threads) {
        return std::nullopt;
    }
    std::uint64_t active = 0;
    for (const auto& thread : *threads) {
        const auto status = pick_string(thread.get("status"), "type");
        if (status == "active") {
            ++active;
        } else if (status != "idle" && status != "notLoaded") {
            return std::nullopt;
        }
    }
    return active;
}

}  // namespace

const core::ProfileId& primary_profile() {
    static const auto primary = core::ProfileId::parse("primary").value();
    return primary;
}

fs::path profile_home_for(const HelperScope& scope, const core::ProfileId& profile) {
    const auto* record = scope.profile(profile);
    return record ? record->config_home : core::profile_config_home(scope.home, profile);
}

fs::path profile_socket_for(const HelperScope& scope, const core::ProfileId& profile) {
    const auto* record = scope.profile(profile);
    return record ? record->socket_path : core::profile_socket(scope.home, profile);
}

std::optional<fs::path> resolve_codex_path(const HelperScope& scope) {
    std::vector<fs::path> candidates{
        scope.home / ".local/bin/codex",
        scope.home / ".codex/packages/standalone/current/bin/codex",
        "/usr/local/bin/codex",
        "/opt/homebrew/bin/codex",
    };
    if (const auto host = scope.target.remote_host()) {
        const auto paths = core::host_config(*host).codex;
        candidates.insert(candidates.end(), paths.begin(), paths.end());
    }
    for (const auto& candidate : candidates) {
        std::error_code error;
        if (fs::is_regular_file(fs::symlink_status(candidate, error))) {
            return candidate;
        }
    }
    return std::nullopt;
}

std::optional<std::string> cli_version(core::RuntimePort& runtime) {
    const auto output = version_read(runtime, core::VersionReadKind::cli);
    if (!output) {
        return std::nullopt;
    }
    if (auto version = credentials::parse_version_token(utf8_lossy(output->stdout_bytes))) {
        return version;
    }
    return credentials::parse_version_token(utf8_lossy(output->stderr_bytes));
}

std::optional<std::string> managed_codex_version(core::RuntimePort& runtime) {
    const auto output = version_read(runtime, core::VersionReadKind::managed_package);
    if (!output) {
        return std::nullopt;
    }
    const auto json = core::parse_json(bytes_view(output->stdout_bytes));
    const auto version = json ? pick_string(&*json, "managedCodexVersion") : std::nullopt;
    if (version && credentials::parse_version_token(*version) == version) {
        return version;
    }
    return std::nullopt;
}

std::optional<std::uint32_t> daemon_pid(const HelperScope& scope) {
    const auto value = read_state_json(daemon_pid_path(scope));
    const auto* field = value ? value->get("pid") : nullptr;
    const auto pid = field ? field->as_u64() : std::nullopt;
    if (!pid || *pid == 0 || *pid > std::numeric_limits<std::uint32_t>::max()) {
        return std::nullopt;
    }
    return static_cast<std::uint32_t>(*pid);
}

core::DaemonCredentialReport daemon_credential_report(const HelperScope& scope) {
    const auto* profile = scope.profile(primary_profile());
    const auto credential_mtime = profile && !profile->retired
                                      ? credentials::file_mtime_ms(profile->auth_path) : std::nullopt;
    const auto daemon_started = daemon_start_ms(daemon_pid_path(scope));
    return {daemon_started, credential_mtime, credentials::credential_is_stale(daemon_started, credential_mtime)};
}

RefreshInfo read_refresh_info(const fs::path& auth_path) {
    const auto bytes = credentials::read_regular_bytes(auth_path);
    if (!bytes) {
        return {};
    }
    const auto auth = core::parse_json(bytes_view(*bytes));
    auto digest = auth ? refresh_digest(*auth) : std::nullopt;
    if (!digest) {
        return {};
    }
    const auto* account = token_field(*auth, "account_id");
    const auto refreshed = pick_string(&*auth, "last_refresh");
    const auto identity = credentials::access_identity(*bytes);
    return {
        true,
        std::move(digest),
        account ? std::optional{*account} : std::nullopt,
        refreshed ? credentials::parse_rfc3339_ms(*refreshed) : std::nullopt,
        identity ? std::optional{identity->expires_ms} : std::nullopt,
    };
}

std::optional<std::string> refresh_digest_for(const fs::path& auth_path) {
    const auto bytes = credentials::read_regular_bytes(auth_path);
    if (!bytes) {
        return std::nullopt;
    }
    const auto auth = core::parse_json(bytes_view(*bytes));
    return auth ? refresh_digest(*auth) : std::nullopt;
}

std::optional<core::Json> rpc_or_null(core::RpcPort& session, std::string_view method, core::Json params) {
    auto response = session.request(method, std::move(params));
    return response ? std::optional{std::move(*response)} : std::nullopt;
}

std::optional<std::uint64_t> active_session_count(core::RuntimePort& runtime) {
    const auto state = runtime.socket_state(primary_profile());
    if (!state) {
        return std::nullopt;
    }
    if (!*state) {
        return 0;
    }
    auto session = runtime.rpc(primary_profile());
    if (!session || !(*session)->initialize({"codex-remote-watchdog-recovery", "1.0.0", std::nullopt})) {
        return std::nullopt;
    }
    const auto threads = rpc_or_null(**session, "thread/list", core::JsonObject{});
    const auto active = threads ? complete_active_count(*threads) : std::nullopt;
    (*session)->close();
    return active;
}

std::optional<bool> wait_socket_released(core::RuntimePort& runtime) {
    bool unknown = false;
    for (int attempt = 0; attempt < 20; ++attempt) {
        const auto state = runtime.socket_state(primary_profile());
        if (state && !*state) {
            return true;
        }
        unknown |= !state;
        if (attempt + 1 < 20) {
            std::this_thread::sleep_for(500ms);
        }
    }
    return unknown ? std::nullopt : std::optional{false};
}

std::string_view runtime_detail(core::RuntimeError error) noexcept {
    switch (error) {
    case core::RuntimeError::denied: return "operation capability denied";
    case core::RuntimeError::deadline: return "operation deadline exceeded";
    case core::RuntimeError::unresolved: return "operation backend unresolved";
    case core::RuntimeError::truncated: return "operation output was truncated";
    default: return "operation failed";
    }
}

core::Json nullable(const std::optional<std::string>& value) {
    return value ? core::Json(*value) : core::Json{};
}

std::optional<std::string> pick_string(const core::Json* source, std::string_view key) {
    const auto* field = source ? source->get(key) : nullptr;
    const auto* value = field ? field->as_string() : nullptr;
    return value ? std::optional{*value} : std::nullopt;
}

std::optional<double> pick_number(const core::Json* source, std::string_view key) {
    const auto* field = source ? source->get(key) : nullptr;
    return field ? field->as_f64() : std::nullopt;
}

std::string utf8_lossy(std::string_view text) {
    if (core::valid_utf8(text)) {
        return std::string(text);
    }
    std::string result;
    result.reserve(text.size());
    while (!text.empty()) {
        const auto character = utf8_character(text);
        result += character.valid ? text.substr(0, character.width) : std::string_view("\xef\xbf\xbd");
        text.remove_prefix(character.width);
    }
    return result;
}

std::string utf8_lossy(std::span<const std::uint8_t> bytes) {
    return utf8_lossy(bytes_view(bytes));
}

std::vector<std::string_view> split_whitespace(std::string_view text) {
    std::vector<std::string_view> words;
    std::size_t start = 0;
    for (std::size_t offset = 0; offset < text.size();) {
        const auto character = utf8_character(text.substr(offset));
        const auto next = offset + character.width;
        if (unicode_whitespace(character.value)) {
            if (offset > start) {
                words.push_back(text.substr(start, offset - start));
            }
            start = next;
        }
        offset = next;
    }
    if (start < text.size()) {
        words.push_back(text.substr(start));
    }
    return words;
}

std::string truncate_detail(std::string_view value, std::size_t limit) {
    std::size_t offset = 0;
    for (std::size_t count = 0; offset < value.size() && count < limit; ++count) {
        offset += utf8_character(value.substr(offset)).width;
    }
    return std::string(value.substr(0, offset));
}

std::optional<core::Json> read_state_json(const fs::path& path) {
    const auto bytes = read_file(path);
    if (!bytes) {
        return std::nullopt;
    }
    auto value = core::parse_json(*bytes);
    return value ? std::optional{std::move(*value)} : std::nullopt;
}

std::error_code prepare_private_dir(const fs::path& path) {
    std::error_code error;
    const auto status = fs::symlink_status(path, error);
    if (error && error != std::errc::no_such_file_or_directory) {
        return error;
    }
    if (fs::exists(status)) {
        return fs::is_directory(status) ? std::error_code{} : std::make_error_code(std::errc::invalid_argument);
    }
    fs::create_directories(path, error);
    if (error) {
        return error;
    }
    return ::chmod(path.c_str(), 0700) == 0 ? std::error_code{} : io_error();
}

std::error_code write_state_json(const fs::path& path, const core::Json& value) {
    const auto parent = path.has_parent_path() ? path.parent_path() : fs::path(".");
    if (const auto error = prepare_private_dir(parent)) {
        return error;
    }
    const auto bytes = core::serialize_json(core::sorted_json(value));
    const auto temp = parent / (".watchdog-state-" + unique_suffix() + ".tmp");
    io::UniqueFd fd(::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    if (!fd) {
        return io_error();
    }
    auto remaining = std::string_view(bytes);
    while (!remaining.empty()) {
        const auto count = ::write(fd.get(), remaining.data(), remaining.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            const auto error = count == 0 ? std::make_error_code(std::errc::io_error) : io_error();
            static_cast<void>(::unlink(temp.c_str()));
            return error;
        }
        remaining.remove_prefix(static_cast<std::size_t>(count));
    }
    if (::fchmod(fd.get(), 0600) != 0 || ::rename(temp.c_str(), path.c_str()) != 0) {
        const auto error = io_error();
        static_cast<void>(::unlink(temp.c_str()));
        return error;
    }
    return {};
}

fs::path state_file(const HelperScope& scope, std::string_view name) {
    return core::state_root(scope.home) / name;
}

std::optional<std::string_view> gateway_repo(const HelperScope& scope) {
    const auto host = scope.target.remote_host();
    return host ? std::optional{core::host_config(*host).gateway_repo} : std::nullopt;
}

std::uint32_t current_uid() noexcept {
    return static_cast<std::uint32_t>(::getuid());
}

}  // namespace watchdog::helper

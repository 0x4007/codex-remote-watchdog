#include "detail.hpp"

#include "watchdog/io/fd.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <limits>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace watchdog::credentials {
namespace {

namespace fs = std::filesystem;
using core::Json;
using core::JsonObject;
using io::UniqueFd;

std::error_code os_error() noexcept {
    return {errno, std::generic_category()};
}

std::error_code invalid_input() noexcept {
    return std::make_error_code(std::errc::invalid_argument);
}

fs::path binding_path(const fs::path& home, const core::ProfileId& profile, bool pending) {
    return core::state_root(home)
        / ("access-" + profile.value() + (pending ? ".pending.json" : ".json"));
}

enum class DirectoryState { usable, missing, refused };

DirectoryState owned_directory(const fs::path& path) {
    const UniqueFd descriptor(open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!descriptor) {
        return errno == ENOENT ? DirectoryState::missing : DirectoryState::refused;
    }
    struct stat metadata {};
    if (fstat(descriptor.get(), &metadata) != 0 || metadata.st_uid != geteuid()
        || (metadata.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return DirectoryState::refused;
    }
    return DirectoryState::usable;
}

std::string mode_string(mode_t permissions) {
    std::string value(3, '0');
    for (auto digit = value.rbegin(); digit != value.rend(); ++digit) {
        *digit = static_cast<char>('0' + (permissions & 7U));
        permissions >>= 3U;
    }
    return value;
}

core::Result<std::vector<std::uint8_t>, std::error_code> read_regular_at(
    int directory, const fs::path& name) {
    const UniqueFd descriptor(openat(directory, name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    struct stat metadata {};
    if (!descriptor || fstat(descriptor.get(), &metadata) != 0) {
        return os_error();
    }
    if (!S_ISREG(metadata.st_mode)) {
        return invalid_input();
    }
    std::vector<std::uint8_t> bytes;
    std::array<std::uint8_t, 8192> buffer{};
    for (;;) {
        const auto count = read(descriptor.get(), buffer.data(), buffer.size());
        if (count == 0) {
            return bytes;
        }
        if (count > 0) {
            bytes.insert(bytes.end(), buffer.begin(), buffer.begin() + count);
        } else if (errno != EINTR) {
            return os_error();
        }
    }
}

}  // namespace

Json to_json(const ProfileSummary& summary) {
    using detail::nullable;
    JsonObject fields{
        {"profile", summary.profile.value()}, {"exists", summary.exists},
        {"mode", nullable(summary.mode)}, {"sizeBytes", nullable(summary.size_bytes)},
        {"sha256", nullable(summary.sha256)}, {"accountIdHash", nullable(summary.account_id_hash)},
        {"hasRefreshToken", summary.has_refresh_token},
        {"accessExpiresMs", nullable(summary.access_expires_ms)},
        {"lastRefreshMs", nullable(summary.last_refresh_ms)},
    };
    if (summary.exists) {
        fields.emplace_back("authMode", nullable(summary.auth_mode));
        fields.emplace_back("userIdHash", nullable(summary.user_id_hash));
        fields.emplace_back("leafSha256", nullable(summary.leaf_sha256));
        fields.emplace_back("accessOwner", summary.access_owner ? to_json(*summary.access_owner) : Json{});
    }
    return fields;
}

ProfileSummary inspect_profile(const fs::path& home, const core::ProfileId& profile) {
    const auto selected = detail::active_profile(home, profile);
    return selected ? inspect_profile(home, *selected) : ProfileSummary{profile};
}

ProfileSummary inspect_profile(const fs::path& home, const accounts::Profile& profile) {
    ProfileSummary summary{profile.id};
    struct stat metadata {};
    if (profile.retired || lstat(profile.auth_path.c_str(), &metadata) != 0
        || !S_ISREG(metadata.st_mode)) {
        return summary;
    }
    const auto bytes = read_regular_bytes(profile.auth_path);
    if (!bytes) {
        return summary;
    }

    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const auto identity = access_identity(*bytes);
    const auto account_id = account_id_of(*bytes);
    const auto leaf = project_access(*bytes, std::max<std::int64_t>(now, 0));

    summary.exists = true;
    summary.mode = mode_string(metadata.st_mode);
    summary.size_bytes = static_cast<std::uint64_t>(metadata.st_size);
    summary.sha256 = sha256_hex(*bytes);
    if (account_id) {
        summary.account_id_hash = account_hash(*account_id);
    }
    summary.has_refresh_token = has_refresh_token(*bytes);
    summary.last_refresh_ms = last_refresh_ms_of(*bytes);
    if (identity) {
        summary.access_expires_ms = identity->expires_ms;
        summary.auth_mode = as_str(identity->mode);
        summary.user_id_hash = user_hash(identity->user);
    }
    if (leaf) {
        summary.leaf_sha256 = sha256_hex(auth_bytes(*leaf));
    }
    summary.access_owner = inspect_access_binding(home, profile.id, *bytes);
    return summary;
}

std::optional<std::string> auth_mode_of(Bytes bytes) {
    const auto value = core::parse_json(detail::as_text(bytes));
    const auto* mode = value ? detail::string_field(*value, "auth_mode") : nullptr;
    return mode ? std::optional{*mode} : std::nullopt;
}

core::Result<std::vector<std::uint8_t>, std::error_code> read_regular_bytes(const fs::path& path) {
    struct stat metadata {};
    if (lstat(path.c_str(), &metadata) != 0) {
        return os_error();
    }
    if (!S_ISREG(metadata.st_mode)) {
        return invalid_input();
    }
    return read_regular_at(AT_FDCWD, path);
}

core::Result<std::optional<std::vector<std::uint8_t>>, std::error_code>
read_regular_optional(const fs::path& path) {
    return detail::read_regular_optional_at(AT_FDCWD, path);
}

core::Result<detail::CredentialSnapshot, std::error_code>
detail::read_regular_optional_at(int directory, const fs::path& name) {
    struct stat metadata {};
    if (fstatat(directory, name.c_str(), &metadata, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) {
            return std::optional<std::vector<std::uint8_t>>{};
        }
        return os_error();
    }
    if (!S_ISREG(metadata.st_mode)) {
        return invalid_input();
    }
    auto bytes = read_regular_at(directory, name);
    if (!bytes) {
        return bytes.error();
    }
    return std::optional{std::move(*bytes)};
}

std::optional<std::string> detail::file_sha256_or_none(const fs::path& path) {
    const auto file = read_regular_bytes(path);
    return file ? std::optional{sha256_hex(*file)} : std::nullopt;
}

std::optional<AccessBinding> read_access_binding(const fs::path& home, const core::ProfileId& profile,
                                                 bool pending) {
    if (!shared_profile(profile)) {
        return std::nullopt;
    }
    const auto bytes = read_regular_bytes(binding_path(home, profile, pending));
    if (!bytes) {
        return std::nullopt;
    }
    auto envelope = parse_access_only_request(*bytes, AccessOperation::export_profile);
    return envelope ? std::optional{std::move(envelope->binding)} : std::nullopt;
}

std::optional<AccessBinding> inspect_access_binding(const fs::path& home, const core::ProfileId& profile,
                                                    Bytes credential_bytes) {
    if (!shared_profile(profile)) {
        return std::nullopt;
    }
    const auto identity = access_identity(credential_bytes);
    if (!identity || identity->mode != CredentialMode::chatgpt_auth_tokens) {
        return std::nullopt;
    }

    const auto leaf = sha256_hex(credential_bytes);
    const auto account = account_hash(identity->account);
    const auto user = user_hash(identity->user);
    for (const bool pending : {false, true}) {
        auto binding = read_access_binding(home, profile, pending);
        if (binding && binding->leaf_sha256 == leaf && binding->account_id_hash == account
            && binding->user_id_hash == user) {
            return binding;
        }
    }
    return std::nullopt;
}

core::Result<void, std::error_code> write_access_binding(const fs::path& home,
                                                         const core::ProfileId& profile,
                                                         const AccessBinding& binding, bool pending) {
    if (!shared_profile(profile)) {
        return invalid_input();
    }

    const AccessEnvelope envelope{binding, std::string(ACCESS_SHARING), AccessOperation::export_profile,
                                  std::nullopt};
    const auto text = core::serialize_json(to_json(envelope));
    const auto root = core::state_root(home);
    auto prepared = detail::prepare_private_dir(root, true);
    if (!prepared) {
        return prepared.error();
    }
    const auto temp = root / (".access-" + profile.value() + "-" + detail::unique_suffix() + ".tmp");
    auto written = detail::write_new_private(temp, detail::as_bytes(text));
    if (!written) {
        return written.error();
    }

    std::error_code failure;
    fs::rename(temp, binding_path(home, profile, pending), failure);
    if (failure) {
        std::error_code ignored;
        fs::remove(temp, ignored);
        return failure;
    }
    return {};
}

core::Result<std::string, std::error_code> read_config_text(const accounts::Profile& profile) {
    const auto bytes = read_regular_bytes(profile.config_home / "config.toml");
    if (!bytes) {
        return bytes.error();
    }
    const auto text = detail::as_text(*bytes);
    if (!core::valid_utf8(text)) {
        return std::make_error_code(std::errc::illegal_byte_sequence);
    }
    return std::string(text);
}

std::optional<std::int64_t> file_mtime_ms(const fs::path& path) {
    struct stat metadata {};
    if (stat(path.c_str(), &metadata) != 0) {
        return std::nullopt;
    }
#if defined(__APPLE__)
    const auto& modified = metadata.st_mtimespec;
#else
    const auto& modified = metadata.st_mtim;
#endif
    constexpr auto limit = std::numeric_limits<std::int64_t>::max();
    const auto millis = modified.tv_nsec / 1'000'000;
    if (modified.tv_sec < 0 || modified.tv_sec > (limit - millis) / 1'000) {
        return std::nullopt;
    }
    return modified.tv_sec * 1'000 + millis;
}

std::optional<accounts::Profile> detail::active_profile(const fs::path& home,
                                                        const core::ProfileId& profile) {
    auto discovered = accounts::AccountRegistry::discover(home, core::state_root(home));
    const auto found = std::ranges::find(discovered.profiles, profile, &accounts::Profile::id);
    return found == discovered.profiles.end() ? std::nullopt : std::optional{std::move(*found)};
}

accounts::Profile detail::canonical_profile(const fs::path& home, const core::ProfileId& profile) {
    return {profile, core::profile_path(home, profile), core::profile_config_home(home, profile),
            core::profile_socket(home, profile)};
}

bool detail::primary_creation_allowed(const fs::path& home) {
    // Discovery returns only profiles with an auth store. A missing primary
    // may be imported only under the same directory and retirement checks.
    if (owned_directory(home) != DirectoryState::usable
        || owned_directory(home / ".codex") != DirectoryState::usable) {
        return false;
    }
    const auto state_root = core::state_root(home);
    const auto state = owned_directory(state_root);
    if (state != DirectoryState::usable) {
        return state == DirectoryState::missing;
    }
    const auto retired = state_root / "retired-accounts";
    const auto marker_dir = owned_directory(retired);
    if (marker_dir != DirectoryState::usable) {
        return marker_dir == DirectoryState::missing;
    }
    struct stat metadata {};
    return lstat((retired / "primary").c_str(), &metadata) != 0 && errno == ENOENT;
}

core::Result<void, std::error_code> detail::prepare_private_dir(const fs::path& path,
                                                                bool create_parents) {
    struct stat metadata {};
    if (lstat(path.c_str(), &metadata) == 0) {
        return S_ISDIR(metadata.st_mode) ? core::Result<void, std::error_code>{} : invalid_input();
    }
    if (errno != ENOENT) {
        return os_error();
    }
    if (create_parents) {
        std::error_code error;
        fs::create_directories(path, error);
        if (error) {
            return error;
        }
    } else if (mkdir(path.c_str(), 0700) != 0) {
        return os_error();
    }
    const UniqueFd directory(open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!directory || fchmod(directory.get(), 0700) != 0) {
        return os_error();
    }
    return {};
}

core::Result<void, std::error_code> detail::write_new_private(const fs::path& path, Bytes bytes) {
    return write_new_private_at(AT_FDCWD, path, bytes);
}

core::Result<void, std::error_code> detail::write_new_private_at(
    int directory, const fs::path& name, Bytes bytes) {
    const UniqueFd descriptor(openat(directory, name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                                      0600));
    if (!descriptor) {
        return os_error();
    }
    constexpr std::size_t write_limit = 64 * 1024;
    std::error_code error;
    while (!bytes.empty()) {
        const auto count = write(descriptor.get(), bytes.data(), std::min(bytes.size(), write_limit));
        if (count > 0) {
            bytes = bytes.subspan(static_cast<std::size_t>(count));
        } else if (count == 0 || errno != EINTR) {
            error = count == 0 ? std::make_error_code(std::errc::io_error) : os_error();
            break;
        }
    }
    if (!error && fchmod(descriptor.get(), 0600) != 0) {
        error = os_error();
    }
    if (error) {
        unlinkat(directory, name.c_str(), 0);
        return error;
    }
    return {};
}

fs::path detail::destination_directory(const fs::path& destination) {
    return destination.has_parent_path() ? destination.parent_path() : fs::path(".");
}

core::Result<UniqueFd, std::error_code> detail::lock_destination_directory(const fs::path& directory) {
    UniqueFd descriptor(open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!descriptor) {
        return os_error();
    }
    while (flock(descriptor.get(), LOCK_EX) != 0) {
        if (errno != EINTR) {
            return os_error();
        }
    }
    return descriptor;
}

std::string detail::unique_suffix() {
    static std::atomic<std::uint64_t> next{0};
    const auto now = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    auto digits = std::to_string(std::max<std::int64_t>(now, 0));
    // Match the decimal value of Rust's (nanoseconds << 16) | counter.
    auto carry = static_cast<unsigned int>(next.fetch_add(1, std::memory_order_relaxed) & 0xFFFFU);
    for (auto digit = digits.rbegin(); digit != digits.rend(); ++digit) {
        const auto value = static_cast<unsigned int>(*digit - '0') * 65'536U + carry;
        *digit = static_cast<char>('0' + (value % 10U));
        carry = value / 10U;
    }
    if (carry != 0) {
        digits.insert(0, std::to_string(carry));
    }
    return digits;
}

}  // namespace watchdog::credentials

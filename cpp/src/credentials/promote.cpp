#include "detail.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace watchdog::credentials {
namespace {

namespace fs = std::filesystem;

constexpr std::size_t backup_limit = 5;

std::string_view promote_code_name(PromoteCode code) {
    switch (code) {
        case PromoteCode::promoted: return "promoted";
        case PromoteCode::cas_mismatch: return "cas_mismatch";
        case PromoteCode::symlink_rejected: return "symlink_rejected";
        case PromoteCode::payload_invalid: return "payload_invalid";
        case PromoteCode::account_mismatch: return "account_mismatch";
        case PromoteCode::write_failed: return "write_failed";
    }
    return {};
}

std::string rename_error(std::error_code error) {
    switch (error.value()) {
        case EACCES: case EPERM: return "permission denied";
        case EBUSY: return "resource busy";
        case EDQUOT: return "quota exceeded";
        case EEXIST: return "entity already exists";
        case EINVAL: return "invalid input parameter";
        case EIO: return "I/O error";
        case EISDIR: return "is a directory";
        case ELOOP: return "filesystem loop or indirection limit (e.g. symlink loop)";
        case EMLINK: return "too many links";
        case ENAMETOOLONG: return "invalid filename";
        case ENOENT: return "entity not found";
        case ENOSPC: return "no storage space";
        case ENOTDIR: return "not a directory";
        case ENOTEMPTY: return "directory not empty";
        case EROFS: return "read-only filesystem or storage medium";
        case EXDEV: return "cross-device link or rename";
        default: return "uncategorized error";
    }
}

std::string backup_timestamp() {
    using namespace std::chrono;
    const auto now = system_clock::now();
    const auto seconds_floor = floor<seconds>(now);
    const auto seconds_since_epoch = system_clock::to_time_t(seconds_floor);
    std::array<char, 32> buffer{};
    std::tm calendar{};
    if (!gmtime_r(&seconds_since_epoch, &calendar)
        || std::strftime(buffer.data(), buffer.size(), "%Y-%m-%dT%H-%M-%S", &calendar) == 0) {
        return "backup";
    }
    std::string stamp(buffer.data());
    const auto nanos = duration_cast<nanoseconds>(now - seconds_floor).count();
    if (nanos != 0) {
        auto fraction = std::to_string(nanos);
        fraction.insert(0, 9 - fraction.size(), '0');
        fraction.erase(fraction.find_last_not_of('0') + 1);
        stamp += "-";
        stamp += fraction;
    }
    stamp += "Z";
    return stamp;
}

void prune_backups(const fs::path& directory, const core::ProfileId& profile) {
    const auto prefix = profile.value() + "-";
    std::error_code error;
    std::vector<fs::path> paths;
    for (fs::directory_iterator entries(directory, error), end; !error && entries != end;
         entries.increment(error)) {
        if (entries->path().filename().string().starts_with(prefix)) {
            paths.push_back(entries->path());
        }
    }
    if (paths.size() <= backup_limit) {
        return;
    }
    std::ranges::sort(paths);
    for (std::size_t index = 0; index < paths.size() - backup_limit; ++index) {
        unlink(paths[index].c_str());
    }
}

std::optional<std::string> create_backup(const fs::path& base_dir, const core::ProfileId& profile,
                                         Bytes original) {
    const auto directory = base_dir / "backups";
    if (!detail::prepare_private_dir(directory, true)) {
        return std::nullopt;
    }
    const auto path = directory / (profile.value() + "-" + backup_timestamp() + ".json");
    if (!detail::write_new_private(path, original)) {
        return std::nullopt;
    }
    prune_backups(directory, profile);
    return path.string();
}

bool is_symlink_at(int directory, const fs::path& name) {
    struct stat metadata {};
    return fstatat(directory, name.c_str(), &metadata, AT_SYMLINK_NOFOLLOW) == 0
        && S_ISLNK(metadata.st_mode);
}

}  // namespace

bool detail::destination_directory_matches(int descriptor, const fs::path& path) {
    struct stat held {};
    struct stat visible {};
    return fstat(descriptor, &held) == 0 && lstat(path.c_str(), &visible) == 0
        && held.st_dev == visible.st_dev && held.st_ino == visible.st_ino;
}

core::Json to_json(const PromoteResult& result) {
    using detail::nullable;
    return core::JsonObject{
        {"code", promote_code_name(result.code)}, {"sha256", nullable(result.sha256)},
        {"previousSha256", nullable(result.previous_sha256)}, {"backup", nullable(result.backup)},
        {"detail", nullable(result.detail)},
    };
}

PromoteResult promote_bytes(const fs::path& base_dir, const core::ProfileId& profile,
                              const fs::path& destination,
                              std::optional<std::string_view> expected_sha256,
                              std::string_view expected_account_id_hash, Bytes bytes) {
    const auto account_id = account_id_of(bytes);
    if (!account_id) {
        return {PromoteCode::payload_invalid, {}, {}, {},
                "candidate is not a readable Codex auth store"};
    }
    if (account_hash(*account_id) != expected_account_id_hash) {
        return {PromoteCode::account_mismatch, {}, {}, {},
                "candidate account differs from the selected account"};
    }
    const auto directory = detail::destination_directory(destination);
    auto locked = detail::lock_destination_directory(directory);
    if (!locked && locked.error() == std::errc::no_such_file_or_directory) {
        if (const auto mismatch = detail::promotion_precondition(expected_sha256, std::nullopt)) {
            return *mismatch;
        }
        const auto prepared = detail::prepare_private_dir(directory, false);
        if (!prepared) {
            return {PromoteCode::write_failed, {}, {}, {}, "destination directory is not writable"};
        }
        locked = detail::lock_destination_directory(directory);
    }
    if (!locked) {
        if (locked.error() == std::errc::not_a_directory
            || locked.error() == std::errc::too_many_symbolic_link_levels) {
            return {PromoteCode::symlink_rejected, {}, {}, {}, "destination directory is a symlink"};
        }
        return {PromoteCode::write_failed, {}, {}, {}, "destination directory is not writable"};
    }
    const auto name = destination.filename();
    if (is_symlink_at(locked->get(), name)) {
        return {PromoteCode::symlink_rejected, {}, {}, {}, "destination is a symlink"};
    }
    const auto snapshot = detail::read_regular_optional_at(locked->get(), name);
    if (!snapshot) {
        return {PromoteCode::write_failed, {}, {}, {}, "destination credential is not a regular file"};
    }
    auto current = detail::snapshot_sha256(*snapshot);
    if (const auto mismatch = detail::promotion_precondition(expected_sha256, current)) {
        return *mismatch;
    }
    return detail::publish_locked_promotion(base_dir, profile, destination, *locked, *snapshot,
                                             std::move(current), bytes);
}

std::optional<PromoteResult> detail::promotion_precondition(
    std::optional<std::string_view> expected, const std::optional<std::string>& current) {
    if (expected == current) {
        return std::nullopt;
    }
    return PromoteResult{PromoteCode::cas_mismatch, current, current, {},
                         expected ? "destination changed after observation"
                                  : "destination appeared after observation"};
}

std::optional<std::string> detail::snapshot_sha256(const CredentialSnapshot& snapshot) {
    return snapshot ? std::optional{sha256_hex(*snapshot)} : std::nullopt;
}

PromoteResult detail::publish_locked_promotion(
    const fs::path& base_dir, const core::ProfileId& profile, const fs::path& destination,
    const io::UniqueFd& directory_fd, const CredentialSnapshot& snapshot,
    std::optional<std::string> current, Bytes bytes) {
    const auto directory = destination_directory(destination);
    if (!destination_directory_matches(directory_fd.get(), directory)) {
        return {PromoteCode::cas_mismatch, {}, std::move(current), {}, "destination changed before commit"};
    }

    auto backup = snapshot ? create_backup(base_dir, profile, *snapshot) : std::nullopt;
    const auto temp = ".watchdog-" + profile.value() + "-" + unique_suffix() + ".tmp";
    if (!write_new_private_at(directory_fd.get(), temp, bytes)) {
        return {PromoteCode::write_failed, {}, std::move(current), std::move(backup),
                "temporary credential write failed"};
    }
    const auto name = destination.filename();
    const auto after = read_regular_optional_at(directory_fd.get(), name);
    if (!after || snapshot_sha256(*after) != current
        || !destination_directory_matches(directory_fd.get(), directory)) {
        unlinkat(directory_fd.get(), temp.c_str(), 0);
        return {PromoteCode::cas_mismatch, {}, std::move(current), std::move(backup),
                "destination changed before commit"};
    }

    if (renameat(directory_fd.get(), temp.c_str(), directory_fd.get(), name.c_str()) != 0) {
        const auto error = std::error_code(errno, std::generic_category());
        unlinkat(directory_fd.get(), temp.c_str(), 0);
        return {PromoteCode::write_failed, {}, std::move(current), std::move(backup),
                rename_error(error)};
    }
    const auto promoted = read_regular_optional_at(directory_fd.get(), name);
    if (!promoted || !*promoted || !std::ranges::equal(**promoted, bytes)
        || !destination_directory_matches(directory_fd.get(), directory)) {
        return {PromoteCode::write_failed, {}, std::move(current), std::move(backup),
                "promoted bytes did not read back"};
    }
    return {PromoteCode::promoted, sha256_hex(**promoted), std::move(current), std::move(backup), {}};
}

}  // namespace watchdog::credentials

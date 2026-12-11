#pragma once

#include "watchdog/platform/home.hpp"

#include <sys/stat.h>
#include <sys/types.h>

namespace watchdog::platform::home_detail {

struct NodeIdentity {
    dev_t device;
    ino_t inode;
    uid_t uid;
    mode_t mode;
    [[nodiscard]] static NodeIdentity from_metadata(const struct stat& metadata) noexcept;
    bool operator==(const NodeIdentity&) const = default;
};

struct RecordEvidence {
    std::uint32_t pid;
    NodeIdentity identity;
};

struct SocketIdentity {
    std::filesystem::path link_target;
    std::filesystem::path canonical;
    std::filesystem::path parent_path;
    NodeIdentity link;
    NodeIdentity parent;
    NodeIdentity socket;
};

[[nodiscard]] core::Result<void, core::RuntimeError> require_owned(
    const struct stat& metadata, uid_t expected_uid);
[[nodiscard]] core::Result<std::uint32_t, core::RuntimeError> read_pid_record(
    const std::filesystem::path& path);
[[nodiscard]] core::Result<std::uint32_t, core::RuntimeError> read_pid_record_matching(
    const std::filesystem::path& path, std::uint32_t expected_pid);
[[nodiscard]] core::Result<std::optional<RecordEvidence>, core::RuntimeError> read_record_evidence(
    const std::filesystem::path& path);
#ifdef __linux__
[[nodiscard]] core::Result<bool, core::RuntimeError> record_is_missing(
    const std::filesystem::path& path);
#endif
[[nodiscard]] core::Result<void, core::RuntimeError> recheck_external_identity(
    const std::filesystem::path& selected, const SocketIdentity& identity);
[[nodiscard]] core::Result<io::UniqueFd, core::RuntimeError> connect_profile_socket_with_deadline(
    const WorkerGrant& grant, const core::ProfileId& profile, std::chrono::milliseconds deadline);

// Finishes a nonblocking connect once the socket becomes writable.
[[nodiscard]] core::Result<void, core::RuntimeError> wait_for_connect(
    int socket, std::chrono::steady_clock::time_point deadline);

[[nodiscard]] core::Result<std::optional<std::string>, core::RuntimeError> read_regular_optional(
    const std::filesystem::path& path);

}  // namespace watchdog::platform::home_detail

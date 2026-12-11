#include "watchdog/platform/home.hpp"

#include "home_detail.hpp"
#include "watchdog/io/rpc.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace watchdog::platform {
namespace fs = std::filesystem;
using core::RuntimeError;

namespace {

constexpr std::size_t PID_RECORD_MAX_BYTES = 4 * 1024;

bool path_starts_with(const fs::path& path, const fs::path& root) {
    return std::ranges::mismatch(path, root).in2 == root.end();
}

core::Result<std::string, RuntimeError> read_checked(int file, std::size_t limit, RuntimeError error) {
    std::string bytes;
    std::array<char, 4096> buffer{};
    while (true) {
        const auto count = ::read(file, buffer.data(), buffer.size());
        if (count == 0) {
            return bytes;
        }
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return error;
        }
        const auto size = static_cast<std::size_t>(count);
        if (size > limit - bytes.size()) {
            return error;
        }
        bytes.append(buffer.data(), size);
    }
}

bool private_pid_record(const struct stat& metadata) {
    return S_ISREG(metadata.st_mode) && (metadata.st_mode & 0022) == 0
        && metadata.st_size >= 0 && static_cast<std::uintmax_t>(metadata.st_size) <= PID_RECORD_MAX_BYTES
        && home_detail::require_owned(metadata, ::geteuid());
}

std::optional<std::uint32_t> verified_socket_pid(const fs::path& path) {
    if (!core::VerifiedSocketPath::make(path)) {
        return std::nullopt;
    }
    constexpr std::string_view prefix = "codex-daemon-";
    const auto directory = path.parent_path().filename().string();
    const auto digits = std::string_view(directory).substr(prefix.size());
    std::uint32_t pid = 0;
    const auto parsed = std::from_chars(digits.data(), digits.data() + digits.size(), pid);
    if (parsed.ec != std::errc{} || parsed.ptr != digits.data() + digits.size() || !valid_platform_pid(pid)) {
        return std::nullopt;
    }
    return pid;
}

core::Result<void, RuntimeError> require_socket_metadata(const fs::path& path) {
    struct stat metadata{};
    if (::stat(path.c_str(), &metadata) < 0) {
        return RuntimeError::io;
    }
    if (!S_ISSOCK(metadata.st_mode)) {
        return RuntimeError::invalid_request;
    }
    return {};
}

core::Result<io::UniqueFd, RuntimeError> connect_unix_bounded(
    const fs::path& path, std::chrono::milliseconds timeout) {
    sockaddr_un address{};
    const auto& name = path.native();
    if (name.empty() || name.find('\0') != std::string::npos
        || name.size() >= sizeof(address.sun_path)) {
        return RuntimeError::io;
    }
    address.sun_family = AF_UNIX;
    std::ranges::copy(name, address.sun_path);
    const auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + name.size() + 1);
#ifdef __APPLE__
    address.sun_len = static_cast<decltype(address.sun_len)>(length);
#endif
#ifdef __linux__
    io::UniqueFd descriptor(::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!descriptor) {
        return RuntimeError::io;
    }
#else
    io::UniqueFd descriptor(::socket(AF_UNIX, SOCK_STREAM, 0));
    if (!descriptor || ::fcntl(descriptor.get(), F_SETFD, FD_CLOEXEC) < 0
        || ::fcntl(descriptor.get(), F_SETFL, O_NONBLOCK) < 0) {
        return RuntimeError::io;
    }
#endif
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (::connect(descriptor.get(), reinterpret_cast<const sockaddr*>(&address), length) == 0) {
            return descriptor;
        }
        const auto error = errno;
        if (error == EINTR) {
            continue;
        }
        if (error != EINPROGRESS && error != EALREADY) {
            return RuntimeError::io;
        }
        auto ready = home_detail::wait_for_connect(descriptor.get(), deadline);
        if (!ready) {
            return ready.error();
        }
        int status = 0;
        socklen_t status_size = sizeof(status);
        if (::getsockopt(descriptor.get(), SOL_SOCKET, SO_ERROR, &status, &status_size) < 0 || status != 0) {
            return RuntimeError::io;
        }
        return descriptor;
    }
    return RuntimeError::deadline;
}

core::Result<std::pair<std::uint32_t, uid_t>, RuntimeError> peer_pid_uid(int stream) {
#ifdef __APPLE__
    pid_t pid = 0;
    socklen_t pid_len = sizeof(pid);
    if (::getsockopt(stream, SOL_LOCAL, LOCAL_PEERPID, &pid, &pid_len) != 0
        || pid_len != sizeof(pid) || pid <= 0) {
        return RuntimeError::denied;
    }
    uid_t uid = 0;
    gid_t gid = 0;
    if (::getpeereid(stream, &uid, &gid) != 0) {
        return RuntimeError::denied;
    }
    return std::pair(static_cast<std::uint32_t>(pid), uid);
#elif defined(__linux__)
    struct ucred credentials{};
    socklen_t length = sizeof(credentials);
    if (::getsockopt(stream, SOL_SOCKET, SO_PEERCRED, &credentials, &length) != 0
        || length != sizeof(credentials) || credentials.pid <= 0) {
        return RuntimeError::denied;
    }
    return std::pair(static_cast<std::uint32_t>(credentials.pid), credentials.uid);
#else
    static_cast<void>(stream);
    return RuntimeError::denied;
#endif
}

struct ExternalSocket {
    fs::path record_path;
    std::optional<home_detail::RecordEvidence> record;
    home_detail::SocketIdentity identity;
};

core::Result<ExternalSocket, RuntimeError> validate_external_socket(
    const WorkerGrant& grant, const core::ProfileId& profile, const struct stat& link_metadata,
    const fs::path& link_target, const fs::path& canonical, const fs::path& canonical_home) {
    using home_detail::NodeIdentity;
    if (!link_target.is_absolute() || path_starts_with(canonical, canonical_home)
        || !home_detail::require_owned(link_metadata, ::geteuid())) {
        return RuntimeError::denied;
    }
    const auto directory_pid = verified_socket_pid(link_target);
    const auto canonical_pid = verified_socket_pid(canonical);
    std::error_code error;
    const auto canonical_link = fs::canonical(link_target, error);
    if (!directory_pid || canonical_pid != directory_pid || error || canonical_link != canonical) {
        return RuntimeError::denied;
    }
    const auto tmp = fs::canonical("/tmp", error);
    if (error) {
        return RuntimeError::denied;
    }
    const auto expected_directory = tmp / ("codex-daemon-" + std::to_string(*directory_pid));
    if (canonical.parent_path() != expected_directory || canonical.filename() != link_target.filename()) {
        return RuntimeError::denied;
    }
    struct stat directory{};
    if (::lstat(expected_directory.c_str(), &directory) < 0 || !S_ISDIR(directory.st_mode)
        || (directory.st_mode & 0022) != 0 || !home_detail::require_owned(directory, ::geteuid())) {
        return RuntimeError::denied;
    }
    struct stat socket{};
    if (::lstat(canonical.c_str(), &socket) < 0 || !S_ISSOCK(socket.st_mode)
        || !home_detail::require_owned(socket, ::geteuid())) {
        return RuntimeError::denied;
    }
    const auto record_path = core::profile_config_home(grant.home(), profile)
        / "app-server-daemon/app-server.pid";
    if (!path_starts_with(record_path, grant.home())
        || !std::ranges::any_of(grant.read_roots(), [&](const auto& root) {
            return path_starts_with(record_path, root);
        })) {
        return RuntimeError::denied;
    }
    const auto record = home_detail::read_record_evidence(record_path);
    if (!record) {
        return record.error();
    }
    return ExternalSocket{record_path, *record,
        {link_target, canonical, expected_directory, NodeIdentity::from_metadata(link_metadata),
         NodeIdentity::from_metadata(directory), NodeIdentity::from_metadata(socket)}};
}

}  // namespace

namespace home_detail {

NodeIdentity NodeIdentity::from_metadata(const struct stat& metadata) noexcept {
    return {metadata.st_dev, metadata.st_ino, metadata.st_uid, metadata.st_mode};
}

core::Result<void, RuntimeError> require_owned(const struct stat& metadata, uid_t expected_uid) {
    if (metadata.st_uid != expected_uid) {
        return RuntimeError::denied;
    }
    return {};
}

core::Result<std::uint32_t, RuntimeError> read_pid_record(const fs::path& path) {
    struct stat metadata{};
    if (::lstat(path.c_str(), &metadata) < 0 || !private_pid_record(metadata)) {
        return RuntimeError::denied;
    }
    io::UniqueFd file(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    if (!file || ::fstat(file.get(), &metadata) < 0 || !private_pid_record(metadata)) {
        return RuntimeError::denied;
    }
    const auto bytes = read_checked(file.get(), PID_RECORD_MAX_BYTES, RuntimeError::denied);
    if (!bytes) {
        return bytes.error();
    }
    const auto json = core::parse_json(*bytes);
    const auto* member = json ? json->get("pid") : nullptr;
    const auto pid = member ? member->as_u64() : std::nullopt;
    if (!pid || *pid == 0 || *pid > std::numeric_limits<std::uint32_t>::max()) {
        return RuntimeError::denied;
    }
    return static_cast<std::uint32_t>(*pid);
}

core::Result<std::uint32_t, RuntimeError> read_pid_record_matching(
    const fs::path& path, std::uint32_t expected_pid) {
    const auto pid = read_pid_record(path);
    if (!pid || *pid != expected_pid) {
        return RuntimeError::denied;
    }
    return *pid;
}

core::Result<std::optional<RecordEvidence>, RuntimeError> read_record_evidence(const fs::path& path) {
    struct stat metadata{};
    if (::lstat(path.c_str(), &metadata) < 0) {
#ifdef __linux__
        if (errno == ENOENT) {
            return std::optional<RecordEvidence>{};
        }
#endif
        return RuntimeError::denied;
    }
    const auto pid = read_pid_record(path);
    if (!pid) {
        return pid.error();
    }
    return std::optional(RecordEvidence{*pid, NodeIdentity::from_metadata(metadata)});
}

#ifdef __linux__
core::Result<bool, RuntimeError> record_is_missing(const fs::path& path) {
    struct stat metadata{};
    if (::lstat(path.c_str(), &metadata) == 0) {
        return false;
    }
    if (errno != ENOENT) {
        return RuntimeError::denied;
    }
    return true;
}
#endif

core::Result<void, RuntimeError> recheck_external_identity(
    const fs::path& selected, const SocketIdentity& identity) {
    std::error_code error;
    if (fs::read_symlink(selected, error) != identity.link_target || error
        || fs::canonical(selected, error) != identity.canonical || error) {
        return RuntimeError::denied;
    }
    struct stat current{};
    if (::lstat(selected.c_str(), &current) < 0 || NodeIdentity::from_metadata(current) != identity.link
        || ::lstat(identity.parent_path.c_str(), &current) < 0
        || NodeIdentity::from_metadata(current) != identity.parent
        || ::lstat(identity.canonical.c_str(), &current) < 0 || !S_ISSOCK(current.st_mode)
        || NodeIdentity::from_metadata(current) != identity.socket) {
        return RuntimeError::denied;
    }
    return {};
}

core::Result<void, RuntimeError> wait_for_connect(
    int socket, std::chrono::steady_clock::time_point deadline) {
    while (true) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining <= std::chrono::milliseconds::zero()) {
            return RuntimeError::deadline;
        }
        const auto millis = std::min(remaining, std::chrono::milliseconds(std::numeric_limits<int>::max()));
        pollfd descriptor{socket, POLLOUT, 0};
        const auto ready = ::poll(&descriptor, 1, static_cast<int>(millis.count()));
        if (ready > 0) {
            return {};
        }
        if (ready < 0 && errno != EINTR) {
            return RuntimeError::io;
        }
    }
}

core::Result<io::UniqueFd, RuntimeError> connect_profile_socket_with_deadline(
    const WorkerGrant& grant, const core::ProfileId& profile, std::chrono::milliseconds deadline) {
    if (!grant.allows_rpc(profile)) {
        return RuntimeError::denied;
    }
    const auto path = core::profile_socket(grant.home(), profile);
    struct stat link{};
    if (::lstat(path.c_str(), &link) < 0) {
        return RuntimeError::io;
    }
    std::error_code error;
    const auto canonical = fs::canonical(path, error);
    if (error) {
        return RuntimeError::io;
    }
    const auto canonical_home = fs::canonical(grant.home(), error);
    if (error) {
        return RuntimeError::io;
    }
    const bool in_home = path_starts_with(canonical, canonical_home);
    if (S_ISSOCK(link.st_mode) && !in_home) {
        return RuntimeError::denied;
    }
    if (!S_ISSOCK(link.st_mode) && !S_ISLNK(link.st_mode)) {
        return RuntimeError::invalid_request;
    }
    if (in_home) {
        const auto valid = require_socket_metadata(canonical);
        if (!valid) {
            return valid.error();
        }
        return connect_unix_bounded(canonical, deadline);
    }

    const auto target = fs::read_symlink(path, error);
    if (error) {
        return RuntimeError::io;
    }
    const auto external = validate_external_socket(grant, profile, link, target, canonical, canonical_home);
    if (!external) {
        return external.error();
    }
    auto stream = connect_unix_bounded(canonical, deadline);
    if (!stream) {
        return stream.error();
    }
    const auto peer = peer_pid_uid(stream->get());
    if (!peer || peer->second != ::geteuid()) {
        return RuntimeError::denied;
    }
    if (external->record) {
        const auto& expected = *external->record;
        struct stat metadata{};
        if (peer->first != expected.pid || !read_pid_record_matching(external->record_path, expected.pid)
            || ::lstat(external->record_path.c_str(), &metadata) < 0
            || NodeIdentity::from_metadata(metadata) != expected.identity) {
            return RuntimeError::denied;
        }
    }
#ifdef __linux__
    else {
        const auto again = peer_pid_uid(stream->get());
        const auto missing = record_is_missing(external->record_path);
        if (!valid_platform_pid(peer->first) || !again || *again != *peer || !missing || !*missing) {
            return RuntimeError::denied;
        }
    }
#endif
    const auto rechecked = recheck_external_identity(path, external->identity);
    if (!rechecked) {
        return rechecked.error();
    }
    return std::move(*stream);
}

core::Result<std::optional<std::string>, RuntimeError> read_regular_optional(const fs::path& path) {
    struct stat metadata{};
    if (::lstat(path.c_str(), &metadata) < 0) {
        if (errno == ENOENT) {
            return std::optional<std::string>{};
        }
        return RuntimeError::invalid_request;
    }
    if (!S_ISREG(metadata.st_mode)) {
        return RuntimeError::invalid_request;
    }
    io::UniqueFd file(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    if (!file || ::fstat(file.get(), &metadata) < 0 || !S_ISREG(metadata.st_mode)) {
        return RuntimeError::invalid_request;
    }
    auto data = read_checked(file.get(), std::numeric_limits<std::size_t>::max(), RuntimeError::invalid_request);
    if (!data) {
        return data.error();
    }
    return std::optional(std::move(*data));
}

}  // namespace home_detail

core::Result<bool, RuntimeError> profile_socket_state(const WorkerGrant& grant, const core::ProfileId& profile) {
    if (!grant.allows_socket_metadata(profile)) {
        return RuntimeError::denied;
    }
    const auto path = core::profile_socket(grant.home(), profile);
    struct stat link{};
    if (::lstat(path.c_str(), &link) < 0) {
        if (errno == ENOENT) {
            return false;
        }
        return RuntimeError::io;
    }
    std::error_code error;
    const auto canonical = fs::canonical(path, error);
    if (error) {
        if (error == std::errc::no_such_file_or_directory) {
            return false;
        }
        return RuntimeError::io;
    }
    const auto canonical_home = fs::canonical(grant.home(), error);
    if (error) {
        return RuntimeError::io;
    }

    const bool in_home = path_starts_with(canonical, canonical_home);
    const bool was_socket = S_ISSOCK(link.st_mode);
    if (was_socket && !in_home) {
        return RuntimeError::denied;
    }
    if (!was_socket && !S_ISLNK(link.st_mode)) {
        return false;
    }
    struct stat target{};
    if (::stat(canonical.c_str(), &target) < 0) {
        if (!was_socket && errno == ENOENT) {
            return false;
        }
        return RuntimeError::io;
    }
    if (!S_ISSOCK(target.st_mode)) {
        return false;
    }
    if (in_home) {
        return true;
    }

    const auto link_target = fs::read_symlink(path, error);
    if (error) {
        return RuntimeError::io;
    }
    const auto external = validate_external_socket(grant, profile, link, link_target, canonical, canonical_home);
    if (!external) {
        return external.error();
    }
    return true;
}

core::Result<io::UniqueFd, RuntimeError> connect_profile_socket(
    const WorkerGrant& grant, const core::ProfileId& profile) {
    return home_detail::connect_profile_socket_with_deadline(grant, profile, io::RpcDeadlines{}.connect);
}

}  // namespace watchdog::platform

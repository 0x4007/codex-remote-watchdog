#include "fixed_internal.hpp"

#include <cerrno>
#include <charconv>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>

namespace watchdog::platform::fixed_detail {
namespace {
using Clock = std::chrono::steady_clock;

std::optional<std::uint32_t> unsigned_field(std::string_view text) {
    if (text.starts_with('+')) text.remove_prefix(1);
    std::uint32_t value = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (ec != std::errc{} || end != text.data() + text.size()) return std::nullopt;
    return value;
}

bool valid_marker(const fs::path& target) {
    constexpr std::string_view prefix = "codex-daemon-";
    const auto parent = target.parent_path().filename().string();
    if (!std::string_view(parent).starts_with(prefix)) return false;
    const auto pid = unsigned_field(std::string_view(parent).substr(prefix.size()));
    return pid && valid_platform_pid(*pid);
}

bool positively_absent(const fs::path& target) {
    struct stat info{};
    return core::VerifiedSocketPath::make(target) && valid_marker(target) &&
           ::lstat(target.c_str(), &info) == -1 && errno == ENOENT;
}

// lsof -Fn emits p records followed by n records. A directory marker is
// syntax evidence; the selected PID comes from the enclosing p record.
std::optional<fs::path> bound_path(const std::vector<std::uint8_t>& bytes, std::uint32_t pid) {
    std::string_view text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    if (!core::valid_utf8(text) || pid == 0) return std::nullopt;
    std::optional<std::uint32_t> current_pid;
    std::optional<fs::path> selected;
    while (!text.empty()) {
        const auto newline = text.find('\n');
        auto line = text.substr(0, newline);
        if (newline == std::string_view::npos) text = {};
        else text.remove_prefix(newline + 1);
        if (line.ends_with('\r')) line.remove_suffix(1);
        if (line.starts_with('p')) {
            current_pid = unsigned_field(line.substr(1));
        } else if (current_pid == pid && line.starts_with('n')) {
            auto name = line.substr(1);
            auto start = name.find_first_not_of(" \t\n\r\v\f");
            if (start == std::string_view::npos) continue;
            name.remove_prefix(start);
            name = name.substr(0, name.find_first_of(" \t\n\r\v\f"));
            if (!name.starts_with("/tmp/codex-daemon-") &&
                !name.starts_with("/private/tmp/codex-daemon-")) continue;
            fs::path candidate(name);
            if (!valid_marker(candidate) || !core::VerifiedSocketPath::make(candidate) ||
                (selected && *selected != candidate)) return std::nullopt;
            selected = std::move(candidate);
        }
    }
    return selected;
}

Output output(Clock::time_point start, std::int32_t code, std::string_view stdout_text,
              std::string_view stderr_text = {}) {
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start);
    return {code, false, {stdout_text.begin(), stdout_text.end()}, {stderr_text.begin(), stderr_text.end()},
            false, false, static_cast<std::uint64_t>(elapsed.count())};
}

bool private_dir(const struct stat& info) {
    return S_ISDIR(info.st_mode) && info.st_uid == ::geteuid() && (info.st_mode & 0022) == 0;
}

fs::path primary_socket(const WorkerGrant& grant) {
    return core::profile_socket(grant.home(), *core::ProfileId::parse("primary"));
}
}  // namespace

Result<std::uint32_t> Executor::current_daemon_pid() const {
    std::ifstream file(grant.home() / ".codex/app-server-daemon/app-server.pid", std::ios::binary);
    if (!file) return Error::invalid_request;
    std::string bytes{std::istreambuf_iterator<char>(file), {}};
    auto value = core::parse_json(bytes);
    const auto* member = value ? value->get("pid") : nullptr;
    auto pid = member ? member->as_u64() : std::nullopt;
    if (!pid || *pid > MAX_PLATFORM_PID || *pid == 0) return Error::invalid_request;
    return static_cast<std::uint32_t>(*pid);
}

Result<Spec> socket_read_spec(std::uint32_t pid) {
    if (!valid_platform_pid(pid)) return Error::invalid_request;
    return Spec{lsof, {"-nP", "-p", std::to_string(pid), "-a", "-U", "-Fn"},
                15s, std::nullopt, output_limit, Env{}};
}

Result<Output> Executor::bound_socket(const core::fixed::BoundSocketRead& op) const {
    auto actual = current_daemon_pid();
    if (!actual || *actual != op.daemon_pid) return Error::invalid_request;
    auto start = Clock::now();
    auto child = socket_read_spec(op.daemon_pid);
    if (!child) return child.error();
    auto result = run_phase(op, Phase::main, *child);
    if (!result || result->timed_out || result->code != 0 || result->stdout_truncated) return result;
    auto selected = bound_path(result->stdout_bytes, op.daemon_pid);
    if (!selected) return output(start, 1, {}, "bound socket evidence unavailable\n");
    return output(start, 0, "p" + std::to_string(op.daemon_pid) + "\nn" + selected->string() + "\n");
}

Result<std::optional<LinkSnapshot>> destination_snapshot(const fs::path& path) {
    struct stat info{};
    if (::lstat(path.c_str(), &info) != 0) {
        if (errno == ENOENT) return std::optional<LinkSnapshot>{};
        return Error::invalid_request;
    }
    if (!S_ISLNK(info.st_mode)) return Error::invalid_request;
    std::error_code ec;
    auto target = fs::read_symlink(path, ec);
    if (ec) return Error::invalid_request;
#ifdef __APPLE__
    const auto timestamp = info.st_mtimespec;
#else
    const auto timestamp = info.st_mtim;
#endif
    return std::optional{LinkSnapshot{target, info.st_dev, info.st_ino, timestamp.tv_sec, timestamp.tv_nsec}};
}

Result<bool> clear_link_if_unchanged(const fs::path& path, const std::optional<LinkSnapshot>& before) {
    if (!before || !positively_absent(before->target)) return false;
    auto current = destination_snapshot(path);
    if (!current) return current.error();
    if (*current != before || !positively_absent(before->target)) return false;
    if (::unlink(path.c_str()) != 0) return Error::io;
    return true;
}

Result<bool> replace_link_if_unchanged(const fs::path& path, const std::optional<LinkSnapshot>& before,
                                       const fs::path& target) {
    auto current = destination_snapshot(path);
    if (!current) return current.error();
    if (*current != before) return false;
    const auto nonce = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const auto temp = path.parent_path() / (".app-server-control.watchdog-" + std::to_string(::getpid()) +
                                           "-" + std::to_string(nonce));
    if (::symlink(target.c_str(), temp.c_str()) != 0) return Error::io;
    current = destination_snapshot(path);
    if (!current || *current != before) {
        ::unlink(temp.c_str());
        if (!current) return current.error();
        return false;
    }
    if (::rename(temp.c_str(), path.c_str()) != 0) {
        ::unlink(temp.c_str());
        return Error::io;
    }
    return true;
}

Result<Output> Executor::publish_socket(const core::fixed::PublishBoundSocket& op) const {
    auto start = Clock::now();
    auto actual = current_daemon_pid();
    if (!actual || *actual != op.daemon_pid) return Error::invalid_request;
    auto child = socket_read_spec(op.daemon_pid);
    if (!child) return child.error();
    auto read = run_phase(op, Phase::publish_socket_recheck, *child);
    std::optional<fs::path> bound;
    if (read && !read->timed_out && read->code == 0 && !read->stdout_truncated) {
        bound = bound_path(read->stdout_bytes, op.daemon_pid);
    }
    if (!bound) return output(start, 1, {}, "bound socket evidence unavailable\n");
    const auto& socket = op.socket.as_path();
    if (*bound != socket) return output(start, 1, {}, "bound socket changed\n");
    struct stat info{};
    if (::lstat(socket.c_str(), &info) != 0) return Error::invalid_request;
    if (!S_ISSOCK(info.st_mode) || info.st_uid != ::geteuid()) {
        return output(start, 1, {}, "bound socket metadata is unsafe\n");
    }
    if (::lstat(socket.parent_path().c_str(), &info) != 0) return Error::invalid_request;
    if (!private_dir(info)) return output(start, 1, {}, "bound socket directory is unsafe\n");
    const auto destination = primary_socket(grant);
    if (::lstat(destination.parent_path().c_str(), &info) != 0) return Error::invalid_request;
    if (!private_dir(info)) return output(start, 1, {}, "publication destination directory is unsafe\n");
    auto before = destination_snapshot(destination);
    if (!before) return before.error();
    auto replaced = replace_link_if_unchanged(destination, *before, socket);
    if (!replaced) return output(start, 1, {}, "publication replace failed\n");
    if (!*replaced) return output(start, 1, {}, "publication destination changed\n");
    return output(start, 0, {});
}

Result<Output> Executor::clear_stale() const {
    auto start = Clock::now();
    const auto destination = primary_socket(grant);
    auto before = destination_snapshot(destination);
    if (!before) return before.error();
    if (!*before) return output(start, 1, {}, "published socket is absent\n");
    struct stat info{};
    if (::lstat(destination.c_str(), &info) != 0) return Error::invalid_request;
    if (info.st_uid != ::geteuid()) return output(start, 1, {}, "published socket changed\n");
    auto cleared = clear_link_if_unchanged(destination, *before);
    if (!cleared) return output(start, 1, {}, "stale published socket clear failed\n");
    if (!*cleared) return output(start, 1, {}, "published socket changed\n");
    return output(start, 0, {});
}

}  // namespace watchdog::platform::fixed_detail

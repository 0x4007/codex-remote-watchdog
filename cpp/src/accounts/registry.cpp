#include <watchdog/accounts/registry.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <memory>
#include <sys/stat.h>
#include <tuple>
#include <unistd.h>
#include <utility>

namespace watchdog::accounts {
namespace {

namespace fs = std::filesystem;

constexpr std::string_view profile_prefix = ".codex-";
constexpr std::string_view primary_id = "primary";
constexpr std::string_view retired_id = "ubiquity";
constexpr std::size_t max_profile_id_length = 32;
constexpr std::string_view snapshot_header = "v1\n";
constexpr std::string_view snapshot_end = "end\n";
static_assert(AccountSnapshot::max_wire_bytes == snapshot_header.size() + snapshot_end.size() +
              AccountSnapshot::max_profiles * (max_profile_id_length + 3));

bool is_lower_alphanumeric(char character) {
    return (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9');
}

class DirectoryFd {
public:
    DirectoryFd() = default;
    explicit DirectoryFd(int fd, bool missing = false) : fd_(fd), missing_(missing) {}
    DirectoryFd(const DirectoryFd&) = delete;
    DirectoryFd& operator=(const DirectoryFd&) = delete;

    ~DirectoryFd() {
        if (fd_ >= 0) {
            close(fd_);
        }
    }

    [[nodiscard]] int get() const { return fd_; }
    [[nodiscard]] bool missing() const { return missing_; }
    int release() { return std::exchange(fd_, -1); }

private:
    int fd_ = -1;
    bool missing_ = false;
};

enum class FileState { absent, present, unknown };

fs::path without_trailing_separator(fs::path path) {
    // A trailing separator or dot component can make openat follow the final
    // symlink before O_NOFOLLOW applies, so strip both from the supplied root.
    while (path.has_relative_path()) {
        if (!path.has_filename()) {
            path = path.parent_path();
            continue;
        }
        if (path.filename() == "." && path.has_parent_path() && path.parent_path() != path) {
            path = path.parent_path();
            continue;
        }
        break;
    }
    return path;
}

DirectoryFd open_owner_directory(int parent_fd, const fs::path& name, const fs::path& report_path,
                                 std::vector<Diagnostic>& diagnostics, bool allow_missing = false) {
    const int fd = openat(parent_fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        const int failure = errno;
        if (failure == ENOENT && allow_missing) {
            return DirectoryFd(-1, true);
        }
        const auto kind = failure == ELOOP || failure == ENOTDIR
                              ? DiagnosticKind::invalid_directory
                              : DiagnosticKind::directory_unreadable;
        diagnostics.push_back({kind, report_path, {failure, std::generic_category()}});
        return {};
    }

    DirectoryFd directory(fd);
    struct stat info {};
    if (fstat(fd, &info) != 0) {
        diagnostics.push_back(
            {DiagnosticKind::directory_unreadable, report_path, {errno, std::generic_category()}});
        return {};
    }
    if (info.st_uid != geteuid() || (info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        diagnostics.push_back({DiagnosticKind::unsafe_directory, report_path, {}});
        return {};
    }
    return DirectoryFd(directory.release());
}

FileState regular_file_at(int parent_fd, const fs::path& name, const fs::path& report_path,
                          DiagnosticKind invalid, DiagnosticKind unreadable,
                          std::vector<Diagnostic>& diagnostics) {
    struct stat info {};
    if (fstatat(parent_fd, name.c_str(), &info, AT_SYMLINK_NOFOLLOW) != 0) {
        const int failure = errno;
        if (failure == ENOENT) {
            return FileState::absent;
        }
        diagnostics.push_back({unreadable, report_path, {failure, std::generic_category()}});
        return FileState::unknown;
    }
    if (!S_ISREG(info.st_mode)) {
        diagnostics.push_back({invalid, report_path, {}});
        return FileState::unknown;
    }
    return FileState::present;
}

DirectoryFd open_marker_directory(const DirectoryFd& state, const fs::path& directory,
                                  std::vector<Diagnostic>& diagnostics) {
    if (state.get() < 0) {
        return DirectoryFd(-1, state.missing());
    }
    return open_owner_directory(state.get(), directory.filename(), directory, diagnostics, true);
}

FileState marker_state(const DirectoryFd& directory_fd, const fs::path& directory, const ProfileId& id,
                       std::vector<Diagnostic>& diagnostics) {
    if (directory_fd.get() < 0) {
        return directory_fd.missing() ? FileState::absent : FileState::unknown;
    }
    return regular_file_at(directory_fd.get(), id.value(), directory / id.value(),
                           DiagnosticKind::invalid_marker, DiagnosticKind::marker_unreadable, diagnostics);
}

using Candidates = std::map<ProfileId, fs::path>;

enum class DiscoveryMode { registry, snapshot };

struct CandidateScan {
    Candidates candidates;
    bool complete = false;
};

CandidateScan find_candidates(const fs::path& home, const DirectoryFd& retired_fd,
                              const fs::path& retired_path, std::vector<Diagnostic>& diagnostics,
                              DiscoveryMode mode) {
    auto home_fd = open_owner_directory(AT_FDCWD, without_trailing_separator(home), home, diagnostics);
    if (home_fd.get() < 0) {
        return {};
    }

    DIR* listing = fdopendir(home_fd.get());
    if (listing == nullptr) {
        diagnostics.push_back(
            {DiagnosticKind::directory_unreadable, home, {errno, std::generic_category()}});
        return {};
    }
    const int parent_fd = home_fd.release();
    const auto close_entries = [](DIR* directory) { closedir(directory); };
    const std::unique_ptr<DIR, decltype(close_entries)> entries(listing, close_entries);

    CandidateScan scan;
    std::map<ProfileId, FileState> retirement;
    for (;;) {
        errno = 0;
        const dirent* entry = readdir(entries.get());
        if (entry == nullptr) {
            if (errno != 0) {
                diagnostics.push_back(
                    {DiagnosticKind::directory_unreadable, home, {errno, std::generic_category()}});
            } else {
                scan.complete = true;
            }
            break;
        }

        const std::string_view name(entry->d_name);
        if (name != ".codex" && !name.starts_with(profile_prefix)) {
            continue;
        }

        const auto id = ProfileId::parse(name == ".codex" ? primary_id : name.substr(profile_prefix.size()));
        if (!id) {
            diagnostics.push_back({DiagnosticKind::invalid_id, home / name, {}});
            continue;
        }
        if (mode == DiscoveryMode::snapshot && id->value() == retired_id) {
            continue;
        }

        const auto [status, new_id] = retirement.try_emplace(*id, FileState::unknown);
        if (new_id) {
            status->second = marker_state(retired_fd, retired_path, *id, diagnostics);
        }
        if (status->second != FileState::absent) {
            continue;
        }

        auto config_home = home / name;
        const auto config_fd = open_owner_directory(parent_fd, name, config_home, diagnostics);
        if (config_fd.get() < 0 ||
            regular_file_at(config_fd.get(), "auth.json", config_home / "auth.json",
                            DiagnosticKind::invalid_auth, DiagnosticKind::auth_unreadable, diagnostics)
                != FileState::present) {
            continue;
        }

        if (mode == DiscoveryMode::snapshot && scan.candidates.size() == AccountSnapshot::max_profiles &&
            !scan.candidates.contains(*id)) {
            return {};
        }
        const auto [previous, inserted] = scan.candidates.try_emplace(*id, config_home);
        if (!inserted) {
            if (name == ".codex") {
                std::swap(previous->second, config_home);
            }
            diagnostics.push_back({DiagnosticKind::duplicate_id, std::move(config_home), {}});
        }
    }
    return scan;
}

Profile make_profile(const ProfileId& id, const fs::path& config_home, bool silent) {
    return {id, config_home / "auth.json", config_home,
            config_home / "app-server-control" / "app-server-control.sock", silent, false};
}

Profile snapshot_profile(const fs::path& home, const ProfileId& id, bool silent) {
    const auto directory = id.value() == primary_id ? ".codex" : std::string(profile_prefix) + id.value();
    return make_profile(id, home / directory, silent);
}

bool snapshot_id_before(const ProfileId& left, const ProfileId& right) {
    if (left.value() == primary_id || right.value() == primary_id) {
        return left.value() == primary_id && right.value() != primary_id;
    }
    return left < right;
}

bool valid_snapshot_root(const fs::path& root) {
    return root.is_absolute() && root.native().find('\0') == std::string::npos &&
        std::ranges::none_of(root, [](const fs::path& part) { return part == "." || part == ".."; });
}

DiscoveryResult discover_profiles(const fs::path& home, const fs::path& state_root, DiscoveryMode mode) {
    DiscoveryResult result;
    const auto state_fd = open_owner_directory(AT_FDCWD, without_trailing_separator(state_root),
                                               state_root, result.diagnostics, true);
    const auto retired_path = state_root / "retired-accounts";
    const auto retired_fd = open_marker_directory(state_fd, retired_path, result.diagnostics);
    const auto scan = find_candidates(home, retired_fd, retired_path, result.diagnostics, mode);
    result.complete = scan.complete && (retired_fd.get() >= 0 || retired_fd.missing());
    const auto silent_path = state_root / "silent-accounts";
    const auto silent_fd = open_marker_directory(state_fd, silent_path, result.diagnostics);

    for (const auto& [id, config_home] : scan.candidates) {
        const auto silence = marker_state(silent_fd, silent_path, id, result.diagnostics);
        result.profiles.push_back(make_profile(id, config_home, silence != FileState::absent));
    }

    std::ranges::sort(result.diagnostics, [](const Diagnostic& lhs, const Diagnostic& rhs) {
        return std::tie(lhs.path, lhs.kind) < std::tie(rhs.path, rhs.kind);
    });
    return result;
}

}  // namespace

std::optional<ProfileId> ProfileId::parse(std::string_view value) {
    if (value.empty() || value.size() > max_profile_id_length ||
        !is_lower_alphanumeric(value.front())) {
        return std::nullopt;
    }
    if (!std::ranges::all_of(value.substr(1), [](char character) {
            return is_lower_alphanumeric(character) || character == '-' || character == '_' ||
                character == '.';
        })) {
        return std::nullopt;
    }
    return ProfileId(value);
}

DiscoveryResult AccountRegistry::discover(const fs::path& home, const fs::path& state_root) {
    return discover_profiles(home, state_root, DiscoveryMode::registry);
}

DiscoveryResult AccountRegistry::discover_for_snapshot(const fs::path& home, const fs::path& state_root) {
    if (!valid_snapshot_root(home) || !valid_snapshot_root(state_root)) {
        return {};
    }
    return discover_profiles(home, state_root, DiscoveryMode::snapshot);
}

AccountSnapshot::AccountSnapshot(std::vector<Profile> profiles) : profiles_(std::move(profiles)) {}

bool AccountSnapshot::primary_creation_allowed(const fs::path& home, const fs::path& state_root) {
    if (!valid_snapshot_root(home) || !valid_snapshot_root(state_root)) return false;
    const auto relative = state_root.lexically_relative(home);
    if (relative.empty() || relative == "." || *relative.begin() == "..") return false;
    const auto trusted = [](const struct stat& info) {
        return S_ISDIR(info.st_mode) && info.st_uid == ::geteuid() && (info.st_mode & 0022) == 0;
    };
    struct stat info{};
    if (::lstat(home.c_str(), &info) != 0 || !trusted(info) ||
        ::lstat((home / ".codex").c_str(), &info) != 0 || !trusted(info)) return false;
    auto parent = home;
    for (const auto& component : relative / "retired-accounts") {
        parent /= component;
        if (::lstat(parent.c_str(), &info) != 0) return errno == ENOENT;
        if (!trusted(info)) return false;
    }
    return ::lstat((parent / primary_id).c_str(), &info) != 0 && errno == ENOENT;
}

std::optional<AccountSnapshot> AccountSnapshot::from_discovery(const fs::path& home,
        const DiscoveryResult& discovery, bool include_missing_primary) {
    if (!valid_snapshot_root(home) || !discovery.complete || discovery.profiles.size() > max_profiles + 1) {
        return std::nullopt;
    }
    const auto canonical = home / ".codex";
    const auto alias = home / ".codex-primary";
    const std::array guarded{canonical, canonical / "auth.json", alias, alias / "auth.json"};
    if (std::ranges::any_of(discovery.diagnostics, [&](const Diagnostic& diagnostic) {
            return diagnostic.kind == DiagnosticKind::duplicate_id ||
                   std::ranges::find(guarded, diagnostic.path) != guarded.end();
        })) {
        return std::nullopt;
    }

    std::vector<Profile> profiles;
    profiles.reserve(std::min(max_profiles, discovery.profiles.size() + (include_missing_primary ? 1 : 0)));
    for (const auto& profile : discovery.profiles) {
        if (profile.id.value() == retired_id) {
            continue;
        }
        auto derived = snapshot_profile(home, profile.id, profile.silent);
        if (profile != derived || profiles.size() == max_profiles) {
            return std::nullopt;
        }
        profiles.push_back(std::move(derived));
    }
    if (include_missing_primary) {
        if (profiles.size() == max_profiles) {
            return std::nullopt;
        }
        profiles.push_back(snapshot_profile(home, *ProfileId::parse(primary_id), false));
    }
    std::ranges::sort(profiles, snapshot_id_before, &Profile::id);
    if (profiles.empty() || std::ranges::adjacent_find(profiles, {}, &Profile::id) != profiles.end()) {
        return std::nullopt;
    }
    return AccountSnapshot(std::move(profiles));
}

std::optional<AccountSnapshot> AccountSnapshot::decode(const fs::path& home, std::string_view wire) {
    if (wire.size() > max_wire_bytes || !wire.starts_with(snapshot_header) ||
        !wire.ends_with(snapshot_end) || !valid_snapshot_root(home)) {
        return std::nullopt;
    }
    wire.remove_prefix(snapshot_header.size());
    wire.remove_suffix(snapshot_end.size());
    std::vector<Profile> profiles;
    while (!wire.empty()) {
        const auto line_end = wire.find('\n');
        if (line_end == std::string_view::npos || line_end < 3 || profiles.size() == max_profiles ||
            (wire.front() != '0' && wire.front() != '1') || wire[1] != ' ') {
            return std::nullopt;
        }
        const auto id = ProfileId::parse(wire.substr(2, line_end - 2));
        if (!id || id->value() == retired_id ||
            (!profiles.empty() && !snapshot_id_before(profiles.back().id, *id))) {
            return std::nullopt;
        }
        profiles.push_back(snapshot_profile(home, *id, wire.front() == '1'));
        wire.remove_prefix(line_end + 1);
    }
    if (profiles.empty()) {
        return std::nullopt;
    }
    return AccountSnapshot(std::move(profiles));
}

std::string AccountSnapshot::encode() const {
    std::string wire(snapshot_header);
    for (const auto& profile : profiles_) {
        wire += profile.silent ? "1 " : "0 ";
        wire += profile.id.value();
        wire += '\n';
    }
    return wire.append(snapshot_end);
}

}  // namespace watchdog::accounts

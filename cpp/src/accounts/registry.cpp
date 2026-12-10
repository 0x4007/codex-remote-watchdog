#include <watchdog/accounts/registry.hpp>

#include <algorithm>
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
constexpr std::size_t max_profile_id_length = 32;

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

Candidates find_candidates(const fs::path& home, const DirectoryFd& retired_fd,
                           const fs::path& retired_path, std::vector<Diagnostic>& diagnostics) {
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

    Candidates candidates;
    std::map<ProfileId, FileState> retirement;
    for (;;) {
        errno = 0;
        const dirent* entry = readdir(entries.get());
        if (entry == nullptr) {
            if (errno != 0) {
                diagnostics.push_back(
                    {DiagnosticKind::directory_unreadable, home, {errno, std::generic_category()}});
            }
            break;
        }

        const std::string_view name(entry->d_name);
        if (name != ".codex" && !name.starts_with(profile_prefix)) {
            continue;
        }

        const auto id = ProfileId::parse(name == ".codex" ? "primary" : name.substr(profile_prefix.size()));
        if (!id) {
            diagnostics.push_back({DiagnosticKind::invalid_id, home / name, {}});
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

        const auto [previous, inserted] = candidates.try_emplace(*id, config_home);
        if (!inserted) {
            if (name == ".codex") {
                std::swap(previous->second, config_home);
            }
            diagnostics.push_back({DiagnosticKind::duplicate_id, std::move(config_home), {}});
        }
    }
    return candidates;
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
    DiscoveryResult result;
    const auto state_fd = open_owner_directory(AT_FDCWD, without_trailing_separator(state_root),
                                               state_root, result.diagnostics, true);
    const auto retired_path = state_root / "retired-accounts";
    const auto retired_fd = open_marker_directory(state_fd, retired_path, result.diagnostics);
    const auto candidates = find_candidates(home, retired_fd, retired_path, result.diagnostics);
    const auto silent_path = state_root / "silent-accounts";
    const auto silent_fd = open_marker_directory(state_fd, silent_path, result.diagnostics);

    for (const auto& [id, config_home] : candidates) {
        const auto silence = marker_state(silent_fd, silent_path, id, result.diagnostics);
        result.profiles.push_back({id, config_home / "auth.json", config_home,
                                   config_home / "app-server-control" / "app-server-control.sock",
                                   silence != FileState::absent, false});
    }

    std::ranges::sort(result.diagnostics, [](const Diagnostic& lhs, const Diagnostic& rhs) {
        return std::tie(lhs.path, lhs.kind) < std::tie(rhs.path, rhs.kind);
    });
    return result;
}

}  // namespace watchdog::accounts

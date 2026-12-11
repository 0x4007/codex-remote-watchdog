#include "watchdog/helper/config.hpp"

#include "config_edit.hpp"
#include "watchdog/helper/support.hpp"
#include "watchdog/io/fd.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace watchdog::helper {
namespace {

using io::UniqueFd;
constexpr char filename[] = "config.toml";

std::optional<std::string> read_contents(int fd) {
    std::array<char, 8192> buffer;
    std::string bytes;
    for (;;) {
        const auto size = ::read(fd, buffer.data(), buffer.size());
        if (size == 0) return bytes;
        if (size > 0) bytes.append(buffer.data(), static_cast<std::size_t>(size));
        else if (errno != EINTR) return std::nullopt;
    }
}

bool same_file(const struct stat& left, const struct stat& right) {
    return left.st_dev == right.st_dev && left.st_ino == right.st_ino;
}

bool write_all(int fd, std::string_view bytes) {
    while (!bytes.empty()) {
        const auto count = ::write(fd, bytes.data(), bytes.size());
        if (count > 0) bytes.remove_prefix(static_cast<std::size_t>(count));
        else if (count == 0 || errno != EINTR) return false;
    }
    return true;
}

template<class Precondition>
bool replace_file(int directory, const char* name, std::string_view contents,
                  mode_t mode, Precondition still_current) {
    static std::atomic_uint64_t sequence{0};
    UniqueFd output;
    std::string tmp;
    do {
        tmp = ".watchdog-config-" + std::to_string(::getpid()) + "-" +
              std::to_string(sequence.fetch_add(1, std::memory_order_relaxed)) + ".tmp";
        output.reset(::openat(directory, tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    } while (!output && errno == EEXIST);
    if (!output) return false;

    const bool written = write_all(output.get(), contents) && ::fchmod(output.get(), mode & 07777) == 0
        && ::fsync(output.get()) == 0;
    const bool closed = ::close(output.release()) == 0;
    if (written && closed && still_current() && ::renameat(directory, tmp.c_str(), directory, name) == 0)
        return true;
    ::unlinkat(directory, tmp.c_str(), 0);
    return false;
}

}  // namespace

core::HelperEnvelope config_ensure(const HelperScope& scope, const core::Clock& clock) {
    core::JsonObject fields{{"host", scope.host_name()}};
    const auto fail = [&](const std::string& detail) { return envelope("config-ensure", false, detail, fields); };
    const auto config_home = profile_home_for(scope, primary_profile());
    UniqueFd directory(::open(config_home.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    struct stat initial{};
    if (!directory) return fail("config.toml is not a readable regular file");
    // Lock a stable inode. Replacing config.toml cannot let a second helper
    // enter with the old contents and overwrite the first helper's change.
    int lock;
    do { lock = ::flock(directory.get(), LOCK_EX); } while (lock < 0 && errno == EINTR);
    if (lock < 0) return fail("config.toml is unreadable");
    if (::fstatat(directory.get(), filename, &initial, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(initial.st_mode))
        return fail("config.toml is not a readable regular file");
    UniqueFd input(::openat(directory.get(), filename, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    struct stat opened{};
    if (!input || ::fstat(input.get(), &opened) != 0 || !same_file(initial, opened))
        return fail("config.toml is unreadable");
    const auto original = read_contents(input.get());
    if (!original) return fail("config.toml is unreadable");

    auto edit = add_catalog_keys(utf8_lossy(*original));
    if (!edit) return fail(edit.error());
    core::JsonArray changes(edit->changed.begin(), edit->changed.end());
    core::set(fields, "changed", std::move(changes));
    core::set(fields, "provider", edit->provider);
    if (!edit->updated) return envelope("config-ensure", true, {}, std::move(fields));

    const auto backup = "config.toml.bak-config-ensure-" + std::to_string(clock.wall_ms());
    const auto backup_destination = [&] {
        struct stat entry{};
        if (::fstatat(directory.get(), backup.c_str(), &entry, AT_SYMLINK_NOFOLLOW) != 0)
            return errno == ENOENT;
        return S_ISREG(entry.st_mode);
    };
    if (!replace_file(directory.get(), backup.c_str(), *original, opened.st_mode, backup_destination))
        return fail("config backup failed");
    const auto original_unchanged = [&] {
        // Preserve the config's ordinary write permission and detect an editor
        // that changed the inode or updated bytes while we prepared the backup.
        UniqueFd writable(::openat(directory.get(), filename, O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
        struct stat current{};
        return writable && ::fstat(writable.get(), &current) == 0 && same_file(opened, current) &&
               ::lseek(input.get(), 0, SEEK_SET) == 0 && read_contents(input.get()) == original;
    };
    if (!replace_file(directory.get(), filename, *edit->updated, opened.st_mode, original_unchanged))
        return fail("config write failed");
    core::set(fields, "backup", (config_home / backup).string());
    return envelope("config-ensure", true, "restart the daemon to load the corrected keys", std::move(fields));
}

}  // namespace watchdog::helper

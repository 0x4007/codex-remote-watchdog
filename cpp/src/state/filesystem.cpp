#include "detail.hpp"

#include "watchdog/core/json.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <cstdio>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace watchdog::state::detail {
namespace {

std::atomic<std::uint64_t> temp_sequence{1};

class TemporaryPath {
public:
    explicit TemporaryPath(const std::filesystem::path& path) : path_(path) {}
    ~TemporaryPath() {
        if (armed_) {
            static_cast<void>(::unlink(path_.c_str()));
        }
    }
    void disarm() noexcept { armed_ = false; }

private:
    const std::filesystem::path& path_;
    bool armed_ = true;
};

}  // namespace

Descriptor::~Descriptor() {
    if (fd_ != -1) {
        static_cast<void>(::close(fd_));
    }
}

std::error_code last_error() {
    return {errno, std::generic_category()};
}

std::filesystem::path parent_directory(const std::filesystem::path& path) {
    if (path.empty() || path == path.root_path()) {
        return ".";
    }
    return path.parent_path();
}

IoResult<void> create_private_directory(const std::filesystem::path& path) {
    if (path.empty()) {
        return std::make_error_code(std::errc::no_such_file_or_directory);
    }
    std::error_code error;
    std::filesystem::create_directories(path, error);
    if (error) {
        return error;
    }
    if (::chmod(path.c_str(), 0700) != 0) {
        return last_error();
    }
    return {};
}

IoResult<std::string> read_file(const std::filesystem::path& path, bool require_utf8) {
    const Descriptor file(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (file.get() < 0) {
        return last_error();
    }
    std::string body;
    std::array<char, 16 * 1024> buffer{};
    for (;;) {
        const auto count = ::read(file.get(), buffer.data(), buffer.size());
        if (count > 0) {
            body.append(buffer.data(), static_cast<std::size_t>(count));
        } else if (count == 0) {
            break;
        } else if (errno != EINTR) {
            return last_error();
        }
    }
    if (require_utf8 && !core::valid_utf8(body)) {
        return std::make_error_code(std::errc::illegal_byte_sequence);
    }
    return body;
}

IoResult<void> atomic_write(const std::filesystem::path& path, std::string_view bytes,
                            std::string_view temp_name, bool sync_parent) {
    const auto parent = parent_directory(path);
    if (!parent.empty()) {
        std::error_code error;
        std::filesystem::create_directories(parent, error);
        if (error) {
            return error;
        }
    }

    const auto sequence = temp_sequence.fetch_add(1, std::memory_order_relaxed);
    std::string filename = ".";
    filename.append(temp_name);
    filename += ".tmp-" + std::to_string(::getpid()) + "-" + std::to_string(sequence);
    const auto temp = parent / filename;
    const Descriptor file(::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    if (file.get() < 0) {
        return last_error();
    }
    TemporaryPath cleanup(temp);
    while (!bytes.empty()) {
        const auto count = ::write(file.get(), bytes.data(), bytes.size());
        if (count > 0) {
            bytes.remove_prefix(static_cast<std::size_t>(count));
        } else if (count == 0) {
            return std::make_error_code(std::errc::io_error);
        } else if (errno != EINTR) {
            return last_error();
        }
    }
    if (::fchmod(file.get(), 0600) != 0 || ::fsync(file.get()) != 0 ||
        ::rename(temp.c_str(), path.c_str()) != 0) {
        return last_error();
    }
    cleanup.disarm();
    if (sync_parent) {
        const Descriptor directory(::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (directory.get() < 0 || ::fsync(directory.get()) != 0) {
            return last_error();
        }
    }
    return {};
}

IoResult<Descriptor> lock_ledger(const std::filesystem::path& path) {
    const auto directory = create_private_directory(parent_directory(path));
    if (!directory) {
        return directory.error();
    }
    auto lock_path = path;
    lock_path += ".lock";
    Descriptor file(::open(lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600));
    if (file.get() < 0) {
        return last_error();
    }
    while (::flock(file.get(), LOCK_EX) != 0) {
        if (errno != EINTR) {
            return last_error();
        }
    }
    return file;
}

}  // namespace watchdog::state::detail

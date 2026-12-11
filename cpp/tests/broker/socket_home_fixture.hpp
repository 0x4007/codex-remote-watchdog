#pragma once

#include "runtime_fixture.hpp"
#include "../platform/socket_fixture.hpp"

#include <unistd.h>

namespace watchdog::platform::tests {
struct SocketHome {
    TempDir temp{"wd-socket"};
    fs::path home = temp.path / "home";

    fs::path socket(const core::ProfileId& profile) const {
        auto path = core::profile_socket(home, profile);
        fs::create_directories(path.parent_path());
        return path;
    }
    void pid_record(const core::ProfileId& profile, pid_t pid) const {
        write(core::profile_config_home(home, profile) / "app-server-daemon/app-server.pid",
              core::serialize_json(core::JsonObject{{"pid", pid}}), 0600);
    }
};

// The directory name has daemon syntax, but only SO_PEERCRED/LOCAL_PEERPID
// identifies the connected process. Creation is exclusive even under /tmp.
class ExternalSocket {
public:
    explicit ExternalSocket(pid_t marker)
        : directory(fs::path("/tmp") / ("codex-daemon-" + std::to_string(marker))),
          path(directory / "0123456789abcdef") {
        if (::mkdir(directory.c_str(), 0700) != 0) throw std::runtime_error("external socket fixture collision");
    }
    ~ExternalSocket() { (void)::unlink(path.c_str()); (void)::rmdir(directory.c_str()); }
    ExternalSocket(const ExternalSocket&) = delete;
    ExternalSocket& operator=(const ExternalSocket&) = delete;

    static pid_t distinct_marker() {
        auto marker = static_cast<std::uint32_t>(::getpid());
        for (int i = 0; i < 64; ++i) {
            marker = marker < MAX_PLATFORM_PID ? marker + 1 : 1;
            const auto path = fs::path("/tmp") / ("codex-daemon-" + std::to_string(marker));
            if (!fs::exists(fs::symlink_status(path))) return static_cast<pid_t>(marker);
        }
        throw std::runtime_error("external socket fixture marker unavailable");
    }
    void link(const SocketHome& home, const core::ProfileId& profile) const {
        fs::create_symlink(path, home.socket(profile));
    }
    fs::path directory, path;
};

inline core::HelperInvocation refresh_socket(const core::ProfileId& profile) {
    return *core::HelperInvocation::make(core::Verb::refresh_profile, profile);
}
}  // namespace watchdog::platform::tests

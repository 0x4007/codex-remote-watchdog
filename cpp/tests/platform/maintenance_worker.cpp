#include "watchdog/platform/client.hpp"
#include "watchdog/platform/confinement.hpp"
#include "watchdog/platform/launch.hpp"

#include <array>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <unistd.h>

namespace {
namespace core = watchdog::core;
namespace fs = std::filesystem;
namespace platform = watchdog::platform;

// This worker exercises only the platform's socket operations. The mixed
// maintenance tests use the helper from the Rust oracle for its decisions.
int publish_socket(platform::BrokerRuntime& runtime, const fs::path& home) {
    std::ifstream file(home / ".codex/app-server-daemon/app-server.pid", std::ios::binary);
    const std::string text{std::istreambuf_iterator<char>(file), {}};
    const auto record = core::parse_json(text);
    const auto* value = record ? record->get("pid") : nullptr;
    const auto pid = value ? value->as_u64() : std::nullopt;
    if (!pid || *pid == 0 || *pid > platform::MAX_PLATFORM_PID) {
        return 65;
    }
    const auto daemon_pid = static_cast<std::uint32_t>(*pid);
    const auto evidence = runtime.fixed_operation(core::fixed::BoundSocketRead{daemon_pid});
    if (!evidence || evidence->timed_out || evidence->code != 0 || evidence->stdout_truncated) {
        std::cout << "socketDiscovery=unsuccessful\n";
        return 0;
    }
    const std::string bytes(evidence->stdout_bytes.begin(), evidence->stdout_bytes.end());
    const auto prefix = "p" + std::to_string(daemon_pid) + "\nn";
    if (!bytes.starts_with(prefix) || !bytes.ends_with('\n')) {
        return 65;
    }
    const auto path = std::string_view(bytes).substr(prefix.size(), bytes.size() - prefix.size() - 1);
    auto socket = core::VerifiedSocketPath::make(fs::path(path));
    if (!socket) {
        return 65;
    }
    const auto published = runtime.fixed_operation(core::fixed::PublishBoundSocket{daemon_pid, std::move(*socket)});
    if (!published || published->code != 0 || published->timed_out) {
        std::cout << "socketPublication=unsuccessful\n";
        return 0;
    }
    auto rpc = runtime.rpc(*core::ProfileId::parse("primary"));
    if (!rpc || !(*rpc)->initialize({"watchdog-maintenance-fixture", "1", std::nullopt})) {
        return 65;
    }
    const auto status = (*rpc)->request("remoteControl/status/read", core::JsonObject{});
    (*rpc)->close();
    if (!status || !status->get("status") || *status->get("status") != core::Json("connected")) {
        return 65;
    }
    std::cout << "socketPublication=verified\n";
    return 0;
}

int initialize_socket(platform::BrokerRuntime& runtime, const fs::path& home) {
    const auto profile = *core::ProfileId::parse("primary");
    std::error_code error;
    const bool present = fs::exists(core::profile_socket(home, profile), error);
    std::cout << "metadataSocketPresent=" << (present ? "true" : "false") << '\n';
    std::cout << "requestSent=true\n";
    auto rpc = runtime.rpc(profile);
    if (!rpc) {
        return 65;
    }
    std::cout << "serverConnected=true\nupgradeObserved=true\n";
    const auto result = (*rpc)->initialize({"socket-v19-fixture", "1", std::nullopt});
    if (!result || !result->codex_home) {
        return 65;
    }
    std::cout << "initializeObserved=true\ninitializedObserved=true\nmappedRuntimeError=none\n";
    std::cout << "codexHome=" << *result->codex_home << '\n';
    (*rpc)->close();
    return 0;
}

int write_attempt_canary(const fs::path& home) {
    const auto path = core::state_root(home) / "recovery.json";
    constexpr std::string_view content = R"({"lastRecoveryMs":1800000000000})";
    {
        const watchdog::io::UniqueFd file(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        if (!file) {
            if (errno != EACCES && errno != EPERM && errno != EROFS) {
                return 65;
            }
            std::cout << "stateWrite=denied\n";
            return 0;
        }
        if (::write(file.get(), content.data(), content.size()) != static_cast<ssize_t>(content.size())) {
            return 65;
        }
    }
    std::ifstream readback(path, std::ios::binary);
    const std::string bytes{std::istreambuf_iterator<char>(readback), {}};
    if (bytes != content) {
        return 65;
    }
    std::cout << "stateWrite=verified\n";
    return 0;
}
}  // namespace

int main(int argc, char** argv) {
    if (!platform::is_worker_process()) {
        return 0;
    }
    if (argc != 2) {
        return 64;
    }
#ifdef __linux__
    if (!platform::linux_confinement::install_worker_seccomp()) {
        return 65;
    }
    std::cout << "seccompInstalled=true\n";
#endif
    std::cout << "stage=started\n";
    const char* home_path = std::getenv("HOME");
    if (home_path == nullptr) {
        return 65;
    }
    const fs::path home(home_path);
    auto channel = platform::inherited_channel();
    if (!channel) {
        return 65;
    }
    platform::BrokerRuntime runtime(std::move(*channel));
    const std::string_view action(argv[1]);
    const std::array args{std::string(action == "socket-rpc" ? "probe" : "recover")};
    if (!platform::bootstrap_worker(runtime, platform::PlatformRole::helper, args)) {
        return 65;
    }
    std::cout << "bootstrap=verified\n";
    if (action == "socket-rpc") {
        return initialize_socket(runtime, home);
    }
    const watchdog::io::UniqueFd write(::open((home / ".codex/auth.json").c_str(), O_WRONLY | O_CLOEXEC));
    if (write) {
        return 65;
    }
    std::cout << "credentialWrite=denied\n";
    if (action == "clear") {
        std::error_code error;
        const auto primary = *core::ProfileId::parse("primary");
        const auto visible = fs::exists(core::profile_socket(home, primary), error);
        std::cout << "directTargetVisible=" << (visible ? "true" : "false") << '\n';
        const auto result = runtime.fixed_operation(core::fixed::ClearStalePrimarySocket{});
        if (!result) {
            return 65;
        }
        std::cout << "clearCode=" << result->code.value_or(-1) << '\n';
        return 0;
    }
    if (action == "publish") {
        return publish_socket(runtime, home);
    }
    return action == "state" ? write_attempt_canary(home) : 64;
}

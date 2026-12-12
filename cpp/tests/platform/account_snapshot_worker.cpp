#include "../../src/apps/production/helper-worker.hpp"

#include "watchdog/io/fd.hpp"
#include "watchdog/platform/launch.hpp"

#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <iostream>

namespace watchdog::platform {

struct PlatformTestAccess {
    // Bootstrap binds the real worker to the fixed Mac home. Rebase its already
    // admitted snapshot onto the test home before calling the production engine.
    static core::Result<HelperContext, PlatformError> fixture_context(const HelperContext& source,
                                                                     std::filesystem::path home) {
        if (!source.account_snapshot()) {
            return PlatformError{PlatformErrorKind::unresolved};
        }
        auto snapshot = accounts::AccountSnapshot::decode(home, source.account_snapshot()->encode());
        if (!snapshot) {
            return PlatformError{PlatformErrorKind::unresolved};
        }
        return HelperContext::from_platform(source.target(), std::move(home), source.identity(),
            source.capabilities(), source.invocation(), std::move(snapshot));
    }
};

}  // namespace watchdog::platform

namespace {

namespace fs = std::filesystem;
namespace core = watchdog::core;
namespace platform = watchdog::platform;

int read_error(const fs::path& path) {
    const watchdog::io::UniqueFd file(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    return file ? 0 : errno;
}

int run_fixture(const platform::HelperContext& context, const core::HelperRequest& request,
                core::RuntimePort& runtime) {
    if (request.stdin_bytes()) {
        return platform::INVALID_ENTRYPOINT_EXIT_CODE;
    }
    const char* value = std::getenv("HOME");
    const fs::path home(value ? value : "");
    const auto root = home.parent_path();
    if (home.filename() != "home" || !root.filename().string().starts_with("wd-account-snapshot-") ||
        (root.parent_path() != "/tmp" && root.parent_path() != "/private/tmp")) {
        return platform::INVALID_ENTRYPOINT_EXIT_CODE;
    }
    std::error_code listing_error;
    const fs::directory_iterator listing(home, listing_error);
    const core::Json facts = core::JsonObject{
        {"listing", listing_error.value()},
        {"listingHasEntries", listing != fs::directory_iterator{}},
        {"sibling", read_error(home / ".codex-team-sibling/auth.json")},
        {"retired", read_error(home / ".codex-retired/auth.json")},
        {"outside", read_error(root / "outside")},
    };
    std::cerr << "account-snapshot-probe " << core::serialize_json(facts) << '\n';

    const auto fixture = platform::PlatformTestAccess::fixture_context(context, home);
    if (!fixture) {
        return fixture.error().exit_code();
    }
    const core::SystemClock clock;
    return watchdog::apps::dispatch_helper_request(*fixture, request, runtime, clock, std::cout);
}

}  // namespace

int main(int argc, char** argv) {
    const std::vector<std::string> args(argv + 1, argv + argc);
    const auto call = platform::helper_entry_arguments(args);
    if (!call || (call->verb() != core::Verb::inspect &&
        !(call->verb() == core::Verb::import_profile && !call->expected_sha256() &&
          call->profile()->value() == "primary"))) {
        return platform::INVALID_ENTRYPOINT_EXIT_CODE;
    }
    return platform::run_helper_worker(args, run_fixture);
}

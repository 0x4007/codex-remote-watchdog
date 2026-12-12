#include "bundle.hpp"
#include "watchdog/platform/release.hpp"
#include "watchdog/platform/resource.hpp"

#include <csignal>
#include <filesystem>
#include <initializer_list>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace bundle = watchdog::bundle;
namespace core = watchdog::core;
namespace platform = watchdog::platform;
using Arguments = std::span<const std::string_view>;

int fail(std::string_view detail) {
    std::cerr << detail << '\n';
    return 64;
}

int finish_output() {
    return std::cout.flush() ? 0 : fail("stdout write failed");
}

std::optional<std::string> missing_argument(Arguments args,
                                            std::initializer_list<std::string_view> names) {
    if (args.size() < names.size()) {
        const auto name = *(names.begin() + args.size());
        return name == "target" ? "invalid target" : "missing " + std::string(name);
    }
    return std::nullopt;
}

std::optional<std::string> argument_error(Arguments args,
                                          std::initializer_list<std::string_view> names) {
    if (args.size() > names.size()) {
        return "unexpected argument";
    }
    return missing_argument(args, names);
}

int print_json(const core::Json& value) {
    std::cout << core::serialize_json(value) << '\n';
    return finish_output();
}

template <typename Value>
int print_json(const core::Result<Value, platform::ReleaseError>& result) {
    if (!result) {
        return fail(platform::error_message(result.error()));
    }
    return print_json(platform::to_json(*result));
}

int manifest(Arguments args) {
    if (const auto error = argument_error(args, {"root", "source-sha", "tree-sha", "rustc", "compiler",
                                                 "linker", "cargo-lock-sha256", "target"})) {
        return fail(*error);
    }
    if (args[0].empty()) {
        return fail("missing root");
    }
    const auto target = core::parse_native_target(args[7]);
    if (!target) {
        return fail("invalid target");
    }
    const std::filesystem::path root(args[0]);
    const auto policy = platform::policy_hash(root);
    if (!policy) {
        return fail(platform::error_message(policy.error()));
    }
    const auto pin = core::ReleasePin::make(args[1], *policy, *target);
    if (!pin) {
        return fail(core::error_message(pin.error().kind));
    }
    const platform::BuildProvenance provenance{
        std::string(args[3]), std::string(args[4]), std::string(args[5]),
    };
    const auto built = platform::build_manifest(root, *pin, pin->git_sha(), args[2], provenance, args[6]);
    if (!built) {
        return fail(platform::error_message(built.error()));
    }
    const auto written = platform::write_manifest(root, *built);
    if (!written) {
        return fail(platform::error_message(written.error()));
    }
    return print_json(built);
}

core::Result<core::ReleasePin, std::string_view> parse_pin(std::string_view sha,
                                                          std::string_view policy_sha256,
                                                          std::string_view target_name) {
    const auto target = core::parse_native_target(target_name);
    if (!target) {
        return std::string_view("invalid target");
    }
    auto pin = core::ReleasePin::make(sha, policy_sha256, *target);
    if (!pin) {
        return core::error_message(pin.error().kind);
    }
    return std::move(*pin);
}

int verify(Arguments args) {
    if (const auto error = argument_error(args, {"home", "sha", "policy-sha256", "target"})) {
        return fail(*error);
    }
    if (args[0].empty()) {
        return fail("missing home");
    }
    const auto pin = parse_pin(args[1], args[2], args[3]);
    if (!pin) {
        return fail(pin.error());
    }
    const auto verified = platform::verify_release(std::filesystem::path(args[0]), *pin);
    if (!verified) {
        return fail(platform::error_message(verified.error()));
    }
    return print_json(platform::to_json(verified->manifest));
}

std::optional<std::filesystem::path> optional_path(std::string_view value) {
    if (value == "-" || value == "none") {
        return std::nullopt;
    }
    return std::filesystem::path(value);
}

int print_path(const core::Result<std::filesystem::path, platform::ReleaseError>& result) {
    if (!result) {
        return fail(platform::error_message(result.error()));
    }
    std::cout << result->native() << '\n';
    return finish_output();
}

int select(Arguments args) {
    // The Rust selector consumes its positional operands and leaves trailing ones unread.
    if (const auto error = missing_argument(args, {"home", "sha", "policy-sha256", "target"})) {
        return fail(*error);
    }
    const auto pin = parse_pin(args[1], args[2], args[3]);
    if (!pin) {
        return fail(pin.error());
    }
    if (args.size() < 6) {
        return fail("missing policy-sha256");
    }
    return print_path(platform::select_release(std::filesystem::path(args[0]), *pin,
                                               optional_path(args[4]), args[5]));
}

int rollback(Arguments args) {
    if (args.empty()) {
        return fail("missing home");
    }
    const auto expected = optional_path(args.size() > 1 ? args[1] : "-");
    const auto policy = args.size() > 2 ? std::optional{args[2]} : std::nullopt;
    return print_path(platform::rollback_release(std::filesystem::path(args[0]), expected, policy));
}

int inspect_abi(Arguments args) {
    if (const auto error = argument_error(args, {"path", "target"})) {
        return fail(*error);
    }
    if (args[0].empty()) {
        return fail("missing path");
    }
    const auto target = core::parse_native_target(args[1]);
    if (!target) {
        return fail("invalid target");
    }
    return print_json(platform::inspect_binary_abi(std::filesystem::path(args[0]), *target));
}

int bundle_command(Arguments args, bool create) {
    if (const auto error = argument_error(args, {"root", "pins-root", "source-sha", "tree-sha", "compiler",
                                                 "linker", "target"})) {
        return fail(*error);
    }
    if (args[0].empty() || args[1].empty()) {
        return fail(args[0].empty() ? "missing root" : "missing pins-root");
    }
    const auto target = core::parse_native_target(args[6]);
    if (!target) {
        return fail("invalid target");
    }
    const auto action = create ? bundle::create : bundle::verify;
    return print_json(action(std::filesystem::path(args[0]), std::filesystem::path(args[1]),
                             args[2], args[3], args[4], args[5], *target));
}

int run(Arguments args) {
    if (!args.empty()) {
        const auto command = args.front();
        args = args.subspan(1);
        if (command == "manifest") return manifest(args);
        if (command == "verify") return verify(args);
        if (command == "select") return select(args);
        if (command == "rollback") return rollback(args);
        if (command == "abi") return inspect_abi(args);
        if (command == "bundle-manifest") return bundle_command(args, true);
        if (command == "bundle-verify") return bundle_command(args, false);
        if (command == "resource") {
            if (const auto error = argument_error(args, {})) {
                return fail(*error);
            }
            std::cout << platform::resource::format_report(platform::resource::read_self_scope());
            return finish_output();
        }
    }
    return fail("usage: manifest|verify|select|rollback|abi|resource|bundle-manifest|bundle-verify");
}

}  // namespace

int main(int argc, char** argv) {
    if (std::signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        return fail("stdout setup failed");
    }
    if (argc < 2) {
        return run({});
    }
    const std::vector<std::string_view> args(argv + 1, argv + argc);
    for (const auto arg : args) {
        if (!core::valid_utf8(arg)) {
            return fail("invalid UTF-8 argument");
        }
    }
    return run(args);
}

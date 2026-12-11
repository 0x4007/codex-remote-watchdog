#pragma once

#include "socket_fixture.hpp"
#include "watchdog/io/process.hpp"
#include "watchdog/platform/launch.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <sys/socket.h>

namespace watchdog::platform::tests {

inline fs::path engine_worker(std::string_view name) {
    const char* root = std::getenv("WATCHDOG_ENGINE_FIXTURES");
    REQUIRE_MESSAGE((root != nullptr && *root != '\0'),
                    "WATCHDOG_ENGINE_FIXTURES must contain the immutable Rust fixture workers");
    const auto worker = fs::path(root) / name;
    REQUIRE(fs::is_regular_file(worker));
    return worker;
}

inline std::array<std::string, 3> engine_args(std::string_view child) {
    return {"--exact", std::string(child), "--nocapture"};
}

inline void unconfined_engine_child(const fs::path& worker, std::string_view child,
                                    std::string_view confined_marker = "stage=started") {
    const auto args = engine_args(child);
    auto output = io::run_bounded({worker, {args.begin(), args.end()}, std::chrono::seconds(5),
                                   std::nullopt, 64 * 1024, std::map<std::string, std::string>{}});
    REQUIRE(output);
    CHECK(output->code == 0);
    const std::string text(output->stdout_bytes.begin(), output->stdout_bytes.end());
    CHECK(text.find("running 1 test") != std::string::npos);
    CHECK(text.find(child) != std::string::npos);
    CHECK(text.find(confined_marker) == std::string::npos);
}

inline core::JsonArray needs_json(const WorkerGrant& grant) {
    core::JsonArray values;
    for (const auto need : grant.needs()) {
        values.emplace_back(core::as_str(need));
    }
    return values;
}

inline std::vector<fs::path> remap_grant_paths(const std::vector<fs::path>& paths,
                                              const fs::path& from, const fs::path& to) {
    std::vector<fs::path> result;
    for (const auto& path : paths) {
        const auto relative = path.lexically_relative(from);
        REQUIRE_FALSE(relative.empty());
        REQUIRE(*relative.begin() != "..");
        result.push_back(to / relative);
    }
    return result;
}

inline core::Json parse_fixture_json(std::string_view text) {
    auto parsed = core::parse_json(text);
    REQUIRE(parsed);
    return std::move(*parsed);
}

inline core::Json parse_fixture_record(std::string_view text, std::string_view prefix) {
    while (!text.empty()) {
        const auto end = text.find('\n');
        const auto line = text.substr(0, end);
        if (line.starts_with(prefix)) {
            return parse_fixture_json(line.substr(prefix.size()));
        }
        text = end == std::string_view::npos ? std::string_view{} : text.substr(end + 1);
    }
    FAIL("worker did not emit the expected fixture record");
    return {};
}

inline const core::Json& field(const core::Json& value, std::string_view name) {
    const auto* found = value.get(name);
    REQUIRE(found != nullptr);
    return *found;
}

inline mode_t fixture_file_mode(const fs::path& path) {
    struct stat info {};
    REQUIRE(stat(path.c_str(), &info) == 0);
    return static_cast<mode_t>(info.st_mode & 0777);
}

inline std::string lowercase(std::string_view text) {
    std::string result(text);
    std::ranges::transform(result, result.begin(), [](unsigned char byte) {
        return static_cast<char>(std::tolower(byte));
    });
    return result;
}

inline void require_fixture_rebound(std::uint16_t port) {
    const io::UniqueFd listener(socket(AF_INET, SOCK_STREAM, 0));
    REQUIRE(listener);
    const int reuse = 1;
    REQUIRE(setsockopt(listener.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) == 0);
    sockaddr_in address{};
#ifdef __APPLE__
    address.sin_len = static_cast<decltype(address.sin_len)>(sizeof(address));
#endif
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    REQUIRE(bind(listener.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
    REQUIRE(listen(listener.get(), 1) == 0);
}

}  // namespace watchdog::platform::tests

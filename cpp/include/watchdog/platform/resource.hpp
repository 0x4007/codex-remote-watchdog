#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace watchdog::platform::resource {

struct ScopeSnapshot {
    std::string cgroup;
    std::map<std::string, std::string, std::less<>> values;
    std::vector<std::string> unavailable;
    bool operator==(const ScopeSnapshot&) const = default;
};

[[nodiscard]] ScopeSnapshot read_self_scope();
[[nodiscard]] ScopeSnapshot read_scope(const std::filesystem::path& root, std::string_view relative);
[[nodiscard]] std::optional<std::uint64_t> memory_peak_bytes(const ScopeSnapshot& snapshot);
[[nodiscard]] std::optional<std::uint64_t> cpu_usage_usec(const ScopeSnapshot& snapshot);
[[nodiscard]] std::string format_report(const ScopeSnapshot& snapshot);

}  // namespace watchdog::platform::resource

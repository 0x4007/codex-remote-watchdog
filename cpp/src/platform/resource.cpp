#include "watchdog/platform/resource.hpp"

#include "text.hpp"
#include "watchdog/core/json.hpp"

#include <array>
#include <charconv>
#include <fstream>
#include <system_error>

namespace watchdog::platform::resource {
namespace {

namespace fs = std::filesystem;

std::optional<std::string> read_text(const fs::path& path) {
    if (path.native().find('\0') != std::string::npos) {
        return std::nullopt;
    }
    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        return std::nullopt;
    }
    std::array<char, 4096> buffer{};
    std::string text;
    while (stream) {
        stream.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        text.append(buffer.data(), static_cast<std::size_t>(stream.gcount()));
    }
    if (!stream.eof() || stream.bad() || !core::valid_utf8(text)) {
        return std::nullopt;
    }
    return text;
}

std::string_view take_component(std::string_view& path) {
    const auto end = path.find('/');
    const auto component = path.substr(0, end);
    path = end == std::string_view::npos ? std::string_view{} : path.substr(end + 1);
    return component;
}

bool valid_cgroup_path(std::string_view path) {
    if (!path.starts_with('/')) {
        return false;
    }
    while (!path.empty()) {
        if (take_component(path) == "..") {
            return false;
        }
    }
    return true;
}

std::optional<std::uint64_t> parse_unsigned(std::string_view value) {
    if (value.starts_with('+')) {
        value.remove_prefix(1);
    }
    if (value.empty()) {
        return std::nullopt;
    }
    std::uint64_t number = 0;
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, number);
    if (parsed.ec != std::errc{} || parsed.ptr != end) {
        return std::nullopt;
    }
    return number;
}

}  // namespace

ScopeSnapshot read_self_scope() {
    auto text = read_text("/proc/self/cgroup");
    if (text) {
        auto lines = std::string_view(*text);
        while (!lines.empty()) {
            const auto line = detail::take_line(lines);
            if (line.starts_with("0::") && valid_cgroup_path(line.substr(3))) {
                return read_scope("/sys/fs/cgroup", line.substr(3));
            }
        }
    }
    return {text ? "cgroup v2 self path unavailable" : "cgroup unavailable", {},
            {"cgroup", "memory.current", "memory.peak", "memory.swap.current", "cpu.stat", "pids.current"}};
}

ScopeSnapshot read_scope(const fs::path& root, std::string_view relative) {
    auto cgroup = root;
    while (!relative.empty()) {
        const auto part = take_component(relative);
        if (part == "..") {
            return {"<invalid>", {}, {"cgroup"}};
        }
        if (!part.empty()) {
            cgroup /= part;
        }
    }
    ScopeSnapshot result{cgroup.string(), {}, {}};
    for (const auto* name : {"memory.high", "memory.max", "memory.swap.max", "cpu.max", "pids.max",
            "memory.current", "memory.peak", "memory.swap.current", "pids.current", "cpu.stat"}) {
        const auto value = read_text(cgroup / name);
        if (value) {
            result.values.emplace(name, detail::trim_space(*value));
        } else {
            result.unavailable.emplace_back(name);
        }
    }
    return result;
}

std::optional<std::uint64_t> memory_peak_bytes(const ScopeSnapshot& snapshot) {
    const auto value = snapshot.values.find("memory.peak");
    return value == snapshot.values.end() ? std::nullopt : parse_unsigned(value->second);
}

std::optional<std::uint64_t> cpu_usage_usec(const ScopeSnapshot& snapshot) {
    const auto stat = snapshot.values.find("cpu.stat");
    if (stat == snapshot.values.end()) {
        return std::nullopt;
    }
    auto lines = std::string_view(stat->second);
    while (!lines.empty()) {
        auto line = detail::take_line(lines);
        if (detail::take_word(line) == "usage_usec") {
            if (const auto usage = parse_unsigned(detail::take_word(line))) {
                return usage;
            }
        }
    }
    return std::nullopt;
}

std::string format_report(const ScopeSnapshot& snapshot) {
    auto report = "cgroup=" + snapshot.cgroup;
    for (const auto& [key, value] : snapshot.values) {
        report += "\n" + key + "=" + value;
    }
    if (!snapshot.unavailable.empty()) {
        report += "\nunavailable=";
        for (std::size_t index = 0; index < snapshot.unavailable.size(); ++index) {
            if (index != 0) {
                report += ',';
            }
            report += snapshot.unavailable[index];
        }
    }
    return report;
}

}  // namespace watchdog::platform::resource

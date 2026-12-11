#include "watchdog/controller/journal.hpp"

#include "watchdog/state/notifications.hpp"
#include "watchdog/state/router.hpp"

#include <algorithm>
#include <charconv>
#include <locale>
#include <ostream>
#include <sstream>
#include <string_view>
#include <system_error>

namespace watchdog::controller {
namespace {

constexpr int UNRESOLVED_BACKEND_EXIT_CODE = 78;
constexpr int INVALID_STATE_EXIT_CODE = 65;
constexpr std::size_t MAX_FIELD_BYTES = 64;

bool bare_log_byte(char byte) {
    return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z')
        || (byte >= '0' && byte <= '9')
        || std::string_view("._:/,-").find(byte) != std::string_view::npos;
}

std::string log_value(std::string_view value) {
    if (!value.empty() && std::ranges::all_of(value, bare_log_byte)) {
        return std::string(value);
    }
    return core::serialize_json(core::Json(value));
}

void append_log_field(std::string& line, std::string_view key, std::string_view value) {
    line.push_back(' ');
    line.append(key);
    line.push_back('=');
    line.append(log_value(value));
}

template <typename T>
std::optional<T> parse_integer(std::string_view text) {
    if (text.starts_with('+')) {
        text.remove_prefix(1);
        if (text.starts_with('-')) {
            return std::nullopt;
        }
    }
    T value{};
    const auto* end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, value);
    if (parsed.ec != std::errc{} || parsed.ptr != end) {
        return std::nullopt;
    }
    return value;
}

void remove_sign(std::string_view& text) {
    if (text.starts_with('+') || text.starts_with('-')) {
        text.remove_prefix(1);
    }
}

bool take_decimal_digits(std::string_view& text) {
    const auto end = text.find_first_not_of("0123456789");
    const auto count = end == std::string_view::npos ? text.size() : end;
    text.remove_prefix(count);
    return count != 0;
}

bool is_decimal(std::string_view text) {
    remove_sign(text);
    bool has_digits = take_decimal_digits(text);
    if (text.starts_with('.')) {
        text.remove_prefix(1);
        const bool has_fraction = take_decimal_digits(text);
        has_digits = has_digits || has_fraction;
    }
    if (!has_digits) {
        return false;
    }
    if (text.starts_with('e') || text.starts_with('E')) {
        text.remove_prefix(1);
        remove_sign(text);
        if (!take_decimal_digits(text)) {
            return false;
        }
    }
    return text.empty();
}

bool is_confidence(std::string_view text) {
    if (text == "rule") {
        return true;
    }
    if (!is_decimal(text)) {
        return false;
    }
    // libc++ accepts hexadecimal input and sets failbit on decimal underflow.
    // The syntax check above leaves range checking to the rounded value.
    std::istringstream input{std::string(text)};
    input.imbue(std::locale::classic());
    double confidence = 0;
    input >> std::noskipws >> confidence;
    return input.eof() && confidence >= 0 && confidence <= 1;
}

bool allowed_field(std::string_view key, std::string_view value) {
    if (value.size() > MAX_FIELD_BYTES) {
        return false;
    }
    if (key == "model") {
        return value == state::REPAIR_DECISION_MODEL;
    }
    if (key == "chosen" || key == "op") {
        return state::parse_repair_action(value).has_value();
    }
    if (key == "source") {
        return value == "rule" || value == "model" || value == "defer";
    }
    if (key == "failure") {
        return state::parse_gateway_decision_failure_kind(value).has_value();
    }
    if (key == "http_status") {
        const auto status = parse_integer<std::uint16_t>(value);
        return status && *status >= 100 && *status < 600;
    }
    if (key == "truncated") {
        return value == "true" || value == "false";
    }
    if (key == "outcome") {
        return value == "deferred" || value == "refresh_unverified_not_actionable";
    }
    if (key == "retry_at_ms") {
        return parse_integer<std::int64_t>(value).value_or(0) > 0;
    }
    if (key == "confidence") {
        return is_confidence(value);
    }
    if (key == "relay") {
        return value == "connected" || value == "disconnected" || value == "errored"
            || value == "unknown";
    }
    return false;
}

bool allowed_gateway_auth_result(std::string_view result) {
    return result == "ok" || result == "unknown" || result == "auth_drift"
        || result == "auth_failed" || result == "not_applicable";
}

int worker_error_exit_code(ControllerError error) {
    switch (error.kind()) {
    case ControllerError::Kind::unresolved:
    case ControllerError::Kind::denied:
        return UNRESOLVED_BACKEND_EXIT_CODE;
    case ControllerError::Kind::invalid_state:
        return INVALID_STATE_EXIT_CODE;
    case ControllerError::Kind::persistence:
        return 1;
    case ControllerError::Kind::runtime:
        if (error.runtime_cause() == core::RuntimeError::unresolved
            || error.runtime_cause() == core::RuntimeError::denied) {
            return UNRESOLVED_BACKEND_EXIT_CODE;
        }
        return 1;
    }
    return 1;
}

}  // namespace

std::string render_journal_event(const CycleEvent& event) {
    auto line = "watchdog action=" + log_value(event.action);
    if (event.host) {
        append_log_field(line, "host", *event.host);
    }
    if (event.result) {
        std::string_view result = *event.result;
        if (event.action == "gateway-auth" && !allowed_gateway_auth_result(result)) {
            result = "unknown";
        }
        append_log_field(line, "result", result);
    }
    for (const auto& [key, value] : event.fields) {
        if (allowed_field(key, value)) {
            append_log_field(line, key, value);
        }
    }
    line.push_back('\n');
    return line;
}

int finish_worker_cycle(const core::Result<CycleSummary, ControllerError>& cycle,
                        std::ostream& output) {
    if (!cycle) {
        return worker_error_exit_code(cycle.error());
    }
    try {
        for (const auto& event : cycle->events) {
            const auto line = render_journal_event(event);
            if (!output.write(line.data(), static_cast<std::streamsize>(line.size()))) {
                return 1;
            }
        }
        return output.flush() ? 0 : 1;
    } catch (...) {
        // A stream with exceptions enabled can rethrow its streambuf's own
        // exception after setting badbit. Preserve the worker's write-failure exit.
        if (output.fail()) {
            return 1;
        }
        throw;
    }
}

}  // namespace watchdog::controller

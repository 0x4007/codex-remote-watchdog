#include "watchdog/controller/journal.hpp"

#include <doctest.h>

#include <algorithm>
#include <array>
#include <sstream>
#include <stdexcept>
#include <streambuf>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace watchdog::controller::test {
namespace {

std::vector<std::string> lines(const std::string& text) {
    std::vector<std::string> result;
    std::istringstream stream(text);
    for (std::string line; std::getline(stream, line);) {
        result.push_back(std::move(line));
    }
    return result;
}

TEST_CASE("worker_cycle_emits_decision_events_once_without_other_summary_data") {
    CycleSummary summary;
    summary.overall_status = "private-summary-canary";
    summary.events = {
        CycleEvent("elephant").with_host("vps").with_result("routed")
            .field("chosen", "host_recover").field("confidence", "0.93")
            .field("model", "~liquid/d1-ultra-latest"),
        CycleEvent("elephant").with_host("mac").with_result("low-confidence")
            .field("confidence", "0.59").field("model", "~liquid/d1-ultra-latest"),
        CycleEvent("elephant").with_host("vps").with_result("http-error")
            .field("model", "~liquid/d1-ultra-latest").with_detail("private-helper-detail-canary")
            .field("access_token", "private-token-canary").field("chosen", "private-choice-canary")
            .field("confidence", std::string(1000, '0')),
        CycleEvent("gateway-auth").with_host("vps").with_result("private-unrecognized-result-canary"),
    };

    std::ostringstream output;
    CHECK(finish_worker_cycle(summary, output) == 0);
    const auto text = output.str();
    const auto log = lines(text);
    REQUIRE(log.size() == 4);
    CHECK(log[0].starts_with("watchdog action=elephant host=vps result=routed "));
    CHECK(log[0].find("confidence=0.93 model=") != std::string::npos);
    CHECK(log[1].find("result=low-confidence confidence=0.59") != std::string::npos);
    CHECK(log[2].find("result=http-error") != std::string::npos);
    CHECK(text.find("private-helper-detail-canary") == std::string::npos);
    CHECK(text.find("private-token-canary") == std::string::npos);
    CHECK(text.find("private-choice-canary") == std::string::npos);
    CHECK(text.find("private-summary-canary") == std::string::npos);
    CHECK(log[3] == "watchdog action=gateway-auth host=vps result=unknown");
    CHECK(text.find("private-unrecognized-result-canary") == std::string::npos);
    CHECK(std::ranges::all_of(log, [](const std::string& line) { return line.size() < 160; }));
}

TEST_CASE("quiet_refresh_journal_keeps_only_closed_outcome") {
    std::string text;
    for (const auto* outcome : {
             "refresh_unverified_not_actionable", "deferred", "private-outcome-canary",
         }) {
        text += render_journal_event(CycleEvent("refresh-profile")
            .with_host("pi").with_result("deferred").field("outcome", outcome)
            .field("profile", "private-profile-canary")
            .with_detail("private-helper-detail-canary"));
    }
    const std::vector<std::string> expected{
        "watchdog action=refresh-profile host=pi result=deferred outcome=refresh_unverified_not_actionable",
        "watchdog action=refresh-profile host=pi result=deferred outcome=deferred",
        "watchdog action=refresh-profile host=pi result=deferred",
    };
    CHECK(lines(text) == expected);
    CHECK(text.find("private-") == std::string::npos);
}

TEST_CASE("provider_failure_journal_keeps_only_closed_metadata") {
    const auto event = CycleEvent("gateway-decision").with_host("mac").with_result("failed")
        .field("model", "~liquid/d1-ultra-latest").field("failure", "http_error")
        .field("http_status", "402").field("truncated", "true").field("outcome", "deferred")
        .field("retry_at_ms", "1800003600000").field("body", "private-provider-body-canary")
        .with_detail("private-token-canary");
    const auto text = render_journal_event(event);
    for (const auto* expected : {
             "http_status=402", "failure=http_error", "truncated=true", "outcome=deferred",
             "retry_at_ms=1800003600000",
         }) {
        CHECK(text.find(expected) != std::string::npos);
    }
    CHECK(text.find("canary") == std::string::npos);
    const auto invalid = CycleEvent("gateway-decision").field("failure", "private-class-canary")
        .field("http_status", "999").field("truncated", "private-canary").field("retry_at_ms", "-1");
    CHECK(render_journal_event(invalid) == "watchdog action=gateway-decision\n");

    // Keep the Rust decimal syntax and its rounding at both confidence bounds.
    for (const auto* rejected : {
             "0x1p-4", "9e", "1.00000000000000011102230246251565404236316680908203126",
         }) {
        const auto candidate = CycleEvent("repair").field("confidence", rejected);
        CHECK(render_journal_event(candidate) == "watchdog action=repair\n");
    }
    for (const auto* accepted : {
             "-1e-99999", "1.00000000000000011102230246251565404236316680908203125",
         }) {
        const auto candidate = CycleEvent("repair").field("confidence", accepted);
        CHECK(render_journal_event(candidate) == "watchdog action=repair confidence="
            + std::string(accepted) + "\n");
    }
}

class BrokenOutput final : public std::streambuf {
    std::streamsize xsputn(const char*, std::streamsize) override { return 0; }
};

class BrokenFlush final : public std::stringbuf {
    int sync() override { return -1; }
};

class ThrowingOutput final : public std::streambuf {
    std::streamsize xsputn(const char*, std::streamsize) override {
        throw std::runtime_error("synthetic write failure");
    }
};

TEST_CASE("worker_cycle_keeps_error_exit_codes_and_fails_closed_on_output_error") {
    const std::array failures{
        std::pair{ControllerError::denied, 78},
        std::pair{ControllerError::invalid_state, 65},
        std::pair{ControllerError::persistence, 1},
        std::pair{ControllerError::unresolved, 78},
        std::pair{ControllerError(core::RuntimeError::unresolved), 78},
        std::pair{ControllerError(core::RuntimeError::denied), 78},
        std::pair{ControllerError(core::RuntimeError::deadline), 1},
    };
    for (const auto& [error, code] : failures) {
        std::ostringstream output;
        CHECK(finish_worker_cycle(error, output) == code);
        CHECK(output.str().empty());
    }

    CycleSummary summary;
    summary.overall_status = "ok";
    summary.events = {CycleEvent("cycle").with_result("lock-held")};
    BrokenOutput buffer;
    std::ostream output(&buffer);
    CHECK(finish_worker_cycle(summary, output) == 1);
    BrokenFlush broken_flush;
    std::ostream flush_stream(&broken_flush);
    CHECK(finish_worker_cycle(summary, flush_stream) == 1);
    ThrowingOutput throwing_buffer;
    std::ostream throwing_stream(&throwing_buffer);
    throwing_stream.exceptions(std::ios::badbit);
    CHECK(finish_worker_cycle(summary, throwing_stream) == 1);
}

TEST_CASE("journal_values_cannot_inject_extra_lines") {
    const auto text = render_journal_event(CycleEvent("line\n\"quoted\"\t"));
    CHECK(text == "watchdog action=\"line\\n\\\"quoted\\\"\\t\"\n");
}

}  // namespace
}  // namespace watchdog::controller::test

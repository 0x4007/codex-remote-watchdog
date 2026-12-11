#include <doctest.h>

#include "watchdog/core/protocol.hpp"

#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

namespace {
using namespace watchdog::core;

std::string golden(const char* name) {
    std::ifstream file(std::filesystem::path(WATCHDOG_CORE_FIXTURES) / name, std::ios::binary);
    REQUIRE(file.is_open());
    return {std::istreambuf_iterator<char>(file), {}};
}

TEST_CASE("all verb needs match the Rust capability table in dispatch order") {
    JsonArray table;
    for (const auto verb : ALL_VERBS) {
        JsonArray needs;
        for (const auto need : verb_needs(verb)) {
            needs.emplace_back(as_str(need));
        }
        table.emplace_back(JsonArray{as_str(verb), std::move(needs)});
    }
    CHECK(serialize_json(table, JsonFormat::pretty) == golden("verb-needs.json"));
}

TEST_CASE("probe fields, explicit nulls and flattened keys serialize in Rust wire order") {
    const auto wire = parse_json(R"({
        "unknown":{"z":-1,"a":18446744073709551615}, "threads":{"active":0,"total":42},
        "rateLimits":{"primaryUsedPercent":12.5}, "managedCodexVersion":null,
        "remoteControl":{"futureFlag":true,"status":"connected"}, "socketPresent":true,"status":"ok"
    })");
    REQUIRE(wire);
    const auto report = probe_report_from_json(*wire);
    REQUIRE(report);
    CHECK(report->is_success());
    CHECK(serialize_json(to_json(*report), JsonFormat::pretty) == golden("probe-report.json"));
}

TEST_CASE("JSON number boundaries match the Rust wire serializer") {
    const auto corpus = parse_json(golden("number-spellings.json"));
    REQUIRE(corpus);
    REQUIRE(corpus->as_array());
    for (const auto& sample : *corpus->as_array()) {
        const auto* pair = sample.as_array();
        REQUIRE(pair);
        REQUIRE(pair->size() == 2);
        const auto* input = pair->front().as_string();
        REQUIRE(input);
        CAPTURE(*input);
        const auto parsed = parse_json(*input);
        if (pair->back().is_null()) {
            CHECK_FALSE(parsed);
        } else {
            REQUIRE(parsed);
            REQUIRE(pair->back().as_string());
            CHECK(serialize_json(*parsed) == *pair->back().as_string());
        }
    }
}
}  // namespace

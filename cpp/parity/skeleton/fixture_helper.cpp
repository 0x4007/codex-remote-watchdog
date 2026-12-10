#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>

#include <unistd.h>

namespace {

bool replace(std::string& text, std::string_view old_value, std::string_view new_value) {
    const auto index = text.find(old_value);
    if (index == std::string::npos) {
        return false;
    }
    text.replace(index, old_value.size(), new_value);
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        return 78;
    }
    std::ifstream input(argv[1], std::ios::binary);
    if (!input) {
        return 78;
    }
    std::string json{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    if (input.bad() || json.empty()) {
        return 78;
    }

    const auto mode = std::filesystem::path(argv[1]).stem().string();
    if (mode == "mismatch") {
        if (!replace(json, "\"ready\"", "\"busy\"")) {
            return 78;
        }
    } else if (mode == "precision") {
        if (!replace(json, "18446744073709551617", "18446744073709551618")) {
            return 78;
        }
    } else if (mode == "similar-key") {
        if (!replace(json, "\"timestamp_ms\": 26", "\"timestamp_ms\": 27")) {
            return 78;
        }
    } else if (mode == "missing-key") {
        if (!replace(json, "\"detail\": null,", "")) {
            return 78;
        }
    } else if (mode == "fixture with spaces") {
        json = R"({
            "elapsed_ms": 25,
            "hostname": "fixture-b",
            "limits": [0.1e1000000000, -10e-1000000000, 10e9999999999],
            "results": [
                {
                    "run_id": "different",
                    "pid": 98,
                    "label": "\u0074eam 👋",
                    "count": 1844674407370955161.70e1,
                    "status": "ready",
                    "detail": null,
                    "timestamp_ms": 26,
                    "timestamp": 33
                }
            ]
        })";
    } else if (mode == "streams") {
        std::cout << std::string(256 * 1024, ' ');
        std::cerr << std::string(256 * 1024, 'e');
        std::cout << std::string(256 * 1024, ' ');
    } else if (mode == "overflow-stdout") {
        std::cout << std::string(1024 * 1024 + 1, ' ');
    } else if (mode == "overflow-stderr") {
        std::cerr << std::string(1024 * 1024 + 1, 'e');
    } else if (mode == "malformed") {
        json = R"({"a":9,"b":"\uD800"})";
    } else if (mode == "nonzero") {
        std::cerr << "fixture stderr retained privately\n";
        std::cout << json;
        return 42;
    } else if (mode == "descendant") {
        const auto child = fork();
        if (child == -1) {
            return 78;
        }
        if (child == 0) {
            sleep(30);
            _exit(0);
        }
    } else if (mode == "timeout") {
        sleep(30);
        return 78;
    } else {
        return 78;
    }
    std::cout << json;
    return 0;
}

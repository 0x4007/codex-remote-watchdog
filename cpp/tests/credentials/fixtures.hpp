#pragma once

#include "watchdog/credentials/credentials.hpp"

#include <doctest.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace credentials_fixture {

namespace fs = std::filesystem;
using namespace watchdog::credentials;

inline constexpr std::int64_t NOW = 1'900'000'000'000;
inline constexpr std::string_view ACCOUNT = "fabricated-account";
inline constexpr std::string_view USER = "fabricated-user";
inline constexpr std::string_view REFRESH = "FABRICATED-NONFUNCTIONAL-REFRESH";

class TempDir {
public:
    TempDir() {
        auto pattern = (fs::current_path() / "credentials-XXXXXX").string();
        const char* created = mkdtemp(pattern.data());
        REQUIRE(created != nullptr);
        path = created;
    }

    ~TempDir() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }

    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    fs::path path;
};

inline watchdog::core::ProfileId profile(std::string_view id = "primary") {
    return *watchdog::core::ProfileId::parse(id);
}

inline std::vector<std::uint8_t> bytes(std::string_view text) {
    return {text.begin(), text.end()};
}

inline std::vector<std::uint8_t> encode(const watchdog::core::Json& json) {
    return bytes(watchdog::core::serialize_json(watchdog::core::sorted_json(json)));
}

inline std::string_view text(Bytes file) {
    return file.empty() ? std::string_view{} :
        std::string_view(reinterpret_cast<const char*>(file.data()), file.size());
}

inline void write(const fs::path& path, Bytes data) {
    std::ofstream output(path, std::ios::binary);
    output.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    output.close();
    REQUIRE(output.good());
}

inline void write(const fs::path& path, std::string_view data) {
    write(path, bytes(data));
}

inline std::string fake_jwt(std::string_view claims) {
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    unsigned int bits = 0;
    unsigned int count = 0;
    std::string jwt = "e30.";
    for (const char character : claims) {
        bits = (bits << 8U) | static_cast<unsigned char>(character);
        count += 8;
        while (count >= 6) {
            count -= 6;
            jwt += alphabet[(bits >> count) & 63U];
        }
    }
    if (count != 0) {
        jwt += alphabet[(bits << (6U - count)) & 63U];
    }
    return jwt + ".fabricated";
}

inline std::vector<std::uint8_t> native_store(std::int64_t expires_ms, std::string_view account = ACCOUNT,
                                             std::string_view user = USER) {
    using watchdog::core::JsonObject;
    const auto claim = watchdog::core::serialize_json(JsonObject{
        {"exp", expires_ms / 1'000},
        {"https://api.openai.com/auth", JsonObject{{"chatgpt_account_id", account},
                                                     {"chatgpt_user_id", user}}},
    });
    return encode(JsonObject{
        {"auth_mode", "chatgpt"},
        {"tokens", JsonObject{{"access_token", fake_jwt(claim)}, {"account_id", account},
                               {"refresh_token", REFRESH}}},
        {"last_refresh", "2027-01-15T07:00:00.000Z"},
    });
}

inline AccessEnvelope binding_for(Bytes source, AccessOwnerHost owner = AccessOwnerHost::vps) {
    auto auth = project_access(source, NOW);
    REQUIRE(auth.has_value());
    AccessBinding binding{owner, SharedProfile::primary, sha256_hex(source), sha256_hex(auth_bytes(*auth)),
                          account_hash(ACCOUNT), user_hash(USER), {}};
    return {std::move(binding), std::string(ACCESS_SHARING), AccessOperation::import_profile,
            std::move(auth)};
}

}  // namespace credentials_fixture

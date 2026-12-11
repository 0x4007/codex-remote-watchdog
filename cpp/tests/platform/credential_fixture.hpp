#pragma once

#include "fixtures.hpp"
#include "watchdog/platform/digest.hpp"

#include <span>

namespace watchdog::platform::tests {

inline std::string fixture_hash(std::string_view text) {
    const auto bytes = std::span(reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
    auto digest = sha256_bytes(bytes);
    REQUIRE(digest.has_value());
    return std::move(*digest);
}

inline std::string fixture_base64url(std::string_view text) {
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::uint32_t digits = 0;
    unsigned bits = 0;
    std::string result;
    for (const auto ch : text) {
        digits = (digits << 8U) | static_cast<unsigned char>(ch);
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            result.push_back(alphabet[(digits >> bits) & 63U]);
        }
    }
    if (bits != 0) {
        result.push_back(alphabet[(digits << (6 - bits)) & 63U]);
    }
    return result;
}

struct AccessFixture {
    std::string native;
    std::string leaf;
    core::JsonObject binding;
    std::string token;
};

inline AccessFixture make_access_fixture(std::string_view account, std::string_view user, std::int64_t now) {
    const auto claims = core::serialize_json(core::sorted_json(core::JsonObject{
        {"exp", (now + 86'400'000) / 1000},
        {"https://api.openai.com/auth", core::JsonObject{{"chatgpt_account_id", account},
                                                        {"chatgpt_user_id", user}}},
    }));
    auto token = "e30." + fixture_base64url(claims) + ".fabricated";
    auto native = core::serialize_json(core::sorted_json(core::JsonObject{
        {"auth_mode", "chatgpt"},
        {"tokens", core::JsonObject{{"access_token", token}, {"account_id", account},
                                    {"refresh_token", "FABRICATED-NEVER-TRANSFER"}}},
    }));
    auto leaf = core::serialize_json(core::JsonObject{
        {"auth_mode", "chatgptAuthTokens"}, {"OPENAI_API_KEY", nullptr},
        {"tokens", core::JsonObject{{"id_token", token}, {"access_token", token},
                                    {"refresh_token", ""}, {"account_id", account}}},
    });
    core::JsonObject binding{
        {"ownerHost", "vps"}, {"ownerProfile", "primary"}, {"sourceSha256", fixture_hash(native)},
        {"leafSha256", fixture_hash(leaf)}, {"accountIdHash", fixture_hash(account).substr(0, 16)},
        {"userIdHash", fixture_hash(user).substr(0, 16)},
    };
    return {std::move(native), std::move(leaf), std::move(binding), std::move(token)};
}

inline core::Json access_envelope(core::JsonObject binding, std::string_view operation,
                                  std::optional<core::Json> auth = std::nullopt) {
    binding.emplace_back("sharing", "access-only-v1");
    binding.emplace_back("op", operation);
    if (auth) {
        binding.emplace_back("auth", std::move(*auth));
    }
    return binding;
}

}  // namespace watchdog::platform::tests

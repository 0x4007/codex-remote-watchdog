#include "digest.hpp"

#include <array>
#include <cstdint>
#include <limits>

#if defined(WATCHDOG_CONTROLLER_USE_OPENSSL)
#include <openssl/evp.h>
#else
#include <CommonCrypto/CommonDigest.h>
#endif

namespace watchdog::controller {

std::optional<std::string> sha256_hex(std::string_view bytes) {
    std::array<std::uint8_t, 32> digest{};
#if defined(WATCHDOG_CONTROLLER_USE_OPENSSL)
    unsigned int size = 0;
    if (::EVP_Digest(bytes.data(), bytes.size(), digest.data(), &size, ::EVP_sha256(),
                     nullptr) != 1 || size != digest.size()) {
        return std::nullopt;
    }
#else
    if (bytes.size() > std::numeric_limits<CC_LONG>::max() ||
        !::CC_SHA256(bytes.data(), static_cast<CC_LONG>(bytes.size()), digest.data())) {
        return std::nullopt;
    }
#endif
    constexpr std::string_view hex = "0123456789abcdef";
    std::string result;
    result.reserve(digest.size() * 2);
    for (const auto byte : digest) {
        result.push_back(hex[byte >> 4U]);
        result.push_back(hex[byte & 0x0FU]);
    }
    return result;
}

}  // namespace watchdog::controller

#include "digest_internal.hpp"

#include "watchdog/io/fd.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <limits>
#include <unistd.h>

#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
#else
#include <memory>
#include <openssl/evp.h>
#endif

namespace watchdog::platform {
namespace {

constexpr auto DIGEST_BYTES = 32;
using Bytes = std::span<const std::uint8_t>;
using Digest = std::array<std::uint8_t, DIGEST_BYTES>;

class Sha256 {
public:
#ifdef __APPLE__
    bool start() { return CC_SHA256_Init(&context_) == 1; }

    bool update(Bytes bytes) {
        while (!bytes.empty()) {
            const auto count = std::min<std::size_t>(bytes.size(), std::numeric_limits<CC_LONG>::max());
            if (CC_SHA256_Update(&context_, bytes.data(), static_cast<CC_LONG>(count)) != 1) {
                return false;
            }
            bytes = bytes.subspan(count);
        }
        return true;
    }

    bool finish(Digest& bytes) { return CC_SHA256_Final(bytes.data(), &context_) == 1; }

private:
    CC_SHA256_CTX context_{};
#else
    bool start() { return context_ && EVP_DigestInit_ex(context_.get(), EVP_sha256(), nullptr) == 1; }
    bool update(Bytes bytes) {
        return bytes.empty() || EVP_DigestUpdate(context_.get(), bytes.data(), bytes.size()) == 1;
    }
    bool finish(Digest& bytes) {
        unsigned int size = 0;
        return EVP_DigestFinal_ex(context_.get(), bytes.data(), &size) == 1 && size == bytes.size();
    }

private:
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context_{EVP_MD_CTX_new(), EVP_MD_CTX_free};
#endif
};

std::string to_hex(const Digest& bytes) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string encoded;
    encoded.reserve(bytes.size() * 2);
    for (const auto byte : bytes) {
        encoded.push_back(digits[byte >> 4]);
        encoded.push_back(digits[byte & 0x0f]);
    }
    return encoded;
}

core::Result<std::string, std::error_code> finish(Sha256& hash) {
    Digest digest{};
    if (!hash.finish(digest)) {
        return std::make_error_code(std::errc::io_error);
    }
    return to_hex(digest);
}

}  // namespace

core::Result<std::string, std::error_code> release_detail::sha256_parts(std::span<const Bytes> parts) {
    Sha256 digest;
    if (!digest.start()) {
        return std::make_error_code(std::errc::io_error);
    }
    for (const auto part : parts) {
        if (!digest.update(part)) {
            return std::make_error_code(std::errc::io_error);
        }
    }
    return finish(digest);
}

core::Result<std::string, std::error_code> sha256_bytes(Bytes bytes) {
    return release_detail::sha256_parts(std::span{&bytes, 1});
}

core::Result<std::string, std::error_code> sha256_path(const std::filesystem::path& path) {
    if (path.native().find('\0') != std::string::npos) {
        return std::make_error_code(std::errc::invalid_argument);
    }
    const io::UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd) {
        return std::error_code(errno, std::generic_category());
    }
    Sha256 digest;
    if (!digest.start()) {
        return std::make_error_code(std::errc::io_error);
    }
    std::array<std::uint8_t, 64 * 1024> buffer{};
    for (;;) {
        const auto read = ::read(fd.get(), buffer.data(), buffer.size());
        if (read < 0 && errno == EINTR) {
            continue;
        }
        if (read < 0) {
            return std::error_code(errno, std::generic_category());
        }
        if (read == 0) {
            return finish(digest);
        }
        if (!digest.update(std::span(buffer).first(static_cast<std::size_t>(read)))) {
            return std::make_error_code(std::errc::io_error);
        }
    }
}

}  // namespace watchdog::platform

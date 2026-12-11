#pragma once

#include "watchdog/credentials/credentials.hpp"
#include "watchdog/io/fd.hpp"

namespace watchdog::credentials::detail {

[[nodiscard]] inline Bytes as_bytes(std::string_view text) noexcept {
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

[[nodiscard]] inline std::string_view as_text(Bytes bytes) noexcept {
    return bytes.empty() ? std::string_view{} :
        std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

[[nodiscard]] inline const std::string* string_field(const core::Json& value,
                                                      std::string_view key) noexcept {
    const auto* field = value.get(key);
    return field ? field->as_string() : nullptr;
}

template <typename T>
[[nodiscard]] core::Json nullable(const std::optional<T>& value) {
    return value ? core::Json(*value) : core::Json{};
}

[[nodiscard]] std::optional<ExternalAuth> decode_external_auth(const core::Json& value);
[[nodiscard]] bool has_duplicate_field(const core::Json& value, std::string_view key) noexcept;

[[nodiscard]] std::optional<accounts::Profile> active_profile(const std::filesystem::path& home,
                                                               const core::ProfileId& profile);
[[nodiscard]] accounts::Profile canonical_profile(const std::filesystem::path& home,
                                                    const core::ProfileId& profile);
[[nodiscard]] bool primary_creation_allowed(const std::filesystem::path& home);
[[nodiscard]] std::optional<std::string> file_sha256_or_none(const std::filesystem::path& path);
[[nodiscard]] core::Result<void, std::error_code> prepare_private_dir(
    const std::filesystem::path& path, bool create_parents);
[[nodiscard]] core::Result<void, std::error_code> write_new_private(
    const std::filesystem::path& path, Bytes bytes);
[[nodiscard]] core::Result<void, std::error_code> write_new_private_at(
    int directory, const std::filesystem::path& name, Bytes bytes);
using CredentialSnapshot = std::optional<std::vector<std::uint8_t>>;
[[nodiscard]] core::Result<CredentialSnapshot, std::error_code> read_regular_optional_at(
    int directory, const std::filesystem::path& name);
[[nodiscard]] std::filesystem::path destination_directory(const std::filesystem::path& destination);
[[nodiscard]] core::Result<io::UniqueFd, std::error_code> lock_destination_directory(
    const std::filesystem::path& directory);
[[nodiscard]] bool destination_directory_matches(int descriptor, const std::filesystem::path& directory);
[[nodiscard]] std::optional<PromoteResult> promotion_precondition(
    std::optional<std::string_view> expected, const std::optional<std::string>& current);
[[nodiscard]] std::optional<std::string> snapshot_sha256(const CredentialSnapshot& snapshot);
[[nodiscard]] PromoteResult publish_locked_promotion(
    const std::filesystem::path& base_dir, const core::ProfileId& profile,
    const std::filesystem::path& destination, const io::UniqueFd& directory_fd,
    const CredentialSnapshot& snapshot, std::optional<std::string> current, Bytes bytes);
[[nodiscard]] std::string unique_suffix();

}  // namespace watchdog::credentials::detail

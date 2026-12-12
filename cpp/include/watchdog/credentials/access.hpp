#pragma once

#include "watchdog/core/runtime.hpp"
#include "watchdog/credentials/credentials.hpp"

namespace watchdog::credentials {

enum class SharedAccessErrorKind { detail, runtime, io, protocol };

struct SharedAccessError {
    SharedAccessErrorKind kind;
    std::string_view detail{};
    std::optional<core::RuntimeError> runtime_error{};
    std::error_code io_error{};
    bool operator==(const SharedAccessError&) const = default;
};

template <typename T>
using SharedAccessResult = core::Result<T, SharedAccessError>;

struct ImportResult {
    std::string op;
    bool ok;
    core::ProfileId profile;
    PromoteResult result;
    std::optional<std::string> sharing;
    bool operator==(const ImportResult&) const = default;
};

struct AdoptResult {
    std::string op;
    bool ok;
    core::ProfileId profile;
    std::string result;
    std::optional<std::string> login_type;
    std::optional<std::string> auth_mode;
    std::optional<bool> native_authenticated_read;
    bool operator==(const AdoptResult&) const = default;
};

[[nodiscard]] core::Json to_json(const ImportResult& result);
[[nodiscard]] core::Json to_json(const AdoptResult& result);

[[nodiscard]] core::UsageValidation validate_credential_with_runtime(
    Bytes bytes, const core::ProfileId& profile, core::RuntimePort& runtime);
[[nodiscard]] SharedAccessResult<void> migration_idle(const accounts::Profile& profile,
                                                       bool identity_known,
                                                       core::RuntimePort& runtime);
[[nodiscard]] SharedAccessResult<void> migration_idle(const std::filesystem::path& home,
                                                       const core::ProfileId& profile,
                                                       bool identity_known,
                                                       core::RuntimePort& runtime);
[[nodiscard]] SharedAccessResult<std::vector<std::uint8_t>> export_shared_access(
    const std::filesystem::path& home, const core::ProfileId& profile, const AccessEnvelope& request,
    core::RuntimePort& runtime, std::int64_t now_ms);
[[nodiscard]] SharedAccessResult<std::vector<std::uint8_t>> export_shared_access(
    const accounts::Profile& profile, const AccessEnvelope& request,
    core::RuntimePort& runtime, std::int64_t now_ms);
[[nodiscard]] SharedAccessResult<ImportResult> import_shared_access(
    const std::filesystem::path& home, core::ExecutionTarget target, const core::ProfileId& profile,
    std::optional<std::string_view> expected_sha, std::string_view expected_account_hash,
    const AccessEnvelope& envelope, core::RuntimePort& runtime, std::int64_t now_ms);
[[nodiscard]] SharedAccessResult<ImportResult> import_shared_access(
    const std::filesystem::path& home, core::ExecutionTarget target, const accounts::Profile& profile,
    std::optional<std::string_view> expected_sha, std::string_view expected_account_hash,
    const AccessEnvelope& envelope, core::RuntimePort& runtime, std::int64_t now_ms);
[[nodiscard]] SharedAccessResult<AdoptResult> adopt_shared_access(
    const std::filesystem::path& home, const AccessEnvelope& envelope, core::RuntimePort& runtime,
    std::int64_t now_ms);
[[nodiscard]] SharedAccessResult<AdoptResult> adopt_shared_access(
    const std::filesystem::path& home, const accounts::Profile& profile,
    const AccessEnvelope& envelope, core::RuntimePort& runtime, std::int64_t now_ms);

}  // namespace watchdog::credentials

#pragma once

#include "watchdog/controller/model.hpp"
#include "watchdog/credentials/owner_handover.hpp"

namespace watchdog::controller {

enum class AccessOperation { export_access, import_access, adopt, gateway_pool_repair };
using credentials::OwnerHandover;

// The fixed external auth layout has no refresh material. Only its validated
// access leaf enters an import or adopt request.
struct ExternalAuth {
    std::string access_token;
    std::string account_id;
    std::optional<std::string> last_refresh;
};

[[nodiscard]] core::Json encode_external_auth(const ExternalAuth& auth);
[[nodiscard]] std::optional<OwnerHandover> make_owner_handover(
    const state::AccessBinding& previous, const std::string& previous_sha256);
[[nodiscard]] std::vector<std::uint8_t> access_request_bytes(
    const state::AccessBinding& binding, AccessOperation operation, const ExternalAuth* auth = nullptr,
    const OwnerHandover* handover = nullptr);

[[nodiscard]] std::optional<ExternalAuth> export_owner(core::RuntimePort& runtime,
                                                     core::ExecutionTarget owner,
                                                     const core::ProfileId& profile,
                                                     const state::AccessBinding& binding);

}  // namespace watchdog::controller

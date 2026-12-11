#include "credential_ops.hpp"

#include "watchdog/credentials/access.hpp"
#include "watchdog/helper/gateway_ops.hpp"
#include "watchdog/helper/support.hpp"

#include <algorithm>

namespace watchdog::helper {
namespace {

std::string access_error_detail(const credentials::SharedAccessError& error) {
    using enum credentials::SharedAccessErrorKind;
    switch (error.kind) {
        case detail: return std::string(error.detail);
        case runtime:
            if (error.runtime_error == core::RuntimeError::denied) return "access operation capability denied";
            if (error.runtime_error == core::RuntimeError::deadline) return "access operation timed out";
            return "access operation runtime failed";
        case io: return "access storage failed";
        case protocol: return "access protocol failed";
    }
    return "access protocol failed";
}

template<class T>
core::HelperEnvelope result_envelope(std::string_view op, const credentials::SharedAccessResult<T>& result) {
    if (!result) return envelope(op, false, access_error_detail(result.error()));
    auto encoded = credentials::to_json(*result);
    auto fields = std::move(*encoded.as_object());
    std::erase_if(fields, [](const auto& field) { return field.first == "op" || field.first == "ok"; });
    return envelope(op, result->ok, {}, std::move(fields));
}

}  // namespace

core::HelperEnvelope credential_operation(const HelperScope& scope, const core::HelperRequest& request,
                                           core::RuntimePort& runtime, const core::Clock& clock) {
    const auto& invocation = request.invocation();
    const auto op = core::as_str(invocation.verb());
    const auto expected = credentials::access_operation_for(invocation.verb());
    if (!expected || !request.stdin_bytes())
        return envelope(op, false, std::string(credentials::LEGACY_CREDENTIAL_REFUSAL));
    const auto parsed = credentials::parse_access_only_request(*request.stdin_bytes(), *expected);
    if (!parsed) return envelope(op, false, std::string(credentials::LEGACY_CREDENTIAL_REFUSAL));

    using enum credentials::AccessOperation;
    switch (*expected) {
        case adopt: {
            const auto* primary = scope.profile(primary_profile());
            if (!primary) return envelope(op, false, "consumer adoption precondition failed");
            return result_envelope(op, credentials::adopt_shared_access(scope.home, *primary, *parsed,
                                                                         runtime, clock.wall_ms()));
        }
        case import_profile: {
            const auto& id = *invocation.profile();
            const auto* record = scope.profile(id);
            const auto import = [&](const auto& destination) {
                return credentials::import_shared_access(scope.home, scope.target, destination,
                    invocation.expected_sha256(), *invocation.account_hash(), *parsed, runtime,
                    clock.wall_ms());
            };
            // Discovery omits a genuinely missing store. The ID overload also
            // checks retirement and directory admission for first import.
            return result_envelope(op, record ? import(*record) : import(id));
        }
        case export_profile: {
            const auto& profile = *invocation.profile();
            const auto* record = scope.profile(profile);
            const auto bytes = record ? credentials::export_shared_access(*record, *parsed, runtime, clock.wall_ms())
                : credentials::export_shared_access(scope.home, profile, *parsed, runtime, clock.wall_ms());
            if (!bytes) return envelope(op, false, access_error_detail(bytes.error()));
            const auto access = core::parse_json(std::string_view(
                reinterpret_cast<const char*>(bytes->data()), bytes->size()));
            return envelope(op, true, {}, {{"profile", profile.value()}, {"sharing", credentials::ACCESS_SHARING},
                                            {"access", access ? *access : core::Json{}}});
        }
        case gateway_pool_repair: return helper::gateway_pool_repair(scope, runtime, clock);
    }
    return envelope(op, false, std::string(credentials::LEGACY_CREDENTIAL_REFUSAL));
}

}  // namespace watchdog::helper

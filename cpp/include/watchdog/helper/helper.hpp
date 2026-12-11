#pragma once

#include "watchdog/core/runtime.hpp"

#include <filesystem>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace watchdog::gateway {
struct GatewayPoolFacts;
}

namespace watchdog::helper {

enum class HelperErrorKind { unresolved, invalid_request, denied, runtime };

struct HelperError {
    HelperErrorKind kind;
    std::optional<core::RuntimeError> source{};
    bool operator==(const HelperError&) const = default;
};

[[nodiscard]] std::string error_message(const HelperError& error);

// Implemented by the platform after launch identity, invocation and grants
// are verified. No part of this context is decoded from helper stdin.
class HelperContext {
public:
    virtual ~HelperContext() = default;
    [[nodiscard]] virtual core::ExecutionTarget target() const = 0;
    [[nodiscard]] virtual const std::filesystem::path& home() const = 0;
    [[nodiscard]] virtual const core::HelperInvocation& invocation() const = 0;
    [[nodiscard]] virtual std::span<const accounts::Profile> profiles() const = 0;
    [[nodiscard]] virtual bool allows(core::VerbNeed need) const = 0;
};

class HelperScope {
public:
    core::ExecutionTarget target;
    std::filesystem::path home;
    core::HelperInvocation invocation;
    std::vector<accounts::Profile> profiles;

    [[nodiscard]] static HelperScope from_context(const HelperContext& context);
    [[nodiscard]] static HelperScope fixture(core::ExecutionTarget target,
        std::filesystem::path home, core::HelperInvocation invocation,
        std::span<const core::VerbNeed> allowed);
#ifndef NDEBUG
    [[nodiscard]] static core::Result<HelperScope, HelperError> fixture_gateway_reload(
        std::filesystem::path home, std::span<const core::VerbNeed> allowed);
#endif
    [[nodiscard]] bool allows(core::VerbNeed need) const;
    [[nodiscard]] std::string_view host_name() const { return core::as_str(target); }
    [[nodiscard]] bool gateway_fixture() const;
    [[nodiscard]] const accounts::Profile* profile(const core::ProfileId& id) const;

private:
    HelperScope(core::ExecutionTarget target, std::filesystem::path home,
        core::HelperInvocation invocation, std::vector<accounts::Profile> profiles,
        std::vector<core::VerbNeed> allowed);
    std::vector<core::VerbNeed> allowed_;
    bool gateway_fixture_ = false;
};

using HelperResult = core::Result<core::HelperEnvelope, HelperError>;

[[nodiscard]] HelperResult dispatch(const HelperContext& context, const core::HelperRequest& request,
                                    core::RuntimePort& runtime, const core::Clock& clock);
[[nodiscard]] HelperResult run_scope(const HelperScope& scope, const core::HelperRequest& request,
                                     core::RuntimePort& runtime, const core::Clock& clock);

[[nodiscard]] core::HelperEnvelope envelope(std::string_view op, bool ok,
    std::optional<std::string> detail = {}, core::JsonObject fields = {});
[[nodiscard]] gateway::GatewayPoolFacts gateway_unknown_pool(std::string detail);

}  // namespace watchdog::helper

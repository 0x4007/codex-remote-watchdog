#pragma once

#include "watchdog/platform/launch.hpp"

namespace watchdog::platform {

[[nodiscard]] core::Result<std::pair<core::NativeRelease, std::filesystem::path>, PlatformError>
supervisor_identity();

[[nodiscard]] int run_helper_entry(std::span<const std::string> args, HelperWorkerEngine engine,
                                   AccessEnvelopeEncoder encode_access_envelope = nullptr);
[[nodiscard]] int run_controller_entry(std::span<const std::string> args, ControllerWorkerEngine engine);

}  // namespace watchdog::platform

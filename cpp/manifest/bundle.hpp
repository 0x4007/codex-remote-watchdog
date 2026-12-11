#pragma once

#include "watchdog/platform/release.hpp"

namespace watchdog::bundle {

using Result = core::Result<platform::ReleaseManifest, platform::ReleaseError>;

// The pins are supplied independently of the candidate. The packaging command
// obtains them from the named Git commit and checks its tree and build provenance.
[[nodiscard]] Result create(const std::filesystem::path& root,
                            const std::filesystem::path& pins_root,
                            std::string_view source_sha, std::string_view tree_sha,
                            std::string_view compiler, std::string_view linker,
                            core::NativeTarget target);
[[nodiscard]] Result verify(const std::filesystem::path& root,
                            const std::filesystem::path& pins_root,
                            std::string_view source_sha, std::string_view tree_sha,
                            std::string_view compiler, std::string_view linker,
                            core::NativeTarget target);

}  // namespace watchdog::bundle

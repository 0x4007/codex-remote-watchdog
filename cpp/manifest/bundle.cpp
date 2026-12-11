#include "bundle.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <fstream>
#include <map>
#include <sys/stat.h>

namespace watchdog::bundle {
namespace {

namespace fs = std::filesystem;
using platform::ReleaseError;
using platform::ReleaseErrorKind;

template <typename T>
using Checked = core::Result<T, ReleaseError>;

constexpr std::array executables{
    core::CONTROLLER_PROGRAM, core::HELPER_PROGRAM, platform::WATCHDOG_OPS_PROGRAM,
    platform::CANARY_PROGRAM,
};
constexpr std::string_view cargo_lock = "Cargo.lock";
constexpr std::string_view rustc_identity = "not used (C++)";

struct Entry {
    mode_t mode;
    std::optional<off_t> policy_bytes{};
};

using Layout = std::map<fs::path, Entry>;

ReleaseError layout_error(std::string detail) {
    return {ReleaseErrorKind::layout, std::move(detail)};
}

ReleaseError unsafe_entry(const fs::path& path) {
    return {ReleaseErrorKind::unsafe_entry, path.string()};
}

Checked<struct stat> metadata(const fs::path& path) {
    if (path.native().find('\0') != std::string::npos) {
        return unsafe_entry(path);
    }
    struct stat info{};
    if (::lstat(path.c_str(), &info) != 0) {
        if (errno == ENOENT) {
            return layout_error("missing " + path.string());
        }
        return ReleaseError{ReleaseErrorKind::io, path.string(), {errno, std::generic_category()}};
    }
    return info;
}

Checked<void> directory(const fs::path& path) {
    auto info = metadata(path);
    if (!info) {
        return info.error();
    }
    if (!S_ISDIR(info->st_mode)) {
        return unsafe_entry(path);
    }
    return {};
}

Checked<std::string> pinned_digest(const fs::path& path) {
    auto info = metadata(path);
    if (!info) {
        return info.error();
    }
    if (!S_ISREG(info->st_mode) || info->st_size == 0) {
        return unsafe_entry(path);
    }
    return platform::sha256_file(path);
}

template <typename Visit>
Checked<void> walk(const fs::path& root, Visit visit) {
    std::error_code error;
    for (fs::recursive_directory_iterator entry(root, error), end; !error && entry != end;
         entry.increment(error)) {
        auto info = metadata(entry->path());
        if (!info) {
            return info.error();
        }
        if (auto checked = visit(entry->path().lexically_relative(root), *info); !checked) {
            return checked.error();
        }
    }
    if (error) {
        return ReleaseError{ReleaseErrorKind::io, root.string(), error};
    }
    return {};
}

Checked<Layout> bundle_layout(const fs::path& pins_root, bool verify) {
    Layout layout{
        {"policies", {S_IFDIR | 0555}}, {"ops", {S_IFDIR | 0755}},
        {platform::BRIDGE_FILE, {S_IFREG | 0444}}, {platform::NATIVE_CYCLE_PROGRAM, {S_IFREG | 0755}},
    };
    for (const auto name : executables) {
        layout.emplace(name, Entry{S_IFREG | 0555});
    }
    if (verify) {
        layout.emplace(platform::MANIFEST_FILE, Entry{S_IFREG | 0444});
    }
    const auto policies = pins_root / "policies";
    if (auto checked = directory(policies); !checked) {
        return checked.error();
    }
    bool has_policy = false;
    auto collected = walk(policies, [&](const fs::path& relative, const struct stat& info) -> Checked<void> {
        const auto path = "policies" / relative;
        if (S_ISDIR(info.st_mode)) {
            layout.emplace(path, Entry{S_IFDIR | 0555});
        } else if (S_ISREG(info.st_mode) && info.st_size > 0) {
            layout.emplace(path, Entry{S_IFREG | 0444, info.st_size});
            has_policy = true;
        } else {
            return unsafe_entry(path);
        }
        return {};
    });
    if (!collected) {
        return collected.error();
    }
    if (!has_policy) {
        return layout_error("pinned policies directory is empty");
    }
    return layout;
}

Checked<void> check_layout(const fs::path& root, Layout layout) {
    const auto root_info = metadata(root);
    if (!root_info) {
        return root_info.error();
    }
    if ((root_info->st_mode & (S_IFMT | 07777)) != (S_IFDIR | 0755)) {
        return unsafe_entry(root);
    }
    auto checked = walk(root, [&](const fs::path& relative, const struct stat& info) -> Checked<void> {
        const auto match = layout.find(relative);
        if (match == layout.end() || (info.st_mode & (S_IFMT | 07777)) != match->second.mode ||
            (S_ISREG(info.st_mode) && (info.st_size == 0 || info.st_nlink != 1))) {
            return unsafe_entry(relative);
        }
        // policy_hash assembles the framed policy bytes in memory. The trusted
        // Git tree supplies the read bound for each candidate policy file.
        if (match->second.policy_bytes && info.st_size != *match->second.policy_bytes) {
            return ReleaseError{ReleaseErrorKind::hash, relative.string()};
        }
        layout.erase(match);
        return {};
    });
    if (!checked) {
        return checked.error();
    }
    if (!layout.empty()) {
        return layout_error("missing " + layout.begin()->first.string());
    }
    return {};
}

Result measure(const fs::path& root, const fs::path& pins_root,
               std::string_view source_sha, std::string_view tree_sha,
               std::string_view compiler, std::string_view linker, core::NativeTarget target,
               bool verify) {
    if (root.filename() != core::as_str(target) || root.parent_path().filename() != source_sha) {
        return layout_error("expected <source-sha>/<target>");
    }
    for (const auto& path : {root.parent_path(), pins_root, pins_root / "ops"}) {
        if (auto checked = directory(path); !checked) {
            return checked.error();
        }
    }
    for (const auto identity : {compiler, linker}) {
        if (!core::valid_utf8(identity) || std::ranges::any_of(identity, [](unsigned char ch) {
                return ch < 0x20 || ch == 0x7f;
            })) {
            return ReleaseError{ReleaseErrorKind::manifest, "invalid compiler or linker identity"};
        }
    }
    auto layout = bundle_layout(pins_root, verify);
    if (!layout) {
        return layout.error();
    }
    if (auto checked = check_layout(root, std::move(*layout)); !checked) {
        return checked.error();
    }
    const auto policy = platform::policy_hash(pins_root);
    if (!policy) {
        return policy.error();
    }
    const auto pin = core::ReleasePin::make(source_sha, *policy, target);
    if (!pin) {
        return ReleaseError{ReleaseErrorKind::manifest, std::string(core::error_message(pin.error().kind))};
    }
    const auto lock = pinned_digest(pins_root / cargo_lock);
    if (!lock) {
        return lock.error();
    }
    const platform::BuildProvenance provenance{
        std::string(rustc_identity), std::string(compiler), std::string(linker),
    };
    auto actual = platform::build_manifest(root, *pin, source_sha, tree_sha, provenance, *lock);
    if (!actual) {
        return actual.error();
    }
    if (actual->binaries.size() != executables.size() ||
        !std::ranges::all_of(executables, [&](std::string_view name) {
            return std::ranges::find(actual->binaries, name, &platform::ReleaseBinaryAbi::path) !=
                   actual->binaries.end();
        })) {
        return ReleaseError{ReleaseErrorKind::manifest, "ABI evidence must cover the four binaries"};
    }
    for (const auto asset : {platform::BRIDGE_FILE, platform::NATIVE_CYCLE_PROGRAM}) {
        const auto expected = pinned_digest(pins_root / asset);
        if (!expected) {
            return expected.error();
        }
        const auto file = std::ranges::find(actual->files, asset, &platform::ReleaseFile::path);
        if (file == actual->files.end() || file->sha256 != *expected) {
            return ReleaseError{ReleaseErrorKind::hash, std::string(asset)};
        }
    }
    return actual;
}

}  // namespace

Result create(const fs::path& root, const fs::path& pins_root,
              std::string_view source_sha, std::string_view tree_sha,
              std::string_view compiler, std::string_view linker, core::NativeTarget target) {
    auto manifest = measure(root, pins_root, source_sha, tree_sha, compiler, linker, target, false);
    if (!manifest) {
        return manifest.error();
    }
    if (auto written = platform::write_manifest(root, *manifest); !written) {
        return written.error();
    }
    std::error_code error;
    fs::permissions(root / platform::MANIFEST_FILE, fs::perms::owner_read | fs::perms::group_read |
                    fs::perms::others_read, error);
    if (error) {
        return ReleaseError{ReleaseErrorKind::io, std::string(platform::MANIFEST_FILE), error};
    }
    return manifest;
}

Result verify(const fs::path& root, const fs::path& pins_root,
              std::string_view source_sha, std::string_view tree_sha,
              std::string_view compiler, std::string_view linker, core::NativeTarget target) {
    auto measured = measure(root, pins_root, source_sha, tree_sha, compiler, linker, target, true);
    if (!measured) {
        return measured.error();
    }
    const auto canonical = core::serialize_json(platform::to_json(*measured), core::JsonFormat::pretty);
    const auto manifest = root / platform::MANIFEST_FILE;
    std::ifstream input(manifest, std::ios::binary);
    if (!input) {
        return ReleaseError{ReleaseErrorKind::io, manifest.string(), {EIO, std::generic_category()}};
    }
    std::string bytes(canonical.size(), '\0');
    input.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    if (!input || bytes != canonical || input.peek() != std::char_traits<char>::eof()) {
        return ReleaseError{ReleaseErrorKind::manifest, "staged files or provenance differ from .release.json"};
    }
    return measured;
}

}  // namespace watchdog::bundle

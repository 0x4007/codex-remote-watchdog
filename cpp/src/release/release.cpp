#include "internal.hpp"
#include "digest_internal.hpp"

#include "watchdog/io/fd.hpp"

#include <array>
#include <cerrno>
#include <fcntl.h>
#include <set>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace watchdog::platform::release_detail {

ReleaseError io_error(int value) {
    return {ReleaseErrorKind::io, {}, {value, std::generic_category()}};
}

Result<std::vector<std::uint8_t>> read_bytes(const fs::path& path, std::size_t limit) {
    if (path_has_nul(path)) {
        return io_error(EINVAL);
    }
    const io::UniqueFd file(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!file) {
        return io_error(errno);
    }
    std::vector<std::uint8_t> bytes;
    std::array<std::uint8_t, 64 * 1024> buffer{};
    for (;;) {
        const auto count = ::read(file.get(), buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return io_error(errno);
        }
        if (count == 0) {
            return bytes;
        }
        if (static_cast<std::size_t>(count) > limit - bytes.size()) {
            return ReleaseError{ReleaseErrorKind::wrong_abi,
                                path.string() + " exceeds the bounded binary size"};
        }
        bytes.insert(bytes.end(), buffer.begin(), buffer.begin() + count);
    }
}

}  // namespace watchdog::platform::release_detail

namespace watchdog::platform {
namespace {

using namespace release_detail;

constexpr std::string_view RELEASE_BASE = ".local/lib/codex-remote-watchdog";

Result<struct stat> symlink_metadata(const fs::path& path) {
    if (path_has_nul(path)) {
        return io_error(EINVAL);
    }
    struct stat info{};
    if (::lstat(path.c_str(), &info) != 0) {
        return io_error(errno);
    }
    return info;
}

bool executable(const struct stat& info) {
    return (info.st_mode & 0111) != 0;
}

// Match Unix Path::to_string_lossy, consuming the valid prefix of each
// malformed UTF-8 sequence before inserting its replacement character.
std::string lossy_utf8(std::string_view text) {
    if (core::valid_utf8(text)) {
        return std::string(text);
    }
    std::string output;
    while (!text.empty()) {
        const auto lead = static_cast<unsigned char>(text.front());
        if (lead < 0x80) {
            output.push_back(text.front());
            text.remove_prefix(1);
            continue;
        }
        std::size_t width = 0;
        if (lead >= 0xc2 && lead <= 0xdf) {
            width = 2;
        } else if (lead >= 0xe0 && lead <= 0xef) {
            width = 3;
        } else if (lead >= 0xf0 && lead <= 0xf4) {
            width = 4;
        }
        std::size_t seen = 1;
        while (seen < width && seen < text.size()) {
            const auto byte = static_cast<unsigned char>(text[seen]);
            if (byte < 0x80 || byte > 0xbf ||
                (seen == 1 && ((lead == 0xe0 && byte < 0xa0) || (lead == 0xed && byte > 0x9f) ||
                               (lead == 0xf0 && byte < 0x90) || (lead == 0xf4 && byte > 0x8f)))) {
                break;
            }
            ++seen;
        }
        if (seen == width) {
            output.append(text.substr(0, seen));
        } else {
            output += "\xef\xbf\xbd";
        }
        text.remove_prefix(seen);
    }
    return output;
}

template <typename OnFile>
Result<void> collect_files(const fs::path& root, const fs::path& current, OnFile& on_file) {
    std::error_code error;
    std::vector<fs::path> paths;
    for (fs::directory_iterator entry(current, error), end; !error && entry != end;
         entry.increment(error)) {
        paths.push_back(entry->path());
    }
    if (error) {
        return ReleaseError{ReleaseErrorKind::io, {}, error};
    }
    std::ranges::sort(paths, {}, [](const fs::path& path) { return path.filename().native(); });
    for (const auto& path : paths) {
        const auto info = symlink_metadata(path);
        if (!info) {
            return info.error();
        }
        if (S_ISDIR(info->st_mode)) {
            const auto child = collect_files(root, path, on_file);
            if (!child) {
                return child.error();
            }
        } else if (S_ISREG(info->st_mode)) {
            const auto suffix = path.lexically_relative(root);
            if (suffix.empty()) {
                return ReleaseError{ReleaseErrorKind::unsafe_entry, lossy_utf8(path.native())};
            }
            auto relative = lossy_utf8(suffix.native());
            std::ranges::replace(relative, '\\', '/');
            const auto result = on_file(path, std::move(relative), *info);
            if (!result) {
                return result.error();
            }
        } else {
            return ReleaseError{ReleaseErrorKind::unsafe_entry, lossy_utf8(path.native())};
        }
    }
    return {};
}

Result<std::vector<ReleaseFile>> collect_manifest_files(const fs::path& root) {
    std::vector<ReleaseFile> files;
    auto on_file = [&](const fs::path& path, std::string relative, const struct stat& info) -> Result<void> {
        if (relative != MANIFEST_FILE) {
            auto digest = sha256_file(path);
            if (!digest) {
                return digest.error();
            }
            files.push_back({std::move(relative), std::move(*digest),
                             static_cast<std::uint64_t>(info.st_size), executable(info)});
        }
        return {};
    };
    const auto result = collect_files(root, root, on_file);
    if (!result) {
        return result.error();
    }
    std::ranges::sort(files, {}, &ReleaseFile::path);
    return files;
}

std::array<std::uint8_t, 8> encoded_length(std::size_t length) {
    std::array<std::uint8_t, 8> bytes{};
    for (auto it = bytes.rbegin(); it != bytes.rend(); ++it) {
        *it = static_cast<std::uint8_t>(length & 0xff);
        length >>= 8;
    }
    return bytes;
}

Bytes as_bytes(std::string_view text) {
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

Result<bool> has_native_magic(const fs::path& path) {
    const io::UniqueFd file(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!file) {
        return io_error(errno);
    }
    std::array<std::uint8_t, 4> magic{};
    const auto count = ::read(file.get(), magic.data(), magic.size());
    if (count < 0) {
        return io_error(errno);
    }
    if (count != static_cast<ssize_t>(magic.size())) {
        return false;
    }
    return magic == ELF_MAGIC || magic == MACHO64_MAGIC || magic == MACHO32_MAGIC;
}

bool has_bridge(const std::vector<ReleaseFile>& files) {
    return std::ranges::any_of(files, [](const auto& file) {
        return file.path == BRIDGE_FILE && file.bytes > 0;
    });
}

bool has_cycle(const std::vector<ReleaseFile>& files) {
    return std::ranges::any_of(files, [](const auto& file) {
        return file.path == NATIVE_CYCLE_PROGRAM && file.executable;
    });
}

Result<void> required_abi_files(const std::vector<ReleaseBinaryAbi>& binaries,
                                const std::vector<ReleaseFile>& files) {
    for (const auto name : REQUIRED_ABI_BINARIES) {
        if (std::ranges::find(binaries, name, &ReleaseBinaryAbi::path) == binaries.end()) {
            return ReleaseError{ReleaseErrorKind::manifest, "missing ABI evidence for " + std::string(name)};
        }
    }
    if (!has_bridge(files)) {
        return ReleaseError{ReleaseErrorKind::manifest, "gateway-repair-bridge.mjs is absent or empty"};
    }
    if (!has_cycle(files)) {
        return ReleaseError{ReleaseErrorKind::manifest, "native-cycle is absent or not executable"};
    }
    return {};
}

Result<std::vector<ReleaseBinaryAbi>> inspect_binaries(const fs::path& root,
                                                        const std::vector<ReleaseFile>& files,
                                                        core::NativeTarget target) {
    std::vector<ReleaseBinaryAbi> binaries;
    for (const auto& file : files) {
        const auto path = root / file.path;
        const auto magic = has_native_magic(path);
        if (!magic) {
            return magic.error();
        }
        if (!*magic) {
            continue;
        }
        auto abi = inspect_binary_abi(path, target);
        if (!abi) {
            return abi.error();
        }
        binaries.push_back({file.path, file.sha256, file.bytes, std::move(*abi)});
    }
    if (const auto required = required_abi_files(binaries, files); !required) {
        return required.error();
    }
    return binaries;
}

bool is_lower_hex(std::string_view value, std::size_t length) {
    return value.size() == length && std::ranges::all_of(value, [](char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    });
}

Result<void> validate_manifest(const ReleaseManifest& manifest, const core::ReleasePin& pin) {
    if (manifest.schema_version != SCHEMA_VERSION || manifest.source_sha != pin.git_sha() ||
        manifest.platform != core::as_str(pin.target()) || manifest.policy_sha256 != pin.policy_sha256() ||
        manifest.abi_policy != ABI_POLICY || manifest.abi_policy_sha256 != abi_policy_sha256()) {
        return ReleaseError{ReleaseErrorKind::manifest, "identity differs from release pin or ABI policy"};
    }
    if (!is_lower_hex(manifest.source_sha, 40) || !is_lower_hex(manifest.tree_sha, 40) ||
        !is_lower_hex(manifest.policy_sha256, 64) || !is_lower_hex(manifest.cargo_lock_sha256, 64) ||
        !is_lower_hex(manifest.abi_policy_sha256, 64)) {
        return ReleaseError{ReleaseErrorKind::manifest, "hash shape is invalid"};
    }
    for (const auto* value : {&manifest.rustc, &manifest.compiler, &manifest.linker}) {
        if (value->empty() || value->size() > 512 || value->find('\n') != std::string::npos) {
            return ReleaseError{ReleaseErrorKind::manifest, "build provenance is invalid"};
        }
    }
    std::set<std::string_view> seen_files;
    for (const auto& file : manifest.files) {
        if (file.path.empty() || file.path.starts_with('/') || file.path.find("..") != std::string::npos ||
            file.path.find('\\') != std::string::npos || !is_lower_hex(file.sha256, 64) ||
            !seen_files.insert(file.path).second) {
            return ReleaseError{ReleaseErrorKind::manifest, "release file entry is invalid"};
        }
    }
    std::set<std::string_view> seen_binaries;
    for (const auto& binary : manifest.binaries) {
        if (!seen_binaries.insert(binary.path).second || !is_lower_hex(binary.sha256, 64) ||
            !std::ranges::any_of(manifest.files, [&](const auto& file) {
                return file.path == binary.path && file.sha256 == binary.sha256 && file.bytes == binary.bytes;
            })) {
            return ReleaseError{ReleaseErrorKind::manifest, "binary ABI entry is not bound to a file"};
        }
        if (const auto policy = validate_policy(binary.abi, pin.target()); !policy) {
            return policy.error();
        }
    }
    return required_abi_files(manifest.binaries, manifest.files);
}

Result<void> verify_file(const fs::path& root, const ReleaseFile& expected) {
    const auto path = root / expected.path;
    if (std::ranges::find(path, fs::path("..")) != path.end()) {
        return ReleaseError{ReleaseErrorKind::unsafe_entry, expected.path};
    }
    const auto info = symlink_metadata(path);
    if (!info) {
        return info.error();
    }
    if (!S_ISREG(info->st_mode)) {
        return ReleaseError{ReleaseErrorKind::unsafe_entry, expected.path};
    }
    if (static_cast<std::uint64_t>(info->st_size) != expected.bytes) {
        return ReleaseError{ReleaseErrorKind::hash, expected.path};
    }
    const auto digest = sha256_file(path);
    if (!digest) {
        return digest.error();
    }
    if (*digest != expected.sha256 || (expected.executable && !executable(*info))) {
        return ReleaseError{ReleaseErrorKind::hash, expected.path};
    }
    return {};
}

Result<io::UniqueFd> delivery_lock(const fs::path& base) {
    if (path_has_nul(base)) {
        return io_error(EINVAL);
    }
    io::UniqueFd lock(::open((base / DELIVERY_LOCK).c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0666));
    if (!lock) {
        return io_error(errno);
    }
    while (::flock(lock.get(), LOCK_EX) != 0) {
        if (errno != EINTR) {
            return io_error(errno);
        }
    }
    return lock;
}

Result<std::optional<fs::path>> current_target(const fs::path& link) {
    std::error_code error;
    auto target = fs::read_symlink(link, error);
    if (error == std::errc::no_such_file_or_directory) {
        return std::optional<fs::path>{};
    }
    if (error) {
        return ReleaseError{ReleaseErrorKind::io, {}, error};
    }
    return std::optional(std::move(target));
}

// Rust's Path comparison skips redundant separators, interior dot components,
// and trailing separators. A parent component stays visible to the comparison.
std::vector<fs::path> path_components(const fs::path& path) {
    std::vector<fs::path> components;
    for (const auto& component : path) {
        if (!component.empty() && (component != "." || components.empty())) {
            components.push_back(component);
        }
    }
    return components;
}

bool targets_match(const std::optional<fs::path>& left, const std::optional<fs::path>& right) {
    if (!left || !right) {
        return left.has_value() == right.has_value();
    }
    return path_components(*left) == path_components(*right);
}

Result<void> atomic_symlink(const fs::path& target, const fs::path& link) {
    const auto parent = link.parent_path();
    if (parent.empty()) {
        return ReleaseError{ReleaseErrorKind::selector_conflict};
    }
    const auto temporary = parent / ("." + link.filename().string() + ".tmp-" + std::to_string(::getpid()));
    ::unlink(temporary.c_str());
    if (::symlink(target.c_str(), temporary.c_str()) != 0 ||
        ::rename(temporary.c_str(), link.c_str()) != 0) {
        return io_error(errno);
    }
    return {};
}

}  // namespace

std::string error_message(const ReleaseError& error) {
    switch (error.kind) {
    case ReleaseErrorKind::layout: return "release layout is invalid: " + error.detail;
    case ReleaseErrorKind::manifest: return "release manifest is invalid: " + error.detail;
    case ReleaseErrorKind::hash: return "release file hash differs: " + error.detail;
    case ReleaseErrorKind::unsafe_entry: return "release contains a symlink or unexpected entry: " + error.detail;
    case ReleaseErrorKind::selector_conflict: return "release selector precondition changed";
    case ReleaseErrorKind::io: return "release I/O failed: " + error.source.message();
    case ReleaseErrorKind::json: return "release JSON failed: " + error.detail;
    case ReleaseErrorKind::mixed_target: return "release target is mixed";
    case ReleaseErrorKind::wrong_abi: return "binary ABI does not match the release target: " + error.detail;
    }
    return {};
}

std::string abi_policy_sha256() {
    auto hash = sha256_bytes(as_bytes(ABI_POLICY));
    return hash ? std::move(*hash) : std::string{};
}

Result<std::string> sha256_file(const fs::path& path) {
    auto digest = sha256_path(path);
    if (!digest) {
        return ReleaseError{ReleaseErrorKind::io, {}, digest.error()};
    }
    return std::move(*digest);
}

Result<std::string> policy_hash(const fs::path& root) {
    const auto policy = root / "policies";
    std::error_code error;
    if (path_has_nul(root) || !fs::is_directory(policy, error)) {
        return ReleaseError{ReleaseErrorKind::manifest, "policies directory is absent"};
    }
    struct PolicyFile {
        std::string path;
        std::vector<std::uint8_t> bytes;
        std::array<std::uint8_t, 8> path_length;
        std::array<std::uint8_t, 8> file_length;
    };
    std::vector<PolicyFile> files;
    auto on_file = [&](const fs::path& path, std::string relative, const struct stat&) -> Result<void> {
        auto bytes = read_bytes(path);
        if (!bytes) {
            return bytes.error();
        }
        const auto path_length = encoded_length(relative.size());
        const auto file_length = encoded_length(bytes->size());
        files.push_back({std::move(relative), std::move(*bytes), path_length, file_length});
        return {};
    };
    const auto collected = collect_files(policy, policy, on_file);
    if (!collected) {
        return collected.error();
    }
    std::ranges::stable_sort(files, {}, &PolicyFile::path);
    std::vector<Bytes> framed;
    for (const auto& file : files) {
        framed.insert(framed.end(), {file.path_length, as_bytes(file.path), file.file_length, file.bytes});
    }
    auto digest = sha256_parts(framed);
    if (!digest) {
        return ReleaseError{ReleaseErrorKind::io, {}, digest.error()};
    }
    return std::move(*digest);
}

Result<ReleaseManifest> build_manifest(const fs::path& root, const core::ReleasePin& pin,
                                        std::string_view source_sha, std::string_view tree_sha,
                                        const BuildProvenance& provenance, std::string_view cargo_lock_sha256) {
    std::error_code error;
    if (path_has_nul(root) || !fs::is_directory(root, error)) {
        return ReleaseError{ReleaseErrorKind::manifest, "release root is absent"};
    }
    auto files = collect_manifest_files(root);
    if (!files) {
        return files.error();
    }
    auto binaries = inspect_binaries(root, *files, pin.target());
    if (!binaries) {
        return binaries.error();
    }
    auto policy = policy_hash(root);
    if (!policy) {
        return policy.error();
    }
    ReleaseManifest manifest{
        SCHEMA_VERSION, std::string(source_sha), std::string(tree_sha), std::string(core::as_str(pin.target())),
        provenance.rustc, provenance.compiler, provenance.linker, std::string(cargo_lock_sha256), std::move(*policy),
        std::string(ABI_POLICY), abi_policy_sha256(), std::move(*binaries), std::move(*files),
    };
    if (const auto result = validate_manifest(manifest, pin); !result) {
        return result.error();
    }
    return manifest;
}

Result<void> write_manifest(const fs::path& root, const ReleaseManifest& manifest) {
    if (path_has_nul(root)) {
        return io_error(EINVAL);
    }
    const auto temporary = root / (".release.json.tmp-" + std::to_string(::getpid()));
    const auto content = core::serialize_json(to_json(manifest), core::JsonFormat::pretty);
    std::string_view bytes = content;
    {
        const io::UniqueFd file(::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        if (!file) {
            return io_error(errno);
        }
        while (!bytes.empty()) {
            const auto count = ::write(file.get(), bytes.data(), bytes.size());
            if (count < 0 && errno == EINTR) {
                continue;
            }
            if (count <= 0) {
                return io_error(count < 0 ? errno : EIO);
            }
            bytes.remove_prefix(static_cast<std::size_t>(count));
        }
        if (::fsync(file.get()) != 0) {
            return io_error(errno);
        }
    }
    if (::rename(temporary.c_str(), (root / MANIFEST_FILE).c_str()) != 0) {
        return io_error(errno);
    }
    return {};
}

Result<VerifiedRelease> verify_release(const fs::path& home, const core::ReleasePin& pin) {
    if (path_has_nul(home)) {
        return ReleaseError{ReleaseErrorKind::layout, std::string(core::error_message(core::HostErrorKind::io))};
    }
    auto native = core::resolve_native_release(home, pin);
    if (!native) {
        return ReleaseError{ReleaseErrorKind::layout, std::string(core::error_message(native.error().kind))};
    }
    auto manifest = read_manifest(native->root / MANIFEST_FILE);
    if (!manifest) {
        return manifest.error();
    }
    if (const auto valid = validate_manifest(*manifest, pin); !valid) {
        return valid.error();
    }
    auto policy = policy_hash(native->root);
    if (!policy) {
        return policy.error();
    }
    if (*policy != manifest->policy_sha256 || *policy != pin.policy_sha256()) {
        return ReleaseError{ReleaseErrorKind::hash, "policy directory"};
    }
    for (const auto& expected : manifest->files) {
        if (const auto result = verify_file(native->root, expected); !result) {
            return result.error();
        }
    }
    const auto actual = collect_manifest_files(native->root);
    if (!actual) {
        return actual.error();
    }
    if (*actual != manifest->files) {
        return ReleaseError{ReleaseErrorKind::manifest, "release contents differ from the manifest"};
    }
    for (const auto name : {core::CONTROLLER_PROGRAM, core::HELPER_PROGRAM, NATIVE_CYCLE_PROGRAM}) {
        if (std::ranges::find(manifest->files, name, &ReleaseFile::path) == manifest->files.end()) {
            return ReleaseError{ReleaseErrorKind::manifest, "missing " + std::string(name)};
        }
    }
    const auto binaries = inspect_binaries(native->root, manifest->files, pin.target());
    if (!binaries) {
        return binaries.error();
    }
    if (*binaries != manifest->binaries) {
        return ReleaseError{ReleaseErrorKind::manifest, "binary ABI evidence differs from the manifest"};
    }
    return VerifiedRelease{std::move(*native), std::move(*manifest), std::move(*policy)};
}

Result<fs::path> select_release(const fs::path& home, const core::ReleasePin& pin,
                                const std::optional<fs::path>& expected_current,
                                std::string_view expected_policy_hash) {
    auto verified = verify_release(home, pin);
    if (!verified) {
        return verified.error();
    }
    if (verified->verified_policy_sha256 != expected_policy_hash) {
        return ReleaseError{ReleaseErrorKind::hash, "expected policy"};
    }
    const auto base = home / RELEASE_BASE;
    std::error_code error;
    fs::create_directories(base, error);
    if (error) {
        return ReleaseError{ReleaseErrorKind::io, {}, error};
    }
    const auto lock = delivery_lock(base);
    if (!lock) {
        return lock.error();
    }
    const auto current = base / CURRENT_LINK;
    const auto previous = base / PREVIOUS_LINK;
    const auto target = current_target(current);
    if (!target) {
        return target.error();
    }
    if (!targets_match(*target, expected_current)) {
        return ReleaseError{ReleaseErrorKind::selector_conflict};
    }
    if (*target) {
        if (const auto result = atomic_symlink(**target, previous); !result) {
            return result.error();
        }
    }
    if (const auto result = atomic_symlink(verified->native.root, current); !result) {
        return result.error();
    }
    return std::move(verified->native.root);
}

Result<fs::path> rollback_release(const fs::path& home, const std::optional<fs::path>& expected_current,
                                  std::optional<std::string_view> expected_policy_hash) {
    const auto base = home / RELEASE_BASE;
    const auto lock = delivery_lock(base);
    if (!lock) {
        return lock.error();
    }
    const auto current = base / CURRENT_LINK;
    const auto previous = base / PREVIOUS_LINK;
    const auto current_value = current_target(current);
    if (!current_value) {
        return current_value.error();
    }
    if (!targets_match(*current_value, expected_current)) {
        return ReleaseError{ReleaseErrorKind::selector_conflict};
    }
    const auto previous_value = current_target(previous);
    if (!previous_value) {
        return previous_value.error();
    }
    if (!*previous_value) {
        return ReleaseError{ReleaseErrorKind::selector_conflict};
    }
    // Relative symlink values start at the selector's parent.
    const auto previous_root = base / **previous_value;
    const auto manifest = read_manifest(previous_root / MANIFEST_FILE);
    if (!manifest) {
        return manifest.error();
    }
    const auto target = core::parse_native_target(manifest->platform);
    if (!target) {
        return ReleaseError{ReleaseErrorKind::mixed_target};
    }
    const auto pin = core::ReleasePin::make(manifest->source_sha, manifest->policy_sha256, *target);
    if (!pin) {
        return ReleaseError{ReleaseErrorKind::manifest, "rollback pin"};
    }
    if (expected_policy_hash && *expected_policy_hash != pin->policy_sha256()) {
        return ReleaseError{ReleaseErrorKind::hash, "rollback policy"};
    }
    auto verified = verify_release(home, *pin);
    if (!verified) {
        return verified.error();
    }
    if (path_components(previous_root) != path_components(verified->native.root)) {
        return ReleaseError{ReleaseErrorKind::selector_conflict};
    }
    if (*current_value) {
        if (const auto result = atomic_symlink(**current_value, previous); !result) {
            return result.error();
        }
    }
    if (const auto result = atomic_symlink(verified->native.root, current); !result) {
        return result.error();
    }
    return std::move(verified->native.root);
}

bool target_matches(core::ExecutionTarget target, const core::ReleasePin& pin) {
    return pin.target() == target.native_target();
}

}  // namespace watchdog::platform

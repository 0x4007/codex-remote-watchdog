#include "release_fixtures.hpp"

#include <array>
#include <sys/stat.h>

namespace {
using namespace release_fixtures;
using namespace watchdog::platform;
using watchdog::core::CONTROLLER_PROGRAM;
using watchdog::core::HELPER_PROGRAM;
using watchdog::core::NativeTarget;
using watchdog::core::ReleasePin;
using watchdog::core::release_root;

constexpr std::string_view RELEASE_BASE = ".local/lib/codex-remote-watchdog";

ReleasePin make_release(const fs::path& home, std::string sha, bool unit_fixture = false) {
    const auto initial = take(ReleasePin::make(sha, std::string(64, '0'), NativeTarget::macos_arm64));
    const auto root = release_root(home, initial);
    fs::create_directories(root / "policies/macos");
    fs::create_directories(root / "ops");
    for (const auto name : REQUIRED_ABI_BINARIES) {
        write(root / name, minimal_macho());
    }
    write(root / NATIVE_CYCLE_PROGRAM, "#!/bin/sh\nexit 0\n");
    for (const auto name : {CONTROLLER_PROGRAM, HELPER_PROGRAM, WATCHDOG_OPS_PROGRAM, NATIVE_CYCLE_PROGRAM}) {
        REQUIRE(::chmod((root / name).c_str(), 0755) == 0);
    }
    write(root / "policies/macos/read.sb", "policy");
    write(root / BRIDGE_FILE, unit_fixture ? "// synthetic bridge fixture\n" : "// synthetic bridge\n");

    const auto policy = take(policy_hash(root));
    auto pin = take(ReleasePin::make(sha, policy, NativeTarget::macos_arm64));
    const BuildProvenance provenance{
        unit_fixture ? "rustc 1.86.0 (05f9846f8 2025-03-31)" : "rustc 1.86.0", "clang 21.0.0", "ld64",
    };
    const auto manifest = take(build_manifest(root, pin, sha, std::string(40, 'b'), provenance,
                                              std::string(64, 'c')));
    REQUIRE(write_manifest(root, manifest));
    return pin;
}

struct Selector {
    std::string target;
    time_t seconds;
    long nanoseconds;
    bool operator==(const Selector&) const = default;
};

std::array<Selector, 2> selectors(const fs::path& base) {
    const auto snapshot = [&](std::string_view link) {
        const auto path = base / link;
        struct stat info{};
        REQUIRE(::lstat(path.c_str(), &info) == 0);
#ifdef __APPLE__
        const auto stamp = info.st_mtimespec;
#else
        const auto stamp = info.st_mtim;
#endif
        return Selector{fs::read_symlink(path).native(), stamp.tv_sec, stamp.tv_nsec};
    };
    return {snapshot(CURRENT_LINK), snapshot(PREVIOUS_LINK)};
}

TEST_CASE("verification_binds_actual_abi_files_and_rejects_tamper") {
    const TemporaryDirectory home;
    const auto pin = make_release(home.path, std::string(40, 'a'), true);
    REQUIRE(verify_release(home.path, pin));
    const auto helper = release_root(home.path, pin) / HELPER_PROGRAM;
    auto binary = minimal_macho();
    write(helper, binary);
    put(binary, 44, 99u << 16);
    write(helper, binary);
    CHECK_FALSE(verify_release(home.path, pin));
}

TEST_CASE("binary_abi_parser_accepts_arm64_macho_and_rejects_elf_target") {
    const TemporaryDirectory home;
    const auto path = home.path / "macho";
    write(path, minimal_macho());
    REQUIRE(verify_binary_abi(path, NativeTarget::macos_arm64));
    CHECK_FALSE(verify_binary_abi(path, NativeTarget::linux_arm64));
}

TEST_CASE("selection_and_rollback_reverify_immutable_abi_manifests") {
    const TemporaryDirectory home;
    const auto first = make_release(home.path, std::string(40, 'a'), true);
    const auto second = make_release(home.path, std::string(40, 'd'), true);
    const auto first_root = take(verify_release(home.path, first)).native.root;
    const auto second_root = take(verify_release(home.path, second)).native.root;
    REQUIRE(select_release(home.path, first, std::nullopt, first.policy_sha256()));
    REQUIRE(select_release(home.path, second, first_root, second.policy_sha256()));
    CHECK(take(rollback_release(home.path, second_root, first.policy_sha256())) == first_root);
}

TEST_CASE("rollback_resolves_relative_previous_at_selector_parent_and_publishes_verified_root") {
    for (const auto prefix : {"releases", "./releases"}) {
        CAPTURE(prefix);
        const TemporaryDirectory home;
        const auto first = make_release(home.path, std::string(40, 'e'), true);
        const auto second = make_release(home.path, std::string(40, 'f'), true);
        const auto first_root = take(verify_release(home.path, first)).native.root;
        const auto second_relative = fs::path("releases") / second.git_sha() / "macos-arm64";
        const auto first_relative = fs::path(prefix) / first.git_sha() / "macos-arm64";
        const auto base = home.path / RELEASE_BASE;
        fs::create_symlink(second_relative, base / CURRENT_LINK);
        fs::create_symlink(first_relative, base / PREVIOUS_LINK);

        const auto second_root = take(verify_release(home.path, second)).native.root;
        refused(rollback_release(home.path, second_root, first.policy_sha256()),
                ReleaseErrorKind::selector_conflict);
        CHECK(fs::read_symlink(base / CURRENT_LINK) == second_relative);
        CHECK(fs::read_symlink(base / PREVIOUS_LINK) == first_relative);

        const auto restored = take(rollback_release(home.path, second_relative, first.policy_sha256()));
        CHECK(restored.native() == first_root.native());
        CHECK(fs::read_symlink(base / CURRENT_LINK).native() == first_root.native());
        CHECK(fs::read_symlink(base / PREVIOUS_LINK) == second_relative);
        const auto bytes = read(base / CURRENT_LINK / HELPER_PROGRAM);
        CHECK(Bytes(bytes.begin(), bytes.end()) == minimal_macho());
    }
}

TEST_CASE("immutable_release_verify_select_and_rollback_bind_exact_abi_bytes") {
    const TemporaryDirectory home;
    const auto first = make_release(home.path, std::string(40, '1'));
    const auto second = make_release(home.path, std::string(40, '2'));
    const auto first_root = take(verify_release(home.path, first)).native.root;
    const auto second_root = take(verify_release(home.path, second)).native.root;
    const auto base = home.path / RELEASE_BASE;
    CHECK(take(select_release(home.path, first, std::nullopt, first.policy_sha256())) == first_root);
    CHECK(fs::read_symlink(base / CURRENT_LINK) == first_root);
    CHECK(take(select_release(home.path, second, first_root, second.policy_sha256())) == second_root);
    CHECK(take(rollback_release(home.path, second_root, first.policy_sha256())) == first_root);
    CHECK(fs::read_symlink(base / CURRENT_LINK) == first_root);
    CHECK(fs::read_symlink(base / PREVIOUS_LINK) == second_root);
    const auto helper = read(base / CURRENT_LINK / HELPER_PROGRAM);
    CHECK(Bytes(helper.begin(), helper.end()) == minimal_macho());

    auto changed = minimal_macho();
    put(changed, 44, 99u << 16);
    write(second_root / HELPER_PROGRAM, changed);
    CHECK_FALSE(verify_release(home.path, second));
    write(second_root / HELPER_PROGRAM, minimal_macho());
    write(second_root / BRIDGE_FILE, "tampered bridge");
    CHECK_FALSE(verify_release(home.path, second));
}

TEST_CASE("rollback_refuses_copied_manifest_at_unverified_previous_target") {
    const TemporaryDirectory home;
    const auto first = make_release(home.path, std::string(40, '4'));
    const auto second = make_release(home.path, std::string(40, '5'));
    const auto first_root = take(verify_release(home.path, first)).native.root;
    const auto second_root = take(verify_release(home.path, second)).native.root;
    const auto base = home.path / RELEASE_BASE;
    REQUIRE(select_release(home.path, first, std::nullopt, first.policy_sha256()));
    REQUIRE(select_release(home.path, second, first_root, second.policy_sha256()));

    const auto unchecked = base / "rollback-copy";
    for (const auto name : {CONTROLLER_PROGRAM, HELPER_PROGRAM, WATCHDOG_OPS_PROGRAM, NATIVE_CYCLE_PROGRAM,
                           BRIDGE_FILE, std::string_view("policies/macos/read.sb"), MANIFEST_FILE}) {
        const auto destination = unchecked / name;
        fs::create_directories(destination.parent_path());
        REQUIRE(fs::copy_file(first_root / name, destination));
    }
    write(unchecked / HELPER_PROGRAM, "unverified tampered helper");
    CHECK(read(unchecked / HELPER_PROGRAM) != read(first_root / HELPER_PROGRAM));
    CHECK(read(unchecked / MANIFEST_FILE) == read(first_root / MANIFEST_FILE));
    CHECK(take(verify_release(home.path, first)).native.root == first_root);

    for (const auto& target : {unchecked, fs::path("rollback-copy")}) {
        REQUIRE(fs::remove(base / PREVIOUS_LINK));
        fs::create_symlink(target, base / PREVIOUS_LINK);
        const auto before = selectors(base);
        refused(rollback_release(home.path, second_root, first.policy_sha256()),
                ReleaseErrorKind::selector_conflict);
        CHECK(selectors(base) == before);
    }
}

TEST_CASE("rollback_refuses_alias_and_tampered_canonical_previous_without_selector_changes") {
    const TemporaryDirectory home;
    const auto first = make_release(home.path, std::string(40, '6'));
    const auto second = make_release(home.path, std::string(40, '7'));
    const auto first_root = take(verify_release(home.path, first)).native.root;
    const auto second_root = take(verify_release(home.path, second)).native.root;
    const auto base = home.path / RELEASE_BASE;
    REQUIRE(select_release(home.path, first, std::nullopt, first.policy_sha256()));
    REQUIRE(select_release(home.path, second, first_root, second.policy_sha256()));
    const auto initial = selectors(base);
    refused(rollback_release(home.path, second_root, std::string(64, '0')), ReleaseErrorKind::hash);
    CHECK(selectors(base) == initial);
    const auto alias = base / "rollback-alias";
    fs::create_symlink(first_root, alias);

    for (const auto& target : {alias, first_root}) {
        REQUIRE(fs::remove(base / PREVIOUS_LINK));
        fs::create_symlink(target, base / PREVIOUS_LINK);
        const auto before = selectors(base);
        if (target == first_root) {
            write(first_root / HELPER_PROGRAM, "tampered canonical helper");
        }
        refused(rollback_release(home.path, second_root, first.policy_sha256()),
                target == alias ? ReleaseErrorKind::selector_conflict : ReleaseErrorKind::hash);
        CHECK(selectors(base) == before);
    }
}

TEST_CASE("release_path_rejects_relative_pin_and_wrong_target") {
    CHECK_FALSE(ReleasePin::make("../escape", std::string(64, 'b'), NativeTarget::linux_arm64));
    const auto pin = take(ReleasePin::make(std::string(40, 'a'), std::string(64, 'b'), NativeTarget::macos_arm64));
    const TemporaryDirectory home;
    CHECK_FALSE(verify_release(home.path, pin));
}

TEST_CASE("tampered_manifest_abi_evidence_or_policy_is_refused") {
    const TemporaryDirectory home;
    const auto pin = make_release(home.path, std::string(40, '3'));
    const auto path = release_root(home.path, pin) / MANIFEST_FILE;
    const auto original = read(path);
    auto value = take(watchdog::core::parse_json(original));
    auto& first_binary = value.get("binaries")->as_array()->front();
    *first_binary.get("abi")->get("macosMinimumOs") = "99.0";
    write(path, watchdog::core::serialize_json(value, watchdog::core::JsonFormat::pretty));
    CHECK_FALSE(verify_release(home.path, pin));
    write(path, original);
    REQUIRE(verify_release(home.path, pin));
    value = take(watchdog::core::parse_json(original));
    *value.get("abiPolicySha256") = std::string(64, '0');
    write(path, watchdog::core::serialize_json(value, watchdog::core::JsonFormat::pretty));
    CHECK_FALSE(verify_release(home.path, pin));
}

TEST_CASE("schema 2 manifest bytes match the Rust operator fixture") {
    const TemporaryDirectory home;
    const auto pin = make_release(home.path, std::string(40, 'a'), true);
    const auto path = release_root(home.path, pin) / MANIFEST_FILE;
    const auto golden = fs::path(WATCHDOG_RELEASE_FIXTURES) / "manifest-v2.json";
    CHECK(read(path) == read(golden));
    struct stat info{};
    REQUIRE(::lstat(path.c_str(), &info) == 0);
    CHECK((info.st_mode & 0777) == 0600);
    CHECK(take(read_manifest(path)) == take(read_manifest(golden)));
}

TEST_CASE("verification compares policy-valid ABI evidence against the binary") {
    const TemporaryDirectory home;
    const auto pin = make_release(home.path, std::string(40, 'a'), true);
    const auto root = release_root(home.path, pin);
    auto manifest = take(read_manifest(root / MANIFEST_FILE));
    manifest.binaries.front().abi.macos_sdk = "26.0";
    REQUIRE(write_manifest(root, manifest));
    const auto result = verify_release(home.path, pin);
    refused(result, ReleaseErrorKind::manifest);
    CHECK(result.error().detail == "binary ABI evidence differs from the manifest");
}

std::string replace_future_value(const watchdog::core::Json& tree, std::string_view raw) {
    auto text = watchdog::core::serialize_json(tree);
    constexpr std::string_view marker = "\"__future_release_value__\"";
    const auto at = text.find(marker);
    REQUIRE(at != std::string::npos);
    REQUIRE(text.find(marker, at + marker.size()) == std::string::npos);
    text.replace(at, marker.size(), raw);
    return text;
}

struct ManifestObjects {
    watchdog::core::Json* manifest;
    watchdog::core::Json* binary;
    watchdog::core::Json* abi;
    watchdog::core::Json* versions;
    watchdog::core::Json* file;
};

ManifestObjects manifest_objects(watchdog::core::Json& tree) {
    auto& binary = tree.get("binaries")->as_array()->front();
    auto& abi = *binary.get("abi");
    auto& versions = abi.get("versionLibraries")->as_array()->front();
    auto& file = tree.get("files")->as_array()->front();
    return {&tree, &binary, &abi, &versions, &file};
}

watchdog::core::Json manifest_with_version_library() {
    auto value = take(watchdog::core::parse_json(read(fs::path(WATCHDOG_RELEASE_FIXTURES) / "manifest-v2.json")));
    value.get("binaries")->as_array()->front().get("abi")->get("versionLibraries")->as_array()->emplace_back(
        watchdog::core::JsonObject{{"library", "fixture.so"}, {"versions", watchdog::core::JsonArray{"1.0"}}});
    return value;
}

TEST_CASE("release manifest ignores unknown values with Rust syntax rules at every record level") {
    const TemporaryDirectory temporary;
    const auto path = temporary.path / MANIFEST_FILE;
    const auto baseline = manifest_with_version_library();
    const auto expected = take(release_manifest_from_json(baseline));
    const auto depth = std::string(900, '[') + '0' + std::string(900, ']');
    const std::array<std::string_view, 4> ignored{"1e999", depth, "\"\xff\"", R"("\uD800")"};
    for (const auto record : {&ManifestObjects::manifest, &ManifestObjects::binary, &ManifestObjects::abi,
                             &ManifestObjects::versions, &ManifestObjects::file}) {
        auto value = baseline;
        auto& object = *(manifest_objects(value).*record);
        object.as_object()->emplace_back("future", "__future_release_value__");
        for (const auto bytes : ignored) {
            write(path, replace_future_value(value, bytes));
            CHECK(take(read_manifest(path)) == expected);
        }
    }

    // Positional forms of the typed structs still admit objects within their vectors.
    auto value = baseline;
    auto& object = *manifest_objects(value).versions->as_object();
    object.emplace_back("future", "__future_release_value__");
    watchdog::core::JsonArray sequence;
    for (auto& field : *value.as_object()) {
        sequence.push_back(std::move(field.second));
    }
    write(path, replace_future_value(std::move(sequence), "1e999"));
    CHECK(take(read_manifest(path)) == expected);
}

TEST_CASE("release manifest rejects malformed known fields and invalid syntax within ignored fields") {
    const TemporaryDirectory temporary;
    const auto path = temporary.path / MANIFEST_FILE;
    const auto baseline = manifest_with_version_library();
    auto unknown = baseline;
    unknown.as_object()->emplace_back("future", "__future_release_value__");
    for (const std::string_view malformed : {"[0,]", "{\"key\":0,}", "1e+", "01", "\"\x01\"",
                                             R"("\uZ000")", R"("\x")"}) {
        write(path, replace_future_value(unknown, malformed));
        refused(read_manifest(path), ReleaseErrorKind::json);
    }
    write(path, replace_future_value(unknown, "1e999") + " true");
    refused(read_manifest(path), ReleaseErrorKind::json);
    for (const auto& [record, field_name] : {
             std::pair{&ManifestObjects::manifest, "schemaVersion"},
             std::pair{&ManifestObjects::binary, "bytes"},
             std::pair{&ManifestObjects::abi, "architecture"},
             std::pair{&ManifestObjects::versions, "library"},
             std::pair{&ManifestObjects::file, "path"},
         }) {
        CAPTURE(field_name);
        auto value = baseline;
        auto& object = *(manifest_objects(value).*record);
        *object.get(field_name) = "__future_release_value__";
        const auto wrong_type = replace_future_value(value, "1e999");
        write(path, wrong_type);
        refused(read_manifest(path), ReleaseErrorKind::json);
        write(path, replace_future_value(value, R"("\uD800")"));
        refused(read_manifest(path), ReleaseErrorKind::json);

        value = unknown;
        auto& duplicate = *(manifest_objects(value).*record);
        const auto original = *duplicate.get(field_name);
        duplicate.as_object()->emplace_back(field_name, original);
        write(path, replace_future_value(value, "1e999"));
        refused(read_manifest(path), ReleaseErrorKind::json);
    }
}

}  // namespace

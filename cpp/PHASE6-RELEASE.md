# Fleet release bundle verification

The Linux ARM64 bundle gate passed on a hosted Ubuntu 26.04.1 AArch64 builder. The macOS ARM64 bundle gate awaits its first hosted result. Pi and fleet Mac load evidence remain separate cutover gates. Rust is the production implementation.

## Release checklist

- [x] Build the Rust operator from a separate checkout of current upstream `main`. The observed revision was `992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1`. Build the independent C++ operator from the reviewed `cpp-port` base `9f6da9fd81455e139ae7938964821a09e52dc434`.
- [x] Build all four Linux programs with tests disabled. The base and result builds produced identical ELF bytes. [Sizes, hashes and package pins](LINUX-ARM64-RELEASE.md)
- [x] Check the sealed schema-2 manifest, four ABI records and all 12 payloads with Rust first and C++ second. Repeat acceptance on the unpacked archive. Both operators rejected a same-size change to `run-helper`.
- [x] Run all 36 Linux Release CTests and the six synthetic sampler tests. The result build and suite emitted zero compiler and CTest warnings. A project-source deprecation still fails compilation under the Jammy-header diagnostic mapping.
- [x] Parse the workflow, syntax-check its Bash, and check both jobs' trusted source, verifier order and archive commands. Reversing the verifiers, adding an in-stage verifier, substituting a moving action tag or running a live sampler each failed the contract test.
- [ ] Observe the Actions jobs and retrieve both checksum-verified artifacts for the result commit. Native Mach-O evidence comes from the `macos-15` job.
- [ ] Obtain separately authorized complete-cycle Pi measurements and a fleet Mac load. Activation, rollback and fleet behavior remain unproven.

### Measured Linux artifact

The Linux workflow's shell steps ran on this builder from a fresh checkout at `753fe6e`. The stage, synthetic sampler, package, archive and acceptance steps ran again at `154db3085642ea9c7a60f9cd5d1e2f2bb51833bf`, tree `b5921d2901b6963cb14aa9b59d8e24f430fbe2bb`, with the added ELF flag check. The latter tarball was 12,608,391 bytes with SHA-256 `1246f0732ad34be16375bf2a892e7e407181a187406783e5e6df58d180211cd8`. Both copies of the sealed manifest hashed to `e58410ba500dc611ceda989a16d9f63c177bca0d2313cc1acadffcd0988010e3`. The policy digest was `8c2eb23b66fa4d14e293b7ea177369727cf3a1d11ff10898924e900bb2bff678`. Each later commit has its own source and tree identity and receives its own manifest and archive checksum.

The full Release CTest used its normal entry point, an empty test home and disposable peers. An additional outer Bubblewrap namespace prevented six tests from creating their own namespaces. The normal run exercised the original confinement checks and passed all 36. The four-CLI parity test also verified both platforms' synthetic bundles with Rust and C++.

## Inputs and artifact identity

`push` and `pull_request` target `cpp-port` and `main`. A PR builds GitHub's checked-out merge commit. The stage SHA must equal both checkout HEAD and `GITHUB_SHA`. Manual dispatch becomes available once the workflow exists on the default branch. The workflow requests read-only repository permissions and uploads a 14-day Actions artifact for each successful target. [Workflow](../.github/workflows/cpp-release.yml)

GitHub lists `ubuntu-26.04-arm` and `macos-15` as ARM64 runner labels. PyYAML, Bash syntax checks and ShellCheck passed. Actionlint 1.7.12 also passed with `ubuntu-26.04-arm` added to its local label catalog. [Published runner labels](https://github.com/actions/runner-images/blob/59e66ef02daa1f9e8481b5196bce6263b8e7e1be/README.md)

The stage records the four actual CMake outputs, their sizes and SHA-256 digests, the source commit and tree, and the C, C++ and linker identities with tool digests. The packager reads the launcher, bridge, six Seatbelt policies and reference Cargo.lock from that source commit's Git objects. The payload consists of the four programs (0555), `native-cycle` (0755), the bridge and six policies (0444). The sealed `.release.json` (0444) binds the 12 files, source, tree, lock, policy, ABI policy and compiler provenance. [Stage helper](../scripts/cpp-build-stage) · [Packager](../scripts/cpp-package)

The pinned Debug C++ operator mints the manifest. Rust reads the private candidate through its canonical release layout. C++ then reconstructs the manifest from the original Git pins and actual files and checks its canonical bytes. The packager requires byte-identical operator readbacks and checks the compiler-output receipt before an exclusive rename. The release and verifier directories are separate. Both verifier arguments reject a path inside the stage or bundle, and a hard link to any of their executables. The workflow builds each verifier from its own checkout. [Rust operator at the observed revision](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/bin/watchdog-native-ops.rs) · [C++ bundle checks](manifest/bundle.cpp)

## Prepare the verifiers

Run in Bash from the candidate repository root. Use a new absolute work directory outside the checkout. The native Linux builder needs the pinned Ubuntu 26.04 packages. On native Apple silicon use Apple Clang, the arm64 Release preset, a 14.0 deployment target and the static OpenSSL archives.

```bash
set -euo pipefail
work=$(mktemp -d /tmp/watchdog-fleet.XXXXXXXX)
work=$(cd "$work" && pwd -P)
upstream=https://github.com/0x4007/codex-remote-watchdog.git
cpp_ref=9f6da9fd81455e139ae7938964821a09e52dc434
case "$(uname -sm)" in
  'Linux aarch64')
    target=linux-arm64
    . /etc/os-release
    test "$ID" = ubuntu
    test "$VERSION_ID" = 26.04
    ;;
  'Darwin arm64')
    target=macos-arm64
    export CC=/usr/bin/clang CXX=/usr/bin/clang++ MACOSX_DEPLOYMENT_TARGET=14.0
    export OPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3
    "$CC" --version | grep '^Apple clang version '
    test -r "$OPENSSL_ROOT_DIR/lib/libssl.a"
    test -r "$OPENSSL_ROOT_DIR/lib/libcrypto.a"
    ;;
  *) exit 1 ;;
esac

git clone --depth=1 --no-tags --branch main "$upstream" "$work/rust-main"
git init -q "$work/cpp-source"
git -C "$work/cpp-source" fetch --depth=1 --no-tags "$upstream" "$cpp_ref"
git -C "$work/cpp-source" checkout -q --detach FETCH_HEAD
test "$(git -C "$work/cpp-source" rev-parse HEAD)" = "$cpp_ref"

export CARGO_HOME="$work/cargo"
(
  cd "$work/rust-main"
  git log -1 --format='Rust verifier source %H'
  cargo fetch --locked --manifest-path native/Cargo.toml
  CARGO_TARGET_DIR="$work/rust-verifier" cargo build --offline --locked --jobs 2 \
    --manifest-path native/Cargo.toml --bin watchdog-native-ops
)
cmake -S "$work/cpp-source/cpp" --preset "${target}-debug" -B "$work/cpp-verifier" \
  -DWATCHDOG_BUILD_TESTS=OFF -DOPENSSL_USE_STATIC_LIBS=TRUE
cmake --build "$work/cpp-verifier" --parallel 2 --target watchdog-native-ops
rust_ops="$work/rust-verifier/debug/watchdog-native-ops"
cpp_ops="$work/cpp-verifier/watchdog-native-ops"
```

On Linux, run the signed snapshot download and `scripts/cpp-configure-linux-release "$work/debs" "$work/release"` in the same shell. The public job uses `ubuntu-26.04-arm`. An unavailable or changed toolchain leaves the release gate open. [Exact package download and configure commands](LINUX-ARM64-RELEASE.md#prepare-inputs)

On macOS, configure the candidate in that shell.

```bash
cmake -S cpp --preset macos-arm64-release -B "$work/release/build" \
  -DWATCHDOG_BUILD_TESTS=OFF -DOPENSSL_USE_STATIC_LIBS=TRUE \
  -DCMAKE_OSX_DEPLOYMENT_TARGET="$MACOSX_DEPLOYMENT_TARGET"
```

## Package and read back

Run on either native builder. The Rust `verify` interface takes a home, source SHA, policy digest and target. Its compact JSON readback must match the C++ readback byte for byte. The archive preserves modes and the hidden manifest. The acceptance test checks the extracted files against the same stage and compares the two operators' `abi` output for each executable, the sealed manifest, every payload and the original Git pins. On Linux it requires AArch64 ELF64 PIE including the fleet linker's `DF_1_PIE` flag, the fixed interpreter, allowed system libraries, actual GLIBC needs at most 2.36 and empty RPATH/RUNPATH. On macOS it requires arm64 Mach-O MH_EXECUTE for macOS, minimum OS within the runner's product version, system dylibs only and empty RPATH. [Committed bundle acceptance](tests/apps/bundle_test.py)

```bash
stage=$(scripts/cpp-build-stage "$work/release/build" "$work/compiler-output")
source=$(cat "$stage/source-sha")
test "$source" = "$(git rev-parse --verify HEAD)"
releases="$work/home/.local/lib/codex-remote-watchdog/releases"
output="$releases/$source/$target"
scripts/cpp-package create --rust-ops "$rust_ops" "$cpp_ops" "$target" "$stage" "$output"
policy=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["policySha256"])' "$output/.release.json")
"$rust_ops" verify "$work/home" "$source" "$policy" "$target" > "$work/rust-manifest.json"
scripts/cpp-package verify "$cpp_ops" "$target" "$stage" "$output" > "$work/cpp-manifest.json"
cmp "$work/rust-manifest.json" "$work/cpp-manifest.json"

archive="watchdog-cpp-$source-$target.tar.gz"
artifact="$work/artifact"
unpacked="$work/unpacked/.local/lib/codex-remote-watchdog/releases"
mkdir "$artifact"
mkdir -p "$unpacked"
COPYFILE_DISABLE=1 tar -czf "$artifact/$archive" -C "$releases" "$source/$target"
tar -xzpf "$artifact/$archive" -C "$unpacked"
cmp "$output/.release.json" "$unpacked/$source/$target/.release.json"
python3 -B cpp/tests/apps/bundle_test.py "$cpp_ops" "$work" \
  --release-stage "$stage" --rust-ops "$rust_ops" \
  --release-target "$target" --release-output "$unpacked/$source/$target"
(
  cd "$artifact"
  shasum -a 256 "$archive" > "$archive.sha256"
  shasum -a 256 -c "$archive.sha256"
)
```

On the Linux builder, run the workflow contract with PyYAML, the synthetic sampler and the bundle refusal suite. The full CTest commands include the locked Rust fixture preparation. [Full Release CTest](LINUX-ARM64-RELEASE.md#full-release-ctest)

```bash
/usr/bin/python3 -B cpp/tests/apps/release_workflow_test.py
python3 -B cpp/tests/apps/release_measure_cycle_test.py
python3 -B cpp/tests/apps/bundle_test.py "$cpp_ops" "$work"
```

## Pi cycle sampling

The hosted checks only use a fake `safepi` and synthetic scope records. This dry run uses an illustrative root and never opens it. It yields median current 2048, median peak 6144 and maximum peak 8192 bytes.

```bash
release_root=/tmp/pi-fixture/.local/lib/codex-remote-watchdog/releases/0123456789abcdef0123456789abcdef01234567/linux-arm64
scripts/cpp-measure-cycle --dry-run "$release_root" 2 <<'JSON'
["MemoryCurrent=1024\nMemoryPeak=4096\n","MemoryCurrent=3072\nMemoryPeak=8192\n"]
JSON
```

For a separately authorized Pi gate, supply the physical path of the independently verified, unselected release in an isolated fixture with controlled state and effects. The sampler invokes the normal controller through `/usr/local/bin/safepi <absolute-release>/native-cycle`. A real controller can write watchdog state and dispatch its normal operations. An isolated fixture must also account for its fixed Pi home and remote targets. The sampler passes the four unit `SAFEPI_*` settings and omits inference and notification configuration. [One-shot sampler](../scripts/cpp-measure-cycle) · [Pi unit](../systemd/codex-remote-watchdog.service) · [Pinned launcher](../scripts/native-cycle)

```bash
release_root="${PI_FIXTURE_HOME:?}/.local/lib/codex-remote-watchdog/releases/${SOURCE_SHA:?}/linux-arm64"
scripts/cpp-measure-cycle "$release_root" 5
```

The launcher requests MemoryHigh 96 MiB, MemoryMax 160 MiB, MemorySwapMax 64 MiB, CPUQuota 25%, IOWeight 100, TasksMax 64, RuntimeMaxSec 240 s and TimeoutStopSec 30 s. Each of 1–32 sequential invocations contributes one numeric `MemoryCurrent` and `MemoryPeak`. The JSON includes the samples, both medians and the largest peak in bytes. These counters measure memory charged to the entire cgroup. Per-process RSS and workload coverage require separate observations. Back-to-back invocations can include an idle cycle with no due host.

Missing, duplicate or invalid accounting, a busy lock, a failed child, excess output or a timeout ends the sample set without a measurement. The pinned launcher passes a suffix-free unit name to the post-run `systemctl show`. If the Pi resolves that name as a service or has already collected the transient scope, the gate stays open. A launcher readback fix would belong in `scripts/native-cycle`, outside this change. The sampler discards journal text, accepts at most 256 KiB per invocation and exits after the requested count.

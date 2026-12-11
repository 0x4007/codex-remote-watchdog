# Linux ARM64 fleet release

The Phase 5 candidate `a4ad0d8899b54fd5f80e5406743b85952cea4a5f` reproduced the four Release hashes in the original report. Each ELF named `/lib/ld-linux-aarch64.so.1` as its interpreter and imported `__stack_chk_guard@GLIBC_2.17` from the same loader. That import added `ld-linux-aarch64.so.1` to `DT_NEEDED` and both ABI verifiers refused the files. `cpp-package create` exited 66 with no published directory. [Original Phase 5 measurements](PHASE5.md#measured-artifacts)

The fleet preset uses Clang 21.1.8 (`1:21.1.8-6ubuntu1`) and GNU ld 2.46 (`2.46-3ubuntu2.1`) on native Ubuntu 26.04 ARM64, with an Ubuntu Jammy ARM64 sysroot. libstdc++ and OpenSSL link from the pinned static archives. Release flags specify `-O3 -DNDEBUG`, ARMv8-A, PIE, RELRO, and `-fstack-protector-strong`.

The Release link resolves the compiler and archive canary references to a private executable symbol. A preinit function seeds it from `AT_RANDOM` with the same zero low byte as glibc. Older ARM64 loaders can lose that auxiliary-vector entry when invoked directly. For that entry path the startup object requests a word of kernel randomness from `getrandom`. Startup fails if it cannot obtain entropy or make the aligned canary region read-only. The instrumented code still imports `__stack_chk_fail` from libc. The system loader is the ELF interpreter, and glibc retains its own stack guard. [Release toolchain](cmake/toolchains/linux-arm64-release.cmake) [Stack guard startup](cmake/toolchains/linux-arm64-stack-guard.c)

## Prepare inputs

Run from the repository root on native Linux ARM64 with the Ubuntu build tool versions checked by `cpp-configure-linux-release`. The measured build used CMake 4.5.1 and Ninja 1.13.2. Fetch the target packages through Ubuntu's signed snapshot and keep the archives for offline rebuilds. The configure script checksum-checks each archive against the lock before extracting it. [Target package checksums](cmake/toolchains/jammy-arm64.sha256) [Host tool package versions](../scripts/cpp-configure-linux-release)

```bash
work=$(mktemp -d /tmp/watchdog-arm64.XXXXXXXX)
mkdir -p "$work/apt/lists/partial" "$work/apt/cache/archives/partial" "$work/debs"
cat > "$work/apt/sources.list" <<'EOF'
deb [arch=arm64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://snapshot.ubuntu.com/ubuntu/20261211T180000Z/ jammy-updates main universe
EOF
apt_options=(
  -o "Dir::Etc::sourcelist=$work/apt/sources.list" -o Dir::Etc::sourceparts=-
  -o "Dir::State::lists=$work/apt/lists" -o "Dir::Cache=$work/apt/cache"
  -o Acquire::Languages=none
)
apt-get "${apt_options[@]}" update
(
  cd "$work/debs"
  apt-get "${apt_options[@]}" download \
    libc6:arm64=2.35-0ubuntu3.19 libc6-dev:arm64=2.35-0ubuntu3.19 \
    linux-libc-dev:arm64=5.15.0-208.218 \
    libgcc-12-dev:arm64=12.3.0-1ubuntu1~22.04.3 libgcc-s1:arm64=12.3.0-1ubuntu1~22.04.3 \
    'libstdc++-12-dev:arm64=12.3.0-1ubuntu1~22.04.3' 'libstdc++6:arm64=12.3.0-1ubuntu1~22.04.3' \
    libssl-dev:arm64=3.0.2-0ubuntu1.31 libssl3:arm64=3.0.2-0ubuntu1.31 \
    zlib1g-dev:arm64=1:1.2.11.dfsg-2ubuntu9.2 zlib1g:arm64=1:1.2.11.dfsg-2ubuntu9.2
)
CARGO_HOME="$work/cargo" cargo fetch --locked --manifest-path native/Cargo.toml \
  --target aarch64-unknown-linux-gnu
```

## Build and validate offline

Use a trusted C++ verifier built separately from the candidate. The verification below used the original Phase 5 Release verifier and an independent Rust verifier built from the pinned `native/Cargo.lock`. A separate native Debug build of `watchdog-native-ops` from trusted source can also verify the bundle.

```bash
export TMPDIR="$work"
cpp_ops=/absolute/path/to/independently-built/watchdog-native-ops
CARGO_HOME="$work/cargo" CARGO_TARGET_DIR="$work/rust-verifier" \
  cargo build --offline --locked --jobs 2 --manifest-path native/Cargo.toml --bin watchdog-native-ops
rust_ops="$work/rust-verifier/debug/watchdog-native-ops"

scripts/cpp-configure-linux-release "$work/debs" "$work/release"
stage=$(scripts/cpp-build-stage "$work/release/build" "$work/compiler-output")
source_sha=$(cat "$stage/source-sha")
output="$work/packages/$source_sha/linux-arm64"
scripts/cpp-package create "$cpp_ops" linux-arm64 "$stage" "$output"
scripts/cpp-package verify "$cpp_ops" linux-arm64 "$stage" "$output" > "$work/verified.json"
python3 -B cpp/tests/apps/bundle_test.py "$cpp_ops" "$work" --release-stage "$stage" --rust-ops "$rust_ops"

for binary in run-controller run-helper watchdog-native-ops watchdog-platform-canary; do
  readelf -W -h -l -d -V "$output/$binary"
  sha256sum "$output/$binary"
done
```

The acceptance test creates a second bundle from the real compiler-output stage. It compares the sealed manifest and each ABI record with the independent Rust verifier. It changes one byte in a disposable copy of `run-helper` while retaining its byte count and mode. C++ `cpp-package verify` must exit 66 and Rust `verify` must exit 64. The pinned Release CTest also requires successful packaging of all four CMake outputs. Supplying the original Phase 5 executables to that strict test fails after the expected exit 66. [Packaging acceptance test](tests/apps/bundle_test.py)

To run the full offline CTest suite, prepare its Rust workers from an exported source tree so the fixture builder keeps its products under the temporary work directory.

```bash
mkdir "$work/fixture-source"
git archive HEAD -- native verification scripts/native-cycle \
  cpp/scripts/prepare_engine_fixtures.py cpp/tests/platform/degraded_engines_peer.rs \
  | tar -x -C "$work/fixture-source"
CARGO_HOME="$work/cargo" CARGO_NET_OFFLINE=true python3 -B \
  "$work/fixture-source/cpp/scripts/prepare_engine_fixtures.py" "$work/engine-fixtures"
cmake -S cpp -B "$work/release/build" -DWATCHDOG_BUILD_TESTS=ON \
  -DWATCHDOG_ENGINE_FIXTURES="$work/engine-fixtures"
cmake --build "$work/release/build" --parallel 2
ctest --test-dir "$work/release/build" --parallel 2 --output-on-failure
```

## Measured build

The four binaries at `4d27782dcd27e00726959f5cc38d2421999f16c7` matched byte for byte across two Release build directories. All are little-endian AArch64 ELF64 PIE executables with `/lib/ld-linux-aarch64.so.1` as `PT_INTERP`. The complete direct `DT_NEEDED` set is `libc.so.6`, `libgcc_s.so.1` and `libm.so.6`. RPATH and RUNPATH are absent. The GLIBC floor is 2.34 and the highest GCC symbol version is 4.5.0.

| Executable | Bytes | SHA-256 |
| --- | ---: | --- |
| `run-controller` | 9,849,384 | `99d8fa14ae4e5da1bc7c068f28b0010babc62894b0ad39af92787465cc82dc79` |
| `run-helper` | 9,776,864 | `a654e976e41f679ed81e8b360876adf900bb1f5b9b5b1b9c87c47295f1b8c741` |
| `watchdog-native-ops` | 6,441,080 | `6d1e7d0f6bb599b2a7c7c205fff0a6074ca057a22d5fdd5ac6d0e75be608a368` |
| `watchdog-platform-canary` | 7,369,992 | `cf29a288817bee6949b517dd0dca7d40901cd98fd8309dff45049caf56883acb` |

All 34 Linux Release CTests passed. The four binaries passed offline entry-point checks with Jammy glibc 2.35. The guard test observed the kernel canary from a constructor and confirmed a write faults. Removing the `mprotect` call from a disposable build made that test fail. The verification used a hosted ARM64 runner and disposable files and namespaces.

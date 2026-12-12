# Linux ARM64 fleet release

## Current Linux evidence

The hosted Ubuntu 26.04.1 AArch64 builder produced and verified a schema-2 bundle from the exact `cpp-port` base `9f6da9fd81455e139ae7938964821a09e52dc434`, tree `5f80fc691e7ed74501d972b1a77b2e4c93cbe2f3`. Its sealed manifest SHA-256 was `4d3a035577d890df7517f7e13371e97b7ddd28dd17b822712233daa561c36c06`. Rust from production main and a separately built Debug C++ operator agreed byte for byte on the manifest readback and the four ABI reports. Each executable was ELF64 little-endian AArch64 PIE with interpreter `/lib/ld-linux-aarch64.so.1`. Each required at most GLIBC 2.34 and named exactly `libc.so.6`, `libgcc_s.so.1` and `libm.so.6`. All four RPATH and RUNPATH lists were empty.

| Executable | Bytes | SHA-256 |
| --- | ---: | --- |
| `run-controller` | 9,992,176 | `900d7555737f26f4fb300fc45a59d09d5a645efb907e8705701a7995cdb9d23b` |
| `run-helper` | 9,919,680 | `2822b16ec0718f4ed3f93f991f4d4a1b5b5f172ad04ca6de9a5603e27215f33e` |
| `watchdog-native-ops` | 6,441,080 | `6d1e7d0f6bb599b2a7c7c205fff0a6074ca057a22d5fdd5ac6d0e75be608a368` |
| `watchdog-platform-canary` | 7,505,112 | `2f158e8c8b22c5a15d26f1ff4b47adba0deb3c3efc00a26828c1266577fb9088` |

The result build reproduced these executable hashes. Its manifest binds its own source and tree. The current acceptance test checks the 12 actual payloads and rejects a modified executable even when its size and mode still match. The Pi load and resource gates remain open. [Result revision, archive checks and remaining gates](PHASE6-RELEASE.md)

## Release toolchain

The Phase 5 candidate `a4ad0d8899b54fd5f80e5406743b85952cea4a5f` reproduced the four Release hashes in the original report. Each ELF named `/lib/ld-linux-aarch64.so.1` as its interpreter and imported `__stack_chk_guard@GLIBC_2.17` from the same loader. That import added `ld-linux-aarch64.so.1` to `DT_NEEDED` and both ABI verifiers refused the files. `cpp-package create` exited 66 with no published directory. [Original Phase 5 measurements](PHASE5.md#measured-artifacts)

The fleet preset uses Clang 21.1.8 (`1:21.1.8-6ubuntu1`) and GNU ld 2.46 (`2.46-3ubuntu2.1`) on native Ubuntu 26.04 ARM64, with an Ubuntu Jammy ARM64 sysroot. libstdc++ and OpenSSL link from the pinned static archives. Release flags specify `-O3 -DNDEBUG`, ARMv8-A, PIE, RELRO, and `-fstack-protector-strong`.

The Release link resolves the compiler and archive canary references to a private executable symbol. A preinit function seeds it from `AT_RANDOM` with the same zero low byte as glibc. Older ARM64 loaders can lose that auxiliary-vector entry when invoked directly. For that entry path the startup object requests a word of kernel randomness from `getrandom`. Startup fails if it cannot obtain entropy or make the aligned canary region read-only. The instrumented code still imports `__stack_chk_fail` from libc. The system loader is the ELF interpreter, and glibc retains its own stack guard. [Release toolchain](cmake/toolchains/linux-arm64-release.cmake) [Stack guard startup](cmake/toolchains/linux-arm64-stack-guard.c)

## Prepare inputs

Run from the repository root on native Linux ARM64 with the Ubuntu build tool versions checked by `cpp-configure-linux-release`. The measured build used CMake 4.5.1 and Ninja 1.13.2. Fetch the target packages through Ubuntu's signed snapshot and keep the archives for offline rebuilds. The configure script checksum-checks each archive against the lock before extracting it. [Target package checksums](cmake/toolchains/jammy-arm64.sha256) [Host tool package versions](../scripts/cpp-configure-linux-release)

```bash
# Reuse the work directory from the verifier build when completing a bundle.
work=${work:-$(mktemp -d /tmp/watchdog-arm64.XXXXXXXX)}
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
scripts/cpp-configure-linux-release "$work/debs" "$work/release"
```

The helper verifies all seven host-tool package versions and all eleven archive checksums before configuring the `linux-arm64-release` preset with tests disabled. The C++ link uses static libstdc++. Clang's Release diagnostic mapping permits Jammy libstdc++ 12's internal deprecated call in `bits/stl_tempbuf.h`. Project deprecation warnings still fail compilation. [Toolchain](cmake/toolchains/linux-arm64-release.cmake)

## Stage and verify

After building the independent verifiers, run the shared stage, Rust readback, C++ readback and archive commands from Phase 6. They operate on a fresh temporary home and preserve the Unix modes in the archive. For an additional Linux inspection, use the host's ELF reader on the accepted `output` directory. [Exact verifier and packaging commands](PHASE6-RELEASE.md#package-and-read-back)

```bash
for program in run-controller run-helper watchdog-native-ops watchdog-platform-canary; do
  /usr/bin/aarch64-linux-gnu-readelf -W -h -l -d -V "$output/$program"
  sha256sum "$output/$program"
done
```

## Full Release CTest

Run these commands in Bash from the repository root after completing the bundle checks. Use the same `work` and populated `CARGO_HOME` as the verifier build. The exported fixture sources keep all Cargo outputs outside the checkout. The gateway parity test has its own pinned Rust reference.

```bash
mkdir "$work/fixture-source"
git archive HEAD -- native verification scripts/native-cycle \
  cpp/scripts/prepare_engine_fixtures.py cpp/tests/platform/degraded_engines_peer.rs \
  | tar -x -C "$work/fixture-source"
gateway_ref=992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1
git init -q "$work/gateway-reference"
git -C "$work/gateway-reference" fetch --depth=1 --no-tags \
  https://github.com/0x4007/codex-remote-watchdog.git "$gateway_ref"
git -C "$work/gateway-reference" checkout -q --detach FETCH_HEAD
for reference in "$work/fixture-source" "$work/gateway-reference"; do
  (cd "$reference" && cargo fetch --locked --manifest-path native/Cargo.toml --target aarch64-unknown-linux-gnu)
done
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
python3 -B "$work/fixture-source/cpp/scripts/prepare_engine_fixtures.py" "$work/engine-fixtures"
cmake -S cpp --preset linux-arm64-release -B "$work/release/build" \
  -DWATCHDOG_ARM64_SYSROOT="$work/release/sysroot" -DWATCHDOG_BUILD_TESTS=ON \
  -DWATCHDOG_ENGINE_FIXTURES="$work/engine-fixtures" -DWATCHDOG_GATEWAY_RUST_REFERENCE="$work/gateway-reference"
cmake --build "$work/release/build" --parallel 2
ctest --test-dir "$work/release/build" --parallel 2 --output-on-failure
```

## Historical 4d27782d build

The four binaries at `4d27782dcd27e00726959f5cc38d2421999f16c7` matched byte for byte across two Release build directories. All are little-endian AArch64 ELF64 PIE executables with `/lib/ld-linux-aarch64.so.1` as `PT_INTERP`. The complete direct `DT_NEEDED` set is `libc.so.6`, `libgcc_s.so.1` and `libm.so.6`. RPATH and RUNPATH are absent. The GLIBC floor is 2.34 and the highest GCC symbol version is 4.5.0.

| Executable | Bytes | SHA-256 |
| --- | ---: | --- |
| `run-controller` | 9,849,384 | `99d8fa14ae4e5da1bc7c068f28b0010babc62894b0ad39af92787465cc82dc79` |
| `run-helper` | 9,776,864 | `a654e976e41f679ed81e8b360876adf900bb1f5b9b5b1b9c87c47295f1b8c741` |
| `watchdog-native-ops` | 6,441,080 | `6d1e7d0f6bb599b2a7c7c205fff0a6074ca057a22d5fdd5ac6d0e75be608a368` |
| `watchdog-platform-canary` | 7,369,992 | `cf29a288817bee6949b517dd0dca7d40901cd98fd8309dff45049caf56883acb` |

All 34 Linux Release CTests passed. The four binaries passed offline entry-point checks with Jammy glibc 2.35. The guard test observed the kernel canary from a constructor and confirmed a write faults. Removing the `mprotect` call from a disposable build made that test fail. The verification used a hosted ARM64 runner and disposable files and namespaces.

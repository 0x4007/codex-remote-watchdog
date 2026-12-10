# Native release ABI schema and policy

Manifest schema version 2 records `abiPolicy`, `abiPolicySha256`, build
provenance (`rustc`, `compiler`, `linker`), and one `binaries[]` entry per actual
ELF/Mach-O file. Each entry binds `path`, `sha256`, `bytes`, and parsed `abi`.
The manifest remains 0444 inside the immutable `<full-sha>/<target>` release.

## Linux ELF evidence

- ELF64, little-endian, `ET_DYN` AArch64 PIE.
- `PT_INTERP` exactly `/lib/ld-linux-aarch64.so.1`; `PT_DYNAMIC` present.
- `DT_NEEDED` only the fixed system set: `libc.so.6`, `libgcc_s.so.1`,
  `libm.so.6`, `libdl.so.2`, `libpthread.so.0`, `librt.so.1`. No path-bearing
  dependency names.
- No `DT_RPATH` or `DT_RUNPATH`, including empty tags.
- Actual `.gnu.version_r` needs are parsed. Maximum `GLIBC_x.y` must be at most
  2.36 and at most the selected Linux host's glibc. `GLIBC_PRIVATE` is refused.
  Non-GLIBC version needs are limited to GCC/libstdc++ system families.
- Program headers, dynamic table, string table, version-need chains, counts,
  offsets, and sizes are bounded with checked arithmetic. Truncated, oversized,
  or overflowing inputs fail closed.

## macOS Mach-O evidence

- 64-bit little-endian `MH_EXECUTE`, CPU type arm64.
- `LC_BUILD_VERSION` platform macOS (or `LC_VERSION_MIN_MACOSX`), with recorded
  minimum OS and SDK.
- Minimum OS must not exceed the selected host macOS version.
- Loaded dylibs must be under `/usr/lib/` or `/System/Library/Frameworks/`.
- Any `LC_RPATH` is refused.
- Header, command count, command sizes, and `lc_str` offsets are bounded; bad
  or truncated commands fail closed.

## Verification and trust

`build_manifest` parses actual bytes before writing; `verify_release` re-parses
the files after hash verification and rejects any ABI evidence mismatch, missing
required binary, missing `ops/gateway-repair-bridge.mjs`, or bridge byte change.
Selection and rollback use an independently supplied verified ops tool and never
execute the selected current release binary as a trust bootstrap.

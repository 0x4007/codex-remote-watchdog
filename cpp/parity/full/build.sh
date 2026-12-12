#!/usr/bin/env bash
# Build the legacy peers and the recorded-cycle adapter from local source.
set -euo pipefail
[[ $# == 0 ]] || exit 2
cd -- "$(dirname -- "$0")/../../.."
out="$PWD/cpp/build/parity-full"
reference=992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1
umask 077
mkdir -p -- "$out"
stage=$(mktemp -d "$out/source.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT

cmake -S cpp/parity/full -B "$out/cmake" -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build "$out/cmake" --target cpp-oracle cpp-shadow --parallel 2

# Cargo discovers targets from the filesystem. Materialize the reference
# library, its exact manifest/lock, and just this integration test.
git archive "$reference" native/Cargo.toml native/Cargo.lock native/src ':(exclude)native/src/bin' |
  tar -x -C "$stage"
mkdir "$stage/native/tests"
cp native/tests/parity_oracle.rs "$stage/native/tests/"
export CARGO_TARGET_DIR="$out/cargo-target"
cargo test --manifest-path "$stage/native/Cargo.toml" --test parity_oracle \
  --no-run --locked --offline --jobs 2 --message-format=json-render-diagnostics > "$stage/artifacts"

# Take the executable from this build's artifact record. A stale test binary
# with a different Cargo fingerprint can coexist in the same target directory.
python3 - "$stage" <<'PY'
import json
import shutil
import sys
from pathlib import Path

stage = Path(sys.argv[1])
with (stage / "artifacts").open() as stream:
    artifacts = (json.loads(line) for line in stream)
    peer, = (Path(item["executable"]) for item in artifacts
             if item.get("reason") == "compiler-artifact"
             and item["target"]["kind"] == ["test"]
             and item["target"]["name"] == "parity_oracle")
shutil.copy2(peer, stage / "rust-oracle")
(stage / "rust-oracle").replace(stage.parent / "rust-oracle")
PY

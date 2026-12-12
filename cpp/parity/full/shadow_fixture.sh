#!/usr/bin/env bash
# Record or verify the checked-in synthetic traces with the pinned Rust library.
set -euo pipefail
cd -- "$(dirname -- "$0")/../../.."
mode=${1:---check}
if [[ $# -gt 1 || ( $mode != --check && $mode != --write ) ]]; then
  printf '%s\n' 'usage: shadow_fixture.sh [--check|--write]' >&2
  exit 2
fi

reference=992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1
fixture_dir="$PWD/cpp/tests/fixtures/parity/shadow"
umask 077
stage=$(mktemp -d "${TMPDIR:-/tmp}/watchdog-shadow-fixture.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/work"

git archive "$reference" native/Cargo.toml native/Cargo.lock native/src ':(exclude)native/src/bin' |
  tar -x -C "$stage"
mkdir "$stage/native/tests"
cp cpp/parity/full/shadow_fixture.rs cpp/tests/fixtures/parity/wire.json "$stage/native/tests/"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$stage/target}" SHADOW_RUST_REVISION="$reference" \
  cargo test --manifest-path "$stage/native/Cargo.toml" --test shadow_fixture \
  --no-run --locked --offline --jobs 2 --message-format=json-render-diagnostics > "$stage/artifacts"

binary=$(python3 - "$stage/artifacts" <<'PY'
import json
import sys

with open(sys.argv[1]) as stream:
    artifacts = (json.loads(line) for line in stream)
    peer, = (item["executable"] for item in artifacts
             if item.get("reason") == "compiler-artifact"
             and item["target"]["kind"] == ["test"]
             and item["target"]["name"] == "shadow_fixture")
print(peer)
PY
)

# Only the ELF, its runtime libraries, and a disposable directory are visible
# to the recorder. No host home, shell, service socket or environment is bound.
library_mounts=(--ro-bind /usr/lib /usr/lib --symlink usr/lib /lib)
if [[ -d /usr/lib64 ]]; then
  library_mounts+=(--ro-bind /usr/lib64 /lib64)
fi
if ! timeout 30s /usr/bin/env -i /usr/bin/bwrap --unshare-all --die-with-parent --new-session \
  "${library_mounts[@]}" --dev /dev --bind "$stage/work" /work --chdir /work \
  --ro-bind "$binary" /recorder -- /recorder \
  --ignored --exact record_shadow_fixtures --test-threads=1 \
  </dev/null > "$stage/recorder.log" 2>&1; then
  tail -n 16 -- "$stage/recorder.log" >&2
  exit 1
fi

if [[ $mode == --write ]]; then
  mkdir -p -- "$fixture_dir"
  cp -- "$stage/work/"*.json "$fixture_dir/"
  printf '%s\n' 'Recorded synthetic shadow fixtures from pinned Rust.'
else
  for generated in "$stage/work/"*.json; do
    checked_in="$fixture_dir/${generated##*/}"
    if [[ ${generated##*/} != handover-export-tripwire.json ]]; then
      cmp -- "$generated" "$checked_in"
      continue
    fi
    # Rust emits these two adjacent post-denial events in HashMap order.
    # The fixture retains the first capture. Only regeneration accepts the
    # alternate ordering, and the shadow comparator receives the original.
    python3 - "$generated" "$checked_in" <<'PY'
import json
from pathlib import Path
import sys

def read(path):
    with Path(path).open("rb") as stream:
        data = stream.read(8 * 1024 * 1024 + 1)
    if len(data) > 8 * 1024 * 1024:
        sys.exit("Handover capture exceeded the fixture cap.")
    return data

fresh, retained = map(read, sys.argv[1:])
if fresh == retained:
    sys.exit(0)

record = json.loads(fresh)
cycle, = record["cycles"]
events = cycle["rust"]["summary"]["events"]
expected = {
    ("vps", "needs_login", "invalid"),
    ("mac", "host-local-credential", "valid"),
}
indices = [i for i, event in enumerate(events)
           if event["fields"].get("profile") == "primary" and event["result"] is None
           and (event["host"], event["action"], event["fields"].get("validation")) in expected]
if len(indices) != 2 or indices[1] != indices[0] + 1:
    sys.exit("The two post-denial handover events are missing or out of sequence.")
first, second = indices
events[first], events[second] = events[second], events[first]
alternate = (json.dumps(record, ensure_ascii=False, indent=2) + "\n").encode()
if alternate != retained:
    sys.exit("The handover capture differs beyond the two post-denial events.")
PY
  done
  printf '%s\n' 'Checked synthetic shadow fixtures against pinned Rust.'
fi

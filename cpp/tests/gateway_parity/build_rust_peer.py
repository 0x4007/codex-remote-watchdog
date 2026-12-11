"""Build a test adapter linked to the exact Rust mainline reference."""

import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from prepare_engine_fixtures import compile_recording_peer

REFERENCE = "992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1"
UPSTREAM = "https://github.com/0x4007/codex-remote-watchdog.git"


def has_reference(git, repository):
    return subprocess.run(
        [git, "-C", repository, "cat-file", "-e", f"{REFERENCE}^{{commit}}"],
        stderr=subprocess.DEVNULL,
    ).returncode == 0


def prepare_reference(git, directory):
    # A full checkout can supply the object offline. A shallow CI checkout
    # downloads only the pinned commit, during fixture preparation.
    project = Path(__file__).resolve().parents[3]
    if not (directory / ".git").exists():
        subprocess.run([git, "init", "--quiet", directory], check=True)
    if not has_reference(git, directory):
        source = project if has_reference(git, project) else UPSTREAM
        subprocess.run([git, "-C", directory, "fetch", "--quiet", "--depth=1", "--no-tags",
                        source, REFERENCE], check=True, timeout=120)
    subprocess.run([git, "-C", directory, "checkout", "--quiet", "--detach", REFERENCE], check=True)
    return directory


def main():
    output = Path(sys.argv[2]).resolve()
    cargo, git = sys.argv[3:]
    reference = (Path(sys.argv[1]).resolve() if sys.argv[1]
                 else prepare_reference(git, output.parent / "rust-reference"))
    revision = subprocess.check_output([git, "-C", reference, "rev-parse", "HEAD"], text=True).strip()
    status = subprocess.check_output(
        [git, "-C", reference, "status", "--porcelain", "--untracked-files=all", "--", "native"],
        text=True,
    )
    if revision != REFERENCE or status:
        raise RuntimeError(f"expected an unmodified native checkout at {REFERENCE}, found {revision}")
    target = output.parent / "rust-target"
    env = dict(os.environ, CARGO_TARGET_DIR=str(target))
    env.setdefault("CARGO_BUILD_JOBS", "2")
    result = subprocess.run(
        [cargo, "build", "--lib", "--locked", "--offline", "--message-format=json",
         "--manifest-path", reference / "native/Cargo.toml"],
        env=env,
        check=True, text=True, stdout=subprocess.PIPE,
    )
    messages = [json.loads(line) for line in result.stdout.splitlines()]
    peer = compile_recording_peer(
        Path(__file__).with_name("rust_peer.rs"), target, messages, peer_name=output.name
    )
    peer.replace(output)


if __name__ == "__main__":
    main()

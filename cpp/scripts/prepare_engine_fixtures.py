"""Build the isolated Rust engine peers for the C++ recording and confinement fixtures."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def compile_recording_peer(source, target_dir, messages, peer_name="degraded_engines_peer"):
    required = {"watchdog_native", "tokio", "serde_json"}
    libraries = {}
    native_paths = set()
    dependency_dirs = set()
    for message in messages:
        if message["reason"] == "build-script-executed":
            native_paths.update(message.get("linked_paths", []))
        if message["reason"] != "compiler-artifact":
            continue
        for filename in message["filenames"]:
            path = Path(filename)
            if path.suffix in {".rlib", ".rmeta", ".so", ".dylib"}:
                dependency_dirs.add(path.parent)
            if path.suffix == ".rlib" and message["target"]["name"] in required:
                libraries[message["target"]["name"]] = path
    if libraries.keys() != required:
        raise RuntimeError("Cargo did not build the recording peer's engine libraries")

    peer = Path(target_dir) / peer_name
    command = [os.environ.get("RUSTC", "rustc"), "--edition=2021", str(source), "-o", str(peer)]
    for directory in sorted(dependency_dirs):
        command.extend(["-L", f"dependency={directory}"])
    for path in sorted(native_paths):
        command.extend(["-L", path])
    for name, path in sorted(libraries.items()):
        command.extend(["--extern", f"{name}={path}"])
    subprocess.run(command, check=True)
    return peer


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("cargo", nargs="?", default="cargo")
    args = parser.parse_args()
    cpp = Path(__file__).resolve().parents[1]
    manifest = cpp.parent / "native" / "Cargo.toml"
    targets = ["credential_confinement", "maintenance_confinement", "platform_gateway_health",
               "platform_socket_capability"]
    if sys.platform == "darwin":
        targets += ["gateway_reload_confinement", "pool_repair_confinement"]

    args.output.mkdir(parents=True, exist_ok=True)
    rust_build = cpp / "build-rust"
    rust_build.mkdir(exist_ok=True)
    # Keep rustc products out of both the oracle source and the C++ build graph.
    # Concurrent builds stage independent copies and publish each worker atomically.
    with tempfile.TemporaryDirectory(dir=rust_build, prefix="engine-") as target_dir:
        command = [args.cargo, "test", "--manifest-path", str(manifest), "--locked",
                   "--no-run", "--message-format=json"]
        for name in targets:
            command.extend(["--test", name])
        env = dict(os.environ, CARGO_TARGET_DIR=target_dir, CARGO_BUILD_JOBS="2")
        result = subprocess.run(command, env=env, check=True, stdout=subprocess.PIPE, text=True)
        messages = [json.loads(line) for line in result.stdout.splitlines()]
        peer_source = cpp / "tests/platform/degraded_engines_peer.rs"
        peers = {"degraded_engines_peer": compile_recording_peer(peer_source, target_dir, messages)}
        for message in messages:
            if message.get("reason") != "compiler-artifact" or not message.get("executable"):
                continue
            target = message["target"]
            if target["name"] in targets and target["kind"] == ["test"]:
                peers[target["name"]] = Path(message["executable"])
        for name in [*targets, "degraded_engines_peer"]:
            if name not in peers or not peers[name].is_file():
                raise RuntimeError(f"Cargo did not produce {name}")
            with tempfile.NamedTemporaryFile(dir=args.output, delete=False) as temp:
                temp_path = Path(temp.name)
            try:
                shutil.copy2(peers[name], temp_path)
                temp_path.replace(args.output / name)
            finally:
                temp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()

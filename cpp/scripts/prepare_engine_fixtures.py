"""Build the unchanged helper/controller peers used by platform integration tests."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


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
                   "--no-run", "--message-format=json", "--lib"]
        for name in targets:
            command.extend(["--test", name])
        env = dict(os.environ, CARGO_TARGET_DIR=target_dir, CARGO_BUILD_JOBS="2")
        result = subprocess.run(command, env=env, check=True, stdout=subprocess.PIPE, text=True)
        peers = {}
        for line in result.stdout.splitlines():
            message = json.loads(line)
            if message.get("reason") != "compiler-artifact" or not message.get("executable"):
                continue
            target = message["target"]
            if target["kind"] == ["lib"] and message["profile"]["test"]:
                peers["platform_unit_tests"] = Path(message["executable"])
            elif target["name"] in targets and target["kind"] == ["test"]:
                peers[target["name"]] = Path(message["executable"])
        for name in [*targets, "platform_unit_tests"]:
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

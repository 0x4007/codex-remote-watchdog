"""Check how the shipped helper rejects a gateway verb outside its vocabulary."""

from pathlib import Path
import sys

from compare import run_guarded


if __name__ == "__main__":
    result = run_guarded(Path(sys.argv[1]), ["gateway-unknown"], "")
    if (result.returncode, result.stdout, result.stderr) != (64, "", ""):
        raise RuntimeError("expected invalid entrypoint (64) with empty stdout and stderr")

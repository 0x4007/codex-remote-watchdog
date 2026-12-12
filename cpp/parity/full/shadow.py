"""One-shot Linux launcher for the bounded, in-memory shadow peer."""

import os
from pathlib import Path
import re
import select
import stat
import subprocess
import time


RECORD_BYTES = 8 * 1024 * 1024
VERDICT_BYTES = 640
TIMEOUT_SECONDS = 15


class InvalidReplay(Exception):
    """A closed diagnostic label, never a filename or a peer payload."""


def peer_command(binary):
    if not binary.is_file():
        raise InvalidReplay("build-required")
    command = [
        "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
        "--ro-bind", "/usr/lib", "/usr/lib", "--symlink", "usr/lib", "/lib",
        "--dev-bind", "/dev/null", "/dev/null",
    ]
    if Path("/usr/lib64").is_dir():
        command += ["--ro-bind", "/usr/lib64", "/lib64"]
    return command + ["--ro-bind", str(binary), "/shadow", "--remount-ro", "/", "--", "/shadow"]


def read_verdict(process):
    deadline = time.monotonic() + TIMEOUT_SECONDS
    output = bytearray()
    fd = process.stdout.fileno()
    while len(output) <= VERDICT_BYTES:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise InvalidReplay("adapter-timeout")
        chunk = os.read(fd, VERDICT_BYTES + 1 - len(output))
        if not chunk:
            status = process.wait(timeout=max(0, deadline - time.monotonic()))
            return status, bytes(output)
        output.extend(chunk)
    raise InvalidReplay("verdict-limit")


def open_record(path):
    # Pin the named entry before opening it for reads. Even opening a device
    # can have effects. O_PATH lets us reject it and leaf symlinks first.
    try:
        ref = os.open(path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            info = os.fstat(ref)
            if not stat.S_ISREG(info.st_mode):
                raise InvalidReplay("record-file")
            if info.st_size > RECORD_BYTES:
                raise InvalidReplay("record-limit")
            fd = os.open(f"/proc/self/fd/{ref}", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
            return os.fdopen(fd, "rb")
        finally:
            os.close(ref)
    except (OSError, ValueError):
        raise InvalidReplay("record-file") from None


def compare(binary, path, require_window):
    with open_record(path) as source:
        # Pass only this already-open, read-only file description. The caller's
        # filename and home directory have no names in the peer's namespace.
        with subprocess.Popen(peer_command(binary), env={}, stdin=source, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as process:
            try:
                status, output = read_verdict(process)
            finally:
                if process.poll() is None:
                    process.kill()

    if status == 0:
        match = re.fullmatch(rb"match cycles=([1-9]|1[0-9]|2[0-4])\n", output)
        if not match:
            raise InvalidReplay("invalid-verdict")
        if require_window and int(match[1]) != 24:
            return 2, "incomplete /cycles short-window"
    else:
        verdict = {1: b"mismatch", 2: b"incomplete", 3: b"invalid"}.get(status)
        if verdict is None or not re.fullmatch(
            verdict + rb" /[!-~]{0,511}( [a-z][a-z0-9-]{0,47})?\n", output
        ):
            raise InvalidReplay("invalid-verdict")
    return status, output.decode("ascii").rstrip("\n")


def run(binary, path, require_window=False):
    try:
        status, line = compare(binary, path, require_window)
    except InvalidReplay as error:
        status, line = 3, "invalid / " + error.args[0]
    except (OSError, ValueError, subprocess.SubprocessError):
        status, line = 3, "invalid / adapter-failed"
    print(line)
    return status

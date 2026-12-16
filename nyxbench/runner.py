"""Execute one scanner invocation under measurement.

The runner records wall-clock time, CPU time and peak memory, enforces a
timeout, and classifies the outcome. A crash, a timeout or unreadable output is
a *failure*: it is never turned into "zero findings", because that would read
as a perfectly precise scanner.

Peak memory is reported two ways:

* ``peak_rss_bytes``: ``ru_maxrss`` from ``wait4``, the largest resident set of
  any single process in the scanner's process tree.
* ``peak_tree_rss_bytes``: the largest *sum* of resident sets across the tree,
  sampled from ``/proc`` every 50 ms (Linux only, ``None`` elsewhere). Short
  spikes between samples can be missed.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


@dataclass
class ExecResult:
    status: str  # ok | failed | timeout
    exit_code: int | None
    started_at: str
    ended_at: str
    wall_seconds: float
    user_cpu_seconds: float
    system_cpu_seconds: float
    peak_rss_bytes: int | None
    peak_tree_rss_bytes: int | None
    stdout_path: str
    stderr_path: str
    error: str | None = None


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _maxrss_bytes(maxrss: int, platform: str) -> int:
    """wait4 reports ru_maxrss in bytes on macOS and KiB on Linux."""
    return maxrss if platform == "darwin" else maxrss * 1024


def _tree_rss(root_pid: int) -> int:
    """Sum VmRSS over ``root_pid`` and its descendants via /proc."""
    children: dict[int, list[int]] = {}
    rss: dict[int, int] = {}
    try:
        pids = [int(p) for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return 0
    for pid in pids:
        try:
            with open(f"/proc/{pid}/stat", "rb") as fh:
                stat = fh.read().decode(errors="replace")
            ppid = int(stat.rsplit(")", 1)[1].split()[1])
            with open(f"/proc/{pid}/statm", "rb") as fh:
                pages = int(fh.read().split()[1])
        except (OSError, ValueError, IndexError):
            continue
        children.setdefault(ppid, []).append(pid)
        rss[pid] = pages * os.sysconf("SC_PAGE_SIZE")
    total, stack = 0, [root_pid]
    while stack:
        pid = stack.pop()
        total += rss.get(pid, 0)
        stack.extend(children.get(pid, ()))
    return total


def execute(
    argv: list[str],
    *,
    cwd: str,
    env: dict[str, str],
    timeout_s: float,
    stdout_path: Path,
    stderr_path: Path,
) -> ExecResult:
    full_env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_TOKEN", "GH_TOKEN", "ACTIONS_"))}
    full_env.update(env)
    started = _now()
    t0 = time.monotonic()
    peak_tree = 0
    have_proc = os.path.isdir("/proc/self")
    with open(stdout_path, "wb") as out, open(stderr_path, "wb") as err:
        try:
            proc = subprocess.Popen(argv, cwd=cwd, env=full_env, stdout=out, stderr=err, stdin=subprocess.DEVNULL, start_new_session=True)
        except OSError as exc:
            return ExecResult("failed", None, started, _now(), 0.0, 0.0, 0.0, None, None, str(stdout_path), str(stderr_path), f"could not start: {exc}")

        stop = threading.Event()

        def sample() -> None:
            nonlocal peak_tree
            while not stop.is_set():
                peak_tree = max(peak_tree, _tree_rss(proc.pid))
                stop.wait(0.05)

        sampler = threading.Thread(target=sample, daemon=True) if have_proc else None
        if sampler:
            sampler.start()
        timed_out = False
        deadline = t0 + timeout_s
        status_word = None
        rusage = None
        while True:
            pid, status_word, rusage = os.wait4(proc.pid, os.WNOHANG)
            if pid == proc.pid:
                break
            if time.monotonic() > deadline:
                timed_out = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                pid, status_word, rusage = os.wait4(proc.pid, 0)
                break
            time.sleep(0.02)
        proc.returncode = os.waitstatus_to_exitcode(status_word)  # keep Popen from waiting again
        stop.set()
        if sampler:
            sampler.join()
    wall = time.monotonic() - t0
    code = os.waitstatus_to_exitcode(status_word)
    maxrss = _maxrss_bytes(rusage.ru_maxrss, sys.platform) if rusage else None
    status = "timeout" if timed_out else "ok"
    error = f"timed out after {timeout_s:.0f}s" if timed_out else None
    if not timed_out and code < 0:
        status, error = "failed", f"killed by signal {-code}"
    return ExecResult(
        status=status,
        exit_code=None if timed_out else code,
        started_at=started,
        ended_at=_now(),
        wall_seconds=round(wall, 3),
        user_cpu_seconds=round(rusage.ru_utime, 3) if rusage else 0.0,
        system_cpu_seconds=round(rusage.ru_stime, 3) if rusage else 0.0,
        peak_rss_bytes=maxrss,
        peak_tree_rss_bytes=peak_tree if have_proc else None,
        stdout_path=str(stdout_path),
        stderr_path=str(stderr_path),
        error=error,
    )

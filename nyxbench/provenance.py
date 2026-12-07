"""Describe the machine a run executed on."""

from __future__ import annotations

import os
import platform
import subprocess
from pathlib import Path


def _cpu_model() -> str | None:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    try:
        out = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True, timeout=5)
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def _memory_bytes() -> int | None:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError):
        pass
    return None


def _cgroup_limits() -> dict:
    """CPU and memory limits imposed by a container, if any."""
    out: dict = {}
    try:
        cpu = Path("/sys/fs/cgroup/cpu.max").read_text().split()
        if cpu and cpu[0] != "max":
            out["cpu_quota"] = round(int(cpu[0]) / int(cpu[1]), 2)
    except (OSError, ValueError, IndexError):
        pass
    try:
        mem = Path("/sys/fs/cgroup/memory.max").read_text().strip()
        if mem != "max":
            out["memory_limit_bytes"] = int(mem)
    except (OSError, ValueError):
        pass
    return out


def environment(runner_label: str) -> dict:
    affinity = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count()
    env = {
        "runner": runner_label,
        "os": platform.system(),
        "os_release": platform.release(),
        "distro": _distro(),
        "arch": platform.machine(),
        "cpu_model": _cpu_model(),
        "logical_cpus": os.cpu_count(),
        "cpus_available": affinity,
        "memory_bytes": _memory_bytes(),
        "python": platform.python_version(),
        "github_run_url": _gh_run_url(),
        "runner_image": os.environ.get("ImageOS") and f"{os.environ.get('ImageOS')} {os.environ.get('ImageVersion', '')}".strip(),
    }
    env.update(_cgroup_limits())
    return env


def _distro() -> str | None:
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip('"')
    except OSError:
        pass
    return None


def _gh_run_url() -> str | None:
    server, repo, run = (os.environ.get(k) for k in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID"))
    if server and repo and run:
        attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "1")
        return f"{server}/{repo}/actions/runs/{run}/attempts/{attempt}"
    return None

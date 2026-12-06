#!/usr/bin/env python3
"""Harmless, local capability probe. Does not fetch or execute samples."""
import argparse
import ctypes
import json
import os
import platform
import shutil
import sys
from pathlib import Path


def memory_bytes():
    if sys.platform == "win32":
        class Memory(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
                (name, ctypes.c_ulonglong) for name in (
                    "total", "available", "page_total", "page_available", "virtual_total", "virtual_available", "extended")]
        value = Memory()
        value.length = ctypes.sizeof(value)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(value)):
            raise OSError("memory probe failed")
        return value.total, value.available
    values = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, rest = line.split(":", 1)
        values[key] = int(rest.split()[0]) * 1024
    return values["MemTotal"], values["MemAvailable"]


def probe(workspace):
    total, available = memory_bytes()
    disk = shutil.disk_usage(workspace)
    kvm = False
    if sys.platform.startswith("linux"):
        import fcntl
        try:
            fd = os.open("/dev/kvm", os.O_RDWR)
            try:
                vm = fcntl.ioctl(fd, 0xAE01, 0)
                os.close(vm)
                kvm = True
            finally:
                os.close(fd)
        except OSError:
            pass
    return {"os": platform.system(), "architecture": platform.machine(), "cpu_count": os.cpu_count(),
            "memory_total_bytes": total, "memory_available_bytes": available,
            "disk_total_bytes": disk.total, "disk_free_bytes": disk.free,
            "kvm_create_vm": kvm, "sample_execution": False}


def requirements(profile, result):
    # Preflight capacity thresholds, not a claim that a complete lab fits yet.
    failures = []
    expected = "Windows" if profile == "windows-preflight" else "Linux"
    if result["os"] != expected:
        failures.append("os")
    if result["architecture"].lower() not in ("amd64", "x86_64"):
        failures.append("architecture")
    if (result["cpu_count"] or 0) < (2 if profile in ("controller-preflight", "static-toolbox-preflight") else 4):
        failures.append("cpu")
    if result["memory_total_bytes"] < (4 if profile == "static-toolbox-preflight" else 2 if profile == "controller-preflight" else 14) * 1024**3:
        failures.append("memory")
    if result["disk_free_bytes"] < (4 if profile == "static-toolbox-preflight" else 2 if profile == "controller-preflight" else 10) * 1024**3:
        failures.append("disk")
    if profile == "android-preflight" and not result["kvm_create_vm"]:
        failures.append("kvm")
    return failures


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=("windows-preflight", "android-preflight", "controller-preflight", "static-toolbox-preflight"), required=True)
    args = parser.parse_args()
    result = probe(os.environ.get("GITHUB_WORKSPACE", "."))
    failures = requirements(args.profile, result)
    result["failed_requirements"] = failures
    # Only coarse machine metrics, never env dumps, identity or filesystem paths.
    print(json.dumps(result, sort_keys=True))
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())

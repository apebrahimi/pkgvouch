"""Thin launcher for the native pkgvouch binary with SHA-256 verification."""

from __future__ import annotations

import hashlib
import os
import platform
import stat
import subprocess
import sys
import urllib.request
from pathlib import Path

__version__ = "0.2.1"
REPO = "apebrahimi/pkgvouch"


def _asset_name() -> tuple[str, str]:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    os_map = {"darwin": "darwin", "linux": "linux", "windows": "windows"}
    arch_map = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}
    os_id = os_map.get(sys_name)
    arch_id = arch_map.get(machine)
    if not os_id or not arch_id:
        raise RuntimeError(f"Unsupported platform: {sys_name}/{machine}")
    ext = ".exe" if os_id == "windows" else ""
    return f"pkgvouch-{os_id}-{arch_id}{ext}", ext


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": f"pkgvouch-pypi/{__version__}"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def _ensure_binary() -> Path:
    override = os.environ.get("PKGVOUCH_BINARY")
    if override and Path(override).is_file():
        return Path(override)

    name, ext = _asset_name()
    cache_dir = Path.home() / ".cache" / "pkgvouch" / "bin" / __version__
    bin_path = cache_dir / f"pkgvouch{ext}"
    if bin_path.is_file():
        return bin_path

    cache_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(cache_dir, 0o700)
    except OSError:
        pass

    base = f"https://github.com/{REPO}/releases/download/v{__version__}"
    checksums = _fetch(f"{base}/checksums.txt").decode("utf-8")
    expected_sha = None
    for line in checksums.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[-1] == name:
            expected_sha = parts[0].lower()
            break
    if not expected_sha:
        raise RuntimeError(f"Checksum entry missing for {name}")

    payload = _fetch(f"{base}/{name}")
    actual_sha = hashlib.sha256(payload).hexdigest()
    if actual_sha != expected_sha:
        raise RuntimeError(f"SHA-256 mismatch for {name}: expected {expected_sha}, got {actual_sha}")

    tmp = bin_path.with_suffix(f".tmp-{os.getpid()}")
    tmp.write_bytes(payload)
    tmp.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    tmp.replace(bin_path)
    return bin_path


def main() -> int:
    try:
        binary = _ensure_binary()
    except Exception as exc:
        print(f"pkgvouch bootstrap failed: {exc}", file=sys.stderr)
        return 2
    res = subprocess.run([str(binary), *sys.argv[1:]], check=False)
    return res.returncode


if __name__ == "__main__":
    raise SystemExit(main())

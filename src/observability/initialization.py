"""Bound healthcheck HTTP operations until the controlled runner ends initialization."""

import os
import sys
from pathlib import Path
from urllib.request import urlopen

ROOT = Path("/tmp/soc-initialization")
LIMITS = {"api": 60, "ui": 60, "ingress": 30}
ENDPOINTS = {
    "api": ("http://127.0.0.1:8000/health", "http://127.0.0.1:8080/health"),
    "ui": ("http://127.0.0.1:8501/_stcore/health",),
    "ingress": ("http://127.0.0.1:8000/health", "http://127.0.0.1:8501/_stcore/health"),
}


def probe(role: str, root: Path = ROOT) -> bool:
    """Reserve a check before HTTP; exhausted or malformed state fails closed.

    Docker serializes a container's healthchecks. Exclusive reservation files
    also prevent concurrent invocations from spending the same check twice.
    The marker is local to this container, is never supplied by an HTTP client,
    and is set only after the controlled runner finishes its startup preflight.
    """
    if role not in LIMITS:
        return False
    try:
        root.mkdir(mode=0o700, exist_ok=True)
        if root.is_symlink() or root.stat().st_uid != os.getuid():
            return False
        if (
            os.environ.get("SOC_INITIALIZATION_BOUNDED") == "1"
            and not (root / "complete").is_file()
        ):
            for number in range(LIMITS[role]):
                try:
                    with (root / str(number)).open("x"):
                        pass
                    break
                except FileExistsError:
                    continue
            else:
                return False
        for url in ENDPOINTS[role]:
            with urlopen(url, timeout=2):
                pass
    except (OSError, ValueError):
        return False
    return True


if __name__ == "__main__":
    raise SystemExit(0 if len(sys.argv) == 2 and probe(sys.argv[1]) else 1)

"""Bound health HTTP through the entire controlled run, including dispatch."""

import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

ROOT = Path("/tmp/soc-initialization")
LIMITS = {"api": 480, "ui": 480, "ingress": 240}
ENDPOINTS = {
    "api": ("http://127.0.0.1:8000/health", "http://127.0.0.1:8080/health"),
    "ui": ("http://127.0.0.1:8501/_stcore/health",),
    "ingress": ("http://127.0.0.1:8000/health", "http://127.0.0.1:8501/_stcore/health"),
}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


def urlopen(url: str, *, timeout: float) -> Any:
    """One native endpoint attempt: no environment proxy or redirect expansion."""
    return build_opener(ProxyHandler({}), _NoRedirect()).open(url, timeout=timeout)


@contextmanager
def budget_lock(root: Path) -> Iterator[None]:
    import fcntl

    root.mkdir(mode=0o700, exist_ok=True)
    with (root / "lock").open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def budget_status(role: str, root: Path = ROOT) -> dict[str, int]:
    with budget_lock(root):
        used = sum(path.name.isdigit() for path in root.iterdir())
        return {"reserved_checks": used, "limit": LIMITS[role]}


def probe(role: str, root: Path = ROOT) -> bool:
    """Reserve a check before HTTP; exhausted or malformed state fails closed.

    Docker serializes a container's healthchecks. Exclusive reservation files
    also prevent concurrent invocations from spending the same check twice.
    Reservations and snapshots share a lock. No marker disables the quota.
    """
    if role not in LIMITS:
        return False
    try:
        root.mkdir(mode=0o700, exist_ok=True)
        if root.is_symlink() or root.stat().st_uid != os.getuid():
            return False
        if os.environ.get("SOC_INITIALIZATION_BOUNDED") == "1":
            with budget_lock(root):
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

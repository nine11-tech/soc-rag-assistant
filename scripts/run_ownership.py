"""Exclusive Linux lifecycle lease, shared with real_runtime.sh via inherited FD."""

import os
import stat
from pathlib import Path

LOCK = Path("/run/lock/soc-rag-assistant-real")


class RunLease:
    def __init__(self, path: Path = LOCK) -> None:
        self.path = path
        self.fd = -1

    def __enter__(self) -> "RunLease":
        import fcntl

        self.path.mkdir(mode=0o700, exist_ok=True)
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.fstat(self.fd)
        try:
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise ValueError("Untrusted lifecycle lease")
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except Exception:
            os.close(self.fd)
            self.fd = -1
            raise
        return self

    def __exit__(self, *_: object) -> None:
        os.close(self.fd)
        self.fd = -1

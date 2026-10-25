"""Shared pytest settings: no test can hang forever (review #76).

Two levels, both with the standard library only:

1. `faulthandler_timeout = 60` in pyproject.toml (pytest built-in): if one test
   runs longer than 60 s, pytest prints the stack of every thread, so we see
   where it is stuck. It only prints; the test keeps running.
2. The hard stop below: if one test runs longer than HARD_STOP_SECONDS, the
   stacks are printed again and the whole run stops (exit code 1). The same
   guard covers test collection (importing the test files) and the end of
   the run, when Python waits for leftover threads.

The hard stop uses its own watchdog thread, NOT faulthandler.dump_traceback_later:
Python allows only one such timer, and pytest uses it for level 1.
Change the limit with the TEST_HARD_STOP_SECONDS environment variable.
"""

import contextlib
import faulthandler
import os
import sys
import threading
from collections.abc import Generator
from typing import Any, TextIO

import pytest

HARD_STOP_SECONDS = float(os.getenv("TEST_HARD_STOP_SECONDS", "300"))
HARD_STOP_EXIT_CODE = 1

# pytest's output capture, so the hard stop can turn it off before printing:
# otherwise its message would stay in pytest's buffer and be lost by os._exit.
_capture_manager: Any = None


def pytest_configure(config: pytest.Config) -> None:
    global _capture_manager
    _capture_manager = config.pluginmanager.getplugin("capturemanager")


def stop_the_run(where: str) -> None:
    """Print the stack of every thread on the real stderr, then end the process at once."""
    if _capture_manager is not None:
        # Best effort: we are stopping anyway, so a failure here must not hide the stacks.
        with contextlib.suppress(Exception):
            _capture_manager.suspend_global_capture(in_=False)
    stream: TextIO = sys.stderr
    try:
        stream.fileno()  # faulthandler needs a real file descriptor
    except (AttributeError, OSError, ValueError):
        stream = sys.__stderr__ or sys.stderr
    stream.write(
        f"\n*** Hard stop: {where} is still running after {HARD_STOP_SECONDS:g} s. "
        "Stack of every thread:\n"
    )
    stream.flush()
    faulthandler.dump_traceback(file=stream, all_threads=True)
    stream.flush()
    os._exit(HARD_STOP_EXIT_CODE)  # a stuck thread cannot block this exit


def start_watchdog(where: str) -> threading.Timer:
    timer = threading.Timer(HARD_STOP_SECONDS, stop_the_run, args=(where,))
    timer.daemon = True  # never keeps the process alive by itself
    timer.start()
    return timer


@pytest.hookimpl(wrapper=True)
def pytest_collection(session: pytest.Session) -> Generator[None, object, object]:
    """Importing every test file must end within HARD_STOP_SECONDS too.

    Code at module level or in a parametrize list runs here, before any test,
    so the per-test watchdog below cannot see a hang there (review #76).
    """
    timer = start_watchdog("test collection")
    try:
        return (yield)
    finally:
        timer.cancel()


@pytest.hookimpl(wrapper=True)
def pytest_runtest_protocol(
    item: pytest.Item, nextitem: pytest.Item | None
) -> Generator[None, object, object]:
    """Setup + call + teardown of one test must end within HARD_STOP_SECONDS."""
    timer = start_watchdog(f"test {item.nodeid}")
    try:
        return (yield)
    finally:
        timer.cancel()


def pytest_unconfigure(config: pytest.Config) -> None:
    """After the last test: if leftover threads keep Python alive, stop anyway."""
    start_watchdog("the end of the test run (leftover threads)")

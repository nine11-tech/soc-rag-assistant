"""The guards against hanging tests (review #76) are in place and work.

Nothing here really hangs: os._exit is replaced by a recorder.
"""

import importlib.util
import threading
import tomllib
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load_conftest() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "hang_guard_conftest", ROOT / "tests" / "conftest.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_pytest_prints_stacks_after_60_seconds() -> None:
    options = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert options["tool"]["pytest"]["ini_options"]["faulthandler_timeout"] == 60


def test_hard_stop_prints_every_thread_then_exits(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    guard = load_conftest()  # a fresh copy: no capture manager, so nothing is suspended
    exits: list[int] = []
    monkeypatch.setattr(guard.os, "_exit", exits.append)
    guard.stop_the_run("test tests/example.py::test_x")
    err = capfd.readouterr().err  # capfd: faulthandler writes to the real file descriptor
    assert "Hard stop: test tests/example.py::test_x is still running" in err
    assert "Stack of every thread" in err and "test_hang_guard.py" in err  # where it was "stuck"
    assert exits == [guard.HARD_STOP_EXIT_CODE] == [1]


def test_watchdog_is_a_daemon_and_can_be_cancelled() -> None:
    guard = load_conftest()
    timer = guard.start_watchdog("test x")
    assert isinstance(timer, threading.Timer) and timer.daemon
    assert timer.interval == guard.HARD_STOP_SECONDS
    timer.cancel()
    timer.join(timeout=1)
    assert not timer.is_alive()


def test_default_hard_stop_is_300_seconds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TEST_HARD_STOP_SECONDS", raising=False)
    assert load_conftest().HARD_STOP_SECONDS == 300


def test_collection_is_watched_too(monkeypatch: pytest.MonkeyPatch) -> None:
    """A hang while pytest imports the test files also prints the stacks and stops."""
    guard = load_conftest()
    started: list[str] = []
    cancelled: list[str] = []

    class FakeTimer:
        def __init__(self, where: str) -> None:
            self.where = where

        def cancel(self) -> None:
            cancelled.append(self.where)

    def fake_watchdog(where: str) -> FakeTimer:
        started.append(where)
        return FakeTimer(where)

    monkeypatch.setattr(guard, "start_watchdog", fake_watchdog)
    hook = guard.pytest_collection(session=None)  # the wrapper, driven by hand
    next(hook)  # collection starts
    assert started == ["test collection"] and cancelled == []
    with pytest.raises(StopIteration):
        hook.send(None)  # collection ends
    assert cancelled == ["test collection"]

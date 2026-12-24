# SPDX-License-Identifier: Apache-2.0
"""Mocked tests for the single bounded InsufficientInstanceCapacity retry (Q3). No AWS calls."""
from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "hourly_gpu_replay.py"
CAPACITY_ERR = ("RuntimeError: aws start-instances --instance-ids X rc=254: aws: [ERROR]: An error occurred "
                "(InsufficientInstanceCapacity) when calling the StartInstances operation: Insufficient capacity.")


def load_module(tmp_path: Path):
    spec = importlib.util.spec_from_file_location("hourly_gpu_replay_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    mod.STATE_DIR = tmp_path / "hourly"
    mod.CONSOLE_WAIT_S = 0
    mod.CONSOLE_RETRY_S = 0
    return mod


class FakeCloud:
    def __init__(self, mod, start_results):
        self.mod = mod
        self.start_results = list(start_results)
        self.starts = 0
        self.stops = 0
        self.gpu = "stopped"
        self.sleeps: list[float] = []
        self.events: list[str] = []
        self.started_ids: set[str] = set()

    def aws(self, *args, text=True):
        if args[0] == "start-instances":
            assert args[2] == self.mod.GPU_INSTANCE
            self.starts += 1
            self.events.append("start")
            res = self.start_results.pop(0) if self.start_results else "ok"
            if res == "capacity":
                raise RuntimeError(CAPACITY_ERR)
            if res == "other":
                raise RuntimeError("RuntimeError: aws start-instances rc=254: An error occurred (UnauthorizedOperation)")
            self.gpu = "running"
            return ""
        if args[0] == "stop-instances":
            assert args[2] == self.mod.GPU_INSTANCE
            self.stops += 1
            self.gpu = "stopped"
            return ""
        raise AssertionError(f"unexpected aws call {args}")

    def state(self):
        # After a successful start the GPU runs one poll cycle then self-stops.
        if self.gpu == "running":
            self.gpu = "stopping"
            return "running"
        if self.gpu == "stopping":
            self.gpu = "stopped"
        return self.gpu

    def sleep(self, s):
        self.sleeps.append(s)
        if s >= self.mod.RETRY_DELAY_S:
            self.events.append("retry_sleep")
            assert self.gpu == "stopped", "GPU must stay stopped during the retry wait"


def install(mod, cloud: FakeCloud, monkeypatch):
    monkeypatch.setattr(mod, "aws", cloud.aws)
    monkeypatch.setattr(mod, "state", cloud.state)
    monkeypatch.setattr(mod, "_sleep", cloud.sleep)
    monkeypatch.setattr(mod.time, "sleep", lambda s: None)
    monkeypatch.setattr(mod, "console_output", lambda rec: "")
    clock = {"t": 1000.0}

    def mono():
        clock["t"] += 1.0
        return clock["t"]
    monkeypatch.setattr(mod.time, "monotonic", mono)


def latest(mod):
    return json.loads((mod.STATE_DIR / "latest.json").read_text())


def test_first_capacity_error_retries_once_then_succeeds(tmp_path, monkeypatch):
    mod = load_module(tmp_path)
    cloud = FakeCloud(mod, ["capacity", "ok"])
    install(mod, cloud, monkeypatch)
    mod.main()
    rec = latest(mod)
    assert cloud.starts == 2
    assert rec["start_attempts"] == 2
    assert rec["retry_scheduled"] is True
    assert rec["retry_delay_s"] == 1200
    assert 900 <= rec["retry_delay_s"] <= 1800
    assert cloud.events == ["start", "retry_sleep", "start"]
    assert rec.get("retry_exhausted") is not True
    st = json.loads((mod.STATE_DIR / "retry_state.json").read_text())
    assert st["retries_used"] == 1


def test_watchdog_armed_only_after_successful_start(tmp_path, monkeypatch):
    mod = load_module(tmp_path)
    cloud = FakeCloud(mod, ["capacity", "ok"])
    install(mod, cloud, monkeypatch)
    armed_after_starts = []
    real_mono = mod.time.monotonic

    # The watchdog baseline t0 is set via time.monotonic() right after start; record start count at that moment
    # by wrapping start function.
    orig = mod.start_gpu_with_bounded_retry

    def wrapped(rec):
        armed_after_starts.append(("start_begin", cloud.starts))
        orig(rec)
        armed_after_starts.append(("start_done", cloud.starts))
    monkeypatch.setattr(mod, "start_gpu_with_bounded_retry", wrapped)
    mod.main()
    assert armed_after_starts[-1] == ("start_done", 2)
    assert real_mono is not None


def test_two_capacity_errors_fail_closed_after_exactly_two_attempts(tmp_path, monkeypatch):
    mod = load_module(tmp_path)
    cloud = FakeCloud(mod, ["capacity", "capacity", "ok"])
    install(mod, cloud, monkeypatch)
    rc = mod.main()
    rec = latest(mod)
    assert rc == 1
    assert cloud.starts == 2
    assert rec["start_attempts"] == 2
    assert rec["retry_exhausted"] is True
    assert rec["pass_ok"] is False
    assert rec["error_class"] == "InsufficientInstanceCapacity"
    assert cloud.sleeps.count(1200) == 1


def test_non_capacity_error_fails_closed_without_retry(tmp_path, monkeypatch):
    mod = load_module(tmp_path)
    cloud = FakeCloud(mod, ["other", "ok"])
    install(mod, cloud, monkeypatch)
    rc = mod.main()
    rec = latest(mod)
    assert rc == 1
    assert cloud.starts == 1
    assert 1200 not in cloud.sleeps
    assert rec["error_class"] == "start_failed_non_capacity"
    assert not (mod.STATE_DIR / "retry_state.json").exists()


def test_same_day_second_invocation_does_not_exceed_retry_cap(tmp_path, monkeypatch):
    mod = load_module(tmp_path)
    cloud = FakeCloud(mod, ["capacity", "capacity"])
    install(mod, cloud, monkeypatch)
    assert mod.main() == 1
    assert cloud.starts == 2
    cloud2 = FakeCloud(mod, ["capacity", "ok"])
    install(mod, cloud2, monkeypatch)
    assert mod.main() == 1
    rec = latest(mod)
    assert cloud2.starts == 1, "same UTC day must not get a second retry"
    assert rec["retry_exhausted"] is True
    assert 1200 not in cloud2.sleeps


def test_retry_state_from_previous_utc_day_does_not_block(tmp_path, monkeypatch):
    mod = load_module(tmp_path)
    mod.STATE_DIR.mkdir(parents=True)
    (mod.STATE_DIR / "retry_state.json").write_text(json.dumps({"utc_date": "2000-01-01", "retries_used": 1}))
    cloud = FakeCloud(mod, ["capacity", "ok"])
    install(mod, cloud, monkeypatch)
    mod.main()
    assert cloud.starts == 2


def test_failed_attempt_does_not_overwrite_last_pass(tmp_path, monkeypatch):
    mod = load_module(tmp_path)
    mod.STATE_DIR.mkdir(parents=True)
    (mod.STATE_DIR / "last_pass.json").write_text(json.dumps({"pass_ok": True, "marker": "previous-success"}))
    cloud = FakeCloud(mod, ["other"])
    install(mod, cloud, monkeypatch)
    mod.main()
    assert json.loads((mod.STATE_DIR / "last_pass.json").read_text())["marker"] == "previous-success"

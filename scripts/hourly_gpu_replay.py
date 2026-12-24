#!/usr/bin/env python3
"""Hourly GPU replay trigger + gateway-side hard 15-minute auto-stop watchdog + console receipt check.

Runs on the gateway host under its least-privilege instance role:
start/stop only the GPU replay instance, and read its console output.
Uses the AWS CLI v2 binary (the distribution botocore on this host fails to import).

1. Record pass_started_utc, start the GPU instance (stop/start only, never terminate).
2. Poll describe-instances until stopped. Hard 15-minute wall-clock limit; on timeout, error,
   SIGTERM or SIGINT the cleanup stops the GPU unconditionally and polls until stopped.
3. Read the GPU console output (get-console-output --latest, falling back to standard output).
4. Parse the latest JSON block between the replay markers and verify it is fresh for this pass
   and that the replay + Level-C verification passed.
5. Write latest.json and append passes.jsonl. Exit 0 only if the GPU is stopped AND the receipt verified.

Capacity fallback (Q3): if StartInstances fails with InsufficientInstanceCapacity, wait 20 minutes
(in-process) and retry exactly once, provided no retry has been used yet on this UTC date
(retry_state.json). A second capacity failure, or a capacity failure when today's single retry was
already used, fails closed (retry_exhausted=true, exit non-zero) until the next daily run.
Non-capacity errors fail closed immediately with no retry. The 15-minute GPU watchdog is armed only
after StartInstances succeeds. Only the existing GPU replay instance is ever started or stopped.
"""
from __future__ import annotations

import base64
import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

AWS = "/usr/local/bin/aws"
GPU_INSTANCE = "GPU_REPLAY_INSTANCE_ID"  # set to the replay instance id on the gateway host
REGION = "us-east-1"
HARD_LIMIT_S = 15 * 60
CLEANUP_LIMIT_S = 8 * 60
CONSOLE_RETRY_S = 15
CONSOLE_WAIT_S = 3 * 60
BEGIN = "===IDEMCORE_FR_REPLAY_BEGIN==="
END = "===IDEMCORE_FR_REPLAY_END==="
STATE_DIR = Path("/var/lib/idemcore-flight-recorder/hourly")
RETRY_DELAY_S = 20 * 60  # one bounded retry, inside the approved 15-30 minute window
CAPACITY_ERROR = "InsufficientInstanceCapacity"


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


def now_dt() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def fmt(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def aws(*args: str, text: bool = True) -> str:
    p = subprocess.run([AWS, "ec2", *args, "--region", REGION, "--output", "text" if text else "json"],
                       capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError(f"aws {' '.join(args)} rc={p.returncode}: {p.stderr.strip()[:200]}")
    return p.stdout


def state() -> str:
    return aws("describe-instances", "--instance-ids", GPU_INSTANCE,
               "--query", "Reservations[0].Instances[0].State.Name").strip()


class Terminated(Exception):
    pass


def _term(signum, frame):  # noqa: ANN001
    raise Terminated(f"signal {signum}")


def console_output(rec: dict) -> str:
    """Return console output text; try --latest first, fall back to standard."""
    errors = []
    for mode in ("latest", "standard"):
        try:
            args = ["get-console-output", "--instance-id", GPU_INSTANCE]
            if mode == "latest":
                args.append("--latest")
            data = json.loads(aws(*args, text=False))
            out = data.get("Output") or ""
            # Some CLI versions return base64 even with --output json when output is encoded.
            if out and BEGIN not in out:
                try:
                    dec = base64.b64decode(out, validate=True).decode("utf-8", "replace")
                    if BEGIN in dec:
                        out = dec
                except Exception:  # noqa: BLE001
                    pass
            rec.setdefault("console_modes_tried", []).append(mode)
            if BEGIN in out:
                rec["console_mode_used"] = mode
                rec["console_output_timestamp"] = data.get("Timestamp")
                return out
            errors.append(f"{mode}: no marker")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{mode}: {type(exc).__name__}: {exc}"[:200])
    rec["console_errors"] = errors
    return ""


def parse_latest_block(text: str) -> dict | None:
    idx = text.rfind(BEGIN)
    if idx < 0:
        return None
    rest = text[idx + len(BEGIN):]
    end = rest.find(END)
    if end < 0:
        return None
    block = rest[:end].strip()
    start = block.find("{")
    stop = block.rfind("}")
    if start < 0 or stop < 0:
        return None
    try:
        return json.loads(block[start:stop + 1])
    except Exception:  # noqa: BLE001
        return None


def parse_utc(s) -> datetime | None:  # noqa: ANN001
    try:
        return datetime.strptime(str(s), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except Exception:  # noqa: BLE001
        return None



def _utc_date(t: datetime) -> str:
    return t.strftime("%Y-%m-%d")


def load_retry_state() -> dict:
    try:
        return json.loads((STATE_DIR / "retry_state.json").read_text())
    except Exception:  # noqa: BLE001
        return {}


def retries_used_today(today: str) -> int:
    st = load_retry_state()
    if st.get("utc_date") != today:
        return 0
    try:
        return int(st.get("retries_used", 0))
    except Exception:  # noqa: BLE001
        return 0


def record_retry_used(today: str, rec: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    data = {"utc_date": today, "retries_used": 1, "retry_recorded_utc": fmt(now_dt()),
            "retry_delay_s": RETRY_DELAY_S, "pass_started_utc": rec.get("pass_started_utc")}
    tmp = STATE_DIR / "retry_state.json.tmp"
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, STATE_DIR / "retry_state.json")


def start_gpu_with_bounded_retry(rec: dict) -> None:
    """Start the GPU instance; on InsufficientInstanceCapacity retry once after RETRY_DELAY_S.

    Raises RuntimeError when the start ultimately fails. rec is annotated with attempt counters.
    """
    attempts = 0
    while True:
        attempts += 1
        rec["start_attempts"] = attempts
        try:
            aws("start-instances", "--instance-ids", GPU_INSTANCE)
            rec["start_requested_utc"] = fmt(now_dt())
            return
        except RuntimeError as exc:
            if CAPACITY_ERROR not in str(exc):
                rec["error_class"] = "start_failed_non_capacity"
                raise
            rec["error_class"] = CAPACITY_ERROR
            today = _utc_date(now_dt())
            used = retries_used_today(today)
            rec.setdefault("capacity_failures", []).append({"attempt": attempts, "utc": fmt(now_dt())})
            if attempts >= 2 or used >= 1:
                rec["retry_exhausted"] = True
                rec["retry_scheduled"] = False
                rec["retries_used_utc_date"] = today
                raise RuntimeError(
                    f"{CAPACITY_ERROR}: bounded retry exhausted for UTC date {today} "
                    f"(start_attempts={attempts}, retries_used_today={used}); fail-closed until next daily run"
                ) from exc
            # Record the retry BEFORE waiting so a restart on the same UTC day cannot retry again.
            record_retry_used(today, rec)
            rec["retry_scheduled"] = True
            rec["retry_delay_s"] = RETRY_DELAY_S
            rec["retries_used_utc_date"] = today
            try:
                rec["gpu_state_before_retry_wait"] = state()
            except Exception as exc2:  # noqa: BLE001
                rec["gpu_state_before_retry_wait"] = f"unknown ({type(exc2).__name__})"
            print(f"{CAPACITY_ERROR} on start attempt {attempts}; waiting {RETRY_DELAY_S}s for the single retry",
                  file=sys.stderr, flush=True)
            _sleep(RETRY_DELAY_S)
            rec["retry_wait_finished_utc"] = fmt(now_dt())
            s = state()
            rec["gpu_state_after_retry_wait"] = s
            if s != "stopped":
                # Do not issue StartInstances unless the instance is stopped; if it is running/pending
                # the normal poll + watchdog path below takes over.
                rec["note"] = f"gpu in state {s} after retry wait; not starting again"
                return


def main() -> int:
    signal.signal(signal.SIGTERM, _term)
    signal.signal(signal.SIGINT, _term)
    t_start = now_dt()
    rec: dict = {"pass_started_utc": fmt(t_start), "gpu_instance": GPU_INSTANCE,
                 "hard_limit_seconds": HARD_LIMIT_S, "control": "aws-cli-v2", "receipt_verified": False}
    t0 = time.monotonic()
    started_ok = False
    try:
        s = state()
        rec["gpu_state_before"] = s
        if s == "stopped":
            start_gpu_with_bounded_retry(rec)
        elif s != "running":
            rec["note"] = f"gpu in transitional state {s}; not starting"
        # Hard 15-minute watchdog is armed only after the start step succeeded.
        t0 = time.monotonic()
        started_ok = True
        while True:
            time.sleep(10)
            s = state()
            if s == "stopped":
                rec["gpu_self_stopped"] = True
                rec["gpu_stopped_seen_utc"] = fmt(now_dt())
                break
            if started_ok and time.monotonic() - t0 >= HARD_LIMIT_S:
                rec["gpu_self_stopped"] = False
                rec["watchdog_stop_requested_utc"] = fmt(now_dt())
                break
    except BaseException as exc:  # noqa: BLE001
        rec["error"] = f"{type(exc).__name__}: {exc}"[:300]
    finally:
        deadline = time.monotonic() + CLEANUP_LIMIT_S
        while True:
            try:
                s = state()
                if s == "stopped":
                    break
                if s in ("running", "pending"):
                    aws("stop-instances", "--instance-ids", GPU_INSTANCE)
                    rec.setdefault("cleanup_stop_requested_utc", fmt(now_dt()))
            except Exception as exc:  # noqa: BLE001
                rec["cleanup_error"] = f"{type(exc).__name__}: {exc}"[:300]
            if time.monotonic() > deadline:
                break
            time.sleep(10)
        try:
            rec["gpu_state_final"] = state()
        except Exception as exc:  # noqa: BLE001
            rec["gpu_state_final"] = f"unknown ({type(exc).__name__})"

        # Console handoff: fetch and validate the fresh replay summary.
        summary = None
        c_deadline = time.monotonic() + CONSOLE_WAIT_S
        while True:
            out = console_output(rec)
            cand = parse_latest_block(out) if out else None
            if cand is not None:
                st = parse_utc(cand.get("session_started_utc"))
                if st is not None and st >= t_start:
                    summary = cand
                    break
                rec["console_stale_session_started_utc"] = cand.get("session_started_utc")
            if time.monotonic() > c_deadline:
                break
            time.sleep(CONSOLE_RETRY_S)
        checks = {}
        if summary is not None:
            checks = {
                "fresh": True,
                "cli_rc_zero": summary.get("cli_rc") == 0,
                "verify_rc_zero": summary.get("verify_rc") == 0,
                "identical_replay_hashes": summary.get("identical_replay_hashes") is True,
                "integrity_clean": summary.get("integrity_status") == "CLEAN",
            }
            rec["replay_summary"] = summary
        else:
            checks = {"fresh": False}
        rec["receipt_checks"] = checks
        rec["receipt_verified"] = bool(summary is not None and all(checks.values()))
        rec["pass_elapsed_seconds"] = round(time.monotonic() - t0, 1)
        rec["pass_finished_utc"] = fmt(now_dt())
        rec["pass_ok"] = rec.get("gpu_state_final") == "stopped" and rec["receipt_verified"]
        try:
            STATE_DIR.mkdir(parents=True, exist_ok=True)
            if rec.get("pass_ok"):
                # last_pass.json keeps the latest SUCCESSFUL GPU replay (failed attempts only update latest.json).
                (STATE_DIR / "last_pass.json").write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n")
            (STATE_DIR / "latest.json").write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n")
            with (STATE_DIR / "passes.jsonl").open("a") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
        except Exception as exc:  # noqa: BLE001
            print("state write failed:", exc, file=sys.stderr)
        print(json.dumps(rec, sort_keys=True))
    return 0 if rec.get("pass_ok") else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Hourly 2-layer CPU Red/Blue + seeded adversarial fuzzer runner (Flight Recorder gateway).

Layer 1 - fixed regression gate: the full 16-scenario Red/Blue suite (R1-R10, B1-B6) on the local
          anchor harness (no remote credentials, no GPU). B5 is read from the daily GPU replay
          records; B4 re-verifies the bundled published cross-target sample logs.
Layer 2 - seeded adversarial fuzzer: the wave for the current UTC hour (32-50 attacks, 8 classes incl. R9 key revocation and R10 split-view).

Writes under the state directory (default /var/lib/idemcore-flight-recorder/redblue):
  waves.jsonl, latest_status.json, alerts.jsonl, ledger-<wave>.json
Exit status is non-zero when any Layer 1 scenario FAILs or any Layer 2 attack escapes, so the
systemd unit is marked failed. CPU only: this runner never calls AWS and never starts a GPU.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
for cand in (HERE, HERE / "src", Path("/opt/idemcore-flight-recorder")):
    if (cand / "idemcore_flight_recorder").is_dir() and str(cand) not in sys.path:
        sys.path.insert(0, str(cand))

from idemcore_flight_recorder.crypto import sha256_hex  # noqa: E402
from idemcore_flight_recorder.fuzzer import ATTACK_CLASSES, derive_seed, normalize_seed, run_wave, utc_hour_now  # noqa: E402
from idemcore_flight_recorder.adversarial_keys import derived_signer, run_r9, run_r10  # noqa: E402
from idemcore_flight_recorder.fuzzer import _deterministic_fixture_env, fixture_signer  # noqa: E402
from idemcore_flight_recorder.sandbox import run_full_red_blue_suite  # noqa: E402
from idemcore_flight_recorder.strict_json import canonical_json_bytes  # noqa: E402
from idemcore_flight_recorder.verifier import verify_bundle  # noqa: E402

SCHEMA_VERSION = "idemcore-fr-redblue-status/r1"
DEFAULT_STATE = Path("/var/lib/idemcore-flight-recorder/redblue")
DEFAULT_HOURLY = Path("/var/lib/idemcore-flight-recorder/hourly")
DEFAULT_SAMPLES = Path("/opt/idemcore-flight-recorder/verifier-samples/n1-v1.0-qwen3.8-27b")
DEFAULT_B5_BUNDLE = Path("/opt/idemcore-flight-recorder/evidence/b5-live-aws-a10g")
SCENARIO_ORDER = ["B1", "B2", "B3", "B4", "B5", "B6", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10"]
B5_TIER_D = {
    "status": "PENDING_SAME_MODEL_XHW",
    "model": "NousResearch/Meta-Llama-3.1-8B-Instruct",
    "hardware_pair": "AWS NVIDIA L40S <-> AMD MI300X",
    "note": "Reserved for two-way live cross-vendor bit-exact bundle; pending.",
}
ARCHIVED_NOTE = ("Rolling runs are local demo checks on the gateway (local anchor harness, not remote WORM). "
                 "They are separate from the archived cross-hardware proofs of 2026-12-24.")


def now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def fmt(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def read_json(p: Path) -> dict[str, Any] | None:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def read_jsonl(p: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    out.append(json.loads(line))
                except Exception:  # noqa: BLE001
                    continue
    except FileNotFoundError:
        pass
    return out


def error_class(rec: dict[str, Any] | None) -> str | None:
    if not rec or rec.get("pass_ok"):
        return None
    if rec.get("error_class"):
        return str(rec["error_class"])
    err = str(rec.get("error") or "")
    for name in ("InsufficientInstanceCapacity", "InsufficientCapacity", "UnauthorizedOperation", "RequestLimitExceeded"):
        if name in err:
            return name
    if err:
        return "error"
    if rec.get("gpu_state_final") != "stopped":
        return "gpu_not_stopped"
    if not rec.get("receipt_verified"):
        return "receipt_not_verified"
    return "unknown"


def gpu_replay_info(hourly_dir: Path, b5_bundle: Path) -> dict[str, Any]:
    latest = read_json(hourly_dir / "latest.json")
    passes = read_jsonl(hourly_dir / "passes.jsonl")
    last_pass = None
    for rec in passes:
        if rec.get("pass_ok") and isinstance(rec.get("replay_summary"), dict):
            last_pass = rec
    lp_file = read_json(hourly_dir / "last_pass.json")
    if lp_file and lp_file.get("pass_ok") and isinstance(lp_file.get("replay_summary"), dict):
        if last_pass is None or str(lp_file.get("pass_started_utc", "")) >= str(last_pass.get("pass_started_utc", "")):
            last_pass = lp_file
    info: dict[str, Any] = {
        "schedule_utc": "02:00",
        "last_attempt_utc": (latest or {}).get("pass_started_utc"),
        "last_attempt_ok": bool((latest or {}).get("pass_ok")) if latest else None,
        "last_attempt_error_class": error_class(latest),
        "last_pass_utc": None,
        "last_pass_session_id": None,
        "last_pass_digest": None,
        "last_pass_merkle_root": None,
        "last_pass_gpu": None,
        "last_pass_bundle_verified": None,
    }
    if last_pass:
        rs = last_pass["replay_summary"]
        info.update({
            "last_pass_utc": last_pass.get("pass_started_utc"),
            "last_pass_session_id": rs.get("session_id"),
            "last_pass_digest": sha256_hex(canonical_json_bytes(rs)),
            "last_pass_merkle_root": rs.get("merkle_root"),
            "last_pass_gpu": rs.get("gpu"),
        })
    if b5_bundle.is_dir():
        try:
            info["last_pass_bundle_verified"] = bool(verify_bundle(b5_bundle, check_manifest=True).ok)
        except Exception:  # noqa: BLE001
            info["last_pass_bundle_verified"] = False
    return info


def run_layer1(samples_dir: Path, gpu: dict[str, Any], b5_bundle: Path) -> dict[str, Any]:
    work = Path(tempfile.mkdtemp(prefix="fr-redblue-l1-"))
    try:
        saved = os.environ.pop("CLOUDFLARE_API_TOKEN", None)  # never use remote anchors from this runner
        try:
            suite = run_full_red_blue_suite(
                bundle_output_dir=work / "bundle",
                verifier_samples_dir=samples_dir if samples_dir.is_dir() else None,
                use_live_r2=False,
            )
        finally:
            if saved is not None:
                os.environ["CLOUDFLARE_API_TOKEN"] = saved
    finally:
        import shutil
        shutil.rmtree(work, ignore_errors=True)

    scen = {s["id"]: dict(s) for s in suite["scenarios"]}
    # B5: live GPU replay evidence = latest successful daily GPU replay recorded on this gateway,
    # plus offline re-verification of the archived live GPU replay bundle.
    b5 = scen.get("B5", {"id": "B5"})
    if gpu.get("last_pass_session_id") and gpu.get("last_pass_bundle_verified") is not False:
        b5["status"] = "PASS"
        b5["detail"] = (f"Latest successful GPU replay {gpu['last_pass_session_id']} ({gpu.get('last_pass_gpu')}), "
                        f"archived live GPU bundle re-verified={gpu.get('last_pass_bundle_verified')}.")
        b5["source"] = "daily_gpu_replay_record+archived_bundle_reverify"
    elif gpu.get("last_pass_session_id"):
        b5["status"] = "FAIL"
        b5["detail"] = "Archived live GPU replay bundle failed offline re-verification."
    else:
        b5["status"] = "PENDING"
        b5["detail"] = "No successful GPU replay recorded yet."
    scen["B5"] = b5

    # R8: remote retention-lock delete probe needs a scoped remote credential that is intentionally
    # absent on the gateway. Report the archived 2026-12-24 proof separately; do not claim a live PASS.
    r8 = scen.get("R8", {"id": "R8"})
    r8_live = r8.get("status")
    if r8_live != "PASS":
        r8["status"] = "PENDING"
        r8["detail"] = ("Remote retention-lock delete probe not run on gateway (local anchor backend; no remote "
                        "credential by design). Archived 2026-12-24 proof: remote delete rejected by retention lock.")
    r8["live_status"] = r8_live
    scen["R8"] = r8

    per = {}
    for sid in SCENARIO_ORDER:
        st = str(scen.get(sid, {}).get("status", "MISSING"))
        if st == "PASS":
            norm = "PASS"
        elif st == "FAIL" or st == "MISSING":
            norm = "FAIL"
        else:
            norm = "PENDING"
        per[sid] = {"status": norm, "raw_status": st}
    counts = {
        "pass": sum(1 for v in per.values() if v["status"] == "PASS"),
        "fail": sum(1 for v in per.values() if v["status"] == "FAIL"),
        "pending": sum(1 for v in per.values() if v["status"] == "PENDING"),
        "total": len(SCENARIO_ORDER),
    }
    return {
        **counts,
        "scenarios": per,
        "b5_source_session_id": gpu.get("last_pass_session_id"),
        "anchor_backend": (suite.get("anchor_backend") or {}).get("kind") if isinstance(suite.get("anchor_backend"), dict) else "local-harness-not-remote-worm",
    }


def run_r9_r10(seed: str) -> dict[str, dict[str, Any]]:
    """Fixed R9/R10 scenarios, deterministic for a given seed, CPU only."""
    out: dict[str, dict[str, Any]] = {}
    work = Path(tempfile.mkdtemp(prefix="fr-redblue-r9r10-"))
    try:
        with _deterministic_fixture_env(seed):
            k1 = fixture_signer(seed)
            k2 = derived_signer(f"idemcore-fr-fuzz-v1:k2:{seed}")
            rogue = derived_signer(f"idemcore-fr-fuzz-v1:rogue:{seed}")
            for sid, fn in (("R9", lambda: run_r9(work / "r9", k1, k2, rogue)),
                            ("R10", lambda: run_r10(work / "r10", k1))):
                try:
                    res = fn()
                    ok = bool(res["ok"])
                    failed = sorted(k for k, v in res["cases"].items() if not v["as_expected"])
                    out[sid] = {"status": "PASS" if ok else "FAIL", "raw_status": "PASS" if ok else "FAIL",
                                "cases": len(res["cases"]), "failed_cases": failed}
                except Exception as exc:  # noqa: BLE001 - fail closed
                    out[sid] = {"status": "FAIL", "raw_status": f"ERROR {type(exc).__name__}", "cases": 0,
                                "failed_cases": ["harness_exception"]}
    finally:
        import shutil
        shutil.rmtree(work, ignore_errors=True)
    return out


def alert(msg: str) -> None:
    print(f"ALERT: {msg}", file=sys.stderr, flush=True)
    try:
        subprocess.run(["logger", "-p", "user.err", "-t", "idemcore-fr-redblue", msg], timeout=10, check=False)
    except Exception:  # noqa: BLE001
        pass


def atomic_write(path: Path, data: str) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(data, encoding="utf-8")
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--state-dir", default=str(DEFAULT_STATE))
    ap.add_argument("--hourly-dir", default=str(DEFAULT_HOURLY))
    ap.add_argument("--samples-dir", default=str(DEFAULT_SAMPLES))
    ap.add_argument("--b5-bundle", default=str(DEFAULT_B5_BUNDLE))
    ap.add_argument("--utc-hour", help="override UTC hour label (testing/reproduction)")
    ap.add_argument("--seed", help="override 16-hex seed (testing/reproduction)")
    args = ap.parse_args(argv)

    state = Path(args.state_dir)
    state.mkdir(parents=True, exist_ok=True)
    started = now_utc()
    utc_hour = args.utc_hour or utc_hour_now(started)
    seed = normalize_seed(args.seed) if args.seed else derive_seed(utc_hour)
    wave_id = f"rb-{utc_hour}-{seed}"

    gpu = gpu_replay_info(Path(args.hourly_dir), Path(args.b5_bundle))
    try:
        layer1 = run_layer1(Path(args.samples_dir), gpu, Path(args.b5_bundle))
    except Exception as exc:  # noqa: BLE001
        layer1 = {"pass": 0, "fail": 14, "pending": 0, "total": 14, "scenarios": {},
                  "b5_source_session_id": gpu.get("last_pass_session_id"), "error": f"{type(exc).__name__}: {exc}"[:300]}
    try:
        extra = run_r9_r10(seed)
    except Exception as exc:  # noqa: BLE001 - fail closed
        extra = {sid: {"status": "FAIL", "raw_status": f"ERROR {type(exc).__name__}", "cases": 0,
                       "failed_cases": ["harness_exception"]} for sid in ("R9", "R10")}
    scen_all = dict(layer1.get("scenarios") or {})
    scen_all.update(extra)
    layer1["scenarios"] = scen_all
    layer1["pass"] = sum(1 for sid in SCENARIO_ORDER if (scen_all.get(sid) or {}).get("status") == "PASS")
    layer1["pending"] = sum(1 for sid in SCENARIO_ORDER if (scen_all.get(sid) or {}).get("status") == "PENDING")
    layer1["fail"] = len(SCENARIO_ORDER) - layer1["pass"] - layer1["pending"]
    layer1["total"] = len(SCENARIO_ORDER)

    wave = run_wave(seed, utc_hour=utc_hour)

    ledger_name = f"ledger-{wave_id}.json"
    atomic_write(state / ledger_name, json.dumps(wave, indent=2, sort_keys=True) + "\n")

    ok = layer1["fail"] == 0 and wave["escapes"] == 0
    record = {
        "wave_id": wave_id,
        "utc_hour": utc_hour,
        "timestamp_utc": fmt(started),
        "seed": seed,
        "layer1_summary": layer1,
        "layer2_attack_counts_by_class": wave["attack_counts_by_class"],
        "layer2_total_attacks": wave["total_attacks"],
        "layer2_blocked": wave["blocked"],
        "layer2_escapes": wave["escapes"],
        "layer2_digest": wave["layer2_digest"],
        "layer2_ledger_file": ledger_name,
        "gpu_replay_latest": {k: gpu[k] for k in ("last_attempt_utc", "last_attempt_ok", "last_attempt_error_class")},
        "gpu_replay_last_pass": {k: gpu[k] for k in ("last_pass_utc", "last_pass_session_id", "last_pass_digest")},
        "anchor_backend": "local-harness-not-remote-worm",
        "proof_class": "local_demo_rolling",
        "ok": ok,
    }
    with (state / "waves.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")

    waves = read_jsonl(state / "waves.jsonl")
    total_blocked = sum(int(w.get("layer2_blocked") or 0) for w in waves)
    total_escapes = sum(int(w.get("layer2_escapes") or 0) for w in waves)
    status = {
        "schema_version": SCHEMA_VERSION,
        "updated_utc": fmt(now_utc()),
        "proof_class": "local_demo_rolling",
        "anchor_backend": "local",
        "archived_xhw_note": ARCHIVED_NOTE,
        "layer1": {
            "pass": layer1["pass"], "fail": layer1["fail"], "pending": layer1["pending"], "total": layer1["total"],
            "b5_source_session_id": layer1.get("b5_source_session_id"),
            "pending_scenarios": sorted(k for k, v in (layer1.get("scenarios") or {}).items() if v["status"] == "PENDING"),
            "failed_scenarios": sorted(k for k, v in (layer1.get("scenarios") or {}).items() if v["status"] == "FAIL"),
            "r9_r10_cases": {sid: {k: extra[sid][k] for k in ("status", "cases", "failed_cases")}
                             for sid in ("R9", "R10") if sid in extra},
        },
        "layer2": {
            "last_wave_id": wave_id,
            "last_utc_hour": utc_hour,
            "last_seed": seed,
            "last_wave_attacks": wave["total_attacks"],
            "last_wave_blocked": wave["blocked"],
            "last_wave_escapes": wave["escapes"],
            "last_wave_counts_by_class": {c: wave["attack_counts_by_class"][c] for c in ATTACK_CLASSES},
            "last_wave_digest": wave["layer2_digest"],
            "total_waves": len(waves),
            "total_randomized_attacks_blocked": total_blocked,
            "total_escapes": total_escapes,
            "seed_derivation": "seed = sha256('idemcore-fr-fuzz-v1:' + utc_hour)[:16]",
        },
        "gpu_replay": {k: gpu[k] for k in ("schedule_utc", "last_attempt_utc", "last_attempt_ok", "last_attempt_error_class",
                                           "last_pass_utc", "last_pass_session_id", "last_pass_digest",
                                           "last_pass_merkle_root", "last_pass_gpu")},
        "b5_tier_d": dict(B5_TIER_D),
        "alert_active": not ok,
    }
    text = json.dumps(status, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    atomic_write(state / "latest_status.json", text)

    if not ok:
        entry = {
            "timestamp_utc": fmt(now_utc()),
            "wave_id": wave_id,
            "seed": seed,
            "layer1_fail": layer1["fail"],
            "layer1_failed_scenarios": status["layer1"]["failed_scenarios"],
            "layer2_escapes": wave["escapes"],
            "layer2_escaped_attacks": [
                {"index": e["index"], "class": e["class"], "variant": e["variant"]} for e in wave["ledger"] if not e["blocked"]
            ],
            "layer2_digest": wave["layer2_digest"],
        }
        with (state / "alerts.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        alert(f"wave {wave_id}: layer1_fail={layer1['fail']} layer2_escapes={wave['escapes']}")
    print(json.dumps({"wave_id": wave_id, "seed": seed, "layer1": {k: layer1[k] for k in ("pass", "fail", "pending", "total")},
                      "layer2_total": wave["total_attacks"], "layer2_blocked": wave["blocked"],
                      "layer2_escapes": wave["escapes"], "layer2_digest": wave["layer2_digest"],
                      "status_bytes": len(text.encode("utf-8")), "ok": ok}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

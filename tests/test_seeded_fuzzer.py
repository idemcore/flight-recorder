# SPDX-License-Identifier: Apache-2.0
"""Tests for the deterministic seeded adversarial fuzzer (Layer 2) and verifier fail-closed fixes."""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

from idemcore_flight_recorder.crypto import SignerKey
from idemcore_flight_recorder.fuzzer import (
    ATTACK_CLASSES,
    Session,
    derive_seed,
    plan_wave,
    run_wave,
    utc_hour_now,
)
from idemcore_flight_recorder.verifier import verify_bundle


def test_seed_derivation_matches_spec():
    h = "2026-12-24T22Z"
    assert derive_seed(h) == hashlib.sha256(f"idemcore-fr-fuzz-v1:{h}".encode()).hexdigest()[:16]
    assert utc_hour_now().endswith("Z") and len(utc_hour_now()) == 14


def test_wave_plan_bounds_and_class_coverage():
    for i in range(200):
        seed = hashlib.sha256(str(i).encode()).hexdigest()[:16]
        total, classes = plan_wave(seed)
        assert 32 <= total <= 50
        assert len(classes) == total
        for c in ATTACK_CLASSES:
            assert classes.count(c) >= 4


def test_wave_is_deterministic_and_zero_escape():
    seed = derive_seed("2026-12-24T22Z")
    a = run_wave(seed, utc_hour="2026-12-24T22Z")
    b = run_wave(seed, utc_hour="2026-12-24T22Z")
    assert a["layer2_digest"] == b["layer2_digest"]
    assert a["ledger"] == b["ledger"]
    assert a["escapes"] == 0
    assert a["blocked"] == a["total_attacks"]
    assert all(v >= 4 for v in a["attack_counts_by_class"].values())


def test_several_hourly_seeds_zero_escape():
    for h in ("2026-12-25T00Z", "2026-12-25T01Z", "2026-12-25T02Z", "2026-12-25T03Z"):
        r = run_wave(derive_seed(h), utc_hour=h)
        assert r["escapes"] == 0, [e for e in r["ledger"] if not e["blocked"]]


def _bundle(tmp_path: Path) -> Path:
    s = Session(tmp_path, "t", SignerKey.generate(), 6)
    return s.bundle


def test_verifier_fails_closed_on_unsafe_integer_instead_of_raising(tmp_path):
    b = _bundle(tmp_path)
    for rel in ("receipts/receipt-0001.json",):
        p = b / rel
        obj = json.loads(p.read_text())
        p.write_text(p.read_text().replace(f'"timestamp_unix":{obj["timestamp_unix"]}', f'"timestamp_unix":{2**53 + 5}'))
        rep = verify_bundle(b)
        assert rep.ok is False
    b2 = _bundle(tmp_path / "a2")
    af = sorted((b2 / "anchors").glob("*.json"))[0]
    obj = json.loads(af.read_text())
    af.write_text(af.read_text().replace(f'"created_at_unix":{obj["created_at_unix"]}', f'"created_at_unix":{2**53 + 5}'))
    assert verify_bundle(b2).ok is False
    b3 = _bundle(tmp_path / "a3")
    cp = b3 / "audit_chain.jsonl"
    lines = cp.read_text().splitlines()
    obj = json.loads(lines[0])
    lines[0] = lines[0].replace(f'"total_requests":{obj["total_requests"]}', f'"total_requests":{2**53 + 5}')
    cp.write_text("\n".join(lines) + "\n")
    assert verify_bundle(b3).ok is False


def test_verifier_fails_closed_on_invalid_utf8(tmp_path):
    b = _bundle(tmp_path)
    p = b / "receipts" / "receipt-0002.json"
    raw = bytearray(p.read_bytes())
    raw[10] = 0xFF
    p.write_bytes(bytes(raw))
    rep = verify_bundle(b)
    assert rep.ok is False
    assert "E_INVALID_JSON" in rep.check_codes
    shutil.rmtree(b)

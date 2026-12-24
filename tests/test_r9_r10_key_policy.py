# SPDX-License-Identifier: Apache-2.0
"""R9 (compromised signing key & revocation) and R10 (gateway split-view) fail-closed tests."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from idemcore_flight_recorder.adversarial_keys import (
    anchor_objects,
    copy_bundle,
    derived_signer,
    rebuild_chain_and_anchors,
    resign_receipt,
    rewrite_manifest,
    run_r9,
    run_r10,
)
from idemcore_flight_recorder.fuzzer import Session
from idemcore_flight_recorder.key_policy import find_equivocation, load_key_registry
from idemcore_flight_recorder.verifier import verify_bundle

K1 = derived_signer("test-k1")
K2 = derived_signer("test-k2")
ROGUE = derived_signer("test-rogue")
REPO = Path(__file__).resolve().parents[1]


def test_r9_all_cases(tmp_path):
    res = run_r9(tmp_path / "r9", K1, K2, ROGUE)
    bad = {k: v for k, v in res["cases"].items() if not v["as_expected"]}
    assert res["ok"], bad
    c = res["cases"]
    assert c["valid_k1_anchored_before_revocation"]["ok"] is True
    assert c["compat_no_registry"]["ok"] is True
    assert "E_KEY_REVOKED" in c["attack_k1_after_revocation"]["codes"]
    assert "E_KEY_REVOKED_BACKDATED" in c["attack_k1_backdated_receipt"]["codes"]
    assert "E_KEY_NOT_REGISTERED" in c["attack_rogue_unregistered_key"]["codes"]
    assert not any(v["uncaught_exception"] for v in c.values())


def test_r10_all_cases(tmp_path):
    res = run_r10(tmp_path / "r10", K1)
    bad = {k: v for k, v in res["cases"].items() if not v["as_expected"]}
    assert res["ok"], bad
    assert "E_SPLIT_VIEW_EQUIVOCATION" in res["cases"]["attack_split_view_against_immutable_anchor"]["codes"]


def test_r10_each_seq_detected(tmp_path):
    for seq in (1, 2, 3, 4):
        res = run_r10(tmp_path / f"r10-{seq}", K1, variant="attack_split_view_against_immutable_anchor", params={"seq": seq})
        assert res["ok"], (seq, res)
        assert res["target_seq"] == seq


def test_registry_loader_fails_closed(tmp_path):
    for i, text in enumerate(["not json", "[]", '{"schema_version":"x","keys":[]}', b"\xff\xfe".decode("latin-1")]):
        p = tmp_path / f"reg{i}.json"
        p.write_bytes(text.encode("latin-1"))
        reg, errs = load_key_registry(p)
        assert reg is None and errs
    reg, errs = load_key_registry(tmp_path / "missing.json")
    assert reg is None and errs


def test_archived_bundles_unaffected_without_registry():
    bundles = [REPO / "evidence" / "b5-live-aws-a10g"] + sorted(
        p.parent for p in (REPO / "evidence" / "xhw-symmetric").glob("*/verify.sh"))
    assert len(bundles) >= 4
    for b in bundles:
        assert verify_bundle(b, check_manifest=True).ok, b


def test_explicit_registry_with_active_key_passes_archived_bundle(tmp_path):
    b = REPO / "evidence" / "b5-live-aws-a10g"
    pk = json.loads((b / "public_key.json").read_text())
    reg = tmp_path / "reg.json"
    reg.write_text(json.dumps({"schema_version": "idemcore-fr-key-registry/r1", "keys": [
        {"key_id": pk["key_id"], "public_key_b64url": pk["public_key_b64url"]}]}))
    assert verify_bundle(b, key_registry=reg).ok
    anchors = anchor_objects(b)
    last = max(int(a["created_at_unix"]) for a in anchors)
    reg.write_text(json.dumps({"schema_version": "idemcore-fr-key-registry/r1", "keys": [
        {"key_id": pk["key_id"], "public_key_b64url": pk["public_key_b64url"], "revoked_after_anchor": last}]}))
    rep = verify_bundle(b, key_registry=reg)
    assert not rep.ok and "E_KEY_REVOKED" in rep.check_codes
    reg.write_text(json.dumps({"schema_version": "idemcore-fr-key-registry/r1", "keys": [
        {"key_id": pk["key_id"], "public_key_b64url": pk["public_key_b64url"], "revoked_after_anchor": last + 1}]}))
    assert verify_bundle(b, key_registry=reg).ok


def test_find_equivocation():
    a = {"session_id": "s", "seq": 1, "response_digest": "aa"}
    b = {"session_id": "s", "seq": 1, "response_digest": "bb"}
    assert find_equivocation([a, dict(a)]) == []
    assert find_equivocation([a, b]) == [{"session_id": "s", "seq": 1, "distinct_response_digests": 2}]


def test_systemd_unit_has_no_af_unix_restriction():
    unit = (REPO / "scripts" / "systemd" / "idemcore-fr-redblue-fuzz.service").read_text()
    assert "RestrictAddressFamilies" not in unit

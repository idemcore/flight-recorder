# SPDX-License-Identifier: Apache-2.0
"""Fixed Layer 1 scenarios R9 (compromised signing key & revocation) and R10 (gateway split-view).

CPU only and deterministic when run inside the fuzzer's seed-derived fixture environment.
A Red scenario is PASS when every attack variant is rejected fail-closed and every legitimate
case still verifies.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from .anchor import LocalImmutableHarnessWriter
from .bundle import export_auditor_bundle
from .crypto import SignerKey, sha256_canonical, sha256_hex
from .gateway import GENESIS_HASH, RECEIPT_DOMAIN, FlightRecorderGateway, UpstreamResult
from .key_policy import REGISTRY_VERSION, find_equivocation
from .merkle import AUDIT_ROOT_DOMAIN, hash_leaf
from .strict_json import canonical_json_bytes, loads_strict_json
from .verifier import verify_bundle, verify_receipt_raw

MODEL = "qwen3.8-27b-idna"


def _upstream(payload: dict[str, Any]) -> UpstreamResult:
    text = json.dumps(payload.get("messages") or [], sort_keys=True)
    tag = sha256_hex(text.encode())[:12]
    return UpstreamResult(status="ok", http_status=200, body={
        "id": "chatcmpl-r9r10", "object": "chat.completion", "model": payload.get("model", MODEL),
        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "echo:" + tag}}],
    })


def _trace(gw: FlightRecorderGateway) -> list[dict[str, Any]]:
    return [{"seq": r["seq"], "outcome": r["outcome"], "request_digest": r["request_digest"],
             "response_digest": r["response_digest"], "receipt_sha256": gw.audit_events[i]["receipt_sha256"]}
            for i, r in enumerate(gw.receipts)]


def build_session(root: Path, label: str, signer: SignerKey, calls: int = 4, session_id: str | None = None,
                 anchor_dir: Path | None = None) -> dict[str, Any]:
    anchor_dir = anchor_dir or (root / f"anchors-{label}")
    writer = LocalImmutableHarnessWriter(anchor_dir)
    gw = FlightRecorderGateway(session_id=session_id or f"fr-adv-{label}", signer=signer, anchor_writer=writer,
                               upstream=_upstream, checkpoint_every=2, fail_closed_on_anchor=True,
                               published_model=MODEL)
    for i in range(calls):
        st, _, _ = gw.handle_chat_completion({"model": MODEL, "messages": [{"role": "user", "content": f"{label}-{i}"}]})
        if st != 200:
            raise RuntimeError(f"fixture call failed HTTP {st}")
    gw.close_session()
    bundle = root / f"bundle-{label}"
    export_auditor_bundle(gateway=gw, local_trace=_trace(gw), output_dir=bundle)
    return {"bundle": bundle, "anchor_dir": anchor_dir, "session_id": gw.session_id, "gateway": gw}


def copy_bundle(src: Path, dst: Path) -> Path:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    return dst


def rewrite_manifest(bundle: Path) -> None:
    lines = []
    for p in sorted(bundle.rglob("*")):
        if p.is_file() and p.name != "MANIFEST.sha256":
            lines.append(f"{sha256_hex(p.read_bytes())}  {p.relative_to(bundle).as_posix()}")
    (bundle / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _load(p: Path) -> Any:
    return loads_strict_json(p.read_text(encoding="utf-8"), root_label=p.name)


def _dump(p: Path, obj: Any) -> None:
    p.write_bytes(canonical_json_bytes(obj) + b"\n")


def anchor_objects(bundle: Path) -> list[dict[str, Any]]:
    return [_load(p) for p in sorted((bundle / "anchors").glob("*.json"))]


def receipt_objects(bundle: Path) -> list[dict[str, Any]]:
    return [_load(p) for p in sorted((bundle / "receipts").glob("*.json"))]


def rebuild_chain_and_anchors(bundle: Path, signer: SignerKey, *, anchor_time_shift: int = 0) -> None:
    """Re-bind audit events to the (possibly modified) receipts and re-sign the anchor chain."""
    receipts = {int(r["seq"]): r for r in receipt_objects(bundle)}
    chain_path = bundle / "audit_chain.jsonl"
    events = [loads_strict_json(ln, root_label="audit_chain") for ln in chain_path.read_text().splitlines() if ln.strip()]
    prev = GENESIS_HASH
    leaves: list[str] = []
    out_events = []
    for ev in events:
        r = receipts[int(ev["seq"])]
        ev = dict(ev)
        ev["receipt_sha256"] = sha256_canonical(r)
        ev["request_digest"] = r["request_digest"]
        ev["response_digest"] = r["response_digest"]
        ev["prev_hash"] = prev
        ev["event_hash"] = sha256_canonical({k: v for k, v in ev.items() if k != "event_hash"})
        prev = ev["event_hash"]
        leaves.append(hash_leaf(canonical_json_bytes(ev)))
        out_events.append(ev)
    chain_path.write_text("".join(canonical_json_bytes(e).decode() + "\n" for e in out_events), encoding="utf-8")

    from .merkle import compute_merkle_root
    prev_anchor = GENESIS_HASH
    for ap in sorted((bundle / "anchors").glob("*.json")):
        a = dict(_load(ap))
        end = int(a["seq_end"])
        a["merkle_root"] = compute_merkle_root(leaves[:end])
        a["last_event_hash"] = out_events[end - 1]["event_hash"] if end > 0 else a.get("last_event_hash")
        a["prev_anchor_hash"] = prev_anchor
        a["created_at_unix"] = int(a["created_at_unix"]) + anchor_time_shift
        a["key_id"] = signer.key_id
        body = {k: v for k, v in a.items() if k != "signature"}
        a["signature"] = signer.sign_domain(AUDIT_ROOT_DOMAIN, body)
        _dump(ap, a)
        prev_anchor = sha256_hex(canonical_json_bytes(a))

    trace_path = bundle / "local_trace.jsonl"
    if trace_path.exists():
        rows = []
        for ln in trace_path.read_text().splitlines():
            if not ln.strip():
                continue
            rec = loads_strict_json(ln, root_label="local_trace")
            r = receipts.get(int(rec["seq"]))
            if r is not None:
                rec = dict(rec)
                rec["receipt_sha256"] = sha256_canonical(r)
                rec["request_digest"] = r["request_digest"]
                rec["response_digest"] = r["response_digest"]
            rows.append(rec)
        trace_path.write_text("".join(canonical_json_bytes(x).decode() + "\n" for x in rows), encoding="utf-8")


def resign_receipt(bundle: Path, path: Path, signer: SignerKey, **changes: Any) -> dict[str, Any]:
    r = dict(_load(path))
    r.update(changes)
    r["key_id"] = signer.key_id
    body = {k: v for k, v in r.items() if k != "signature"}
    r["signature"] = signer.sign_domain(RECEIPT_DOMAIN, body)
    _dump(path, r)
    return r


def set_public_key(bundle: Path, signer: SignerKey) -> None:
    _dump(bundle / "public_key.json", signer.public_key_record())


def make_registry(keys: list[tuple[SignerKey, int | None]]) -> dict[str, Any]:
    return {"schema_version": REGISTRY_VERSION,
            "keys": [{"key_id": k.key_id, "public_key_b64url": k.public_key_record()["public_key_b64url"],
                       "revoked_after_anchor": e} for k, e in keys]}


def _safe_verify(bundle: Path, **kw: Any) -> tuple[bool, list[str], bool]:
    """Returns (ok, codes, raised)."""
    try:
        rep = verify_bundle(bundle, check_manifest=True, **kw)
        return bool(rep.ok), sorted(set(rep.check_codes)), False
    except Exception as exc:  # noqa: BLE001
        return False, [f"E_UNCAUGHT_{type(exc).__name__}"], True


def run_r9(root: Path, signer_k1: SignerKey, signer_k2: SignerKey, signer_rogue: SignerKey,
          variant: str = "all", params: dict[str, Any] | None = None) -> dict[str, Any]:
    """R9 compromised signing key & revocation. variant='all' runs every fixed case."""
    params = params or {}
    root.mkdir(parents=True, exist_ok=True)
    pre = build_session(root, "r9-pre", signer_k1, calls=4)
    pre_anchors = anchor_objects(pre["bundle"])
    pre_last = max(int(a["created_at_unix"]) for a in pre_anchors)
    epoch = pre_last + 100 + int(params.get("epoch_gap", 0))
    registry = make_registry([(signer_k1, epoch), (signer_k2, None)])
    reg_path = root / "key_registry.json"
    reg_path.write_bytes(canonical_json_bytes(registry) + b"\n")

    cases: dict[str, dict[str, Any]] = {}

    def record(name: str, expect_ok: bool, bundle: Path, **kw: Any) -> None:
        ok, codes, raised = _safe_verify(bundle, **kw)
        cases[name] = {"expect": "PASS" if expect_ok else "FAIL", "ok": ok, "codes": codes,
                       "uncaught_exception": raised, "as_expected": (ok == expect_ok) and not raised}

    # Legitimate: K1 signed and anchored strictly before E.
    record("valid_k1_anchored_before_revocation", True, pre["bundle"], key_registry=reg_path)
    # Backward compatibility: no registry -> unchanged behaviour.
    record("compat_no_registry", True, pre["bundle"])

    post = build_session(root, "r9-post", signer_k1, calls=4)
    shift = epoch + 50 - min(int(a["created_at_unix"]) for a in anchor_objects(post["bundle"]))
    # Attack 1: old key K1 signs a new session anchored after E.
    a1 = copy_bundle(post["bundle"], root / "atk-after")
    for rp in sorted((a1 / "receipts").glob("*.json")):
        resign_receipt(a1, rp, signer_k1, timestamp_unix=epoch + 10 + int(params.get("after_gap", 0)))
    rebuild_chain_and_anchors(a1, signer_k1, anchor_time_shift=shift)
    rewrite_manifest(a1)
    record("attack_k1_after_revocation", False, a1, key_registry=reg_path)

    # Attack 2: backdated receipts (timestamp_unix < E) on a session anchored after E.
    a2 = copy_bundle(a1, root / "atk-backdated")
    for rp in sorted((a2 / "receipts").glob("*.json")):
        resign_receipt(a2, rp, signer_k1, timestamp_unix=epoch - 1000 - int(params.get("backdate", 0)))
    rebuild_chain_and_anchors(a2, signer_k1)
    rewrite_manifest(a2)
    record("attack_k1_backdated_receipt", False, a2, key_registry=reg_path)

    # Attack 3: rogue unregistered key signs a full, internally consistent bundle.
    rogue = build_session(root, "r9-rogue", signer_rogue, calls=4)
    record("attack_rogue_unregistered_key", False, rogue["bundle"], key_registry=reg_path)

    # Attack 3b: rogue key claims K1's key_id in public_key.json (key_id collision attempt).
    a3 = copy_bundle(rogue["bundle"], root / "atk-rogue-claim")
    pk = dict(_load(a3 / "public_key.json"))
    pk["key_id"] = signer_k1.key_id
    _dump(a3 / "public_key.json", pk)
    rewrite_manifest(a3)
    record("attack_rogue_key_claiming_k1_id", False, a3, key_registry=reg_path)

    # Attack 4: registry bundled inside the bundle (not passed explicitly) is enforced too.
    a4 = copy_bundle(a1, root / "atk-bundled-registry")
    shutil.copyfile(reg_path, a4 / "key_registry.json")
    rewrite_manifest(a4)
    record("attack_k1_after_revocation_bundled_registry", False, a4)

    # Attack 5: malformed registry fails closed.
    bad = root / "bad_registry.json"
    bad.write_text('{"schema_version":"idemcore-fr-key-registry/r1","keys":[{"key_id":"x","key_id":"y"}]}', encoding="utf-8")
    record("attack_malformed_registry", False, pre["bundle"], key_registry=bad)

    # Successor key K2 (registered, active) after E still verifies.
    k2 = build_session(root, "r9-k2", signer_k2, calls=4)
    rebuild_chain_and_anchors(k2["bundle"], signer_k2, anchor_time_shift=shift)
    rewrite_manifest(k2["bundle"])
    record("valid_successor_key_after_revocation", True, k2["bundle"], key_registry=reg_path)

    selected = cases if variant == "all" else {k: v for k, v in cases.items() if k == variant}
    if not selected:
        selected = {"unknown_variant": {"as_expected": False, "codes": ["E_UNKNOWN_VARIANT"]}}
    ok = all(v["as_expected"] for v in selected.values())
    codes = sorted({c for v in selected.values() for c in v["codes"]})
    return {"ok": ok, "cases": selected, "codes": codes, "revocation_epoch": epoch}


def run_r10(root: Path, signer: SignerKey, variant: str = "all", params: dict[str, Any] | None = None) -> dict[str, Any]:
    """R10 compromised gateway equivocation / split-view."""
    params = params or {}
    root.mkdir(parents=True, exist_ok=True)
    honest = build_session(root, "r10-honest", signer, calls=4)
    imm = honest["anchor_dir"]
    cases: dict[str, dict[str, Any]] = {}

    ok, codes, raised = _safe_verify(honest["bundle"], immutable_anchor_dir=imm)
    cases["valid_anchored_view"] = {"expect": "PASS", "ok": ok, "codes": codes, "uncaught_exception": raised,
                                   "as_expected": ok and not raised}
    ok, codes, raised = _safe_verify(honest["bundle"])
    cases["compat_no_anchor_reference"] = {"expect": "PASS", "ok": ok, "codes": codes, "uncaught_exception": raised,
                                          "as_expected": ok and not raised}

    seqs = sorted(int(r["seq"]) for r in receipt_objects(honest["bundle"]))
    target = int(params.get("seq", seqs[len(seqs) // 2]))
    if target not in seqs:
        target = seqs[0]

    split = copy_bundle(honest["bundle"], root / "atk-split")
    rp = split / "receipts" / f"receipt-{target:04d}.json"
    orig = _load(rp)
    new_digest = sha256_hex(f"split-view:{orig['response_digest']}:{params.get('salt', '')}".encode())
    resign_receipt(split, rp, signer, response_digest=new_digest)
    rebuild_chain_and_anchors(split, signer)
    rewrite_manifest(split)

    # Both views verify on their own under the valid signing key.
    a_ok, _, _ = _safe_verify(honest["bundle"])
    b_ok, _, _ = _safe_verify(split)
    pub = _load(honest["bundle"] / "public_key.json")
    sig_a = verify_receipt_raw((honest["bundle"] / "receipts" / f"receipt-{target:04d}.json").read_text(),
                               public_key_b64url=pub["public_key_b64url"], expected_key_id=pub["key_id"])[0]
    sig_b = verify_receipt_raw(rp.read_text(), public_key_b64url=pub["public_key_b64url"], expected_key_id=pub["key_id"])[0]
    forks = find_equivocation(receipt_objects(honest["bundle"]) + receipt_objects(split))
    cases["both_views_individually_valid"] = {
        "expect": "PASS", "ok": bool(a_ok and b_ok and sig_a and sig_b), "codes": [],
        "uncaught_exception": False,
        "as_expected": bool(a_ok and b_ok and sig_a and sig_b and forks and forks[0]["seq"] == target),
        "equivocating_pairs": forks,
    }

    ok, codes, raised = _safe_verify(split, immutable_anchor_dir=imm)
    cases["attack_split_view_against_immutable_anchor"] = {
        "expect": "FAIL", "ok": ok, "codes": codes, "uncaught_exception": raised,
        "as_expected": (not ok) and (not raised) and "E_SPLIT_VIEW_EQUIVOCATION" in codes,
    }

    # Split view that also rewrites anchor timestamps to look older is still a different signed root.
    split2 = copy_bundle(split, root / "atk-split-shifted")
    rebuild_chain_and_anchors(split2, signer, anchor_time_shift=-500)
    rewrite_manifest(split2)
    ok, codes, raised = _safe_verify(split2, immutable_anchor_dir=imm)
    cases["attack_split_view_with_rewritten_anchor_time"] = {
        "expect": "FAIL", "ok": ok, "codes": codes, "uncaught_exception": raised,
        "as_expected": (not ok) and (not raised) and "E_SPLIT_VIEW_EQUIVOCATION" in codes,
    }

    # Missing immutable reference directory fails closed when the check is requested.
    ok, codes, raised = _safe_verify(honest["bundle"], immutable_anchor_dir=root / "does-not-exist")
    cases["attack_missing_anchor_reference"] = {
        "expect": "FAIL", "ok": ok, "codes": codes, "uncaught_exception": raised,
        "as_expected": (not ok) and (not raised),
    }

    selected = cases if variant == "all" else {k: v for k, v in cases.items() if k == variant}
    if not selected:
        selected = {"unknown_variant": {"as_expected": False, "codes": ["E_UNKNOWN_VARIANT"]}}
    ok_all = all(v["as_expected"] for v in selected.values())
    codes_all = sorted({c for v in selected.values() for c in v["codes"]})
    return {"ok": ok_all, "cases": selected, "codes": codes_all, "target_seq": target}


def derived_signer(seed_material: str) -> SignerKey:
    import hashlib
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from .crypto import key_id_from_public_bytes
    raw = hashlib.sha256(seed_material.encode()).digest()
    priv = Ed25519PrivateKey.from_private_bytes(raw)
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return SignerKey(private_key=priv, public_bytes=pub, key_id=key_id_from_public_bytes(pub))

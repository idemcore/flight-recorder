# SPDX-License-Identifier: Apache-2.0
"""Offline Flight Recorder Auditor Verifier (CLI: idemcore-fr-verify).

Aligned with idemcore-verifier (53a601f):
- Strict raw JSON parsing: rejects duplicate keys, exponent/fraction numbers (20.0, 1.5e2, 15e1),
  NaN/Infinity, and excessive nesting depth.
- Strict Ed25519 signature checks (via idemcore_verify.ed25519_strict).
- Verifies MANIFEST.sha256, receipts, hash-chained audit events, Merkle roots & inclusion proofs,
  and signed idemcore-audit-root/r1 anchors.
- Separates Evidence Availability (external committed records retrievable) from
  Evidence Integrity / Local Tamper Detection (local trace vs anchored external evidence).
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .crypto import sha256_canonical, sha256_hex, verify_domain_signature
from .gateway import GENESIS_HASH, RECEIPT_DOMAIN, RECEIPT_VERSION
from .merkle import (
    build_inclusion_proof,
    compute_merkle_root,
    hash_leaf,
    verify_inclusion_proof,
    verify_signed_audit_root,
)
from .strict_json import StrictJsonError, canonical_json_bytes, loads_strict_json


@dataclass
class VerificationReport:
    ok: bool
    bundle_dir: str
    manifest_ok: bool
    external_evidence_ok: bool
    evidence_availability: dict[str, Any]
    evidence_integrity: dict[str, Any]
    merkle_proofs_checked: int = 0
    anchors_verified: int = 0
    errors: list[str] = field(default_factory=list)
    check_codes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "bundle_dir": self.bundle_dir,
            "manifest_ok": self.manifest_ok,
            "external_evidence_ok": self.external_evidence_ok,
            "evidence_availability": self.evidence_availability,
            "evidence_integrity": self.evidence_integrity,
            "merkle_proofs_checked": self.merkle_proofs_checked,
            "anchors_verified": self.anchors_verified,
            "errors": self.errors,
            "check_codes": sorted(set(self.check_codes)),
        }


def verify_manifest(bundle_path: Path) -> tuple[bool, list[str], list[str]]:
    manifest_file = bundle_path / "MANIFEST.sha256"
    if not manifest_file.exists():
        return False, ["MANIFEST.sha256 missing"], ["E_MANIFEST_MISSING"]
    errors: list[str] = []
    codes: list[str] = []
    for line_no, raw_line in enumerate(manifest_file.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            errors.append(f"MANIFEST.sha256 line {line_no}: malformed entry")
            codes.append("E_MANIFEST_MALFORMED")
            continue
        expected_hex, rel_path = parts
        target = bundle_path / rel_path
        if not target.exists():
            errors.append(f"MANIFEST.sha256: missing file {rel_path}")
            codes.append("E_MANIFEST_FILE_MISSING")
            continue
        actual_hex = sha256_hex(target.read_bytes())
        if actual_hex != expected_hex:
            errors.append(f"MANIFEST.sha256: digest mismatch for {rel_path}")
            codes.append("E_MANIFEST_MISMATCH")
    return len(errors) == 0, errors, codes


def verify_receipt_raw(
    raw_text: str,
    *,
    public_key_b64url: str,
    expected_key_id: str,
    label: str = "receipt",
) -> tuple[bool, dict[str, Any] | None, list[str], list[str]]:
    try:
        obj = loads_strict_json(raw_text, root_label=label)
    except StrictJsonError as exc:
        return False, None, [f"{label}: {exc.message}"], [exc.code]

    if not isinstance(obj, dict):
        return False, None, [f"{label}: not a JSON object"], ["E_RECEIPT_FORMAT"]

    errors: list[str] = []
    codes: list[str] = []
    if obj.get("receipt_version") != RECEIPT_VERSION:
        errors.append(f"{label}: unexpected receipt_version {obj.get('receipt_version')!r}")
        codes.append("E_RECEIPT_VERSION")
    if obj.get("key_id") != expected_key_id:
        errors.append(f"{label}: key_id mismatch")
        codes.append("E_KEY_MISMATCH")

    sig = obj.get("signature")
    if not isinstance(sig, str) or not sig:
        errors.append(f"{label}: missing signature")
        codes.append("E_SIGNATURE_MISSING")
        return False, obj, errors, codes

    unsigned = {k: v for k, v in obj.items() if k != "signature"}
    sig_ok, sig_err = verify_domain_signature(
        domain_prefix=RECEIPT_DOMAIN,
        payload_obj=unsigned,
        signature_b64url=sig,
        public_key_b64url=public_key_b64url,
    )
    if not sig_ok:
        errors.append(f"{label}: {sig_err}")
        codes.append("E_SIGNATURE_INVALID")
    return len(errors) == 0, obj, errors, codes


def verify_bundle(bundle_dir: str | Path, *, check_manifest: bool = True) -> VerificationReport:
    bpath = Path(bundle_dir)
    errors: list[str] = []
    codes: list[str] = []

    manifest_ok = True
    if check_manifest:
        manifest_ok, m_errs, m_codes = verify_manifest(bpath)
        errors.extend(m_errs)
        codes.extend(m_codes)

    pub_file = bpath / "public_key.json"
    if not pub_file.exists():
        return VerificationReport(
            ok=False,
            bundle_dir=str(bpath),
            manifest_ok=manifest_ok,
            external_evidence_ok=False,
            evidence_availability={"status": "FAIL", "external_committed_count": 0, "external_retrievable_count": 0},
            evidence_integrity={"status": "FAIL", "tamper_detected": True},
            errors=errors + ["public_key.json missing"],
            check_codes=codes + ["E_PUBLIC_KEY_MISSING"],
        )

    try:
        pub_rec = loads_strict_json(pub_file.read_text(encoding="utf-8"), root_label="public_key")
        pub_b64 = pub_rec["public_key_b64url"]
        key_id = pub_rec["key_id"]
    except Exception as exc:
        return VerificationReport(
            ok=False,
            bundle_dir=str(bpath),
            manifest_ok=manifest_ok,
            external_evidence_ok=False,
            evidence_availability={"status": "FAIL", "external_committed_count": 0, "external_retrievable_count": 0},
            evidence_integrity={"status": "FAIL", "tamper_detected": True},
            errors=errors + [f"invalid public_key.json: {exc}"],
            check_codes=codes + ["E_PUBLIC_KEY_INVALID"],
        )

    anchors_dir = bpath / "anchors"
    anchor_files = sorted(anchors_dir.glob("*.json")) if anchors_dir.exists() else []
    parsed_anchors: list[tuple[dict[str, Any], str]] = []
    prev_anchor_sha = GENESIS_HASH
    for af in anchor_files:
        raw = af.read_text(encoding="utf-8")
        try:
            aobj = loads_strict_json(raw, root_label=af.name)
        except StrictJsonError as exc:
            errors.append(f"anchor {af.name}: {exc.message}")
            codes.append(exc.code)
            continue
        ok, a_errs = verify_signed_audit_root(aobj, public_key_b64url=pub_b64, expected_key_id=key_id)
        if not ok:
            errors.extend(f"anchor {af.name}: {e}" for e in a_errs)
            codes.append("E_ANCHOR_INVALID")
            continue
        if aobj.get("prev_anchor_hash") != prev_anchor_sha:
            errors.append(f"anchor {af.name}: prev_anchor_hash chain break")
            codes.append("E_ANCHOR_CHAIN_BREAK")
        a_sha = sha256_hex(canonical_json_bytes(aobj))
        prev_anchor_sha = a_sha
        parsed_anchors.append((aobj, a_sha))

    if not parsed_anchors:
        errors.append("no valid external anchor roots found")
        codes.append("E_NO_ANCHORS")

    final_anchor = parsed_anchors[-1][0] if parsed_anchors else None
    committed_count = int(final_anchor["seq_end"]) if final_anchor else 0

    receipts_dir = bpath / "receipts"
    receipt_files = sorted(receipts_dir.glob("*.json")) if receipts_dir.exists() else []
    receipts_by_seq: dict[int, tuple[dict[str, Any], str]] = {}
    strict_json_rejections = 0

    for rf in receipt_files:
        raw = rf.read_text(encoding="utf-8")
        ok, robj, r_errs, r_codes = verify_receipt_raw(
            raw, public_key_b64url=pub_b64, expected_key_id=key_id, label=rf.name
        )
        if any(c in ("E_DUPLICATE_KEY", "E_NON_INTEGER_NUMBER", "E_INVALID_JSON") for c in r_codes):
            strict_json_rejections += 1
        if not ok or robj is None:
            errors.extend(r_errs)
            codes.extend(r_codes)
            continue
        seq = int(robj["seq"])
        if seq in receipts_by_seq:
            errors.append(f"duplicate receipt seq {seq}")
            codes.append("E_DUPLICATE_SEQ")
            continue
        receipts_by_seq[seq] = (robj, sha256_canonical(robj))

    chain_file = bpath / "audit_chain.jsonl"
    events: list[dict[str, Any]] = []
    leaf_hashes: list[str] = []
    prev_hash = GENESIS_HASH
    expected_seq = 1
    if not chain_file.exists():
        errors.append("audit_chain.jsonl missing")
        codes.append("E_AUDIT_CHAIN_MISSING")
    else:
        for line_no, raw_line in enumerate(chain_file.read_text(encoding="utf-8").splitlines(), start=1):
            if not raw_line.strip():
                continue
            try:
                ev = loads_strict_json(raw_line, root_label=f"audit_chain:{line_no}")
            except StrictJsonError as exc:
                strict_json_rejections += 1
                errors.append(f"audit_chain line {line_no}: {exc.message}")
                codes.append(exc.code)
                continue
            if ev.get("seq") != expected_seq:
                errors.append(f"audit_chain line {line_no}: expected seq {expected_seq}, got {ev.get('seq')}")
                codes.append("E_SEQ_GAP_OR_ORDER")
            if ev.get("prev_hash") != prev_hash:
                errors.append(f"audit_chain line {line_no}: prev_hash mismatch")
                codes.append("E_CHAIN_HASH_BREAK")
            ev_unsigned = {k: v for k, v in ev.items() if k != "event_hash"}
            recomputed_hash = sha256_canonical(ev_unsigned)
            if ev.get("event_hash") != recomputed_hash:
                errors.append(f"audit_chain line {line_no}: event_hash mismatch")
                codes.append("E_EVENT_HASH_MISMATCH")
            rec_entry = receipts_by_seq.get(int(ev.get("seq", -1)))
            if rec_entry is None:
                errors.append(f"audit_chain seq {ev.get('seq')}: corresponding external receipt missing")
                codes.append("E_RECEIPT_MISSING")
            else:
                robj, rsha = rec_entry
                if ev.get("receipt_sha256") != rsha:
                    errors.append(f"audit_chain seq {ev.get('seq')}: receipt_sha256 mismatch")
                    codes.append("E_RECEIPT_BINDING_MISMATCH")
                if ev.get("request_digest") != robj.get("request_digest") or ev.get("response_digest") != robj.get("response_digest"):
                    errors.append(f"audit_chain seq {ev.get('seq')}: request/response digest mismatch")
                    codes.append("E_DIGEST_MISMATCH")

            prev_hash = str(ev.get("event_hash", ""))
            expected_seq += 1
            events.append(ev)
            leaf_hashes.append(hash_leaf(canonical_json_bytes(ev)))

    merkle_proofs_checked = 0
    for aobj, _ in parsed_anchors:
        end_seq = int(aobj["seq_end"])
        if end_seq > len(leaf_hashes):
            errors.append(f"anchor seq_end={end_seq} exceeds available audit chain events ({len(leaf_hashes)})")
            codes.append("E_ANCHOR_TRUNCATION")
            continue
        sub_leaves = leaf_hashes[:end_seq]
        calc_root = compute_merkle_root(sub_leaves)
        if calc_root != aobj.get("merkle_root"):
            errors.append(f"anchor seq_end={end_seq}: merkle_root mismatch")
            codes.append("E_MERKLE_ROOT_MISMATCH")
        if end_seq > 0 and events[end_seq - 1].get("event_hash") != aobj.get("last_event_hash"):
            errors.append(f"anchor seq_end={end_seq}: last_event_hash mismatch")
            codes.append("E_ANCHOR_LAST_HASH_MISMATCH")
        for idx in range(len(sub_leaves)):
            proof = build_inclusion_proof(sub_leaves, idx)
            if not verify_inclusion_proof(sub_leaves[idx], proof, aobj["merkle_root"]):
                errors.append(f"anchor seq_end={end_seq}: inclusion proof failed at index {idx}")
                codes.append("E_MERKLE_PROOF_INVALID")
            merkle_proofs_checked += 1

    external_retrievable = len(receipts_by_seq)
    external_evidence_ok = len(errors) == 0 and committed_count > 0 and external_retrievable == committed_count

    evidence_availability = {
        "external_committed_count": committed_count,
        "external_retrievable_count": external_retrievable,
        "anchors_verified": len(parsed_anchors),
        "availability_ratio": f"{external_retrievable}/{committed_count}" if committed_count else "0/0",
        "status": "PASS" if (committed_count > 0 and external_retrievable == committed_count and external_evidence_ok) else "FAIL",
    }

    local_trace_file = bpath / "local_trace.jsonl"
    missing_seqs: list[int] = []
    edited_seqs: list[int] = []
    extra_or_forged_count = 0
    local_strict_errors: list[str] = []
    local_by_seq: dict[int, dict[str, Any]] = {}
    local_trace_exists = local_trace_file.exists()
    local_trace_count = 0
    local_seq_order: list[int] = []

    if not local_trace_exists:
        missing_seqs = list(range(1, committed_count + 1))
    else:
        for line_no, raw_line in enumerate(local_trace_file.read_text(encoding="utf-8").splitlines(), start=1):
            if not raw_line.strip():
                continue
            local_trace_count += 1
            try:
                lrec = loads_strict_json(raw_line, root_label=f"local_trace:{line_no}")
            except StrictJsonError as exc:
                strict_json_rejections += 1
                local_strict_errors.append(f"local_trace line {line_no}: {exc.code}: {exc.message}")
                codes.append(exc.code)
                extra_or_forged_count += 1
                continue
            lseq = lrec.get("seq")
            if isinstance(lseq, int) and not isinstance(lseq, bool):
                local_seq_order.append(lseq)
            if not isinstance(lseq, int) or lseq in local_by_seq or lseq not in receipts_by_seq:
                extra_or_forged_count += 1
                continue
            local_by_seq[lseq] = lrec

        for seq in range(1, committed_count + 1):
            if seq not in local_by_seq:
                missing_seqs.append(seq)
            elif seq in receipts_by_seq:
                robj, rsha = receipts_by_seq[seq]
                lrec = local_by_seq[seq]
                if (
                    lrec.get("request_digest") != robj.get("request_digest")
                    or lrec.get("response_digest") != robj.get("response_digest")
                    or lrec.get("receipt_sha256") != rsha
                ):
                    edited_seqs.append(seq)

    # Local sequence order / rollback check: accepted local records must appear in strictly
    # increasing seq order (a reordered or rolled-back local trace is a tamper signal).
    seq_order_violation = any(b <= a for a, b in zip(local_seq_order, local_seq_order[1:]))
    if seq_order_violation:
        codes.append("E_LOCAL_SEQ_ORDER")

    truncated_tail = bool(
        committed_count > 0
        and missing_seqs
        and missing_seqs == list(range(min(missing_seqs), committed_count + 1))
    )
    tamper_detected = bool(
        (not local_trace_exists)
        or missing_seqs
        or edited_seqs
        or extra_or_forged_count > 0
        or local_strict_errors
        or seq_order_violation
        or (not external_evidence_ok)
    )

    evidence_integrity = {
        "local_trace_exists": local_trace_exists,
        "local_trace_count": local_trace_count,
        "missing_seqs": missing_seqs,
        "edited_seqs": edited_seqs,
        "extra_or_forged_count": extra_or_forged_count,
        "truncated_tail": truncated_tail,
        "strict_json_rejections": strict_json_rejections,
        "local_strict_errors": local_strict_errors,
        "seq_order_violation": seq_order_violation,
        "tamper_detected": tamper_detected,
        "status": "TAMPER_DETECTED" if tamper_detected else "CLEAN",
    }

    overall_ok = manifest_ok and external_evidence_ok and not tamper_detected
    return VerificationReport(
        ok=overall_ok,
        bundle_dir=str(bpath),
        manifest_ok=manifest_ok,
        external_evidence_ok=external_evidence_ok,
        evidence_availability=evidence_availability,
        evidence_integrity=evidence_integrity,
        merkle_proofs_checked=merkle_proofs_checked,
        anchors_verified=len(parsed_anchors),
        errors=errors,
        check_codes=codes,
    )


def verify_cross_target_logs(log_paths: list[str | Path]) -> dict[str, Any]:
    """Run idemcore_verify.core.parse_log/check_log/compare_logs across published verifier-matrix format-v2 logs."""
    try:
        from idemcore_verify.core import check_log, compare_logs, parse_log
    except ImportError as exc:
        return {"status": "BLOCKED", "reason": f"idemcore-verify not installed: {exc}", "logs": []}

    results: list[dict[str, Any]] = []
    chains: set[str] = set()
    parsed_logs: list[Any] = []
    all_ok = True
    for p in log_paths:
        path = Path(p)
        if not path.exists():
            all_ok = False
            results.append({"file": path.name, "ok": False, "error": "file not found"})
            continue
        log = parse_log(str(path))
        res = check_log(log)
        ok = bool(res.ok)
        chain = res.chain_recomputed
        if chain:
            chains.add(str(chain))
        if not ok:
            all_ok = False
        parsed_logs.append(log)
        results.append({
            "file": path.name,
            "ok": ok,
            "chain_digest": str(chain) if chain else None,
            "positions": int(res.n_positions),
        })

    pairwise_ok = True
    if len(parsed_logs) >= 2:
        ref = parsed_logs[0]
        for cand in parsed_logs[1:]:
            cmp_res = compare_logs(ref, cand)
            if not cmp_res.ok:
                pairwise_ok = False

    bit_exact = all_ok and pairwise_ok and len(results) >= 2 and len(chains) == 1
    return {
        "status": "PASS" if bit_exact else "FAIL",
        "targets_compared": len(results),
        "unique_chain_digests": len(chains),
        "shared_chain_digest": next(iter(chains)) if len(chains) == 1 else None,
        "pairwise_bit_exact": pairwise_ok,
        "logs": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="idemcore-fr-verify",
        description="Idemcore Flight Recorder Offline Auditor Verifier (strict JSON).",
    )
    parser.add_argument("bundle_dir", help="Path to Level-C auditor bundle directory")
    parser.add_argument("--no-manifest", action="store_true", help="Skip MANIFEST.sha256 check")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)

    rep = verify_bundle(args.bundle_dir, check_manifest=not args.no_manifest)
    if args.json:
        print(json.dumps(rep.as_dict(), indent=2, sort_keys=True))
    else:
        print(f"Bundle: {rep.bundle_dir}")
        print(f"Manifest OK: {rep.manifest_ok}")
        print(f"External Evidence OK: {rep.external_evidence_ok} (anchors verified: {rep.anchors_verified}, merkle proofs: {rep.merkle_proofs_checked})")
        print(f"Evidence Availability: {rep.evidence_availability['status']} ({rep.evidence_availability['availability_ratio']})")
        print(f"Evidence Integrity: {rep.evidence_integrity['status']} (missing={rep.evidence_integrity['missing_seqs']}, edited={rep.evidence_integrity['edited_seqs']}, forged={rep.evidence_integrity['extra_or_forged_count']})")
        if rep.errors:
            print("Errors:")
            for e in rep.errors:
                print(f"  - {e}")
    return 0 if rep.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

# SPDX-License-Identifier: Apache-2.0
"""Deterministic seeded adversarial fuzzer for the Idemcore Flight Recorder (Layer 2).

Every wave is derived only from a 16-hex-character seed:

    seed = sha256(b"idemcore-fr-fuzz-v1:" + utc_hour)[:16]      e.g. utc_hour = "2026-12-24T22Z"

so any external auditor can reproduce a wave offline, bit-for-bit, from its seed
(python -m idemcore_flight_recorder.fuzzer --seed <seed> --utc-hour <utc_hour>).

A wave contains random.Random(int(seed, 16)).randint(32, 50) attacks, with at least
4 attacks from each of the 8 classes:

1. bit_byte_flips          receipt fields / Ed25519 signatures / Merkle roots / inclusion-proof siblings
2. sequence_tamper         drop, duplicate/insert, reorder, cross-session splice
3. canonical_json_edge     NaN/Infinity, floats, -0, exponents, duplicate (incl. escaped) keys,
                           non-canonical encodings that change the signed value, truncation
4. mid_call_abort_rollback upstream abort / HTTP 503 capture, signer & anchor-commit fail-closed rollback
5. retention_lock_tamper   overwrite / in-place edit / delete / rename of local retention-anchor objects
6. multi_vector_stacked    2-3 stacked mutations from distinct classes in one session
7. key_revocation_rogue_key  R9: revoked key K1 after epoch E, backdated K1 receipts, rogue key,
                           malformed registry (legitimate pre-revocation K1 receipts must still pass)
8. gateway_equivocation_split_view  R10: two validly signed views disagreeing on response_digest
                           for the same (session_id, seq), checked against the immutable anchor store

Every attack runs against the real library code (verifier, gateway, anchor writer, strict JSON,
Merkle, Ed25519). An attack is blocked only when the real check rejects it fail-closed (or, for
rollback checks, when the real gateway invariants hold). Anything else is an escape.

Canonical JSON note: signatures and hashes are computed over canonical JSON (sorted keys, compact
separators, raw UTF-8), so a purely presentational re-encoding that parses to the identical value
(key reordering, unicode-escaped "o") is accepted by design by the signature check; the bundle
MANIFEST.sha256 still flags the byte change unless the attacker rewrites the unsigned manifest.
Such probes are recorded as informational_probes and are not counted as attacks.

The ledger and its digest contain no timestamps, paths, random keys or signatures, so the digest is
reproducible across hosts and Python processes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import shutil
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .anchor import AnchorWriteError, LocalImmutableHarnessWriter
from .bundle import export_auditor_bundle
from .crypto import SignerKey, b64url_decode, b64url_encode, sha256_hex
from .gateway import FlightRecorderGateway, UpstreamResult
from .merkle import build_inclusion_proof, compute_merkle_root, verify_inclusion_proof
from .strict_json import StrictJsonError, canonical_json_bytes, loads_strict_json
from .verifier import verify_bundle

FUZZ_VERSION = "idemcore-fr-fuzz-v1"
MIN_ATTACKS = 32
MAX_ATTACKS = 50
MIN_PER_CLASS = 4
ATTACK_CLASSES = (
    "bit_byte_flips",
    "sequence_tamper",
    "canonical_json_edge",
    "mid_call_abort_rollback",
    "retention_lock_tamper",
    "multi_vector_stacked",
    "key_revocation_rogue_key",
    "gateway_equivocation_split_view",
)
MODEL = "qwen3.8-27b-idna"


def utc_hour_now(now: datetime | None = None) -> str:
    t = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return t.strftime("%Y-%m-%dT%HZ")


def derive_seed(utc_hour: str) -> str:
    return hashlib.sha256(f"{FUZZ_VERSION}:{utc_hour}".encode("utf-8")).hexdigest()[:16]


def normalize_seed(seed: str) -> str:
    s = seed.strip().lower()
    if len(s) != 16 or any(c not in "0123456789abcdef" for c in s):
        raise ValueError("seed must be exactly 16 lowercase hex characters")
    return s


def _upstream_ok(payload: dict[str, Any]) -> UpstreamResult:
    msgs = payload.get("messages") or []
    text = json.dumps(msgs, sort_keys=True)
    return UpstreamResult(
        status="ok",
        http_status=200,
        body={
            "id": "chatcmpl-fuzz",
            "object": "chat.completion",
            "model": payload.get("model", MODEL),
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": "echo:" + hashlib.sha256(text.encode()).hexdigest()[:12]}}],
        },
    )


def _trace_of(gw: FlightRecorderGateway) -> list[dict[str, Any]]:
    return [
        {
            "seq": r["seq"],
            "outcome": r["outcome"],
            "request_digest": r["request_digest"],
            "response_digest": r["response_digest"],
            "receipt_sha256": gw.audit_events[i]["receipt_sha256"],
        }
        for i, r in enumerate(gw.receipts)
    ]


class Session:
    """A closed gateway session exported as a Level-C bundle."""

    def __init__(self, root: Path, label: str, signer: SignerKey, calls: int) -> None:
        self.label = label
        self.signer = signer
        self.anchor_dir = root / f"anchors-{label}"
        self.writer = LocalImmutableHarnessWriter(self.anchor_dir)
        self.session_id = f"fr-fuzz-{label}"
        self.gw = FlightRecorderGateway(
            session_id=self.session_id,
            signer=signer,
            anchor_writer=self.writer,
            upstream=_upstream_ok,
            checkpoint_every=2,
            fail_closed_on_anchor=True,
            published_model=MODEL,
        )
        for i in range(calls):
            st, _, _ = self.gw.handle_chat_completion(
                {"model": MODEL, "messages": [{"role": "user", "content": f"{label}-call-{i}"}]}
            )
            if st != 200:
                raise RuntimeError(f"fixture call failed with HTTP {st}")
        self.gw.close_session()
        self.bundle = root / f"bundle-{label}"
        export_auditor_bundle(gateway=self.gw, local_trace=_trace_of(self.gw), output_dir=self.bundle)
        rep = verify_bundle(self.bundle, check_manifest=True)
        if not rep.ok:
            raise RuntimeError(f"fixture bundle {label} does not verify: {rep.errors[:3]}")


def _copy(src: Path, dst: Path) -> Path:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    return dst


def _receipt_files(bundle: Path) -> list[Path]:
    return sorted((bundle / "receipts").glob("*.json"))


def _anchor_files(bundle: Path) -> list[Path]:
    return sorted((bundle / "anchors").glob("*.json"))


def _lines(p: Path) -> list[str]:
    return [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _write_lines(p: Path, lines: list[str]) -> None:
    p.write_text("".join(ln + "\n" for ln in lines), encoding="utf-8")


def _flip_hex(rng: random.Random, h: str) -> str:
    i = rng.randrange(len(h))
    c = h[i]
    return h[:i] + rng.choice([x for x in "0123456789abcdef" if x != c]) + h[i + 1:]


def _flip_sig(rng: random.Random, sig: str) -> str:
    raw = bytearray(b64url_decode(sig))
    i = rng.randrange(len(raw))
    raw[i] ^= 1 << rng.randrange(8)
    out = b64url_encode(bytes(raw))
    if out == sig:  # pragma: no cover - defensive
        raw[i] ^= 1
        out = b64url_encode(bytes(raw))
    return out


def _verify(bundle: Path) -> tuple[bool, list[str]]:
    rep = verify_bundle(bundle, check_manifest=True)
    codes = sorted(set(rep.check_codes))
    if not rep.ok and not codes:
        codes = ["E_REJECTED"]
    return (not rep.ok), codes


def _proof_node_at(leaves: list[str], index: int, step: int) -> str:
    """Return the tree node hash that sits at `index` on the level `step` of the inclusion path."""
    from .merkle import hash_node
    level = list(leaves)
    idx = index
    for _ in range(step):
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(hash_node(left, right))
        level = nxt
        idx //= 2
    return level[idx]


def _res(blocked: bool, detector: str, codes: list[str] | None = None, **obs: Any) -> dict[str, Any]:
    return {"blocked": bool(blocked), "detector": detector, "codes": sorted(set(codes or [])), "observed": obs}


# --------------------------------------------------------------------------- class 1: bit/byte flips


def _c1(rng: random.Random, ctx: dict[str, Any], work: Path) -> tuple[str, dict[str, Any], dict[str, Any]]:
    a: Session = ctx["a"]
    variant = rng.choice([
        "receipt_field_hex_flip", "receipt_signature_bit_flip", "receipt_raw_byte_flip",
        "anchor_signature_bit_flip", "anchor_merkle_root_flip", "audit_event_hash_flip",
        "inclusion_proof_sibling_flip", "inclusion_proof_position_swap", "local_trace_digest_flip",
    ])
    params: dict[str, Any] = {}
    if variant in ("inclusion_proof_sibling_flip", "inclusion_proof_position_swap"):
        leaves = list(a.gw.leaf_hashes)
        root = compute_merkle_root(leaves)
        idx = rng.randrange(len(leaves))
        proof = build_inclusion_proof(leaves, idx)
        base_ok = verify_inclusion_proof(leaves[idx], proof, root)
        step = rng.randrange(len(proof))
        mutated = [dict(s) for s in proof]
        if variant == "inclusion_proof_sibling_flip":
            mutated[step]["sibling"] = _flip_hex(rng, mutated[step]["sibling"])
        else:
            mutated[step]["position"] = "left" if mutated[step]["position"] == "right" else "right"
            # Odd Merkle levels duplicate the last node (sibling == current node). Swapping the
            # position of an identical sibling is a no-op, so in that case flip the sibling instead.
            if proof[step]["sibling"] == _proof_node_at(leaves, idx, step):
                mutated[step]["sibling"] = _flip_hex(rng, mutated[step]["sibling"])
                variant = "inclusion_proof_position_swap_on_duplicate_node_sibling_flip"
        accepted = verify_inclusion_proof(leaves[idx], mutated, root)
        params = {"leaf_index": idx, "proof_step": step, "proof_len": len(proof)}
        return variant, params, _res(base_ok and not accepted, "verify_inclusion_proof",
                                     [] if accepted else ["E_MERKLE_PROOF_INVALID"],
                                     baseline_proof_valid=base_ok, mutated_proof_accepted=accepted)

    b = _copy(a.bundle, work / "b")
    if variant == "receipt_field_hex_flip":
        files = _receipt_files(b)
        k = rng.randrange(len(files))
        field = rng.choice(["request_digest", "response_digest"])
        obj = json.loads(files[k].read_text(encoding="utf-8"))
        obj[field] = _flip_hex(rng, obj[field])
        files[k].write_bytes(canonical_json_bytes(obj) + b"\n")
        params = {"receipt_index": k, "field": field}
    elif variant == "receipt_signature_bit_flip":
        files = _receipt_files(b)
        k = rng.randrange(len(files))
        obj = json.loads(files[k].read_text(encoding="utf-8"))
        obj["signature"] = _flip_sig(rng, obj["signature"])
        files[k].write_bytes(canonical_json_bytes(obj) + b"\n")
        params = {"receipt_index": k}
    elif variant == "receipt_raw_byte_flip":
        files = _receipt_files(b)
        k = rng.randrange(len(files))
        raw = bytearray(files[k].read_bytes())
        i = rng.randrange(1, len(raw) - 2)
        raw[i] ^= 1 << rng.randrange(8)
        files[k].write_bytes(bytes(raw))
        params = {"receipt_index": k, "byte_offset": i}
    elif variant == "anchor_signature_bit_flip":
        files = _anchor_files(b)
        k = rng.randrange(len(files))
        obj = json.loads(files[k].read_text(encoding="utf-8"))
        obj["signature"] = _flip_sig(rng, obj["signature"])
        files[k].write_bytes(canonical_json_bytes(obj) + b"\n")
        params = {"anchor_index": k}
    elif variant == "anchor_merkle_root_flip":
        files = _anchor_files(b)
        k = rng.randrange(len(files))
        obj = json.loads(files[k].read_text(encoding="utf-8"))
        obj["merkle_root"] = _flip_hex(rng, obj["merkle_root"])
        files[k].write_bytes(canonical_json_bytes(obj) + b"\n")
        params = {"anchor_index": k}
    elif variant == "audit_event_hash_flip":
        p = b / "audit_chain.jsonl"
        lines = _lines(p)
        k = rng.randrange(len(lines))
        field = rng.choice(["event_hash", "prev_hash"])
        obj = json.loads(lines[k])
        obj[field] = _flip_hex(rng, obj[field])
        lines[k] = canonical_json_bytes(obj).decode("utf-8")
        _write_lines(p, lines)
        params = {"event_index": k, "field": field}
    elif variant == "local_trace_digest_flip":
        p = b / "local_trace.jsonl"
        lines = _lines(p)
        k = rng.randrange(len(lines))
        field = rng.choice(["request_digest", "response_digest", "receipt_sha256"])
        obj = json.loads(lines[k])
        obj[field] = _flip_hex(rng, obj[field])
        lines[k] = canonical_json_bytes(obj).decode("utf-8")
        _write_lines(p, lines)
        params = {"trace_index": k, "field": field}
    blocked, codes = _verify(b)
    return variant, params, _res(blocked, "verify_bundle", codes)


# --------------------------------------------------------------------------- class 2: sequence tamper


def _c2(rng: random.Random, ctx: dict[str, Any], work: Path) -> tuple[str, dict[str, Any], dict[str, Any]]:
    a: Session = ctx["a"]
    c: Session = ctx["c"]  # distinct session, same signer key (strongest splice case)
    variant = rng.choice([
        "drop_receipt", "drop_audit_event", "drop_local_trace_step", "duplicate_receipt_insert",
        "duplicate_audit_event_insert", "duplicate_local_trace_insert", "reorder_audit_chain",
        "reorder_local_trace", "cross_session_splice_receipt", "cross_session_splice_audit_event",
        "cross_session_splice_anchor", "drop_anchor",
    ])
    b = _copy(a.bundle, work / "b")
    params: dict[str, Any] = {}
    if variant == "drop_receipt":
        files = _receipt_files(b)
        k = rng.randrange(len(files))
        files[k].unlink()
        params = {"receipt_index": k}
    elif variant == "drop_audit_event":
        p = b / "audit_chain.jsonl"
        lines = _lines(p)
        k = rng.randrange(len(lines))
        del lines[k]
        _write_lines(p, lines)
        params = {"event_index": k}
    elif variant == "drop_local_trace_step":
        p = b / "local_trace.jsonl"
        lines = _lines(p)
        k = rng.randrange(len(lines))
        del lines[k]
        _write_lines(p, lines)
        params = {"trace_index": k}
    elif variant == "duplicate_receipt_insert":
        files = _receipt_files(b)
        k = rng.randrange(len(files))
        (b / "receipts" / f"receipt-{k + 1:04d}-dup.json").write_bytes(files[k].read_bytes())
        params = {"receipt_index": k}
    elif variant == "duplicate_audit_event_insert":
        p = b / "audit_chain.jsonl"
        lines = _lines(p)
        k = rng.randrange(len(lines))
        lines.insert(k + 1, lines[k])
        _write_lines(p, lines)
        params = {"event_index": k}
    elif variant == "duplicate_local_trace_insert":
        p = b / "local_trace.jsonl"
        lines = _lines(p)
        k = rng.randrange(len(lines))
        lines.insert(k + 1, lines[k])
        _write_lines(p, lines)
        params = {"trace_index": k}
    elif variant == "reorder_audit_chain":
        p = b / "audit_chain.jsonl"
        lines = _lines(p)
        i = rng.randrange(len(lines) - 1)
        lines[i], lines[i + 1] = lines[i + 1], lines[i]
        _write_lines(p, lines)
        params = {"swap_index": i}
    elif variant == "reorder_local_trace":
        p = b / "local_trace.jsonl"
        lines = _lines(p)
        i = rng.randrange(len(lines) - 1)
        lines[i], lines[i + 1] = lines[i + 1], lines[i]
        _write_lines(p, lines)
        params = {"swap_index": i}
    elif variant == "cross_session_splice_receipt":
        fa = _receipt_files(b)
        fc = _receipt_files(c.bundle)
        k = rng.randrange(min(len(fa), len(fc)))
        fa[k].write_bytes(fc[k].read_bytes())
        params = {"receipt_index": k, "donor": "same-signer-distinct-session"}
    elif variant == "cross_session_splice_audit_event":
        p = b / "audit_chain.jsonl"
        lines = _lines(p)
        donor = _lines(c.bundle / "audit_chain.jsonl")
        k = rng.randrange(min(len(lines), len(donor)))
        lines[k] = donor[k]
        _write_lines(p, lines)
        params = {"event_index": k, "donor": "same-signer-distinct-session"}
    elif variant == "cross_session_splice_anchor":
        fa = _anchor_files(b)
        fc = _anchor_files(c.bundle)
        k = rng.randrange(min(len(fa), len(fc)))
        fa[k].write_bytes(fc[k].read_bytes())
        params = {"anchor_index": k, "donor": "same-signer-distinct-session"}
    elif variant == "drop_anchor":
        files = _anchor_files(b)
        k = rng.randrange(len(files))
        files[k].unlink()
        params = {"anchor_index": k}
    blocked, codes = _verify(b)
    return variant, params, _res(blocked, "verify_bundle", codes)


# --------------------------------------------------------------------------- class 3: canonical JSON edge


def _inject_raw_number(text: str, field: str, token: str) -> str:
    obj = json.loads(text)
    marker = f'"{field}":{obj[field]}'
    if marker not in text:
        raise AssertionError(f"marker {marker} not found")
    return text.replace(marker, f'"{field}":{token}', 1)


def _c3(rng: random.Random, ctx: dict[str, Any], work: Path) -> tuple[str, dict[str, Any], dict[str, Any]]:
    a: Session = ctx["a"]
    variant = rng.choice([
        "nan", "infinity", "neg_infinity", "integral_float", "negative_zero", "exponent", "fraction",
        "escaped_duplicate_key", "plain_duplicate_key", "truncated", "trailing_garbage",
        "value_changing_unicode_escape", "utf8_bom_prefix", "lone_surrogate_escape", "unsafe_integer",
        "strict_parser_direct",
    ])
    if variant == "strict_parser_direct":
        token = rng.choice(['{"n":NaN}', '{"n":Infinity}', '{"n":-Infinity}', '{"n":-0.0}', '{"n":1.0}',
                            '{"n":1e2}', '{"a":1,"\\u0061":2}', '{"a":1,}', '[1,2'])
        params = {"variant": variant, "token": token}
        try:
            loads_strict_json(token)
            return variant, params, _res(False, "loads_strict_json", [], accepted=True)
        except StrictJsonError as exc:
            return variant, params, _res(True, "loads_strict_json", [exc.code])

    b = _copy(a.bundle, work / "b")
    files = _receipt_files(b)
    k = rng.randrange(len(files))
    p = files[k]
    text = p.read_text(encoding="utf-8")
    params: dict[str, Any] = {"variant": variant, "receipt_index": k}
    num_field = rng.choice(["seq", "http_status", "timestamp_unix"])
    if variant == "nan":
        text = _inject_raw_number(text, num_field, "NaN")
    elif variant == "infinity":
        text = _inject_raw_number(text, num_field, "Infinity")
    elif variant == "neg_infinity":
        text = _inject_raw_number(text, num_field, "-Infinity")
    elif variant == "integral_float":
        obj = json.loads(text)
        text = _inject_raw_number(text, num_field, f"{obj[num_field]}.0")
    elif variant == "negative_zero":
        text = _inject_raw_number(text, num_field, "-0.0")
    elif variant == "exponent":
        obj = json.loads(text)
        text = _inject_raw_number(text, num_field, f"{obj[num_field]}e0")
    elif variant == "fraction":
        obj = json.loads(text)
        text = _inject_raw_number(text, num_field, f"{obj[num_field] * 10}e-1")
    elif variant == "escaped_duplicate_key":
        obj = json.loads(text)
        text = text.replace('"seq":', '"s\\u0065q":%d,"seq":' % obj["seq"], 1)
    elif variant == "plain_duplicate_key":
        obj = json.loads(text)
        text = text.replace('"outcome":', '"outcome":%s,"outcome":' % json.dumps(obj["outcome"]), 1)
    elif variant == "truncated":
        cut = rng.randrange(len(text) // 3, len(text) - 2)
        text = text[:cut]
        params["cut"] = cut
    elif variant == "trailing_garbage":
        text = text.rstrip("\n") + rng.choice(["}", "]", " x", ","]) + "\n"
    elif variant == "value_changing_unicode_escape":
        obj = json.loads(text)
        oc = obj["outcome"]
        flipped = chr(ord(oc[0]) + 1) + oc[1:]
        esc = "".join("\\u%04x" % ord(ch) for ch in flipped)
        text = text.replace('"outcome":"%s"' % oc, '"outcome":"%s"' % esc, 1)
    elif variant == "utf8_bom_prefix":
        text = "\ufeff" + text
    elif variant == "lone_surrogate_escape":
        obj = json.loads(text)
        text = text.replace('"model":"%s"' % obj["model"], '"model":"\\\\ud800%s"' % obj["model"], 1)
    elif variant == "unsafe_integer":
        text = _inject_raw_number(text, "timestamp_unix", str(2**53 + rng.randrange(1000)))
    p.write_bytes(text.encode("utf-8", errors="surrogatepass"))
    blocked, codes = _verify(b)
    return variant, params, _res(blocked, "verify_bundle", codes)


def _informational_probes(ctx: dict[str, Any], work: Path) -> list[dict[str, Any]]:
    """Presentational re-encodings: recorded, not counted as attacks (see module docstring)."""
    a: Session = ctx["a"]
    out = []
    for name in ("key_reorder_whitespace", "equivalent_unicode_escape"):
        b = _copy(a.bundle, work / f"probe-{name}")
        p = _receipt_files(b)[1]
        obj = json.loads(p.read_text(encoding="utf-8"))
        if name == "key_reorder_whitespace":
            p.write_text(json.dumps(dict(reversed(list(obj.items()))), separators=(", ", ": ")) + "\n", encoding="utf-8")
        else:
            p.write_text(p.read_text(encoding="utf-8").replace('"outcome":"ok"', '"outcome":"\\u006fk"', 1), encoding="utf-8")
        sig_ok = verify_bundle(b, check_manifest=False).ok
        full_ok = verify_bundle(b, check_manifest=True).ok
        out.append({
            "probe": name,
            "signature_and_chain_accept_equivalent_value": bool(sig_ok),
            "manifest_detects_byte_change": not full_ok,
            "note": "presentational canonicalization: signed/hashed bytes are canonical JSON, so an equivalent re-encoding is not a content change",
        })
    return out


# --------------------------------------------------------------------------- class 4: abort / rollback


def _new_gw(root: Path, label: str, signer: SignerKey, checkpoint_every: int = 2) -> tuple[FlightRecorderGateway, LocalImmutableHarnessWriter]:
    w = LocalImmutableHarnessWriter(root / f"rb-{label}")
    gw = FlightRecorderGateway(session_id=f"fr-fuzz-{label}", signer=signer, anchor_writer=w,
                               upstream=_upstream_ok, checkpoint_every=checkpoint_every,
                               fail_closed_on_anchor=True, published_model=MODEL)
    return gw, w


def _export(gw: FlightRecorderGateway, out: Path) -> Path:
    return export_auditor_bundle(gateway=gw, local_trace=_trace_of(gw), output_dir=out)


def _c4(rng: random.Random, ctx: dict[str, Any], work: Path) -> tuple[str, dict[str, Any], dict[str, Any]]:
    signer: SignerKey = ctx["signer"]
    variant = rng.choice([
        "upstream_mid_stream_abort_captured", "upstream_http_503_captured", "signer_interrupt_rollback",
        "anchor_commit_interrupt_rollback", "signer_interrupt_then_continue",
    ])
    label = "rb%09d" % rng.randrange(10**9)
    pre = rng.randint(1, 3)
    params: dict[str, Any] = {"pre_calls": pre}

    if variant == "anchor_commit_interrupt_rollback":
        gw, w = _new_gw(work, label, signer, checkpoint_every=2)
        target_pre = pre if pre % 2 == 1 else pre + 1  # next seq lands on a checkpoint boundary
        for i in range(target_pre):
            gw.handle_chat_completion({"model": MODEL, "messages": [{"role": "user", "content": f"pre-{i}"}]})
        params = {"pre_calls": target_pre}
        before = (gw.seq, len(gw.receipts), len(gw.audit_events), len(gw.leaf_hashes), gw.prev_hash, len(gw.anchors))
        w.inject_failure_once()
        st, body, _ = gw.handle_chat_completion({"model": MODEL, "messages": [{"role": "user", "content": "anchor-fail"}]})
        after = (gw.seq, len(gw.receipts), len(gw.audit_events), len(gw.leaf_hashes), gw.prev_hash, len(gw.anchors))
        code = (body.get("error") or {}).get("code")
        ok = st == 503 and code == "E_FAIL_CLOSED_ANCHOR_UNAVAILABLE" and before == after and "idemcore_receipt" not in body
        gw.handle_chat_completion({"model": MODEL, "messages": [{"role": "user", "content": "after"}]})
        gw.close_session()
        ver_ok = verify_bundle(_export(gw, work / f"bundle-{label}")).ok
        return variant, params, _res(ok and ver_ok, "gateway.handle_chat_completion", [code or ""],
                                     http_status=st, state_unchanged=before == after,
                                     phantom_receipts=max(0, len(gw.receipts) - before[1] - 1),
                                     continuation_verifies=ver_ok)

    gw, w = _new_gw(work, label, signer, checkpoint_every=2)
    for i in range(pre):
        gw.handle_chat_completion({"model": MODEL, "messages": [{"role": "user", "content": f"pre-{i}"}]})
    before = (gw.seq, len(gw.receipts), len(gw.audit_events), len(gw.leaf_hashes))

    if variant == "signer_interrupt_rollback":
        gw.inject_signing_failure_once()
        st, body, _ = gw.handle_chat_completion({"model": MODEL, "messages": [{"role": "user", "content": "sign-fail"}]})
        after = (gw.seq, len(gw.receipts), len(gw.audit_events), len(gw.leaf_hashes))
        code = (body.get("error") or {}).get("code")
        ok = st == 503 and code == "E_FAIL_CLOSED_RECEIPT_UNAVAILABLE" and before == after and "idemcore_receipt" not in body
        return variant, params, _res(ok, "gateway.handle_chat_completion", [code or ""],
                                     http_status=st, state_unchanged=before == after)

    if variant == "signer_interrupt_then_continue":
        gw.inject_signing_failure_once()
        st, body, _ = gw.handle_chat_completion({"model": MODEL, "messages": [{"role": "user", "content": "sign-fail"}]})
        mid = (gw.seq, len(gw.receipts))
        st2, body2, _ = gw.handle_chat_completion({"model": MODEL, "messages": [{"role": "user", "content": "retry"}]})
        gw.close_session()
        seqs = [r["seq"] for r in gw.receipts]
        contiguous = seqs == list(range(1, len(seqs) + 1))
        retried_seq = (body2.get("idemcore_receipt") or {}).get("seq")
        ver_ok = verify_bundle(_export(gw, work / f"bundle-{label}")).ok
        ok = (st == 503 and mid == (before[0], before[1]) and st2 == 200 and retried_seq == before[0] + 1
              and contiguous and ver_ok)
        return variant, params, _res(ok, "gateway.handle_chat_completion+verify_bundle",
                                     [(body.get("error") or {}).get("code") or ""],
                                     http_status=st, retry_http_status=st2, seq_contiguous=contiguous,
                                     continuation_verifies=ver_ok)

    if variant == "upstream_mid_stream_abort_captured":
        def _abort(_p: dict[str, Any]) -> UpstreamResult:
            raise ConnectionResetError("simulated mid-stream abort")
        gw.upstream = _abort
        st, body, _ = gw.handle_chat_completion({"model": MODEL, "messages": [{"role": "user", "content": "abort"}]})
        expect_outcome, expect_status = "aborted", 502
    else:
        gw.upstream = lambda _p: UpstreamResult(status="failed", http_status=503,
                                                body={"error": {"message": "upstream 503"}}, error_code="E_UPSTREAM_503")
        st, body, _ = gw.handle_chat_completion({"model": MODEL, "messages": [{"role": "user", "content": "503"}]})
        expect_outcome, expect_status = "failed", 503
    rc = body.get("idemcore_receipt") or {}
    captured = (st == expect_status and rc.get("outcome") == expect_outcome and rc.get("seq") == before[0] + 1
                and len(gw.receipts) == before[1] + 1 and gw.seq == before[0] + 1)
    gw.upstream = _upstream_ok
    gw.handle_chat_completion({"model": MODEL, "messages": [{"role": "user", "content": "after"}]})
    gw.close_session()
    bundle = _export(gw, work / f"bundle-{label}")
    ver_ok = verify_bundle(bundle).ok
    t = _copy(bundle, work / f"tamper-{label}")
    lp = t / "local_trace.jsonl"
    lines = _lines(lp)
    del lines[before[0]]
    _write_lines(lp, lines)
    drop_detected = not verify_bundle(t).ok
    ok = captured and ver_ok and drop_detected
    return variant, params, _res(ok, "gateway.handle_chat_completion+verify_bundle", [],
                                 http_status=st, outcome_captured=rc.get("outcome"), captured_and_chained=captured,
                                 bundle_verifies=ver_ok, dropping_captured_call_detected=drop_detected)


# --------------------------------------------------------------------------- class 5: retention lock tamper


def _c5(rng: random.Random, ctx: dict[str, Any], work: Path) -> tuple[str, dict[str, Any], dict[str, Any]]:
    signer: SignerKey = ctx["signer"]
    variant = rng.choice([
        "writer_overwrite_same_key", "writer_overwrite_with_identical_bytes", "direct_inplace_write",
        "chmod_then_inplace_write", "delete_anchor_object", "rename_anchor_object",
        "delete_then_recreate_altered", "truncate_anchor_object",
    ])
    label = "ret%09d" % rng.randrange(10**9)
    root = work / label
    w = LocalImmutableHarnessWriter(root)
    gw = FlightRecorderGateway(session_id=f"fr-fuzz-{label}", signer=signer, anchor_writer=w, upstream=_upstream_ok,
                               checkpoint_every=2, fail_closed_on_anchor=True, published_model=MODEL)
    for i in range(rng.randint(2, 4)):
        gw.handle_chat_completion({"model": MODEL, "messages": [{"role": "user", "content": f"c-{i}"}]})
    gw.close_session()
    committed = {ar.object_key: ar.sha256 for ar in gw.anchor_receipts}
    keys = list(committed)
    k = rng.randrange(len(keys))
    key = keys[k]
    target = root / key
    params = {"variant": variant, "anchor_index": k, "anchor_count": len(keys)}

    def integrity() -> tuple[bool, list[str]]:
        problems = []
        for kk, digest in committed.items():
            try:
                raw = w.read_anchor(kk)
            except AnchorWriteError:
                problems.append("E_ANCHOR_MISSING")
                continue
            except OSError:
                problems.append("E_ANCHOR_UNREADABLE")
                continue
            if sha256_hex(raw) != digest:
                problems.append("E_ANCHOR_DIGEST_MISMATCH")
        return bool(problems), sorted(set(problems))

    refused = False
    refusal = ""
    if variant in ("writer_overwrite_same_key", "writer_overwrite_with_identical_bytes"):
        original = json.loads(target.read_text(encoding="utf-8"))
        new_obj = original if variant == "writer_overwrite_with_identical_bytes" else {**original, "seq_end": int(original["seq_end"]) + 1}
        try:
            w.write_anchor(key, new_obj)
        except AnchorWriteError as exc:
            refused, refusal = True, type(exc).__name__
    elif variant == "direct_inplace_write":
        try:
            target.write_bytes(b'{"tampered":1}')
        except OSError as exc:
            refused, refusal = True, type(exc).__name__
    elif variant == "chmod_then_inplace_write":
        try:
            os.chmod(target, stat.S_IRUSR | stat.S_IWUSR)
            target.write_bytes(b'{"tampered":1}')
        except OSError as exc:
            refused, refusal = True, type(exc).__name__
    elif variant == "delete_anchor_object":
        try:
            target.unlink()
        except OSError as exc:
            refused, refusal = True, type(exc).__name__
    elif variant == "rename_anchor_object":
        try:
            target.rename(target.with_suffix(".moved"))
        except OSError as exc:
            refused, refusal = True, type(exc).__name__
    elif variant == "delete_then_recreate_altered":
        obj = json.loads(target.read_text(encoding="utf-8"))
        try:
            target.unlink()
        except OSError as exc:
            refused, refusal = True, type(exc).__name__
        if not refused:
            obj["merkle_root"] = _flip_hex(rng, obj["merkle_root"])
            try:
                w.write_anchor(key, obj)
            except AnchorWriteError as exc:
                refused, refusal = True, type(exc).__name__
    elif variant == "truncate_anchor_object":
        try:
            with open(target, "r+b") as fh:
                fh.truncate(10)
        except OSError as exc:
            refused, refusal = True, type(exc).__name__

    violated, codes = integrity()
    blocked = refused or violated
    detector = "LocalImmutableHarnessWriter/filesystem refusal" if refused else "anchor read-back integrity check"
    return variant, params, _res(blocked, detector, (["E_ANCHOR_WRITE_REFUSED"] if refused else []) + codes,
                                 operation_refused=refused, refusal=refusal, integrity_violation_detected=violated,
                                 backend=w.backend_kind)


# --------------------------------------------------------------------------- class 6: stacked multi-vector

_STACK_FILE_MUTATIONS = ("bit_byte_flips", "sequence_tamper", "canonical_json_edge")


def _apply_file_mutation(rng: random.Random, cls: str, bundle: Path, donor: Session) -> str:
    if cls == "bit_byte_flips":
        choice = rng.choice(["receipt_field", "receipt_sig", "anchor_root", "event_hash"])
        if choice in ("receipt_field", "receipt_sig"):
            files = _receipt_files(bundle)
            f = files[rng.randrange(len(files))]
            obj = json.loads(f.read_text(encoding="utf-8"))
            if choice == "receipt_field":
                obj["response_digest"] = _flip_hex(rng, obj["response_digest"])
            else:
                obj["signature"] = _flip_sig(rng, obj["signature"])
            f.write_bytes(canonical_json_bytes(obj) + b"\n")
        elif choice == "anchor_root":
            files = _anchor_files(bundle)
            f = files[rng.randrange(len(files))]
            obj = json.loads(f.read_text(encoding="utf-8"))
            obj["merkle_root"] = _flip_hex(rng, obj["merkle_root"])
            f.write_bytes(canonical_json_bytes(obj) + b"\n")
        else:
            p = bundle / "audit_chain.jsonl"
            lines = _lines(p)
            i = rng.randrange(len(lines))
            obj = json.loads(lines[i])
            obj["event_hash"] = _flip_hex(rng, obj["event_hash"])
            lines[i] = canonical_json_bytes(obj).decode("utf-8")
            _write_lines(p, lines)
        return f"bit_byte_flips:{choice}"
    if cls == "sequence_tamper":
        choice = rng.choice(["drop_trace", "dup_event", "reorder_trace", "splice_receipt"])
        if choice == "drop_trace":
            p = bundle / "local_trace.jsonl"
            lines = _lines(p)
            del lines[rng.randrange(len(lines))]
            _write_lines(p, lines)
        elif choice == "dup_event":
            p = bundle / "audit_chain.jsonl"
            lines = _lines(p)
            i = rng.randrange(len(lines))
            lines.insert(i, lines[i])
            _write_lines(p, lines)
        elif choice == "reorder_trace":
            p = bundle / "local_trace.jsonl"
            lines = _lines(p)
            i = rng.randrange(len(lines) - 1)
            lines[i], lines[i + 1] = lines[i + 1], lines[i]
            _write_lines(p, lines)
        else:
            fa = _receipt_files(bundle)
            fd = _receipt_files(donor.bundle)
            i = rng.randrange(min(len(fa), len(fd)))
            fa[i].write_bytes(fd[i].read_bytes())
        return f"sequence_tamper:{choice}"
    choice = rng.choice(["dup_key", "float", "nan", "truncate"])
    files = _receipt_files(bundle)
    f = files[rng.randrange(len(files))]
    text = f.read_text(encoding="utf-8")
    obj = json.loads(text)
    if choice == "dup_key":
        text = text.replace('"seq":', '"seq":%d,"seq":' % obj["seq"], 1)
    elif choice == "float":
        text = _inject_raw_number(text, "seq", f"{obj['seq']}.0")
    elif choice == "nan":
        text = _inject_raw_number(text, "http_status", "NaN")
    else:
        text = text[: max(2, len(text) // 2)]
    f.write_text(text, encoding="utf-8")
    return f"canonical_json_edge:{choice}"


def _c6(rng: random.Random, ctx: dict[str, Any], work: Path) -> tuple[str, dict[str, Any], dict[str, Any]]:
    a: Session = ctx["a"]
    c: Session = ctx["c"]
    signer: SignerKey = ctx["signer"]
    n = rng.choice([2, 3])
    pool = list(_STACK_FILE_MUTATIONS) + ["retention_lock_tamper", "mid_call_abort_rollback"]
    chosen = rng.sample(pool, n)
    chosen_sorted = [x for x in pool if x in chosen]
    b = _copy(a.bundle, work / "b")
    applied: list[str] = []
    detected: dict[str, bool] = {}
    codes: list[str] = []
    for cls in chosen_sorted:
        if cls in _STACK_FILE_MUTATIONS:
            applied.append(_apply_file_mutation(rng, cls, b, c))
        elif cls == "retention_lock_tamper":
            keys = [ar.object_key for ar in a.gw.anchor_receipts]
            key = keys[rng.randrange(len(keys))]
            store = work / "ret-store"
            if store.exists():
                shutil.rmtree(store)
            shutil.copytree(a.anchor_dir, store)
            for pth in store.rglob("*"):
                if pth.is_file():
                    os.chmod(pth, 0o444)
            w = LocalImmutableHarnessWriter(store)
            tgt = store / key
            op = rng.choice(["overwrite", "delete"])
            refused = False
            if op == "overwrite":
                try:
                    w.write_anchor(key, {"x": 1})
                except AnchorWriteError:
                    refused = True
            else:
                try:
                    tgt.unlink()
                except OSError:
                    refused = True
            bad = refused
            for ar in a.gw.anchor_receipts:
                try:
                    if sha256_hex(w.read_anchor(ar.object_key)) != ar.sha256:
                        bad = True
                except (AnchorWriteError, OSError):
                    bad = True
            detected["retention_lock_tamper"] = bad
            applied.append(f"retention_lock_tamper:{op}")
        else:
            gw, _w = _new_gw(work, "mv%09d" % rng.randrange(10**9), signer)
            gw.handle_chat_completion({"model": MODEL, "messages": [{"role": "user", "content": "x"}]})
            before = (gw.seq, len(gw.receipts))
            gw.inject_signing_failure_once()
            st, _body, _ = gw.handle_chat_completion({"model": MODEL, "messages": [{"role": "user", "content": "y"}]})
            detected["mid_call_abort_rollback"] = st == 503 and (gw.seq, len(gw.receipts)) == before
            applied.append("mid_call_abort_rollback:signer_interrupt")
    if any(x in _STACK_FILE_MUTATIONS for x in chosen):
        blocked_files, fcodes = _verify(b)
        detected["bundle"] = blocked_files
        codes.extend(fcodes)
    blocked = bool(detected) and all(detected.values())
    return "+".join(chosen_sorted), {"stacked": applied, "depth": n}, _res(
        blocked, "verify_bundle+anchor-integrity+gateway", codes, component_detected=detected)


# --------------------------------------------------------------------------- wave


# --------------------------------------------------------------------------- class 7: R9 key revocation / rogue key
def _c7(rng: random.Random, ctx: dict[str, Any], work: Path) -> tuple[str, dict[str, Any], dict[str, Any]]:
    from .adversarial_keys import derived_signer, run_r9
    variants = (
        "attack_k1_after_revocation",
        "attack_k1_backdated_receipt",
        "attack_rogue_unregistered_key",
        "attack_rogue_key_claiming_k1_id",
        "attack_k1_after_revocation_bundled_registry",
        "attack_malformed_registry",
        "valid_k1_anchored_before_revocation",
        "valid_successor_key_after_revocation",
    )
    variant = rng.choice(variants)
    params = {"epoch_gap": rng.randint(0, 5000), "backdate": rng.randint(0, 100000), "after_gap": rng.randint(0, 400)}
    seed = ctx["seed"]
    k1 = ctx["signer"]
    k2 = derived_signer(f"idemcore-fr-fuzz-v1:k2:{seed}")
    rogue = derived_signer(f"idemcore-fr-fuzz-v1:rogue:{seed}:{rng.randrange(1 << 30)}")
    res = run_r9(work / "r9", k1, k2, rogue, variant=variant, params=params)
    case = next(iter(res["cases"].values()))
    return variant, params, _res(bool(res["ok"]), "verifier.verify_bundle+key_registry", res["codes"],
                                 expect=case.get("expect"), verifier_ok=case.get("ok"),
                                 uncaught_exception=case.get("uncaught_exception"))


# --------------------------------------------------------------------------- class 8: R10 gateway split-view
def _c8(rng: random.Random, ctx: dict[str, Any], work: Path) -> tuple[str, dict[str, Any], dict[str, Any]]:
    from .adversarial_keys import run_r10
    variants = (
        "attack_split_view_against_immutable_anchor",
        "attack_split_view_with_rewritten_anchor_time",
        "attack_missing_anchor_reference",
        "both_views_individually_valid",
        "valid_anchored_view",
    )
    variant = rng.choice(variants)
    params = {"seq": rng.randint(1, 4), "salt": rng.randrange(1 << 30)}
    res = run_r10(work / "r10", ctx["signer"], variant=variant, params=params)
    case = next(iter(res["cases"].values()))
    return variant, params, _res(bool(res["ok"]), "verifier.verify_bundle+immutable_anchor_store", res["codes"],
                                 expect=case.get("expect"), verifier_ok=case.get("ok"),
                                 uncaught_exception=case.get("uncaught_exception"))


_CLASS_FUNCS: dict[str, Callable[..., tuple[str, dict[str, Any], dict[str, Any]]]] = {
    "bit_byte_flips": _c1,
    "sequence_tamper": _c2,
    "canonical_json_edge": _c3,
    "mid_call_abort_rollback": _c4,
    "retention_lock_tamper": _c5,
    "multi_vector_stacked": _c6,
    "key_revocation_rogue_key": _c7,
    "gateway_equivocation_split_view": _c8,
}


def plan_wave(seed: str) -> tuple[int, list[str]]:
    rng = random.Random(int(normalize_seed(seed), 16))
    total = rng.randint(MIN_ATTACKS, MAX_ATTACKS)
    classes = [c for c in ATTACK_CLASSES for _ in range(MIN_PER_CLASS)]
    while len(classes) < total:
        classes.append(rng.choice(ATTACK_CLASSES))
    rng.shuffle(classes)
    return total, classes


def run_wave(seed: str, *, utc_hour: str | None = None, work_dir: str | Path | None = None) -> dict[str, Any]:
    seed = normalize_seed(seed)
    with _deterministic_fixture_env(seed):
        return _run_wave_inner(seed, utc_hour=utc_hour, work_dir=work_dir)


class _deterministic_fixture_env:
    """Make fixture receipts byte-identical across runs of the same seed.

    The gateway stamps wall-clock timestamps and random request-id suffixes; both are replaced by
    seed-derived deterministic values for the duration of a wave (and restored afterwards), and the
    fixture signer key is derived from the seed.
    """

    def __init__(self, seed: str) -> None:
        self.seed = seed

    def __enter__(self) -> "_deterministic_fixture_env":
        from . import gateway as gw_mod
        self._gw = gw_mod
        self._time = gw_mod.time.time
        self._uuid4 = gw_mod.uuid.uuid4
        base = 1766000000 + (int(self.seed, 16) % 1000000)
        ticks = {"n": 0}
        ids = {"n": 0}

        def fake_time() -> float:
            ticks["n"] += 1
            return float(base + ticks["n"])

        class _U:
            def __init__(self, hex_: str) -> None:
                self.hex = hex_

        def fake_uuid4() -> Any:
            ids["n"] += 1
            return _U(hashlib.sha256(f"{self.seed}:req:{ids['n']}".encode()).hexdigest())

        gw_mod.time.time = fake_time  # type: ignore[assignment]
        gw_mod.uuid.uuid4 = fake_uuid4  # type: ignore[assignment]
        return self

    def __exit__(self, *exc: Any) -> None:
        self._gw.time.time = self._time  # type: ignore[assignment]
        self._gw.uuid.uuid4 = self._uuid4  # type: ignore[assignment]


def fixture_signer(seed: str) -> SignerKey:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from .crypto import key_id_from_public_bytes
    raw = hashlib.sha256(f"{FUZZ_VERSION}:signer:{normalize_seed(seed)}".encode()).digest()
    priv = Ed25519PrivateKey.from_private_bytes(raw)
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return SignerKey(private_key=priv, public_bytes=pub, key_id=key_id_from_public_bytes(pub))


def _run_wave_inner(seed: str, *, utc_hour: str | None = None, work_dir: str | Path | None = None) -> dict[str, Any]:
    total, classes = plan_wave(seed)
    # Re-create the RNG and consume the planning draws so attack parameters follow the plan deterministically.
    rng = random.Random(int(seed, 16))
    rng.randint(MIN_ATTACKS, MAX_ATTACKS)
    planned = [c for c in ATTACK_CLASSES for _ in range(MIN_PER_CLASS)]
    while len(planned) < total:
        rng.choice(ATTACK_CLASSES)
        planned.append("x")
    rng.shuffle(planned)

    tmp_owner = None
    if work_dir is None:
        tmp_owner = tempfile.mkdtemp(prefix="fr-fuzz-")
        root = Path(tmp_owner)
    else:
        root = Path(work_dir)
        root.mkdir(parents=True, exist_ok=True)
    try:
        signer = fixture_signer(seed)
        ctx: dict[str, Any] = {"signer": signer, "seed": seed}
        ctx["a"] = Session(root, "sess-a", signer, calls=6)
        ctx["c"] = Session(root, "sess-c", signer, calls=6)
        ledger: list[dict[str, Any]] = []
        for i, cls in enumerate(classes):
            work = root / f"atk-{i:03d}"
            work.mkdir(parents=True, exist_ok=True)
            try:
                variant, params, res = _CLASS_FUNCS[cls](rng, ctx, work)
            except Exception as exc:  # noqa: BLE001 - an attack that crashes the harness is not "blocked"
                variant, params = "harness_exception", {}
                res = _res(False, "harness", ["E_HARNESS_EXCEPTION"], error=f"{type(exc).__name__}: {exc}"[:200])
            ledger.append({
                "index": i,
                "class": cls,
                "variant": variant,
                "params": params,
                "blocked": res["blocked"],
                "detector": res["detector"],
                "codes": res["codes"],
                "observed": res["observed"],
            })
            shutil.rmtree(work, ignore_errors=True)
        probes = _informational_probes(ctx, root)
    finally:
        if tmp_owner:
            shutil.rmtree(tmp_owner, ignore_errors=True)

    counts = {c: 0 for c in ATTACK_CLASSES}
    blocked_by = {c: 0 for c in ATTACK_CLASSES}
    for e in ledger:
        counts[e["class"]] += 1
        if e["blocked"]:
            blocked_by[e["class"]] += 1
    blocked = sum(1 for e in ledger if e["blocked"])
    escapes = len(ledger) - blocked
    digest = sha256_hex(canonical_json_bytes({
        "fuzz_version": FUZZ_VERSION,
        "seed": seed,
        "utc_hour": utc_hour,
        "attacks": ledger,
    }))
    return {
        "fuzz_version": FUZZ_VERSION,
        "seed": seed,
        "utc_hour": utc_hour,
        "planned_attacks": total,
        "total_attacks": len(ledger),
        "blocked": blocked,
        "escapes": escapes,
        "attack_counts_by_class": counts,
        "blocked_by_class": blocked_by,
        "layer2_digest": digest,
        "ledger": ledger,
        "informational_probes": probes,
        "runtime": {"python": platform.python_version()},
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="idemcore-fr-fuzz",
                                 description="Reproduce a seeded Flight Recorder adversarial fuzz wave offline.")
    ap.add_argument("--seed", help="16-hex seed (default: derived from --utc-hour or the current UTC hour)")
    ap.add_argument("--utc-hour", help='UTC hour label, e.g. "2026-12-24T22Z"')
    ap.add_argument("--json", action="store_true", help="print the full ledger JSON")
    ap.add_argument("--out", help="write the full ledger JSON to this file")
    args = ap.parse_args(argv)
    utc_hour = args.utc_hour
    if args.seed:
        seed = normalize_seed(args.seed)
    else:
        utc_hour = utc_hour or utc_hour_now()
        seed = derive_seed(utc_hour)
    res = run_wave(seed, utc_hour=utc_hour)
    if args.out:
        Path(args.out).write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(json.dumps({k: v for k, v in res.items() if k != "ledger"}, indent=2, sort_keys=True))
    return 0 if res["escapes"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

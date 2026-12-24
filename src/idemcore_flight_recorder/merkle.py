# SPDX-License-Identifier: Apache-2.0
"""Domain-separated SHA-256 Merkle tree and signed idemcore-audit-root/r1 records."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from .crypto import SignerKey, verify_domain_signature

AUDIT_ROOT_VERSION = "idemcore-audit-root/r1"
AUDIT_ROOT_DOMAIN = b"idemcore-audit-root/r1\n"

_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"


def hash_leaf(data: bytes) -> str:
    return hashlib.sha256(_LEAF_PREFIX + data).hexdigest()


def hash_node(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(_NODE_PREFIX + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


@dataclass(frozen=True)
class MerkleProofStep:
    sibling: str
    position: str  # "left" or "right"


def compute_merkle_root(leaf_hashes: list[str]) -> str:
    """Compute domain-separated Merkle root from ordered hex leaf hashes."""
    if not leaf_hashes:
        return hashlib.sha256(b"idemcore-empty-tree").hexdigest()
    level = list(leaf_hashes)
    while len(level) > 1:
        nxt: list[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(hash_node(left, right))
        level = nxt
    return level[0]


def build_inclusion_proof(leaf_hashes: list[str], index: int) -> list[dict[str, str]]:
    """Build Merkle inclusion proof for leaf at index."""
    if index < 0 or index >= len(leaf_hashes):
        raise IndexError(f"leaf index {index} out of range for {len(leaf_hashes)} leaves")
    proof: list[dict[str, str]] = []
    level = list(leaf_hashes)
    idx = index
    while len(level) > 1:
        if idx % 2 == 0:
            sib_idx = idx + 1 if idx + 1 < len(level) else idx
            proof.append({"position": "right", "sibling": level[sib_idx]})
        else:
            proof.append({"position": "left", "sibling": level[idx - 1]})
        nxt: list[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(hash_node(left, right))
        level = nxt
        idx //= 2
    return proof


def verify_inclusion_proof(leaf_hash: str, proof: list[dict[str, str]], expected_root: str) -> bool:
    cur = leaf_hash
    for step in proof:
        pos = step.get("position")
        sib = step.get("sibling")
        if pos not in ("left", "right") or not isinstance(sib, str) or len(sib) != 64:
            return False
        cur = hash_node(sib, cur) if pos == "left" else hash_node(cur, sib)
    return cur == expected_root


def build_signed_audit_root(
    *,
    signer: SignerKey,
    session_id: str,
    anchor_type: str,  # "checkpoint" or "session_close"
    seq_start: int,
    seq_end: int,
    total_requests: int,
    leaf_hashes: list[str],
    last_event_hash: str,
    created_at_unix: int,
    prev_anchor_hash: str | None = None,
) -> dict[str, Any]:
    """Create a signed idemcore-audit-root/r1 object."""
    if anchor_type not in ("checkpoint", "session_close"):
        raise ValueError("anchor_type must be 'checkpoint' or 'session_close'")
    body: dict[str, Any] = {
        "anchor_type": anchor_type,
        "created_at_unix": int(created_at_unix),
        "event_count": len(leaf_hashes),
        "key_id": signer.key_id,
        "last_event_hash": last_event_hash,
        "merkle_root": compute_merkle_root(leaf_hashes),
        "prev_anchor_hash": prev_anchor_hash or ("0" * 64),
        "schema_version": AUDIT_ROOT_VERSION,
        "seq_end": int(seq_end),
        "seq_start": int(seq_start),
        "session_id": session_id,
        "total_requests": int(total_requests),
    }
    sig = signer.sign_domain(AUDIT_ROOT_DOMAIN, body)
    return {**body, "signature": sig}


def verify_signed_audit_root(
    root_obj: dict[str, Any],
    *,
    public_key_b64url: str,
    expected_key_id: str,
) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if root_obj.get("schema_version") != AUDIT_ROOT_VERSION:
        errors.append(f"unexpected schema_version: {root_obj.get('schema_version')!r}")
    if root_obj.get("key_id") != expected_key_id:
        errors.append(f"key_id mismatch: {root_obj.get('key_id')!r} != {expected_key_id!r}")
    sig = root_obj.get("signature")
    if not isinstance(sig, str) or not sig:
        errors.append("missing signature on audit root")
        return False, errors
    unsigned = {k: v for k, v in root_obj.items() if k != "signature"}
    ok, err = verify_domain_signature(
        domain_prefix=AUDIT_ROOT_DOMAIN,
        payload_obj=unsigned,
        signature_b64url=sig,
        public_key_b64url=public_key_b64url,
    )
    if not ok:
        errors.append(err or "audit root signature invalid")
    return len(errors) == 0, errors

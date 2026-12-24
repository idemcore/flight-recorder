# SPDX-License-Identifier: Apache-2.0
"""Key registry / revocation policy (R9) and immutable-anchor split-view check (R10).

Both checks are opt-in so archived bundles without a key registry or without an external
immutable anchor reference keep verifying exactly as before:

* R9 - key registry + revocation epoch. A registry lists the signing keys an auditor trusts.
  A key may carry a revocation epoch ``E`` (``revoked_after_anchor``, unix seconds): receipts and
  anchors signed by that key are accepted only when the anchor that commits them was written
  strictly before ``E``. The anchor time is taken from the signed anchor (``created_at_unix``),
  never from the receipt's own ``timestamp_unix``, so backdating a receipt does not help. A key
  that is not in the registry (rogue key) is rejected. Every rejection is fail-closed.
* R10 - equivocation / split-view. A compromised gateway can sign two internally consistent
  histories that disagree on ``response_digest`` for the same ``(session_id, seq)``. Each view
  verifies on its own; the offline verifier catches the fork by comparing the bundle's signed
  anchors with the anchors committed to the immutable anchor store.

Registry format (``idemcore-fr-key-registry/r1``)::

    {"schema_version": "idemcore-fr-key-registry/r1",
     "keys": [{"key_id": "ed25519:...", "public_key_b64url": "...",
               "revoked_after_anchor": 1766000000}]}

``revoked_after_anchor`` may be omitted or null for a key that is still active.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from .crypto import b64url_decode, key_id_from_public_bytes
from .strict_json import StrictJsonError, canonical_json_bytes, loads_strict_json

REGISTRY_VERSION = "idemcore-fr-key-registry/r1"
REGISTRY_FILENAME = "key_registry.json"


def _read_json(path: Path, label: str) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise StrictJsonError("E_INVALID_JSON", f"{label}: invalid UTF-8 ({exc.reason})") from exc
    return loads_strict_json(text, root_label=label)


def parse_key_registry(obj: Any) -> tuple[dict[str, dict[str, Any]] | None, list[str]]:
    """Validate a registry object. Returns (keys_by_id, errors); keys_by_id is None when invalid."""
    errors: list[str] = []
    if not isinstance(obj, dict):
        return None, ["key registry: not a JSON object"]
    if obj.get("schema_version") != REGISTRY_VERSION:
        errors.append(f"key registry: unexpected schema_version {obj.get('schema_version')!r}")
    keys = obj.get("keys")
    if not isinstance(keys, list) or not keys:
        errors.append("key registry: 'keys' must be a non-empty list")
        return None, errors
    out: dict[str, dict[str, Any]] = {}
    for i, k in enumerate(keys):
        if not isinstance(k, dict):
            errors.append(f"key registry: keys[{i}] is not an object")
            continue
        kid = k.get("key_id")
        pub = k.get("public_key_b64url")
        if not isinstance(kid, str) or not isinstance(pub, str):
            errors.append(f"key registry: keys[{i}] missing key_id/public_key_b64url")
            continue
        try:
            pub_bytes = b64url_decode(pub)
        except Exception:  # noqa: BLE001
            errors.append(f"key registry: keys[{i}] public key is not base64url")
            continue
        if len(pub_bytes) != 32 or key_id_from_public_bytes(pub_bytes) != kid:
            errors.append(f"key registry: keys[{i}] key_id does not match its public key")
            continue
        rev = k.get("revoked_after_anchor")
        if rev is not None and (not isinstance(rev, int) or isinstance(rev, bool) or rev < 0):
            errors.append(f"key registry: keys[{i}] revoked_after_anchor must be a non-negative integer")
            continue
        if kid in out:
            errors.append(f"key registry: duplicate key_id {kid}")
            continue
        out[kid] = {"key_id": kid, "public_key_b64url": pub, "revoked_after_anchor": rev}
    if errors:
        return None, errors
    return out, []


def load_key_registry(source: Any) -> tuple[dict[str, dict[str, Any]] | None, list[str]]:
    """Load a registry from a path, or accept an already-parsed dict. Never raises."""
    try:
        if isinstance(source, dict):
            return parse_key_registry(source)
        p = Path(source)
        if not p.is_file():
            return None, ["key registry: file not found"]
        return parse_key_registry(_read_json(p, "key_registry"))
    except StrictJsonError as exc:
        return None, [f"key registry: {exc.message}"]
    except Exception as exc:  # noqa: BLE001
        return None, [f"key registry: unreadable ({type(exc).__name__})"]


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def check_key_policy(
    registry: dict[str, dict[str, Any]],
    *,
    bundle_key_id: Any,
    bundle_public_key_b64url: Any,
    anchors: list[dict[str, Any]],
    receipts_by_seq: dict[int, tuple[dict[str, Any], str]],
) -> tuple[list[str], list[str]]:
    """Apply the registry to a parsed bundle. Returns (errors, codes). Never raises."""
    errors: list[str] = []
    codes: list[str] = []
    try:
        entry = registry.get(bundle_key_id) if isinstance(bundle_key_id, str) else None
        if entry is None or entry.get("public_key_b64url") != bundle_public_key_b64url:
            errors.append(f"signing key {bundle_key_id!r} is not registered in the key registry (rogue or unknown key)")
            codes.append("E_KEY_NOT_REGISTERED")
            return errors, codes
        epoch = entry.get("revoked_after_anchor")
        if epoch is None:
            return errors, codes

        ordered = sorted(anchors, key=lambda a: a.get("seq_end") if _is_int(a.get("seq_end")) else -1)

        def anchor_time(a: dict[str, Any]) -> int | None:
            t = a.get("created_at_unix")
            return t if _is_int(t) else None

        for a in ordered:
            t = anchor_time(a)
            if t is None:
                errors.append("anchor has no integer created_at_unix; cannot prove it predates the revocation epoch")
                codes.append("E_KEY_REVOCATION_UNPROVEN")
            elif t >= epoch:
                errors.append(
                    f"anchor seq_end={a.get('seq_end')} signed by revoked key {bundle_key_id} at anchor time {t} "
                    f">= revocation epoch {epoch}"
                )
                codes.append("E_KEY_REVOKED")

        for seq in sorted(receipts_by_seq):
            robj, _ = receipts_by_seq[seq]
            covering = None
            for a in ordered:
                end = a.get("seq_end")
                if _is_int(end) and end >= seq:
                    covering = a
                    break
            if covering is None:
                errors.append(f"receipt seq {seq}: no anchor commits this receipt; cannot prove it predates revocation")
                codes.append("E_KEY_REVOCATION_UNPROVEN")
                continue
            t = anchor_time(covering)
            if t is None or t < epoch:
                continue  # unproven anchors already reported; pre-revocation anchors stay valid
            rts = robj.get("timestamp_unix")
            if _is_int(rts) and rts < epoch:
                errors.append(
                    f"receipt seq {seq}: backdated timestamp_unix {rts} < revocation epoch {epoch}, but its anchor "
                    f"was committed at {t} >= {epoch} by revoked key {bundle_key_id}"
                )
                codes.append("E_KEY_REVOKED_BACKDATED")
            else:
                errors.append(
                    f"receipt seq {seq}: signed by revoked key {bundle_key_id}; anchored at {t} >= revocation epoch {epoch}"
                )
                codes.append("E_KEY_REVOKED")
    except Exception as exc:  # noqa: BLE001 - fail closed
        errors.append(f"key policy evaluation error: {type(exc).__name__}")
        codes.append("E_KEY_POLICY_ERROR")
    return errors, codes


def _anchor_digest(obj: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def load_immutable_anchors(anchor_dir: str | Path) -> tuple[list[dict[str, Any]] | None, list[str]]:
    """Read every anchor object stored under an immutable anchor directory (recursive). Never raises."""
    try:
        root = Path(anchor_dir)
        if not root.is_dir():
            return None, ["immutable anchors: directory not found"]
        out: list[dict[str, Any]] = []
        for p in sorted(root.rglob("*.json")):
            obj = _read_json(p, p.name)
            if isinstance(obj, dict):
                out.append(obj)
        if not out:
            return None, ["immutable anchors: no anchor objects found"]
        return out, []
    except StrictJsonError as exc:
        return None, [f"immutable anchors: {exc.message}"]
    except Exception as exc:  # noqa: BLE001
        return None, [f"immutable anchors: unreadable ({type(exc).__name__})"]


def check_split_view(
    *,
    bundle_anchors: list[dict[str, Any]],
    receipts_by_seq: dict[int, tuple[dict[str, Any], str]],
    immutable_anchors: list[dict[str, Any]],
    session_ids: set[str],
) -> tuple[list[str], list[str]]:
    """Compare a bundle's signed anchors with the immutable anchor store. Never raises."""
    errors: list[str] = []
    codes: list[str] = []
    try:
        trusted = [a for a in immutable_anchors if a.get("session_id") in session_ids]
        if not trusted:
            errors.append("no immutable anchor committed for this session; split-view check cannot be satisfied")
            codes.append("E_ANCHOR_REFERENCE_MISSING")
            return errors, codes
        trusted_digests = {_anchor_digest(a) for a in trusted}
        bundle_digests = {_anchor_digest(a) for a in bundle_anchors}
        foreign = bundle_digests - trusted_digests
        if foreign:
            errors.append(
                f"{len(foreign)} bundle anchor(s) are not committed in the immutable anchor store "
                "(split-view / equivocation: signed history differs from the anchored history)"
            )
            codes.append("E_SPLIT_VIEW_EQUIVOCATION")
        # Two distinct anchored roots for the same (session_id, seq_end) are themselves an anchored fork.
        seen: dict[tuple[Any, Any], set[str]] = {}
        for a in trusted:
            seen.setdefault((a.get("session_id"), a.get("seq_end")), set()).add(str(a.get("merkle_root")))
        if any(len(v) > 1 for v in seen.values()):
            errors.append("immutable anchor store holds conflicting roots for the same (session_id, seq_end)")
            codes.append("E_SPLIT_VIEW_EQUIVOCATION")
        if not bundle_anchors:
            errors.append("bundle has no valid anchors to compare with the immutable anchor store")
            codes.append("E_SPLIT_VIEW_EQUIVOCATION")
    except Exception as exc:  # noqa: BLE001 - fail closed
        errors.append(f"split-view evaluation error: {type(exc).__name__}")
        codes.append("E_SPLIT_VIEW_ERROR")
    return errors, codes


def find_equivocation(receipt_views: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return (session_id, seq) pairs for which receipts disagree on response_digest."""
    groups: dict[tuple[Any, Any], set[Any]] = {}
    for r in receipt_views:
        if isinstance(r, dict):
            groups.setdefault((r.get("session_id"), r.get("seq")), set()).add(r.get("response_digest"))
    return [
        {"session_id": s, "seq": q, "distinct_response_digests": len(d)}
        for (s, q), d in sorted(groups.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1])))
        if len(d) > 1
    ]

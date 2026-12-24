#!/usr/bin/env python3
"""Recompute the B5 Tier (d) same-model comparison digests from same_model_comparison.json.

Uses the Python standard library. Checks, for each mode (raw, chat_template):
  1. input_token_ids_sha256  = SHA-256 of the compact JSON array of input_token_ids
  2. output_token_ids_sha256 = SHA-256 of the compact JSON array of output_token_ids
  3. response_utf8_sha256    = SHA-256 of the UTF-8 bytes of output_text
  4. response_utf8_bytes     = length of those UTF-8 bytes
  5. comparison_response_digest = SHA-256 of the canonical JSON of
     {model, mode, input_token_ids_sha256, output_token_ids_sha256, response_utf8_sha256, response_utf8_bytes}
  6. the signed receipts in the bundled Level-C bundles carry the signed digests listed here
Exit code 0 and "COMPARISON RESULT: PASS" when every check holds.
"""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUNDLES = HERE.parent


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compact_ids(ids) -> str:
    return sha(json.dumps(list(ids), separators=(",", ":")).encode("utf-8"))


def main() -> int:
    doc = json.loads((HERE / "same_model_comparison.json").read_text(encoding="utf-8"))
    fail = 0
    for mode, m in sorted(doc["modes"].items()):
        tb = m["output_text"].encode("utf-8")
        checks = {
            "input_token_ids_sha256": compact_ids(m["input_token_ids"]) == m["input_token_ids_sha256"],
            "output_token_ids_sha256": compact_ids(m["output_token_ids"]) == m["output_token_ids_sha256"],
            "response_utf8_sha256": sha(tb) == m["response_utf8_sha256"],
            "response_utf8_bytes": len(tb) == m["response_utf8_bytes"],
            "token_counts": len(m["input_token_ids"]) == m["input_token_count"] and len(m["output_token_ids"]) == m["output_token_count"],
        }
        body = {
            "model": doc["model"],
            "mode": mode,
            "input_token_ids_sha256": compact_ids(m["input_token_ids"]),
            "output_token_ids_sha256": compact_ids(m["output_token_ids"]),
            "response_utf8_sha256": sha(tb),
            "response_utf8_bytes": len(tb),
        }
        checks["comparison_response_digest"] = sha(canon(body)) == m["comparison_response_digest"]
        ok = all(checks.values())
        fail += 0 if ok else 1
        print(f"{mode}: {m['input_token_count']} -> {m['output_token_count']} tokens, comparison_response_digest {m['comparison_response_digest']} " + ("OK" if ok else "FAILED " + json.dumps(checks)))
    for name, s in sorted(doc["signed_bundles"].items()):
        b = BUNDLES / Path(s["bundle"]).name
        r1 = json.loads((b / "receipts" / "receipt-0001.json").read_text(encoding="utf-8"))
        r2 = json.loads((b / "receipts" / "receipt-0002.json").read_text(encoding="utf-8"))
        ok = (
            r1["session_id"] == s["session_id"]
            and r1["request_digest"] == s["signed_request_digest"]
            and r1["response_digest"] == s["signed_response_digest_receipt_0001"]
            and r2["response_digest"] == s["signed_response_digest_receipt_0002"]
        )
        fail += 0 if ok else 1
        print(f"signed bundle {name}: session {s['session_id']} " + ("OK" if ok else "FAILED"))
    if fail == 0 and doc.get("status") == "PASS" and doc.get("verdict") == "BIT-EXACT":
        print("COMPARISON RESULT: PASS (BIT-EXACT)")
        return 0
    print("COMPARISON RESULT: FAIL")
    return 1


if __name__ == "__main__":
    sys.exit(main())

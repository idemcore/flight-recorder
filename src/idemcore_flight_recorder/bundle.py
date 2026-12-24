# SPDX-License-Identifier: Apache-2.0
"""Level-C Independent Auditor Package generator (Hardening #3)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

from .crypto import sha256_hex
from .gateway import FlightRecorderGateway
from .strict_json import canonical_json_bytes


def export_auditor_bundle(
    *,
    gateway: FlightRecorderGateway,
    local_trace: list[dict[str, Any]],
    output_dir: str | Path,
    cross_target_replay: dict[str, Any] | None = None,
) -> Path:
    """Export a self-contained Level-C Independent Auditor Package with MANIFEST.sha256 and 1-command verify.sh."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    receipts_dir = out / "receipts"
    anchors_dir = out / "anchors"
    receipts_dir.mkdir(exist_ok=True)
    anchors_dir.mkdir(exist_ok=True)

    (out / "public_key.json").write_bytes(canonical_json_bytes(gateway.signer.public_key_record()) + b"\n")

    for rcpt in gateway.receipts:
        seq = int(rcpt["seq"])
        (receipts_dir / f"receipt-{seq:04d}.json").write_bytes(canonical_json_bytes(rcpt) + b"\n")

    chain_lines = [canonical_json_bytes(ev).decode("utf-8") for ev in gateway.audit_events]
    (out / "audit_chain.jsonl").write_text("\n".join(chain_lines) + ("\n" if chain_lines else ""), encoding="utf-8")

    for idx, root_obj in enumerate(gateway.anchors, start=1):
        atype = root_obj.get("anchor_type", "anchor")
        seq_end = int(root_obj.get("seq_end", 0))
        (anchors_dir / f"{idx:04d}-{atype}-seq{seq_end:04d}.json").write_bytes(
            canonical_json_bytes(root_obj) + b"\n"
        )

    anchor_meta = {
        "backend_kind": gateway.anchor_writer.backend_kind,
        "remote_worm": gateway.anchor_writer.remote_worm,
        "anchor_receipts": [
            {
                "anchor_id": ar.anchor_id,
                "backend_kind": ar.backend_kind,
                "bytes_written": ar.bytes_written,
                "object_key": ar.object_key,
                "remote_worm": ar.remote_worm,
                "retention_locked": ar.retention_locked,
                "retention_rule": ar.retention_rule,
                "sha256": ar.sha256,
            }
            for ar in gateway.anchor_receipts
        ],
        "wrapper_overhead": gateway.overhead.as_dict(),
    }
    (out / "anchor_metadata.json").write_text(
        json.dumps(anchor_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    trace_lines = [canonical_json_bytes(rec).decode("utf-8") for rec in local_trace]
    (out / "local_trace.jsonl").write_text("\n".join(trace_lines) + ("\n" if trace_lines else ""), encoding="utf-8")

    if cross_target_replay is not None:
        (out / "cross_target_replay.json").write_text(
            json.dumps(cross_target_replay, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    verify_sh = "\n".join([
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "BUNDLE_DIR=\"$(cd \"$(dirname \"${BASH_SOURCE[0]}\")\" && pwd)\"",
        "echo \"=== 1. Checking MANIFEST.sha256 ===\"",
        "(cd \"$BUNDLE_DIR\" && sha256sum -c MANIFEST.sha256)",
        "echo \"=== 2. Running idemcore-fr-verify (strict JSON, Ed25519, Merkle proofs, anchors) ===\"",
        "PYTHON_BIN=\"${IDEMCORE_FR_PYTHON:-python3}\"",
        "\"$PYTHON_BIN\" -m idemcore_flight_recorder.verifier \"$BUNDLE_DIR\" --json",
    ]) + "\n"
    vsh_path = out / "verify.sh"
    vsh_path.write_text(verify_sh, encoding="utf-8")
    os.chmod(vsh_path, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)

    readme = (
        "# Idemcore Flight Recorder — Level-C Independent Auditor Package\n\n"
        f"Session: `{gateway.session_id}`\n"
        f"Anchor backend: `{gateway.anchor_writer.backend_kind}` (remote_worm={gateway.anchor_writer.remote_worm})\n\n"
        "## Boundary note\n"
        "Inference-layer flight recording complements (does not replace) policy engines, tool gateways, sandboxing, or access control.\n\n"
        "## One-command offline verification\n"
        "```bash\n./verify.sh\n```\n\n"
        "## Independent cross-target replay\n"
        "Published format-v2 cross-hardware logs can be re-verified offline with `idemcore-verify`:\n"
        "```bash\npython3 -m idemcore_verify samples/n1-v1.0-qwen3.8-27b\n```\n"
    )
    (out / "README_AUDIT.md").write_text(readme, encoding="utf-8")

    manifest_entries: list[str] = []
    for p in sorted(out.rglob("*")):
        if p.is_file() and p.name != "MANIFEST.sha256":
            rel = p.relative_to(out).as_posix()
            digest = sha256_hex(p.read_bytes())
            manifest_entries.append(f"{digest}  {rel}")
    (out / "MANIFEST.sha256").write_text("\n".join(manifest_entries) + "\n", encoding="utf-8")
    return out

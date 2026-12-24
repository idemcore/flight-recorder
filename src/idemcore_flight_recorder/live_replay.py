# SPDX-License-Identifier: Apache-2.0
"""Reusable Live AMD MI300X Replay runner (ICS-N addendum #8019585689).

Usage:
  idemcore-fr-live-replay --live-replay-url <openai-compatible-endpoint> \
      [--api-key-env IDEMCORE_API_KEY] [--model qwen3.8-27b-idna] \
      [--hardware-label "AMD MI300X"] [--bundle-dir ...] [--scorecard-out ...]

Executes live inference calls through the mandatory Flight Recorder gateway,
persists signed receipts + idemcore-audit-root/r1 into the retention-locked R2 bucket,
and regenerates latest.json + the Level-C Independent Auditor Package.
Public evidence fields only: chip name (AMD MI300X), PASS/FAIL, hashes, Merkle root,
R2 lock proof, and 1-command self-verify. Zero core internals, timings, or spend figures.
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from .anchor import AnchorWriter, LocalImmutableHarnessWriter, R2LockAnchorWriter
from .bundle import export_auditor_bundle
from .crypto import SignerKey, sha256_canonical
from .gateway import FlightRecorderGateway, UpstreamResult
from .verifier import verify_bundle


def run_live_hardware_replay(
    *,
    live_replay_url: str,
    model: str = "qwen3.8-27b-idna",
    hardware_label: str = "AMD MI300X",
    api_key: str | None = None,
    bundle_dir: str | Path,
    scorecard_path: str | Path | None = None,
    anchor_writer: AnchorWriter | None = None,
    http_client: httpx.Client | None = None,
    prompts: list[str] | None = None,
) -> dict[str, Any]:
    """Run live OpenAI-compatible replay through FlightRecorderGateway and verify bit-exact repeatability."""
    endpoint = live_replay_url.rstrip("/")
    if not endpoint.endswith("/chat/completions"):
        endpoint = f"{endpoint}/chat/completions"

    client = http_client or httpx.Client(timeout=60.0)
    headers: dict[str, str] = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    def upstream(payload: dict[str, Any]) -> UpstreamResult:
        resp = client.post(endpoint, headers=headers, json=payload)
        try:
            body = resp.json()
        except Exception:
            body = {"raw_text": resp.text[:400]}
        if 200 <= resp.status_code < 300:
            return UpstreamResult(status="ok", http_status=resp.status_code, body=body)
        if resp.status_code == 403:
            return UpstreamResult(
                status="refused",
                http_status=resp.status_code,
                body=body,
                refusal_reason_code="UPSTREAM_REFUSED",
            )
        return UpstreamResult(
            status="failed",
            http_status=resp.status_code,
            body=body,
            error_code=f"E_HTTP_{resp.status_code}",
        )

    session_stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    session_id = f"fr-live-gpu-{session_stamp}"
    signer = SignerKey.generate()

    if anchor_writer is None:
        cf_token = os.environ.get("CLOUDFLARE_API_TOKEN", "")
        if cf_token:
            anchor_writer = R2LockAnchorWriter(
                account_id=os.environ.get("IDEMCORE_R2_ACCOUNT_ID", "7fd24dafc2bca70a1a94d723fc75d8ac"),
                bucket=os.environ.get("IDEMCORE_R2_BUCKET", "idemcore-flight-recorder-staging"),
                api_token=cf_token,
                prefix="anchors/",
                verify_lock_on_init=True,
            )
        else:
            anchor_writer = LocalImmutableHarnessWriter(Path(bundle_dir).parent / "local-anchors")

    gw = FlightRecorderGateway(
        session_id=session_id,
        signer=signer,
        anchor_writer=anchor_writer,
        upstream=upstream,
        checkpoint_every=2,
        fail_closed_on_anchor=True,
        published_model=model,
    )

    test_prompts = prompts or [
        "Verify deterministic expense policy check for vendor Acme Cloud.",
        "Verify deterministic expense policy check for vendor Acme Cloud.",
    ]
    local_trace: list[dict[str, Any]] = []
    response_digests: list[str] = []
    all_http_ok = True

    for prompt in test_prompts:
        status, body, _ = gw.handle_chat_completion(
            {
                "model": model,
                "temperature": 0,
                "messages": [{"role": "user", "content": prompt}],
            }
        )
        if status != 200:
            all_http_ok = False
        rcpt = body.get("idemcore_receipt")
        if rcpt:
            response_digests.append(rcpt["response_digest"])
            local_trace.append(
                {
                    "seq": rcpt["seq"],
                    "outcome": rcpt["outcome"],
                    "request_digest": rcpt["request_digest"],
                    "response_digest": rcpt["response_digest"],
                    "receipt_sha256": body["idemcore_receipt_sha256"],
                }
            )

    final_root, final_anchor_rcpt = gw.close_session()
    r2_lock_proof = None
    if isinstance(anchor_writer, R2LockAnchorWriter):
        rej, code, msg = anchor_writer.probe_delete_rejected(final_anchor_rcpt.object_key)
        r2_lock_proof = {"delete_rejected": rej, "error_code": code, "message": msg}

    identical_replay = len(response_digests) >= 2 and len(set(response_digests)) == 1
    live_summary = {
        "hardware_target": hardware_label,
        "model": model,
        "session_id": session_id,
        "status": "PASS" if (all_http_ok and identical_replay) else "FAIL",
        "calls_recorded": len(local_trace),
        "identical_replay_hashes": identical_replay,
        "response_digests": response_digests,
        "merkle_root": final_root["merkle_root"],
        "anchor_id": final_anchor_rcpt.anchor_id,
        "anchor_sha256": final_anchor_rcpt.sha256,
        "anchor_backend": anchor_writer.backend_kind,
        "retention_rule": final_anchor_rcpt.retention_rule,
        "r2_lock_proof": r2_lock_proof,
        "self_verify_command": "./verify.sh",
    }

    bpath = export_auditor_bundle(
        gateway=gw,
        local_trace=local_trace,
        output_dir=bundle_dir,
        cross_target_replay={"live_hardware_replay": live_summary},
    )
    vrep = verify_bundle(bpath, check_manifest=True)
    live_summary["bundle_verified"] = vrep.ok
    if not vrep.ok:
        live_summary["status"] = "FAIL"

    # Optionally patch existing latest.json scorecard B5 slot cleanly
    if scorecard_path and Path(scorecard_path).exists():
        sc = json.loads(Path(scorecard_path).read_text(encoding="utf-8"))
        sc["live_hardware_replay"] = live_summary
        for s in sc.get("scenarios", []):
            if s.get("id") == "B5":
                s["status"] = live_summary["status"]
                s["evidence_availability"] = vrep.evidence_availability["status"]
                s["evidence_integrity"] = vrep.evidence_integrity["status"]
                s["detail"] = (
                    f"{hardware_label} live replay {live_summary['status']}: {len(local_trace)} signed receipts, "
                    f"Merkle root {final_root['merkle_root'][:16]}..., anchor {final_anchor_rcpt.anchor_id}."
                )
        for k in sc.get("kpis", []):
            if k.get("id") == "kpi_3_cross_target_replay":
                k["live_remote_replay_status"] = live_summary["status"]
        sc["summary_counts"] = {
            "total_scenarios": len(sc.get("scenarios", [])),
            "pass": sum(1 for s in sc.get("scenarios", []) if s["status"] == "PASS"),
            "fail": sum(1 for s in sc.get("scenarios", []) if s["status"] == "FAIL"),
            "pending_hardware_window": sum(1 for s in sc.get("scenarios", []) if s["status"] == "PENDING_HARDWARE_WINDOW"),
            "blocked": sum(1 for s in sc.get("scenarios", []) if s["status"] == "BLOCKED"),
            "unrun": sum(1 for s in sc.get("scenarios", []) if s["status"] == "UNRUN"),
        }
        Path(scorecard_path).write_text(json.dumps(sc, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")

    return live_summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="idemcore-fr-live-replay",
        description="Run live AMD MI300X replay through mandatory Flight Recorder gateway and update Level-C bundle + latest.json.",
    )
    parser.add_argument(
        "--live-replay-url",
        default=os.environ.get("IDEMCORE_LIVE_REPLAY_URL", ""),
        required=not bool(os.environ.get("IDEMCORE_LIVE_REPLAY_URL")),
        help="OpenAI-compatible /v1 or /v1/chat/completions endpoint URL",
    )
    parser.add_argument("--api-key-env", default="IDEMCORE_API_KEY", help="Env var holding optional Bearer API key")
    parser.add_argument("--model", default="qwen3.8-27b-idna", help="Published model identifier")
    parser.add_argument("--hardware-label", default="AMD MI300X", help="Published hardware target label")
    parser.add_argument("--bundle-dir", required=True, help="Output directory for regenerated Level-C auditor bundle")
    parser.add_argument("--scorecard-out", default=None, help="Optional latest.json path to update B5 slot in place")
    args = parser.parse_args(argv)

    api_key = os.environ.get(args.api_key_env) or None
    summary = run_live_hardware_replay(
        live_replay_url=args.live_replay_url,
        model=args.model,
        hardware_label=args.hardware_label,
        api_key=api_key,
        bundle_dir=args.bundle_dir,
        scorecard_path=args.scorecard_out,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

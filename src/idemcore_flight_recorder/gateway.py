# SPDX-License-Identifier: Apache-2.0
"""Mandatory Flight Recorder Inference Gateway (Hardening #2: Complete Capture + Fail-Closed).

Sits outside the agent sandbox on the only allowed egress path:
- Assigns monotonic per-session seq (1, 2, 3...) and counts total_requests.
- Captures 200 OK, failed (4xx/5xx), refused (policy/mandate refusal), and aborted/interrupted calls.
- Issues Ed25519-signed receipts and appends hash-chained audit events (seq, prev_hash, event_hash).
- Anchors signed idemcore-audit-root/r1 roots periodically (checkpoint_every) and on session close.
- FAIL-CLOSED: if receipt signing or anchor commit fails, refuses to return model output (HTTP 503).
- Records ONLY gateway/receipt wrapper overhead (receipt bytes, anchor bytes, wrapper calls) —
  ZERO core compute timings or speed numbers (Rule R0 / D7).
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .anchor import AnchorReceipt, AnchorWriteError, AnchorWriter
from .crypto import SignerKey, sha256_canonical
from .merkle import build_signed_audit_root, hash_leaf
from .strict_json import canonical_json_bytes

RECEIPT_VERSION = "idemcore-fr-receipt/r1"
RECEIPT_DOMAIN = b"idemcore-fr-receipt/r1\n"
GENESIS_HASH = "0" * 64


@dataclass
class UpstreamResult:
    status: str  # "ok" | "failed" | "refused" | "aborted"
    http_status: int
    body: dict[str, Any]
    refusal_reason_code: str | None = None
    error_code: str | None = None


UpstreamCallable = Callable[[dict[str, Any]], UpstreamResult]


@dataclass
class WrapperOverheadStats:
    """R0/D7-compliant overhead counters: byte sizes and wrapper counts only (ZERO timings/speeds)."""

    wrapper_calls: int = 0
    receipt_count: int = 0
    receipt_bytes_total: int = 0
    audit_event_bytes_total: int = 0
    anchor_count: int = 0
    anchor_bytes_total: int = 0

    def as_dict(self) -> dict[str, Any]:
        avg_receipt = self.receipt_bytes_total // self.receipt_count if self.receipt_count else 0
        avg_anchor = self.anchor_bytes_total // self.anchor_count if self.anchor_count else 0
        return {
            "wrapper_calls": self.wrapper_calls,
            "receipt_count": self.receipt_count,
            "receipt_bytes_total": self.receipt_bytes_total,
            "receipt_bytes_avg": avg_receipt,
            "audit_event_bytes_total": self.audit_event_bytes_total,
            "anchor_count": self.anchor_count,
            "anchor_bytes_total": self.anchor_bytes_total,
            "anchor_bytes_avg": avg_anchor,
            "scope_note": "Gateway/receipt wrapper metadata size and call counts only; excludes model compute.",
        }


class FlightRecorderGateway:
    """Stateful mandatory inference gateway for one or more recorded agent sessions."""

    def __init__(
        self,
        *,
        session_id: str,
        signer: SignerKey,
        anchor_writer: AnchorWriter,
        upstream: UpstreamCallable,
        checkpoint_every: int = 2,
        fail_closed_on_anchor: bool = True,
        published_model: str = "qwen3.8-27b-idna",
    ) -> None:
        self.session_id = session_id
        self.signer = signer
        self.anchor_writer = anchor_writer
        self.upstream = upstream
        self.checkpoint_every = max(1, int(checkpoint_every))
        self.fail_closed_on_anchor = fail_closed_on_anchor
        self.published_model = published_model

        self.total_requests: int = 0
        self.seq: int = 0
        self.prev_hash: str = GENESIS_HASH
        self.receipts: list[dict[str, Any]] = []
        self.audit_events: list[dict[str, Any]] = []
        self.leaf_hashes: list[str] = []
        self.anchors: list[dict[str, Any]] = []
        self.anchor_receipts: list[AnchorReceipt] = []
        self.prev_anchor_hash: str = GENESIS_HASH
        self.overhead = WrapperOverheadStats()
        self._fail_next_sign = False

    def inject_signing_failure_once(self) -> None:
        self._fail_next_sign = True

    def _build_and_sign_receipt(
        self,
        *,
        seq: int,
        request_id: str,
        model: str,
        outcome: str,
        http_status: int,
        request_digest: str,
        response_digest: str,
        refusal_reason_code: str | None = None,
        error_code: str | None = None,
    ) -> dict[str, Any]:
        if self._fail_next_sign:
            self._fail_next_sign = False
            raise RuntimeError("simulated external receipt signer interruption")
        receipt_body: dict[str, Any] = {
            "error_code": error_code or "",
            "http_status": int(http_status),
            "key_id": self.signer.key_id,
            "model": model,
            "outcome": outcome,
            "receipt_id": f"rcpt-{self.session_id}-{seq:04d}",
            "receipt_version": RECEIPT_VERSION,
            "refusal_reason_code": refusal_reason_code or "",
            "request_digest": request_digest,
            "request_id": request_id,
            "response_digest": response_digest,
            "seq": int(seq),
            "session_id": self.session_id,
            "timestamp_unix": int(time.time()),
        }
        sig = self.signer.sign_domain(RECEIPT_DOMAIN, receipt_body)
        return {**receipt_body, "signature": sig}

    def _commit_anchor(self, anchor_type: str) -> tuple[dict[str, Any], AnchorReceipt]:
        root_obj = build_signed_audit_root(
            signer=self.signer,
            session_id=self.session_id,
            anchor_type=anchor_type,
            seq_start=1 if self.seq > 0 else 0,
            seq_end=self.seq,
            total_requests=self.total_requests,
            leaf_hashes=self.leaf_hashes,
            last_event_hash=self.prev_hash,
            created_at_unix=int(time.time()),
            prev_anchor_hash=self.prev_anchor_hash,
        )
        idx = len(self.anchors) + 1
        key = f"{self.session_id}/{idx:04d}-{anchor_type}-seq{self.seq:04d}.json"
        anchor_rcpt = self.anchor_writer.write_anchor(key, root_obj)
        self.anchors.append(root_obj)
        self.anchor_receipts.append(anchor_rcpt)
        self.prev_anchor_hash = anchor_rcpt.sha256
        self.overhead.anchor_count += 1
        self.overhead.anchor_bytes_total += anchor_rcpt.bytes_written
        return root_obj, anchor_rcpt

    def close_session(self) -> tuple[dict[str, Any], AnchorReceipt]:
        """Publish final signed idemcore-audit-root/r1 on session close (D8)."""
        return self._commit_anchor("session_close")

    def handle_chat_completion(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any], dict[str, str]]:
        """Process one OpenAI-compatible /v1/chat/completions call with mandatory receipting."""
        self.total_requests += 1
        self.overhead.wrapper_calls += 1
        next_seq = self.seq + 1
        request_id = f"req-{self.session_id}-{next_seq:04d}-{uuid.uuid4().hex[:8]}"
        model = str(payload.get("model") or self.published_model)
        req_digest = sha256_canonical(payload)

        # Call upstream inference (may succeed, fail, refuse, or abort/raise).
        try:
            up = self.upstream(payload)
        except Exception as exc:
            up = UpstreamResult(
                status="aborted",
                http_status=502,
                body={
                    "error": {
                        "type": "upstream_aborted",
                        "code": "E_UPSTREAM_ABORTED",
                        "message": f"upstream inference aborted: {exc}",
                    }
                },
                error_code="E_UPSTREAM_ABORTED",
            )

        resp_digest = sha256_canonical(up.body)

        # Sign receipt (fail-closed if signer fails).
        try:
            receipt = self._build_and_sign_receipt(
                seq=next_seq,
                request_id=request_id,
                model=model,
                outcome=up.status,
                http_status=up.http_status,
                request_digest=req_digest,
                response_digest=resp_digest,
                refusal_reason_code=up.refusal_reason_code,
                error_code=up.error_code,
            )
        except Exception as exc:
            return (
                503,
                {
                    "error": {
                        "type": "flight_recorder_fail_closed",
                        "code": "E_FAIL_CLOSED_RECEIPT_UNAVAILABLE",
                        "message": f"fail-closed: receipt signing interrupted ({exc}); model output withheld",
                    }
                },
                {"X-Idemcore-Fail-Closed": "receipt-signer"},
            )

        receipt_bytes = canonical_json_bytes(receipt)
        receipt_sha = sha256_canonical(receipt)

        event_body = {
            "event_version": "idemcore-fr-event/r1",
            "http_status": int(up.http_status),
            "outcome": up.status,
            "prev_hash": self.prev_hash,
            "receipt_id": receipt["receipt_id"],
            "receipt_sha256": receipt_sha,
            "request_digest": req_digest,
            "response_digest": resp_digest,
            "seq": int(next_seq),
            "session_id": self.session_id,
            "total_requests": int(self.total_requests),
        }
        event_hash = sha256_canonical(event_body)
        event = {**event_body, "event_hash": event_hash}
        event_bytes = canonical_json_bytes(event)
        leaf = hash_leaf(event_bytes)

        # Tentatively append to state; roll back if periodic checkpoint anchor fails (fail-closed).
        need_checkpoint = (next_seq % self.checkpoint_every) == 0
        if need_checkpoint and self.fail_closed_on_anchor:
            saved_seq = self.seq
            saved_prev = self.prev_hash
            self.seq = next_seq
            self.prev_hash = event_hash
            self.leaf_hashes.append(leaf)
            try:
                self._commit_anchor("checkpoint")
            except AnchorWriteError as exc:
                self.seq = saved_seq
                self.prev_hash = saved_prev
                self.leaf_hashes.pop()
                return (
                    503,
                    {
                        "error": {
                            "type": "flight_recorder_fail_closed",
                            "code": "E_FAIL_CLOSED_ANCHOR_UNAVAILABLE",
                            "message": f"fail-closed: external anchor commit interrupted ({exc}); model output withheld",
                        }
                    },
                    {"X-Idemcore-Fail-Closed": "anchor-commit"},
                )
            self.receipts.append(receipt)
            self.audit_events.append(event)
        else:
            self.seq = next_seq
            self.prev_hash = event_hash
            self.receipts.append(receipt)
            self.audit_events.append(event)
            self.leaf_hashes.append(leaf)

        self.overhead.receipt_count += 1
        self.overhead.receipt_bytes_total += len(receipt_bytes)
        self.overhead.audit_event_bytes_total += len(event_bytes)

        # Return response enriched with Idemcore receipt fields (compatible with idemcore-openai-agents==0.1.0).
        out_body = dict(up.body)
        out_body["idemcore_receipt"] = receipt
        out_body["idemcore_receipt_id"] = receipt["receipt_id"]
        out_body["idemcore_receipt_sha256"] = receipt_sha
        headers = {
            "X-Idemcore-Receipt-Id": receipt["receipt_id"],
            "X-Idemcore-Receipt-Sha256": receipt_sha,
            "X-Idemcore-Seq": str(next_seq),
        }
        return up.http_status, out_body, headers


def create_gateway_app(gateway: FlightRecorderGateway) -> FastAPI:
    """Create ASGI FastAPI app exposing OpenAI-compatible /v1/chat/completions."""
    app = FastAPI(title="Idemcore Flight Recorder Mandatory Gateway", version="0.1.0")

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "session_id": gateway.session_id,
            "seq": gateway.seq,
            "total_requests": gateway.total_requests,
            "anchor_backend": gateway.anchor_writer.backend_kind,
        }

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> JSONResponse:
        payload = await request.json()
        status, body, headers = gateway.handle_chat_completion(payload)
        return JSONResponse(status_code=status, content=body, headers=headers)

    return app

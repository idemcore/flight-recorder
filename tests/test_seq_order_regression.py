# SPDX-License-Identifier: Apache-2.0
"""Regression: a reordered / rolled-back local trace (all records present, contents intact) must be detected."""

from idemcore_flight_recorder.anchor import LocalImmutableHarnessWriter
from idemcore_flight_recorder.bundle import export_auditor_bundle
from idemcore_flight_recorder.crypto import SignerKey
from idemcore_flight_recorder.gateway import FlightRecorderGateway, UpstreamResult
from idemcore_flight_recorder.verifier import verify_bundle


def _bundle(tmp_path):
    gw = FlightRecorderGateway(
        session_id="sess-order",
        signer=SignerKey.generate(),
        anchor_writer=LocalImmutableHarnessWriter(tmp_path / "worm"),
        upstream=lambda p: UpstreamResult(status="ok", http_status=200, body={"id": "c", "n": p["step"]}),
        checkpoint_every=2,
    )
    trace = []
    for i in range(1, 6):
        _, body, _ = gw.handle_chat_completion({"model": "qwen3.8-27b-idna", "step": i})
        rcpt = body["idemcore_receipt"]
        trace.append({
            "seq": rcpt["seq"],
            "request_digest": rcpt["request_digest"],
            "response_digest": rcpt["response_digest"],
            "receipt_sha256": body["idemcore_receipt_sha256"],
        })
    gw.close_session()
    return export_auditor_bundle(gateway=gw, local_trace=trace, output_dir=tmp_path / "bundle")


def test_clean_order_still_clean(tmp_path):
    rep = verify_bundle(_bundle(tmp_path))
    assert rep.ok and rep.evidence_integrity["seq_order_violation"] is False


def test_reversed_local_trace_detected(tmp_path):
    b = _bundle(tmp_path)
    lines = (b / "local_trace.jsonl").read_text(encoding="utf-8").splitlines()
    (b / "local_trace.jsonl").write_text("\n".join(reversed(lines)) + "\n", encoding="utf-8")
    rep = verify_bundle(b, check_manifest=False)
    assert rep.ok is False
    assert rep.evidence_integrity["seq_order_violation"] is True
    assert "E_LOCAL_SEQ_ORDER" in rep.check_codes
    assert rep.evidence_availability["status"] == "PASS"


def test_swapped_adjacent_local_records_detected(tmp_path):
    b = _bundle(tmp_path)
    lines = (b / "local_trace.jsonl").read_text(encoding="utf-8").splitlines()
    lines[1], lines[2] = lines[2], lines[1]
    (b / "local_trace.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    rep = verify_bundle(b, check_manifest=False)
    assert rep.evidence_integrity["status"] == "TAMPER_DETECTED"
    assert "E_LOCAL_SEQ_ORDER" in rep.check_codes

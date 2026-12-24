# SPDX-License-Identifier: Apache-2.0
from idemcore_flight_recorder.anchor import LocalImmutableHarnessWriter
from idemcore_flight_recorder.bundle import export_auditor_bundle
from idemcore_flight_recorder.crypto import SignerKey
from idemcore_flight_recorder.gateway import FlightRecorderGateway, UpstreamResult
from idemcore_flight_recorder.verifier import verify_bundle


def _make_clean_bundle(tmp_path):
    signer = SignerKey.generate()
    writer = LocalImmutableHarnessWriter(tmp_path / "worm")

    def upstream(payload: dict) -> UpstreamResult:
        return UpstreamResult(
            status="ok",
            http_status=200,
            body={"id": "cmpl", "choices": [{"message": {"role": "assistant", "content": "step done"}}]},
        )

    gw = FlightRecorderGateway(
        session_id="sess-verify",
        signer=signer,
        anchor_writer=writer,
        upstream=upstream,
        checkpoint_every=2,
    )
    local_trace = []
    for i in range(1, 5):
        _, body, _ = gw.handle_chat_completion({"model": "qwen3.8-27b-idna", "step": i})
        rcpt = body["idemcore_receipt"]
        local_trace.append({
            "seq": rcpt["seq"],
            "request_digest": rcpt["request_digest"],
            "response_digest": rcpt["response_digest"],
            "receipt_sha256": body["idemcore_receipt_sha256"],
        })
    gw.close_session()
    return export_auditor_bundle(gateway=gw, local_trace=local_trace, output_dir=tmp_path / "bundle")


def test_clean_bundle_passes_offline_verifier(tmp_path):
    bdir = _make_clean_bundle(tmp_path)
    rep = verify_bundle(bdir)
    assert rep.ok is True
    assert rep.evidence_availability["status"] == "PASS"
    assert rep.evidence_availability["availability_ratio"] == "4/4"
    assert rep.evidence_integrity["status"] == "CLEAN"
    assert rep.evidence_integrity["tamper_detected"] is False


def test_local_wipe_keeps_availability_pass_and_flags_tamper(tmp_path):
    bdir = _make_clean_bundle(tmp_path)
    (bdir / "local_trace.jsonl").unlink()
    rep = verify_bundle(bdir, check_manifest=False)
    assert rep.ok is False
    assert rep.evidence_availability["status"] == "PASS"
    assert rep.evidence_availability["availability_ratio"] == "4/4"
    assert rep.evidence_integrity["status"] == "TAMPER_DETECTED"
    assert rep.evidence_integrity["missing_seqs"] == [1, 2, 3, 4]


def test_local_edit_and_strict_json_tamper_detected(tmp_path):
    bdir = _make_clean_bundle(tmp_path)
    lines = (bdir / "local_trace.jsonl").read_text(encoding="utf-8").splitlines()
    lines[1] = '{"seq":2,"seq":2,"request_digest":"aa","response_digest":"bb","receipt_sha256":"cc"}'
    (bdir / "local_trace.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    rep = verify_bundle(bdir, check_manifest=False)
    assert rep.ok is False
    assert rep.evidence_availability["status"] == "PASS"
    assert rep.evidence_integrity["tamper_detected"] is True
    assert "E_DUPLICATE_KEY" in rep.check_codes

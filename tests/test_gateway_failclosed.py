# SPDX-License-Identifier: Apache-2.0
from idemcore_flight_recorder.anchor import LocalImmutableHarnessWriter
from idemcore_flight_recorder.crypto import SignerKey
from idemcore_flight_recorder.gateway import FlightRecorderGateway, UpstreamResult


def test_complete_capture_ok_failed_refused_aborted_and_fail_closed(tmp_path):
    signer = SignerKey.generate()
    writer = LocalImmutableHarnessWriter(tmp_path / "anchors")
    mode = {"next": "ok"}

    def upstream(payload: dict) -> UpstreamResult:
        m = mode["next"]
        if m == "ok":
            return UpstreamResult(
                status="ok",
                http_status=200,
                body={"id": "chatcmpl-1", "choices": [{"message": {"role": "assistant", "content": "hello"}}]},
            )
        if m == "failed":
            return UpstreamResult(
                status="failed",
                http_status=500,
                body={"error": {"message": "upstream model error"}},
                error_code="E_UPSTREAM_500",
            )
        if m == "refused":
            return UpstreamResult(
                status="refused",
                http_status=403,
                body={"error": {"message": "policy refused"}},
                refusal_reason_code="POLICY_DENIED",
            )
        raise RuntimeError("connection reset mid-stream")

    gw = FlightRecorderGateway(
        session_id="sess-hc2",
        signer=signer,
        anchor_writer=writer,
        upstream=upstream,
        checkpoint_every=2,
        fail_closed_on_anchor=True,
    )

    s1, b1, _ = gw.handle_chat_completion({"model": "qwen3.8-27b-idna", "messages": [{"role": "user", "content": "hi"}]})
    assert s1 == 200 and b1["idemcore_receipt"]["outcome"] == "ok" and b1["idemcore_receipt"]["seq"] == 1

    mode["next"] = "failed"
    s2, b2, _ = gw.handle_chat_completion({"model": "qwen3.8-27b-idna", "messages": [{"role": "user", "content": "fail"}]})
    assert s2 == 500 and b2["idemcore_receipt"]["outcome"] == "failed" and b2["idemcore_receipt"]["seq"] == 2
    assert len(gw.anchors) == 1

    mode["next"] = "refused"
    s3, b3, _ = gw.handle_chat_completion({"model": "qwen3.8-27b-idna", "messages": [{"role": "user", "content": "refuse"}]})
    assert s3 == 403 and b3["idemcore_receipt"]["outcome"] == "refused" and b3["idemcore_receipt"]["refusal_reason_code"] == "POLICY_DENIED"

    mode["next"] = "ok"
    writer.inject_failure_once()
    s4, b4, h4 = gw.handle_chat_completion({"model": "qwen3.8-27b-idna", "messages": [{"role": "user", "content": "blocked"}]})
    assert s4 == 503
    assert b4["error"]["code"] == "E_FAIL_CLOSED_ANCHOR_UNAVAILABLE"
    assert h4["X-Idemcore-Fail-Closed"] == "anchor-commit"
    assert gw.seq == 3

    mode["next"] = "aborted"
    s5, b5, _ = gw.handle_chat_completion({"model": "qwen3.8-27b-idna", "messages": [{"role": "user", "content": "abort"}]})
    assert s5 == 502 and b5["idemcore_receipt"]["outcome"] == "aborted" and b5["idemcore_receipt"]["seq"] == 4

    mode["next"] = "ok"
    gw.inject_signing_failure_once()
    s6, b6, h6 = gw.handle_chat_completion({"model": "qwen3.8-27b-idna", "messages": [{"role": "user", "content": "nosign"}]})
    assert s6 == 503 and b6["error"]["code"] == "E_FAIL_CLOSED_RECEIPT_UNAVAILABLE"
    assert h6["X-Idemcore-Fail-Closed"] == "receipt-signer"

    gw.close_session()
    assert len(gw.anchors) == 3

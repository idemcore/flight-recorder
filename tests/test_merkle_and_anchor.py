# SPDX-License-Identifier: Apache-2.0
import httpx
import pytest

from idemcore_flight_recorder.anchor import (
    AnchorWriteError,
    LocalImmutableHarnessWriter,
    R2LockAnchorWriter,
    S3LockAnchorWriter,
    TransparencyLogHook,
)
from idemcore_flight_recorder.crypto import SignerKey
from idemcore_flight_recorder.merkle import (
    build_inclusion_proof,
    build_signed_audit_root,
    compute_merkle_root,
    hash_leaf,
    verify_inclusion_proof,
    verify_signed_audit_root,
)


class _DummyHook(TransparencyLogHook):
    def __init__(self) -> None:
        self.submitted: list[str] = []

    def submit(self, anchor_key: str, root_obj: dict) -> dict:
        self.submitted.append(anchor_key)
        return {"log_id": "stub"}


def test_merkle_tree_and_signed_root():
    signer = SignerKey.generate()
    leaves = [hash_leaf(f"event-{i}".encode()) for i in range(5)]
    root_hex = compute_merkle_root(leaves)
    for i, leaf in enumerate(leaves):
        proof = build_inclusion_proof(leaves, i)
        assert verify_inclusion_proof(leaf, proof, root_hex)
    assert not verify_inclusion_proof(hash_leaf(b"forged"), build_inclusion_proof(leaves, 0), root_hex)

    signed = build_signed_audit_root(
        signer=signer,
        session_id="sess-1",
        anchor_type="session_close",
        seq_start=1,
        seq_end=5,
        total_requests=5,
        leaf_hashes=leaves,
        last_event_hash=leaves[-1],
        created_at_unix=1766540000,
    )
    pub = signer.public_key_record()
    ok, errs = verify_signed_audit_root(signed, public_key_b64url=pub["public_key_b64url"], expected_key_id=pub["key_id"])
    assert ok and not errs


def test_local_immutable_harness_writer(tmp_path):
    hook = _DummyHook()
    writer = LocalImmutableHarnessWriter(tmp_path / "anchors", transparency_hook=hook)
    assert writer.backend_kind == "local-harness-not-remote-worm"
    assert writer.remote_worm is False

    rcpt = writer.write_anchor("sess-1/0001.json", {"seq_end": 1})
    assert rcpt.remote_worm is False
    assert rcpt.retention_locked is False
    assert hook.submitted == ["sess-1/0001.json"]

    with pytest.raises(AnchorWriteError):
        writer.write_anchor("sess-1/0001.json", {"seq_end": 2})


def test_r2_lock_anchor_writer_mock():
    stored: dict[str, bytes] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/lock"):
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "result": {
                        "rules": [
                            {
                                "id": "fr-worm-1d",
                                "enabled": True,
                                "prefix": "anchors/",
                                "condition": {"type": "Age", "maxAgeSeconds": 86400},
                            }
                        ]
                    },
                },
            )
        if req.method == "PUT":
            stored[req.url.path] = req.content
            return httpx.Response(200, json={"success": True, "result": {"key": req.url.path}})
        if req.method == "GET":
            return httpx.Response(200, content=stored[req.url.path])
        if req.method == "DELETE":
            return httpx.Response(
                200,
                json={"success": False, "errors": [{"code": 10069, "message": "The object is locked by the bucket policy."}]},
            )
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    writer = R2LockAnchorWriter(account_id="acct", bucket="bkt", api_token="tok", client=client)
    rcpt = writer.write_anchor("sess-1/0001.json", {"seq_end": 1})
    assert rcpt.remote_worm is True
    assert rcpt.retention_locked is True
    assert writer.read_anchor("sess-1/0001.json") == b'{"seq_end":1}'
    rejected, code, _ = writer.probe_delete_rejected("sess-1/0001.json")
    assert rejected is True and code == 10069


def test_s3_lock_anchor_writer_mock():
    stored: dict[str, bytes] = {}
    seen_headers: dict[str, str] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "PUT":
            seen_headers.update({k.lower(): v for k, v in req.headers.items()})
            stored[req.url.path] = req.content
            return httpx.Response(200)
        if req.method == "GET":
            return httpx.Response(200, content=stored[req.url.path])
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    writer = S3LockAnchorWriter(
        endpoint_url="https://s3.example.test",
        bucket="worm-bkt",
        region="us-east-1",
        access_key_id="AKIA",
        secret_access_key="SECRET",
        client=client,
    )
    rcpt = writer.write_anchor("sess-1/0001.json", {"seq_end": 1})
    assert rcpt.remote_worm is True
    assert seen_headers.get("x-amz-object-lock-mode") == "COMPLIANCE"
    assert "x-amz-object-lock-retain-until-date" in seen_headers
    assert writer.read_anchor("sess-1/0001.json") == b'{"seq_end":1}'

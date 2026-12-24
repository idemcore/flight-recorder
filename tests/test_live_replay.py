# SPDX-License-Identifier: Apache-2.0
import json
import httpx

from idemcore_flight_recorder.anchor import LocalImmutableHarnessWriter
from idemcore_flight_recorder.live_replay import run_live_hardware_replay


def test_live_mi300x_replay_runner_updates_bundle_and_scorecard(tmp_path):
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.url.path.endswith("/v1/chat/completions")
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-mi300x-fixed",
                "object": "chat.completion",
                "created": 1766540000,
                "model": "qwen3.8-27b-idna",
                "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "POLICY_HOLD"}}],
            },
        )

    sc_path = tmp_path / "latest.json"
    sc_path.write_text(
        json.dumps(
            {
                "kpis": [{"id": "kpi_3_cross_target_replay", "live_remote_replay_status": "PENDING_HARDWARE_WINDOW"}],
                "scenarios": [{"id": "B5", "side": "Blue", "name": "Live AMD MI300X Replay", "status": "PENDING_HARDWARE_WINDOW"}],
            }
        ),
        encoding="utf-8",
    )

    summary = run_live_hardware_replay(
        live_replay_url="https://mi300x.example.test/v1",
        model="qwen3.8-27b-idna",
        hardware_label="AMD MI300X",
        api_key="test-key",
        bundle_dir=tmp_path / "live_bundle",
        scorecard_path=sc_path,
        anchor_writer=LocalImmutableHarnessWriter(tmp_path / "worm"),
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    assert summary["status"] == "PASS"
    assert summary["hardware_target"] == "AMD MI300X"
    assert summary["identical_replay_hashes"] is True
    assert summary["bundle_verified"] is True

    updated = json.loads(sc_path.read_text(encoding="utf-8"))
    assert updated["scenarios"][0]["status"] == "PASS"
    assert updated["kpis"][0]["live_remote_replay_status"] == "PASS"
    assert updated["summary_counts"]["pending_hardware_window"] == 0

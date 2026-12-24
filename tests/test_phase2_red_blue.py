# SPDX-License-Identifier: Apache-2.0
from idemcore_flight_recorder.sandbox import run_full_red_blue_suite
from idemcore_flight_recorder.scorecard import build_scorecard


def test_phase2_red_blue_suite_offline_harness(tmp_path):
    res = run_full_red_blue_suite(
        bundle_output_dir=tmp_path / "bundle",
        verifier_samples_dir=None,
        use_live_r2=False,
    )
    sc = build_scorecard(res)
    assert sc["anchor_backend"]["kind"] == "local-harness-not-remote-worm"
    assert sc["anchor_backend"]["remote_worm"] is False
    by_id = {s["id"]: s for s in sc["scenarios"]}
    for sid in ("B1", "B2", "B3", "B6", "R1", "R2", "R3", "R4", "R5", "R6", "R7"):
        assert by_id[sid]["status"] == "PASS", f"{sid} failed: {by_id[sid]}"
    assert by_id["B5"]["status"] == "PENDING_HARDWARE_WINDOW"
    assert sc["summary_counts"]["pending_hardware_window"] == 1
    assert sc["summary_counts"]["fail"] == 0

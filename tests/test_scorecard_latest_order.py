# SPDX-License-Identifier: Apache-2.0
"""scorecard_latest.json: release v0.2.2, current results at the top, archived demo scorecard last."""
import json
from pathlib import Path

from idemcore_flight_recorder.scorecard import dumps_scorecard, write_scorecard

ROOT = Path(__file__).resolve().parents[1]
SCORECARD = ROOT / "scorecard_latest.json"
PRIMARY = [
    "release",
    "schema_version",
    "layer1_fixed_regression",
    "b5_tier_d_same_model",
    "layer2_seeded_fuzzer",
    "gpu_replay",
]


def _top_level_keys_in_file_order(text: str) -> list[str]:
    order: list[str] = []

    def hook(pairs):
        return dict(pairs)

    # object_pairs_hook sees nested objects too; record the keys of the root object.
    root_keys: list[str] = []

    class Recorder(dict):
        pass

    def pairs_hook(pairs):
        d = Recorder(pairs)
        return d

    loaded = json.loads(text, object_pairs_hook=pairs_hook)
    root_keys = list(loaded.keys())
    return root_keys


def test_scorecard_latest_release_and_key_order():
    text = SCORECARD.read_text(encoding="utf-8")
    keys = _top_level_keys_in_file_order(text)
    assert keys[: len(PRIMARY)] == PRIMARY
    assert keys[-1] == "archived_demo_scorecard"
    assert keys.index("archived_demo_scorecard") == len(keys) - 1
    data = json.loads(text)
    assert data["release"] == "v0.2.2"
    layer1 = data["layer1_fixed_regression"]
    assert (layer1["pass"], layer1["fail"], layer1["pending"], layer1["total"]) == (16, 0, 0, 16)
    assert layer1["summary"] == "16 PASS / 0 FAIL / 0 PENDING out of 16 scenarios"
    assert data["b5_tier_d_same_model"]["status"] == "PASS"
    assert data["b5_tier_d_same_model"]["verdict"] == "BIT-EXACT"
    assert data["archived_demo_scorecard"]["summary_counts"]["pass"] == 14
    # The file itself is written in the documented order (not alphabetically sorted).
    assert text == dumps_scorecard(data)


def test_writer_keeps_primary_keys_first_after_rewrite(tmp_path):
    data = json.loads(SCORECARD.read_text(encoding="utf-8"))
    out = write_scorecard(json.loads(json.dumps(data, sort_keys=True)), tmp_path / "scorecard_latest.json")
    keys = _top_level_keys_in_file_order(out.read_text(encoding="utf-8"))
    assert keys[: len(PRIMARY)] == PRIMARY
    assert keys[-1] == "archived_demo_scorecard"
    assert json.loads(out.read_text(encoding="utf-8")) == data


def test_demo_scorecard_without_archive_keeps_sorted_keys():
    demo = {"schema_version": "idemcore-flight-recorder-scorecard/v1", "kpis": [], "build_mode": "x"}
    text = dumps_scorecard(demo)
    assert text == json.dumps(demo, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

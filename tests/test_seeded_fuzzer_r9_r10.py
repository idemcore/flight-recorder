# SPDX-License-Identifier: Apache-2.0
"""Layer 2 catalog extension: R9/R10 classes, 8 classes, wave bounds, determinism."""
from __future__ import annotations

import hashlib

from idemcore_flight_recorder.fuzzer import ATTACK_CLASSES, MIN_PER_CLASS, derive_seed, plan_wave, run_wave


def test_eight_classes_including_r9_r10():
    assert len(ATTACK_CLASSES) == 8
    assert "key_revocation_rogue_key" in ATTACK_CLASSES
    assert "gateway_equivocation_split_view" in ATTACK_CLASSES
    assert MIN_PER_CLASS >= 3


def test_wave_bounds_with_eight_classes():
    for i in range(336):
        seed = hashlib.sha256(f"plan-{i}".encode()).hexdigest()[:16]
        total, classes = plan_wave(seed)
        assert 32 <= total <= 50
        assert all(classes.count(c) >= 3 for c in ATTACK_CLASSES)


def test_wave_with_new_classes_deterministic_zero_escape():
    h = "2026-12-25T00Z"
    a = run_wave(derive_seed(h), utc_hour=h)
    b = run_wave(derive_seed(h), utc_hour=h)
    assert a["layer2_digest"] == b["layer2_digest"]
    assert a["escapes"] == 0, [e for e in a["ledger"] if not e["blocked"]]
    assert a["attack_counts_by_class"]["key_revocation_rogue_key"] >= 3
    assert a["attack_counts_by_class"]["gateway_equivocation_split_view"] >= 3

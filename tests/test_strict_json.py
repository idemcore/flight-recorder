# SPDX-License-Identifier: Apache-2.0
import pytest
from idemcore_flight_recorder.strict_json import StrictJsonError, canonical_json_bytes, loads_strict_json


def test_valid_strict_json():
    obj = loads_strict_json('{"a":1,"b":[0,-5,"ok"],"c":true}')
    assert obj == {"a": 1, "b": [0, -5, "ok"], "c": True}
    assert canonical_json_bytes(obj) == b'{"a":1,"b":[0,-5,"ok"],"c":true}'


def test_rejects_duplicate_keys():
    with pytest.raises(StrictJsonError) as exc:
        loads_strict_json('{"seq":1,"seq":2}')
    assert exc.value.code == "E_DUPLICATE_KEY"


def test_rejects_nested_duplicate_keys():
    with pytest.raises(StrictJsonError) as exc:
        loads_strict_json('{"outer":{"amount":150,"amount":151}}')
    assert exc.value.code == "E_DUPLICATE_KEY"


@pytest.mark.parametrize("raw", ['{"n":20.0}', '{"n":1.5e2}', '{"n":15e1}', '{"n":0.1}'])
def test_rejects_float_and_exponent_numbers(raw: str):
    with pytest.raises(StrictJsonError) as exc:
        loads_strict_json(raw)
    assert exc.value.code == "E_NON_INTEGER_NUMBER"


@pytest.mark.parametrize("raw", ['{"n":NaN}', '{"n":Infinity}', '{"n":-Infinity}'])
def test_rejects_nan_and_infinity(raw: str):
    with pytest.raises(StrictJsonError) as exc:
        loads_strict_json(raw)
    assert exc.value.code == "E_INVALID_JSON"

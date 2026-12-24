# SPDX-License-Identifier: Apache-2.0
"""Strict JSON parsing aligned with idemcore-verifier (53a601f).

Rules enforced on raw JSON text before any cryptographic verification:
1. Duplicate object keys at any nesting depth are rejected (E_DUPLICATE_KEY) with JSON paths.
2. Non-integer numbers — including integral floats and exponent notation (20.0, 1.5e2, 15e1) —
   are rejected (E_NON_INTEGER_NUMBER) because canonical JSON allows whole numbers only.
3. NaN, Infinity, and -Infinity are rejected (E_INVALID_JSON).
4. Nesting depth deeper than MAX_JSON_DEPTH (64) is rejected (E_JSON_DEPTH).
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any

MAX_JSON_DEPTH = 64
MAX_SAFE_INT = 2**53 - 1


class StrictJsonError(ValueError):
    """Raised when raw JSON text violates strict canonical input rules."""

    def __init__(self, code: str, message: str, paths: list[str] | None = None) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.paths = paths or []


@dataclass
class StrictJsonResult:
    ok: bool
    value: Any = None
    errors: list[str] = field(default_factory=list)
    codes: list[str] = field(default_factory=list)


def json_depth(text: str) -> int:
    """Return maximum container nesting depth of a JSON document outside strings."""
    depth = 0
    best = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > best:
                best = depth
        elif ch in "}]":
            depth -= 1
    return best


def loads_strict_json(text: str, *, root_label: str = "$") -> Any:
    """Parse raw JSON text strictly, rejecting duplicate keys, floats/exponents, NaN/Inf, deep nesting."""
    if not isinstance(text, str):
        raise StrictJsonError("E_INVALID_JSON", "input is not a string")
    if json_depth(text) > MAX_JSON_DEPTH:
        raise StrictJsonError("E_JSON_DEPTH", f"JSON nesting exceeds {MAX_JSON_DEPTH} levels")

    dup_keys: list[str] = []
    float_tokens: list[str] = []

    def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in items:
            if k in out:
                dup_keys.append(k)
            out[k] = v
        return out

    def _parse_float(token: str) -> float:
        float_tokens.append(token)
        val = float(token)
        if not math.isfinite(val):
            raise StrictJsonError("E_INVALID_JSON", f"{token} is not valid JSON")
        return val

    def _parse_constant(token: str) -> Any:
        raise StrictJsonError("E_INVALID_JSON", f"{token} is not valid JSON")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_float=_parse_float,
            parse_constant=_parse_constant,
        )
    except StrictJsonError:
        raise
    except Exception as exc:
        raise StrictJsonError("E_INVALID_JSON", f"invalid JSON syntax: {exc}") from exc

    if dup_keys:
        unique = sorted(set(dup_keys))
        raise StrictJsonError(
            "E_DUPLICATE_KEY",
            f"duplicate object key(s) in {root_label}: {', '.join(unique)}",
            paths=[f"{root_label}.{k}" for k in unique],
        )

    if float_tokens:
        raise StrictJsonError(
            "E_NON_INTEGER_NUMBER",
            f"non-integer or exponent-form number token(s) in {root_label}: {', '.join(float_tokens)}",
            paths=float_tokens,
        )

    return parsed


def check_strict_json(text: str, *, root_label: str = "$") -> StrictJsonResult:
    """Non-throwing wrapper around loads_strict_json."""
    try:
        val = loads_strict_json(text, root_label=root_label)
        return StrictJsonResult(ok=True, value=val)
    except StrictJsonError as exc:
        return StrictJsonResult(ok=False, errors=[exc.message], codes=[exc.code])


def _assert_canonical_values(obj: Any, path: str = "$") -> None:
    if isinstance(obj, bool) or obj is None or isinstance(obj, str):
        return
    if isinstance(obj, int):
        if abs(obj) > MAX_SAFE_INT:
            raise StrictJsonError("E_UNSAFE_INT", f"integer outside safe range at {path}")
        return
    if isinstance(obj, float):
        raise StrictJsonError("E_NON_INTEGER_NUMBER", f"floating-point number not allowed at {path}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise StrictJsonError("E_INVALID_JSON", f"non-string object key at {path}")
            _assert_canonical_values(v, f"{path}.{k}")
        return
    if isinstance(obj, list):
        for i, v in enumerate(obj):
            _assert_canonical_values(v, f"{path}[{i}]")
        return
    raise StrictJsonError("E_INVALID_JSON", f"unsupported JSON type {type(obj).__name__} at {path}")


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 canonical JSON bytes: sorted keys, compact separators, whole numbers only."""
    _assert_canonical_values(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def canonical_json_str(obj: Any) -> str:
    return canonical_json_bytes(obj).decode("utf-8")

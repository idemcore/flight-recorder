# SPDX-License-Identifier: Apache-2.0
"""Strict JSON parsing aligned with idemcore-verifier PR #26 (53a601f).

Rules enforced on raw JSON text before any cryptographic verification:
1. Duplicate object keys at any nesting depth are rejected (E_DUPLICATE_KEY) with JSON paths.
2. Non-integer numbers — including integral floats and exponent notation (20.0, 1.5e2, 15e1) —
   are rejected (E_NON_INTEGER_NUMBER) because canonical JSON allows whole numbers only.
3. NaN, Infinity, and -Infinity are rejected (E_INVALID_JSON).
4. Nesting depth deeper than MAX_JSON_DEPTH (32, same as idemcore-verifier) is rejected (E_JSON_DEPTH).
5. Input that is not valid UTF-8 is rejected (E_INVALID_UTF8); lone (unpaired) UTF-16 surrogates,
   literal or written as \\uD800-\\uDFFF escapes, in strings or object keys are rejected (E_LONE_SURROGATE).
6. Canonical JSON (RFC 8785) sorts object keys by UTF-16 code units, so supplementary-plane keys
   (encoded as surrogate pairs starting at U+D800) sort before U+E000..U+FFFF keys.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any

MAX_JSON_DEPTH = 32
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


def _has_lone_surrogate(s: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in s)


def _find_lone_surrogates(obj: Any, path: str = "$") -> list[str]:
    found: list[str] = []
    stack: list[tuple[str, Any]] = [(path, obj)]
    while stack:
        p, v = stack.pop()
        if isinstance(v, str):
            if _has_lone_surrogate(v):
                found.append(p)
        elif isinstance(v, dict):
            for k, x in v.items():
                if isinstance(k, str) and _has_lone_surrogate(k):
                    found.append(f"{p}.<key>")
                stack.append((f"{p}.{k}" if isinstance(k, str) else p, x))
        elif isinstance(v, list):
            for i, x in enumerate(v):
                stack.append((f"{p}[{i}]", x))
    return sorted(found)


def loads_strict_json(text: str | bytes, *, root_label: str = "$") -> Any:
    """Parse raw JSON text strictly, rejecting duplicate keys, floats/exponents, NaN/Inf, deep nesting,
    invalid UTF-8 bytes and lone surrogates."""
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StrictJsonError("E_INVALID_UTF8", f"invalid UTF-8 ({exc.reason})") from exc
    if not isinstance(text, str):
        raise StrictJsonError("E_INVALID_JSON", "input is not a string")
    if _has_lone_surrogate(text):
        raise StrictJsonError("E_LONE_SURROGATE", f"lone surrogate in {root_label}")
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

    lone = _find_lone_surrogates(parsed, root_label)
    if lone:
        raise StrictJsonError("E_LONE_SURROGATE", f"lone surrogate in {root_label}", paths=lone)

    return parsed


def check_strict_json(text: str, *, root_label: str = "$") -> StrictJsonResult:
    """Non-throwing wrapper around loads_strict_json."""
    try:
        val = loads_strict_json(text, root_label=root_label)
        return StrictJsonResult(ok=True, value=val)
    except StrictJsonError as exc:
        return StrictJsonResult(ok=False, errors=[exc.message], codes=[exc.code])


def _assert_canonical_values(obj: Any, path: str = "$") -> None:
    if isinstance(obj, str):
        if _has_lone_surrogate(obj):
            raise StrictJsonError("E_LONE_SURROGATE", f"lone surrogate at {path}")
        return
    if isinstance(obj, bool) or obj is None:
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
            if _has_lone_surrogate(k):
                raise StrictJsonError("E_LONE_SURROGATE", f"lone surrogate in object key at {path}")
            _assert_canonical_values(v, f"{path}.{k}")
        return
    if isinstance(obj, list):
        for i, v in enumerate(obj):
            _assert_canonical_values(v, f"{path}[{i}]")
        return
    raise StrictJsonError("E_INVALID_JSON", f"unsupported JSON type {type(obj).__name__} at {path}")


def utf16_sort_key(key: str) -> bytes:
    """RFC 8785 section 3.2.3: object keys are sorted by their UTF-16 code units."""
    return key.encode("utf-16-be")


def _utf16_sorted(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _utf16_sorted(obj[k]) for k in sorted(obj.keys(), key=utf16_sort_key)}
    if isinstance(obj, list):
        return [_utf16_sorted(v) for v in obj]
    return obj


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 canonical JSON bytes (RFC 8785): keys sorted by UTF-16 code units,
    compact separators, whole numbers only, lone surrogates rejected."""
    _assert_canonical_values(obj)
    return json.dumps(_utf16_sorted(obj), sort_keys=False, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def canonical_json_str(obj: Any) -> str:
    return canonical_json_bytes(obj).decode("utf-8")

# SPDX-License-Identifier: Apache-2.0
"""Ed25519 signing and strict verification helpers for Flight Recorder receipts and audit roots.

Strict Ed25519 acceptance is implemented here with the Python standard library only and runs
unconditionally: there is no optional import and no fallback that skips the strict checks.
The acceptance rules follow the strict Ed25519 rules published by B.T (@taheri-h) in
prokura-network/prokura-verify (fixtures/ed25519-strict-vectors.json and docs/nachweis-format.md
section 3.5, Apache-2.0), as also implemented by idemcore-verifier (idemcore_verify.ed25519_strict).
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .strict_json import StrictJsonError, canonical_json_bytes


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_canonical(obj: Any) -> str:
    return sha256_hex(canonical_json_bytes(obj))


# ---------------------------------------------------------------------------
# Strict canonical base64url (RFC 4648 section 5, no padding)
# ---------------------------------------------------------------------------

_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*")


class Base64UrlError(ValueError):
    """Raised when a string is not canonical unpadded base64url."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Decode canonical unpadded base64url.

    Rejects (with an explicit code): '=' padding (E_B64URL_PADDING), any character outside
    [A-Za-z0-9_-] including whitespace, '+', '/' and newlines (E_B64URL_ALPHABET), lengths with
    len % 4 == 1 (E_B64URL_LENGTH), and non-zero trailing bits, i.e. b64url_encode(raw) != text
    (E_B64URL_NON_CANONICAL). Non-string input is E_B64URL_ALPHABET.
    """
    if not isinstance(text, str):
        raise Base64UrlError("E_B64URL_ALPHABET", "base64url value is not a string")
    if "=" in text:
        raise Base64UrlError("E_B64URL_PADDING", "base64url padding '=' is not allowed")
    if _B64URL_RE.fullmatch(text) is None:
        raise Base64UrlError("E_B64URL_ALPHABET", "character outside [A-Za-z0-9_-]")
    if len(text) % 4 == 1:
        raise Base64UrlError("E_B64URL_LENGTH", "invalid base64url length (len % 4 == 1)")
    try:
        raw = base64.urlsafe_b64decode((text + "=" * (-len(text) % 4)).encode("ascii"))
    except Exception as exc:  # pragma: no cover - defensive, alphabet already checked
        raise Base64UrlError("E_B64URL_ALPHABET", f"invalid base64url: {exc}") from exc
    if b64url_encode(raw) != text:
        raise Base64UrlError("E_B64URL_NON_CANONICAL", "non-canonical base64url trailing bits")
    return raw


def key_id_from_public_bytes(pub_bytes: bytes) -> str:
    return f"ed25519:{hashlib.sha256(pub_bytes).hexdigest()[:16]}"


# ---------------------------------------------------------------------------
# Strict Ed25519 acceptance (stdlib only, always on)
# ---------------------------------------------------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)

# y coordinates (sign bit cleared) of the eight points of order 1, 2, 4 or 8 on edwards25519.
_SMALL_ORDER_Y = frozenset({
    1,                                                                   # identity (order 1)
    _P - 1,                                                              # order 2
    0,                                                                   # order 4 (both signs)
    0x05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826,    # order 8 (both signs)
    0x7A03AC9277FDC74EC6CC392CFA53202A0F67100D760B3CBA4FD84D3D706A17C7,    # order 8 (both signs)
})


def _decode_point(enc: bytes) -> tuple[int, int] | None:
    """(x, y) of a canonically encoded edwards25519 point, or None (RFC 8032 section 5.1.3)."""
    n = int.from_bytes(enc, "little")
    sign = n >> 255
    y = n & ((1 << 255) - 1)
    if y >= _P:
        return None
    y2 = y * y % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    x = u * pow(v, _P - 2, _P) % _P
    x = pow(x, (_P + 3) // 8, _P)
    if (v * x * x - u) % _P != 0:
        x = x * _SQRT_M1 % _P
        if (v * x * x - u) % _P != 0:
            return None
    if x == 0 and sign == 1:
        return None
    if x & 1 != sign:
        x = _P - x
    return x, y


def _point_problem(enc: bytes, label: str) -> tuple[str, str] | None:
    y_signed = int.from_bytes(enc, "little")
    y = y_signed & ((1 << 255) - 1)
    if y >= _P:
        return f"E_ED25519_NONCANONICAL_{label}", f"{label}: non-canonical encoding (y >= p)"
    if y in _SMALL_ORDER_Y:
        return f"E_ED25519_SMALL_ORDER_{label}", f"{label}: small-order point"
    if _decode_point(enc) is None:
        return f"E_ED25519_INVALID_POINT_{label}", f"{label}: not a canonical curve point"
    return None


def strict_ed25519_problem(public_key: bytes, signature: bytes) -> tuple[str, str] | None:
    """None if (public_key, signature) passes the strict acceptance rules, else (code, reason).

    1. public key A and signature must be exactly 32 and 64 bytes;
    2. S (last 32 signature bytes, little-endian) must be < L (RFC 8032 section 5.1.7);
    3. A and R (first 32 signature bytes) must be canonical encodings (y < p, no x = 0 with sign
       bit 1) of points on edwards25519;
    4. neither A nor R may be one of the eight small-order points (any sign-bit variant).
    """
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
        return "E_ED25519_PUBKEY_LENGTH", "public key must be 32 bytes"
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        return "E_ED25519_SIGNATURE_LENGTH", "signature must be 64 bytes"
    if int.from_bytes(signature[32:], "little") >= _L:
        return "E_ED25519_S_OUT_OF_RANGE", "non-canonical S (S >= L)"
    problem = _point_problem(bytes(public_key), "A")
    if problem is not None:
        return problem
    problem = _point_problem(bytes(signature[:32]), "R")
    if problem is not None:
        return problem
    return None


def strict_ed25519_verify(public_key: bytes, signature: bytes, message: bytes) -> tuple[bool, str | None, str | None]:
    """Strict Ed25519 verification of raw bytes. Returns (ok, error_code, reason)."""
    problem = strict_ed25519_problem(public_key, signature)
    if problem is not None:
        return False, problem[0], problem[1]
    try:
        Ed25519PublicKey.from_public_bytes(bytes(public_key)).verify(bytes(signature), bytes(message))
        return True, None, None
    except InvalidSignature:
        return False, "E_ED25519_VERIFY_FAILED", "Ed25519 signature verification failed"
    except Exception as exc:
        return False, "E_ED25519_VERIFY_FAILED", f"Ed25519 verification error: {exc}"


@dataclass(frozen=True)
class SignerKey:
    """External Ed25519 signer key held outside the agent sandbox."""

    private_key: Ed25519PrivateKey
    public_bytes: bytes
    key_id: str

    @classmethod
    def generate(cls) -> "SignerKey":
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return cls(private_key=priv, public_bytes=pub, key_id=key_id_from_public_bytes(pub))

    def public_key_record(self) -> dict[str, str]:
        return {
            "key_id": self.key_id,
            "algorithm": "Ed25519",
            "public_key_b64url": b64url_encode(self.public_bytes),
        }

    def sign_domain(self, domain_prefix: bytes, payload_obj: dict[str, Any]) -> str:
        msg = domain_prefix + canonical_json_bytes(payload_obj)
        sig = self.private_key.sign(msg)
        return b64url_encode(sig)


def verify_domain_signature_checked(
    *,
    domain_prefix: bytes,
    payload_obj: dict[str, Any],
    signature_b64url: str,
    public_key_b64url: str,
) -> tuple[bool, str | None, str | None]:
    """Like verify_domain_signature but also returns the explicit error code: (ok, code, reason)."""
    try:
        pub_bytes = b64url_decode(public_key_b64url)
    except Base64UrlError as exc:
        return False, exc.code, f"invalid base64url public key encoding: {exc.message}"
    try:
        sig_bytes = b64url_decode(signature_b64url)
    except Base64UrlError as exc:
        return False, exc.code, f"invalid base64url signature encoding: {exc.message}"

    if len(pub_bytes) != 32:
        return False, "E_ED25519_PUBKEY_LENGTH", "public key must be 32 bytes"
    if len(sig_bytes) != 64:
        return False, "E_ED25519_SIGNATURE_LENGTH", "signature must be 64 bytes"

    # Strict Ed25519 checks are mandatory and unconditional (no optional dependency, no fallback).
    problem = strict_ed25519_problem(pub_bytes, sig_bytes)
    if problem is not None:
        return False, problem[0], f"strict Ed25519 check failed: {problem[1]}"

    try:
        msg = domain_prefix + canonical_json_bytes(payload_obj)
    except (StrictJsonError, UnicodeEncodeError) as exc:
        # Fail closed instead of raising: e.g. integers outside the IEEE-754 safe range
        # (E_UNSAFE_INT) or lone-surrogate strings cannot be canonicalized.
        return False, getattr(exc, "code", "E_INVALID_JSON"), f"payload cannot be canonicalized: {exc}"
    ok, code, reason = strict_ed25519_verify(pub_bytes, sig_bytes, msg)
    return ok, code, reason


def verify_domain_signature(
    *,
    domain_prefix: bytes,
    payload_obj: dict[str, Any],
    signature_b64url: str,
    public_key_b64url: str,
) -> tuple[bool, str | None]:
    """Verify Ed25519 signature with mandatory strict acceptance rules (fail closed)."""
    ok, _code, reason = verify_domain_signature_checked(
        domain_prefix=domain_prefix,
        payload_obj=payload_obj,
        signature_b64url=signature_b64url,
        public_key_b64url=public_key_b64url,
    )
    return ok, reason

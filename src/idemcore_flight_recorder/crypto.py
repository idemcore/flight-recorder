# SPDX-License-Identifier: Apache-2.0
"""Ed25519 signing and strict verification helpers for Flight Recorder receipts and audit roots."""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .strict_json import canonical_json_bytes

try:
    from idemcore_verify.ed25519_strict import strict_problem as _strict_ed25519_problem
except ImportError:  # pragma: no cover
    _strict_ed25519_problem = None


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_canonical(obj: Any) -> str:
    return sha256_hex(canonical_json_bytes(obj))


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def key_id_from_public_bytes(pub_bytes: bytes) -> str:
    return f"ed25519:{hashlib.sha256(pub_bytes).hexdigest()[:16]}"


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


def verify_domain_signature(
    *,
    domain_prefix: bytes,
    payload_obj: dict[str, Any],
    signature_b64url: str,
    public_key_b64url: str,
) -> tuple[bool, str | None]:
    """Verify Ed25519 signature with strict acceptance rules (ed25519_strict)."""
    try:
        pub_bytes = b64url_decode(public_key_b64url)
        sig_bytes = b64url_decode(signature_b64url)
    except Exception as exc:
        return False, f"invalid base64url encoding: {exc}"

    if len(pub_bytes) != 32:
        return False, "public key must be 32 bytes"
    if len(sig_bytes) != 64:
        return False, "signature must be 64 bytes"

    if _strict_ed25519_problem is not None:
        problem = _strict_ed25519_problem(pub_bytes, sig_bytes)
        if problem is not None:
            return False, f"strict Ed25519 check failed: {problem}"

    msg = domain_prefix + canonical_json_bytes(payload_obj)
    try:
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(sig_bytes, msg)
        return True, None
    except InvalidSignature:
        return False, "Ed25519 signature verification failed"
    except Exception as exc:
        return False, f"Ed25519 verification error: {exc}"

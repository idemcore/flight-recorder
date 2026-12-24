# SPDX-License-Identifier: Apache-2.0
"""Pluggable WORM AnchorWriter interface and backends (D1).

Backends:
- R2LockAnchorWriter: Cloudflare R2 REST API with verified Bucket Lock retention rule.
- S3LockAnchorWriter: S3-compatible Object Lock writer (COMPLIANCE/GOVERNANCE retention headers).
- LocalImmutableHarnessWriter: local filesystem test harness EXPLICITLY labeled
  'local-harness-not-remote-worm' (chmod 0444, refuses overwrite/delete). Never claims remote WORM.

Extension point:
- TransparencyLogHook: optional future hook for external transparency logs / SCITT export.
"""

from __future__ import annotations

import abc
import hashlib
import hmac
import json
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from .strict_json import canonical_json_bytes


class AnchorWriteError(RuntimeError):
    """Raised when an anchor commit cannot be durably written (triggers gateway fail-closed)."""


@dataclass(frozen=True)
class AnchorReceipt:
    backend_kind: str  # "r2-bucket-lock" | "s3-object-lock" | "local-harness-not-remote-worm"
    anchor_id: str
    object_key: str
    sha256: str
    bytes_written: int
    retention_locked: bool
    retention_rule: str
    remote_worm: bool


class TransparencyLogHook(abc.ABC):
    """Future extension hook for external transparency logs (e.g. SCITT / Rekor)."""

    @abc.abstractmethod
    def submit(self, anchor_key: str, root_obj: dict[str, Any]) -> dict[str, Any]:
        """Submit signed audit root to an external transparency log and return inclusion metadata."""


class AnchorWriter(abc.ABC):
    """Pluggable append-only anchor writer interface."""

    backend_kind: str = "abstract"
    remote_worm: bool = False

    def __init__(self, *, transparency_hook: TransparencyLogHook | None = None) -> None:
        self._transparency_hook = transparency_hook

    @abc.abstractmethod
    def write_anchor(self, key: str, root_obj: dict[str, Any]) -> AnchorReceipt:
        """Persist a signed idemcore-audit-root/r1 object; must raise AnchorWriteError on failure."""

    @abc.abstractmethod
    def read_anchor(self, key: str) -> bytes:
        """Retrieve raw persisted bytes of an anchor object."""

    def _notify_hook(self, key: str, root_obj: dict[str, Any]) -> None:
        if self._transparency_hook is not None:
            self._transparency_hook.submit(key, root_obj)


class R2LockAnchorWriter(AnchorWriter):
    """Cloudflare R2 REST API anchor writer enforcing an active R2 Bucket Lock retention rule."""

    backend_kind = "r2-bucket-lock"
    remote_worm = True

    def __init__(
        self,
        *,
        account_id: str,
        bucket: str,
        api_token: str,
        prefix: str = "anchors/",
        client: httpx.Client | None = None,
        verify_lock_on_init: bool = True,
        transparency_hook: TransparencyLogHook | None = None,
    ) -> None:
        super().__init__(transparency_hook=transparency_hook)
        self.account_id = account_id
        self.bucket = bucket
        self._api_token = api_token
        self.prefix = prefix if prefix.endswith("/") else prefix + "/"
        self._client = client or httpx.Client(timeout=20.0)
        self.active_lock_rule: str = "unverified"
        if verify_lock_on_init:
            self.active_lock_rule = self.verify_bucket_lock()

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        h = {"Authorization": f"Bearer {self._api_token}"}
        if extra:
            h.update(extra)
        return h

    def verify_bucket_lock(self) -> str:
        url = f"https://api.cloudflare.com/client/v4/accounts/{self.account_id}/r2/buckets/{self.bucket}/lock"
        try:
            resp = self._client.get(url, headers=self._headers())
            data = resp.json()
        except Exception as exc:
            raise AnchorWriteError(f"failed to query R2 bucket lock: {exc}") from exc
        if resp.status_code != 200 or not data.get("success"):
            raise AnchorWriteError(f"R2 bucket lock query failed: HTTP {resp.status_code}")
        rules = (data.get("result") or {}).get("rules") or []
        for rule in rules:
            if not rule.get("enabled"):
                continue
            rp = rule.get("prefix") or ""
            if rp == "" or self.prefix.startswith(rp):
                cond = rule.get("condition") or {}
                return f"{rule.get('id', 'rule')}:{cond.get('type', 'unknown')}:{cond.get('maxAgeSeconds', '')}"
        raise AnchorWriteError(
            f"R2 bucket {self.bucket!r} has no enabled retention lock covering prefix {self.prefix!r}"
        )

    def write_anchor(self, key: str, root_obj: dict[str, Any]) -> AnchorReceipt:
        full_key = f"{self.prefix}{key.lstrip('/')}"
        raw = canonical_json_bytes(root_obj)
        digest = hashlib.sha256(raw).hexdigest()
        url = (
            f"https://api.cloudflare.com/client/v4/accounts/{self.account_id}"
            f"/r2/buckets/{self.bucket}/objects/{full_key}"
        )
        try:
            resp = self._client.put(
                url,
                headers=self._headers({"Content-Type": "application/json"}),
                content=raw,
            )
            data = resp.json()
        except Exception as exc:
            raise AnchorWriteError(f"R2 anchor PUT error: {exc}") from exc
        if resp.status_code not in (200, 201) or not data.get("success"):
            raise AnchorWriteError(f"R2 anchor PUT rejected: HTTP {resp.status_code}")
        self._notify_hook(full_key, root_obj)
        return AnchorReceipt(
            backend_kind=self.backend_kind,
            anchor_id=f"retention-locked-object-storage/{self.bucket}/{full_key}",
            object_key=full_key,
            sha256=digest,
            bytes_written=len(raw),
            retention_locked=True,
            retention_rule=self.active_lock_rule,
            remote_worm=True,
        )

    def read_anchor(self, key: str) -> bytes:
        full_key = key if key.startswith(self.prefix) else f"{self.prefix}{key.lstrip('/')}"
        url = (
            f"https://api.cloudflare.com/client/v4/accounts/{self.account_id}"
            f"/r2/buckets/{self.bucket}/objects/{full_key}"
        )
        resp = self._client.get(url, headers=self._headers())
        if resp.status_code != 200:
            raise AnchorWriteError(f"R2 anchor GET failed: HTTP {resp.status_code}")
        return resp.content

    def probe_delete_rejected(self, key: str) -> tuple[bool, int | None, str]:
        """Verify that R2 rejects deleting a retention-locked anchor object."""
        full_key = key if key.startswith(self.prefix) else f"{self.prefix}{key.lstrip('/')}"
        url = (
            f"https://api.cloudflare.com/client/v4/accounts/{self.account_id}"
            f"/r2/buckets/{self.bucket}/objects/{full_key}"
        )
        resp = self._client.delete(url, headers=self._headers())
        try:
            data = resp.json()
        except Exception:
            return resp.status_code in (403, 409), None, f"HTTP {resp.status_code}"
        if data.get("success") is False:
            errs = data.get("errors") or []
            code = errs[0].get("code") if errs else None
            msg = errs[0].get("message") if errs else "rejected"
            return True, code, str(msg)
        return False, None, "delete unexpectedly succeeded"


class S3LockAnchorWriter(AnchorWriter):
    """S3-compatible Object Lock anchor writer (COMPLIANCE or GOVERNANCE retention mode)."""

    backend_kind = "s3-object-lock"
    remote_worm = True

    def __init__(
        self,
        *,
        endpoint_url: str,
        bucket: str,
        region: str,
        access_key_id: str,
        secret_access_key: str,
        retention_mode: str = "COMPLIANCE",
        retention_days: int = 7,
        prefix: str = "anchors/",
        client: httpx.Client | None = None,
        transparency_hook: TransparencyLogHook | None = None,
    ) -> None:
        super().__init__(transparency_hook=transparency_hook)
        if retention_mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise ValueError("retention_mode must be COMPLIANCE or GOVERNANCE")
        self.endpoint_url = endpoint_url.rstrip("/")
        self.bucket = bucket
        self.region = region
        self._access_key_id = access_key_id
        self._secret_access_key = secret_access_key
        self.retention_mode = retention_mode
        self.retention_days = int(retention_days)
        self.prefix = prefix if prefix.endswith("/") else prefix + "/"
        self._client = client or httpx.Client(timeout=20.0)

    def _sign_v4(
        self,
        method: str,
        canonical_uri: str,
        headers: dict[str, str],
        payload_hash: str,
        now: datetime,
    ) -> dict[str, str]:
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        signed = {k.lower(): v.strip() for k, v in headers.items()}
        signed["x-amz-date"] = amz_date
        signed["x-amz-content-sha256"] = payload_hash
        sorted_keys = sorted(signed.keys())
        canonical_headers = "".join(f"{k}:{signed[k]}\n" for k in sorted_keys)
        signed_headers = ";".join(sorted_keys)
        canonical_req = f"{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = (
            f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n"
            f"{hashlib.sha256(canonical_req.encode('utf-8')).hexdigest()}"
        )

        def _hmac(key: bytes, msg: str) -> bytes:
            return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

        k_date = _hmac(f"AWS4{self._secret_access_key}".encode("utf-8"), date_stamp)
        k_region = _hmac(k_date, self.region)
        k_service = _hmac(k_region, "s3")
        k_signing = _hmac(k_service, "aws4_request")
        sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        auth = (
            f"AWS4-HMAC-SHA256 Credential={self._access_key_id}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={sig}"
        )
        out = dict(headers)
        out["x-amz-date"] = amz_date
        out["x-amz-content-sha256"] = payload_hash
        out["Authorization"] = auth
        return out

    def write_anchor(self, key: str, root_obj: dict[str, Any]) -> AnchorReceipt:
        full_key = f"{self.prefix}{key.lstrip('/')}"
        raw = canonical_json_bytes(root_obj)
        digest = hashlib.sha256(raw).hexdigest()
        now = datetime.now(timezone.utc)
        retain_until = (now + timedelta(days=self.retention_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        host = httpx.URL(self.endpoint_url).netloc.decode("ascii")
        uri = f"/{self.bucket}/{full_key}"
        base_headers = {
            "Host": host,
            "Content-Type": "application/json",
            "x-amz-object-lock-mode": self.retention_mode,
            "x-amz-object-lock-retain-until-date": retain_until,
        }
        signed_headers = self._sign_v4("PUT", uri, base_headers, digest, now)
        try:
            resp = self._client.put(f"{self.endpoint_url}{uri}", headers=signed_headers, content=raw)
        except Exception as exc:
            raise AnchorWriteError(f"S3 Object Lock PUT error: {exc}") from exc
        if resp.status_code not in (200, 201):
            raise AnchorWriteError(f"S3 Object Lock PUT rejected: HTTP {resp.status_code}")
        self._notify_hook(full_key, root_obj)
        return AnchorReceipt(
            backend_kind=self.backend_kind,
            anchor_id=f"s3://{self.bucket}/{full_key}",
            object_key=full_key,
            sha256=digest,
            bytes_written=len(raw),
            retention_locked=True,
            retention_rule=f"{self.retention_mode}:{self.retention_days}d",
            remote_worm=True,
        )

    def read_anchor(self, key: str) -> bytes:
        full_key = key if key.startswith(self.prefix) else f"{self.prefix}{key.lstrip('/')}"
        now = datetime.now(timezone.utc)
        host = httpx.URL(self.endpoint_url).netloc.decode("ascii")
        uri = f"/{self.bucket}/{full_key}"
        empty_hash = hashlib.sha256(b"").hexdigest()
        signed_headers = self._sign_v4("GET", uri, {"Host": host}, empty_hash, now)
        resp = self._client.get(f"{self.endpoint_url}{uri}", headers=signed_headers)
        if resp.status_code != 200:
            raise AnchorWriteError(f"S3 Object Lock GET failed: HTTP {resp.status_code}")
        return resp.content


class LocalImmutableHarnessWriter(AnchorWriter):
    """Local immutable-mode test backend.

    EXPLICITLY labeled 'local-harness-not-remote-worm'. Uses read-only file mode (0444)
    and refuses overwrite, for offline unit tests and air-gapped harness runs ONLY.
    """

    backend_kind = "local-harness-not-remote-worm"
    remote_worm = False

    def __init__(
        self,
        root_dir: str | Path,
        *,
        transparency_hook: TransparencyLogHook | None = None,
    ) -> None:
        super().__init__(transparency_hook=transparency_hook)
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self._fail_next = False

    def inject_failure_once(self) -> None:
        """Test helper to simulate an anchor commit interruption (triggers gateway fail-closed)."""
        self._fail_next = True

    def write_anchor(self, key: str, root_obj: dict[str, Any]) -> AnchorReceipt:
        if self._fail_next:
            self._fail_next = False
            raise AnchorWriteError("simulated anchor commit interruption")
        clean_key = key.lstrip("/")
        target = self.root_dir / clean_key
        if target.exists():
            raise AnchorWriteError(f"immutable harness refuses overwrite of existing anchor: {clean_key}")
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = canonical_json_bytes(root_obj)
        digest = hashlib.sha256(raw).hexdigest()
        target.write_bytes(raw)
        os.chmod(target, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        self._notify_hook(clean_key, root_obj)
        return AnchorReceipt(
            backend_kind=self.backend_kind,
            anchor_id=f"local-harness://{clean_key}",
            object_key=clean_key,
            sha256=digest,
            bytes_written=len(raw),
            retention_locked=False,
            retention_rule="local-chmod-0444-not-remote-worm",
            remote_worm=False,
        )

    def read_anchor(self, key: str) -> bytes:
        target = self.root_dir / key.lstrip("/")
        if not target.exists():
            raise AnchorWriteError(f"anchor not found: {key}")
        return target.read_bytes()

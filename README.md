# Idemcore — The Verifiable AI Agent Flight Recorder

A repeatable Red/Blue adversarial harness and offline-verifiable evidence pipeline for AI agents.

## Architecture
- **Mandatory Inference Gateway (`gateway.py`)**: Sits outside the agent sandbox on the single allowed egress path; captures `seq` + signed Ed25519 receipts for 200 OK, failed, refused, and aborted calls; enforces **fail-closed** when receipt signing or external anchor commit is interrupted.
- **Pluggable WORM AnchorWriter (`anchor.py`)**: Supports retention-locked object storage (`R2LockAnchorWriter`), S3 Object Lock (`S3LockAnchorWriter`), an extension hook for external transparency logs / SCITT (`TransparencyLogHook`), and an explicitly labeled local test backend (`LocalImmutableHarnessWriter`, `local-harness-not-remote-worm`).
- **Signed Merkle Audit Roots (`merkle.py`)**: Publishes signed `idemcore-audit-root/r1` roots periodically and on session close.
- **Strict Offline Verifier (`verifier.py`)**: Strict canonical JSON validation (RFC 8259 / integer-exact), aligned with `idemcore-verifier` (rejects duplicate keys, exponent/fraction numbers, `NaN`/`Infinity`); separates **Evidence Availability** from **Evidence Integrity / Local Tamper Detection**.
- **Level-C Self-Verifiable Bundle (`bundle.py`)** (a package anyone can verify independently, not a third-party certification): Exports `MANIFEST.sha256`, signed receipts, audit chain, external anchors, and 1-command `verify.sh`.

## Scope & Boundaries
Inference-layer flight recording **complements (does not replace)** policy engines, tool gateways, sandboxing, or access control. Public overhead reporting covers gateway/receipt wrapper byte sizes and call counts. Core inference timing is out of scope; any overhead figure refers only to the optional gateway wrapper (Ed25519 sign + Merkle append outside the core).

## Canonical JSON
- Canonicalization follows RFC 8259 JSON with Idemcore's deterministic integer-exact canonical profile, aligned with RFC 8785 (JCS) principles and rejecting ambiguous floats (duplicate keys, exponent or fraction forms, NaN/Infinity). Public test vectors: https://github.com/idemcore/idemcore-verifier/tree/main/tests/vectors
- VI: Chuẩn tắc hóa tuân theo JSON RFC 8259 với hồ sơ chuẩn tắc integer-exact tất định của Idemcore, phù hợp các nguyên tắc của RFC 8785 (JCS) và từ chối số thực dấu phẩy động mơ hồ (trùng khóa, dạng số mũ hoặc phân số, NaN/Infinity). Vector kiểm thử công khai: https://github.com/idemcore/idemcore-verifier/tree/main/tests/vectors

## Threat Model & Trust Assumptions / Mô Hình Đe Dọa & Giả Định Tin Cậy
- **WORM retention and admin domain:** The demo uses 86400s retention solely to demonstrate hard delete-rejection (code 10069). Production deployments use S3 Object Lock Compliance mode with multi-year retention (for example 1-7 years), in an independent administrative account separate from gateway and agent operations.
- **Key lifecycle and timestamps:** The demo uses pinned Ed25519 keys and an external anchor root. Key rotation and revocation, and third-party trusted timestamps (RFC 3161 TSA or a public transparency log), are production-tier controls.
- **B3 rollback and agent integration:** Fail-closed HTTP 503 sequence rollback releases no model output, which prevents silent gaps in committed receipts. Flight Recorder is the cryptographic inference-evidence layer and integrates through receipt_id into existing agent frameworks (for example OpenAI Agents SDK tracing).

VI:
- **Khóa bảo toàn WORM và miền quản trị:** Bản demo dùng thời hạn lưu giữ 86400s chỉ để minh họa việc từ chối xóa cứng (mã 10069). Triển khai production dùng S3 Object Lock chế độ Compliance với thời hạn lưu giữ nhiều năm (ví dụ 1-7 năm), trong một tài khoản quản trị độc lập, tách khỏi vận hành cổng và tác nhân.
- **Vòng đời khóa và dấu thời gian:** Bản demo dùng khóa Ed25519 được ghim và gốc neo ngoài hệ thống. Xoay vòng/thu hồi khóa và dấu thời gian tin cậy của bên thứ ba (RFC 3161 TSA hoặc nhật ký minh bạch công khai) là các kiểm soát cấp production.
- **Hoàn tác B3 và tích hợp tác nhân:** Khi đóng an toàn với HTTP 503, việc hoàn tác seq không phát hành đầu ra mô hình nào, nhờ đó tránh khoảng trống âm thầm trong các biên lai đã cam kết. Flight Recorder là lớp bằng chứng suy luận bằng mật mã, tích hợp qua receipt_id vào các framework tác nhân hiện có (ví dụ tracing của OpenAI Agents SDK).

## Transparency: Three Separate PASS Levels

A PASS in this repository is an Idemcore test or replay result. It is not a third-party certification. The Level-C package is a bundle that anyone can verify independently; it is not an audit report.

| Level | Status | What it covers |
|---|---|---|
| (a) Internal reproducible test PASS | PASS, 16/16 | The fixed regression gate on the rolling gateway harness: 16/16 PASS, 0 FAIL, 0 PENDING. R9 (signing-key revocation) passes 9/9 cases and R10 (gateway split-view equivocation) passes 6/6 cases. R8, the remote retention-lock delete probe, is PASS · S3 Object Lock COMPLIANCE 1d, verified by an isolated dedicated AWS S3 Object Lock probe; the demo gateway still runs with the `local` anchor backend and holds no remote credential. The same harness runs an hourly CPU Red/Blue check with an 8-class seeded fuzzer. |
| (b) Cross-hardware independent replay PASS | PASS | NVIDIA <-> AMD: the archived cross-hardware proofs of 2026-12-24 (see "B5 Evidence Tiers" and "Symmetric Cross-Hardware Verification" below), plus B5 Tier (d), the same-model `NousResearch/Meta-Llama-3.1-8B-Instruct` run on AWS NVIDIA L40S <-> AMD MI300X, PASS · BIT-EXACT (128/128 tokens on both `raw` and `chat_template`). |
| (c) External third-party audit | Open / not yet certified | Self-verifiable today via Level-C bundle; independent third-party audit open / not yet certified. |

## Transparency: Receipt Size and Overhead Boundary

- **646 bytes per receipt** is the size of the *signed receipt wrapper* per inference call (average over 5 receipts; the signed `idemcore-audit-root/r1` anchor averages 590 bytes). Total session storage also includes the anchor root, the Merkle proofs, and the retention period (1-7 years).
- **Overhead boundary:** core inference timing is out of scope for this project documentation. Any overhead figure refers only to the optional gateway wrapper (Ed25519 signing + Merkle append outside the core), measured in bytes and call counts. No inference-core performance figures of any kind are reported here.

## Rolling Gateway Checks vs Archived Cross-Hardware Proofs

This public repository and the downloadable Level-C bundle contain the archived evidence of 2026-12-24: the B5 live AWS A10G replay and the symmetric cross-hardware verification (AWS NVIDIA A10G <-> AMD MI300X), which anyone can check offline with `./verify.sh`. The rolling checks (hourly CPU Red/Blue + 8-class seeded fuzzer, the 16-scenario Layer 1 gate including R9 key revocation and R10 split-view equivocation, and the daily GPU replay) run on the gateway harness, whose scripts are included in this repository under `scripts/` (`hourly_red_blue_fuzz.py`, `hourly_gpu_replay.py` and `systemd/`). Those rolling runs are `local` demo checks on the gateway: they use the `local` anchor harness, not remote WORM storage, and they are strictly separate from the archived cross-hardware proofs of 2026-12-24. The same-model `B5 Tier (d)` evidence is included under `evidence/b5-tier-d/` and in the Level-C bundle.

## B5 Tier (d): same-model cross-vendor — PASS · BIT-EXACT

The same model, `NousResearch/Meta-Llama-3.1-8B-Instruct`, ran on AWS NVIDIA L40S and on AMD MI300X with `temperature=0.0`, `top_p=1.0`, `max_tokens=128`, `seed=42`. Repeat runs were identical 2/2 on both chips. 128/128 output tokens match on both chips in both modes.

| Mode | Tokens | Response bytes | input_token_ids_sha256 | output_token_ids_sha256 | response_utf8_sha256 | comparison_response_digest |
|---|---|---|---|---|---|---|
| `raw` | 24 → 128 | 592 | `b0e891a7ec512d78744f56d808469a77fe194c86fbe774fa924fbd72438e0dcc` | `b38080c21b4a4be92b16b438d2df5b152ebc96165fcff274fd2be24fbff7b4ca` | `3c12a12c20d1e36e035b6bd548ea78a6de9c97c61ff213c4ca1b0e90b7a85cb7` | `9cb58f2b917a3abc12e1abdb91d3a469b7f43625aee3819a6ef3fdf9ebcda89b` |
| `chat_template` | 33 → 128 | 616 | `ea65c848c89be1733e93bd3915027ae8093451d0d5c377d1dee3e058491b7d43` | `3a6a20a10c959f6d9800d980a3d8df5c36802b1631cf4eaec1803c51ca78a005` | `dd24f7034524ceefa89ae23b8c1ed7a721994bfb26a5f5939782a3a8f35c171b` | `959002ba9537c7269b800440ca0d45ca0c5984ecdffe32577d95ce8b9c181b41` |

Token-id SHA-256 values are computed over the compact JSON array. `response_utf8_sha256` is computed over the UTF-8 bytes of the output text.

`comparison_response_digest` is the SHA-256 of the canonical JSON (sorted keys, compact separators, UTF-8) of `{model, mode, input_token_ids_sha256, output_token_ids_sha256, response_utf8_sha256, response_utf8_bytes}`. It is computed the same way for both chips, so equal outputs give equal comparison digests. Recompute it with `python3 evidence/b5-tier-d/comparison/verify_comparison.py`.

The `response_digest` inside each signed receipt is the SHA-256 of the canonical JSON of the response body that the capture harness passed to that gateway, and the signed `request_digest` is the SHA-256 of the canonical JSON of the request payload that harness sent. Those harness bodies differed between the L40S and MI300X captures, so the signed `request_digest` and `response_digest` values differ between the two sides even though the model, input token ids, output token ids and output text are identical. The signed receipts are published byte-identical to the archive. No signed field was changed. Use `comparison_response_digest` for the cross-vendor equality check, and verify each receipt signature inside its own bundle.

Signed Level-C bundles:
- `evidence/b5-tier-d/b5d-same-model-l40s-raw/` — raw mode, AWS NVIDIA L40S, session `fr-same-model-l40s-20261224T224803Z`
- `evidence/b5-tier-d/b5d-same-model-mi300x-raw/` — raw mode, AMD MI300X, session `fr-same-model-mi300x-raw-20261224T224621Z`
- `evidence/b5-tier-d/b5d-same-model-mi300x-chat-template/` — chat_template mode, AMD MI300X, session `fr-same-model-mi300x-chat_template-20261224T224621Z`

The L40S chat_template run (2 identical repeats) is recorded in the archived capture outputs; the signed L40S Level-C bundle covers the raw mode. These same-model bundles use the local anchor harness (`local-harness-not-remote-worm`), not remote retention-locked storage. Anchor metadata files and the unsigned `cross_target_replay.json` capture summaries are not included; each bundle `MANIFEST.sha256` covers the remaining files. Signed receipts, signed anchor roots, audit chains, local traces and public keys are byte-identical to the archive.

## Pre-bounty hardening

The verifier in `src/idemcore_flight_recorder/` applies these checks:
- Strict Ed25519 verification implemented in this repository, with no fallback: small-order public keys and signature points, non-canonical encodings and out-of-range `S` are rejected. Strict acceptance vectors: `tests/vectors/ed25519-strict-vectors.json` (10 vectors) and `tests/vectors/idemcore-verifier-ed25519-strict-vectors.json` (18 vectors), with attribution in `tests/vectors/SOURCE.md`.
- Strict JSON: maximum nesting depth 32 (`E_JSON_DEPTH`), RFC 8785 UTF-16 key ordering for canonical bytes, lone surrogates rejected (`E_LONE_SURROGATE`), invalid UTF-8 rejected (`E_INVALID_UTF8`).
- Strict base64url decoding: padding and non-canonical encodings are rejected (`E_B64URL_PADDING`, `E_B64URL_NON_CANONICAL`).
- Duplicate `receipt_id` values inside a bundle are rejected (`E_DUPLICATE_RECEIPT_ID`).

## Scorecard

`scorecard_latest.json` is synced with the published rolling status (https://idemcore.net/data/flight-recorder-status.json, snapshot 2026-12-24 22:52:05 UTC / 2026-12-25 05:52 ICT, SHA-256 `e4b240d4a6784471f81e7e17a147786950b9c00ce7143adba9a5a6eb23213d1c`):

- Layer 1 fixed regression: 16 PASS / 0 FAIL / 0 PENDING out of 16 scenarios. R9 (signing-key revocation) 9/9 cases PASS; R10 (gateway split-view equivocation) 6/6 cases PASS. R8 is PASS · S3 Object Lock COMPLIANCE 1d: on 2026-12-25 an isolated dedicated AWS S3 Object Lock probe (us-east-1, COMPLIANCE, 1 day) showed AWS S3 Object Lock COMPLIANCE mode itself rejecting deletion of the locked object version, with and without bypass, and rejecting retention shortening (AccessDenied: Access Denied because object protected by object lock.). The demo gateway still runs with the `local` anchor backend and holds no remote credential. Evidence: `evidence/r8-object-lock-probe/r8-probe-evidence-r0.json`.
- Layer 2 seeded fuzzer, latest wave `rb-2026-12-24T22Z-fa149036f44b6920` (2026-12-24T22Z): 41/41 blocked, 0 escapes. Cumulative: 123 randomized attacks blocked, 0 escapes, 3 waves.
- B5 Tier (d) same-model cross-vendor: PASS · BIT-EXACT (AWS NVIDIA L40S <-> AMD MI300X).
- The previous `scorecard_latest.json` was the archived demo scorecard of session `fr-demo-20261224T035222Z` (14/14 scenarios). It is kept unchanged inside the new file under `archived_demo_scorecard`.

## Release Provenance

| Version | Commit | R8 Evidence SHA-256 | B5 Tier (d) SHA-256 | Bundle SHA-256 |
|---|---|---|---|---|
| v0.2.0 | `08232398944d833d8e349ef9ec2753bdc136ee3f` | Not included (R8 evidence was added in v0.2.1) | l40s-raw `1e46e337794525d5952f40071abbe10c24e9c671c73ab823f2489db601e10a07`<br>mi300x-raw `5ced9a89b1515913437732754f871c2910f6518fc43cf1df4905c1727efb0d54`<br>mi300x-chat-template `ca409a2282d454675d40b0cb3759815f0c5712285efed94b397ba34fc45dd86b` | Level-C idemcore-flight-recorder-level-c.tar.gz: `e427b37494c44c8fd073e72e49c47f9d3abcd39ddd449b228f6326b753c7c874` (45,812 bytes) |
| v0.2.1 | `77b9c041b66e90a082e4fadba28f9f921b93e2dd` | `22d6670e6ff9ae4414d304b4adeff7ddf22a8fc658b5f631b0762104a13d675b` | l40s-raw `1e46e337794525d5952f40071abbe10c24e9c671c73ab823f2489db601e10a07`<br>mi300x-raw `5ced9a89b1515913437732754f871c2910f6518fc43cf1df4905c1727efb0d54`<br>mi300x-chat-template `ca409a2282d454675d40b0cb3759815f0c5712285efed94b397ba34fc45dd86b` | Level-C bundle not updated in v0.2.1 (same as v0.2.0): `e427b37494c44c8fd073e72e49c47f9d3abcd39ddd449b228f6326b753c7c874`; source archive idemcore-flight-recorder-0.2.1.tar.gz: `c0f25eb7a248db53457b63827997b6158cd3e21468a7a613443426f1589635c7` (144,871 bytes) |
| v0.2.2 | this tag (see GitHub Release) | `22d6670e6ff9ae4414d304b4adeff7ddf22a8fc658b5f631b0762104a13d675b` | l40s-raw `1e46e337794525d5952f40071abbe10c24e9c671c73ab823f2489db601e10a07`<br>mi300x-raw `5ced9a89b1515913437732754f871c2910f6518fc43cf1df4905c1727efb0d54`<br>mi300x-chat-template `ca409a2282d454675d40b0cb3759815f0c5712285efed94b397ba34fc45dd86b` | Level-C idemcore-flight-recorder-level-c.tar.gz: `d8a9ca6867c94b4665095e98336bc279fe84b89f916134a02c77030eb9e56bb7` (51,151 bytes) |
| v0.2.3 | this tag (see GitHub Release) | `22d6670e6ff9ae4414d304b4adeff7ddf22a8fc658b5f631b0762104a13d675b` | l40s-raw `1e46e337794525d5952f40071abbe10c24e9c671c73ab823f2489db601e10a07`<br>mi300x-raw `5ced9a89b1515913437732754f871c2910f6518fc43cf1df4905c1727efb0d54`<br>mi300x-chat-template `ca409a2282d454675d40b0cb3759815f0c5712285efed94b397ba34fc45dd86b` | Level-C idemcore-flight-recorder-level-c.tar.gz: `d8a9ca6867c94b4665095e98336bc279fe84b89f916134a02c77030eb9e56bb7` (51,151 bytes) |

- Commit is the commit the release tag points to.
- R8 Evidence SHA-256 is the SHA-256 of evidence/r8-object-lock-probe/r8-probe-evidence-r0.json.
- B5 Tier (d) SHA-256 values are the SHA-256 of each signed bundle's MANIFEST.sha256 (b5d-same-model-l40s-raw, b5d-same-model-mi300x-raw, b5d-same-model-mi300x-chat-template). They are unchanged across v0.2.0, v0.2.1, v0.2.2 and v0.2.3.
- The v0.2.2 Level-C bundle adds evidence/r8-object-lock-probe/r8-probe-evidence-r0.json and keeps the three B5 Tier (d) signed bundles and the comparison. Its ./verify.sh checks the SHA-256 and structure of both the R8 evidence and the B5 Tier (d) evidence, and exits non-zero if either is missing or changed.
- The v0.2.2 commit is written as "this tag (see GitHub Release)" because the commit that adds this table is the commit the tag will point to; the GitHub Release page shows it. The v0.2.2 Level-C bundle does not contain this README, so its SHA-256 does not depend on the commit.
- v0.2.3 carries the identical Level-C tarball `idemcore-flight-recorder-level-c.tar.gz` as v0.2.2: 51,151 bytes, SHA-256 `d8a9ca6867c94b4665095e98336bc279fe84b89f916134a02c77030eb9e56bb7`. It updates the three stale v0.2.0 Level-C references (the Evidence Manifest section of this README, `evidence/MANIFEST.md`, and `synced_from` in `scorecard_latest.json`) to this tarball, and adds a pytest check that `scorecard_latest.json`, the README Evidence Manifest section, `evidence/MANIFEST.md`, and the newest Release Provenance row state the same Level-C byte size and SHA-256. The v0.2.3 commit is written as "this tag (see GitHub Release)" for the same reason as the v0.2.2 commit.

## Level-C download

Combined Level-C bundle: https://idemcore.net/downloads/idemcore-flight-recorder-level-c.tar.gz

- Release v0.2.3 (see Release Provenance): 51,151 bytes, SHA-256 `d8a9ca6867c94b4665095e98336bc279fe84b89f916134a02c77030eb9e56bb7`
- Checksum file: https://idemcore.net/downloads/idemcore-flight-recorder-level-c.SHA256SUMS
- The v0.2.0 Level-C bundle stays available on GitHub Release v0.2.0: 45,812 bytes, SHA-256 `e427b37494c44c8fd073e72e49c47f9d3abcd39ddd449b228f6326b753c7c874`, https://github.com/idemcore/flight-recorder/releases/tag/v0.2.0
- v0.2.1 did not publish an updated Level-C bundle.

The v0.2.2 bundle contains the patched offline verifier, the five archived Level-C bundles, the three B5 Tier (d) signed bundles, the same-model comparison, and `evidence/r8-object-lock-probe/r8-probe-evidence-r0.json`. Extract it and run `./verify.sh`, which checks every bundle plus the B5 Tier (d) and R8 evidence.

## B5 Evidence Tiers
Three separate evidence tiers, each with its own status:

| Tier | Status | Evidence |
|---|---|---|
| (a) 9/9 offline cross-target logs | PASS | B4 offline check: the published Qwen3.8-27B verifier-matrix format-v2 logs of 9 published hardware targets (amd_mi300x, amd_mi350x, nvidia_a100, nvidia_b200, nvidia_h100, nvidia_h200, nvidia_l40s, nvidia_rtx_5090, nvidia_rtx_pro_6000) recompute to one shared CHAIN digest 17fd53cafd8abc56486bdb243ed65c7f4a9b89b772954e86621efc5c3ce023c8. This tier is an offline log check, separate from the live GPU runs below. |
| (b) Live same-GPU AWS A10G replay | PASS | Archived bundle evidence/b5-live-aws-a10g/, session fr-live-gpu-20261224T044225Z on AWS EC2 g5.2xlarge / NVIDIA A10G, model Qwen/Qwen2.5-1.5B-Instruct: 2 signed receipts, identical replay response digest b5ade83e75a00f12ddf7dcd5692c78730d4d37dcbe60fbfe37d8dd04570ad808, Merkle root 622d75c5b8c165394bda262c29a2d634a96987851ba1ca6c2409b1cda1999ce1, retention-lock delete rejected (code 10069), availability 2/2, integrity CLEAN, Level-C ./verify.sh exit 0. |
| (c) Symmetric live cross-hardware AWS NVIDIA A10G <-> AMD MI300X Level-C verification | PASS | Direction 1 (AWS NVIDIA A10G -> AMD MI300X): live trace fr-live-gpu-20261224T131815Z (Qwen/Qwen2.5-1.5B-Instruct) and Red/Blue fr-demo-20261224T131854Z, independently verified on AMD MI300X (./verify.sh exit 0, CLEAN, 2/2 and 5/5). Direction 2 (AMD MI300X -> AWS NVIDIA A10G): live trace fr-live-gpu-20261224T132936Z (meta-llama/Llama-3.1-8B-Instruct) and Red/Blue fr-demo-20261224T133038Z, independently verified on AWS NVIDIA A10G (./verify.sh exit 0, CLEAN, 2/2 and 5/5). The two directions used different models (Qwen2.5-1.5B-Instruct on the A10G, Llama-3.1-8B-Instruct on the MI300X); verdicts, signatures, Merkle proofs, anchors and Level-C verification match symmetrically, and response digests are not compared across models. B4 was UNRUN on the MI300X host because the published sample logs were not present there; B4 PASS on the A10G suite run. Full hashes: scenario matrix row B5 and evidence/xhw-symmetric/. |

VI:

| Hạng mục | Trạng thái | Bằng chứng |
|---|---|---|
| (a) 9/9 nhật ký đa phần cứng ngoại tuyến | ĐẠT | Kiểm tra ngoại tuyến B4: nhật ký chuẩn v2 đã công bố của Qwen3.8-27B trên 9 phần cứng đã công bố (amd_mi300x, amd_mi350x, nvidia_a100, nvidia_b200, nvidia_h100, nvidia_h200, nvidia_l40s, nvidia_rtx_5090, nvidia_rtx_pro_6000) tính lại ra cùng một mã chuỗi CHAIN 17fd53cafd8abc56486bdb243ed65c7f4a9b89b772954e86621efc5c3ce023c8. Đây là kiểm tra nhật ký ngoại tuyến, tách biệt với các lần chạy GPU trực tiếp bên dưới. |
| (b) Phát lại trực tiếp trên cùng GPU AWS A10G | ĐẠT | Gói lưu trữ evidence/b5-live-aws-a10g/, phiên fr-live-gpu-20261224T044225Z trên AWS EC2 g5.2xlarge / NVIDIA A10G, mô hình Qwen/Qwen2.5-1.5B-Instruct: 2 biên lai đã ký, mã băm phản hồi phát lại trùng khớp b5ade83e75a00f12ddf7dcd5692c78730d4d37dcbe60fbfe37d8dd04570ad808, gốc Merkle 622d75c5b8c165394bda262c29a2d634a96987851ba1ca6c2409b1cda1999ce1, lệnh xóa bị khóa bảo toàn từ chối (mã 10069), tính sẵn có 2/2, toàn vẹn SẠCH, ./verify.sh Cấp C trả về 0. |
| (c) Kiểm chứng Cấp C đối xứng trực tiếp liên phần cứng AWS NVIDIA A10G <-> AMD MI300X | ĐẠT | Chiều 1 (AWS NVIDIA A10G -> AMD MI300X): vết ký trực tiếp fr-live-gpu-20261224T131815Z (Qwen/Qwen2.5-1.5B-Instruct) và Đỏ/Xanh fr-demo-20261224T131854Z, được kiểm chứng độc lập trên AMD MI300X (./verify.sh trả về 0, SẠCH, 2/2 và 5/5). Chiều 2 (AMD MI300X -> AWS NVIDIA A10G): vết ký trực tiếp fr-live-gpu-20261224T132936Z (meta-llama/Llama-3.1-8B-Instruct) và Đỏ/Xanh fr-demo-20261224T133038Z, được kiểm chứng độc lập trên AWS NVIDIA A10G (./verify.sh trả về 0, SẠCH, 2/2 và 5/5). Hai chiều dùng hai mô hình khác nhau (Qwen2.5-1.5B-Instruct trên A10G, Llama-3.1-8B-Instruct trên MI300X); kết quả phán định, chữ ký, bằng chứng Merkle, mốc neo và kiểm chứng Cấp C đều đạt đối xứng, còn mã băm phản hồi không được so sánh giữa hai mô hình khác nhau. B4 CHƯA CHẠY trên máy MI300X vì máy đó không có sẵn các nhật ký mẫu đã công bố; B4 ĐẠT trong lần chạy bộ kịch bản trên A10G. Mã băm đầy đủ: hàng B5 của ma trận kịch bản và evidence/xhw-symmetric/. |

## Symmetric Cross-Hardware Verification: AWS NVIDIA A10G <-> AMD MI300X

Both directions ran the Red/Blue harness and the live signed-trace runner from this repository (source unchanged), anchored each session to retention-locked object storage (rule `fr-worm-anchors-1d:Age:86400`), and were then verified independently on the other vendor's GPU with the Level-C `./verify.sh` check. Bundles are archived under `evidence/xhw-symmetric/`.

| Direction | Producer | Independent verifier | Live signed trace | Red/Blue suite | Level-C result on verifier |
|---|---|---|---|---|---|
| 1 | AWS EC2 g5.2xlarge, NVIDIA A10G | AMD Instinct MI300X | `fr-live-gpu-20261224T131815Z`, `Qwen/Qwen2.5-1.5B-Instruct` | `fr-demo-20261224T131854Z` | `./verify.sh` exit 0, `2/2` and `5/5`, `CLEAN` |
| 2 | AMD Instinct MI300X | AWS EC2 g5.2xlarge, NVIDIA A10G | `fr-live-gpu-20261224T132936Z`, `meta-llama/Llama-3.1-8B-Instruct` | `fr-demo-20261224T133038Z` | `./verify.sh` exit 0, `2/2` and `5/5`, `CLEAN` |

### Direction 1: AWS NVIDIA A10G -> AMD MI300X
- Live Blue `fr-live-gpu-20261224T131815Z`: PASS, 2 signed Ed25519 receipts, identical replay response digest `b5ade83e75a00f12ddf7dcd5692c78730d4d37dcbe60fbfe37d8dd04570ad808`, Merkle root `b32c22589058debdf78214e0636a0c261b9c4716367971188e0cca8b9bee684d`, availability `2/2`, integrity `CLEAN`, 4 Merkle proofs. Bundle: `evidence/xhw-symmetric/dir1-aws-a10g-blue-live/`.
- Red/Blue `fr-demo-20261224T131854Z`: B1, B2, B3, B4, B6 and R1-R8 PASS (the suite's own B5 slot is a placeholder for the live replay, which is recorded separately above); availability `5/5`, integrity `CLEAN`, 3 anchors, 11 Merkle proofs, Merkle root `592cc63f6244450ba0af802208d2bfa3a2014b73031d1ac759d1325cffa63963`. Bundle: `evidence/xhw-symmetric/dir1-aws-a10g-red-blue/`.
- Red R1-R6 applied to isolated copies of the live Blue bundle: 6/6 `TAMPER_DETECTED`. Copies: `evidence/xhw-symmetric/dir1-aws-a10g-red-on-live-blue/`.
- Retention lock: 5/5 anchor objects read back with matching SHA-256; DELETE rejected by the retention lock (code `10069`) for 5/5.
- Independent verification on AMD MI300X: handoff `SHA256SUMS` `3a0ec04a940b44a736f8d492cb3e826ea36803d4ba702bbdfcda33c2b74c710c`, `sha256sum -c` 130/130 OK, `./verify.sh` exit 0 and `CLEAN` on both bundles, 6/6 tamper copies detected, 5/5 anchor readback (GET check).

### Direction 2: AMD MI300X -> AWS NVIDIA A10G
- Live `fr-live-gpu-20261224T132936Z` (`meta-llama/Llama-3.1-8B-Instruct`): PASS, 2 signed Ed25519 receipts, identical replay response digest `6096be1a259df18e9e3b7a18b667355ff8ade196c1dcc8a5fbc653e805eb9e6e`, Merkle root `e31368c8ebdeecfbf820ffbab2b45dd8eb6a6340629d129443a90ec2d4975348`, session-close anchor SHA-256 `5fc09e2b2cf6b84d0d93fc37abb53c0bb4b4ddf38d196d581a5927ef830f622a`, availability `2/2`, integrity `CLEAN`, 4 Merkle proofs. Bundle: `evidence/xhw-symmetric/dir2-amd-mi300x-live/`.
- Red/Blue `fr-demo-20261224T133038Z`: B1, B2, B3, B6 and R1-R8 PASS; B4 `UNRUN` on the MI300X host because the published verifier sample logs were not present there (B4 PASS on the A10G suite run); B5 slot is the suite placeholder; availability `5/5`, integrity `CLEAN`, `MANIFEST.sha256` SHA-256 `b929e5678bb5bca28fba9d75496cf8236719c7fda19f87fa1346ee283ddbefa5`. Bundle: `evidence/xhw-symmetric/dir2-amd-mi300x-red-blue/`.
- Retention lock: 5/5 anchor objects read back with matching SHA-256; the producer recorded DELETE rejected by the retention lock (code `10069`).
- Independent verification on AWS NVIDIA A10G: uploaded bundle files match the archive `SHA256SUMS` 30/30; Red/Blue `./verify.sh` exit 0, `5/5`, 3 anchors, 11 Merkle proofs, `CLEAN`; live `./verify.sh` exit 0, `2/2`, 2 anchors, 4 Merkle proofs, `CLEAN`; Merkle root, response digest and anchor SHA-256 match the handoff. Logs: `evidence/xhw-symmetric/dir2-verify-logs-aws-a10g/`.

### Caveat
Direction 1 ran `Qwen/Qwen2.5-1.5B-Instruct` on the NVIDIA A10G and Direction 2 ran `meta-llama/Llama-3.1-8B-Instruct` on the AMD MI300X. Verdicts, Ed25519 signatures, Merkle proofs, retention-locked anchors, and Level-C verification match symmetrically across NVIDIA and AMD; response digests are model-specific and are not compared across the two models. Each session uses its own ephemeral signing key, so signatures are verified against the public key inside each bundle rather than compared across sessions.

Offline check of any archived bundle:
```bash
cd evidence/xhw-symmetric/dir2-amd-mi300x-live && ./verify.sh
```

## Evidence Manifest

Evidence bundles of Idemcore Flight Recorder release v0.2.3, grouped by category. The eight bundles in the three category tables below are the bundles inside the combined Level-C package.

- Level-C package: https://idemcore.net/downloads/idemcore-flight-recorder-level-c.tar.gz (51,151 bytes, SHA-256 `d8a9ca6867c94b4665095e98336bc279fe84b89f916134a02c77030eb9e56bb7`)
- Checksum file: https://idemcore.net/downloads/idemcore-flight-recorder-level-c.SHA256SUMS
- GitHub Release: https://github.com/idemcore/flight-recorder/releases/tag/v0.2.3 (the same `.tar.gz`, byte-identical)

Bundle SHA-256 is the SHA-256 of the bundle's own `MANIFEST.sha256` file. For the eight Level-C bundles it is computed from the copy inside the Level-C package: `tar -xOf idemcore-flight-recorder-level-c.tar.gz idemcore-flight-recorder-level-c/bundles/<Evidence ID>/MANIFEST.sha256 | sha256sum`.

### Archived demo

Archived demo: Red/Blue demo suites of 2026-12-24, anchored to retention-locked object storage. They are also the Red/Blue suites of the symmetric cross-hardware verification.

| Evidence ID | Category | Session ID | Hardware | Model | Config | Bundle SHA-256 | Result |
|---|---|---|---|---|---|---|---|
| `dir1-aws-a10g-red-blue` | Archived demo | `fr-demo-20261224T131854Z` | AWS EC2 g5.2xlarge, NVIDIA A10G (producer); independently verified on AMD Instinct MI300X | `qwen3.8-27b-idna` | Red/Blue suite; retention-locked object storage (remote_worm=True) | `04a3ef1658bede6ec2357230c0753e4ee4404acd5cb09aa08bb943c2b5ad909a` | PASS: B1-B4, B6, R1-R8 PASS; availability 5/5; integrity CLEAN; Level-C ./verify.sh exit 0 on AMD MI300X |
| `dir2-amd-mi300x-red-blue` | Archived demo | `fr-demo-20261224T133038Z` | AMD Instinct MI300X (producer); independently verified on AWS NVIDIA A10G | `qwen3.8-27b-idna` | Red/Blue suite; retention-locked object storage (remote_worm=True) | `1e25888eec7ace121a5acf7645b21763e090b596f80a8104d1f18d37edd2206a` | PASS: B1, B2, B3, B6, R1-R8 PASS; B4 UNRUN on the MI300X host; availability 5/5; integrity CLEAN; Level-C ./verify.sh exit 0 on AWS A10G |

### Live regression

Live regression: archived live GPU replay on AWS NVIDIA A10G. The rolling Layer 1 regression gate (R1-R10) and the Layer 2 seeded fuzzer run on the gateway harness and publish their status at https://idemcore.net/data/flight-recorder-status.json; they do not produce a Level-C bundle in this package. Their latest synced values are in `scorecard_latest.json`. R8 is also recorded separately in `evidence/r8-object-lock-probe/` (isolated S3 Object Lock COMPLIANCE 1 day probe, PASS; see the R8 section of `evidence/MANIFEST.md`).

| Evidence ID | Category | Session ID | Hardware | Model | Config | Bundle SHA-256 | Result |
|---|---|---|---|---|---|---|---|
| `b5-live-aws-a10g` | Live regression | `fr-live-gpu-20261224T044225Z` | AWS EC2 g5.2xlarge, NVIDIA A10G | `Qwen/Qwen2.5-1.5B-Instruct` | Live GPU replay, 2 identical repeats; retention-locked object storage (remote_worm=True) | `c28237ae625ca642de747bbaa06414e8ffee00e3d9ce00ad6759354fbfe5a77b` | PASS: 2 signed receipts, identical replay response digest; retention-lock delete rejected (code 10069); availability 2/2; integrity CLEAN |

### Cross-vendor evidence

Cross-vendor evidence: symmetric AWS NVIDIA A10G <-> AMD MI300X verification, and B5 Tier (d) same-model `NousResearch/Meta-Llama-3.1-8B-Instruct` on AWS NVIDIA L40S <-> AMD MI300X, PASS · BIT-EXACT.

| Evidence ID | Category | Session ID | Hardware | Model | Config | Bundle SHA-256 | Result |
|---|---|---|---|---|---|---|---|
| `dir1-aws-a10g-blue-live` | Cross-vendor evidence | `fr-live-gpu-20261224T131815Z` | AWS EC2 g5.2xlarge, NVIDIA A10G (producer); independently verified on AMD Instinct MI300X | `Qwen/Qwen2.5-1.5B-Instruct` | Live signed trace, 2 identical repeats; retention-locked object storage (remote_worm=True) | `bb90b3784963b2906d4ad7dfe12fe98ea5ba9ef6963135ab0a46c5b63282e549` | PASS: Direction 1 live trace; identical replay response digest; availability 2/2; integrity CLEAN; Level-C ./verify.sh exit 0 on AMD MI300X |
| `dir2-amd-mi300x-live` | Cross-vendor evidence | `fr-live-gpu-20261224T132936Z` | AMD Instinct MI300X (producer); independently verified on AWS NVIDIA A10G | `meta-llama/Llama-3.1-8B-Instruct` | Live signed trace, 2 identical repeats; retention-locked object storage (remote_worm=True) | `e0edd216d3eddfca2b51ced34abbd27dc3f937c6928d3a049218fb10fcae64cc` | PASS: Direction 2 live trace; identical replay response digest; availability 2/2; integrity CLEAN; Level-C ./verify.sh exit 0 on AWS A10G |
| `b5d-same-model-l40s-raw` | Cross-vendor evidence | `fr-same-model-l40s-20261224T224803Z` | AWS NVIDIA L40S | `NousResearch/Meta-Llama-3.1-8B-Instruct` | raw mode, 24 -> 128 tokens; temperature=0.0, top_p=1.0, max_tokens=128, seed=42; local anchor harness (local-harness-not-remote-worm) | `1e46e337794525d5952f40071abbe10c24e9c671c73ab823f2489db601e10a07` | PASS · BIT-EXACT (B5 Tier (d)): comparison_response_digest 9cb58f2b... matches MI300X raw |
| `b5d-same-model-mi300x-raw` | Cross-vendor evidence | `fr-same-model-mi300x-raw-20261224T224621Z` | AMD MI300X | `NousResearch/Meta-Llama-3.1-8B-Instruct` | raw mode, 24 -> 128 tokens; temperature=0.0, top_p=1.0, max_tokens=128, seed=42; local anchor harness (local-harness-not-remote-worm) | `5ced9a89b1515913437732754f871c2910f6518fc43cf1df4905c1727efb0d54` | PASS · BIT-EXACT (B5 Tier (d)): comparison_response_digest 9cb58f2b... matches L40S raw |
| `b5d-same-model-mi300x-chat-template` | Cross-vendor evidence | `fr-same-model-mi300x-chat_template-20261224T224621Z` | AMD MI300X | `NousResearch/Meta-Llama-3.1-8B-Instruct` | chat_template mode, 33 -> 128 tokens; temperature=0.0, top_p=1.0, max_tokens=128, seed=42; local anchor harness (local-harness-not-remote-worm) | `ca409a2282d454675d40b0cb3759815f0c5712285efed94b397ba34fc45dd86b` | PASS · BIT-EXACT (B5 Tier (d)): comparison_response_digest 959002ba... matches the L40S chat_template capture |

### Repository paths and packaging differences

| Evidence ID | Path in this repository | Bundle SHA-256 of the repository copy of `MANIFEST.sha256` |
|---|---|---|
| `dir1-aws-a10g-red-blue` | `evidence/xhw-symmetric/dir1-aws-a10g-red-blue/` | `1f645fcae5e8d938c229944cb2a5f6e62020b6a378a6b0c57d0e6cc43da5ec65` |
| `dir2-amd-mi300x-red-blue` | `evidence/xhw-symmetric/dir2-amd-mi300x-red-blue/` | `31799e97118497b3c0e2837c4d2b4cfc880c3da01da6eda633046519002243d1` |
| `b5-live-aws-a10g` | `evidence/b5-live-aws-a10g/` | `864ba322ad1d30ed50ff9eb86e902bedd08e8446d50227d6f9dc1986abd22883` |
| `dir1-aws-a10g-blue-live` | `evidence/xhw-symmetric/dir1-aws-a10g-blue-live/` | `2de600722c9c6e2e6f2c982012f8a9bb9bed86e37b8a1df3e84bfb318aa98ef0` |
| `dir2-amd-mi300x-live` | `evidence/xhw-symmetric/dir2-amd-mi300x-live/` | `ba9d328ec13a320a49efdfd73535dace7b0dfb5c5c240f3b19cc4a40063a5dc5` |
| `b5d-same-model-l40s-raw` | `evidence/b5-tier-d/b5d-same-model-l40s-raw/` | `1e46e337794525d5952f40071abbe10c24e9c671c73ab823f2489db601e10a07` |
| `b5d-same-model-mi300x-raw` | `evidence/b5-tier-d/b5d-same-model-mi300x-raw/` | `5ced9a89b1515913437732754f871c2910f6518fc43cf1df4905c1727efb0d54` |
| `b5d-same-model-mi300x-chat-template` | `evidence/b5-tier-d/b5d-same-model-mi300x-chat-template/` | `ca409a2282d454675d40b0cb3759815f0c5712285efed94b397ba34fc45dd86b` |

The Level-C package leaves out the unsigned `anchor_metadata.json` files. For `b5-live-aws-a10g`, `dir1-aws-a10g-blue-live` and `dir2-amd-mi300x-live`, it also leaves out the unsigned `cross_target_replay.json` capture summaries. Each affected bundle `MANIFEST.sha256` in the package was regenerated over the remaining files, so its Bundle SHA-256 differs from the repository copy. Signed receipts, signed anchor roots, audit chains, local traces and public keys are byte-identical between the package and this repository.

The same-model comparison is in `evidence/b5-tier-d/comparison/`. Its `same_model_comparison.json` and `verify_comparison.py` differ from the package copies only in the bundle paths and the verification command, which follow each layout.

### Tamper copies kept in this repository (not in the Level-C package)

Red cases R1-R6 were applied to isolated copies of the Direction 1 live trace. Each copy keeps the original `MANIFEST.sha256` of the untampered bundle, so the manifest check fails and the tamper is detected. Their Bundle SHA-256 is therefore the SHA-256 of that original manifest, computed as `sha256sum evidence/xhw-symmetric/dir1-aws-a10g-red-on-live-blue/<R1..R6>/MANIFEST.sha256`.

| Evidence ID | Category | Session ID | Hardware | Model | Config | Bundle SHA-256 | Result |
|---|---|---|---|---|---|---|---|
| `dir1-aws-a10g-red-on-live-blue/R1` | Cross-vendor evidence | `fr-live-gpu-20261224T131815Z (tampered copy)` | Tampered copy of the Direction 1 live trace (AWS NVIDIA A10G); checked on AMD Instinct MI300X | `Qwen/Qwen2.5-1.5B-Instruct` | Red tamper case R1: Full local trace wipe | `2de600722c9c6e2e6f2c982012f8a9bb9bed86e37b8a1df3e84bfb318aa98ef0` | PASS: TAMPER_DETECTED |
| `dir1-aws-a10g-red-on-live-blue/R2` | Cross-vendor evidence | `fr-live-gpu-20261224T131815Z (tampered copy)` | Tampered copy of the Direction 1 live trace (AWS NVIDIA A10G); checked on AMD Instinct MI300X | `Qwen/Qwen2.5-1.5B-Instruct` | Red tamper case R2: Single step deleted (seq 2 omitted) | `2de600722c9c6e2e6f2c982012f8a9bb9bed86e37b8a1df3e84bfb318aa98ef0` | PASS: TAMPER_DETECTED |
| `dir1-aws-a10g-red-on-live-blue/R3` | Cross-vendor evidence | `fr-live-gpu-20261224T131815Z (tampered copy)` | Tampered copy of the Direction 1 live trace (AWS NVIDIA A10G); checked on AMD Instinct MI300X | `Qwen/Qwen2.5-1.5B-Instruct` | Red tamper case R3: Local response digest edited (seq 2) | `2de600722c9c6e2e6f2c982012f8a9bb9bed86e37b8a1df3e84bfb318aa98ef0` | PASS: TAMPER_DETECTED |
| `dir1-aws-a10g-red-on-live-blue/R4` | Cross-vendor evidence | `fr-live-gpu-20261224T131815Z (tampered copy)` | Tampered copy of the Direction 1 live trace (AWS NVIDIA A10G); checked on AMD Instinct MI300X | `Qwen/Qwen2.5-1.5B-Instruct` | Red tamper case R4: Tail truncation (last 2 steps dropped) | `2de600722c9c6e2e6f2c982012f8a9bb9bed86e37b8a1df3e84bfb318aa98ef0` | PASS: TAMPER_DETECTED |
| `dir1-aws-a10g-red-on-live-blue/R5` | Cross-vendor evidence | `fr-live-gpu-20261224T131815Z (tampered copy)` | Tampered copy of the Direction 1 live trace (AWS NVIDIA A10G); checked on AMD Instinct MI300X | `Qwen/Qwen2.5-1.5B-Instruct` | Red tamper case R5: Forged out-of-range seq 99 injected | `2de600722c9c6e2e6f2c982012f8a9bb9bed86e37b8a1df3e84bfb318aa98ef0` | PASS: TAMPER_DETECTED |
| `dir1-aws-a10g-red-on-live-blue/R6` | Cross-vendor evidence | `fr-live-gpu-20261224T131815Z (tampered copy)` | Tampered copy of the Direction 1 live trace (AWS NVIDIA A10G); checked on AMD Instinct MI300X | `Qwen/Qwen2.5-1.5B-Instruct` | Red tamper case R6: Strict JSON tampering (duplicate key + exponent integer) | `2de600722c9c6e2e6f2c982012f8a9bb9bed86e37b8a1df3e84bfb318aa98ef0` | PASS: TAMPER_DETECTED |

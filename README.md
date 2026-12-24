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
| (a) Internal reproducible test PASS | PASS, with R8 PENDING | The fixed regression gate on the rolling gateway harness: 15/16 PASS, 0 FAIL, 1 PENDING (R8). R9 (signing-key revocation) passes 9/9 cases and R10 (gateway split-view equivocation) passes 6/6 cases. R8, the remote retention-lock delete probe, is intentionally PENDING because the gateway holds no remote credential. The same harness runs an hourly CPU Red/Blue check with an 8-class seeded fuzzer. |
| (b) Cross-hardware independent replay PASS | PASS for the archived proofs; same-model tier pending | NVIDIA <-> AMD: the archived cross-hardware proofs of 2026-12-24 (see "B5 Evidence Tiers" and "Symmetric Cross-Hardware Verification" below). The same-model `B5 Tier (d)` run (`NousResearch/Meta-Llama-3.1-8B-Instruct`, AWS NVIDIA L40S <-> AMD MI300X) is reserved and pending (`PENDING_SAME_MODEL_XHW`); it is not marked PASS and has no published hashes. |
| (c) External third-party audit | Open / not yet certified | Self-verifiable today via Level-C bundle; independent third-party audit open / not yet certified. |

## Transparency: Receipt Size and Overhead Boundary

- **646 bytes per receipt** is the size of the *signed receipt wrapper* per inference call (average over 5 receipts; the signed `idemcore-audit-root/r1` anchor averages 590 bytes). Total session storage also includes the anchor root, the Merkle proofs, and the retention period (1-7 years).
- **Overhead boundary:** core inference timing is out of scope for this project documentation. Any overhead figure refers only to the optional gateway wrapper (Ed25519 signing + Merkle append outside the core), measured in bytes and call counts. No inference-core performance figures of any kind are reported here.

## Rolling Gateway Checks vs Archived Cross-Hardware Proofs

This public repository and the downloadable Level-C bundle contain the archived evidence of 2026-12-24: the B5 live AWS A10G replay and the symmetric cross-hardware verification (AWS NVIDIA A10G <-> AMD MI300X), which anyone can check offline with `./verify.sh`. The rolling checks (hourly CPU Red/Blue + 8-class seeded fuzzer, the 16-scenario Layer 1 gate including R9 key revocation and R10 split-view equivocation, and the daily GPU replay) run on a gateway harness that is not part of this public repository yet. Those rolling runs are `local` demo checks on the gateway: they use the `local` anchor harness, not remote WORM storage, and they are strictly separate from the archived cross-hardware proofs of 2026-12-24. The same-model `B5 Tier (d)` slot stays pending.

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

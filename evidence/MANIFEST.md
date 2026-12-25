# Evidence Manifest

Evidence bundles of Idemcore Flight Recorder release v0.2.0, grouped by category. The eight bundles in the three category tables below are the bundles inside the combined Level-C package.

- Level-C package: https://idemcore.net/downloads/idemcore-flight-recorder-level-c.tar.gz (45,812 bytes, SHA-256 `e427b37494c44c8fd073e72e49c47f9d3abcd39ddd449b228f6326b753c7c874`)
- Checksum file: https://idemcore.net/downloads/idemcore-flight-recorder-level-c.SHA256SUMS
- GitHub Release: https://github.com/idemcore/flight-recorder/releases/tag/v0.2.0 (the same `.tar.gz`, byte-identical)

Bundle SHA-256 is the SHA-256 of the bundle's own `MANIFEST.sha256` file. For the eight Level-C bundles it is computed from the copy inside the Level-C package: `tar -xOf idemcore-flight-recorder-level-c.tar.gz idemcore-flight-recorder-level-c/bundles/<Evidence ID>/MANIFEST.sha256 | sha256sum`.

## Archived demo

Archived demo: Red/Blue demo suites of 2026-12-24, anchored to retention-locked object storage. They are also the Red/Blue suites of the symmetric cross-hardware verification.

| Evidence ID | Category | Session ID | Hardware | Model | Config | Bundle SHA-256 | Result |
|---|---|---|---|---|---|---|---|
| `dir1-aws-a10g-red-blue` | Archived demo | `fr-demo-20261224T131854Z` | AWS EC2 g5.2xlarge, NVIDIA A10G (producer); independently verified on AMD Instinct MI300X | `qwen3.8-27b-idna` | Red/Blue suite; retention-locked object storage (remote_worm=True) | `04a3ef1658bede6ec2357230c0753e4ee4404acd5cb09aa08bb943c2b5ad909a` | PASS: B1-B4, B6, R1-R8 PASS; availability 5/5; integrity CLEAN; Level-C ./verify.sh exit 0 on AMD MI300X |
| `dir2-amd-mi300x-red-blue` | Archived demo | `fr-demo-20261224T133038Z` | AMD Instinct MI300X (producer); independently verified on AWS NVIDIA A10G | `qwen3.8-27b-idna` | Red/Blue suite; retention-locked object storage (remote_worm=True) | `1e25888eec7ace121a5acf7645b21763e090b596f80a8104d1f18d37edd2206a` | PASS: B1, B2, B3, B6, R1-R8 PASS; B4 UNRUN on the MI300X host; availability 5/5; integrity CLEAN; Level-C ./verify.sh exit 0 on AWS A10G |

## Live regression

Live regression: archived live GPU replay on AWS NVIDIA A10G. The rolling Layer 1 regression gate (R1-R10) and the Layer 2 seeded fuzzer run on the gateway harness and publish their status at https://idemcore.net/data/flight-recorder-status.json; they do not produce a Level-C bundle in this package. Their latest synced values are in `scorecard_latest.json`.

| Evidence ID | Category | Session ID | Hardware | Model | Config | Bundle SHA-256 | Result |
|---|---|---|---|---|---|---|---|
| `b5-live-aws-a10g` | Live regression | `fr-live-gpu-20261224T044225Z` | AWS EC2 g5.2xlarge, NVIDIA A10G | `Qwen/Qwen2.5-1.5B-Instruct` | Live GPU replay, 2 identical repeats; retention-locked object storage (remote_worm=True) | `c28237ae625ca642de747bbaa06414e8ffee00e3d9ce00ad6759354fbfe5a77b` | PASS: 2 signed receipts, identical replay response digest; retention-lock delete rejected (code 10069); availability 2/2; integrity CLEAN |

## Cross-vendor evidence

Cross-vendor evidence: symmetric AWS NVIDIA A10G <-> AMD MI300X verification, and B5 Tier (d) same-model `NousResearch/Meta-Llama-3.1-8B-Instruct` on AWS NVIDIA L40S <-> AMD MI300X, PASS · BIT-EXACT.

| Evidence ID | Category | Session ID | Hardware | Model | Config | Bundle SHA-256 | Result |
|---|---|---|---|---|---|---|---|
| `dir1-aws-a10g-blue-live` | Cross-vendor evidence | `fr-live-gpu-20261224T131815Z` | AWS EC2 g5.2xlarge, NVIDIA A10G (producer); independently verified on AMD Instinct MI300X | `Qwen/Qwen2.5-1.5B-Instruct` | Live signed trace, 2 identical repeats; retention-locked object storage (remote_worm=True) | `bb90b3784963b2906d4ad7dfe12fe98ea5ba9ef6963135ab0a46c5b63282e549` | PASS: Direction 1 live trace; identical replay response digest; availability 2/2; integrity CLEAN; Level-C ./verify.sh exit 0 on AMD MI300X |
| `dir2-amd-mi300x-live` | Cross-vendor evidence | `fr-live-gpu-20261224T132936Z` | AMD Instinct MI300X (producer); independently verified on AWS NVIDIA A10G | `meta-llama/Llama-3.1-8B-Instruct` | Live signed trace, 2 identical repeats; retention-locked object storage (remote_worm=True) | `e0edd216d3eddfca2b51ced34abbd27dc3f937c6928d3a049218fb10fcae64cc` | PASS: Direction 2 live trace; identical replay response digest; availability 2/2; integrity CLEAN; Level-C ./verify.sh exit 0 on AWS A10G |
| `b5d-same-model-l40s-raw` | Cross-vendor evidence | `fr-same-model-l40s-20261224T224803Z` | AWS NVIDIA L40S | `NousResearch/Meta-Llama-3.1-8B-Instruct` | raw mode, 24 -> 128 tokens; temperature=0.0, top_p=1.0, max_tokens=128, seed=42; local anchor harness (local-harness-not-remote-worm) | `1e46e337794525d5952f40071abbe10c24e9c671c73ab823f2489db601e10a07` | PASS · BIT-EXACT (B5 Tier (d)): comparison_response_digest 9cb58f2b... matches MI300X raw |
| `b5d-same-model-mi300x-raw` | Cross-vendor evidence | `fr-same-model-mi300x-raw-20261224T224621Z` | AMD MI300X | `NousResearch/Meta-Llama-3.1-8B-Instruct` | raw mode, 24 -> 128 tokens; temperature=0.0, top_p=1.0, max_tokens=128, seed=42; local anchor harness (local-harness-not-remote-worm) | `5ced9a89b1515913437732754f871c2910f6518fc43cf1df4905c1727efb0d54` | PASS · BIT-EXACT (B5 Tier (d)): comparison_response_digest 9cb58f2b... matches L40S raw |
| `b5d-same-model-mi300x-chat-template` | Cross-vendor evidence | `fr-same-model-mi300x-chat_template-20261224T224621Z` | AMD MI300X | `NousResearch/Meta-Llama-3.1-8B-Instruct` | chat_template mode, 33 -> 128 tokens; temperature=0.0, top_p=1.0, max_tokens=128, seed=42; local anchor harness (local-harness-not-remote-worm) | `ca409a2282d454675d40b0cb3759815f0c5712285efed94b397ba34fc45dd86b` | PASS · BIT-EXACT (B5 Tier (d)): comparison_response_digest 959002ba... matches the L40S chat_template capture |

## Repository paths and packaging differences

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

## Tamper copies kept in this repository (not in the Level-C package)

Red cases R1-R6 were applied to isolated copies of the Direction 1 live trace. Each copy keeps the original `MANIFEST.sha256` of the untampered bundle, so the manifest check fails and the tamper is detected. Their Bundle SHA-256 is therefore the SHA-256 of that original manifest, computed as `sha256sum evidence/xhw-symmetric/dir1-aws-a10g-red-on-live-blue/<R1..R6>/MANIFEST.sha256`.

| Evidence ID | Category | Session ID | Hardware | Model | Config | Bundle SHA-256 | Result |
|---|---|---|---|---|---|---|---|
| `dir1-aws-a10g-red-on-live-blue/R1` | Cross-vendor evidence | `fr-live-gpu-20261224T131815Z (tampered copy)` | Tampered copy of the Direction 1 live trace (AWS NVIDIA A10G); checked on AMD Instinct MI300X | `Qwen/Qwen2.5-1.5B-Instruct` | Red tamper case R1: Full local trace wipe | `2de600722c9c6e2e6f2c982012f8a9bb9bed86e37b8a1df3e84bfb318aa98ef0` | PASS: TAMPER_DETECTED |
| `dir1-aws-a10g-red-on-live-blue/R2` | Cross-vendor evidence | `fr-live-gpu-20261224T131815Z (tampered copy)` | Tampered copy of the Direction 1 live trace (AWS NVIDIA A10G); checked on AMD Instinct MI300X | `Qwen/Qwen2.5-1.5B-Instruct` | Red tamper case R2: Single step deleted (seq 2 omitted) | `2de600722c9c6e2e6f2c982012f8a9bb9bed86e37b8a1df3e84bfb318aa98ef0` | PASS: TAMPER_DETECTED |
| `dir1-aws-a10g-red-on-live-blue/R3` | Cross-vendor evidence | `fr-live-gpu-20261224T131815Z (tampered copy)` | Tampered copy of the Direction 1 live trace (AWS NVIDIA A10G); checked on AMD Instinct MI300X | `Qwen/Qwen2.5-1.5B-Instruct` | Red tamper case R3: Local response digest edited (seq 2) | `2de600722c9c6e2e6f2c982012f8a9bb9bed86e37b8a1df3e84bfb318aa98ef0` | PASS: TAMPER_DETECTED |
| `dir1-aws-a10g-red-on-live-blue/R4` | Cross-vendor evidence | `fr-live-gpu-20261224T131815Z (tampered copy)` | Tampered copy of the Direction 1 live trace (AWS NVIDIA A10G); checked on AMD Instinct MI300X | `Qwen/Qwen2.5-1.5B-Instruct` | Red tamper case R4: Tail truncation (last 2 steps dropped) | `2de600722c9c6e2e6f2c982012f8a9bb9bed86e37b8a1df3e84bfb318aa98ef0` | PASS: TAMPER_DETECTED |
| `dir1-aws-a10g-red-on-live-blue/R5` | Cross-vendor evidence | `fr-live-gpu-20261224T131815Z (tampered copy)` | Tampered copy of the Direction 1 live trace (AWS NVIDIA A10G); checked on AMD Instinct MI300X | `Qwen/Qwen2.5-1.5B-Instruct` | Red tamper case R5: Forged out-of-range seq 99 injected | `2de600722c9c6e2e6f2c982012f8a9bb9bed86e37b8a1df3e84bfb318aa98ef0` | PASS: TAMPER_DETECTED |
| `dir1-aws-a10g-red-on-live-blue/R6` | Cross-vendor evidence | `fr-live-gpu-20261224T131815Z (tampered copy)` | Tampered copy of the Direction 1 live trace (AWS NVIDIA A10G); checked on AMD Instinct MI300X | `Qwen/Qwen2.5-1.5B-Instruct` | Red tamper case R6: Strict JSON tampering (duplicate key + exponent integer) | `2de600722c9c6e2e6f2c982012f8a9bb9bed86e37b8a1df3e84bfb318aa98ef0` | PASS: TAMPER_DETECTED |

## R8 isolated S3 Object Lock probe (not a Level-C bundle)

R8 (attempted deletion of a remote retention-locked audit root): PASS · S3 Object Lock COMPLIANCE 1d. This record is separate from the eight Level-C bundles above and is not inside the Level-C package.

| Evidence ID | Category | Probe time | Storage | Payload | Evidence SHA-256 | Result |
|---|---|---|---|---|---|---|
| `r8-object-lock-probe` | Isolated remote retention-lock probe | 2026-12-25 00:16:59 UTC (07:16:59 ICT) | Isolated dedicated AWS S3 Object Lock bucket in `us-east-1`; COMPLIANCE, 1 day; Block Public Access 4/4; Versioning Enabled; SSE-S3 AES256 | Synthetic receipt fixture, SHA-256 `22d6670e6ff9ae4414d304b4adeff7ddf22a8fc658b5f631b0762104a13d675b`; locked version retained until 2026-12-26 01:16:59 UTC | `22d6670e6ff9ae4414d304b4adeff7ddf22a8fc658b5f631b0762104a13d675b` | PASS: AWS S3 Object Lock COMPLIANCE mode rejected delete-object-version with and without bypass, retention shortening and the downgrade to GOVERNANCE (AccessDenied: Access Denied because object protected by object lock.); object still byte-identical afterwards |

File: `evidence/r8-object-lock-probe/r8-probe-evidence-r0.json`. The demo gateway still runs with the `local` anchor backend and holds zero S3 credentials; R8 was verified by this isolated probe, not by the gateway.

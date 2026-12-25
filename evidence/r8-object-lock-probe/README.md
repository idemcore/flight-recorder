# R8 isolated S3 Object Lock probe

R8 checks that an attempted deletion of a remote retention-locked audit root is rejected.

- Result: PASS · S3 Object Lock COMPLIANCE 1d.
- Storage: isolated dedicated AWS S3 Object Lock bucket in `us-east-1`, default retention COMPLIANCE 1 day, Block Public Access 4/4, Versioning Enabled, SSE-S3 AES256 (reported on the stored object).
- Payload: synthetic receipt fixture `r8-probe/receipt-r8-probe-20261225.json`, SHA-256 `f9bb8f4d47f0f1408723cef095f4ea3cfa903070e5f510b54ffaa4d41d6cc391`. The locked version is retained until 2026-12-26 01:16:59 UTC (2026-12-26 08:16:59 ICT).
- Layer A (least-privilege probe role): upload, read-back and version listing passed; deletes were rejected by explicit IAM deny; retention shortening and the GOVERNANCE downgrade were rejected with `Access Denied because object protected by object lock.`
- Layer B (temporary delete, bypass and retention permissions): AWS S3 Object Lock COMPLIANCE mode itself rejected `delete-object-version` on the locked version without bypass and with `--bypass-governance-retention`, and rejected retention shortening and the COMPLIANCE to GOVERNANCE downgrade, each with `AccessDenied: Access Denied because object protected by object lock.` The object was still byte-identical afterwards.
- The temporary delete, bypass and write permissions were stripped immediately after verification.
- The public demo gateway still runs with the `local` anchor backend and holds zero S3 credentials. R8 was verified by this isolated probe, not by the gateway.

Evidence file: `r8-probe-evidence-r0.json` (SHA-256 `22d6670e6ff9ae4414d304b4adeff7ddf22a8fc658b5f631b0762104a13d675b`).

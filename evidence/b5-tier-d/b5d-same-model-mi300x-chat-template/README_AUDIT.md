# Idemcore Flight Recorder — Level-C Independent Auditor Package

Session: `fr-same-model-mi300x-chat_template-20261224T224621Z`
Anchor backend: `local-harness-not-remote-worm` (remote_worm=False)

## Boundary note
Inference-layer flight recording complements (does not replace) policy engines, tool gateways, sandboxing, or access control.

## One-command offline verification
```bash
./verify.sh
```

## Independent cross-target replay
Published format-v2 cross-hardware logs can be re-verified offline with `idemcore-verify`:
```bash
python3 -m idemcore_verify samples/n1-v1.0-qwen3.8-27b
```

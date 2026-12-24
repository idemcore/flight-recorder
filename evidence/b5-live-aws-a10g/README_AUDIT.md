# Idemcore Flight Recorder — Level-C Independent Auditor Package

Session: `fr-live-gpu-20261224T044225Z`
Anchor backend: `retention-locked-object-storage` (remote_worm=True)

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

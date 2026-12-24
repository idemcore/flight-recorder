Strict Ed25519 acceptance vectors
=================================

tests/vectors/ed25519-strict-vectors.json
  Source:  https://github.com/prokura-network/prokura-verify/blob/ecd108b54449b21b4f4b23f435cfec0a83623231/fixtures/ed25519-strict-vectors.json
  Commit:  ecd108b54449b21b4f4b23f435cfec0a83623231 (prokura-network/prokura-verify, main)
  SHA-256: 95207fceea8c29ab13a8ff410ca899ba10928ec4cc724b7dd2d6e90fc6fdf618
  Content: copied byte for byte (10 vectors: 1 accept, 9 reject; 8 small-order points).
  Author / attribution: B.T (@taheri-h), prokura-network/prokura-verify.
  License: Apache-2.0 (same license as this repository).

tests/vectors/idemcore-verifier-ed25519-strict-vectors.json
  Source:  https://github.com/idemcore/idemcore-verifier/blob/e8d24e78647ea55000865131d44e95f93ca9c762/tests/vectors/ed25519_strict_vectors.json
  SHA-256: 92a09271627182b12de0fa4384fa532998909fac9a5ae766e8936c1754f5fb93
  Content: copied byte for byte. It contains the 10 prokura-verify vectors above plus 8
           valid-key-small-order-R-* vectors added by idemcore (18 vectors: 1 accept, 17 reject).
  License: Apache-2.0.

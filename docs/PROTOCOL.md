# VeriEpoch receipt protocol v0.1 — experimental
Release candidate, 2026-12-28. No deployed contracts, token, production trust service, or independent audit.

## What is verified
A receipt is a JSON object with exactly two members: body and signatures. A verifier checks the two signatures over identical domain-separated bytes and optionally compares a file's SHA-256 digest. The signer keys are self-asserted. A successful check means possession of both keys at signing and consistency of the provided data with the signed receipt. It does not establish a real agent, actual execution, approval, independent time, confidentiality, economic outcome, or authorship of the artifact.

## Serialization/signing
body has precisely these members, serialized in this fixed order by JSON.stringify without whitespace:
schema (veriepoch.receipt/0.1), purpose (agent-action-receipt), agent_id (1–120 printable ASCII), action (1–240 printable ASCII), issued_at (canonical UTC YYYY-MM-DDTHH:mm:ss.sssZ), nonce (16 bytes random, lowercase 32 hex characters), artifact_sha256 (32 bytes, lowercase 64 hex characters), keys (object with members ed25519 and mldsa65, in that order).
Public keys are canonical base64-encoded DER SubjectPublicKeyInfo. Ed25519 SPKI 44 bytes; ML-DSA-65 SPKI 1974 bytes in the tested runtime. No private key in a receipt. Prefix exactly the ASCII bytes VERIEPOCH-RECEIPT-V0.1 followed by LF to the UTF-8 canonical body. Both algorithms sign this message directly. No nonstandard algorithm or hand-written cryptography. Ed25519 signature 64 bytes; ML-DSA-65 signature 3309 bytes, encoded canonical base64 in signatures.ed25519 and signatures.mldsa65. Both are mandatory. Implementations use native Web Crypto. This is a limited schema with project-specific canonicalization, not general RFC 8785 and not a standardized hybrid signature profile. Duplicate JSON fields are interpreted by JSON.parse (last name wins); do not use raw receipt bytes as a canonical signing representation. Strict duplicate detection and cross-runtime interoperability remain release gates.
Receipt size bound: 64 KiB in the browser and CLI verify; artifact bound: 10 MiB. No network I/O in the crypto routines.

## Status semantics
- hybrid_and_artifact_match: both signatures valid and artifact bytes match the digest.
- hybrid_signatures_valid: both signatures valid; file not supplied.
- failed: bad signature or changed artifact, or key import/verification failure.
- incomplete: unsupported algorithm; never upgrade to a valid hybrid verdict.
Identity is always unverified; issued_at is signer-asserted; anchor is not anchored.
Treat all receipt inputs as untrusted. A malicious signer can generate two new keys and sign any assertion; independent evidence collection is needed.

## Planned anchoring (not implemented)
Define a new versioned commitment to the canonical envelope including the signatures, domain separator, hash algorithm ID, receipt version, and key/identity resolver. Record only the commitment on networks; maintain private artifacts separately. Independently verify transaction network, chain ID, emitting program/contract, event digest and finality, handling reorgs. An anchor does not make network signature schemes post-quantum, nor prove agent execution.
Sources: https://csrc.nist.gov/pubs/fips/204/final ; https://nodejs.org/api/webcrypto.html 

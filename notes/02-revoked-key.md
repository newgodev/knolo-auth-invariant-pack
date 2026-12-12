# REVOKED_KEY: Signing Key Revocation and Rotation Bounds

Precedence: 2 (after strict clock validation)

**Invariant.** The signing key identified by `token.kid` MUST exist in the trusted JWKS keyset and MUST be active at `evaluationTime`:
- `key` exists and matches `token.kid` exactly
- `key.revokedAt` is absent OR `evaluationTime < key.revokedAt` (revocation is effective inclusively at `key.revokedAt`)
- `key.notBefore <= evaluationTime < key.expiresAt` (half-open activation window)

**Failure mode.** Verifiers that cache JWKS public keys by `kid` frequently check only the cryptographic signature and ignore key rotation expiry or emergency revocation timestamps. Treating `evaluationTime === key.expiresAt` or `evaluationTime === key.revokedAt` as still valid leaves a boundary bypass during compromised key rotation.

**Required remediation.** Resolve `token.kid` against the current keyset snapshot and fail closed on unknown `kid`, `evaluationTime >= key.revokedAt`, `evaluationTime < key.notBefore`, or `evaluationTime >= key.expiresAt`. A scheduled future revocation (`key.revokedAt > evaluationTime`) remains valid only strictly before that instant.

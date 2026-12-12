# REVOKED_SESSION: Session Logout Cutoff and Generation Bounds

Precedence: 3 (after key lifecycle validation)

**Invariant.** Even when a stateless bearer or cookie token carries a valid signature and unexpired `exp`, the underlying session MUST remain live at `evaluationTime`:
- `session.revokedAt` is absent OR `evaluationTime < session.revokedAt`
- `user.revokedBefore` is absent OR `token.issuedAt > user.revokedBefore` (inclusive logout cutoff: tokens issued at or before the global logout instant are rejected)
- `token.generation >= user.minGeneration` (password reset or credential rotation bumps `minGeneration`)

**Failure mode.** After a user triggers "sign out all sessions" or resets a password, stateless tokens minted at or before the logout cutoff continue working until `exp` unless the gateway enforces both explicit session revocation and the inclusive logout generation cutoff.

**Required remediation.** Maintain monotonic per-user `revokedBefore` and `minGeneration` watermarks alongside explicit `session.revokedAt` tombstones. Reject any token with `session.revokedAt <= evaluationTime`, `token.issuedAt <= user.revokedBefore`, or `token.generation < user.minGeneration`.

# STEP_UP_MFA_REQUIRED: Fresh Step-Up Authentication Assurance Window

Precedence: 8 (after tenant boundary enforcement)

**Invariant.** When `resource.requiresStepUpMfa === true` OR `request.action` appears in `policy.stepUpActions`, the caller's session MUST demonstrate fresh strong multi-factor assurance:
- `session.mfaLevel` is a recognized assurance level (`aal1 < aal2 < aal3`) greater than or equal to `policy.requiredMfaLevel` (default `aal2`)
- `session.mfaVerifiedAt` is present and valid RFC-3339
- `evaluationTime - session.mfaVerifiedAt <= policy.mfaMaxAgeSec` (freshness window)
- `session.mfaVerifiedAt <= evaluationTime + maxSkewSec` (not future-dated)

**Failure mode.** A long-lived session authenticated with MFA hours earlier (or password-only `aal1`) can execute destructive key-rotation, billing-payout, or privilege-escalation endpoints if the gateway checks only whether MFA ever occurred during login instead of enforcing step-up freshness and assurance level.

**Required remediation.** Require both sufficient assurance (`aal2`/`aal3`) and a bounded recency check against `policy.mfaMaxAgeSec` on every sensitive action. Fail closed if `mfaVerifiedAt` is absent, stale by even one second, or weaker than `requiredMfaLevel`.

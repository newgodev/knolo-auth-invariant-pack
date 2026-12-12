# RATE_OR_REPLAY_GUARD: Anti-Replay JTI Uniqueness and Sender Thumbprint Binding

Precedence: 11 (after RBAC and scope intersection)

**Invariant.** High-sensitivity or sender-constrained tokens MUST pass anti-replay and proof-of-possession binding checks:
- When `policy.requireReplayProtection === true` OR `resource.singleUse === true`: `token.jti` MUST be a non-empty canonical string AND MUST NOT already appear in `replayStore.seenJtis`
- When `policy.requireSenderConstrained === true` OR `token.cnfThumbprint` is present: `request.clientThumbprint` MUST be a non-empty string strictly equal (`===`) to `token.cnfThumbprint` (DPoP or mTLS certificate thumbprint binding)

**Failure mode.** An adversary who intercepts a valid single-use administrative token can replay the same `jti` to duplicate a state mutation, or present a stolen sender-constrained token from an unauthorized client key when the server skips `cnf` thumbprint matching.

**Required remediation.** Enforce fail-closed `jti` uniqueness against the replay ledger for single-use or replay-protected operations, and strictly match `request.clientThumbprint === token.cnfThumbprint` whenever sender-constrained binding is declared or mandated by policy.

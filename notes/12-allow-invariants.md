# ALLOW: All Eleven Auth Invariants Satisfied with Auditable Decision Trace

Precedence: 12 (only reachable when invariants 1 through 11 all pass)

**Invariant.** A request receives `ALLOW` strictly when all eleven fail-closed gates succeed in order:
1. Strict RFC-3339 calendar clock validation
2. Signing key active and unrevoked
3. Session live past logout cutoff and generation floor
4. Token within bounded skew ceiling and max lifetime
5. Exact algorithm, issuer, and audience match
6. Cookie-auth CSRF origin, fetch metadata, and method-override guard
7. Canonical tenant isolation boundary
8. Fresh step-up MFA assurance when required
9. Zero matching explicit RBAC deny rules
10. Least-privilege RBAC allow and exact token scope intersection
11. Anti-replay `jti` uniqueness and sender-constrained thumbprint binding

**Auditable decision trace.** The evaluator records deterministic metadata (`effectiveMethod`, `remainingTtlSec`, `matchedAllowRuleIds`, and `notePath`) so agents can audit why authorization succeeded.

**Verification scope.** A Knolo receipt cryptographically verifies integrity and authorization of retrieving this policy note from the pinned Knowledge Image; it does not prove runtime enforcement by an external production gateway.

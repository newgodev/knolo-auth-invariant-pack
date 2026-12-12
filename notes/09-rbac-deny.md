# RBAC_DENY_OVERRIDES: Explicit Deny Precedence Across Multi-Role Principals

Precedence: 9 (after step-up MFA checks)

**Invariant.** Policy evaluation is order-independent and strictly deny-overrides:
- Evaluate ALL rules in `policy.rbacRules` matching any of the caller's `token.roles` (or `"*"`), matching `resource.type` (or `"*"`), and matching `request.action` (or `"*"`)
- If ANY matching rule has `effect === "deny"`, immediately fail closed with `RBAC_DENY_OVERRIDES`
- Wildcard allow rules (`action: "*"` or `resourceType: "*"`) NEVER override an explicit deny rule

**Failure mode.** In multirole assignments such as `["admin", "contractor"]`, naive evaluators short-circuit on the first matching `allow` rule (often a broad admin wildcard) and never inspect a later `deny` rule restricting `contractor` from exporting regulated records, creating rule-order-dependent privilege leaks.

**Required remediation.** Scan the entire applicable RBAC rule set for explicit denies before granting any allow. Guarantee that shuffling `policy.rbacRules` or `token.roles` never changes the authorization outcome.

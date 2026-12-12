# INSUFFICIENT_SCOPE: Least-Privilege Role and Token Scope Intersection

Precedence: 10 (after explicit RBAC deny checks)

**Invariant.** Effective authorization is the strict least-privilege intersection of RBAC role grants AND OAuth token scopes (default-deny):
- At least one matching `allow` rule in `policy.rbacRules` must authorize `(role, resource.type, request.action)`
- AND `token.scopes` MUST explicitly include the exact permission string `"${resource.type}:${request.action}"` (or an explicitly configured policy-permitted scoped grant when `policy.allowWildcardScopes === true`; wildcard scopes are disabled by default)
- Read scopes (`records:read`) NEVER imply write or delete privileges

**Failure mode.** A delegated token minted with a narrow scope such as `["keys:read"]` for a user whose directory role is `admin` gets wrongly allowed to execute `keys:write` when the API authorizes solely from RBAC roles and forgets scope narrowing.

**Required remediation.** Require BOTH an explicit RBAC allow AND exact token scope membership. Narrowing a token's scopes must strictly reduce authority and can never widen beyond what the caller's RBAC roles permit.

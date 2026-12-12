# TENANT_ISOLATION_BREACH: Canonical Tenant Boundary and Cross-Tenant IDOR Guard

Precedence: 7 (after CSRF transport checks)

**Invariant.** Every authenticated principal and target resource MUST carry a canonical lowercase ASCII tenant identifier matching `^[a-z0-9][a-z0-9_-]{0,62}$` (no leading/trailing whitespace, uppercase aliasing, or control characters). Cross-tenant access is denied unless ALL three conditions hold:
- `token.roles` contains `"platform_auditor"`
- `resource.allowPlatformAudit === true`
- `request.action === "read"` (read-only)

Cross-tenant mutations (`write`, `delete`, `rotate`, `admin`) are ALWAYS forbidden regardless of role.

**Failure mode.** Multi-tenant IDOR bugs occur when RBAC validates a user's role (`editor` or `admin`) without verifying `token.tenantId === resource.tenantId`, or when prefix checks allow `tenant-core` to reach `tenant-core-2` (prefix IDOR) or whitespace-padded IDs bypass equality checks.

**Required remediation.** Validate both tenant identifiers against the canonical regex, reject malformed or empty values, enforce strict equality `token.tenantId === resource.tenantId` before evaluating role permissions, and restrict cross-tenant platform auditor visibility strictly to opted-in read-only resources.

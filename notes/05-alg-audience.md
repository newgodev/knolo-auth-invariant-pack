# ALG_OR_AUD_MISMATCH: Algorithm Confusion, Exact Issuer, and Exact Audience

Precedence: 5 (after token temporal bounds)

**Invariant.** Every token MUST satisfy explicit cryptographic algorithm pinning and exact trust-domain claims:
- `token.alg` is non-empty, is NEVER `"none"` (case-insensitive), is present in `policy.allowedAlgs`, and equals `key.alg`
- `token.issuer === policy.expectedIssuer` (exact case-sensitive string equality)
- `token.audience` is a non-empty array of strings containing an element strictly equal (`===`) to `policy.expectedAudience`

**Failure mode.** Accepting `alg: "none"`, permitting symmetric `HS256` tokens against an asymmetric `EdDSA` or `ES256` key (algorithm confusion), or checking `audience` via substring or prefix matching (`admin-api-staging` matching `admin-api`) lets tokens minted for another service cross privilege boundaries.

**Required remediation.** Pin an explicit non-empty `allowedAlgs` list (excluding `none`), require `token.alg === key.alg`, and compare `issuer` and every `audience` entry by exact equality with zero substring, prefix, or wildcard matching.

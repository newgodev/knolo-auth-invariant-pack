# CSRF_ORIGIN_MISMATCH: Cookie Auth Origin, Fetch Metadata, and Method Override Guard

Precedence: 6 (after algorithm and audience verification)

**Invariant.** Whenever a request authenticates via browser cookies (`request.authTransport === "cookie"`) and its effective HTTP method is state-changing (`POST`, `PUT`, `PATCH`, `DELETE`, or any non-safe method — taking `X-HTTP-Method-Override` into account when present):
- `request.origin` MUST parse as an exact `scheme://host[:port]` origin (no path, query, fragment, or userinfo) whose canonical form (stripping default port `:443` for `https` and `:80` for `http`) exactly equals an entry in `policy.allowedOrigins`
- `request.secFetchSite`, when present, MUST NOT be `"cross-site"`
- `request.csrfTokenMatches` MUST be strictly `true`

**Failure mode.** Cross-site request forgery bypasses happen when gateways use `origin.startsWith(allowed)` — allowing prefix spoofing such as `https://portal.example.test.evil.test` — or inspect only `request.method === "GET"` while backend middleware honors `X-HTTP-Method-Override: DELETE`.

**Required remediation.** Compute the effective method from both HTTP verb and method override header before applying CSRF checks. Compare canonicalized origins strictly for equality, reject `Sec-Fetch-Site: cross-site`, and require a matching synchronizer CSRF token on every state-changing cookie request.

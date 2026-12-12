# Knolo Auth Invariant Pack (`knolo-auth-invariant-pack`)

> **Should an API request be authorized, or which fail-closed security invariant blocks it?**

`knolo-auth-invariant-pack` is an Apache-2.0, local-first, 100% deterministic **Knolo V5 Knowledge Pack & Cryptographic Receipt-Replay Harness** covering **12 Web & API authentication, session-revocation, and access-control security invariants**.

Instead of relying on vague prose or hosted vector stores, this repository pairs:

1. **12 atomic, secret-free Markdown rulebook notes** (`notes/01-malformed-clock.md` … `notes/12-allow-invariants.md`), packed into a single deterministic V5 Knowledge Image (`proof/auth-invariants.v5`, 25,243 bytes, 12 chunks, zero publish-check findings) using published `@knolo/box@0.1.2`.
2. **A zero-dependency deterministic security invariant evaluator** (`evaluator.mjs`) enforcing all 12 invariants in strict fail-closed precedence order, with 12 synthetic canonical scenarios (`cases.json`) and **526 deterministic unit & matrix tests** (`test.mjs`).
3. **A full offline cryptographic replay & question-binding verifier** (`replay.mjs` + `binding.mjs`) using published `@knolo/box@0.1.2`, `@knolo/mcp@0.2.4`, and `@knolo/cli@6.2.11` that proves deterministic byte-for-byte rebuilds, live stdio MCP retrieval across all 12 queries, CLI `receipt verify` + `receipt cite` on all 12 redacted bundles, **132/132 cross-question replay rejections**, **4/4 redacted-field & evidence-span tamper rejections**, and **6 cryptographic tamper rejections**.

> **Integrity boundary:** A Knolo receipt is an integrity check of what was retrieved from the pinned Knowledge Image under its declared policy. It does **not** prove claim truth or external runtime enforcement in a production gateway.

---

## Reproducible Offline Verification (Node 22+)

After `npm ci`, every command below runs **100% offline** with zero network calls and writes nothing to the repository working tree:

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run demo
npm test
npm run verify
```

To rebuild `proof/auth-invariants.v5`, all 12 redacted receipt bundles (`proof/*.json`), `proof/pin.json`, and `proof/output.json` from scratch using published `@knolo/box`, `@knolo/mcp`, and `@knolo/cli`:

```sh
npm run build
```

---

## Pinned Knowledge Image

| Property | Value |
| --- | --- |
| Pack file | [`proof/auth-invariants.v5`](proof/auth-invariants.v5) (25,243 bytes, 12 chunks) |
| License | `Apache-2.0` (`knolo-box export --license Apache-2.0`, `findings: []`, `overrides: []`, no `--allow-private`) |
| `sha256` | `df2fdb04e979ac391f35214020538cfeec515525f3b2b3aad2c721fc526b5413` |
| `stateRoot` | `sha256-5cfef65ef8a3a59522bf41842515951d5952e97fa9241ac6282654ffe71d402c` |
| All 12 verify & cite outputs | [`proof/output.json`](proof/output.json) |
| Pin manifest | [`proof/pin.json`](proof/pin.json) |

### Verbatim `@knolo/cli@6.2.11` Verify & Cite Example (`REVOKED_KEY`)

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt verify proof/02-revoked-key.json --pack proof/auth-invariants.v5
```

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_199a6d32578644fba11ae5ac",
  "byteSha256": "df2fdb04e979ac391f35214020538cfeec515525f3b2b3aad2c721fc526b5413",
  "stateRoot": "sha256-5cfef65ef8a3a59522bf41842515951d5952e97fa9241ac6282654ffe71d402c",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt cite proof/02-revoked-key.json --pack proof/auth-invariants.v5
```

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-1ad4c519449e60165b5231eb40d10bd7d3dc6f784277a317babfebf260b26949",
  "pack": {
    "byteSha256": "df2fdb04e979ac391f35214020538cfeec515525f3b2b3aad2c721fc526b5413",
    "stateRoot": "sha256-5cfef65ef8a3a59522bf41842515951d5952e97fa9241ac6282654ffe71d402c"
  }
}
```

---

## The 12 Fail-Closed Auth Invariants (Precedence 1 → 12)

Every canonical scenario in [`cases.json`](cases.json) isolates one invariant and maps 1-to-1 to a unique MCP search query and redacted receipt bundle:

| # | Verdict Code | Rule Note | Bound MCP Query | Canonical Trap in `cases.json` |
| --: | --- | --- | --- | --- |
| 1 | `MALFORMED_CLOCK` | [`notes/01-malformed-clock.md`](notes/01-malformed-clock.md) | `malformed clock calendar rollover gregorian` | Non-leap date `2026-02-29T12:00:00Z` rejected before temporal math |
| 2 | `REVOKED_KEY` | [`notes/02-revoked-key.md`](notes/02-revoked-key.md) | `revoked signing key jwks rotation` | Key hits inclusive `key.revokedAt === evaluationTime` boundary |
| 3 | `REVOKED_SESSION` | [`notes/03-revoked-session.md`](notes/03-revoked-session.md) | `revoked session logout generation cutoff` | Stateless token issued at inclusive `user.revokedBefore` cutoff |
| 4 | `EXPIRED_OR_FUTURE_TOKEN` | [`notes/04-token-window.md`](notes/04-token-window.md) | `token window skew ceiling lifetime` | Half-open expiry edge `evaluationTime === expiresAt + maxSkewSec` |
| 5 | `ALG_OR_AUD_MISMATCH` | [`notes/05-alg-audience.md`](notes/05-alg-audience.md) | `algorithm confusion exact audience issuer` | Prefix-colliding `admin-api-staging` rejected against `admin-api` |
| 6 | `CSRF_ORIGIN_MISMATCH` | [`notes/06-csrf-origin.md`](notes/06-csrf-origin.md) | `csrf origin prefix spoofing override` | Cookie `GET` escalated via `X-HTTP-Method-Override: DELETE` + prefix-spoofed Origin |
| 7 | `TENANT_ISOLATION_BREACH` | [`notes/07-tenant-isolation.md`](notes/07-tenant-isolation.md) | `tenant isolation prefix idor auditor` | Cross-tenant prefix IDOR (`tenant-core` → `tenant-core-2`) |
| 8 | `STEP_UP_MFA_REQUIRED` | [`notes/08-step-up-mfa.md`](notes/08-step-up-mfa.md) | `step mfa freshness assurance recency` | Stale 301s MFA rejected against 300s step-up freshness ceiling |
| 9 | `RBAC_DENY_OVERRIDES` | [`notes/09-rbac-deny.md`](notes/09-rbac-deny.md) | `rbac explicit deny precedence multirole` | Explicit `contractor` deny overrides `admin` wildcard allow regardless of order |
| 10 | `INSUFFICIENT_SCOPE` | [`notes/10-insufficient-scope.md`](notes/10-insufficient-scope.md) | `insufficient scope narrowing intersection privilege` | Admin RBAC grant narrowed by read-only `keys:read` scope blocks `keys:rotate` |
| 11 | `RATE_OR_REPLAY_GUARD` | [`notes/11-replay-guard.md`](notes/11-replay-guard.md) | `anti replay jti thumbprint dpop` | Single-use admin mutation rejected on replayed `jti` |
| 12 | `ALLOW` | [`notes/12-allow-invariants.md`](notes/12-allow-invariants.md) | `allow invariants auditable decision trace` | Valid sender-constrained cookie POST with canonical default-port `:443` Origin & fresh AAL3 MFA |

---

## Verification & Test Coverage

### `npm test` — 526 Deterministic Unit & Invariant-Matrix Tests (10 Suites)

- **Strict RFC-3339 calendar & leap-year matrix (108 tests):** Month-end valid dates and rollover `+1` invalid dates across all 12 months of `1900`, `2000`, `2024`, and `2026`, plus UTC offsets, fractional milliseconds, missing offsets, and non-string rejections (`null`, numeric epoch, boolean, leading whitespace).
- **Half-open temporal, key, session, skew & MFA boundaries (36 tests):** Exact `-1s` / `0s` / `+1s` edges for `key.notBefore`, `key.expiresAt`, `key.revokedAt`, `session.revokedAt`, `user.revokedBefore`, `generation`, `maxSkewSec` `[0, 300]`, `notBefore`, `expiresAt`, `issuedAt`, `maxLifetimeSec`, and `mfaMaxAgeSec`.
- **Algorithm, issuer & exact audience matrix (16 tests):** `alg: none` / `NONE`, `HS256` key confusion, case/trailing-slash issuer checks, prefix/substring audience rejection.
- **CSRF origin canonicalization & method × override × transport matrix (48 tests):** 16 origin parser edge cases (`:443`/`:80` stripping, IPv6, trailing slash, path/query/userinfo/leading-zero port) plus all 32 `method × methodOverride × authTransport` combinations verified against an independent oracle (confirming `POST` + override `GET` cannot downgrade CSRF protection).
- **Tenant isolation & platform-auditor boundaries (14 tests):** Prefix collisions, non-canonical tenant strings, and read-only opt-in `platform_auditor` checks.
- **Exhaustive 11×10 precedence dominance matrix (110 tests):** Every ordered pair `(i, j)` (`1 ≤ i < j ≤ 11`) tested for both dominance (simultaneous defects yield `i`) and exposure (fixing `i` deterministically exposes `j`).
- **Exhaustive Role × Scope × Explicit-Deny lattice oracle (96 tests):** All combinations of 4 role sets × 4 scope sets × 3 deny configs × 2 actions verified against an independent set-theoretic oracle.
- **Order-invariance permutations & anti-replay / DPoP checks (16 tests):** Reversing/shuffling policy rules, roles, scopes, audiences, origins, and keysets preserves identical decisions and traces.
- **Canonical cases & cryptographic question-binding unit tests (28 tests):** Verifies all 12 canonical scenarios and all 12 committed receipt bundles, plus explicit rejection of cross-question replay, redacted query-text swapping, and 1-byte pack tampering.
- **Adversarial fail-closed hardening & receipt binding edge cases (54 tests):** Null-prototype MFA & verdict lookups (rejecting `toString`/`constructor`/`__proto__`), years `0000`–`0099` without `Date.UTC` 1900-aliasing or `0000-02-29` rollover, safe-second overflow ceilings, duplicate-`kid` ambiguity rejection, missing `user` / `replayStore` fail-closed handling, dirty array elements & malformed RBAC/policy rules, non-canonical IPv4 shorthand (`0177.0.0.1`/`0x7f000001`/`127.1`) and hyphen-edge host labels, and redacted `match`-mode / truncated-span / duplicate-span receipt tampering.

### `npm run verify` — End-to-End Offline Replay & Tamper Suite

1. **Deterministic rebuild:** Rebuilds `notes/` via published `@knolo/box@0.1.2` (`build` + `export --license Apache-2.0`) in a temporary directory and asserts `findings: []`, `overrides: []`, and byte-for-byte equality with `proof/auth-invariants.v5`, `proof/pin.json`, `proof/policy.json`, and `proof/output.json`.
2. **Live stdio MCP mount:** Starts published `@knolo/mcp@0.2.4` over stdio JSON-RPC, runs `initialize`, `tools/list`, `knolo_status`, `knolo_verify`, and all 12 `knolo_search` + `knolo_get` calls (asserting strictly 1 unique hit per query with `match: "all"`).
3. **CLI receipt verification & citation:** Runs published `@knolo/cli@6.2.11` `receipt verify` and `receipt cite` on all 12 committed redacted bundles and asserts exact equality with `proof/output.json`.
4. **Question-binding & redacted-field/span attack rejection:** Verifies all 12/12 bound pairs, explicitly rejects all **132/132** mismatched `(receipt_i, question_j)` pairs (`i ≠ j`), and explicitly rejects **4/4** redacted-receipt attacks (swapped `receipt.query` text, downgraded `receipt.match: "any"`, truncated `[0, 0]` byte span, and duplicate `returned` spans).
5. **Cryptographic tamper rejection (6/6 fail closed):** 1-byte flip in `proof/auth-invariants.v5` (rejected by both `verify` and `cite`), mismatched `pack.stateRoot`, mismatched `pack.byteSha256`, tampered `receipt.queryResult.plan`, tampered `policy` (`default: "allow"`), and tampered `sha256` pin at `@knolo/mcp` startup.

---

## License & Disclosure

Licensed under the **Apache License 2.0** ([`LICENSE`](LICENSE)). All fixtures, identifiers, and `.example.test` domains are completely synthetic and contain no credentials, personal data, or private records.

An automated coding agent produced and tested this pack. I am the entrant and stand behind the submission. I confirm I have the right to contribute it under Apache-2.0.

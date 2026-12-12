# MALFORMED_CLOCK: Fail-Closed Strict RFC-3339 Calendar Parsing

Precedence: 1 (highest — runs before any temporal comparison)

**Invariant.** Every temporal bound (`evaluationTime`, `issuedAt`, `notBefore`, `expiresAt`, `key.notBefore`, `key.expiresAt`, `key.revokedAt`, `session.revokedAt`, `user.revokedBefore`, and `session.mfaVerifiedAt` when present) MUST be a strict RFC-3339 timestamp string matching `YYYY-MM-DDTHH:MM:SS(.sss)?(Z|[+-]HH:MM)` with real Gregorian calendar validation and an explicit UTC offset. Inverted intervals (`expiresAt < notBefore` or `key.expiresAt < key.notBefore`) and out-of-range skew ceilings (`maxSkewSec < 0` or `maxSkewSec > 300`) fail closed immediately.

**Failure mode.** Lenient parsers silently normalize impossible dates or ambiguous timestamps. JavaScript `Date.parse("2026-02-29T12:00:00Z")` performs silent calendar rollover into March 1, missing timezone offsets parse in the host machine's local timezone, and non-string values (`null`, numeric epoch coercion, booleans) are often skipped as unset instead of failing closed.

**Required remediation.** Reject any timestamp that fails strict calendar and offset parsing before evaluating key, session, or token validity. Enforce Gregorian leap-year rules (`year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0)`): `2024-02-29` and `2000-02-29` are valid, while `2026-02-29` and `1900-02-29` are invalid.

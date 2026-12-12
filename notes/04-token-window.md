# EXPIRED_OR_FUTURE_TOKEN: Token Window, Skew Ceiling, and Max Lifetime

Precedence: 4 (after session revocation checks)

**Invariant.** Token validity windows MUST enforce bounded clock skew (`0 <= maxSkewSec <= 300`, default `30`), strict half-open boundaries, and a hard maximum token lifetime (`maxLifetimeSec`):
- `evaluationTime >= token.notBefore - maxSkewSec`
- `evaluationTime < token.expiresAt + maxSkewSec` (exact expiry plus skew is expired)
- `token.issuedAt <= evaluationTime + maxSkewSec` (rejects future-dated tokens)
- `token.expiresAt - token.issuedAt <= policy.maxLifetimeSec`

**Failure mode.** Allowing unbounded clock skew, using `<=` instead of `<` at the expiry edge, or skipping maximum lifetime enforcement lets misconfigured issuers mint multi-year tokens or accept expired credentials past the intended skew ceiling.

**Required remediation.** Clamp `maxSkewSec` to `[0, 300]` seconds, evaluate `notBefore` and `expiresAt` strictly over `[nbf - skew, exp + skew)`, reject future `issuedAt` beyond `evaluationTime + skew`, and cap total token lifetime `expiresAt - issuedAt` against `policy.maxLifetimeSec`.

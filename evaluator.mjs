import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const INVARIANTS = Object.freeze([
  Object.freeze({
    precedence: 1,
    code: 'MALFORMED_CLOCK',
    slug: '01-malformed-clock',
    notePath: 'notes/01-malformed-clock.md',
    query: 'malformed clock calendar rollover gregorian',
    summary: 'Fail-closed strict RFC-3339 calendar, offset, and range parsing',
  }),
  Object.freeze({
    precedence: 2,
    code: 'REVOKED_KEY',
    slug: '02-revoked-key',
    notePath: 'notes/02-revoked-key.md',
    query: 'revoked signing key jwks rotation',
    summary: 'Signing key revocation and half-open [notBefore, expiresAt) bounds',
  }),
  Object.freeze({
    precedence: 3,
    code: 'REVOKED_SESSION',
    slug: '03-revoked-session',
    notePath: 'notes/03-revoked-session.md',
    query: 'revoked session logout generation cutoff',
    summary: 'Session revocation, inclusive logout-all cutoff, and generation floor',
  }),
  Object.freeze({
    precedence: 4,
    code: 'EXPIRED_OR_FUTURE_TOKEN',
    slug: '04-token-window',
    notePath: 'notes/04-token-window.md',
    query: 'token window skew ceiling lifetime',
    summary: 'Bounded clock skew ceiling, half-open window, and max lifetime',
  }),
  Object.freeze({
    precedence: 5,
    code: 'ALG_OR_AUD_MISMATCH',
    slug: '05-alg-audience',
    notePath: 'notes/05-alg-audience.md',
    query: 'algorithm confusion exact audience issuer',
    summary: 'Algorithm allowlist (no none/confusion), exact issuer, exact audience',
  }),
  Object.freeze({
    precedence: 6,
    code: 'CSRF_ORIGIN_MISMATCH',
    slug: '06-csrf-origin',
    notePath: 'notes/06-csrf-origin.md',
    query: 'csrf origin prefix spoofing override',
    summary: 'Cookie-auth canonical Origin, Fetch Metadata, and method-override guard',
  }),
  Object.freeze({
    precedence: 7,
    code: 'TENANT_ISOLATION_BREACH',
    slug: '07-tenant-isolation',
    notePath: 'notes/07-tenant-isolation.md',
    query: 'tenant isolation prefix idor auditor',
    summary: 'Canonical tenant boundary and cross-tenant IDOR prevention',
  }),
  Object.freeze({
    precedence: 8,
    code: 'STEP_UP_MFA_REQUIRED',
    slug: '08-step-up-mfa',
    notePath: 'notes/08-step-up-mfa.md',
    query: 'step mfa freshness assurance recency',
    summary: 'Fresh step-up MFA assurance level and recency window',
  }),
  Object.freeze({
    precedence: 9,
    code: 'RBAC_DENY_OVERRIDES',
    slug: '09-rbac-deny',
    notePath: 'notes/09-rbac-deny.md',
    query: 'rbac explicit deny precedence multirole',
    summary: 'Order-independent explicit deny precedence across multi-role principals',
  }),
  Object.freeze({
    precedence: 10,
    code: 'INSUFFICIENT_SCOPE',
    slug: '10-insufficient-scope',
    notePath: 'notes/10-insufficient-scope.md',
    query: 'insufficient scope narrowing intersection privilege',
    summary: 'Least-privilege intersection of RBAC grants and OAuth token scopes',
  }),
  Object.freeze({
    precedence: 11,
    code: 'RATE_OR_REPLAY_GUARD',
    slug: '11-replay-guard',
    notePath: 'notes/11-replay-guard.md',
    query: 'anti replay jti thumbprint dpop',
    summary: 'Single-use jti anti-replay and sender-constrained thumbprint binding',
  }),
  Object.freeze({
    precedence: 12,
    code: 'ALLOW',
    slug: '12-allow-invariants',
    notePath: 'notes/12-allow-invariants.md',
    query: 'allow invariants auditable decision trace',
    summary: 'All eleven fail-closed auth invariants satisfied',
  }),
]);

export const INVARIANT_BY_CODE = Object.freeze(
  Object.assign(
    Object.create(null),
    Object.fromEntries(INVARIANTS.map((item) => [item.code, item]))
  )
);

const RFC3339_RE =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?([Zz]|([+-])(\d{2}):(\d{2}))$/;
const TENANT_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const ORIGIN_RE = /^(https?):\/\/([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::(\d{1,5}))?$/;
const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const METHOD_RE = /^[A-Z]+$/;
const MAX_SAFE_SECONDS = Math.floor(Number.MAX_SAFE_INTEGER / 1000);
const SAFE_HTTP_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE']);
const ALLOWED_FETCH_SITES = new Set(['same-origin', 'same-site', 'none']);
const MFA_RANK = Object.freeze(
  Object.assign(Object.create(null), { aal1: 1, aal2: 2, aal3: 3 })
);

export function isLeapYear(year) {
  return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
}

export function daysInMonth(year, month) {
  if (month === 2) return isLeapYear(year) ? 29 : 28;
  if (month === 4 || month === 6 || month === 9 || month === 11) return 30;
  return 31;
}

export function parseStrictRfc3339Ms(value) {
  if (typeof value !== 'string') {
    return { ok: false, reason: 'timestamp must be an RFC-3339 string' };
  }
  const match = RFC3339_RE.exec(value);
  if (!match) {
    return { ok: false, reason: `invalid RFC-3339 syntax: ${value}` };
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const fracRaw = match[7] ?? '';
  const ms = fracRaw ? Number(fracRaw.padEnd(3, '0')) : 0;

  if (month < 1 || month > 12) {
    return { ok: false, reason: `month out of range: ${month}` };
  }
  const maxDay = daysInMonth(year, month);
  if (day < 1 || day > maxDay) {
    return { ok: false, reason: `calendar day out of range: ${year}-${match[2]}-${match[3]}` };
  }
  if (hour > 23 || minute > 59 || second > 59) {
    return { ok: false, reason: 'clock component out of range' };
  }

  let offsetMs = 0;
  if (match[8] !== 'Z' && match[8] !== 'z') {
    const sign = match[9] === '+' ? 1 : -1;
    const offH = Number(match[10]);
    const offM = Number(match[11]);
    if (offH > 23 || offM > 59) {
      return { ok: false, reason: `UTC offset out of range: ${match[8]}` };
    }
    offsetMs = sign * (offH * 60 + offM) * 60_000;
  }

  // Avoid Date.UTC(0..99, ...) which JavaScript silently aliases to 1900..1999.
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, ms);
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day
  ) {
    return { ok: false, reason: `calendar rollover rejected: ${year}-${match[2]}-${match[3]}` };
  }
  const utcMs = date.getTime() - offsetMs;
  if (!Number.isSafeInteger(utcMs)) {
    return { ok: false, reason: 'timestamp out of safe integer bounds' };
  }
  return { ok: true, ms: utcMs };
}

export function canonicalizeOrigin(raw) {
  if (typeof raw !== 'string' || raw.length === 0) {
    return { ok: false, reason: 'origin must be a non-empty string' };
  }
  const match = ORIGIN_RE.exec(raw);
  if (!match) {
    return { ok: false, reason: `origin must be canonical scheme://host[:port]: ${raw}` };
  }
  const scheme = match[1].toLowerCase();
  const host = match[2].toLowerCase();
  const portText = match[3];

  if (!host.startsWith('[')) {
    if (host.startsWith('.') || host.endsWith('.') || host.includes('..') || host.length > 253) {
      return { ok: false, reason: `malformed origin host: ${host}` };
    }
    const labels = host.split('.');
    if (labels.some((label) => !HOST_LABEL_RE.test(label))) {
      return { ok: false, reason: `malformed origin host label: ${host}` };
    }
  }

  let port = null;
  if (portText !== undefined) {
    if (portText.length > 1 && portText.startsWith('0')) {
      return { ok: false, reason: `non-canonical leading-zero port: ${portText}` };
    }
    port = Number(portText);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { ok: false, reason: `port out of range: ${portText}` };
    }
  }

  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false, reason: `unparseable origin URL: ${raw}` };
  }
  if (
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.pathname !== '/' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    return { ok: false, reason: `origin contains forbidden URL components: ${raw}` };
  }
  // Reject non-canonical IPv4 shorthand (octal 0177.0.0.1, hex 0x7f000001, decimal 2130706433, 127.1).
  if (!host.startsWith('[') && parsed.hostname !== host) {
    return { ok: false, reason: `non-canonical origin host: ${host}` };
  }

  const isDefaultPort =
    (scheme === 'https' && port === 443) || (scheme === 'http' && port === 80);
  const canonicalPort = port === null || isDefaultPort ? '' : `:${port}`;
  return { ok: true, origin: `${scheme}://${parsed.hostname}${canonicalPort}` };
}

export function effectiveHttpMethod(request) {
  if (!request || typeof request !== 'object') return null;
  if (typeof request.method !== 'string') return null;
  const base = request.method.toUpperCase();
  if (!METHOD_RE.test(base)) return null;

  if (request.methodOverride === undefined) return base;
  if (typeof request.methodOverride !== 'string') return null;
  const override = request.methodOverride.toUpperCase();
  if (!METHOD_RE.test(override)) return null;

  // Fail closed: override can escalate a safe verb to state-changing,
  // and cannot downgrade a state-changing HTTP verb into a safe verb.
  if (!SAFE_HTTP_METHODS.has(override)) return override;
  if (!SAFE_HTTP_METHODS.has(base)) return base;
  return override;
}

function fail(code, reason, detail = {}) {
  const info = INVARIANT_BY_CODE[code];
  return {
    decision: 'DENY',
    verdict: info.code,
    precedence: info.precedence,
    notePath: info.notePath,
    query: info.query,
    reason,
    trace: detail,
  };
}

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isCanonicalStringArray(value) {
  return (
    Array.isArray(value) &&
    value.every((item) => typeof item === 'string' && item.length > 0 && item === item.trim())
  );
}

function parseOptionalTimestamp(value, label) {
  if (value === undefined) return { ok: true, present: false, ms: null };
  const parsed = parseStrictRfc3339Ms(value);
  if (!parsed.ok) {
    return { ok: false, reason: `${label}: ${parsed.reason}` };
  }
  return { ok: true, present: true, ms: parsed.ms };
}

function sortedUniqueStrings(values) {
  return [...new Set(values)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

export function evaluateAuthRequest(scenario) {
  if (!isPlainObject(scenario)) {
    return fail('MALFORMED_CLOCK', 'scenario must be a JSON object');
  }

  const policy = isPlainObject(scenario.policy) ? scenario.policy : {};
  const token = isPlainObject(scenario.token) ? scenario.token : {};
  const session = isPlainObject(scenario.session) ? scenario.session : null;
  const user = isPlainObject(scenario.user) ? scenario.user : null;
  const request = isPlainObject(scenario.request) ? scenario.request : {};
  const resource = isPlainObject(scenario.resource) ? scenario.resource : {};
  const keysetValid =
    Array.isArray(scenario.keyset) && scenario.keyset.every((entry) => isPlainObject(entry));
  const keyset = Array.isArray(scenario.keyset) ? scenario.keyset : [];

  // 1. MALFORMED_CLOCK — validate all timestamps, skew ceiling, and interval ordering first
  const evalTs = parseStrictRfc3339Ms(scenario.evaluationTime);
  if (!evalTs.ok) {
    return fail('MALFORMED_CLOCK', `evaluationTime: ${evalTs.reason}`);
  }

  const maxSkewSec = policy.maxSkewSec === undefined ? 30 : policy.maxSkewSec;
  if (!Number.isSafeInteger(maxSkewSec) || maxSkewSec < 0 || maxSkewSec > 300) {
    return fail('MALFORMED_CLOCK', `policy.maxSkewSec must be an integer in [0, 300]`);
  }

  const maxLifetimeSec = policy.maxLifetimeSec === undefined ? 86400 : policy.maxLifetimeSec;
  if (!Number.isSafeInteger(maxLifetimeSec) || maxLifetimeSec <= 0 || maxLifetimeSec > MAX_SAFE_SECONDS) {
    return fail('MALFORMED_CLOCK', `policy.maxLifetimeSec must be a positive safe integer`);
  }

  const mfaMaxAgeSec = policy.mfaMaxAgeSec === undefined ? 300 : policy.mfaMaxAgeSec;
  if (!Number.isSafeInteger(mfaMaxAgeSec) || mfaMaxAgeSec < 0 || mfaMaxAgeSec > MAX_SAFE_SECONDS) {
    return fail('MALFORMED_CLOCK', `policy.mfaMaxAgeSec must be a non-negative safe integer`);
  }

  const issuedTs = parseStrictRfc3339Ms(token.issuedAt);
  if (!issuedTs.ok) return fail('MALFORMED_CLOCK', `token.issuedAt: ${issuedTs.reason}`);
  const notBeforeTs = parseStrictRfc3339Ms(token.notBefore);
  if (!notBeforeTs.ok) return fail('MALFORMED_CLOCK', `token.notBefore: ${notBeforeTs.reason}`);
  const expiresTs = parseStrictRfc3339Ms(token.expiresAt);
  if (!expiresTs.ok) return fail('MALFORMED_CLOCK', `token.expiresAt: ${expiresTs.reason}`);
  if (expiresTs.ms < notBeforeTs.ms || expiresTs.ms < issuedTs.ms) {
    return fail('MALFORMED_CLOCK', 'token has inverted validity interval (expiresAt < notBefore or issuedAt)');
  }

  const matchedKeys =
    typeof token.kid === 'string' && token.kid.length > 0
      ? keyset.filter((entry) => isPlainObject(entry) && entry.kid === token.kid)
      : [];

  let keyNotBeforeMs = null;
  let keyExpiresMs = null;
  let keyRevoked = { ok: true, present: false, ms: null };
  for (const candidateKey of matchedKeys) {
    const knb = parseStrictRfc3339Ms(candidateKey.notBefore);
    if (!knb.ok) return fail('MALFORMED_CLOCK', `key.notBefore: ${knb.reason}`);
    const kexp = parseStrictRfc3339Ms(candidateKey.expiresAt);
    if (!kexp.ok) return fail('MALFORMED_CLOCK', `key.expiresAt: ${kexp.reason}`);
    if (kexp.ms < knb.ms) {
      return fail('MALFORMED_CLOCK', 'key has inverted validity interval (expiresAt < notBefore)');
    }
    const krev = parseOptionalTimestamp(candidateKey.revokedAt, 'key.revokedAt');
    if (!krev.ok) return fail('MALFORMED_CLOCK', krev.reason);
    if (matchedKeys.length === 1) {
      keyNotBeforeMs = knb.ms;
      keyExpiresMs = kexp.ms;
      keyRevoked = krev;
    }
  }

  const sessionRevoked = parseOptionalTimestamp(session?.revokedAt, 'session.revokedAt');
  if (!sessionRevoked.ok) return fail('MALFORMED_CLOCK', sessionRevoked.reason);

  const userRevokedBefore = parseOptionalTimestamp(user?.revokedBefore, 'user.revokedBefore');
  if (!userRevokedBefore.ok) return fail('MALFORMED_CLOCK', userRevokedBefore.reason);

  const mfaVerified = parseOptionalTimestamp(session?.mfaVerifiedAt, 'session.mfaVerifiedAt');
  if (!mfaVerified.ok) return fail('MALFORMED_CLOCK', mfaVerified.reason);

  // 2. REVOKED_KEY — unknown/duplicate/malformed kid, revoked key, or outside half-open [notBefore, expiresAt)
  if (!keysetValid) {
    return fail('REVOKED_KEY', 'trusted keyset is missing or contains a malformed key entry');
  }
  if (matchedKeys.length === 0) {
    return fail('REVOKED_KEY', 'signing key kid is unknown or absent from trusted keyset', {
      kid: typeof token.kid === 'string' ? token.kid : null,
    });
  }
  if (matchedKeys.length > 1) {
    return fail('REVOKED_KEY', 'signing key kid is ambiguous (duplicate entries in trusted keyset)', {
      kid: token.kid,
      duplicateCount: matchedKeys.length,
    });
  }
  const matchedKey = matchedKeys[0];
  if (keyRevoked.present && evalTs.ms >= keyRevoked.ms) {
    return fail('REVOKED_KEY', 'signing key is revoked at evaluationTime', {
      kid: matchedKey.kid,
      revokedAt: matchedKey.revokedAt,
    });
  }
  if (evalTs.ms < keyNotBeforeMs) {
    return fail('REVOKED_KEY', 'signing key is not yet active at evaluationTime', {
      kid: matchedKey.kid,
      notBefore: matchedKey.notBefore,
    });
  }
  if (evalTs.ms >= keyExpiresMs) {
    return fail('REVOKED_KEY', 'signing key is expired at half-open expiresAt boundary', {
      kid: matchedKey.kid,
      expiresAt: matchedKey.expiresAt,
    });
  }

  // 3. REVOKED_SESSION — explicit session revocation, logout-all cutoff, generation floor
  if (!session) {
    return fail('REVOKED_SESSION', 'session record is missing');
  }
  if (!user) {
    return fail('REVOKED_SESSION', 'user record is missing');
  }
  if (sessionRevoked.present && evalTs.ms >= sessionRevoked.ms) {
    return fail('REVOKED_SESSION', 'session is explicitly revoked at evaluationTime', {
      sessionRevokedAt: session.revokedAt,
    });
  }
  if (userRevokedBefore.present && issuedTs.ms <= userRevokedBefore.ms) {
    return fail('REVOKED_SESSION', 'token issued at or before user global logout cutoff', {
      issuedAt: token.issuedAt,
      userRevokedBefore: user.revokedBefore,
    });
  }
  const minGeneration = user.minGeneration === undefined ? 1 : user.minGeneration;
  const tokenGeneration = token.generation === undefined ? 1 : token.generation;
  if (
    !Number.isSafeInteger(minGeneration) ||
    !Number.isSafeInteger(tokenGeneration) ||
    minGeneration < 1 ||
    tokenGeneration < 1 ||
    tokenGeneration < minGeneration
  ) {
    return fail('REVOKED_SESSION', 'token generation is invalid or below user minimum generation', {
      tokenGeneration,
      minGeneration,
    });
  }

  // 4. EXPIRED_OR_FUTURE_TOKEN — bounded skew ceiling, half-open window, max lifetime
  const skewMs = maxSkewSec * 1000;
  if (evalTs.ms < notBeforeTs.ms - skewMs) {
    return fail('EXPIRED_OR_FUTURE_TOKEN', 'token is not yet valid before notBefore - maxSkewSec', {
      maxSkewSec,
    });
  }
  if (evalTs.ms >= expiresTs.ms + skewMs) {
    return fail('EXPIRED_OR_FUTURE_TOKEN', 'token is expired at or past expiresAt + maxSkewSec', {
      maxSkewSec,
    });
  }
  if (issuedTs.ms > evalTs.ms + skewMs) {
    return fail('EXPIRED_OR_FUTURE_TOKEN', 'token issuedAt is in the future beyond maxSkewSec', {
      maxSkewSec,
    });
  }
  const lifetimeMs = expiresTs.ms - issuedTs.ms;
  if (lifetimeMs > maxLifetimeSec * 1000) {
    return fail('EXPIRED_OR_FUTURE_TOKEN', 'token lifetime exceeds policy.maxLifetimeSec', {
      lifetimeSec: Math.ceil(lifetimeMs / 1000),
      maxLifetimeSec,
    });
  }

  // 5. ALG_OR_AUD_MISMATCH — explicit algorithm pinning, exact issuer, exact audience
  const allowedAlgs = Array.isArray(policy.allowedAlgs) ? policy.allowedAlgs : [];
  if (
    allowedAlgs.length === 0 ||
    allowedAlgs.some(
      (alg) =>
        typeof alg !== 'string' ||
        alg.length === 0 ||
        alg !== alg.trim() ||
        alg.toLowerCase() === 'none'
    )
  ) {
    return fail('ALG_OR_AUD_MISMATCH', 'policy.allowedAlgs is missing or contains forbidden algorithm');
  }
  if (
    typeof token.alg !== 'string' ||
    token.alg.length === 0 ||
    token.alg.toLowerCase() === 'none' ||
    !allowedAlgs.includes(token.alg) ||
    token.alg !== matchedKey.alg
  ) {
    return fail('ALG_OR_AUD_MISMATCH', 'token algorithm rejected or mismatched with signing key', {
      tokenAlg: typeof token.alg === 'string' ? token.alg : null,
      keyAlg: typeof matchedKey.alg === 'string' ? matchedKey.alg : null,
    });
  }
  if (
    typeof policy.expectedIssuer !== 'string' ||
    policy.expectedIssuer.length === 0 ||
    token.issuer !== policy.expectedIssuer
  ) {
    return fail('ALG_OR_AUD_MISMATCH', 'token issuer does not exactly match policy.expectedIssuer', {
      issuer: typeof token.issuer === 'string' ? token.issuer : null,
    });
  }
  if (
    typeof policy.expectedAudience !== 'string' ||
    policy.expectedAudience.length === 0 ||
    !Array.isArray(token.audience) ||
    token.audience.length === 0 ||
    !token.audience.every((aud) => typeof aud === 'string' && aud.length > 0) ||
    !token.audience.includes(policy.expectedAudience)
  ) {
    return fail('ALG_OR_AUD_MISMATCH', 'token audience is malformed or does not contain exact policy.expectedAudience', {
      expectedAudience: typeof policy.expectedAudience === 'string' ? policy.expectedAudience : null,
    });
  }

  // 6. CSRF_ORIGIN_MISMATCH — cookie-auth state-changing Origin + Sec-Fetch-Site + CSRF token
  const effMethod = effectiveHttpMethod(request);
  if (!effMethod) {
    return fail('CSRF_ORIGIN_MISMATCH', 'request HTTP method or override is malformed');
  }
  if (request.authTransport !== 'cookie' && request.authTransport !== 'bearer') {
    return fail('CSRF_ORIGIN_MISMATCH', 'request.authTransport must be cookie or bearer');
  }
  const isStateChanging = !SAFE_HTTP_METHODS.has(effMethod);
  if (request.authTransport === 'cookie' && isStateChanging) {
    if (!Array.isArray(policy.allowedOrigins) || policy.allowedOrigins.length === 0) {
      return fail('CSRF_ORIGIN_MISMATCH', 'policy.allowedOrigins is missing or empty for cookie auth', {
        effectiveMethod: effMethod,
      });
    }
    const canonicalAllowed = new Set();
    for (const candidate of policy.allowedOrigins) {
      const parsedOrigin = canonicalizeOrigin(candidate);
      if (!parsedOrigin.ok) {
        return fail('CSRF_ORIGIN_MISMATCH', `policy.allowedOrigins contains malformed origin: ${parsedOrigin.reason}`, {
          effectiveMethod: effMethod,
        });
      }
      canonicalAllowed.add(parsedOrigin.origin);
    }
    const reqOrigin = canonicalizeOrigin(request.origin);
    if (!reqOrigin.ok || !canonicalAllowed.has(reqOrigin.origin)) {
      return fail('CSRF_ORIGIN_MISMATCH', 'request Origin missing, malformed, or not in allowedOrigins', {
        effectiveMethod: effMethod,
        origin: typeof request.origin === 'string' ? request.origin : null,
      });
    }
    if (
      request.secFetchSite !== undefined &&
      (typeof request.secFetchSite !== 'string' || !ALLOWED_FETCH_SITES.has(request.secFetchSite))
    ) {
      return fail('CSRF_ORIGIN_MISMATCH', 'Sec-Fetch-Site indicates cross-site or unrecognized context', {
        effectiveMethod: effMethod,
        secFetchSite: request.secFetchSite,
      });
    }
    if (request.csrfTokenMatches !== true) {
      return fail('CSRF_ORIGIN_MISMATCH', 'synchronizer CSRF token did not match', {
        effectiveMethod: effMethod,
      });
    }
  }

  // 7. TENANT_ISOLATION_BREACH — canonical tenant IDs & cross-tenant isolation
  if (typeof token.tenantId !== 'string' || !TENANT_RE.test(token.tenantId)) {
    return fail('TENANT_ISOLATION_BREACH', 'token.tenantId is missing or non-canonical');
  }
  if (typeof resource.tenantId !== 'string' || !TENANT_RE.test(resource.tenantId)) {
    return fail('TENANT_ISOLATION_BREACH', 'resource.tenantId is missing or non-canonical');
  }
  const rolesValid = isCanonicalStringArray(token.roles);
  const roles = rolesValid ? token.roles : [];
  let crossTenantAudit = false;
  if (token.tenantId !== resource.tenantId) {
    const canAuditRead =
      rolesValid &&
      roles.includes('platform_auditor') &&
      resource.allowPlatformAudit === true &&
      request.action === 'read';
    if (!canAuditRead) {
      return fail('TENANT_ISOLATION_BREACH', 'cross-tenant access denied by tenant isolation boundary', {
        tokenTenantId: token.tenantId,
        resourceTenantId: resource.tenantId,
        action: typeof request.action === 'string' ? request.action : null,
      });
    }
    crossTenantAudit = true;
  }

  // 8. STEP_UP_MFA_REQUIRED — fresh assurance level for sensitive actions/resources
  if (
    resource.requiresStepUpMfa !== undefined &&
    typeof resource.requiresStepUpMfa !== 'boolean'
  ) {
    return fail('STEP_UP_MFA_REQUIRED', 'resource.requiresStepUpMfa must be a boolean when provided');
  }
  if (policy.stepUpActions !== undefined && !isCanonicalStringArray(policy.stepUpActions)) {
    return fail('STEP_UP_MFA_REQUIRED', 'policy.stepUpActions must be an array of non-empty strings');
  }
  const stepUpActions = policy.stepUpActions ?? [];
  const needsStepUp =
    resource.requiresStepUpMfa === true ||
    (typeof request.action === 'string' && stepUpActions.includes(request.action));
  if (needsStepUp) {
    const requiredLevel = policy.requiredMfaLevel === undefined ? 'aal2' : policy.requiredMfaLevel;
    const requiredRank =
      typeof requiredLevel === 'string' && Object.hasOwn(MFA_RANK, requiredLevel)
        ? MFA_RANK[requiredLevel]
        : 0;
    const actualRank =
      typeof session.mfaLevel === 'string' && Object.hasOwn(MFA_RANK, session.mfaLevel)
        ? MFA_RANK[session.mfaLevel]
        : 0;
    if (requiredRank === 0 || actualRank < requiredRank) {
      return fail('STEP_UP_MFA_REQUIRED', 'session MFA assurance level is invalid or below requiredMfaLevel', {
        requiredMfaLevel: typeof requiredLevel === 'string' ? requiredLevel : null,
        actualMfaLevel: typeof session.mfaLevel === 'string' ? session.mfaLevel : null,
      });
    }
    if (!mfaVerified.present) {
      return fail('STEP_UP_MFA_REQUIRED', 'session.mfaVerifiedAt is required for step-up action');
    }
    if (mfaVerified.ms > evalTs.ms + skewMs) {
      return fail('STEP_UP_MFA_REQUIRED', 'session.mfaVerifiedAt is in the future beyond skew');
    }
    const mfaAgeMs = evalTs.ms - mfaVerified.ms;
    if (mfaAgeMs > mfaMaxAgeSec * 1000) {
      return fail('STEP_UP_MFA_REQUIRED', 'session MFA verification exceeded policy.mfaMaxAgeSec', {
        mfaAgeSec: Math.ceil(mfaAgeMs / 1000),
        mfaMaxAgeSec,
      });
    }
  }

  // 9. RBAC_DENY_OVERRIDES — order-independent explicit deny precedence
  const action = typeof request.action === 'string' && request.action.length > 0 ? request.action : null;
  const resourceType =
    typeof resource.type === 'string' && resource.type.length > 0 ? resource.type : null;
  if (policy.rbacRules !== undefined && !Array.isArray(policy.rbacRules)) {
    return fail('RBAC_DENY_OVERRIDES', 'policy.rbacRules must be an array');
  }
  const rbacRules = policy.rbacRules ?? [];

  const matchingDenies = [];
  const matchingAllows = [];
  for (let idx = 0; idx < rbacRules.length; idx += 1) {
    const rule = rbacRules[idx];
    if (
      !isPlainObject(rule) ||
      (rule.effect !== 'allow' && rule.effect !== 'deny') ||
      typeof rule.role !== 'string' ||
      rule.role.length === 0 ||
      typeof rule.resourceType !== 'string' ||
      rule.resourceType.length === 0 ||
      typeof rule.action !== 'string' ||
      rule.action.length === 0
    ) {
      return fail('RBAC_DENY_OVERRIDES', 'malformed RBAC policy rule rejected fail-closed', {
        ruleIndex: idx,
      });
    }
    if (!action || !resourceType) continue;
    const roleMatch = rule.role === '*' || roles.includes(rule.role);
    const typeMatch = rule.resourceType === '*' || rule.resourceType === resourceType;
    const actionMatch = rule.action === '*' || rule.action === action;
    if (!roleMatch || !typeMatch || !actionMatch) continue;
    const ruleId =
      typeof rule.id === 'string' && rule.id.length > 0
        ? rule.id
        : `${rule.effect}:${rule.role}:${rule.resourceType}:${rule.action}`;
    if (rule.effect === 'deny') {
      matchingDenies.push(ruleId);
    } else {
      matchingAllows.push(ruleId);
    }
  }
  if (matchingDenies.length > 0) {
    return fail('RBAC_DENY_OVERRIDES', 'explicit RBAC deny rule overrides any allow grant', {
      matchedDenyRuleIds: sortedUniqueStrings(matchingDenies),
    });
  }

  // 10. INSUFFICIENT_SCOPE — intersection of RBAC allow AND OAuth token scope
  if (!rolesValid) {
    return fail('INSUFFICIENT_SCOPE', 'token.roles must be an array of non-empty canonical role strings');
  }
  if (!action || !resourceType || matchingAllows.length === 0) {
    return fail('INSUFFICIENT_SCOPE', 'no RBAC allow rule grants the requested action on resource type', {
      action,
      resourceType,
    });
  }
  if (!isCanonicalStringArray(token.scopes)) {
    return fail('INSUFFICIENT_SCOPE', 'token.scopes must be an array of non-empty canonical scope strings');
  }
  if (
    policy.allowWildcardScopes !== undefined &&
    typeof policy.allowWildcardScopes !== 'boolean'
  ) {
    return fail('INSUFFICIENT_SCOPE', 'policy.allowWildcardScopes must be a boolean when provided');
  }
  const scopes = token.scopes;
  const requiredScope = `${resourceType}:${action}`;
  const allowWildcardScopes = policy.allowWildcardScopes === true;
  const hasScope =
    scopes.includes(requiredScope) ||
    (allowWildcardScopes && (scopes.includes(`${resourceType}:*`) || scopes.includes('*:*')));
  if (!hasScope) {
    return fail('INSUFFICIENT_SCOPE', 'token scopes do not grant the exact required permission', {
      requiredScope,
      tokenScopes: sortedUniqueStrings(scopes),
    });
  }

  // 11. RATE_OR_REPLAY_GUARD — anti-replay jti uniqueness & sender-constrained thumbprint binding
  if (
    policy.requireReplayProtection !== undefined &&
    typeof policy.requireReplayProtection !== 'boolean'
  ) {
    return fail('RATE_OR_REPLAY_GUARD', 'policy.requireReplayProtection must be a boolean when provided');
  }
  if (resource.singleUse !== undefined && typeof resource.singleUse !== 'boolean') {
    return fail('RATE_OR_REPLAY_GUARD', 'resource.singleUse must be a boolean when provided');
  }
  if (
    policy.requireSenderConstrained !== undefined &&
    typeof policy.requireSenderConstrained !== 'boolean'
  ) {
    return fail('RATE_OR_REPLAY_GUARD', 'policy.requireSenderConstrained must be a boolean when provided');
  }
  const needsReplay = policy.requireReplayProtection === true || resource.singleUse === true;
  if (needsReplay) {
    if (typeof token.jti !== 'string' || token.jti.length === 0 || token.jti !== token.jti.trim()) {
      return fail('RATE_OR_REPLAY_GUARD', 'single-use or replay-protected request requires a canonical jti');
    }
    if (
      !isPlainObject(scenario.replayStore) ||
      !Array.isArray(scenario.replayStore.seenJtis) ||
      !scenario.replayStore.seenJtis.every((j) => typeof j === 'string')
    ) {
      return fail('RATE_OR_REPLAY_GUARD', 'replayStore.seenJtis is missing or malformed');
    }
    if (scenario.replayStore.seenJtis.includes(token.jti)) {
      return fail('RATE_OR_REPLAY_GUARD', 'token jti has already been consumed in replayStore', {
        jti: token.jti,
      });
    }
  }

  const needsSenderBinding =
    policy.requireSenderConstrained === true || token.cnfThumbprint !== undefined;
  if (needsSenderBinding) {
    if (
      typeof token.cnfThumbprint !== 'string' ||
      token.cnfThumbprint.length === 0 ||
      token.cnfThumbprint !== token.cnfThumbprint.trim() ||
      typeof request.clientThumbprint !== 'string' ||
      request.clientThumbprint.length === 0 ||
      request.clientThumbprint !== request.clientThumbprint.trim() ||
      request.clientThumbprint !== token.cnfThumbprint
    ) {
      return fail('RATE_OR_REPLAY_GUARD', 'sender-constrained cnf thumbprint does not match client proof', {
        hasTokenThumbprint: typeof token.cnfThumbprint === 'string' && token.cnfThumbprint.length > 0,
        hasClientThumbprint:
          typeof request.clientThumbprint === 'string' && request.clientThumbprint.length > 0,
      });
    }
  }

  // 12. ALLOW — all 11 invariants satisfied
  const allowInfo = INVARIANT_BY_CODE.ALLOW;
  return {
    decision: 'ALLOW',
    verdict: allowInfo.code,
    precedence: allowInfo.precedence,
    notePath: allowInfo.notePath,
    query: allowInfo.query,
    reason: 'all 11 fail-closed auth invariants satisfied',
    trace: {
      effectiveMethod: effMethod,
      remainingTtlSec: Math.floor((expiresTs.ms - evalTs.ms) / 1000),
      matchedAllowRuleIds: sortedUniqueStrings(matchingAllows),
      requiredScope,
      crossTenantAudit,
    },
  };
}

export function evaluateSuite(cases) {
  return cases.map((item) => {
    const result = evaluateAuthRequest(item.scenario);
    return {
      id: item.id,
      title: item.title,
      expectedVerdict: item.expectedVerdict,
      actualVerdict: result.verdict,
      matched: result.verdict === item.expectedVerdict,
      decision: result.decision,
      precedence: result.precedence,
      notePath: result.notePath,
      query: result.query,
      reason: result.reason,
      trace: result.trace,
    };
  });
}

async function runCli() {
  const inputPath = process.argv[2] ?? 'cases.json';
  const raw = await readFile(path.resolve(process.cwd(), inputPath), 'utf8');
  const parsed = JSON.parse(raw);
  const cases = Array.isArray(parsed) ? parsed : parsed.cases;
  const results = evaluateSuite(cases);

  console.log('Knolo Auth Invariant Evaluator — 12 Canonical Scenarios');
  console.log('=======================================================');
  for (const row of results) {
    const status = row.matched ? 'OK  ' : 'FAIL';
    console.log(
      `[${status}] #${String(row.precedence).padStart(2, '0')} ${row.id.padEnd(22)} -> ${row.decision.padEnd(5)} ${row.actualVerdict.padEnd(24)} (${row.notePath})`
    );
    console.log(`       reason: ${row.reason}`);
  }
  const passed = results.filter((row) => row.matched).length;
  console.log(`\nSummary: ${passed}/${results.length} canonical scenarios matched expected fail-closed verdict.`);
  if (passed !== results.length) {
    process.exitCode = 1;
  }
}

const thisFile = fileURLToPath(import.meta.url);
if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(thisFile)) {
  runCli().catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}

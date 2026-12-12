import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { verifyReceiptQuestionBinding } from './binding.mjs';
import {
  INVARIANTS,
  canonicalizeOrigin,
  daysInMonth,
  effectiveHttpMethod,
  evaluateAuthRequest,
  evaluateSuite,
  parseStrictRfc3339Ms,
} from './evaluator.mjs';

const ROOT = path.dirname(fileURLToPath(import.meta.url));

function makeValidBaseScenario() {
  return {
    evaluationTime: '2026-06-15T12:00:00Z',
    policy: {
      expectedIssuer: 'https://idp.example.test',
      expectedAudience: 'admin-api',
      allowedAlgs: ['EdDSA', 'ES256'],
      allowedOrigins: ['https://portal.example.test'],
      maxSkewSec: 30,
      maxLifetimeSec: 3600,
      mfaMaxAgeSec: 300,
      requiredMfaLevel: 'aal2',
      stepUpActions: ['rotate'],
      requireReplayProtection: true,
      requireSenderConstrained: true,
      rbacRules: [
        { id: 'allow-admin-keys', effect: 'allow', role: 'admin', resourceType: 'keys', action: 'rotate' },
      ],
    },
    keyset: [
      {
        kid: 'k-2026-a',
        alg: 'EdDSA',
        notBefore: '2026-01-01T00:00:00Z',
        expiresAt: '2026-12-31T23:59:59Z',
      },
    ],
    token: {
      kid: 'k-2026-a',
      alg: 'EdDSA',
      issuer: 'https://idp.example.test',
      audience: ['admin-api'],
      tenantId: 'tenant-core',
      roles: ['admin'],
      scopes: ['keys:rotate'],
      issuedAt: '2026-06-15T11:50:00Z',
      notBefore: '2026-06-15T11:50:00Z',
      expiresAt: '2026-06-15T12:50:00Z',
      generation: 4,
      jti: 'jti-base-001',
      cnfThumbprint: 'dpop-thumb-base',
    },
    session: {
      id: 'sess-base',
      mfaLevel: 'aal3',
      mfaVerifiedAt: '2026-06-15T11:58:00Z',
    },
    user: {
      id: 'usr-base',
      minGeneration: 4,
    },
    request: {
      method: 'POST',
      authTransport: 'cookie',
      origin: 'https://portal.example.test',
      secFetchSite: 'same-origin',
      csrfTokenMatches: true,
      action: 'rotate',
      clientThumbprint: 'dpop-thumb-base',
    },
    resource: {
      type: 'keys',
      tenantId: 'tenant-core',
      requiresStepUpMfa: true,
      singleUse: true,
    },
    replayStore: {
      seenJtis: [],
    },
  };
}

// ---------------------------------------------------------------------------
// 1. Strict RFC-3339 Calendar & Leap-Year Matrix (108 tests)
// ---------------------------------------------------------------------------
describe('Strict RFC-3339 calendar and leap-year validation', () => {
  const boundaryYears = [1900, 2000, 2024, 2026];
  for (const year of boundaryYears) {
    for (let month = 1; month <= 12; month += 1) {
      const maxDay = daysInMonth(year, month);
      const mm = String(month).padStart(2, '0');
      const validIso = `${year}-${mm}-${String(maxDay).padStart(2, '0')}T23:59:59Z`;
      const invalidIso = `${year}-${mm}-${String(maxDay + 1).padStart(2, '0')}T00:00:00Z`;

      test(`accepts valid month-end ${validIso}`, () => {
        const res = parseStrictRfc3339Ms(validIso);
        assert.equal(res.ok, true);
        assert.equal(res.ms, Date.UTC(year, month - 1, maxDay, 23, 59, 59, 0));
      });

      test(`rejects rollover day ${invalidIso} fail-closed`, () => {
        const res = parseStrictRfc3339Ms(invalidIso);
        assert.equal(res.ok, false);
      });
    }
  }

  const offsetAndTypeCases = [
    ['lowercase z accepted', '2026-06-15t12:00:00z', true, Date.UTC(2026, 5, 15, 12, 0, 0)],
    ['+00:00 offset accepted', '2026-06-15T12:00:00+00:00', true, Date.UTC(2026, 5, 15, 12, 0, 0)],
    ['+05:30 offset converted to UTC', '2026-06-15T17:30:00+05:30', true, Date.UTC(2026, 5, 15, 12, 0, 0)],
    ['-08:00 offset converted to UTC', '2026-06-15T04:00:00-08:00', true, Date.UTC(2026, 5, 15, 12, 0, 0)],
    ['fractional .5 equals 500ms', '2026-06-15T12:00:00.5Z', true, Date.UTC(2026, 5, 15, 12, 0, 0, 500)],
    ['+24:00 offset rejected', '2026-06-15T12:00:00+24:00', false, null],
    ['+00:60 offset rejected', '2026-06-15T12:00:00+00:60', false, null],
    ['missing timezone offset rejected', '2026-06-15T12:00:00', false, null],
    ['numeric epoch rejected', 1781524800000, false, null],
    ['null rejected', null, false, null],
    ['boolean rejected', true, false, null],
    ['leading space rejected', ' 2026-06-15T12:00:00Z', false, null],
  ];

  for (const [label, input, expectedOk, expectedMs] of offsetAndTypeCases) {
    test(`timestamp edge: ${label}`, () => {
      const res = parseStrictRfc3339Ms(input);
      assert.equal(res.ok, expectedOk);
      if (expectedOk) assert.equal(res.ms, expectedMs);
    });
  }
});

// ---------------------------------------------------------------------------
// 2. Half-Open Temporal & Skew Ceiling Boundary Grid (36 tests)
// ---------------------------------------------------------------------------
describe('Half-open temporal, key, session, skew, and MFA boundaries', () => {
  const cases = [
    ['base scenario allows', () => {}, 'ALLOW'],
    ['unknown kid rejected', (s) => { s.token.kid = 'k-unknown'; }, 'REVOKED_KEY'],
    ['key valid 1s before revokedAt', (s) => { s.keyset[0].revokedAt = '2026-06-15T12:00:01Z'; }, 'ALLOW'],
    ['key revoked at exact revokedAt', (s) => { s.keyset[0].revokedAt = '2026-06-15T12:00:00Z'; }, 'REVOKED_KEY'],
    ['key revoked 1s after revokedAt', (s) => { s.keyset[0].revokedAt = '2026-06-15T11:59:59Z'; }, 'REVOKED_KEY'],
    ['key not yet active 1s before notBefore', (s) => { s.keyset[0].notBefore = '2026-06-15T12:00:01Z'; }, 'REVOKED_KEY'],
    ['key active at exact notBefore', (s) => { s.keyset[0].notBefore = '2026-06-15T12:00:00Z'; }, 'ALLOW'],
    ['key active 1s before expiresAt', (s) => { s.keyset[0].expiresAt = '2026-06-15T12:00:01Z'; }, 'ALLOW'],
    ['key expired at exact expiresAt', (s) => { s.keyset[0].expiresAt = '2026-06-15T12:00:00Z'; }, 'REVOKED_KEY'],
    ['inverted key interval is MALFORMED_CLOCK', (s) => { s.keyset[0].notBefore = '2026-12-31T23:59:59Z'; s.keyset[0].expiresAt = '2026-01-01T00:00:00Z'; }, 'MALFORMED_CLOCK'],
    ['session live 1s before session.revokedAt', (s) => { s.session.revokedAt = '2026-06-15T12:00:01Z'; }, 'ALLOW'],
    ['session revoked at exact session.revokedAt', (s) => { s.session.revokedAt = '2026-06-15T12:00:00Z'; }, 'REVOKED_SESSION'],
    ['null session.revokedAt fails closed as MALFORMED_CLOCK', (s) => { s.session.revokedAt = null; }, 'MALFORMED_CLOCK'],
    ['token issued at exact user.revokedBefore rejected', (s) => { s.user.revokedBefore = '2026-06-15T11:50:00Z'; }, 'REVOKED_SESSION'],
    ['token issued 1s after user.revokedBefore allowed', (s) => { s.user.revokedBefore = '2026-06-15T11:49:59Z'; }, 'ALLOW'],
    ['token generation below minGeneration rejected', (s) => { s.token.generation = 3; s.user.minGeneration = 4; }, 'REVOKED_SESSION'],
    ['token generation equal to minGeneration allowed', (s) => { s.token.generation = 4; s.user.minGeneration = 4; }, 'ALLOW'],
    ['missing session object rejected', (s) => { s.session = null; }, 'REVOKED_SESSION'],
    ['maxSkewSec = 0 accepted', (s) => { s.policy.maxSkewSec = 0; }, 'ALLOW'],
    ['maxSkewSec = 300 accepted', (s) => { s.policy.maxSkewSec = 300; }, 'ALLOW'],
    ['maxSkewSec = -1 rejected as MALFORMED_CLOCK', (s) => { s.policy.maxSkewSec = -1; }, 'MALFORMED_CLOCK'],
    ['maxSkewSec = 301 rejected as MALFORMED_CLOCK', (s) => { s.policy.maxSkewSec = 301; }, 'MALFORMED_CLOCK'],
    ['non-integer maxSkewSec rejected as MALFORMED_CLOCK', (s) => { s.policy.maxSkewSec = 10.5; }, 'MALFORMED_CLOCK'],
    ['token valid at exact nbf - skew', (s) => { s.token.notBefore = '2026-06-15T12:00:30Z'; }, 'ALLOW'],
    ['token rejected at nbf - skew - 1s', (s) => { s.token.notBefore = '2026-06-15T12:00:31Z'; }, 'EXPIRED_OR_FUTURE_TOKEN'],
    ['token valid at exp + skew - 1s', (s) => { s.token.expiresAt = '2026-06-15T11:59:31Z'; }, 'ALLOW'],
    ['token expired at exact exp + skew', (s) => { s.token.expiresAt = '2026-06-15T11:59:30Z'; }, 'EXPIRED_OR_FUTURE_TOKEN'],
    ['token iat valid at exact eval + skew', (s) => { s.token.issuedAt = '2026-06-15T12:00:30Z'; s.token.notBefore = '2026-06-15T12:00:30Z'; }, 'ALLOW'],
    ['token iat rejected at eval + skew + 1s', (s) => { s.token.issuedAt = '2026-06-15T12:00:31Z'; s.token.notBefore = '2026-06-15T12:00:00Z'; }, 'EXPIRED_OR_FUTURE_TOKEN'],
    ['token lifetime equal to maxLifetimeSec allowed', (s) => { s.token.issuedAt = '2026-06-15T11:50:00Z'; s.token.expiresAt = '2026-06-15T12:50:00Z'; s.policy.maxLifetimeSec = 3600; }, 'ALLOW'],
    ['token lifetime 1s over maxLifetimeSec rejected', (s) => { s.token.issuedAt = '2026-06-15T11:50:00Z'; s.token.expiresAt = '2026-06-15T12:50:01Z'; s.policy.maxLifetimeSec = 3600; }, 'EXPIRED_OR_FUTURE_TOKEN'],
    ['inverted token exp < nbf rejected as MALFORMED_CLOCK', (s) => { s.token.notBefore = '2026-06-15T12:30:00Z'; s.token.expiresAt = '2026-06-15T12:10:00Z'; }, 'MALFORMED_CLOCK'],
    ['MFA valid at exact mfaMaxAgeSec (300s)', (s) => { s.session.mfaVerifiedAt = '2026-06-15T11:55:00Z'; }, 'ALLOW'],
    ['MFA rejected at mfaMaxAgeSec + 1s (301s)', (s) => { s.session.mfaVerifiedAt = '2026-06-15T11:54:59Z'; }, 'STEP_UP_MFA_REQUIRED'],
    ['MFA aal1 rejected when aal2 required', (s) => { s.session.mfaLevel = 'aal1'; }, 'STEP_UP_MFA_REQUIRED'],
    ['MFA missing mfaVerifiedAt rejected when step-up required', (s) => { delete s.session.mfaVerifiedAt; }, 'STEP_UP_MFA_REQUIRED'],
  ];

  for (const [name, mutate, expectedVerdict] of cases) {
    test(name, () => {
      const scenario = makeValidBaseScenario();
      mutate(scenario);
      const res = evaluateAuthRequest(scenario);
      assert.equal(res.verdict, expectedVerdict);
    });
  }
});

// ---------------------------------------------------------------------------
// 3. Algorithm, Issuer & Exact Audience Matrix (16 tests)
// ---------------------------------------------------------------------------
describe('Algorithm allowlist, issuer, and exact audience enforcement', () => {
  const cases = [
    ['alg: none rejected', (s) => { s.token.alg = 'none'; }, 'ALG_OR_AUD_MISMATCH'],
    ['alg: NONE rejected', (s) => { s.token.alg = 'NONE'; }, 'ALG_OR_AUD_MISMATCH'],
    ['HS256 confusion against EdDSA key rejected', (s) => { s.token.alg = 'HS256'; }, 'ALG_OR_AUD_MISMATCH'],
    ['ES256 token against EdDSA key rejected', (s) => { s.token.alg = 'ES256'; }, 'ALG_OR_AUD_MISMATCH'],
    ['ES256 token against ES256 key allowed', (s) => { s.token.alg = 'ES256'; s.keyset[0].alg = 'ES256'; }, 'ALLOW'],
    ['policy allowedAlgs containing none rejected', (s) => { s.policy.allowedAlgs = ['EdDSA', 'none']; }, 'ALG_OR_AUD_MISMATCH'],
    ['empty policy allowedAlgs rejected', (s) => { s.policy.allowedAlgs = []; }, 'ALG_OR_AUD_MISMATCH'],
    ['issuer trailing slash mismatch rejected', (s) => { s.token.issuer = 'https://idp.example.test/'; }, 'ALG_OR_AUD_MISMATCH'],
    ['issuer uppercase mismatch rejected', (s) => { s.token.issuer = 'https://IDP.example.test'; }, 'ALG_OR_AUD_MISMATCH'],
    ['audience prefix collision rejected', (s) => { s.token.audience = ['admin-api-staging']; }, 'ALG_OR_AUD_MISMATCH'],
    ['audience substring collision rejected', (s) => { s.token.audience = ['admin']; }, 'ALG_OR_AUD_MISMATCH'],
    ['audience case mismatch rejected', (s) => { s.token.audience = ['Admin-API']; }, 'ALG_OR_AUD_MISMATCH'],
    ['audience multi-element exact match allowed', (s) => { s.token.audience = ['billing', 'admin-api', 'metrics']; }, 'ALLOW'],
    ['empty audience array rejected', (s) => { s.token.audience = []; }, 'ALG_OR_AUD_MISMATCH'],
    ['string audience (non-array) rejected', (s) => { s.token.audience = 'admin-api'; }, 'ALG_OR_AUD_MISMATCH'],
    ['missing expectedAudience fails closed', (s) => { s.policy.expectedAudience = ''; }, 'ALG_OR_AUD_MISMATCH'],
  ];

  for (const [name, mutate, expected] of cases) {
    test(name, () => {
      const s = makeValidBaseScenario();
      mutate(s);
      assert.equal(evaluateAuthRequest(s).verdict, expected);
    });
  }
});

// ---------------------------------------------------------------------------
// 4. CSRF Origin Canonicalization & Method x Override x Transport Matrix (48 tests)
// ---------------------------------------------------------------------------
describe('CSRF origin canonicalization and method/override/transport matrix', () => {
  const originCases = [
    ['strips default https :443', 'https://PORTAL.EXAMPLE.TEST:443', true, 'https://portal.example.test'],
    ['strips default http :80', 'http://PORTAL.EXAMPLE.TEST:80', true, 'http://portal.example.test'],
    ['preserves non-default port', 'https://portal.example.test:8443', true, 'https://portal.example.test:8443'],
    ['accepts IPv6 loopback origin', 'https://[::1]:8443', true, 'https://[::1]:8443'],
    ['rejects trailing slash', 'https://portal.example.test/', false, null],
    ['rejects path component', 'https://portal.example.test/api', false, null],
    ['rejects query component', 'https://portal.example.test?next=1', false, null],
    ['rejects fragment component', 'https://portal.example.test#x', false, null],
    ['rejects userinfo component', 'https://user@portal.example.test', false, null],
    ['rejects leading-zero port', 'https://portal.example.test:0443', false, null],
    ['rejects port 0', 'https://portal.example.test:0', false, null],
    ['rejects port 65536', 'https://portal.example.test:65536', false, null],
    ['rejects consecutive dots', 'https://portal..example.test', false, null],
    ['rejects javascript scheme', 'javascript:alert(1)', false, null],
    ['rejects empty string', '', false, null],
    ['rejects null origin', null, false, null],
  ];

  for (const [name, input, expectedOk, expectedOrigin] of originCases) {
    test(`origin: ${name}`, () => {
      const res = canonicalizeOrigin(input);
      assert.equal(res.ok, expectedOk);
      if (expectedOk) assert.equal(res.origin, expectedOrigin);
    });
  }

  const methods = ['GET', 'HEAD', 'POST', 'DELETE'];
  const overrides = [undefined, 'GET', 'POST', 'DELETE'];
  const transports = ['cookie', 'bearer'];
  const SAFE = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE']);

  for (const method of methods) {
    for (const methodOverride of overrides) {
      for (const authTransport of transports) {
        test(`csrf matrix method=${method} override=${String(methodOverride)} transport=${authTransport}`, () => {
          const s = makeValidBaseScenario();
          s.request.method = method;
          if (methodOverride !== undefined) s.request.methodOverride = methodOverride;
          else delete s.request.methodOverride;
          s.request.authTransport = authTransport;
          // Intentionally spoof origin with prefix attack
          s.request.origin = 'https://portal.example.test.evil.test';

          const effective = effectiveHttpMethod(s.request);
          const oracleStateChanging =
            !SAFE.has(method) || (methodOverride !== undefined && !SAFE.has(methodOverride));
          assert.equal(!SAFE.has(effective), oracleStateChanging);

          const expected = authTransport === 'cookie' && oracleStateChanging
            ? 'CSRF_ORIGIN_MISMATCH'
            : 'ALLOW';
          assert.equal(evaluateAuthRequest(s).verdict, expected);
        });
      }
    }
  }
});

// ---------------------------------------------------------------------------
// 5. Canonical Tenant Isolation & Cross-Tenant Auditor Matrix (14 tests)
// ---------------------------------------------------------------------------
describe('Canonical tenant isolation and cross-tenant platform auditor guard', () => {
  const cases = [
    ['same tenant allowed', () => {}, 'ALLOW'],
    ['prefix tenant-core vs tenant-core-2 denied', (s) => { s.resource.tenantId = 'tenant-core-2'; }, 'TENANT_ISOLATION_BREACH'],
    ['uppercase token tenant rejected', (s) => { s.token.tenantId = 'Tenant-Core'; }, 'TENANT_ISOLATION_BREACH'],
    ['whitespace padded token tenant rejected', (s) => { s.token.tenantId = ' tenant-core'; }, 'TENANT_ISOLATION_BREACH'],
    ['empty token tenant rejected', (s) => { s.token.tenantId = ''; }, 'TENANT_ISOLATION_BREACH'],
    ['uppercase resource tenant rejected', (s) => { s.resource.tenantId = 'TENANT-CORE'; }, 'TENANT_ISOLATION_BREACH'],
    ['control char in resource tenant rejected', (s) => { s.resource.tenantId = 'tenant-core\n'; }, 'TENANT_ISOLATION_BREACH'],
    ['leading hyphen tenant rejected', (s) => { s.resource.tenantId = '-tenant-core'; }, 'TENANT_ISOLATION_BREACH'],
    [
      'platform_auditor cross-tenant read on opted-in resource allowed',
      (s) => {
        s.token.roles = ['platform_auditor'];
        s.token.scopes = ['records:read'];
        s.request.action = 'read';
        s.resource.type = 'records';
        s.resource.tenantId = 'tenant-other';
        s.resource.allowPlatformAudit = true;
        s.resource.requiresStepUpMfa = false;
        s.policy.rbacRules = [{ id: 'audit-read', effect: 'allow', role: 'platform_auditor', resourceType: 'records', action: 'read' }];
      },
      'ALLOW',
    ],
    [
      'platform_auditor cross-tenant read without allowPlatformAudit denied',
      (s) => {
        s.token.roles = ['platform_auditor'];
        s.token.scopes = ['records:read'];
        s.request.action = 'read';
        s.resource.type = 'records';
        s.resource.tenantId = 'tenant-other';
        s.resource.allowPlatformAudit = false;
        s.resource.requiresStepUpMfa = false;
      },
      'TENANT_ISOLATION_BREACH',
    ],
    [
      'platform_auditor cross-tenant write denied even with allowPlatformAudit',
      (s) => {
        s.token.roles = ['platform_auditor'];
        s.token.scopes = ['records:write'];
        s.request.action = 'write';
        s.resource.type = 'records';
        s.resource.tenantId = 'tenant-other';
        s.resource.allowPlatformAudit = true;
        s.resource.requiresStepUpMfa = false;
      },
      'TENANT_ISOLATION_BREACH',
    ],
    [
      'platform_auditor cross-tenant delete denied even with allowPlatformAudit',
      (s) => {
        s.token.roles = ['platform_auditor'];
        s.token.scopes = ['records:delete'];
        s.request.action = 'delete';
        s.resource.type = 'records';
        s.resource.tenantId = 'tenant-other';
        s.resource.allowPlatformAudit = true;
      },
      'TENANT_ISOLATION_BREACH',
    ],
    [
      'admin cross-tenant read denied even with allowPlatformAudit',
      (s) => {
        s.token.roles = ['admin'];
        s.token.scopes = ['records:read'];
        s.request.action = 'read';
        s.resource.type = 'records';
        s.resource.tenantId = 'tenant-other';
        s.resource.allowPlatformAudit = true;
      },
      'TENANT_ISOLATION_BREACH',
    ],
    [
      'Sec-Fetch-Site cross-site rejected on cookie POST',
      (s) => {
        s.request.secFetchSite = 'cross-site';
      },
      'CSRF_ORIGIN_MISMATCH',
    ],
  ];

  for (const [name, mutate, expected] of cases) {
    test(name, () => {
      const s = makeValidBaseScenario();
      mutate(s);
      assert.equal(evaluateAuthRequest(s).verdict, expected);
    });
  }
});

// ---------------------------------------------------------------------------
// 6. Exhaustive 11x10 Invariant Precedence Dominance Matrix (110 tests)
// ---------------------------------------------------------------------------
describe('Exhaustive 11x10 invariant precedence dominance matrix', () => {
  const breakers = [
    {
      code: 'MALFORMED_CLOCK',
      breakFn: (s) => { s.evaluationTime = '2026-02-29T12:00:00Z'; },
    },
    {
      code: 'REVOKED_KEY',
      breakFn: (s) => { s.keyset[0].revokedAt = '2026-06-15T12:00:00Z'; },
    },
    {
      code: 'REVOKED_SESSION',
      breakFn: (s) => { s.user.revokedBefore = '2026-06-15T11:50:00Z'; },
    },
    {
      code: 'EXPIRED_OR_FUTURE_TOKEN',
      breakFn: (s) => { s.token.expiresAt = '2026-06-15T11:55:00Z'; },
    },
    {
      code: 'ALG_OR_AUD_MISMATCH',
      breakFn: (s) => { s.token.audience = ['wrong-api']; },
    },
    {
      code: 'CSRF_ORIGIN_MISMATCH',
      breakFn: (s) => { s.request.origin = 'https://portal.example.test.evil.test'; },
    },
    {
      code: 'TENANT_ISOLATION_BREACH',
      breakFn: (s) => { s.resource.tenantId = 'tenant-other'; },
    },
    {
      code: 'STEP_UP_MFA_REQUIRED',
      breakFn: (s) => { s.session.mfaLevel = 'aal1'; },
    },
    {
      code: 'RBAC_DENY_OVERRIDES',
      breakFn: (s) => {
        s.policy.rbacRules.push({
          id: 'deny-admin-rotate',
          effect: 'deny',
          role: 'admin',
          resourceType: 'keys',
          action: 'rotate',
        });
      },
    },
    {
      code: 'INSUFFICIENT_SCOPE',
      breakFn: (s) => { s.token.scopes = ['keys:read']; },
    },
    {
      code: 'RATE_OR_REPLAY_GUARD',
      breakFn: (s) => { s.replayStore.seenJtis = ['jti-base-001']; },
    },
  ];

  for (let i = 0; i < breakers.length; i += 1) {
    for (let j = i + 1; j < breakers.length; j += 1) {
      const high = breakers[i];
      const low = breakers[j];

      test(`dominance: #${i + 1} ${high.code} overrides #${j + 1} ${low.code}`, () => {
        const s = makeValidBaseScenario();
        high.breakFn(s);
        low.breakFn(s);
        const res = evaluateAuthRequest(s);
        assert.equal(res.verdict, high.code);
        assert.equal(res.precedence, i + 1);
      });

      test(`exposure: fixing #${i + 1} ${high.code} exposes #${j + 1} ${low.code}`, () => {
        const s = makeValidBaseScenario();
        low.breakFn(s);
        const res = evaluateAuthRequest(s);
        assert.equal(res.verdict, low.code);
        assert.equal(res.precedence, j + 1);
      });
    }
  }
});

// ---------------------------------------------------------------------------
// 7. Exhaustive Role x Scope x Explicit-Deny Lattice Oracle (96 tests)
// ---------------------------------------------------------------------------
describe('Exhaustive Role x Scope x Explicit-Deny authorization lattice', () => {
  const roleSets = [[], ['viewer'], ['admin'], ['admin', 'contractor']];
  const scopeSets = [[], ['records:read'], ['records:write'], ['records:read', 'records:write']];
  const denyConfigs = [
    { name: 'no-deny', rules: [] },
    {
      name: 'deny-contractor-write',
      rules: [{ id: 'd1', effect: 'deny', role: 'contractor', resourceType: 'records', action: 'write' }],
    },
    {
      name: 'deny-all-write',
      rules: [{ id: 'd2', effect: 'deny', role: '*', resourceType: 'records', action: 'write' }],
    },
  ];
  const actions = ['read', 'write'];

  const baseAllowRules = [
    { id: 'a-viewer-read', effect: 'allow', role: 'viewer', resourceType: 'records', action: 'read' },
    { id: 'a-admin-all', effect: 'allow', role: 'admin', resourceType: 'records', action: '*' },
  ];

  function latticeOracle(roles, scopes, denyCfg, action) {
    const deniedByContractor =
      denyCfg.name === 'deny-contractor-write' &&
      roles.includes('contractor') &&
      action === 'write';
    const deniedByWildcard = denyCfg.name === 'deny-all-write' && action === 'write';
    if (deniedByContractor || deniedByWildcard) return 'RBAC_DENY_OVERRIDES';

    const roleAllows =
      roles.includes('admin') || (roles.includes('viewer') && action === 'read');
    const scopeAllows = scopes.includes(`records:${action}`);
    return roleAllows && scopeAllows ? 'ALLOW' : 'INSUFFICIENT_SCOPE';
  }

  for (const roles of roleSets) {
    for (const scopes of scopeSets) {
      for (const denyCfg of denyConfigs) {
        for (const action of actions) {
          test(`lattice roles=[${roles}] scopes=[${scopes}] ${denyCfg.name} action=${action}`, () => {
            const s = makeValidBaseScenario();
            s.token.roles = [...roles];
            s.token.scopes = [...scopes];
            s.request.action = action;
            s.resource.type = 'records';
            s.resource.requiresStepUpMfa = false;
            s.policy.stepUpActions = [];
            s.policy.rbacRules = [...baseAllowRules, ...denyCfg.rules];

            const expected = latticeOracle(roles, scopes, denyCfg, action);
            assert.equal(evaluateAuthRequest(s).verdict, expected);
          });
        }
      }
    }
  }
});

// ---------------------------------------------------------------------------
// 8. Order-Invariance / Permutation & Anti-Replay / DPoP Suite (16 tests)
// ---------------------------------------------------------------------------
describe('Order-invariance permutations and anti-replay / DPoP edge cases', () => {
  test('shuffling rbacRules preserves RBAC_DENY_OVERRIDES', () => {
    const a = makeValidBaseScenario();
    a.token.roles = ['admin', 'contractor'];
    a.policy.rbacRules = [
      { id: 'r1', effect: 'allow', role: 'admin', resourceType: '*', action: '*' },
      { id: 'r2', effect: 'deny', role: 'contractor', resourceType: 'keys', action: 'rotate' },
    ];
    const b = structuredClone(a);
    b.policy.rbacRules.reverse();
    b.token.roles.reverse();
    assert.deepEqual(evaluateAuthRequest(a), evaluateAuthRequest(b));
    assert.equal(evaluateAuthRequest(a).verdict, 'RBAC_DENY_OVERRIDES');
  });

  test('shuffling roles, scopes, audiences, allowedOrigins, keyset preserves ALLOW and trace', () => {
    const a = makeValidBaseScenario();
    a.token.audience = ['svc-a', 'admin-api', 'svc-b'];
    a.token.roles = ['viewer', 'admin'];
    a.token.scopes = ['keys:read', 'keys:rotate', 'audit:read'];
    a.policy.allowedOrigins = ['https://other.example.test', 'https://portal.example.test'];
    a.policy.rbacRules = [
      { id: 'r-z', effect: 'allow', role: 'admin', resourceType: 'keys', action: 'rotate' },
      { id: 'r-a', effect: 'allow', role: 'admin', resourceType: '*', action: '*' },
    ];
    a.keyset.push({
      kid: 'k-2026-b',
      alg: 'ES256',
      notBefore: '2026-01-01T00:00:00Z',
      expiresAt: '2026-12-31T23:59:59Z',
    });

    const b = structuredClone(a);
    b.token.audience.reverse();
    b.token.roles.reverse();
    b.token.scopes.reverse();
    b.policy.allowedOrigins.reverse();
    b.policy.rbacRules.reverse();
    b.keyset.reverse();

    const resA = evaluateAuthRequest(a);
    const resB = evaluateAuthRequest(b);
    assert.equal(resA.verdict, 'ALLOW');
    assert.deepEqual(resA, resB);
  });

  const replayCases = [
    ['missing jti on singleUse resource rejected', (s) => { delete s.token.jti; }, 'RATE_OR_REPLAY_GUARD'],
    ['empty jti rejected', (s) => { s.token.jti = ''; }, 'RATE_OR_REPLAY_GUARD'],
    ['whitespace padded jti rejected', (s) => { s.token.jti = ' jti-base-001 '; }, 'RATE_OR_REPLAY_GUARD'],
    ['seen jti rejected', (s) => { s.replayStore.seenJtis = ['x', 'jti-base-001']; }, 'RATE_OR_REPLAY_GUARD'],
    ['unseen jti allowed', (s) => { s.replayStore.seenJtis = ['jti-other']; }, 'ALLOW'],
    ['mismatched DPoP thumbprint rejected', (s) => { s.request.clientThumbprint = 'dpop-wrong'; }, 'RATE_OR_REPLAY_GUARD'],
    ['missing clientThumbprint rejected when required', (s) => { delete s.request.clientThumbprint; }, 'RATE_OR_REPLAY_GUARD'],
    ['missing cnfThumbprint rejected when requireSenderConstrained', (s) => { delete s.token.cnfThumbprint; }, 'RATE_OR_REPLAY_GUARD'],
    [
      'cnfThumbprint enforced even when policy.requireSenderConstrained is false',
      (s) => {
        s.policy.requireSenderConstrained = false;
        s.request.clientThumbprint = 'wrong';
      },
      'RATE_OR_REPLAY_GUARD',
    ],
    [
      'optional sender binding allowed when both policy flag and cnfThumbprint omitted',
      (s) => {
        s.policy.requireSenderConstrained = false;
        delete s.token.cnfThumbprint;
        delete s.request.clientThumbprint;
      },
      'ALLOW',
    ],
    ['csrfTokenMatches false rejected on cookie POST', (s) => { s.request.csrfTokenMatches = false; }, 'CSRF_ORIGIN_MISMATCH'],
    ['unknown authTransport rejected', (s) => { s.request.authTransport = 'query_param'; }, 'CSRF_ORIGIN_MISMATCH'],
    ['wildcard scope disabled by default rejects keys:*', (s) => { s.token.scopes = ['keys:*']; }, 'INSUFFICIENT_SCOPE'],
    ['wildcard scope allowed when policy.allowWildcardScopes is true', (s) => { s.policy.allowWildcardScopes = true; s.token.scopes = ['keys:*']; }, 'ALLOW'],
  ];

  for (const [name, mutate, expected] of replayCases) {
    test(name, () => {
      const s = makeValidBaseScenario();
      mutate(s);
      assert.equal(evaluateAuthRequest(s).verdict, expected);
    });
  }
});

// ---------------------------------------------------------------------------
// 9. Canonical cases.json & Cryptographic Receipt Question-Binding (28 tests)
// ---------------------------------------------------------------------------
describe('Canonical cases.json and cryptographic receipt question-binding', async () => {
  const casesDoc = JSON.parse(await readFile(path.join(ROOT, 'cases.json'), 'utf8'));
  const suite = evaluateSuite(casesDoc.cases);
  const packBytes = await readFile(path.join(ROOT, 'proof', 'auth-invariants.v5'));

  for (const row of suite) {
    test(`canonical case ${row.id} matches ${row.expectedVerdict}`, () => {
      assert.equal(row.matched, true);
      assert.equal(row.actualVerdict, row.expectedVerdict);
    });
  }

  for (const inv of INVARIANTS) {
    test(`committed receipt proof/${inv.slug}.json verifies and binds to ${inv.code}`, async () => {
      const bundle = JSON.parse(await readFile(path.join(ROOT, 'proof', `${inv.slug}.json`), 'utf8'));
      const res = verifyReceiptQuestionBinding(bundle, packBytes, inv.code);
      assert.equal(res.ok, true);
      assert.equal(res.verdict, inv.code);
      assert.equal(res.notePath, inv.notePath);
      assert.equal(res.report.ok, true);
      assert.equal(res.report.redactedCaller, true);
      assert.equal(res.report.integrity, 'record-and-replay');
    });
  }

  test('valid receipt for REVOKED_KEY is rejected when replayed against ALLOW', async () => {
    const bundle = JSON.parse(await readFile(path.join(ROOT, 'proof', '02-revoked-key.json'), 'utf8'));
    assert.throws(
      () => verifyReceiptQuestionBinding(bundle, packBytes, 'ALLOW'),
      /Question-binding mismatch/
    );
  });

  test('redacted receipt with swapped query field is rejected by replayed V5 plan check', async () => {
    const bundle = JSON.parse(await readFile(path.join(ROOT, 'proof', '02-revoked-key.json'), 'utf8'));
    bundle.receipt.query = INVARIANTS.find((i) => i.code === 'ALLOW').query;
    assert.throws(
      () => verifyReceiptQuestionBinding(bundle, packBytes, 'ALLOW'),
      /Replayed V5 query plan terms/
    );
  });

  test('1-byte flipped V5 pack causes verifyReceiptQuestionBinding to fail closed', async () => {
    const bundle = JSON.parse(await readFile(path.join(ROOT, 'proof', '02-revoked-key.json'), 'utf8'));
    const mutated = Buffer.from(packBytes);
    mutated[mutated.length - 17] ^= 0x80;
    assert.throws(() => verifyReceiptQuestionBinding(bundle, mutated, 'REVOKED_KEY'));
  });

  test('unknown expected verdict code is rejected fail-closed', async () => {
    const bundle = JSON.parse(await readFile(path.join(ROOT, 'proof', '02-revoked-key.json'), 'utf8'));
    assert.throws(
      () => verifyReceiptQuestionBinding(bundle, packBytes, 'NON_EXISTENT_VERDICT'),
      /Unknown expected verdict code/
    );
  });
});

import { mountKnowledgeImageV5, verifyKnoloReceiptBundleV1 } from '@knolo/core';
import { INVARIANT_BY_CODE } from './evaluator.mjs';

function normalizeTerms(text) {
  return String(text)
    .toLowerCase()
    .trim()
    .split(/\s+/u)
    .filter((token) => token.length > 0);
}

function extractStrictAllPlanTerms(plan) {
  if (!plan || typeof plan !== 'object') {
    throw new Error('Replayed V5 query plan is missing');
  }
  if (Array.isArray(plan.filters) && plan.filters.length > 0) {
    throw new Error(`Replayed V5 query plan must not contain extra filters (found ${plan.filters.length})`);
  }
  if (!plan.textQuery || typeof plan.textQuery !== 'object') {
    throw new Error('Replayed V5 query plan is missing textQuery');
  }
  if (plan.textQuery.mode !== 'all') {
    throw new Error(`Replayed V5 query plan textQuery.mode must be "all", got "${String(plan.textQuery.mode)}"`);
  }
  if (!Array.isArray(plan.textQuery.terms)) {
    throw new Error('Replayed V5 query plan textQuery.terms must be an array');
  }
  const terms = [];
  for (const entry of plan.textQuery.terms) {
    if (!entry || typeof entry !== 'object' || typeof entry.text !== 'string' || entry.phrase !== false) {
      throw new Error('Replayed V5 query plan contains malformed or non-term textQuery entry');
    }
    const token = entry.text.toLowerCase().trim();
    if (token.length === 0) {
      throw new Error('Replayed V5 query plan contains empty term');
    }
    terms.push(token);
  }
  return terms;
}

/**
 * Cryptographically verifies a Knolo receipt bundle against the V5 pack bytes AND
 * enforces strict question-binding:
 *  1. Verifies bundle integrity, pack SHA-256, stateRoot, policyRoot, query replay, and authz via @knolo/core.
 *  2. Binds bundle.receipt.query and receipt.match === "all" to the expected invariant question.
 *  3. Binds the cryptographically replayed V5 queryResult.plan (mode === "all", zero filters, exact terms)
 *     to the expected question terms (preventing redacted receipt query-text or match-label substitution).
 *  4. Binds the exact single returned V5 chunk byte span [start, end] to queryResult.hits,
 *     expected notePath, citation source header, and verdict heading.
 */
export function verifyReceiptQuestionBinding(bundle, imageBytes, expectedVerdictCode) {
  if (typeof expectedVerdictCode !== 'string' || !Object.hasOwn(INVARIANT_BY_CODE, expectedVerdictCode)) {
    throw new Error(`Unknown expected verdict code: ${String(expectedVerdictCode)}`);
  }
  const expected = INVARIANT_BY_CODE[expectedVerdictCode];

  const report = verifyKnoloReceiptBundleV1(bundle, imageBytes);
  if (!report.ok || report.decision !== 'allow' || report.integrity !== 'record-and-replay') {
    throw new Error(`Receipt verification did not return ok+allow+record-and-replay for ${expected.code}`);
  }
  if (bundle.type !== 'openclaw-knolo-query-v1') {
    throw new Error(`Expected query receipt bundle, got ${String(bundle.type)}`);
  }

  const receipt = bundle.receipt;
  if (receipt.query !== expected.query) {
    throw new Error(
      `Question-binding mismatch: receipt query "${receipt.query}" does not match expected query "${expected.query}" for ${expected.code}`
    );
  }
  if (receipt.match !== 'all') {
    throw new Error(
      `Match-mode binding mismatch: receipt.match must be "all", got "${String(receipt.match)}" for ${expected.code}`
    );
  }

  const expectedTerms = normalizeTerms(expected.query);
  const planTerms = extractStrictAllPlanTerms(receipt.queryResult?.plan);
  if (
    planTerms.length !== expectedTerms.length ||
    !expectedTerms.every((term, idx) => planTerms[idx] === term)
  ) {
    throw new Error(
      `Replayed V5 query plan terms [${planTerms.join(', ')}] do not match expected terms [${expectedTerms.join(', ')}] for ${expected.code}`
    );
  }

  const hits = Array.isArray(receipt.queryResult?.hits) ? receipt.queryResult.hits : [];
  if (hits.length !== 1 || receipt.hitCount !== 1) {
    throw new Error(
      `Expected exactly 1 unique query hit for ${expected.code}, got hits=${hits.length} hitCount=${String(receipt.hitCount)}`
    );
  }

  const returned = Array.isArray(receipt.returned) ? receipt.returned : [];
  if (returned.length !== 1) {
    throw new Error(
      `Expected exactly 1 returned evidence span for ${expected.code}, got ${returned.length}`
    );
  }
  const span = returned[0];
  if (span.objectId !== hits[0].objectId) {
    throw new Error(
      `Returned objectId ${String(span.objectId)} does not match replayed hit ${String(hits[0].objectId)}`
    );
  }

  const mounted = mountKnowledgeImageV5(imageBytes);
  const obj = mounted.objects.find((candidate) => candidate.id === span.objectId);
  if (!obj) {
    throw new Error(`Returned objectId ${span.objectId} missing from mounted V5 image`);
  }
  const objPath = typeof obj.meta?.path === 'string' ? obj.meta.path : '';
  if (objPath !== expected.notePath) {
    throw new Error(
      `Returned note path "${objPath}" does not match expected "${expected.notePath}" for ${expected.code}`
    );
  }

  if (span.start !== 0 || span.end !== obj.bytes.length) {
    throw new Error(
      `Returned byte span [${String(span.start)}, ${String(span.end)}] does not cover full chunk [0, ${obj.bytes.length}] for ${expected.code}`
    );
  }

  const sliceText = new TextDecoder().decode(obj.bytes.subarray(span.start, span.end));
  if (!sliceText.includes(`source: ${expected.notePath}`)) {
    throw new Error(
      `Returned byte span for ${expected.notePath} does not contain citation header "source: ${expected.notePath}"`
    );
  }
  if (!sliceText.includes(`# ${expected.code}:`)) {
    throw new Error(
      `Returned byte span for ${expected.notePath} does not contain expected heading "# ${expected.code}:"`
    );
  }

  return {
    ok: true,
    verdict: expected.code,
    query: expected.query,
    notePath: expected.notePath,
    returnedObjectIds: [span.objectId],
    report,
  };
}

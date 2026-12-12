import { mountKnowledgeImageV5, verifyKnoloReceiptBundleV1 } from '@knolo/core';
import { INVARIANT_BY_CODE } from './evaluator.mjs';

function normalizeTerms(text) {
  return String(text)
    .toLowerCase()
    .trim()
    .split(/\s+/u)
    .filter((token) => token.length > 0);
}

function extractPlanTerms(plan) {
  if (!plan || typeof plan !== 'object') return [];
  if (plan.textQuery && Array.isArray(plan.textQuery.terms)) {
    return plan.textQuery.terms
      .map((entry) => (typeof entry?.text === 'string' ? entry.text.toLowerCase().trim() : ''))
      .filter((token) => token.length > 0);
  }
  if (typeof plan.search === 'string' && plan.search.trim().length > 0) {
    return normalizeTerms(plan.search);
  }
  return [];
}

/**
 * Cryptographically verifies a Knolo receipt bundle against the V5 pack bytes AND
 * enforces strict question-binding:
 *  1. Verifies bundle integrity, pack SHA-256, stateRoot, policyRoot, query replay, and authz via @knolo/core.
 *  2. Binds bundle.receipt.query to the expected invariant question string.
 *  3. Binds the cryptographically replayed V5 queryResult.plan terms to the expected question terms
 *     (preventing redacted receipt query-text substitution where recordDigest is omitted).
 *  4. Binds the returned V5 chunk object(s) to the exact expected notePath and verdict heading.
 */
export function verifyReceiptQuestionBinding(bundle, imageBytes, expectedVerdictCode) {
  const expected = INVARIANT_BY_CODE[expectedVerdictCode];
  if (!expected) {
    throw new Error(`Unknown expected verdict code: ${String(expectedVerdictCode)}`);
  }

  const report = verifyKnoloReceiptBundleV1(bundle, imageBytes);
  if (!report.ok || report.decision !== 'allow') {
    throw new Error(`Receipt verification did not return ok+allow for ${expected.code}`);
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

  const expectedTerms = normalizeTerms(expected.query);
  const planTerms = extractPlanTerms(receipt.queryResult?.plan);
  if (
    planTerms.length !== expectedTerms.length ||
    !expectedTerms.every((term, idx) => planTerms[idx] === term)
  ) {
    throw new Error(
      `Replayed V5 query plan terms [${planTerms.join(', ')}] do not match expected terms [${expectedTerms.join(', ')}] for ${expected.code}`
    );
  }

  const mounted = mountKnowledgeImageV5(imageBytes);
  const returned = Array.isArray(receipt.returned) ? receipt.returned : [];
  if (returned.length === 0) {
    throw new Error(`Receipt returned zero evidence spans for ${expected.code}`);
  }

  const decoder = new TextDecoder();
  const matchedPaths = [];
  let sawHeading = false;
  for (const span of returned) {
    const obj = mounted.objects.find((candidate) => candidate.id === span.objectId);
    if (!obj) {
      throw new Error(`Returned objectId ${span.objectId} missing from mounted V5 image`);
    }
    const objPath = typeof obj.meta?.path === 'string' ? obj.meta.path : '';
    matchedPaths.push(objPath);
    const text = decoder.decode(obj.bytes);
    if (text.includes(`# ${expected.code}:`)) {
      sawHeading = true;
    }
  }

  if (!matchedPaths.every((p) => p === expected.notePath)) {
    throw new Error(
      `Returned note paths [${matchedPaths.join(', ')}] do not match expected ${expected.notePath} for ${expected.code}`
    );
  }
  if (!sawHeading) {
    throw new Error(
      `Returned chunk for ${expected.notePath} does not contain expected heading "# ${expected.code}:"`
    );
  }

  return {
    ok: true,
    verdict: expected.code,
    query: expected.query,
    notePath: expected.notePath,
    returnedObjectIds: returned.map((s) => s.objectId),
    report,
  };
}

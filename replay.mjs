import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { mountKnowledgeImageV5 } from '@knolo/core';
import { verifyReceiptQuestionBinding } from './binding.mjs';
import { INVARIANTS, evaluateSuite } from './evaluator.mjs';

const execFileAsync = promisify(execFile);

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const NOTES_DIR = path.join(ROOT, 'notes');
const PROOF_DIR = path.join(ROOT, 'proof');
const CASES_PATH = path.join(ROOT, 'cases.json');
const PACK_FILENAME = 'auth-invariants.v5';
const PACK_PATH = path.join(PROOF_DIR, PACK_FILENAME);
const PIN_PATH = path.join(PROOF_DIR, 'pin.json');
const POLICY_PATH = path.join(PROOF_DIR, 'policy.json');
const OUTPUT_PATH = path.join(PROOF_DIR, 'output.json');

const KNOLO_BOX_BIN = path.join(ROOT, 'node_modules', '@knolo', 'box', 'bin', 'knolo-box.mjs');
const KNOLO_CLI_BIN = path.join(ROOT, 'node_modules', '@knolo', 'cli', 'bin', 'knolo.mjs');
const KNOLO_MCP_BIN = path.join(ROOT, 'node_modules', '@knolo', 'mcp', 'bin', 'knolo-mcp.mjs');

function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

async function runNode(scriptPath, args, cwd = ROOT) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [scriptPath, ...args], {
      cwd,
      maxBuffer: 16 * 1024 * 1024,
      windowsHide: true,
    });
    return { ok: true, code: 0, stdout, stderr };
  } catch (error) {
    return {
      ok: false,
      code: typeof error.code === 'number' ? error.code : 1,
      stdout: error.stdout ?? '',
      stderr: error.stderr ?? error.message ?? '',
    };
  }
}

async function buildAndExportPack(workDir) {
  const grokHome = path.join(workDir, 'grok');
  const boxOutput = path.join(workDir, 'box');
  const exportDir = path.join(workDir, 'export');
  await mkdir(grokHome, { recursive: true });

  const boxConfigPath = path.join(workDir, 'box.config.json');
  const boxConfig = {
    grokHome,
    output: boxOutput,
    agentId: 'auth-verifier',
    agents: ['auth-verifier'],
    scopes: {
      files: { roots: [NOTES_DIR] },
      skills: { roots: [] },
      memory: { roots: [] },
      transcripts: { roots: [] },
    },
  };
  await writeFile(boxConfigPath, `${JSON.stringify(boxConfig, null, 2)}\n`, 'utf8');

  const buildRes = await runNode(KNOLO_BOX_BIN, ['build', '--config', boxConfigPath], workDir);
  if (!buildRes.ok) {
    throw new Error(`knolo-box build failed (exit ${buildRes.code}): ${buildRes.stderr || buildRes.stdout}`);
  }

  const exportRes = await runNode(
    KNOLO_BOX_BIN,
    ['export', '--config', boxConfigPath, '--out', exportDir, '--license', 'Apache-2.0'],
    workDir
  );
  if (!exportRes.ok) {
    throw new Error(`knolo-box export failed (exit ${exportRes.code}): ${exportRes.stderr || exportRes.stdout}`);
  }

  const exportReport = JSON.parse(await readFile(path.join(exportDir, 'export-report.json'), 'utf8'));
  assert.equal(exportReport.ok, true, 'knolo-box export report must have ok === true');
  assert.equal(exportReport.license, 'Apache-2.0', 'export license must be Apache-2.0');
  assert.deepEqual(exportReport.findings, [], 'public pack export must have zero publish-check findings');
  assert.deepEqual(exportReport.overrides, [], 'public pack export must use zero safety overrides');
  assert.equal(exportReport.images.length, 1, 'export must emit exactly 1 scope image (files)');
  assert.equal(exportReport.images[0].scope, 'files', 'exported scope must be files');

  const exportedPackPath = path.join(exportDir, 'files.v5');
  const bytes = await readFile(exportedPackPath);
  const sha256 = sha256Hex(bytes);
  const mounted = mountKnowledgeImageV5(bytes);
  const policyJson = await readFile(path.join(boxOutput, 'policy.json'), 'utf8');

  assert.equal(sha256, exportReport.images[0].sha256, 'recomputed sha256 must match export report');
  assert.equal(mounted.stateRoot, exportReport.images[0].stateRoot, 'mounted stateRoot must match export report');
  assert.equal(
    mounted.objects.length,
    INVARIANTS.length,
    `expected ${INVARIANTS.length} chunks (1 per invariant note), got ${mounted.objects.length}`
  );

  return {
    exportedPackPath,
    bytes,
    sha256,
    stateRoot: mounted.stateRoot,
    chunks: mounted.objects.length,
    policyJson,
    exportReport,
  };
}

class StdioMcpClient {
  constructor(configPath) {
    this.child = spawn(process.execPath, [KNOLO_MCP_BIN, '--config', configPath], {
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });
    this.nextId = 1;
    this.pending = new Map();
    this.buffer = '';
    this.stderr = '';

    this.child.stdout.setEncoding('utf8');
    this.child.stdout.on('data', (chunk) => {
      this.buffer += chunk;
      let idx;
      while ((idx = this.buffer.indexOf('\n')) >= 0) {
        const line = this.buffer.slice(0, idx).trim();
        this.buffer = this.buffer.slice(idx + 1);
        if (!line) continue;
        let msg;
        try {
          msg = JSON.parse(line);
        } catch {
          continue;
        }
        if (msg.id !== undefined && this.pending.has(msg.id)) {
          const entry = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          clearTimeout(entry.timer);
          if (msg.error) {
            entry.reject(new Error(`MCP error ${msg.error.code}: ${msg.error.message}`));
          } else {
            entry.resolve(msg.result);
          }
        }
      }
    });

    this.child.stderr.setEncoding('utf8');
    this.child.stderr.on('data', (chunk) => {
      this.stderr += chunk;
    });

    this.child.on('error', (error) => {
      for (const [, entry] of this.pending) {
        clearTimeout(entry.timer);
        entry.reject(new Error(`knolo-mcp spawn error: ${error.message}`));
      }
      this.pending.clear();
    });

    this.child.on('exit', (code) => {
      for (const [, entry] of this.pending) {
        clearTimeout(entry.timer);
        entry.reject(new Error(`knolo-mcp exited early (code ${code}): ${this.stderr}`));
      }
      this.pending.clear();
    });
  }

  request(method, params = {}, timeoutMs = 20_000) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP request "${method}" timed out after ${timeoutMs}ms. stderr: ${this.stderr}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params });
      this.child.stdin.write(`${payload}\n`);
    });
  }

  notify(method, params = {}) {
    const payload = JSON.stringify({ jsonrpc: '2.0', method, params });
    this.child.stdin.write(`${payload}\n`);
  }

  async callTool(name, args = {}) {
    const result = await this.request('tools/call', { name, arguments: args });
    if (result?.isError) {
      const text = result.content?.map((c) => c.text).join('\n') ?? 'unknown tool error';
      throw new Error(`Tool ${name} returned error: ${text}`);
    }
    const text = result?.content?.find((c) => c.type === 'text')?.text;
    assert.ok(typeof text === 'string' && text.length > 0, `Tool ${name} returned empty text content`);
    return JSON.parse(text);
  }

  async close() {
    if (this.child.exitCode !== null) return;
    await new Promise((resolve) => {
      const killer = setTimeout(() => {
        try {
          this.child.kill();
        } catch {
          // ignore
        }
        resolve();
      }, 3000);
      this.child.once('exit', () => {
        clearTimeout(killer);
        resolve();
      });
      try {
        this.child.stdin.end();
      } catch {
        // ignore
      }
    });
  }
}

async function runMcpSession(packPath, sha256, stateRoot, policyPath, auditDir, workDir) {
  await mkdir(auditDir, { recursive: true });
  const mcpConfigPath = path.join(workDir, 'knolo-mcp.json');
  const mcpConfig = {
    agentId: 'auth-verifier',
    sessionId: 'knolo-auth-invariant-session',
    auditDir,
    mounts: [
      {
        id: 'auth-invariants',
        path: packPath,
        sha256,
        stateRoot,
        policyPath,
        agents: ['auth-verifier'],
        principal: 'box:reader',
      },
    ],
  };
  await writeFile(mcpConfigPath, `${JSON.stringify(mcpConfig, null, 2)}\n`, 'utf8');

  const client = new StdioMcpClient(mcpConfigPath);
  const receipts = [];
  try {
    const init = await client.request('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'knolo-auth-invariant-pack', version: '1.0.0' },
    });
    assert.ok(init?.serverInfo?.name, 'MCP initialize must return serverInfo');
    client.notify('notifications/initialized', {});

    const toolList = await client.request('tools/list', {});
    const toolNames = new Set((toolList?.tools ?? []).map((t) => t.name));
    for (const required of ['knolo_search', 'knolo_get', 'knolo_verify', 'knolo_status']) {
      assert.ok(toolNames.has(required), `MCP server must expose ${required}`);
    }

    const status = await client.callTool('knolo_status', {});
    assert.equal(status.mounts.length, 1, 'knolo_status must show 1 mount');
    assert.equal(status.mounts[0].imageId, 'auth-invariants');
    assert.equal(status.mounts[0].status, 'ready');
    assert.equal(status.mounts[0].stateRoot, stateRoot);

    const verify = await client.callTool('knolo_verify', { imageId: 'auth-invariants' });
    assert.equal(verify.results.length, 1);
    assert.equal(verify.results[0].valid, true);
    assert.equal(verify.results[0].byteSha256, sha256);
    assert.equal(verify.results[0].stateRoot, stateRoot);

    for (const inv of INVARIANTS) {
      const search = await client.callTool('knolo_search', {
        query: inv.query,
        imageIds: ['auth-invariants'],
        limit: 5,
      });
      assert.equal(
        search.hits.length,
        1,
        `Query "${inv.query}" for ${inv.code} must return exactly 1 unique hit, got ${search.hits.length}`
      );
      const hit = search.hits[0];
      assert.equal(hit.imageId, 'auth-invariants');
      assert.equal(hit.stateRoot, stateRoot);
      assert.equal(hit.match, 'all');
      assert.match(hit.receiptId, /^qr_[a-f0-9]{24}$/);

      const fetched = await client.callTool('knolo_get', {
        imageId: hit.imageId,
        objectId: hit.objectId,
        stateRoot: hit.stateRoot,
      });
      assert.ok(
        fetched.content.includes(`source: ${inv.notePath}`),
        `knolo_get for ${inv.code} must reference ${inv.notePath}`
      );
      assert.ok(
        fetched.content.includes(`# ${inv.code}:`),
        `knolo_get for ${inv.code} must contain heading "# ${inv.code}:"`
      );

      receipts.push({
        invariant: inv,
        receiptId: hit.receiptId,
        objectId: hit.objectId,
      });
    }
  } finally {
    await client.close();
  }

  return { mcpConfigPath, receipts };
}

async function cliVerifyAndCite(bundlePath, packPath) {
  const verifyRes = await runNode(KNOLO_CLI_BIN, ['receipt', 'verify', bundlePath, '--pack', packPath]);
  if (!verifyRes.ok) {
    throw new Error(`knolo receipt verify failed for ${bundlePath}: ${verifyRes.stderr || verifyRes.stdout}`);
  }
  const verifyJson = JSON.parse(verifyRes.stdout);

  const citeRes = await runNode(KNOLO_CLI_BIN, ['receipt', 'cite', bundlePath, '--pack', packPath]);
  if (!citeRes.ok) {
    throw new Error(`knolo receipt cite failed for ${bundlePath}: ${citeRes.stderr || citeRes.stdout}`);
  }
  const citeJson = JSON.parse(citeRes.stdout);
  return { verify: verifyJson, cite: citeJson };
}

async function runBuild() {
  const workDir = await mkdtemp(path.join(os.tmpdir(), 'knolo-auth-build-'));
  try {
    const built = await buildAndExportPack(workDir);
    await mkdir(PROOF_DIR, { recursive: true });

    // Remove previous proof JSONs so receipt export's overwrite guard writes cleanly
    for (const inv of INVARIANTS) {
      await rm(path.join(PROOF_DIR, `${inv.slug}.json`), { force: true });
    }
    await copyFile(built.exportedPackPath, PACK_PATH);
    await writeFile(POLICY_PATH, built.policyJson, 'utf8');

    const auditDir = path.join(workDir, 'audit');
    const { mcpConfigPath, receipts } = await runMcpSession(
      PACK_PATH,
      built.sha256,
      built.stateRoot,
      POLICY_PATH,
      auditDir,
      workDir
    );

    const outputRecords = [];
    for (const entry of receipts) {
      const bundleFile = `${entry.invariant.slug}.json`;
      const bundlePath = path.join(PROOF_DIR, bundleFile);
      const exportRes = await runNode(KNOLO_CLI_BIN, [
        'receipt',
        'export',
        entry.receiptId,
        '--config',
        mcpConfigPath,
        '--redact',
        '--out',
        bundlePath,
      ]);
      if (!exportRes.ok) {
        throw new Error(
          `knolo receipt export failed for ${entry.invariant.code}: ${exportRes.stderr || exportRes.stdout}`
        );
      }

      const { verify, cite } = await cliVerifyAndCite(bundlePath, PACK_PATH);
      assert.equal(verify.ok, true);
      assert.equal(verify.redactedCaller, true);
      assert.equal(verify.integrity, 'record-and-replay');
      assert.equal(verify.decision, 'allow');
      assert.equal(verify.byteSha256, built.sha256);
      assert.equal(verify.stateRoot, built.stateRoot);

      const bundleObj = JSON.parse(await readFile(bundlePath, 'utf8'));
      verifyReceiptQuestionBinding(bundleObj, built.bytes, entry.invariant.code);

      outputRecords.push({
        precedence: entry.invariant.precedence,
        verdict: entry.invariant.code,
        query: entry.invariant.query,
        notePath: entry.invariant.notePath,
        bundleFile: `proof/${bundleFile}`,
        verify,
        cite,
      });
    }

    const pin = {
      pack: `proof/${PACK_FILENAME}`,
      license: 'Apache-2.0',
      sha256: built.sha256,
      stateRoot: built.stateRoot,
      bytes: built.bytes.length,
      chunks: built.chunks,
      queries: INVARIANTS.length,
    };
    await writeFile(PIN_PATH, `${JSON.stringify(pin, null, 2)}\n`, 'utf8');
    await writeFile(
      OUTPUT_PATH,
      `${JSON.stringify({ pin, receipts: outputRecords }, null, 2)}\n`,
      'utf8'
    );

    console.log(`Built and verified ${PACK_FILENAME}:`);
    console.log(`  sha256:    ${built.sha256}`);
    console.log(`  stateRoot: ${built.stateRoot}`);
    console.log(`  bytes:     ${built.bytes.length}`);
    console.log(`  chunks:    ${built.chunks}`);
    console.log(`  receipts:  ${outputRecords.length}/12 exported, verified, cited, and question-bound`);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
}

async function assertCliRejects(args, label) {
  const res = await runNode(KNOLO_CLI_BIN, args);
  assert.equal(res.ok, false, `Expected CLI to reject tampered input (${label}), but it exited 0`);
  const diag = `${res.stderr}\n${res.stdout}`.trim();
  assert.ok(diag.length > 0, `Expected diagnostic output when CLI rejected (${label})`);
  assert.equal(
    /Cannot find module|ERR_MODULE_NOT_FOUND/.test(diag),
    false,
    `CLI failed to launch rather than rejecting (${label}): ${diag}`
  );
}

async function runVerify() {
  const workDir = await mkdtemp(path.join(os.tmpdir(), 'knolo-auth-verify-'));
  try {
    // 1. Canonical evaluator check on cases.json (strict 1-to-1 coverage of all 12 invariants)
    const casesDoc = JSON.parse(await readFile(CASES_PATH, 'utf8'));
    const suite = evaluateSuite(casesDoc.cases);
    assert.equal(suite.length, INVARIANTS.length, 'cases.json must cover all 12 invariants');
    const coveredVerdicts = new Set();
    for (const row of suite) {
      assert.equal(row.matched, true, `Scenario ${row.id} expected ${row.expectedVerdict}, got ${row.actualVerdict}`);
      coveredVerdicts.add(row.actualVerdict);
    }
    for (const inv of INVARIANTS) {
      assert.ok(coveredVerdicts.has(inv.code), `cases.json missing canonical coverage for ${inv.code}`);
    }

    // 2. Deterministic offline rebuild via @knolo/box and byte-for-byte comparison with committed artifacts
    const committedBytes = await readFile(PACK_PATH);
    const committedSha256 = sha256Hex(committedBytes);
    const committedPin = JSON.parse(await readFile(PIN_PATH, 'utf8'));
    const committedPolicy = await readFile(POLICY_PATH, 'utf8');
    const committedOutput = JSON.parse(await readFile(OUTPUT_PATH, 'utf8'));
    const rebuilt = await buildAndExportPack(workDir);

    assert.equal(rebuilt.sha256, committedSha256, 'rebuilt V5 pack sha256 must match committed proof/auth-invariants.v5 byte-for-byte');
    assert.equal(rebuilt.sha256, committedPin.sha256, 'committed pin.json sha256 mismatch');
    assert.equal(rebuilt.stateRoot, committedPin.stateRoot, 'committed pin.json stateRoot mismatch');
    assert.equal(committedPin.pack, `proof/${PACK_FILENAME}`, 'committed pin.json pack path mismatch');
    assert.equal(committedPin.license, 'Apache-2.0', 'committed pin.json license mismatch');
    assert.equal(committedPin.bytes, committedBytes.length, 'committed pin.json byte length mismatch');
    assert.equal(committedPin.chunks, rebuilt.chunks, 'committed pin.json chunk count mismatch');
    assert.equal(committedPin.queries, INVARIANTS.length, 'committed pin.json query count mismatch');
    assert.equal(committedPolicy, rebuilt.policyJson, 'committed proof/policy.json drifted from rebuilt policy');
    assert.deepEqual(committedOutput.pin, committedPin, 'committed proof/output.json pin drifted from proof/pin.json');
    assert.equal(committedOutput.receipts.length, INVARIANTS.length, 'committed proof/output.json receipt count mismatch');
    assert.equal(Buffer.compare(rebuilt.bytes, committedBytes), 0, 'rebuilt V5 pack bytes must be byte-for-byte identical');

    // 3. Live stdio MCP mount + all 12 unique searches + knolo_get
    const auditDir = path.join(workDir, 'audit');
    await runMcpSession(PACK_PATH, committedSha256, committedPin.stateRoot, POLICY_PATH, auditDir, workDir);

    // 4. Published @knolo/cli receipt verify + receipt cite on all 12 committed bundles
    const bundlesByCode = new Map();
    for (const inv of INVARIANTS) {
      const bundlePath = path.join(PROOF_DIR, `${inv.slug}.json`);
      const { verify, cite } = await cliVerifyAndCite(bundlePath, PACK_PATH);

      assert.equal(verify.ok, true);
      assert.equal(verify.version, 'knolo-receipt-bundle-v1');
      assert.equal(verify.type, 'openclaw-knolo-query-v1');
      assert.equal(verify.byteSha256, committedSha256);
      assert.equal(verify.stateRoot, committedPin.stateRoot);
      assert.equal(verify.principal, 'box:reader');
      assert.equal(verify.redactedCaller, true);
      assert.equal(verify.integrity, 'record-and-replay');
      assert.equal(verify.decision, 'allow');

      assert.equal(cite.version, 'knolo-verified-answer-v1');
      assert.equal(cite.pack.byteSha256, committedSha256);
      assert.equal(cite.pack.stateRoot, committedPin.stateRoot);

      const expectedRecord = committedOutput.receipts.find((r) => r.verdict === inv.code);
      assert.ok(expectedRecord, `proof/output.json missing record for ${inv.code}`);
      assert.deepEqual(verify, expectedRecord.verify, `CLI verify output drifted from proof/output.json for ${inv.code}`);
      assert.deepEqual(cite, expectedRecord.cite, `CLI cite output drifted from proof/output.json for ${inv.code}`);

      const bundleObj = JSON.parse(await readFile(bundlePath, 'utf8'));
      verifyReceiptQuestionBinding(bundleObj, committedBytes, inv.code);
      bundlesByCode.set(inv.code, bundleObj);
    }

    // 5. Exhaustive cross-question replay rejection (all 12 x 11 = 132 mismatched pairs MUST reject)
    let crossRejected = 0;
    for (const actualInv of INVARIANTS) {
      const bundleObj = bundlesByCode.get(actualInv.code);
      for (const wrongInv of INVARIANTS) {
        if (wrongInv.code === actualInv.code) continue;
        assert.throws(
          () => verifyReceiptQuestionBinding(bundleObj, committedBytes, wrongInv.code),
          /Question-binding mismatch/,
          `Valid receipt for ${actualInv.code} must be rejected when replayed against ${wrongInv.code}`
        );
        crossRejected += 1;
      }
    }
    assert.equal(crossRejected, INVARIANTS.length * (INVARIANTS.length - 1));

    // 5b. Redacted-field & evidence-span substitution attacks (where caller/recordDigest are redacted)
    const swappedQueryBundle = structuredClone(bundlesByCode.get('REVOKED_KEY'));
    swappedQueryBundle.receipt.query = INVARIANTS.find((i) => i.code === 'CSRF_ORIGIN_MISMATCH').query;
    assert.throws(
      () => verifyReceiptQuestionBinding(swappedQueryBundle, committedBytes, 'CSRF_ORIGIN_MISMATCH'),
      /Replayed V5 query plan terms/,
      'Overwriting redacted receipt.query without matching replayed V5 plan must be rejected'
    );

    const downgradedMatchBundle = structuredClone(bundlesByCode.get('REVOKED_KEY'));
    downgradedMatchBundle.receipt.match = 'any';
    assert.throws(
      () => verifyReceiptQuestionBinding(downgradedMatchBundle, committedBytes, 'REVOKED_KEY'),
      /Match-mode binding mismatch/,
      'Mutating redacted receipt.match from all to any must be rejected'
    );

    const truncatedSpanBundle = structuredClone(bundlesByCode.get('REVOKED_KEY'));
    truncatedSpanBundle.receipt.returned = [{ objectId: truncatedSpanBundle.receipt.returned[0].objectId, start: 0, end: 0 }];
    assert.throws(
      () => verifyReceiptQuestionBinding(truncatedSpanBundle, committedBytes, 'REVOKED_KEY'),
      /does not cover full chunk/,
      'Truncating redacted receipt.returned span to [0, 0] must be rejected'
    );

    const duplicateSpanBundle = structuredClone(bundlesByCode.get('REVOKED_KEY'));
    duplicateSpanBundle.receipt.returned.push({ ...duplicateSpanBundle.receipt.returned[0] });
    assert.throws(
      () => verifyReceiptQuestionBinding(duplicateSpanBundle, committedBytes, 'REVOKED_KEY'),
      /Expected exactly 1 returned evidence span/,
      'Duplicating redacted receipt.returned spans must be rejected'
    );

    // 6. Six cryptographic tamper-rejection checks (all in tempDir, zero mutations to proof/)
    const tamperDir = path.join(workDir, 'tamper');
    await mkdir(tamperDir, { recursive: true });
    const baseBundlePath = path.join(PROOF_DIR, '02-revoked-key.json');
    const baseBundle = bundlesByCode.get('REVOKED_KEY');

    // Tamper 1: 1-byte flip in .v5 pack
    const tamperedPack = Buffer.from(committedBytes);
    tamperedPack[Math.floor(tamperedPack.length / 2)] ^= 0x01;
    const tamperedPackPath = path.join(tamperDir, 'tampered.v5');
    await writeFile(tamperedPackPath, tamperedPack);
    await assertCliRejects(['receipt', 'verify', baseBundlePath, '--pack', tamperedPackPath], '1-byte flipped .v5 pack (verify)');
    await assertCliRejects(['receipt', 'cite', baseBundlePath, '--pack', tamperedPackPath], '1-byte flipped .v5 pack (cite)');

    // Tamper 2: Mismatched pack.stateRoot in receipt bundle
    const badStateRoot = structuredClone(baseBundle);
    badStateRoot.pack.stateRoot = `sha256-${'0'.repeat(64)}`;
    const badStateRootPath = path.join(tamperDir, 'bad-stateroot.json');
    await writeFile(badStateRootPath, JSON.stringify(badStateRoot, null, 2));
    await assertCliRejects(['receipt', 'verify', badStateRootPath, '--pack', PACK_PATH], 'mismatched stateRoot');

    // Tamper 3: Mismatched pack.byteSha256 in receipt bundle
    const badByteSha = structuredClone(baseBundle);
    badByteSha.pack.byteSha256 = 'f'.repeat(64);
    const badByteShaPath = path.join(tamperDir, 'bad-bytesha.json');
    await writeFile(badByteShaPath, JSON.stringify(badByteSha, null, 2));
    await assertCliRejects(['receipt', 'verify', badByteShaPath, '--pack', PACK_PATH], 'mismatched byteSha256');

    // Tamper 4: Tampered queryResult.plan terms
    const badPlan = structuredClone(baseBundle);
    badPlan.receipt.queryResult.plan.textQuery.terms[0].text = 'tampered';
    const badPlanPath = path.join(tamperDir, 'bad-plan.json');
    await writeFile(badPlanPath, JSON.stringify(badPlan, null, 2));
    await assertCliRejects(['receipt', 'verify', badPlanPath, '--pack', PACK_PATH], 'tampered queryResult plan');

    // Tamper 5: Tampered policy (default: deny -> allow)
    const badPolicy = structuredClone(baseBundle);
    badPolicy.policy.default = 'allow';
    const badPolicyPath = path.join(tamperDir, 'bad-policy.json');
    await writeFile(badPolicyPath, JSON.stringify(badPolicy, null, 2));
    await assertCliRejects(['receipt', 'verify', badPolicyPath, '--pack', PACK_PATH], 'tampered policy root');

    // Tamper 6: Tampered sha256 pin at @knolo/mcp startup
    const badMcpConfigPath = path.join(tamperDir, 'bad-mcp.json');
    await writeFile(
      badMcpConfigPath,
      JSON.stringify(
        {
          agentId: 'auth-verifier',
          auditDir: path.join(tamperDir, 'audit'),
          mounts: [
            {
              id: 'auth-invariants',
              path: PACK_PATH,
              sha256: '0'.repeat(64),
              stateRoot: committedPin.stateRoot,
              policyPath: POLICY_PATH,
              agents: ['auth-verifier'],
              principal: 'box:reader',
            },
          ],
        },
        null,
        2
      )
    );
    const badMcpRes = await runNode(KNOLO_MCP_BIN, ['--config', badMcpConfigPath], tamperDir);
    assert.equal(badMcpRes.ok, false, 'knolo-mcp must fail closed on tampered sha256 mount pin');

    console.log('Knolo Auth Invariant Pack — Offline Verification Passed');
    console.log('=======================================================');
    console.log(`  pack:             proof/${PACK_FILENAME} (${committedBytes.length} bytes, ${committedPin.chunks} chunks)`);
    console.log(`  sha256:           ${committedSha256}`);
    console.log(`  stateRoot:        ${committedPin.stateRoot}`);
    console.log(`  deterministic:    rebuilt via @knolo/box@0.1.2 (findings: 0, byte-for-byte match)`);
    console.log(`  scenarios:        ${suite.length}/12 canonical auth scenarios matched`);
    console.log(`  mcp queries:      12/12 live stdio searches + knolo_get verified via @knolo/mcp@0.2.4`);
    console.log(`  cli verify+cite:  12/12 bundles verified & cited via @knolo/cli@6.2.11`);
    console.log(`  question-binding: 12/12 bound, ${crossRejected}/132 cross-question replays rejected, 4/4 redacted-field/span attacks rejected`);
    console.log(`  tamper-rejection: 6/6 attacks rejected fail-closed (1-byte pack flip, stateRoot, byteSha256, queryResult, policy, MCP pin)`);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
}

const isBuild = process.argv.includes('--build');
(isBuild ? runBuild() : runVerify()).catch((error) => {
  console.error(error instanceof Error ? error.stack || error.message : String(error));
  process.exitCode = 1;
});

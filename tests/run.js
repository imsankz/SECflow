#!/usr/bin/env node
/**
 * secflow smoke tests — no framework, plain node asserts.
 * Run: node tests/run.js
 */
'use strict';

const assert = require('node:assert');
const { execFileSync, spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const BIN = path.join(__dirname, '..', 'bin', 'secflow.js');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'secflow-test-'));

// Git exports GIT_DIR / GIT_WORK_TREE to hooks, which makes `git init` in a
// temp fixture operate on the repo being pushed instead of the fixture. Strip
// them so the suite behaves the same from a shell and from inside a hook.
function gitSafeEnv(base = process.env) {
  const out = { ...base };
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR', 'GIT_PREFIX', 'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES']) delete out[k];
  return out;
}

// Offline by default: the advisory engine talks to GitHub/OSV/the npm registry,
// so every existing test runs with SECFLOW_NO_NETWORK=1 to stay deterministic.
// Only the advisory tests opt in, by passing their own env pointing at mocks.
function run(args, opts = {}) {
  const { env, ...rest } = opts;
  const fullEnv = gitSafeEnv({ ...process.env, SECFLOW_NO_NETWORK: '1', ...(env || {}) });
  return spawnSync('node', [BIN, ...args], { encoding: 'utf8', ...rest, env: fullEnv });
}

function git(args, opts = {}) {
  return spawnSync('git', args, { encoding: 'utf8', ...opts, env: gitSafeEnv() });
}

// Shim an executable on PATH. Used to fake `npm audit` output deterministically
// (no network) and to assert the engine's npm-audit parsing/dedupe behavior.
function shim(dir, name, contents) {
  const p = path.join(dir, name);
  fs.writeFileSync(p, contents);
  fs.chmodSync(p, 0o755);
  return p;
}

const FAKE_NPM_AUDIT_MULTI = JSON.stringify({
  metadata: { vulnerabilities: { info: 0, low: 0, moderate: 2, high: 1, critical: 0, total: 3 } },
  vulnerabilities: {
    '@humanfs/node': { name: '@humanfs/node', severity: 'moderate', isDirect: false, range: '<0.16.8', fixAvailable: true, title: null, via: [{ title: 'humanfs: Recursive copy follows symlinked files and copies data from outside the source tree', severity: 'moderate' }] },
    browserslist: { name: 'browserslist', severity: 'high', isDirect: false, range: '<=4.28.6', fixAvailable: true, title: null, via: [
      { title: 'Browserslist: Unbounded memory growth (no cache eviction) via distinct query results, leading to eventual OOM', severity: 'high' },
      { title: 'Browserslist: Uncaught crash / prototype write via untrusted browserslist-stats.json custom stats (normalizeStats)', severity: 'high' }
    ] },
    qs: { name: 'qs', severity: 'moderate', isDirect: false, range: '2.2.5 - 6.15.3', fixAvailable: true, title: null, via: [{ title: 'qs: Denial of Service via Attacker Controlled isBuffer', severity: 'moderate' }] }
  }
}, null, 2);

let passed = 0, failed = 0;
function test(name, fn) {
  try { fn(); passed++; console.log(`✓ ${name}`); }
  catch (e) { failed++; console.error(`✗ ${name}: ${e.message}`); }
}

// ---------- fixture: a fake project with a real-looking secret ----------
const proj = path.join(tmp, 'demo');
fs.mkdirSync(path.join(proj, 'src'), { recursive: true });
fs.writeFileSync(path.join(proj, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0', dependencies: { lodash: '^4.17.20' } }));
fs.writeFileSync(path.join(proj, 'src', 'config.js'), `module.exports = { apiKey: "sk_live_REPLACEME_51HxQb3Kc9XyZvWq8rT2mNp4Ld6JfGh0AbCdEf1234567890", url: "https://example.com" };\n`);
fs.writeFileSync(path.join(proj, 'src', 'auth.js'), `const token = "ghp_REPLACEME_1234567890abcdefghijklmnopqrstuvwxyzABCDEFGH";\n`);
fs.writeFileSync(path.join(proj, 'src', 'ok.js'), `export const greeting = "hello world";\n`);

// ---------- regex engine ----------
test('regex engine catches sk_live_ and ghp_ with file:line', () => {
  const r = run(['scan', '--path', proj, '--skip', 'gitleaks,trivy,npm', '--json']);
  const out = JSON.parse(r.stdout);
  const secrets = out.findings.filter(f => f.engine === 'regex');
  const sk = secrets.find(f => f.rule === 'stripe-live-secret');
  const gh = secrets.find(f => f.rule === 'github-token');
  assert.ok(sk, 'stripe secret not found');
  assert.ok(gh, 'github token not found');
  assert.strictEqual(sk.file, 'src/config.js');
  assert.strictEqual(sk.severity, 'critical');
  assert.ok(sk.match.startsWith('sk_live_'));
  assert.ok(sk.match.includes('REPLACEME') || sk.match.includes('redacted') || sk.match.includes('…'));
  assert.strictEqual(gh.line, 1);
});

test('regex engine ignores ok.js', () => {
  const r = run(['scan', '--path', proj, '--skip', 'gitleaks,trivy,npm', '--json']);
  const out = JSON.parse(r.stdout);
  const ok = out.findings.find(f => f.file.includes('ok.js'));
  assert.strictEqual(ok, undefined, 'ok.js should have no findings');
});

test('fail-on critical sets exit code 1', () => {
  const r = run(['scan', '--path', proj, '--skip', 'gitleaks,trivy,npm']);
  assert.strictEqual(r.status, 1);
});

test('report.md generated with AI-ready section', () => {
  const report = fs.readFileSync(path.join(proj, '.secflow', 'report.md'), 'utf8');
  assert.ok(report.includes('# secflow report'));
  assert.ok(report.includes('AI-ready fixes'));
  assert.ok(report.includes('CI BLOCKED'));
});

// ---------- gitleaks engine (if installed) ----------
let hasGitleaks = false;
try { execFileSync('which', ['gitleaks'], { stdio: 'ignore' }); hasGitleaks = true; } catch {}

if (hasGitleaks) {
  test('gitleaks engine detects secret in committed fixture', () => {
    // init git repo, commit the secret, scan
    git(['init', '-q'], { cwd: proj });
    git(['add', '-A'], { cwd: proj });
    git(['-c', 'user.email=t@t.t', '-c', 'user.name=t', 'commit', '-qm', 'fixture'], { cwd: proj });
    const r = run(['scan', '--path', proj, '--skip', 'trivy,npm,regex', '--json']);
    const out = JSON.parse(r.stdout);
    const g = out.findings.filter(f => f.engine === 'gitleaks');
    assert.ok(g.length > 0, `gitleaks found nothing (${r.stderr.slice(0,200)})`);
  });
} else {
  console.log('⚠ gitleaks not installed — skipping gitleaks engine test');
}

// ---------- ci mode ----------
test('ci mode blocks on critical', () => {
  // keep the built-in regex engine on: gitleaks may not be installed (CI
  // runners), which would leave the pipeline with nothing to find
  const r = run(['ci', '--path', proj, '--skip', 'trivy,npm']);
  assert.strictEqual(r.status, 1);
});

test('init writes secflow.yml', () => {
  const p2 = path.join(tmp, 'init-test');
  fs.mkdirSync(p2, { recursive: true });
  const r = run(['init', '--path', p2]);
  assert.strictEqual(r.status, 0);
  assert.ok(fs.existsSync(path.join(p2, 'secflow.yml')));
});

// ---------- config: customRegex from secflow.yml + --fail-on override ----------
const cfgProj = path.join(tmp, 'cfg-test');
fs.mkdirSync(path.join(cfgProj, 'src'), { recursive: true });
fs.writeFileSync(path.join(cfgProj, 'secflow.yml'), [
  'engines:',
  '  gitleaks: false',
  '  trivy: false',
  '  npmAudit: false',
  '  regex: true',
  'failOn: critical, high',
  'customRegex:',
  "  acme-internal-token: { pattern: 'ACME_[A-Za-z0-9]{20,}', severity: warning }",
  '',
].join('\n'));
fs.writeFileSync(path.join(cfgProj, 'src', 'client.js'), 'const t = "ACME_REPLACEME00000000000000000000";\n');

test('customRegex rules from secflow.yml are parsed, matched, and tolerate default failOn', () => {
  const r = run(['scan', '--path', cfgProj, '--json']);
  assert.strictEqual(r.status, 0, `expected exit 0 (warning < default threshold), got ${r.status}`);
  const out = JSON.parse(r.stdout);
  const f = out.findings.find(x => x.rule === 'acme-internal-token');
  assert.ok(f, 'custom rule from secflow.yml not matched');
  assert.strictEqual(f.severity, 'warning');
  assert.strictEqual(f.file, 'src/client.js');
});

test('--fail-on overrides secflow.yml failOn and blocks', () => {
  const r = run(['scan', '--path', cfgProj, '--fail-on', 'warning']);
  assert.strictEqual(r.status, 1, 'CLI --fail-on warning should exit 1');
});

test('install-hook writes executable pre-commit', () => {
  git(['init', '-q'], { cwd: proj });
  const r = run(['install-hook', '--path', proj]);
  assert.strictEqual(r.status, 0);
  const hook = path.join(proj, '.git', 'hooks', 'pre-commit');
  assert.ok(fs.existsSync(hook));
  const st = fs.statSync(hook);
  assert.ok(st.mode & 0o100, 'hook not executable');
});

// ---------- regression: invalid custom pattern (P0-2) ----------
const badProj = path.join(tmp, 'bad-pattern-test');
fs.mkdirSync(path.join(badProj, 'src'), { recursive: true });
fs.writeFileSync(path.join(badProj, 'secflow.yml'), [
  'engines:',
  '  gitleaks: false',
  '  trivy: false',
  '  npmAudit: false',
  '  regex: true',
  'failOn: critical, high',
  'customRegex:',
  "  broken-rule: { pattern: '[unclosed', severity: critical }",
  "  good-rule: { pattern: 'GOOD_[A-Za-z0-9]+', severity: info }",
  '',
].join('\n'));
fs.writeFileSync(path.join(badProj, 'src', 'a.js'), 'const t = "GOOD_REPLACEME_000";\n');

test('invalid custom pattern warns and other rules still run (exit 0)', () => {
  const r = run(['scan', '--path', badProj, '--json']);
  assert.strictEqual(r.status, 0, `expected exit 0, got ${r.status}: ${r.stderr.slice(0, 300)}`);
  assert.ok(/invalid pattern/.test(r.stderr), `stderr missing 'invalid pattern' warning: ${r.stderr.slice(0, 300)}`);
  const out = JSON.parse(r.stdout);
  assert.ok(out.findings.find(f => f.rule === 'good-rule'), 'valid rule after invalid one should still match');
});

// ---------- regression: zero-width custom pattern (P0-1) ----------
const zeroProj = path.join(tmp, 'zero-width-test');
fs.mkdirSync(path.join(zeroProj, 'src'), { recursive: true });
fs.writeFileSync(path.join(zeroProj, 'secflow.yml'), [
  'engines:',
  '  gitleaks: false',
  '  trivy: false',
  '  npmAudit: false',
  '  regex: true',
  'failOn: critical, high',
  'customRegex:',
  "  zero-rule: { pattern: '(?:a+)?', severity: info }",
  '',
].join('\n'));
fs.writeFileSync(path.join(zeroProj, 'src', 'a.js'), 'aaa\n');

test('zero-width pattern terminates (no infinite loop)', () => {
  const r = run(['scan', '--path', zeroProj, '--json'], { timeout: 10000 });
  assert.notStrictEqual(r.status, null, 'scan was killed — zero-width pattern hung');
  assert.ok(r.error === undefined || r.error.code !== 'ETIMEDOUT', 'scan timed out on zero-width pattern');
  assert.strictEqual(r.status, 0, `expected exit 0, got ${r.status}`);
});

// ---------- regression: ci runs full pipeline when gitleaks skipped (P0-3) ----------
const ciProj = path.join(tmp, 'ci-test');
fs.mkdirSync(path.join(ciProj, 'src'), { recursive: true });
fs.writeFileSync(path.join(ciProj, 'src', 'auth.js'), 'const token = "ghp_REPLACEME_1234567890abcdefghijklmnopqrstuvwxyzABCDEFGH";\n');

test('ci --skip gitleaks,trivy,npm still scans regex and blocks', () => {
  const r = run(['ci', '--path', ciProj, '--skip', 'gitleaks,trivy,npm']);
  assert.strictEqual(r.status, 1, `expected exit 1, got ${r.status}: ${r.stderr.slice(0, 300)}`);
  assert.ok(r.stdout.startsWith('secflow ci:'), `ci summary line missing: ${r.stdout.slice(0, 200)}`);
  assert.ok(r.stdout.includes('BLOCKED'), 'ci should report BLOCKED');
  assert.ok(fs.existsSync(path.join(ciProj, '.secflow', 'report.md')), 'report.md should exist');
});

// ---------- regression: bare --skip flag (P0-4) ----------
test('bare --skip does not crash', () => {
  const r = run(['scan', '--path', cfgProj, '--skip']);
  assert.ok(r.status === 0 || r.status === 1, `expected exit 0/1, got ${r.status}`);
  assert.ok(!r.stderr.includes('TypeError'), `TypeError leaked: ${r.stderr.slice(0, 300)}`);
});

// ---------- regression: --version (P2-12) ----------
test('--version prints secflow v', () => {
  const r = run(['--version']);
  assert.strictEqual(r.status, 0);
  assert.match(r.stdout, /^secflow v\d+\.\d+\.\d+/);
});

// ---------- regression: --json must still block (exit 1) ----------
test('scan --json exits 1 when blocked and stdout stays valid JSON', () => {
  const r = run(['scan', '--path', proj, '--skip', 'gitleaks,trivy,npm', '--json']);
  assert.strictEqual(r.status, 1, `expected exit 1 with blocked findings, got ${r.status}`);
  const out = JSON.parse(r.stdout);
  assert.ok(out.findings.length > 0, 'expected findings in JSON');
});

// ---------- regression: inline comments / quoted scalars in secflow.yml ----------
const commentProj = path.join(tmp, 'comment-config-test');
fs.mkdirSync(path.join(commentProj, 'src'), { recursive: true });
fs.writeFileSync(path.join(commentProj, 'secflow.yml'), [
  'engines:',
  '  gitleaks: false   # skip engine',
  '  trivy: false      # skip engine',
  '  npmAudit: false   # skip engine',
  '  regex: true       # keep this on',
  'failOn: "critical, high"  # quoted scalar',
  'customRegex:',
  "  commented-rule: { pattern: 'COMMENTED_[A-Za-z0-9]+', severity: warning } # note",
  '',
].join('\n'));
fs.writeFileSync(path.join(commentProj, 'src', 'a.js'), 'const t = "COMMENTED_REPLACEME_000";\n');

test('trailing inline comments do not disable engines or break quoted scalars', () => {
  const r = run(['scan', '--path', commentProj, '--json']);
  assert.strictEqual(r.status, 0, `expected exit 0, got ${r.status}: ${r.stderr.slice(0, 300)}`);
  const out = JSON.parse(r.stdout);
  const f = out.findings.find(x => x.rule === 'commented-rule');
  assert.ok(f, 'custom rule with trailing comment should still match (regex engine stayed on)');
});

// ---------- regression: install-hook backs up foreign hook ----------
test('install-hook backs up a foreign pre-commit, idempotent on its own', () => {
  const p3 = path.join(tmp, 'hook-test');
  fs.mkdirSync(path.join(p3, '.git', 'hooks'), { recursive: true });
  const hook = path.join(p3, '.git', 'hooks', 'pre-commit');
  fs.writeFileSync(hook, '#!/bin/sh\nexit 0 # not secflow\n');
  let r = run(['install-hook', '--path', p3]);
  assert.strictEqual(r.status, 0);
  assert.ok(fs.existsSync(hook + '.secflow-bak'), 'foreign hook should be backed up');
  assert.ok(fs.readFileSync(hook, 'utf8').includes('secflow pre-commit'), 'hook should be replaced by secflow hook');
  r = run(['install-hook', '--path', p3]); // re-run on secflow's own hook: idempotent, no second backup churn
  assert.strictEqual(r.status, 0);
  assert.ok(fs.readFileSync(hook, 'utf8').includes('secflow pre-commit'));
});

// ---------- regression: report before any scan exits 2 (documented contract) ----------
test('report with no prior scan exits 2', () => {
  const p4 = path.join(tmp, 'no-report-test');
  fs.mkdirSync(p4, { recursive: true });
  const r = run(['report', '--path', p4]);
  assert.strictEqual(r.status, 2);
});

// ---------- supabase-key rule: HS256 header form ----------
test('supabase-key matches HS256-header anon key', () => {
  const p5 = path.join(tmp, 'supabase-test');
  fs.mkdirSync(path.join(p5, 'src'), { recursive: true });
  fs.writeFileSync(path.join(p5, 'src', 'client.js'),
    'const key = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.REPLACEMEREPLACEMEREPLACEME.REPLACEMEREPLACEME";\n');
  const r = run(['scan', '--path', p5, '--skip', 'gitleaks,trivy,npm', '--json']);
  const out = JSON.parse(r.stdout);
  const sb = out.findings.find(f => f.rule === 'supabase-key');
  assert.ok(sb, 'HS256-header supabase key should match supabase-key rule');
  assert.strictEqual(sb.severity, 'high');
  assert.strictEqual(sb.file, 'src/client.js');
  assert.strictEqual(sb.line, 1);
});

// ---------- regression: npm audit multi-vuln dedupe collapse (P1) ----------
test('npm audit reports EVERY vuln (no dedupe collapse), high blocks CI', () => {
  const dir = path.join(tmp, 'npm-multi-vuln');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0', dependencies: {} }));
  writeJson(path.join(dir, 'package-lock.json'), { name: 'demo', lockfileVersion: 3, packages: { '': { name: 'demo', version: '1.0.0' } } });
  const binDir = path.join(dir, 'bin');
  fs.mkdirSync(binDir, { recursive: true });
  shim(binDir, 'npm', `#!/bin/sh\ncat >&2 <<'EOF'\n[secflow] fake npm\nEOF\necho '${FAKE_NPM_AUDIT_MULTI.replace(/'/g, "'\\''")}'\nexit 1\n`);
  const env = { ...gitSafeEnv(), SECFLOW_NO_NETWORK: '1', PATH: `${binDir}:${process.env.PATH}` };
  const r = spawnSync('node', [BIN, 'scan', '--path', dir, '--skip', 'gitleaks,trivy,regex', '--json'], { encoding: 'utf8', env });
  const out = JSON.parse(r.stdout);
  const npmFindings = out.findings.filter(f => f.engine === 'npm-audit');
  // Every distinct vulnerable package must survive dedupe (bug: all shared one rule → collapsed to 1)
  assert.strictEqual(npmFindings.length, 3, `expected 3 npm-audit findings, got ${npmFindings.length}: ${JSON.stringify(npmFindings.map(f => f.match))}`);
  const sev = npmFindings.map(f => f.severity).sort();
  assert.deepStrictEqual(sev, ['high', 'warning', 'warning'], `expected severities [high, warning, warning], got ${JSON.stringify(sev)}`);
  const bl = npmFindings.find(f => f.match.startsWith('browserslist'));
  assert.ok(bl, 'browserslist (high) must be present');
  assert.ok(bl.rule.startsWith('Browserslist:'), `browserslist rule should carry advisory title, got: ${bl.rule}`);
  assert.deepStrictEqual(out.blocked, ['high'], 'high-severity npm vuln must block CI');
});

// ---------- ignoreVulns: suppress an advisory and its transitive chain ----------
// Mirrors the real-world case: one root advisory (braces) propagating up
// micromatch -> fast-glob -> eslint-config-next as string via-references.
const FAKE_NPM_AUDIT_CHAIN = JSON.stringify({
  metadata: { vulnerabilities: { info: 0, low: 0, moderate: 0, high: 6, critical: 0, total: 6 } },
  vulnerabilities: {
    braces: { name: 'braces', severity: 'high', isDirect: false, range: '*', fixAvailable: false, title: null, via: [
      { title: 'braces: stack-exhaustion DoS through deeply nested patterns', severity: 'high', url: 'https://github.com/advisories/GHSA-vfj7-8cjw-test' }
    ] },
    micromatch: { name: 'micromatch', severity: 'high', isDirect: false, range: '>=0.2.0', fixAvailable: false, title: null, via: ['braces'] },
    'fast-glob': { name: 'fast-glob', severity: 'high', isDirect: false, range: '*', fixAvailable: false, title: null, via: ['micromatch'] },
    'eslint-config-next': { name: 'eslint-config-next', severity: 'high', isDirect: true, range: '>=14.3.0-canary.0', fixAvailable: false, title: null, via: ['fast-glob'] },
    // mixed via: one ignored advisory + one real one -> must stay visible
    'pkg-mixed': { name: 'pkg-mixed', severity: 'high', isDirect: false, range: '*', fixAvailable: false, title: null, via: [
      { title: 'ignored advisory', severity: 'high', url: 'https://github.com/advisories/GHSA-vfj7-8cjw-test' },
      { title: 'real advisory stays', severity: 'high', url: 'https://github.com/advisories/GHSA-real-0000-test' }
    ] },
    // unrelated advisory not in ignoreVulns -> must stay visible
    qs: { name: 'qs', severity: 'high', isDirect: false, range: '2.2.5 - 6.15.3', fixAvailable: true, title: null, via: [
      { title: 'qs: Denial of Service via Attacker Controlled isBuffer', severity: 'high', url: 'https://github.com/advisories/GHSA-qs-0000-test' }
    ] }
  }
}, null, 2);

test('ignoreVulns suppresses the listed advisory and its transitive chain, mixed via stays', () => {
  const dir = path.join(tmp, 'npm-ignore-vulns');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0', dependencies: {} }));
  writeJson(path.join(dir, 'package-lock.json'), { name: 'demo', lockfileVersion: 3, packages: { '': { name: 'demo', version: '1.0.0' } } });
  fs.writeFileSync(path.join(dir, 'secflow.yml'), [
    'engines:',
    '  gitleaks: false',
    '  trivy: false',
    '  npmAudit: true',
    '  regex: false',
    'failOn: critical, high',
    'ignoreVulns: GHSA-vfj7-8cjw-test',
    '',
  ].join('\n'));
  const binDir = path.join(dir, 'bin');
  fs.mkdirSync(binDir, { recursive: true });
  shim(binDir, 'npm', `#!/bin/sh\necho '${FAKE_NPM_AUDIT_CHAIN.replace(/'/g, "'\\''")}'\nexit 1\n`);
  const env = { ...gitSafeEnv(), SECFLOW_NO_NETWORK: '1', PATH: `${binDir}:${process.env.PATH}` };
  const r = spawnSync('node', [BIN, 'scan', '--path', dir, '--skip', 'gitleaks,trivy', '--json'], { encoding: 'utf8', env });
  const out = JSON.parse(r.stdout);
  const npmFindings = out.findings.filter(f => f.engine === 'npm-audit');
  const matches = npmFindings.map(f => f.match).sort();
  // braces chain (braces, micromatch, fast-glob, eslint-config-next) suppressed;
  // pkg-mixed (partial ignore) and qs (unlisted) must survive
  assert.strictEqual(npmFindings.length, 2, `expected 2 npm-audit findings, got ${npmFindings.length}: ${JSON.stringify(matches)}`);
  assert.ok(matches.some(m => m.startsWith('pkg-mixed')), 'mixed-via entry must stay visible');
  assert.ok(matches.some(m => m.startsWith('qs@')), 'unlisted advisory must stay visible');
  assert.deepStrictEqual(out.blocked, ['high'], 'surviving highs must still block CI');
});

test('ignoreVulns unknown advisory suppresses nothing', () => {
  const dir = path.join(tmp, 'npm-ignore-unknown');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0', dependencies: {} }));
  writeJson(path.join(dir, 'package-lock.json'), { name: 'demo', lockfileVersion: 3, packages: { '': { name: 'demo', version: '1.0.0' } } });
  fs.writeFileSync(path.join(dir, 'secflow.yml'), 'engines:\n  gitleaks: false\n  trivy: false\n  npmAudit: true\n  regex: false\nignoreVulns: GHSA-nope-0000-none\n');
  const binDir = path.join(dir, 'bin');
  fs.mkdirSync(binDir, { recursive: true });
  shim(binDir, 'npm', `#!/bin/sh\necho '${FAKE_NPM_AUDIT_CHAIN.replace(/'/g, "'\\''")}'\nexit 1\n`);
  const env = { ...gitSafeEnv(), SECFLOW_NO_NETWORK: '1', PATH: `${binDir}:${process.env.PATH}` };
  const r = spawnSync('node', [BIN, 'scan', '--path', dir, '--skip', 'gitleaks,trivy', '--json'], { encoding: 'utf8', env });
  const out = JSON.parse(r.stdout);
  const npmFindings = out.findings.filter(f => f.engine === 'npm-audit');
  assert.strictEqual(npmFindings.length, 6, `expected all 6 findings without matching ignore, got ${npmFindings.length}`);
});

// ---------- verify: re-attack comparison ----------
test('verify: no prior report exits 2', () => {
  const p6 = path.join(tmp, 'verify-noreport');
  fs.mkdirSync(p6, { recursive: true });
  const r = run(['verify', '--path', p6]);
  assert.strictEqual(r.status, 2);
});

test('verify: detects new regressions and fixed findings', () => {
  const p7 = path.join(tmp, 'verify-regression');
  fs.mkdirSync(path.join(p7, 'src'), { recursive: true });
  fs.writeFileSync(path.join(p7, 'package.json'), JSON.stringify({ name: 'v', version: '1.0.0', dependencies: {} }));
  // First scan: has a secret (TEST-only format, matches sk_live_[A-Za-z0-9_]{24,})
  fs.writeFileSync(path.join(p7, 'src', 'config.js'), 'const key = "sk_live_TEST_0000000000000000000000000000";\n');
  let r = run(['scan', '--path', p7, '--skip', 'gitleaks,trivy,npm']);
  assert.strictEqual(r.status, 1);
  // Second scan: same secret + new one
  fs.writeFileSync(path.join(p7, 'src', 'config.js'), 'const key = "sk_live_TEST_0000000000000000000000000000";\n');
  fs.writeFileSync(path.join(p7, 'src', 'new.js'), 'const token = "ghp_TEST_000000000000000000000000000000000000";\n');
  r = run(['scan', '--path', p7, '--skip', 'gitleaks,trivy,npm']);
  assert.strictEqual(r.status, 1);
  // Verify: should detect 1 new regression
  r = run(['verify', '--path', p7, '--skip', 'gitleaks,trivy,npm']);
  assert.strictEqual(r.status, 1);
  const verifyReport = JSON.parse(fs.readFileSync(path.join(p7, '.secflow', 'verify.json'), 'utf8'));
  assert.strictEqual(verifyReport.summary.new_regressions, 1);
  assert.strictEqual(verifyReport.summary.still_present, 1);
  assert.ok(verifyReport.new_regressions, 'verify.json should have new_regressions array');
  assert.ok(fs.existsSync(path.join(p7, '.secflow', 'verify.md')), 'verify.md should be written');
});

test('verify: reports fixed findings', () => {
  const p8 = path.join(tmp, 'verify-fixed');
  fs.mkdirSync(path.join(p8, 'src'), { recursive: true });
  fs.writeFileSync(path.join(p8, 'package.json'), JSON.stringify({ name: 'v', version: '1.0.0', dependencies: {} }));
  // First scan: has secrets
  fs.writeFileSync(path.join(p8, 'src', 'a.js'), 'const key = "sk_live_TEST_0000000000000000000000000000";\n');
  fs.writeFileSync(path.join(p8, 'src', 'b.js'), 'const token = "ghp_TEST_000000000000000000000000000000000000";\n');
  let r = run(['scan', '--path', p8, '--skip', 'gitleaks,trivy,npm']);
  assert.strictEqual(r.status, 1);
  // Fix: remove secrets
  fs.writeFileSync(path.join(p8, 'src', 'a.js'), 'const key = process.env.KEY;\n');
  fs.writeFileSync(path.join(p8, 'src', 'b.js'), 'const token = process.env.TOKEN;\n');
  r = run(['scan', '--path', p8, '--skip', 'gitleaks,trivy,npm']);
  assert.strictEqual(r.status, 0);
  // Verify: should report fixed findings
  r = run(['verify', '--path', p8, '--skip', 'gitleaks,trivy,npm']);
  assert.strictEqual(r.status, 0);
  const verifyReport = JSON.parse(fs.readFileSync(path.join(p8, '.secflow', 'verify.json'), 'utf8'));
  assert.strictEqual(verifyReport.summary.new_regressions, 0);
  assert.strictEqual(verifyReport.summary.fixed, 2);
});

// ---------- baseline: snapshot accepted findings ----------
test('baseline: no prior report exits 2', () => {
  const p9 = path.join(tmp, 'baseline-noreport');
  fs.mkdirSync(p9, { recursive: true });
  const r = run(['baseline', '--path', p9]);
  assert.strictEqual(r.status, 2);
});

test('baseline: saves snapshot and scan --baseline subtracts it', () => {
  const p10 = path.join(tmp, 'baseline-subtract');
  fs.mkdirSync(path.join(p10, 'src'), { recursive: true });
  fs.writeFileSync(path.join(p10, 'package.json'), JSON.stringify({ name: 'b', version: '1.0.0', dependencies: {} }));
  fs.writeFileSync(path.join(p10, 'src', 'config.js'), 'const key = "sk_live_TEST_0000000000000000000000000000";\n');
  let r = run(['scan', '--path', p10, '--skip', 'gitleaks,trivy,npm']);
  assert.strictEqual(r.status, 1);
  // Save baseline
  r = run(['baseline', '--path', p10]);
  assert.strictEqual(r.status, 0);
  const baseline = JSON.parse(fs.readFileSync(path.join(p10, '.secflow', 'baseline.json'), 'utf8'));
  assert.strictEqual(baseline.total_accepted, 1);
  assert.ok(baseline.commit, 'baseline should have commit info');
  // Scan with --baseline: should show 0 new findings
  r = run(['scan', '--path', p10, '--skip', 'gitleaks,trivy,npm', '--baseline']);
  assert.strictEqual(r.status, 0);
  // Clear baseline
  r = run(['baseline', '--path', p10, '--clear']);
  assert.strictEqual(r.status, 0);
  assert.ok(!fs.existsSync(path.join(p10, '.secflow', 'baseline.json')), 'baseline file should be removed');
});

// ==========================================================================
// advisory engine — GitHub repository advisories + OSV (mock HTTP server)
// ==========================================================================

const secflow = require(BIN);

// The mock server is spawned as a child process (spawnSync blocks this process's
// event loop, so an in-process server could never answer the CLI). It writes
// its ephemeral port to a file the parent polls for.
const MOCK_SERVER_SRC = String.raw`
const fs = require('node:fs');
const http = require('node:http');
const cfg = JSON.parse(fs.readFileSync(process.env.MOCK_CONFIG, 'utf8'));
const logPath = process.env.MOCK_LOG;
function send(res, status, obj) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(obj));
}
const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    if (logPath) fs.appendFileSync(logPath, req.method + ' ' + req.url + ' auth=' + (req.headers.authorization ? 'yes' : 'no') + '\n');
    const url = new URL(req.url, 'http://127.0.0.1');
    const m = url.pathname.match(/^\/repos\/([^/]+)\/([^/]+)\/security-advisories$/);
    if (m) {
      const entry = (cfg.advisories || {})[m[1] + '/' + m[2]];
      if (entry && entry.status) {
        res.writeHead(entry.status, { 'content-type': 'application/json', ...(entry.headers || {}) });
        res.end(JSON.stringify({ message: 'mock error' }));
        return;
      }
      return send(res, 200, entry || []);
    }
    if (url.pathname === '/v1/querybatch' && req.method === 'POST') {
      let parsed = {};
      try { parsed = JSON.parse(body || '{}'); } catch (e) {}
      const queries = Array.isArray(parsed.queries) ? parsed.queries : [];
      const results = queries.map((q) => {
        const key = q.package.name + '@' + (q.version || '');
        return { vulns: (cfg.osv || {})[key] || [] };
      });
      return send(res, 200, { results });
    }
    const vm = url.pathname.match(/^\/v1\/vulns\/(.+)$/);
    if (vm) {
      const v = (cfg.vulns || {})[decodeURIComponent(vm[1])];
      return v ? send(res, 200, v) : send(res, 404, { message: 'not found' });
    }
    const lm = url.pathname.match(/^\/(.+)\/latest$/);
    if (lm) {
      const meta = (cfg.registry || {})[decodeURIComponent(lm[1])];
      return meta ? send(res, 200, meta) : send(res, 404, { message: 'not found' });
    }
    send(res, 404, { message: 'no route' });
  });
});
server.listen(0, '127.0.0.1', () => {
  fs.writeFileSync(process.env.MOCK_PORT_FILE, String(server.address().port));
});
`;

function startMock(config) {
  const dir = fs.mkdtempSync(path.join(tmp, 'mock-'));
  const cfgPath = path.join(dir, 'config.json');
  const logPath = path.join(dir, 'requests.log');
  const portFile = path.join(dir, 'port.txt');
  const scriptPath = path.join(dir, 'server.js');
  fs.writeFileSync(cfgPath, JSON.stringify(config));
  fs.writeFileSync(scriptPath, MOCK_SERVER_SRC);
  const child = spawn('node', [scriptPath], {
    env: { ...process.env, MOCK_CONFIG: cfgPath, MOCK_LOG: logPath, MOCK_PORT_FILE: portFile },
    stdio: 'ignore',
  });
  const sleeper = new Int32Array(new SharedArrayBuffer(4));
  const deadline = Date.now() + 8000;
  while (!fs.existsSync(portFile) && Date.now() < deadline) Atomics.wait(sleeper, 0, 0, 50);
  const port = fs.existsSync(portFile) ? Number(fs.readFileSync(portFile, 'utf8').trim()) : NaN;
  if (!port) {
    try { child.kill(); } catch {}
    throw new Error('mock advisory server did not start');
  }
  const base = `http://127.0.0.1:${port}`;
  return {
    base,
    // mock endpoints + explicit empty tokens/offline overrides
    env: {
      SECFLOW_NO_NETWORK: '',
      SECFLOW_GITHUB_API: base,
      SECFLOW_OSV_API: base,
      SECFLOW_NPM_REGISTRY: base,
      GITHUB_TOKEN: '',
      GH_TOKEN: '',
    },
    log: () => (fs.existsSync(logPath) ? fs.readFileSync(logPath, 'utf8') : ''),
    stop: () => { try { child.kill(); } catch {} },
  };
}

const ADVISORY_YML = [
  'engines:',
  '  gitleaks: false',
  '  trivy: false',
  '  npmAudit: false',
  '  advisory: true',
  '  regex: false',
  'failOn: critical, high',
  '',
].join('\n');

function advisoryProject(tag, packages) {
  const dir = path.join(tmp, `advisory-${tag}`);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'secflow.yml'), ADVISORY_YML);
  writeJson(path.join(dir, 'package.json'), { name: tag, version: '1.0.0' });
  const lock = { lockfileVersion: 3, packages: { '': { name: tag, version: '1.0.0' } } };
  let i = 0;
  for (const { name, versions } of packages) {
    for (const version of versions) {
      lock.packages[`node_modules/case${i++}/node_modules/${name}`] = { version };
    }
  }
  writeJson(path.join(dir, 'package-lock.json'), lock);
  return dir;
}

function ghsaFixture(id, summary, severity, vulnerabilities) {
  return {
    ghsa_id: id, severity, summary, html_url: `https://github.com/advisories/${id}`, withdrawn_at: null,
    identifiers: [{ type: 'GHSA', value: id }], vulnerabilities,
  };
}

function npmEntry(name, range, patched) {
  return { package: { ecosystem: 'npm', name }, vulnerable_version_range: range, patched_versions: patched };
}

// Scan one fixture project and return the sorted set of affected versions for
// `ghsaId` on `pkgName` from the advisory engine.
function affectedVersions(tag, pkgName, versions, config, ghsaId) {
  const mock = startMock(config);
  try {
    const dir = advisoryProject(tag, [{ name: pkgName, versions }]);
    const r = run(['scan', '--path', dir, '--json'], { env: mock.env });
    const findings = JSON.parse(r.stdout).findings.filter(f => f.engine === 'advisory' && f.rule.startsWith(`${ghsaId}:`));
    return findings.map(f => f.match.slice(`${pkgName}@`.length)).sort();
  } finally { mock.stop(); }
}

const MOCK_ADV_CONFIG = {
  advisories: {
    'acme/mono': [
      {
        ghsa_id: 'GHSA-aaaa-1111-aaaa', cve_id: 'CVE-2026-1111', severity: 'high',
        summary: 'lib-a: range boundary advisory',
        html_url: 'https://github.com/acme/mono/security/advisories/GHSA-aaaa-1111-aaaa',
        withdrawn_at: null, identifiers: [{ type: 'GHSA', value: 'GHSA-aaaa-1111-aaaa' }],
        vulnerabilities: [
          { package: { ecosystem: 'npm', name: 'lib-a' }, vulnerable_version_range: '>= 1.0.0, < 1.2.0', patched_versions: '1.2.0' },
        ],
      },
      {
        ghsa_id: 'GHSA-with-drawn-0001', severity: 'critical', summary: 'withdrawn advisory',
        withdrawn_at: '2026-01-01T00:00:00Z', html_url: '',
        vulnerabilities: [
          { package: { ecosystem: 'npm', name: 'lib-a' }, vulnerable_version_range: '>= 1.0.0', patched_versions: '' },
        ],
      },
      {
        ghsa_id: 'GHSA-other-pkg-0001', severity: 'critical', summary: 'different package', withdrawn_at: null,
        html_url: '',
        vulnerabilities: [
          { package: { ecosystem: 'npm', name: 'lib-z' }, vulnerable_version_range: '*', patched_versions: '' },
          { package: { ecosystem: 'pypi', name: 'lib-a' }, vulnerable_version_range: '*', patched_versions: '' },
        ],
      },
    ],
    'acme/scoped': [
      {
        ghsa_id: 'GHSA-cccc-2222-cccc', cve_id: 'CVE-2026-2222', severity: 'critical',
        summary: 'scoped critical advisory', withdrawn_at: null,
        html_url: 'https://github.com/acme/scoped/security/advisories/GHSA-cccc-2222-cccc',
        vulnerabilities: [
          // real repo advisories publish every fixed line in one comma-separated string
          { package: { ecosystem: 'npm', name: '@acme/scoped' }, vulnerable_version_range: '>= 2.0.0, < 2.5.0', patched_versions: '14.2.35, 15.0.7, 16.0.10' },
        ],
      },
    ],
    'acme/dev-lib': [
      {
        ghsa_id: 'GHSA-dddd-3333-dddd', severity: 'medium', summary: 'dev dep hyphen range', withdrawn_at: null,
        html_url: 'https://github.com/acme/dev-lib/security/advisories/GHSA-dddd-3333-dddd',
        vulnerabilities: [
          // legacy fixture: no patched_versions → first_patched_version fallback
          { package: { ecosystem: 'npm', name: 'dev-lib' }, vulnerable_version_range: '0.5.0 - 0.5.1', first_patched_version: '0.5.2' },
        ],
      },
    ],
  },
  registry: {
    '@acme/scoped': { repository: { type: 'git', url: 'git@github.com:acme/scoped.git' } },
    'dev-lib': { repository: 'github:acme/dev-lib' },
  },
  osv: {
    'nested-lib@0.9.0': [
      {
        id: 'GHSA-osv9-9999-zzzz', summary: 'nested-lib OSV advisory', aliases: ['CVE-2026-99999'],
        database_specific: { severity: 'HIGH' },
        affected: [{ package: { ecosystem: 'npm', name: 'nested-lib' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '0.9.2' }] }] }],
      },
    ],
    'lib-a@1.0.0': [
      {
        id: 'GHSA-aaaa-1111-aaaa', summary: 'lib-a: range boundary advisory', aliases: ['CVE-2026-1111'],
        database_specific: { severity: 'HIGH' },
        affected: [{ package: { ecosystem: 'npm', name: 'lib-a' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.2.0' }] }] }],
      },
    ],
    'dev-lib@0.5.1': [
      {
        id: 'CVE-2026-5555', summary: 'dev-lib cvss-only advisory',
        severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
        affected: [{ package: { ecosystem: 'npm', name: 'dev-lib' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '0.5.2' }] }] }],
      },
    ],
    'hydrate-lib@3.1.4': [
      { id: 'GHSA-hydr-aaaa-bbbb', modified: '2026-12-20T00:00:00Z' }, // id only → needs /v1/vulns/<id>
    ],
  },
  vulns: {
    'GHSA-hydr-aaaa-bbbb': {
      id: 'GHSA-hydr-aaaa-bbbb', summary: 'hydrated advisory', aliases: ['CVE-2026-7777'],
      database_specific: { severity: 'CRITICAL' },
      affected: [{ package: { ecosystem: 'npm', name: 'hydrate-lib' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '3.1.5' }] }] }],
    },
  },
};

function writeJson(p, obj) {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, JSON.stringify(obj, null, 2));
}

// Project fixture: direct deps (incl. a devDependency, a scoped dep resolved via
// the npm registry and a `file:` spec) + lockfile with nested transitive deps.
const advProj = path.join(tmp, 'advisory-basic');
fs.mkdirSync(advProj, { recursive: true });
fs.writeFileSync(path.join(advProj, 'secflow.yml'), ADVISORY_YML);
writeJson(path.join(advProj, 'package.json'), {
  name: 'adv-demo', version: '1.0.0',
  dependencies: { 'lib-a': '^1.0.0', 'lib-b': '^1.2.0', '@acme/scoped': '^2.0.0', 'linked-lib': 'file:../linked-lib' },
  devDependencies: { 'dev-lib': '^0.5.0' },
});
writeJson(path.join(advProj, 'package-lock.json'), {
  name: 'adv-demo', lockfileVersion: 3,
  packages: {
    '': { name: 'adv-demo', version: '1.0.0' },
    'node_modules/lib-a': { version: '1.0.0' },
    'node_modules/lib-b': { version: '1.2.0' },
    'node_modules/@acme/scoped': { version: '2.1.0' },
    'node_modules/dev-lib': { version: '0.5.1', dev: true },
    'node_modules/dev-lib/node_modules/nested-lib': { version: '0.9.0', dev: true },
    'node_modules/hydrate-lib': { version: '3.1.4' },
    'node_modules/linked-lib': { version: '1.0.0', link: true },
  },
});
writeJson(path.join(advProj, 'node_modules/lib-a/package.json'), { name: 'lib-a', version: '1.0.0', repository: { type: 'git', url: 'git+https://github.com/acme/mono.git' } });
writeJson(path.join(advProj, 'node_modules/lib-b/package.json'), { name: 'lib-b', version: '1.2.0', repository: 'https://github.com/acme/mono' });

// ---------- advisory engine: unit-level (exported helpers) ----------

test('semver: comparator boundaries (16.4.6 vs >= 16.0.0, < 16.5.2)', () => {
  assert.strictEqual(secflow.satisfiesRange('16.4.6', '>= 16.0.0, < 16.5.2'), true);
  assert.strictEqual(secflow.satisfiesRange('16.5.2', '>= 16.0.0, < 16.5.2'), false);
  assert.strictEqual(secflow.satisfiesRange('16.0.0', '>= 16.0.0, < 16.5.2'), true);
  assert.strictEqual(secflow.satisfiesRange('15.5.99', '>= 16.0.0, < 16.5.2'), false);
  assert.strictEqual(secflow.satisfiesRange('16.5.2', '< 16.5.2'), false);
  assert.strictEqual(secflow.satisfiesRange('16.5.1', '< 16.5.2'), true);
  assert.strictEqual(secflow.satisfiesRange('1.0.0', '>= 1.0.0, < 1.2.0'), true);
  assert.strictEqual(secflow.satisfiesRange('1.2.0', '>= 1.0.0, < 1.2.0'), false);
  assert.strictEqual(secflow.satisfiesRange('1.1.9', '>= 1.0.0, < 1.2.0'), true);
  // the range GitHub actually publishes for the 8 next.js advisories
  assert.strictEqual(secflow.satisfiesRange('16.4.6', '>= 16.0.0, <= 16.5.1'), true);
  assert.strictEqual(secflow.satisfiesRange('16.5.1', '>= 16.0.0, <= 16.5.1'), true);
  assert.strictEqual(secflow.satisfiesRange('16.5.2', '>= 16.0.0, <= 16.5.1'), false);
  // whitespace AND (no comma), space-separated operators, `and`, `=>` typo, `v` prefix
  assert.strictEqual(secflow.satisfiesRange('16.4.0', '>= 16.0.0 < 16.5.2'), true);
  assert.strictEqual(secflow.satisfiesRange('16.6.0', '>= 16.0.0 < 16.5.2'), false);
  assert.strictEqual(secflow.satisfiesRange('16.4.0', '> 16.0.0 <= 16.4.0'), true);
  assert.strictEqual(secflow.satisfiesRange('16.0.0', '> 16.0.0 <= 16.4.0'), false);
  assert.strictEqual(secflow.satisfiesRange('15.1.0', '>15.0.4 and <15.2.0'), true);
  assert.strictEqual(secflow.satisfiesRange('11.1.4', '=> 11.1.4 < 12.3.5'), true);
  assert.strictEqual(secflow.satisfiesRange('12.2.0', '>= v12.2.0 < 15.5.16'), true);
});

test('semver: OR, tilde, caret, x-ranges and hyphen ranges', () => {
  const or = '>= 16.0.0, <= 16.5.1 || >= 15.5.0, <= 15.5.29';
  assert.strictEqual(secflow.satisfiesRange('16.4.6', or), true);
  assert.strictEqual(secflow.satisfiesRange('15.5.29', or), true);
  assert.strictEqual(secflow.satisfiesRange('14.0.0', or), false);
  assert.strictEqual(secflow.satisfiesRange('1.2.3', '~1.2.0'), true);
  assert.strictEqual(secflow.satisfiesRange('1.2.9', '~1.2.0'), true);
  assert.strictEqual(secflow.satisfiesRange('1.3.0', '~1.2.0'), false);
  assert.strictEqual(secflow.satisfiesRange('1.9.0', '^1.2.3'), true);
  assert.strictEqual(secflow.satisfiesRange('2.0.0', '^1.2.3'), false);
  assert.strictEqual(secflow.satisfiesRange('0.2.9', '^0.2.3'), true);
  assert.strictEqual(secflow.satisfiesRange('0.3.0', '^0.2.3'), false);
  assert.strictEqual(secflow.satisfiesRange('0.0.3', '^0.0.3'), true);
  assert.strictEqual(secflow.satisfiesRange('0.0.4', '^0.0.3'), false);
  assert.strictEqual(secflow.satisfiesRange('16.5.9', '16.x'), true);
  assert.strictEqual(secflow.satisfiesRange('17.0.0', '16.x'), false);
  assert.strictEqual(secflow.satisfiesRange('16.5.3', '16.5.x'), true);
  assert.strictEqual(secflow.satisfiesRange('16.6.0', '16.5.x'), false);
  assert.strictEqual(secflow.satisfiesRange('16.5.0', '16.5'), true);
  assert.strictEqual(secflow.satisfiesRange('16.4.0', '16.5'), false);
  assert.strictEqual(secflow.satisfiesRange('9.9.9', '*'), true);
  assert.strictEqual(secflow.satisfiesRange('0.5.1', '0.5.0 - 0.5.1'), true);
  assert.strictEqual(secflow.satisfiesRange('0.5.0', '0.5.0 - 0.5.1'), true);
  assert.strictEqual(secflow.satisfiesRange('0.5.2', '0.5.0 - 0.5.1'), false);
  assert.strictEqual(secflow.satisfiesRange('0.4.9', '0.5.0 - 0.5.1'), false);
  assert.strictEqual(secflow.satisfiesRange('2.3.4', '1.2.3 - 2.3'), true);
  assert.strictEqual(secflow.satisfiesRange('2.4.0', '1.2.3 - 2.3'), false);
  assert.strictEqual(secflow.satisfiesRange('16.0.0', '15.0.0 - 15.4.4'), false);
  assert.strictEqual(secflow.satisfiesRange('15.4.4', '15.0.0 - 15.4.4'), true);
});

test('semver: prerelease ordering and unparseable input', () => {
  assert.strictEqual(secflow.satisfiesRange('15.0.0-canary.0', '15.0.0-canary.0'), true);
  assert.strictEqual(secflow.satisfiesRange('15.0.0', '15.0.0-canary.0'), false);
  assert.strictEqual(secflow.satisfiesRange('15.0.0-canary.1', '>= 14.3.0-canary.77'), true);
  assert.strictEqual(secflow.satisfiesRange('1.0.0-beta.2', '>= 1.0.0-beta.1'), true);
  assert.strictEqual(secflow.satisfiesRange('1.0.0-beta.1', '>= 1.0.0-beta.2'), false);
  assert.strictEqual(secflow.satisfiesRange('1.0.0-beta.1', '< 1.0.0'), true);
  assert.strictEqual(secflow.satisfiesRange('1.0.0', '< 1.0.0-0'), false);
  assert.strictEqual(secflow.compareVersions(secflow.parseVersion('1.0.0-alpha.10'), secflow.parseVersion('1.0.0-alpha.2')), 1);
  assert.strictEqual(secflow.satisfiesRange('not-a-version', '>= 1.0.0'), false);
  assert.strictEqual(secflow.satisfiesRange('1.0.0', '>= 16.3.?'), false); // x/`?` wildcard never throws
  assert.strictEqual(typeof secflow.satisfiesRange('16.3.2', '< 16.3.?'), 'boolean');
});

test('repo slug normalization for every npm repository form', () => {
  const slug = secflow.normalizeRepoSlug;
  assert.strictEqual(slug('git+https://github.com/acme/lib-a.git'), 'acme/lib-a');
  assert.strictEqual(slug('https://github.com/acme/lib-b'), 'acme/lib-b');
  assert.strictEqual(slug('git://github.com/acme/lib-c.git'), 'acme/lib-c');
  assert.strictEqual(slug('git@github.com:acme/lib-d.git'), 'acme/lib-d');
  assert.strictEqual(slug('github:acme/lib-e'), 'acme/lib-e');
  assert.strictEqual(slug('acme/lib-f'), 'acme/lib-f');
  assert.strictEqual(slug({ type: 'git', url: 'git+https://github.com/acme/lib-g.git' }), 'acme/lib-g');
  assert.strictEqual(slug('https://github.com/vercel/next.js/tree/main'), 'vercel/next.js');
  assert.strictEqual(slug('ssh://git@github.com/acme/lib-h.git'), 'acme/lib-h');
  assert.strictEqual(slug('https://gitlab.com/acme/lib-i'), null);
  assert.strictEqual(slug(''), null);
  assert.strictEqual(slug(undefined), null);
});

test('advisoryTargets: direct first, transitive non-dev only, deduped', () => {
  const dir = path.join(tmp, 'targets-unit');
  fs.mkdirSync(path.join(dir, 'node_modules', 'dep-a'), { recursive: true });
  writeJson(path.join(dir, 'node_modules', 'dep-a', 'package.json'), { name: 'dep-a', version: '1.0.0' });
  const targets = secflow.advisoryTargets(dir, {
    dependencies: { 'dep-a': '^1.0.0', 'file-dep': 'file:../x' },
    devDependencies: { 'dev-only': '^3.0.0' },
  }, {
    '': { name: 'root', version: '1.0.0' },
    'node_modules/dep-a': { version: '1.0.0' },
    'node_modules/dep-a/node_modules/trans-b': { version: '2.0.0' },
    'node_modules/dep-a/node_modules/dep-a': { version: '1.0.0' },
    'node_modules/dev-only': { version: '3.0.0', dev: true },
    'node_modules/dev-trans': { version: '5.0.0', dev: true },
    'node_modules/linked': { version: '4.0.0', link: true },
  });
  assert.deepStrictEqual(targets, [
    { name: 'dep-a', version: '1.0.0', direct: true },
    { name: 'dev-only', version: '3.0.0', direct: true },
    { name: 'trans-b', version: '2.0.0', direct: false },
  ]);
});

test('isPatchedVersion: open-ended GHSA ranges honour patched_versions', () => {
  const p = secflow.isPatchedVersion;
  assert.strictEqual(p('16.4.6', '16.5.2'), false, '16.4.6 is still vulnerable before 16.5.2');
  assert.strictEqual(p('16.5.2', '16.5.2'), true);
  assert.strictEqual(p('16.5.3', '16.5.2'), true);
  assert.strictEqual(p('16.4.6', '16.3.?'), true, 'wildcard patch clears later 16.x releases');
  assert.strictEqual(p('16.5.3', '15.5.14, 16.1.7'), true, 'multi-line fix list clears 16.5.3');
  assert.strictEqual(p('15.6.0', '15.5.14, 16.1.7'), true, 'same release line patched at 15.5.14');
  assert.strictEqual(p('15.5.13', '15.5.14, 16.1.7'), false, 'just before the 15.x fix');
  assert.strictEqual(p('14.0.6', '14.0.9'), false);
  assert.strictEqual(p('14.0.9', '14.0.9'), true);
  assert.strictEqual(p('14.0.6', '>= 14.0.2'), true, 'comparator patched_versions');
  assert.strictEqual(p('16.5.3', '≤15.0.4 and ≥15.2.0'), true, 'unicode/and patched grammar');
  assert.strictEqual(p('16.5.3', 'none'), false);
  assert.strictEqual(p('16.5.3', ''), false);
  assert.strictEqual(p('16.5.3', undefined), false);
});

test('advisory: open-ended repo range with a later patched_versions is not a finding', () => {
  // Mirrors vercel/next.js: GHSA-39w2 range `>= 16.0.0` patched `16.3.?` must
  // NOT fire for next@16.4.6 / 16.5.3; GHSA-7v27 range `>= 16.0.0, <= 16.5.1`
  // patched `16.5.2` must fire for 16.4.6 only.
  const mock = startMock({
    advisories: {
      'vercel/next.js': [
        {
          ghsa_id: 'GHSA-fixd-0000-0001', severity: 'medium', summary: 'patched in 16.3.x',
          withdrawn_at: null, html_url: '',
          identifiers: [{ type: 'GHSA', value: 'GHSA-fixd-0000-0001' }],
          vulnerabilities: [
            { package: { ecosystem: 'npm', name: 'next' }, vulnerable_version_range: '>= 16.0.0', patched_versions: '16.3.?' },
            { package: { ecosystem: 'npm', name: 'next' }, vulnerable_version_range: '>= 15.0.0', patched_versions: '15.5.?' },
          ],
        },
        {
          ghsa_id: 'GHSA-open-0000-0002', severity: 'high', summary: 'open range, fixed in 16.5.2',
          withdrawn_at: null, html_url: '',
          identifiers: [{ type: 'GHSA', value: 'GHSA-open-0000-0002' }],
          vulnerabilities: [
            { package: { ecosystem: 'npm', name: 'next' }, vulnerable_version_range: '>= 16.0.0, <= 16.5.1', patched_versions: '16.5.2' },
            { package: { ecosystem: 'npm', name: 'next' }, vulnerable_version_range: '>= 15.5.0, <= 15.5.29', patched_versions: '15.5.31' },
          ],
        },
      ],
    },
    registry: {},
    osv: {},
  });
  try {
    const mk = (name, version) => {
      const p = path.join(tmp, name);
      fs.mkdirSync(path.join(p, 'node_modules', 'next'), { recursive: true });
      fs.writeFileSync(path.join(p, 'secflow.yml'), ADVISORY_YML);
      writeJson(path.join(p, 'package.json'), { name, version: '1.0.0', dependencies: { next: `^${version}` } });
      writeJson(path.join(p, 'package-lock.json'), { lockfileVersion: 3, packages: { '': { name, version: '1.0.0' }, 'node_modules/next': { version } } });
      writeJson(path.join(p, 'node_modules', 'next', 'package.json'), { name: 'next', version, repository: { type: 'git', url: 'git+https://github.com/vercel/next.js.git' } });
      return p;
    };

    const oldP = mk('fp-next-1646', '16.4.6');
    const rOld = run(['scan', '--path', oldP, '--json'], { env: mock.env });
    assert.strictEqual(rOld.status, 1, `16.4.6 must still block on the fresh high advisory, got ${rOld.status}: ${rOld.stderr.slice(0, 300)}`);
    const oldAdv = JSON.parse(rOld.stdout).findings.filter(f => f.engine === 'advisory');
    assert.deepStrictEqual(oldAdv.map(f => f.rule.split(':')[0]), ['GHSA-open-0000-0002'], `only the 16.4.6-vulnerable advisory may fire: ${JSON.stringify(oldAdv)}`);
    assert.strictEqual(oldAdv[0].match, 'next@16.4.6');
    assert.ok(oldAdv[0].message.includes('fixed in 16.5.2'), oldAdv[0].message);

    const curP = mk('fp-next-1653', '16.5.3');
    const rCur = run(['scan', '--path', curP, '--json'], { env: mock.env });
    assert.strictEqual(rCur.status, 0, `16.5.3 is past both fixes and must exit 0, got ${rCur.status}: ${rCur.stderr.slice(0, 300)}`);
    assert.strictEqual(JSON.parse(rCur.stdout).findings.filter(f => f.engine === 'advisory').length, 0, 'no advisory findings for next@16.5.3');
  } finally { mock.stop(); }
});

test('normalizeRepoRange: open-ended multi-lower-bound chains → lowest bound; bounded untouched', () => {
  const n = secflow.normalizeRepoRange;
  assert.strictEqual(n('>= 13.3, >= 14, >=15, >=16'), '>= 13.3');
  assert.strictEqual(n('>=14.3.0-canary.77, >=15, >=16'), '>= 14.3.0-canary.77');
  assert.strictEqual(n('>= 14, >= 13.3'), '>= 13.3');
  assert.strictEqual(n('>= 16.0.0'), '>= 16.0.0');
  assert.strictEqual(n('>= 16.0.0, < 16.5.2'), '>= 16.0.0, < 16.5.2');
  assert.strictEqual(n('>= 16.0.0, <= 16.5.1'), '>= 16.0.0, <= 16.5.1');
  assert.strictEqual(n('>=10.4.0, <=15.0.4'), '>=10.4.0, <=15.0.4');
  assert.strictEqual(n('> 1.0.0, >= 2.0.0'), '> 1.0.0');
  assert.strictEqual(n('> 1.0.0, >= 1.0.0'), '>= 1.0.0');
  assert.strictEqual(n('*'), '*');
  assert.strictEqual(n('^1.2.3'), '^1.2.3');
  assert.strictEqual(n(''), '');
});

test('isPatchedVersion: 5j59-shaped per-minor floor matrix (canary lines)', () => {
  const p = secflow.isPatchedVersion;
  const patched = '14.2.35, 15.0.7, 15.1.11, 15.2.8, 15.3.8, 15.4.10, 15.5.9, 15.6.0-canary.60, 16.0.10, 16.1.0-canary.19';
  // affected (false) vs patched (true) per the review card matrix
  assert.strictEqual(p('16.1.0-canary.17', patched), false, '16.1.0-canary.17 < 16.1.0-canary.19 → affected');
  assert.strictEqual(p('16.1.0-canary.18', patched), false, '16.1.0-canary.18 < 16.1.0-canary.19 → affected');
  assert.strictEqual(p('16.1.0-canary.19', patched), true);
  assert.strictEqual(p('16.0.9', patched), false);
  assert.strictEqual(p('16.0.10', patched), true);
  assert.strictEqual(p('16.5.3', patched), true);
  assert.strictEqual(p('14.1.0', patched), false, '14.1.0 below the 14.2.35 fix → affected');
  assert.strictEqual(p('14.2.34', patched), false);
  assert.strictEqual(p('14.2.35', patched), true);
  assert.strictEqual(p('15.6.0-canary.1', patched), false);
  assert.strictEqual(p('15.6.0-canary.59', patched), false);
  assert.strictEqual(p('15.6.0-canary.60', patched), true);
  assert.strictEqual(p('15.6.0', patched), true, 'release > canary.60 → patched');
  assert.strictEqual(p('15.5.10', patched), true);
});

test('isPatchedVersion: major-newer fixes clear, higher-major-only fixes do not', () => {
  const p = secflow.isPatchedVersion;
  assert.strictEqual(p('17.0.0', '16.5.2'), true, 'newer major than every listed fix is patched');
  assert.strictEqual(p('14.0.9', '15.0.5'), false, 'fix only on a newer major → older line not cleared');
  assert.strictEqual(p('13.5.8', '13.5.7, 14.2.10'), true, 'same-major floor 13.5.7 at/behind installed clears');
  assert.strictEqual(p('13.5.6', '13.5.7, 14.2.10'), false, 'same-major floor ahead of installed → affected');
});

test('isPatchedVersion: 9qr9-shaped per-minor floor matrix (v-prefixed fixes)', () => {
  const p = secflow.isPatchedVersion;
  const patched = 'v16.0.7, v15.5.7, v15.4.8, v15.3.6, v15.2.6, v15.1.9, v15.0.5, 15.6.0-canary.58, 16.1.0-canary.12';
  assert.strictEqual(p('16.0.6', patched), false);
  assert.strictEqual(p('16.0.7', patched), true);
  assert.strictEqual(p('15.5.6', patched), false);
  assert.strictEqual(p('15.5.7', patched), true);
  assert.strictEqual(p('16.1.0-canary.11', patched), false);
  assert.strictEqual(p('16.1.0-canary.12', patched), true);
  assert.strictEqual(p('16.5.3', patched), true);
  assert.strictEqual(p('15.6.0-canary.57', patched), false, 'below 15.6.0-canary.58 → affected');
  assert.strictEqual(p('15.6.0-canary.58', patched), true);
  assert.strictEqual(p('15.6.0-canary.59', patched), true, 'above 15.6.0-canary.58 → patched');
  assert.strictEqual(p('15.6.0', patched), true);
});

test('advisory: 5j59-shaped multi-lower-bound range + canary floors (end-to-end matrix)', () => {
  const PATCHED = '14.2.35, 15.0.7, 15.1.11, 15.2.8, 15.3.8, 15.4.10, 15.5.9, 15.6.0-canary.60, 16.0.10, 16.1.0-canary.19';
  const config = {
    advisories: {
      'vercel/next.js': [
        ghsaFixture('GHSA-5j59-xgg2-r9c4', 'next: 5j59-shaped advisory', 'high', [
          npmEntry('next', '>= 13.3, >= 14, >=15, >=16', PATCHED),
        ]),
      ],
    },
    registry: { next: { repository: 'https://github.com/vercel/next.js' } },
    osv: {},
  };
  const versions = [
    '13.2.9', '14.1.0', '14.2.34', '14.2.35', '15.0.7', '15.5.10',
    '15.6.0-canary.1', '15.6.0-canary.59', '15.6.0-canary.60', '15.6.0',
    '16.0.9', '16.0.10', '16.1.0-canary.17', '16.1.0-canary.18', '16.1.0-canary.19', '16.5.3',
  ];
  const got = affectedVersions('5j59-shape', 'next', versions, config, 'GHSA-5j59-xgg2-r9c4');
  assert.deepStrictEqual(got, [
    '14.1.0', '14.2.34', '15.6.0-canary.1', '15.6.0-canary.59',
    '16.0.9', '16.1.0-canary.17', '16.1.0-canary.18',
  ]);
});

test('advisory: 9qr9-shaped multi-lower-bound range + per-line patched (end-to-end matrix)', () => {
  const config = {
    advisories: {
      'vercel/next.js': [
        ghsaFixture('GHSA-9qr9-h5gf-34mp', 'next: 9qr9-shaped advisory', 'high', [
          npmEntry('next', '>=14.3.0-canary.77, >=15, >=16',
            'v16.0.7, v15.5.7, v15.4.8, v15.3.6, v15.2.6, v15.1.9, v15.0.5, 15.6.0-canary.58, 16.1.0-canary.12'),
        ]),
      ],
    },
    registry: { next: { repository: 'https://github.com/vercel/next.js' } },
    osv: {},
  };
  const versions = [
    '14.3.0-canary.76', '15.5.6', '15.6.0-canary.57', '15.6.0-canary.58',
    '16.0.6', '16.0.7', '16.1.0-canary.11', '16.1.0-canary.12', '16.5.3',
  ];
  const got = affectedVersions('9qr9-shape', 'next', versions, config, 'GHSA-9qr9-h5gf-34mp');
  assert.deepStrictEqual(got, ['15.5.6', '15.6.0-canary.57', '16.0.6', '16.1.0-canary.11']);
});

test('advisory: gp8f two-entry advisory clears patched 13.5.7/13.5.8 via consolidated patched_versions', () => {
  const config = {
    advisories: {
      'vercel/next.js': [
        ghsaFixture('GHSA-gp8f-8m3g-qvj9', 'next: gp8f two-entry advisory', 'high', [
          npmEntry('next', '>=13.5.1', '13.5.7'),
          npmEntry('next', '<14.2.10', '14.2.10'),
        ]),
      ],
    },
    registry: { next: { repository: 'https://github.com/vercel/next.js' } },
    osv: {},
  };
  const versions = ['13.5.6', '13.5.7', '13.5.8', '14.1.0', '14.2.9', '14.2.10', '15.0.0', '16.5.3'];
  const got = affectedVersions('gp8f-shape', 'next', versions, config, 'GHSA-gp8f-8m3g-qvj9');
  assert.deepStrictEqual(got, ['13.5.6', '14.1.0', '14.2.9']);
});

test('advisory: bounded next range still trusts satisfiesRange (16.4.6 matches >= 16.0.0, < 16.5.2; 16.5.2 not)', () => {
  const config = {
    advisories: {
      'vercel/next.js': [
        ghsaFixture('GHSA-bnd1-0000-0001', 'next: bounded range advisory', 'high', [
          npmEntry('next', '>= 16.0.0, < 16.5.2', '16.5.2'),
        ]),
      ],
    },
    registry: { next: { repository: 'https://github.com/vercel/next.js' } },
    osv: {},
  };
  const got = affectedVersions('bounded-next', 'next', ['16.4.6', '16.5.2'], config, 'GHSA-bnd1-0000-0001');
  assert.deepStrictEqual(got, ['16.4.6']);
});

test('advisory: bounded glob range still trusts satisfiesRange (14.0.9 matches >=10.4.0, <=15.0.4; 15.0.5 not)', () => {
  const config = {
    advisories: {
      'isaacs/node-glob': [
        ghsaFixture('GHSA-glob-0000-0002', 'glob: bounded range advisory', 'high', [
          npmEntry('glob', '>=10.4.0, <=15.0.4', '15.0.5'),
        ]),
      ],
    },
    registry: { glob: { repository: 'https://github.com/isaacs/node-glob' } },
    osv: {},
  };
  const got = affectedVersions('bounded-glob', 'glob', ['14.0.9', '15.0.5'], config, 'GHSA-glob-0000-0002');
  assert.deepStrictEqual(got, ['14.0.9']);
});

test('advisory: sibling entry patched_versions clears a match even when the matched entry lists none', () => {
  const config = {
    advisories: {
      'acme/two-entry': [
        ghsaFixture('GHSA-sibl-0000-0001', 'two-entry consolidated fix', 'high', [
          npmEntry('lib-x', '>=1.0.0', ''),
          npmEntry('lib-x', '<1.2.0', '1.2.0'),
        ]),
      ],
    },
    registry: { 'lib-x': { repository: 'https://github.com/acme/two-entry' } },
    osv: {},
  };
  const got = affectedVersions('sibling-patched', 'lib-x', ['1.1.9', '1.2.0'], config, 'GHSA-sibl-0000-0001');
  assert.deepStrictEqual(got, ['1.1.9']);
});

test('severity mapping: critical/high pass through, rest → warning', () => {
  const m = secflow.mapAdvisorySeverity;
  assert.strictEqual(m('critical'), 'critical');
  assert.strictEqual(m('HIGH'), 'high');
  assert.strictEqual(m('medium'), 'warning');
  assert.strictEqual(m('moderate'), 'warning');
  assert.strictEqual(m('low'), 'warning');
  assert.strictEqual(m(undefined), 'warning');
  assert.strictEqual(secflow.cvssV3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
  assert.strictEqual(secflow.cvssV3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H'), 6.5);
  assert.strictEqual(secflow.osvSeverity({ database_specific: { severity: 'CRITICAL' } }).severity, 'critical');
  assert.strictEqual(secflow.osvSeverity({ database_specific: { severity: 'MODERATE' } }).severity, 'warning');
  assert.strictEqual(secflow.osvSeverity({ severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] }).severity, 'critical');
  assert.strictEqual(secflow.osvSeverity({ severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H' }] }).severity, 'warning');
  assert.strictEqual(secflow.osvSeverity({ severity: [{ type: 'CVSS_V3', score: '9.1' }] }).severity, 'critical');
  assert.strictEqual(secflow.osvSeverity({}).severity, 'warning');
});

// ---------- advisory engine: end-to-end against the mock server ----------

test('advisory: reports GitHub repo + OSV + hydrated advisories, dedupes, caches repos', () => {
  const mock = startMock(MOCK_ADV_CONFIG);
  try {
    const r = run(['scan', '--path', advProj, '--json'], { env: mock.env });
    const out = JSON.parse(r.stdout);
    const adv = out.findings.filter(f => f.engine === 'advisory');
    const rules = adv.map(f => f.rule).sort();

    // expected: 1 lib-a GH repo advisory, 1 scoped GH advisory (registry fallback +
    // git@ slug), 1 dev-lib GH advisory (registry fallback + github: slug),
    // 1 nested-lib OSV advisory, 1 dev-lib CVSS-only OSV advisory, 1 hydrated OSV advisory
    assert.strictEqual(adv.length, 6, `expected 6 advisory findings, got ${adv.length}: ${JSON.stringify(rules)}`);

    const a = adv.find(f => f.rule.startsWith('GHSA-aaaa-1111-aaaa:'));
    assert.ok(a, 'lib-a GH advisory missing');
    assert.strictEqual(a.severity, 'high');
    assert.strictEqual(a.file, 'package.json');
    assert.strictEqual(a.line, 0);
    assert.strictEqual(a.match, 'lib-a@1.0.0');
    assert.ok(a.message.includes('fixed in 1.2.0'), `message should carry fixed version: ${a.message}`);
    assert.ok(a.message.includes('https://github.com/acme/mono/security/advisories/GHSA-aaaa-1111-aaaa'), 'message should carry advisory html_url');
    // repo-source + OSV-source of the same GHSA collapsed to one finding
    assert.strictEqual(adv.filter(f => f.rule.startsWith('GHSA-aaaa-1111-aaaa:')).length, 1, 'GHSA-aaaa duplicated across sources');

    const scoped = adv.find(f => f.rule.startsWith('GHSA-cccc-2222-cccc:'));
    assert.ok(scoped, 'scoped package advisory missing (registry fallback + git@ slug)');
    assert.strictEqual(scoped.severity, 'critical');
    assert.strictEqual(scoped.match, '@acme/scoped@2.1.0');
    assert.ok(scoped.message.includes('fixed in 14.2.35, 15.0.7, 16.0.10'), `multi-version patched_versions must be printed verbatim: ${scoped.message}`);

    const dev = adv.find(f => f.rule.startsWith('GHSA-dddd-3333-dddd:'));
    assert.ok(dev, 'devDependency advisory missing (hyphen range)');
    assert.strictEqual(dev.severity, 'warning');
    assert.strictEqual(dev.match, 'dev-lib@0.5.1');
    // no patched_versions on this fixture → legacy first_patched_version fallback
    assert.ok(dev.message.includes('fixed in 0.5.2'), `first_patched_version fallback must still print: ${dev.message}`);

    const osvNested = adv.find(f => f.rule.startsWith('GHSA-osv9-9999-zzzz:'));
    assert.ok(osvNested, 'OSV transitive advisory missing');
    assert.strictEqual(osvNested.severity, 'high');
    assert.strictEqual(osvNested.match, 'nested-lib@0.9.0');
    assert.ok(osvNested.message.includes('fixed in 0.9.2'), `OSV fixed version missing: ${osvNested.message}`);

    const cvssOnly = adv.find(f => f.rule.startsWith('CVE-2026-5555:'));
    assert.ok(cvssOnly, 'CVSS-only OSV advisory missing');
    assert.strictEqual(cvssOnly.severity, 'critical', 'CVSS 9.8 must map to critical');
    assert.strictEqual(cvssOnly.match, 'dev-lib@0.5.1');

    const hydrated = adv.find(f => f.rule.startsWith('GHSA-hydr-aaaa-bbbb:'));
    assert.ok(hydrated, 'id-only OSV hit should be hydrated via /v1/vulns/<id>');
    assert.strictEqual(hydrated.severity, 'critical');
    assert.ok(hydrated.rule.includes('hydrated advisory'));
    assert.ok(hydrated.message.includes('fixed in 3.1.5'));

    // boundary: lib-b@1.2.0 is NOT in >= 1.0.0, < 1.2.0
    assert.strictEqual(adv.some(f => f.match === 'lib-b@1.2.0'), false, 'lib-b@1.2.0 must not match >= 1.0.0, < 1.2.0');
    // withdrawn advisory, other-package / non-npm vulnerabilities ignored
    assert.strictEqual(adv.some(f => f.rule.startsWith('GHSA-with-drawn-0001')), false, 'withdrawn advisory must be skipped');
    assert.strictEqual(adv.some(f => f.rule.startsWith('GHSA-other-pkg-0001')), false, 'other package advisory must be skipped');
    // `file:` spec and `link` lock entries are ignored, never fetched
    assert.ok(!mock.log().includes('linked-lib'), 'linked-lib (file: spec) must not be looked up');

    // per-repo cache: lib-a and lib-b share acme/mono → one request
    const reqs = mock.log().split('\n').filter(Boolean);
    assert.strictEqual(reqs.filter(x => x.startsWith('GET /repos/acme/mono/security-advisories')).length, 1, `acme/mono fetched more than once:\n${mock.log()}`);
    assert.strictEqual(reqs.filter(x => x.includes('/security-advisories')).length, 3, `expected 3 repo advisory fetches:\n${mock.log()}`);
    assert.ok(reqs.some(x => x.startsWith('GET /@acme/scoped/latest')), 'registry fallback for @acme/scoped missing');
    assert.ok(reqs.some(x => x.startsWith('GET /dev-lib/latest')), 'registry fallback for dev-lib missing');
    assert.ok(reqs.every(x => x.endsWith('auth=no')), `no token set, yet Authorization was sent:\n${mock.log()}`);
    assert.ok(reqs.some(x => x.startsWith('POST /v1/querybatch')), 'OSV batch not called');
    assert.ok(reqs.some(x => x.startsWith('GET /v1/vulns/GHSA-hydr-aaaa-bbbb')), 'OSV detail lookup missing');

    // high + critical block CI
    assert.strictEqual(r.status, 1);
    assert.deepStrictEqual(out.blocked, ['critical', 'high']);

    // regression: the live repo-advisory API returns `patched_versions` (string),
    // never `first_patched_version`. Fixture mirrors vercel/next.js (GHSA-7v27).
    const regProj = path.join(tmp, 'advisory-next-regression');
    fs.mkdirSync(regProj, { recursive: true });
    fs.writeFileSync(path.join(regProj, 'secflow.yml'), ADVISORY_YML);
    writeJson(path.join(regProj, 'package.json'), { name: 'next-reg', version: '1.0.0', dependencies: { next: '^16.4.6' } });
    writeJson(path.join(regProj, 'package-lock.json'), { lockfileVersion: 3, packages: { '': { name: 'next-reg', version: '1.0.0' }, 'node_modules/next': { version: '16.4.6' } } });
    writeJson(path.join(regProj, 'node_modules/next/package.json'), { name: 'next', version: '16.4.6', repository: { type: 'git', url: 'git+https://github.com/vercel/next.js.git' } });
    const regMock = startMock({
      advisories: {
        'vercel/next.js': [
          {
            ghsa_id: 'GHSA-7v27-pfr2-q832', cve_id: 'CVE-2026-154799', severity: 'high',
            summary: 'Denial of service in self-hosted Next.js image optimization',
            html_url: 'https://github.com/vercel/next.js/security/advisories/GHSA-7v27-pfr2-q832',
            withdrawn_at: null,
            identifiers: [{ type: 'GHSA', value: 'GHSA-7v27-pfr2-q832' }, { type: 'CVE', value: 'CVE-2026-154799' }],
            vulnerabilities: [
              // one advisory carries one entry per release line, each with its own range
              { package: { ecosystem: 'npm', name: 'next' }, vulnerable_version_range: '>= 16.0.0, <= 16.5.1', patched_versions: '16.5.2' },
              { package: { ecosystem: 'npm', name: 'next' }, vulnerable_version_range: '>= 15.5.0, <= 15.5.29', patched_versions: '15.5.31' },
            ],
          },
          {
            ghsa_id: 'GHSA-unpt-0000-0001', severity: 'high', summary: 'next: advisory with no fix yet',
            html_url: '', withdrawn_at: null,
            vulnerabilities: [
              { package: { ecosystem: 'npm', name: 'next' }, vulnerable_version_range: '>= 16.0.0, <= 16.5.1', patched_versions: '' },
            ],
          },
        ],
      },
      osv: {},
    });
    try {
      const r2 = run(['scan', '--path', regProj, '--json'], { env: regMock.env });
      const reg = JSON.parse(r2.stdout).findings.filter(f => f.engine === 'advisory');
      assert.strictEqual(reg.length, 2, `expected 2 next advisories, got ${JSON.stringify(reg)}`);
      const p1 = reg.find(f => f.rule.startsWith('GHSA-7v27-pfr2-q832:'));
      assert.ok(p1, 'GHSA-7v27-pfr2-q832 missing');
      assert.strictEqual(p1.match, 'next@16.4.6');
      assert.ok(p1.message.includes('fixed in 16.5.2'), `GHSA-7v27-pfr2-q832 must print the patched_versions value: ${p1.message}`);
      assert.ok(!p1.message.includes('fixed in none'), `patched advisory must never say "fixed in none": ${p1.message}`);
      assert.ok(!p1.message.includes('15.5.31'), `must print the patched version of the matched range only: ${p1.message}`);
      const unpatched = reg.find(f => f.rule.startsWith('GHSA-unpt-0000-0001:'));
      assert.ok(unpatched, 'unpatched advisory missing');
      assert.ok(unpatched.message.includes('fixed in none'), `empty patched_versions must print "fixed in none": ${unpatched.message}`);
    } finally { regMock.stop(); }
  } finally { mock.stop(); }
});

test('advisory: high-severity direct dep blocks --fail-on high, passes --fail-on critical', () => {
  const mock = startMock(MOCK_ADV_CONFIG);
  try {
    const p = path.join(tmp, 'advisory-high');
    fs.mkdirSync(p, { recursive: true });
    fs.writeFileSync(path.join(p, 'secflow.yml'), ADVISORY_YML);
    writeJson(path.join(p, 'package.json'), { name: 'h', version: '1.0.0', dependencies: { 'lib-a': '^1.0.0' } });
    writeJson(path.join(p, 'package-lock.json'), { lockfileVersion: 3, packages: { '': { version: '1.0.0' }, 'node_modules/lib-a': { version: '1.0.0' } } });
    writeJson(path.join(p, 'node_modules/lib-a/package.json'), { name: 'lib-a', version: '1.0.0', repository: 'acme/mono' });

    const r = run(['scan', '--path', p, '--fail-on', 'high', '--json'], { env: mock.env });
    assert.strictEqual(r.status, 1, `high finding must block --fail-on high, got ${r.status}: ${r.stderr.slice(0, 300)}`);
    const out = JSON.parse(r.stdout);
    assert.strictEqual(out.findings.length, 1, `expected exactly 1 finding (GH + OSV deduped), got ${JSON.stringify(out.findings)}`);
    assert.strictEqual(out.findings[0].engine, 'advisory');
    assert.strictEqual(out.findings[0].severity, 'high');
    assert.deepStrictEqual(out.blocked, ['high']);

    const rc = run(['scan', '--path', p, '--fail-on', 'critical'], { env: mock.env });
    assert.strictEqual(rc.status, 0, `high-only finding must not block --fail-on critical, got ${rc.status}`);
  } finally { mock.stop(); }
});

test('advisory: deduped against an advisory npm audit already reported', () => {
  const mock = startMock(MOCK_ADV_CONFIG);
  try {
    const p = path.join(tmp, 'advisory-npm-dedupe');
    fs.mkdirSync(p, { recursive: true });
    fs.writeFileSync(path.join(p, 'secflow.yml'), [
      'engines:', '  gitleaks: false', '  trivy: false', '  npmAudit: true', '  advisory: true', '  regex: false', 'failOn: critical, high', '',
    ].join('\n'));
    writeJson(path.join(p, 'package.json'), { name: 'd', version: '1.0.0', dependencies: { 'lib-a': '^1.0.0' } });
    writeJson(path.join(p, 'package-lock.json'), { lockfileVersion: 3, packages: { '': { version: '1.0.0' }, 'node_modules/lib-a': { version: '1.0.0' } } });
    writeJson(path.join(p, 'node_modules/lib-a/package.json'), { name: 'lib-a', version: '1.0.0', repository: 'acme/mono' });
    const audit = JSON.stringify({
      metadata: { vulnerabilities: { info: 0, low: 0, moderate: 0, high: 1, critical: 0, total: 1 } },
      vulnerabilities: {
        'lib-a': {
          name: 'lib-a', severity: 'high', isDirect: true, range: '1.0.0', fixAvailable: true, title: null,
          via: [{ title: 'lib-a: range boundary advisory', severity: 'high', url: 'https://github.com/advisories/GHSA-aaaa-1111-aaaa' }],
        },
      },
    }, null, 2);
    const binDir = path.join(p, 'bin');
    fs.mkdirSync(binDir, { recursive: true });
    shim(binDir, 'npm', `#!/bin/sh\necho '${audit.replace(/'/g, "'\\''")}'\nexit 1\n`);
    const env = { ...mock.env, PATH: `${binDir}:${process.env.PATH}` };

    const r = run(['scan', '--path', p, '--json'], { env });
    const out = JSON.parse(r.stdout);
    const npmFindings = out.findings.filter(f => f.engine === 'npm-audit');
    const advFindings = out.findings.filter(f => f.engine === 'advisory');
    assert.strictEqual(npmFindings.length, 1, `expected 1 npm-audit finding, got ${npmFindings.length}`);
    assert.strictEqual(advFindings.length, 0, `advisory already in npm audit must be deduped, got ${JSON.stringify(advFindings)}`);
    // both sources still ran (the GH repo and OSV were queried, then filtered)
    assert.ok(mock.log().includes('/repos/acme/mono/security-advisories'), 'GH repo not queried');
    assert.ok(mock.log().includes('POST /v1/querybatch'), 'OSV not queried');
  } finally { mock.stop(); }
});

test('advisory: ignoreVulns suppresses by GHSA id or its CVE alias', () => {
  const mock = startMock(MOCK_ADV_CONFIG);
  try {
    const p = path.join(tmp, 'advisory-ignore');
    fs.cpSync(advProj, p, { recursive: true });
    fs.writeFileSync(path.join(p, 'secflow.yml'), [
      'engines:', '  gitleaks: false', '  trivy: false', '  npmAudit: false', '  advisory: true', '  regex: false',
      'failOn: critical, high',
      'ignoreVulns: CVE-2026-1111, GHSA-cccc-2222-cccc',
      '',
    ].join('\n'));

    const r = run(['scan', '--path', p, '--json'], { env: mock.env });
    const out = JSON.parse(r.stdout);
    const adv = out.findings.filter(f => f.engine === 'advisory');
    // GHSA-aaaa is ignored via its CVE id, GHSA-cccc via its GHSA id
    assert.strictEqual(adv.some(f => f.rule.startsWith('GHSA-aaaa-1111-aaaa')), false, 'GHSA-aaaa should be ignored via CVE-2026-1111');
    assert.strictEqual(adv.some(f => f.rule.startsWith('GHSA-cccc-2222-cccc')), false, 'GHSA-cccc should be ignored by GHSA id');
    assert.strictEqual(adv.length, 4, `expected the other 4 advisory findings, got ${JSON.stringify(adv.map(f => f.rule))}`);
    assert.ok(adv.some(f => f.rule.startsWith('GHSA-dddd-3333-dddd')));
    assert.ok(adv.some(f => f.rule.startsWith('GHSA-osv9-9999-zzzz')));
  } finally { mock.stop(); }
});

test('advisory: --skip advisory disables it; --skip npm does not', () => {
  const mock = startMock(MOCK_ADV_CONFIG);
  try {
    const skipped = run(['scan', '--path', advProj, '--skip', 'advisory', '--json'], { env: mock.env });
    const outSkipped = JSON.parse(skipped.stdout);
    assert.strictEqual(outSkipped.findings.filter(f => f.engine === 'advisory').length, 0, '--skip advisory must report nothing');
    assert.strictEqual(skipped.status, 0, `--skip advisory should exit 0, got ${skipped.status}`);
    assert.strictEqual(mock.log().trim(), '', `--skip advisory must not make network calls:\n${mock.log()}`);

    // npm skipped but advisory still runs (separate engine + separate skip key)
    const p = path.join(tmp, 'advisory-skip-npm');
    fs.mkdirSync(p, { recursive: true });
    fs.cpSync(advProj, p, { recursive: true });
    fs.writeFileSync(path.join(p, 'secflow.yml'), [
      'engines:', '  gitleaks: false', '  trivy: false', '  npmAudit: true', '  advisory: true', '  regex: false', 'failOn: critical, high', '',
    ].join('\n'));
    const r = run(['scan', '--path', p, '--skip', 'npm', '--json'], { env: mock.env });
    const out = JSON.parse(r.stdout);
    assert.strictEqual(out.findings.filter(f => f.engine === 'npm-audit').length, 0, 'npm should be skipped');
    assert.ok(out.findings.filter(f => f.engine === 'advisory').length > 0, '--skip npm alone must not disable the advisory engine');
  } finally { mock.stop(); }
});

test('advisory: SECFLOW_NO_NETWORK=1 disables every network call', () => {
  const mock = startMock(MOCK_ADV_CONFIG);
  try {
    const r = run(['scan', '--path', advProj, '--json'], { env: { ...mock.env, SECFLOW_NO_NETWORK: '1' } });
    const out = JSON.parse(r.stdout);
    assert.strictEqual(out.findings.filter(f => f.engine === 'advisory').length, 0, 'offline mode must skip the advisory engine');
    assert.strictEqual(r.status, 0);
    assert.strictEqual(mock.log().trim(), '', `offline mode made network calls:\n${mock.log()}`);
    assert.ok(r.stderr.includes('advisory: skipped'), `expected skip note on stderr: ${r.stderr.slice(0, 200)}`);
    // and the default run() helper (offline) never reaches the network either
    assert.strictEqual(run(['scan', '--path', advProj, '--skip', 'advisory,regex', '--json']).status, 0);
  } finally { mock.stop(); }
});

test('advisory: GitHub 403 rate limit warns once and continues with other repos', () => {
  const cfg = JSON.parse(JSON.stringify(MOCK_ADV_CONFIG));
  cfg.advisories['acme/mono'] = { status: 403 };
  const mock = startMock(cfg);
  try {
    const r = run(['scan', '--path', advProj, '--json'], { env: mock.env });
    assert.ok(r.status === 0 || r.status === 1, `scan must not crash on 403, got ${r.status}: ${r.stderr.slice(0, 300)}`);
    assert.ok(/warn: advisory: GitHub rate-limited \(403\) for acme\/mono/.test(r.stderr), `missing rate-limit warning: ${r.stderr.slice(0, 400)}`);
    assert.ok(!r.stderr.includes('error:'), `scan threw on 403: ${r.stderr.slice(0, 300)}`);
    const out = JSON.parse(r.stdout);
    const adv = out.findings.filter(f => f.engine === 'advisory');
    // the rate-limited repo contributes nothing; the same GHSA still arrives via OSV
    const la = adv.find(f => f.rule.startsWith('GHSA-aaaa-1111-aaaa'));
    assert.ok(la && la.message.startsWith('OSV advisory'), `rate-limited repo must not contribute a GitHub-sourced finding: ${JSON.stringify(la)}`);
    assert.ok(adv.some(f => f.rule.startsWith('GHSA-cccc-2222-cccc')), 'other repos must still be scanned');
    assert.strictEqual(mock.log().split('\n').filter(x => x.startsWith('GET /repos/acme/mono/')).length, 1, 'rate-limited repo should be attempted once (cached)');
  } finally { mock.stop(); }
});

// ---------- advisory engine: transitive non-dev coverage (v0.5.1) ----------

test('advisory: transitive non-dev package gets its repo advisory (glob GHSA class)', () => {
  const mock = startMock({
    advisories: {
      'isaacs/node-glob': [
        {
          ghsa_id: 'GHSA-ph72-6qx5-m2gq', severity: 'low',
          summary: 'node-glob: path traversal via crafted pattern',
          html_url: 'https://github.com/isaacs/node-glob/security/advisories/GHSA-ph72-6qx5-m2gq',
          withdrawn_at: null, identifiers: [{ type: 'GHSA', value: 'GHSA-ph72-6qx5-m2gq' }],
          vulnerabilities: [
            { package: { ecosystem: 'npm', name: 'vuln-trans' }, vulnerable_version_range: '>= 1.0.0, <= 1.0.4', patched_versions: '1.0.5' },
          ],
        },
      ],
      'acme/dev-only': [
        {
          ghsa_id: 'GHSA-devo-0000-0001', severity: 'critical', summary: 'dev-only transitive advisory',
          withdrawn_at: null, html_url: '',
          vulnerabilities: [
            { package: { ecosystem: 'npm', name: 'dev-trans' }, vulnerable_version_range: '*', patched_versions: '9.9.9' },
          ],
        },
      ],
    },
    registry: {
      'vuln-trans': { repository: { type: 'git', url: 'git+https://github.com/isaacs/node-glob.git' } },
      'dev-trans': { repository: 'acme/dev-only' },
    },
    osv: {},
  });
  try {
    const p = path.join(tmp, 'advisory-transitive');
    fs.mkdirSync(path.join(p, 'node_modules', 'a'), { recursive: true });
    fs.writeFileSync(path.join(p, 'secflow.yml'), ADVISORY_YML);
    writeJson(path.join(p, 'package.json'), { name: 'trans-demo', version: '1.0.0', dependencies: { a: '^1.0.0' } });
    writeJson(path.join(p, 'package-lock.json'), {
      name: 'trans-demo', lockfileVersion: 3,
      packages: {
        '': { name: 'trans-demo', version: '1.0.0' },
        'node_modules/a': { version: '1.0.0' },
        'node_modules/a/node_modules/vuln-trans': { version: '1.0.0' },
        'node_modules/dev-trans': { version: '1.0.0', dev: true },
      },
    });
    writeJson(path.join(p, 'node_modules', 'a', 'package.json'), { name: 'a', version: '1.0.0', repository: 'acme/a' });

    const r = run(['scan', '--path', p, '--json'], { env: mock.env });
    const out = JSON.parse(r.stdout);
    const adv = out.findings.filter(f => f.engine === 'advisory');
    const f = adv.find(x => x.match === 'vuln-trans@1.0.0');
    assert.ok(f, `transitive advisory missing: ${JSON.stringify(adv)}`);
    assert.strictEqual(f.engine, 'advisory');
    assert.ok(f.rule.startsWith('GHSA-ph72-6qx5-m2gq:'), `rule should carry the GHSA id: ${f.rule}`);
    assert.strictEqual(f.severity, 'warning', 'low severity maps to warning');
    assert.ok(f.message.includes('(low)'), `message should carry the advisory severity: ${f.message}`);
    assert.ok(f.message.includes('fixed in 1.0.5'), `message should carry the patched version: ${f.message}`);
    // dev-only transitive package is never queried or reported
    assert.strictEqual(adv.some(x => x.match.startsWith('dev-trans@')), false, 'dev-only transitive must be skipped');
    const reqs = mock.log();
    assert.ok(reqs.includes('GET /vuln-trans/latest'), `transitive registry lookup missing:\n${reqs}`);
    assert.strictEqual(reqs.includes('/dev-trans/latest'), false, `dev-only transitive registry lookup happened:\n${reqs}`);
    assert.strictEqual(reqs.includes('acme/dev-only'), false, `dev-only transitive repo was queried:\n${reqs}`);
    // low severity stays below the default fail threshold
    assert.strictEqual(r.status, 0, `low advisory should not block default failOn, got ${r.status}: ${r.stderr.slice(0, 300)}`);
  } finally { mock.stop(); }
});

test('advisory: dev-only transitive package is never queried or reported', () => {
  const mock = startMock({
    advisories: {
      'acme/dev-only': [
        {
          ghsa_id: 'GHSA-devo-0000-0002', severity: 'critical', summary: 'dev-only transitive advisory',
          withdrawn_at: null, html_url: '',
          vulnerabilities: [
            { package: { ecosystem: 'npm', name: 'dev-trans' }, vulnerable_version_range: '*', patched_versions: '9.9.9' },
          ],
        },
      ],
    },
    registry: { 'dev-trans': { repository: 'acme/dev-only' } },
    osv: {},
  });
  try {
    const p = path.join(tmp, 'advisory-dev-transitive');
    fs.mkdirSync(p, { recursive: true });
    fs.writeFileSync(path.join(p, 'secflow.yml'), ADVISORY_YML);
    writeJson(path.join(p, 'package.json'), { name: 'dev-demo', version: '1.0.0' });
    writeJson(path.join(p, 'package-lock.json'), {
      lockfileVersion: 3,
      packages: {
        '': { name: 'dev-demo', version: '1.0.0' },
        'node_modules/dev-trans': { version: '1.0.0', dev: true },
      },
    });
    const r = run(['scan', '--path', p, '--json'], { env: mock.env });
    assert.strictEqual(r.status, 0, `expected clean scan, got ${r.status}: ${r.stderr.slice(0, 300)}`);
    const out = JSON.parse(r.stdout);
    assert.strictEqual(out.findings.filter(f => f.engine === 'advisory').length, 0, 'dev-only transitive must not be reported');
    const reqs = mock.log();
    assert.strictEqual(reqs.includes('dev-trans'), false, `dev-only transitive must not be looked up:\n${reqs}`);
    assert.strictEqual(reqs.includes('acme/dev-only'), false, `dev-only transitive repo must not be fetched:\n${reqs}`);
  } finally { mock.stop(); }
});

test('advisory: GitHub rate-limit headers stop repo lookups and warn once', () => {
  const mock = startMock({
    advisories: { 'acme/mono': { status: 403, headers: { 'x-ratelimit-remaining': '0' } } },
    registry: {},
    osv: {},
  });
  try {
    const p = path.join(tmp, 'advisory-ratelimit');
    fs.mkdirSync(path.join(p, 'node_modules', 'lib-a'), { recursive: true });
    fs.writeFileSync(path.join(p, 'secflow.yml'), ADVISORY_YML);
    writeJson(path.join(p, 'package.json'), { name: 'rl', version: '1.0.0', dependencies: { 'lib-a': '^1.0.0' } });
    writeJson(path.join(p, 'package-lock.json'), { lockfileVersion: 3, packages: { '': { version: '1.0.0' }, 'node_modules/lib-a': { version: '1.0.0' } } });
    writeJson(path.join(p, 'node_modules', 'lib-a', 'package.json'), { name: 'lib-a', version: '1.0.0', repository: 'acme/mono' });

    const r = run(['scan', '--path', p, '--json'], { env: mock.env });
    assert.strictEqual(r.status, 0, `scan must complete (no findings), got ${r.status}: ${r.stderr.slice(0, 300)}`);
    assert.ok(!r.stderr.includes('error:'), `scan must not crash on rate limit: ${r.stderr.slice(0, 300)}`);
    const warnings = r.stderr.split('\n').filter(l => l.includes('GitHub API rate limit reached'));
    assert.strictEqual(warnings.length, 1, `expected exactly one rate-limit warning:\n${r.stderr}`);
    assert.match(warnings[0], /skipping remaining \d+ unpinned repo lookups \(set GITHUB_TOKEN for 5000\/h\)/);
    assert.ok(!/GitHub rate-limited \(403\) for/.test(r.stderr), 'header-signaled limit must not also log a per-repo warning');
    const out = JSON.parse(r.stdout);
    assert.strictEqual(out.findings.filter(f => f.engine === 'advisory').length, 0, 'rate-limited repo contributes nothing');
    assert.strictEqual(mock.log().split('\n').filter(x => x.startsWith('GET /repos/acme/mono/')).length, 1, 'rate-limited repo attempted once');
  } finally { mock.stop(); }
});

test('advisory: two transitive packages in the same repo share one advisories fetch', () => {
  const mock = startMock({
    advisories: {
      'acme/shared': [
        {
          ghsa_id: 'GHSA-shrd-0000-0001', severity: 'high', summary: 'shared repo advisory',
          withdrawn_at: null, html_url: '',
          vulnerabilities: [
            { package: { ecosystem: 'npm', name: 't-one' }, vulnerable_version_range: '>= 1.0.0, < 1.1.0', patched_versions: '1.1.0' },
            { package: { ecosystem: 'npm', name: 't-two' }, vulnerable_version_range: '>= 2.0.0, < 2.1.0', patched_versions: '2.1.0' },
          ],
        },
      ],
    },
    registry: {
      't-one': { repository: 'github:acme/shared' },
      't-two': { repository: { type: 'git', url: 'git+https://github.com/acme/shared.git' } },
    },
    osv: {},
  });
  try {
    const p = path.join(tmp, 'advisory-repo-dedupe');
    fs.mkdirSync(p, { recursive: true });
    fs.writeFileSync(path.join(p, 'secflow.yml'), ADVISORY_YML);
    writeJson(path.join(p, 'package.json'), { name: 'dedupe-demo', version: '1.0.0' });
    writeJson(path.join(p, 'package-lock.json'), {
      lockfileVersion: 3,
      packages: {
        '': { name: 'dedupe-demo', version: '1.0.0' },
        'node_modules/t-one': { version: '1.0.0' },
        'node_modules/t-two': { version: '2.0.1' },
      },
    });
    const r = run(['scan', '--path', p, '--json'], { env: mock.env });
    const out = JSON.parse(r.stdout);
    const adv = out.findings.filter(f => f.engine === 'advisory');
    assert.ok(adv.some(f => f.match === 't-one@1.0.0'), `t-one advisory missing: ${JSON.stringify(adv)}`);
    assert.ok(adv.some(f => f.match === 't-two@2.0.1'), `t-two advisory missing: ${JSON.stringify(adv)}`);
    assert.strictEqual(r.status, 1, 'high transitive advisory blocks default failOn');
    const reqs = mock.log().split('\n').filter(Boolean);
    assert.strictEqual(reqs.filter(x => x.startsWith('GET /repos/acme/shared/security-advisories')).length, 1,
      `acme/shared should be fetched once for two packages:\n${mock.log()}`);
    assert.ok(reqs.some(x => x.startsWith('GET /t-one/latest')), 't-one registry lookup missing');
    assert.ok(reqs.some(x => x.startsWith('GET /t-two/latest')), 't-two registry lookup missing');
  } finally { mock.stop(); }
});

test('advisory: unique repo lookups are capped at 300 with one warning', () => {
  const mock = startMock({ advisories: {}, registry: {}, osv: {} });
  try {
    const p = path.join(tmp, 'advisory-cap');
    const packages = { '': { name: 'cap-demo', version: '1.0.0' } };
    const count = 305;
    for (let i = 0; i < count; i++) {
      const name = `pkg-${i}`;
      packages[`node_modules/${name}`] = { version: '1.0.0' };
      writeJson(path.join(p, 'node_modules', name, 'package.json'), { name, version: '1.0.0', repository: `acme/repo-${i}` });
    }
    fs.writeFileSync(path.join(p, 'secflow.yml'), ADVISORY_YML);
    writeJson(path.join(p, 'package.json'), { name: 'cap-demo', version: '1.0.0' });
    writeJson(path.join(p, 'package-lock.json'), { lockfileVersion: 3, packages });

    const r = run(['scan', '--path', p, '--json'], { env: mock.env });
    assert.strictEqual(r.status, 0, `expected clean scan, got ${r.status}: ${r.stderr.slice(0, 300)}`);
    const capWarnings = r.stderr.split('\n').filter(l => l.includes('repo lookup cap reached'));
    assert.strictEqual(capWarnings.length, 1, `expected exactly one cap warning:\n${r.stderr}`);
    const repoReqs = mock.log().split('\n').filter(x => x.startsWith('GET /repos/'));
    assert.strictEqual(repoReqs.length, 300, `expected 300 repo lookups, got ${repoReqs.length}`);
  } finally { mock.stop(); }
});

test('advisory: GITHUB_TOKEN is sent as Bearer and never logged', () => {
  const mock = startMock(MOCK_ADV_CONFIG);
  try {
    const token = 'mock-token-abc123';
    const r = run(['scan', '--path', advProj, '--json'], { env: { ...mock.env, GITHUB_TOKEN: token } });
    assert.strictEqual(mock.log().includes('auth=yes'), true, 'Authorization header was not sent');
    assert.strictEqual(mock.log().includes(token), false, 'token leaked into the request log');
    assert.strictEqual(r.stdout.includes(token), false, 'token leaked into stdout');
    assert.strictEqual(r.stderr.includes(token), false, 'token leaked into stderr');
  } finally { mock.stop(); }
});

test('advisory: OSV batch is chunked at 1000 queries', () => {
  const mock = startMock({ osv: {}, advisories: {} });
  try {
    const p = path.join(tmp, 'advisory-chunks');
    fs.mkdirSync(p, { recursive: true });
    fs.writeFileSync(path.join(p, 'secflow.yml'), ADVISORY_YML);
    writeJson(path.join(p, 'package.json'), { name: 'c', version: '1.0.0' });
    const packages = { '': { name: 'c', version: '1.0.0' } };
    for (let i = 0; i < 1005; i++) packages[`node_modules/pkg-${i}`] = { version: '1.0.0' };
    writeJson(path.join(p, 'package-lock.json'), { lockfileVersion: 3, packages });

    const r = run(['scan', '--path', p, '--json'], { env: mock.env });
    assert.strictEqual(r.status, 0, `expected clean scan, got ${r.status}: ${r.stderr.slice(0, 300)}`);
    const batches = mock.log().split('\n').filter(x => x.startsWith('POST /v1/querybatch'));
    assert.strictEqual(batches.length, 2, `expected 2 chunks for 1005 packages, got ${batches.length}:\n${mock.log()}`);
  } finally { mock.stop(); }
});

// ==========================================================================
// pnpm-lock.yaml support (v0.5.2) — advisory targets, OSV, npm-audit skip
// ==========================================================================

// Real-shaped slice of eriingermany's pnpm-lock.yaml (pnpm 10.33.2,
// lockfileVersion 9.0): root importer nested specifier/version lines, a
// `link:` workspace dep, quoted scoped packages + snapshots with peer suffixes.
const PNPM_V9_LOCK = `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

overrides:
  postcss: 8.5.15
  '@imsankz/seoflow': link:../seoflow

importers:

  .:
    dependencies:
      next:
        specifier: 16.2.6
        version: 16.2.6(@babel/core@7.29.0)(react-dom@19.2.4(react@19.2.4))(react@19.2.4)
      '@scope/direct':
        specifier: ^2.0.0
        version: 2.0.1
      inline-map: {specifier: ^1.0.0, version: 1.4.0(peer@1.0.0)}
      inline-scalar: 2.0.0(peer@1.0.0)
      linked-pkg:
        specifier: link:../linked-pkg
        version: link:../linked-pkg
    devDependencies:
      vite:
        specifier: 7.3.2
        version: 7.3.2(@types/node@20.19.33)
      '@imsankz/seoflow':
        specifier: link:../seoflow
        version: link:../seoflow
    optionalDependencies:
      opt-pkg:
        specifier: ^3.0.0
        version: 3.1.0

packages:

  next@16.2.6:
    resolution: {integrity: sha512-next}

  '@scope/direct@2.0.1':
    resolution: {integrity: sha512-direct}

  '@scope/pkg@1.2.3':
    resolution: {integrity: sha512-scoped}

  dup@1.0.0:
    resolution: {integrity: sha512-dup1}

  dup@2.0.0:
    resolution: {integrity: sha512-dup2}

  vite@7.3.2:
    resolution: {integrity: sha512-vite}

  not-semver@latest:
    resolution: {integrity: sha512-bad}

snapshots:

  next@16.2.6(@babel/core@7.29.0)(react-dom@19.2.4(react@19.2.4))(react@19.2.4):
    dependencies:
      caniuse-lite: 1.0.30001700

  '@scope/pkg@1.2.3(peer@1.0.0)':
    dependencies:
      peer: 1.0.0

  dup@1.0.0(peer@1.0.0):
    dependencies:
      peer: 1.0.0

  dup@2.0.0: {}
`;

// Legacy lockfile v6 shape: root deps at top level + path-like package keys.
const PNPM_V6_LOCK = `lockfileVersion: '6.0'

dependencies:
  next:
    specifier: 13.4.0
    version: 13.4.0
  '@scope/direct':
    specifier: ^2.0.0
    version: 2.1.0

devDependencies:
  vite:
    specifier: ^4.5.0
    version: 4.5.14(peer@1.0.0)

packages:

  /@scope/name/1.2.3:
    resolution: {integrity: sha512-scoped-legacy}
    dev: false

  /next@13.4.0:
    resolution: {integrity: sha512-next-legacy}

  /vite/4.5.14_peer@1.0.0:
    resolution: {integrity: sha512-vite-legacy}
`;

test('pnpm v9: readPnpmLock parses importers + packages/snapshots (scoped peers, duplicates, link skipped)', () => {
  const dir = path.join(tmp, 'pnpm-v9-unit');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'pnpm-lock.yaml'), PNPM_V9_LOCK);
  const pkgJson = {
    name: 'pnpm-unit', version: '1.0.0',
    dependencies: {
      next: '16.2.6',
      '@scope/direct': '^2.0.0',
      'inline-map': '^1.0.0',
      'inline-scalar': '^2.0.0',
      'linked-pkg': '^1.0.0',
      '@imsankz/seoflow': 'link:../seoflow',
    },
    devDependencies: { vite: '7.3.2' },
    optionalDependencies: { 'opt-pkg': '^3.0.0' },
  };
  writeJson(path.join(dir, 'package.json'), pkgJson);

  const lock = secflow.readPnpmLock(dir);
  assert.ok(lock, 'readPnpmLock returned null for a pnpm-lock.yaml repo');
  assert.strictEqual(lock.importers.get('next'), '16.2.6');
  assert.strictEqual(lock.importers.get('@scope/direct'), '2.0.1');
  assert.strictEqual(lock.importers.get('vite'), '7.3.2');
  assert.strictEqual(lock.importers.get('opt-pkg'), '3.1.0');
  assert.strictEqual(lock.importers.get('inline-map'), '1.4.0');
  assert.strictEqual(lock.importers.get('inline-scalar'), '2.0.0');
  assert.strictEqual(lock.importers.has('linked-pkg'), false, 'link: dep must not be an importer version');
  assert.strictEqual(lock.importers.has('@imsankz/seoflow'), false, 'link: dep must not be an importer version');
  assert.strictEqual(lock.packages.has('not-semver'), false, 'non-semver package key must be skipped');
  assert.deepStrictEqual([...lock.packages.get('dup')].sort(), ['1.0.0', '2.0.0']);
  assert.deepStrictEqual([...lock.packages.get('@scope/pkg')], ['1.2.3']);
  assert.deepStrictEqual([...lock.packages.get('next')], ['16.2.6']);
  assert.strictEqual(lock.packages.has('@imsankz/seoflow'), false);

  const targets = secflow.advisoryTargets(dir, pkgJson, null);
  const keys = targets.map(t => `${t.name}@${t.version}`);
  for (const want of [
    'next@16.2.6', '@scope/direct@2.0.1', 'inline-map@1.4.0', 'inline-scalar@2.0.0',
    'vite@7.3.2', 'opt-pkg@3.1.0', '@scope/pkg@1.2.3', 'dup@1.0.0', 'dup@2.0.0',
  ]) {
    assert.ok(keys.includes(want), `advisoryTargets missing ${want}: ${JSON.stringify(keys)}`);
  }
  assert.strictEqual(keys.length, 9, `expected 9 unique targets, got ${JSON.stringify(keys)}`);
  assert.strictEqual(keys.filter(k => k === 'dup@1.0.0').length, 1, 'duplicate name@version must dedupe');
  assert.ok(!keys.some(k => k.includes('linked-pkg')), 'link: dep must not become a target');
  assert.ok(!keys.some(k => k.includes('@imsankz/seoflow')), 'link: dep must not become a target');
  assert.ok(targets.findIndex(t => t.direct) < targets.findIndex(t => !t.direct), 'direct deps must order before transitive');
  const nextTarget = targets.find(t => t.name === 'next');
  assert.deepStrictEqual(nextTarget, { name: 'next', version: '16.2.6', direct: true });
  assert.deepStrictEqual(targets.find(t => t.name === '@scope/pkg'), { name: '@scope/pkg', version: '1.2.3', direct: false });
});

test('pnpm v6 legacy: /@scope/name/1.2.3 + /name@1.2.3 keys and top-level root deps parse', () => {
  const dir = path.join(tmp, 'pnpm-v6-legacy');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'pnpm-lock.yaml'), PNPM_V6_LOCK);
  const lock = secflow.readPnpmLock(dir);
  assert.ok(lock, 'readPnpmLock returned null for a v6 pnpm-lock.yaml');
  assert.strictEqual(lock.importers.get('next'), '13.4.0');
  assert.strictEqual(lock.importers.get('@scope/direct'), '2.1.0');
  assert.strictEqual(lock.importers.get('vite'), '4.5.14');
  assert.deepStrictEqual([...lock.packages.get('@scope/name')], ['1.2.3']);
  assert.deepStrictEqual([...lock.packages.get('next')], ['13.4.0']);
  assert.deepStrictEqual([...lock.packages.get('vite')], ['4.5.14']);
  assert.strictEqual(lock.packages.size, 3);
});

test('advisory: pnpm-lock-only repo resolves direct from importers + transitive/OSV advisories emit', () => {
  const mock = startMock({
    advisories: {
      'acme/pnpm-direct': [
        ghsaFixture('GHSA-pnpm-0000-0001', 'direct-lib: pnpm importer version advisory', 'high', [
          npmEntry('direct-lib', '>= 1.0.0, < 1.3.0', '1.3.0'),
        ]),
      ],
      'acme/pnpm-trans': [
        ghsaFixture('GHSA-pnpm-0000-0002', 'vuln-trans: transitive pnpm advisory', 'critical', [
          npmEntry('vuln-trans', '>= 0.9.0, < 0.9.2', '0.9.2'),
        ]),
      ],
    },
    registry: {
      'direct-lib': { repository: 'https://github.com/acme/pnpm-direct' },
      'vuln-trans': { repository: 'github:acme/pnpm-trans' },
    },
    osv: {
      '@scope/pkg@1.2.3': [
        {
          id: 'GHSA-pnpm-0000-0003', summary: 'scoped pnpm OSV advisory', aliases: ['CVE-2026-4444'],
          database_specific: { severity: 'HIGH' },
          affected: [{ package: { ecosystem: 'npm', name: '@scope/pkg' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.4' }] }] }],
        },
      ],
    },
  });
  try {
    const dir = path.join(tmp, 'pnpm-e2e');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'secflow.yml'), ADVISORY_YML);
    writeJson(path.join(dir, 'package.json'), {
      name: 'pnpm-e2e', version: '1.0.0',
      dependencies: { 'direct-lib': '^1.0.0', '@imsankz/seoflow': 'link:../seoflow' },
    });
    fs.writeFileSync(path.join(dir, 'pnpm-lock.yaml'), `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      direct-lib:
        specifier: ^1.0.0
        version: 1.2.3(peer@1.0.0)
      '@imsankz/seoflow':
        specifier: link:../seoflow
        version: link:../seoflow

packages:

  direct-lib@1.2.3:
    resolution: {integrity: sha512-d}

  vuln-trans@0.9.0:
    resolution: {integrity: sha512-t}

  '@scope/pkg@1.2.3':
    resolution: {integrity: sha512-s}

snapshots:

  direct-lib@1.2.3(peer@1.0.0):
    dependencies:
      peer: 1.0.0

  vuln-trans@0.9.0(peer@1.0.0):
    dependencies:
      peer: 1.0.0
`);
    assert.strictEqual(fs.existsSync(path.join(dir, 'package-lock.json')), false);
    assert.strictEqual(fs.existsSync(path.join(dir, 'node_modules')), false);

    const r = run(['scan', '--path', dir, '--json'], { env: mock.env });
    const out = JSON.parse(r.stdout);
    const adv = out.findings.filter(f => f.engine === 'advisory');

    const direct = adv.find(f => f.match === 'direct-lib@1.2.3');
    assert.ok(direct, `direct dep version must resolve from importers: ${JSON.stringify(adv)}`);
    assert.ok(direct.rule.startsWith('GHSA-pnpm-0000-0001:'));
    assert.strictEqual(direct.severity, 'high');
    assert.ok(direct.message.includes('fixed in 1.3.0'), direct.message);

    const trans = adv.find(f => f.match === 'vuln-trans@0.9.0');
    assert.ok(trans, `transitive pnpm package advisory missing: ${JSON.stringify(adv)}`);
    assert.ok(trans.rule.startsWith('GHSA-pnpm-0000-0002:'));
    assert.strictEqual(trans.severity, 'critical');
    assert.ok(trans.message.includes('fixed in 0.9.2'), trans.message);

    const osv = adv.find(f => f.match === '@scope/pkg@1.2.3');
    assert.ok(osv, `OSV batch must cover pnpm packages: ${JSON.stringify(adv)}`);
    assert.ok(osv.rule.startsWith('GHSA-pnpm-0000-0003:'));
    assert.strictEqual(osv.severity, 'high');
    assert.ok(osv.message.includes('fixed in 1.2.4'), osv.message);

    assert.strictEqual(adv.length, 3, `expected 3 advisory findings, got ${JSON.stringify(adv.map(f => f.match))}`);
    assert.strictEqual(adv.some(f => f.match.startsWith('@imsankz/seoflow')), false);
    const reqs = mock.log();
    assert.ok(reqs.includes('GET /direct-lib/latest'), `direct registry lookup missing:\n${reqs}`);
    assert.ok(reqs.includes('GET /vuln-trans/latest'), `transitive registry lookup missing:\n${reqs}`);
    assert.ok(reqs.includes('POST /v1/querybatch'), 'OSV batch not called');
    assert.strictEqual(r.status, 1, 'critical/high pnpm advisories should block');
  } finally { mock.stop(); }
});

const PNPM_ONLY_MOCK = {
  advisories: {
    'acme/pnpm-only': [
      ghsaFixture('GHSA-pnpm-0000-0010', 'only-lib: pnpm-only advisory', 'high', [
        npmEntry('only-lib', '>= 1.0.0, < 1.2.0', '1.2.0'),
      ]),
    ],
  },
  registry: { 'only-lib': { repository: 'https://github.com/acme/pnpm-only' } },
  osv: {},
};

test('npm audit: pnpm-only repo skips with warning (npm not spawned); advisory still reports', () => {
  const mock = startMock(PNPM_ONLY_MOCK);
  try {
    const dir = path.join(tmp, 'pnpm-npm-audit-skip');
    fs.mkdirSync(dir, { recursive: true });
    writeJson(path.join(dir, 'package.json'), { name: 'pnpm-only', version: '1.0.0', dependencies: { 'only-lib': '^1.0.0' } });
    fs.writeFileSync(path.join(dir, 'pnpm-lock.yaml'), `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      only-lib:
        specifier: ^1.0.0
        version: 1.1.0

packages:

  only-lib@1.1.0:
    resolution: {integrity: sha512-o}
`);
    const binDir = path.join(dir, 'bin');
    fs.mkdirSync(binDir, { recursive: true });
    const marker = path.join(dir, 'npm-spawned.txt');
    shim(binDir, 'npm', `#!/bin/sh\necho spawned > '${marker}'\necho '{}'\nexit 0\n`);
    const env = { ...mock.env, SECFLOW_NO_NETWORK: '', PATH: `${binDir}:${process.env.PATH}` };

    const r = run(['scan', '--path', dir, '--skip', 'gitleaks,trivy,regex', '--json'], { env });
    assert.strictEqual(fs.existsSync(marker), false, 'npm must not be spawned when there is no npm lockfile');
    assert.ok(r.stderr.includes('warn: npm audit skipped — no npm lockfile (pnpm/yarn repo); advisory engine still runs'),
      `npm-audit skip warning missing: ${r.stderr.slice(0, 400)}`);
    const out = JSON.parse(r.stdout);
    assert.strictEqual(out.findings.filter(f => f.engine === 'npm-audit').length, 0, 'no npm-audit findings without an npm lockfile');
    const adv = out.findings.filter(f => f.engine === 'advisory');
    assert.ok(adv.some(f => f.match === 'only-lib@1.1.0' && f.rule.startsWith('GHSA-pnpm-0000-0010:')),
      `advisory engine must still report: ${JSON.stringify(adv)}`);
    assert.strictEqual(r.status, 1, 'advisory high should still block');
  } finally { mock.stop(); }
});

test('npm audit: ENOLOCK JSON with no vulnerabilities key logs the skip warning (not silent "no vulns")', () => {
  const mock = startMock(PNPM_ONLY_MOCK);
  try {
    const dir = path.join(tmp, 'npm-enolock-skip');
    fs.mkdirSync(dir, { recursive: true });
    writeJson(path.join(dir, 'package.json'), { name: 'enolock-demo', version: '1.0.0', dependencies: { 'only-lib': '^1.0.0' } });
    writeJson(path.join(dir, 'package-lock.json'), {
      name: 'enolock-demo', lockfileVersion: 3,
      packages: { '': { name: 'enolock-demo', version: '1.0.0' }, 'node_modules/only-lib': { version: '1.1.0' } },
    });
    const binDir = path.join(dir, 'bin');
    fs.mkdirSync(binDir, { recursive: true });
    const marker = path.join(dir, 'npm-spawned.txt');
    const enolock = JSON.stringify({ error: { code: 'ENOLOCK', summary: 'This command requires an existing lockfile.' } });
    shim(binDir, 'npm', `#!/bin/sh\necho spawned > '${marker}'\ncat <<'EOF'\n${enolock}\nEOF\nexit 1\n`);
    const env = { ...mock.env, SECFLOW_NO_NETWORK: '', PATH: `${binDir}:${process.env.PATH}` };

    const r = run(['scan', '--path', dir, '--skip', 'gitleaks,trivy,regex', '--json'], { env });
    assert.strictEqual(fs.existsSync(marker), true, 'npm should have been probed when a package-lock exists');
    assert.ok(r.stderr.includes('warn: npm audit skipped — no npm lockfile (pnpm/yarn repo); advisory engine still runs'),
      `ENOLOCK skip warning missing: ${r.stderr.slice(0, 400)}`);
    const out = JSON.parse(r.stdout);
    assert.strictEqual(out.findings.filter(f => f.engine === 'npm-audit').length, 0, 'ENOLOCK must not yield npm-audit findings');
    assert.ok(out.findings.some(f => f.engine === 'advisory' && f.match === 'only-lib@1.1.0'),
      `advisory engine must still report after ENOLOCK: ${JSON.stringify(out.findings)}`);
    assert.strictEqual(r.status, 1);
  } finally { mock.stop(); }
});

test('advisoryTargets: package-lock preferred when both lockfiles exist (pnpm not merged)', () => {
  const dir = path.join(tmp, 'both-locks');
  fs.mkdirSync(dir, { recursive: true });
  const pkgJson = { name: 'both', version: '1.0.0', dependencies: { 'lock-direct': '1.0.0' } };
  writeJson(path.join(dir, 'package.json'), pkgJson);
  const lockPackages = {
    '': { name: 'both', version: '1.0.0' },
    'node_modules/lock-direct': { version: '1.0.0' },
    'node_modules/lock-trans': { version: '2.0.0' },
    'node_modules/lock-dev': { version: '3.0.0', dev: true },
  };
  writeJson(path.join(dir, 'package-lock.json'), { name: 'both', lockfileVersion: 3, packages: lockPackages });
  fs.writeFileSync(path.join(dir, 'pnpm-lock.yaml'), `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      pnpm-direct:
        specifier: ^1.0.0
        version: 9.9.9

packages:

  pnpm-only@8.8.8:
    resolution: {integrity: sha512-p}
`);
  const targets = secflow.advisoryTargets(dir, pkgJson, lockPackages);
  assert.deepStrictEqual(targets, [
    { name: 'lock-direct', version: '1.0.0', direct: true },
    { name: 'lock-trans', version: '2.0.0', direct: false },
  ]);
});

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

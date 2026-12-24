#!/usr/bin/env node
/**
 * SECflow (npm package: secflow) — zero-cost security scanning for AI-driven repos.
 * Engines: gitleaks (secrets) + trivy (deps) + npm audit + custom regex (env/keys).
 * Output: unified report.md + report.json, severity-tagged, file:line.
 * AI fix layer is external (Hermes/Claude/etc reads report.md).
 *
 * Usage:
 *   secflow scan [--path DIR] [--skip <engines>] [--fail-on critical,high] [--json]
 *   secflow report [--path DIR]           # read last scan, print AI-ready brief
 *   secflow verify [--path DIR] [--all]   # re-attack: confirm fixes landed
 *   secflow baseline [--path DIR] [--accept-all] [--clear]  # snapshot accepted findings
 *   secflow install-hook [--path DIR]     # pre-commit hook → gitleaks only
 *   secflow init [--path DIR]             # add secflow.yml config
 *   secflow ci                            # CI mode: scan, fail on block, upload
 *   secflow --version                     # print version
 */

'use strict';

const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const VERSION = (() => {
  try { return require('../package.json').version; } catch { return '0.0.0'; }
})();

const DEFAULT_CONFIG = {
  engines: { gitleaks: true, trivy: false, npmAudit: true, advisory: true, regex: true },
  failOn: ['critical', 'high'], // CI blocks on these
  excludePaths: ['node_modules', '.git', 'dist', 'build', '.next', 'vendor', 'package-lock.json'],
  ignoreVulns: [], // advisory IDs (GHSA-…/CVE-…) accepted and excluded from npm-audit findings
  customRegex: {
    'stripe-live-secret': { pattern: 'sk_live_[A-Za-z0-9_]{24,}', severity: 'critical' },
    'stripe-test-secret': { pattern: 'sk_test_[A-Za-z0-9_]{24,}', severity: 'high' },
    'stripe-publishable': { pattern: 'pk_(live|test)_[A-Za-z0-9_]{24,}', severity: 'info' },
    'github-token': { pattern: 'gh[pousr]_[A-Za-z0-9_]{36,}', severity: 'critical' },
    'openai-key': { pattern: 'sk-[A-Za-z0-9]{20,}', severity: 'critical' },
    'google-api-key': { pattern: 'AIza[0-9A-Za-z_-]{35}', severity: 'critical' },
    'aws-access-key': { pattern: 'AKIA[0-9A-Z]{16}', severity: 'critical' },
    'jwt': { pattern: 'eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}', severity: 'warning' },
    'private-key-block': { pattern: '-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----', severity: 'critical' },
    'slack-token': { pattern: 'xox[baprs]-[0-9A-Za-z-]{10,}', severity: 'critical' },
    'supabase-key': { pattern: '(?:eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9|eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9)\\.[A-Za-z0-9_-]{20,}\\.[A-Za-z0-9_-]{10,}', severity: 'high' },
  },
};

// ---------- helpers ----------

function log(msg) { process.stderr.write(`[secflow] ${msg}\n`); }

function findConfig(dir) {
  const p = path.join(dir, 'secflow.yml');
  return fs.existsSync(p) ? p : null;
}

function loadConfig(dir) {
  const cfg = JSON.parse(JSON.stringify(DEFAULT_CONFIG)); // deep copy
  const p = findConfig(dir);
  if (p) {
    try {
      // minimal YAML subset: key: value / key: { nested }
      const raw = fs.readFileSync(p, 'utf8');
      const lines = raw.split('\n').filter(l => l.trim() && !l.trim().startsWith('#'));
      for (const line of lines) {
        const m = line.match(/^\s*([A-Za-z0-9_-]+):\s*(.*)$/);
        if (!m) continue;
        const k = m[1];
        let v = m[2].trim();
        if (!v.startsWith('{')) {
          // strip trailing inline comments; unwrap surrounding quotes (a quoted scalar
          // may still carry a comment after the closing quote)
          const q = v.match(/^("([^"]*)"|'([^']*)')(?:\s+#.*)?$/);
          v = q ? (q[2] !== undefined ? q[2] : q[3]) : v.replace(/\s+#.*$/, '').trim();
        }
        if (k in cfg.engines) cfg.engines[k] = v === 'true';
        else if (k === 'failOn') cfg.failOn = v.split(',').map(s => s.trim()).filter(Boolean);
        else if (k === 'excludePaths') cfg.excludePaths = v.split(',').map(s => s.trim()).filter(Boolean);
        else if (k === 'ignoreVulns') cfg.ignoreVulns = v.split(',').map(s => s.trim()).filter(Boolean);
        else if (v.startsWith('{') && v.includes('pattern')) {
          // customRegex entry — name: { pattern: '...', severity: critical }
          const pm = v.match(/pattern:\s*'([^']*)'/);
          if (pm) {
            const sm = v.match(/severity:\s*([A-Za-z]+)/);
            cfg.customRegex[k] = { pattern: pm[1], severity: sm ? sm[1].toLowerCase() : 'warning' };
          }
        }
      }
      log(`config: ${p}`);
    } catch (e) { log(`warn: bad secflow.yml (${e.message})`); }
  }
  return cfg;
}

// CLI --fail-on overrides secflow.yml failOn (honored by scan + ci)
function applyCliFailOn(args, cfg) {
  const raw = typeof args['fail-on'] === 'string' ? args['fail-on'] : '';
  if (raw.trim()) cfg.failOn = raw.split(',').map(s => s.trim()).filter(Boolean);
}

// CLI --skip parses to a Set; a bare --skip (no value) normalizes to "skip nothing"
function parseSkip(args) {
  const skipRaw = typeof args.skip === 'string' ? args.skip : '';
  return new Set(skipRaw.split(',').map(s => s.trim()).filter(Boolean));
}

function engineAvailable(name) {
  // probe the binary directly — `which` is absent on Windows shells
  try { execFileSync(name, ['--version'], { stdio: 'ignore', timeout: 60000 }); return true; }
  catch { return false; }
}

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 600000, ...opts });
  return { status: r.status, stdout: r.stdout || '', stderr: r.stderr || '' };
}

// ---------- engines ----------

async function scanGitleaks(dir, cfg, findings) {
  if (!cfg.engines.gitleaks) return;
  if (!engineAvailable('gitleaks')) { log('warn: gitleaks not installed — skipping'); return; }
  log('scan: gitleaks (secrets)');
  const relFile = (p) => (p && path.isAbsolute(p) ? path.relative(dir, p) : p || '');
  const reportPath = path.join(dir, '.secflow', 'gitleaks.json');
  const r = run('gitleaks', ['detect', '--source', dir, '--no-banner', '--redact=100', '--report-format', 'json', '--report-path', reportPath]);
  if (r.status !== 0 && r.status !== 1) log(`warn: gitleaks exit ${r.status}: ${r.stderr.slice(0, 300)}`);
  if (!fs.existsSync(reportPath)) return;
  let data;
  try { data = JSON.parse(fs.readFileSync(reportPath, 'utf8')); } catch { data = null; }
  fs.rmSync(reportPath, { force: true }); // never leave gitleaks' report on disk
  if (!Array.isArray(data)) return;
  for (const f of data) {
    findings.push({
      engine: 'gitleaks',
      severity: (f.RuleID || '').toLowerCase().includes('test') ? 'high' : 'critical',
      rule: f.RuleID || 'secret',
      file: relFile(f.File),
      line: f.StartLine || 0,
      match: (f.Secret || '').slice(0, 8) + '…(redacted)',
      message: f.Description || f.RuleID || 'secret found',
    });
  }
}

// GHSA ids npm audit already reported — the advisory engine skips these so the
// same advisory is never listed twice (npm audit's `via[].url` carries the id).
const npmAuditAdvisoryIds = new Set();

async function scanNpmAudit(dir, cfg, findings) {
  if (!cfg.engines.npmAudit) return;
  if (!fs.existsSync(path.join(dir, 'package.json'))) return;
  npmAuditAdvisoryIds.clear();
  const hasNpmLock = fs.existsSync(path.join(dir, 'package-lock.json'))
    || fs.existsSync(path.join(dir, 'npm-shrinkwrap.json'));
  if (!hasNpmLock) {
    log('warn: npm audit skipped — no npm lockfile (pnpm/yarn repo); advisory engine still runs');
    return;
  }
  log('scan: npm audit (dependencies)');
  const r = run('npm', ['audit', '--json'], { cwd: dir });
  if (r.status === 0) return; // no vulns
  let data;
  try { data = JSON.parse(r.stdout); } catch { log('warn: npm audit output unparseable'); return; }
  if (!data || typeof data !== 'object') { log('warn: npm audit output unparseable'); return; }
  // npm audit exits 1 with ENOLOCK JSON (no `vulnerabilities` key) when the repo
  // is pnpm/yarn-only: treat it as the same explicit skip, never as "no vulns".
  const enolock = data.code === 'ENOLOCK' || (data.error && data.error.code === 'ENOLOCK');
  if (!data.vulnerabilities && enolock) {
    log('warn: npm audit skipped — no npm lockfile (pnpm/yarn repo); advisory engine still runs');
    return;
  }
  const vulns = data.vulnerabilities || {};
  for (const v of Object.values(vulns)) {
    for (const x of (Array.isArray(v && v.via) ? v.via : [])) {
      if (!x || typeof x !== 'object' || typeof x.url !== 'string') continue;
      const m = x.url.match(/(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})/i);
      if (m) npmAuditAdvisoryIds.add(m[1].toUpperCase());
    }
  }
  // ignoreVulns: advisory IDs accepted by the repo owner. An entry is
  // suppressed when EVERY advisory feeding it is suppressed — directly
  // listed IDs, or a via-reference to an already-suppressed package
  // (transitive chains like eslint-config-next -> fast-glob -> micromatch
  // -> braces collapse when only the root advisory is listed). Mixed via
  // arrays keep the entry visible.
  const ignoredIds = new Set(cfg.ignoreVulns || []);
  const dropped = new Set();
  if (ignoredIds.size > 0) {
    const isIgnored = (v) => {
      const via = Array.isArray(v.via) ? v.via : [];
      const advisories = via.filter(x => x && typeof x === 'object');
      const refs = via.filter(x => typeof x === 'string');
      if (!advisories.length && !refs.length) return false;
      const advisoriesOk = advisories.every(x => {
        const id = String(x.url || '').split('/').pop();
        return id && ignoredIds.has(id);
      });
      return advisoriesOk && refs.every(r => dropped.has(r));
    };
    let changed = true;
    while (changed) {
      changed = false;
      for (const [pkg, v] of Object.entries(vulns)) {
        if (!dropped.has(pkg) && isIgnored(v)) { dropped.add(pkg); changed = true; }
      }
    }
    if (dropped.size > 0) log(`npm audit: ignored ${dropped.size} vuln(s) via ignoreVulns (${[...ignoredIds].join(', ')})`);
  }
  for (const [pkg, v] of Object.entries(vulns)) {
    if (dropped.has(pkg)) continue;
    const sev = v.severity === 'critical' ? 'critical' : v.severity === 'high' ? 'high' : 'warning';
    // npm audit v7+ leaves top-level `title` undefined; real advisory titles
    // live in `via[]`. Fall back to the package name so every vuln gets a
    // UNIQUE rule (a shared 'vulnerable dependency' rule made dedupe collapse
    // multiple vulns into one, silently dropping high/critical findings).
    const via = Array.isArray(v.via) ? v.via.filter(x => x && typeof x === 'object') : [];
    const viaTitle = via.map(x => x.title).filter(Boolean).join('; ');
    const rule = (v.title || viaTitle || pkg).slice(0, 200);
    findings.push({
      engine: 'npm-audit',
      severity: sev,
      rule,
      file: 'package.json',
      line: 0,
      match: `${pkg}@${v.range}`,
      message: `${v.title || viaTitle || pkg}: ${v.isDirect ? 'direct' : 'transitive'} dep, ${v.severity}. Fix: ${(v.fixAvailable && v.fixAvailable.isSemVerMajor ? 'major update required' : v.fixAvailable ? 'npm audit fix' : 'no fix available')}`,
    });
  }
}

async function scanTrivy(dir, cfg, findings) {
  if (!cfg.engines.trivy) return;
  if (!engineAvailable('trivy')) { log('warn: trivy not installed — skipping'); return; }
  log('scan: trivy (dependencies/containers)');
  const relFile = (p) => (p && path.isAbsolute(p) ? path.relative(dir, p) : p || '');
  const r = run('trivy', ['fs', '--scanners', 'vuln,secret', '--format', 'json', '--quiet', dir], { cwd: dir, timeout: 300000 });
  if (r.status !== 0) { log(`warn: trivy exit ${r.status}`); return; }
  let data;
  try { data = JSON.parse(r.stdout); } catch { return; }
  const results = data.Results || [];
  for (const res of results) {
    for (const v of (res.Vulnerabilities || [])) {
      const sev = (v.Severity || '').toLowerCase();
      findings.push({
        engine: 'trivy',
        severity: sev === 'critical' ? 'critical' : sev === 'high' ? 'high' : 'warning',
        rule: v.VulnerabilityID || 'cve',
        file: relFile(res.Target),
        line: 0,
        match: v.PkgName || '',
        message: `${v.VulnerabilityID} ${v.PkgName}@${v.InstalledVersion} → fix ${v.FixedVersion || 'n/a'}`,
      });
    }
    for (const s of (res.Secrets || [])) {
      findings.push({
        engine: 'trivy-secret',
        severity: 'critical',
        rule: s.RuleID || 'secret',
        file: relFile(res.Target),
        line: s.StartLine || 0,
        match: (s.Match || '').slice(0, 8) + '…(redacted)',
        message: s.Title || 'secret found',
      });
    }
  }
}

const MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024;

function scanRegex(dir, cfg, findings) {
  if (!cfg.engines.regex) return;
  log('scan: custom regex (env/keys)');
  const exclude = cfg.excludePaths.map(p => p.replace(/\/+$/, '')).concat(['.git', 'node_modules', '.secflow']);
  const rel = (p) => path.relative(dir, p);
  const isExcluded = (p) => {
    const r = rel(p);
    // match full relative path OR any path segment (so `tests/` excludes dir `tests`, and
    // `skills/seo-google/references` excludes that whole subtree)
    const segs = r.split(path.sep);
    return exclude.includes(r) || segs.some(s => exclude.includes(s));
  };
  const compiled = [];
  for (const [name, rule] of Object.entries(cfg.customRegex)) {
    try { compiled.push({ name, severity: rule.severity, re: new RegExp(rule.pattern, 'g') }); }
    catch { log(`warn: rule '${name}' has invalid pattern — skipped`); }
  }
  const walk = (d) => {
    let entries;
    try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const p = path.join(d, e.name);
      if (isExcluded(p)) continue;
      if (e.isDirectory()) { walk(p); continue; }
      if (!e.isFile()) continue;
      let size;
      try { size = fs.statSync(p).size; } catch { continue; }
      if (size > MAX_SCAN_FILE_BYTES) continue;
      let buf;
      try { buf = fs.readFileSync(p); } catch { continue; }
      if (buf.subarray(0, 8192).includes(0)) continue; // binary: NUL byte in first 8 KB
      const content = buf.toString('utf8');
      for (const { name, severity, re } of compiled) {
        re.lastIndex = 0;
        let m;
        while ((m = re.exec(content)) !== null) {
          // compute line number
          const before = content.slice(0, m.index);
          const line = before.split('\n').length;
          findings.push({
            engine: 'regex',
            severity,
            rule: name,
            file: path.relative(dir, p),
            line,
            match: m[0].slice(0, 8) + '…(redacted)',
            message: `custom rule '${name}' matched`,
          });
          if (m[0].length === 0) re.lastIndex++; // zero-length match: advance or we loop forever
        }
      }
    }
  };
  walk(dir);
}

// ---------- advisory engine (GitHub repo security advisories + OSV) ----------
//
// npm audit's database lags fresh advisories: a repo can publish a GHSA that
// npm audit and OSV have not ingested yet (e.g. next@16.4.6 was hit by 8
// advisories published 2026-12-15, none of them reported by `npm audit --json`
// or OSV /v1/query). Two zero-dependency, fetch-only sources close the gap:
//   A. GET /repos/<owner>/<repo>/security-advisories — the authoritative
//      same-day feed for every DIRECT dep's own repository and every
//      transitive non-dev package's repository (resolved via local
//      node_modules or the npm registry; one call per unique repo).
//   B. POST /v1/querybatch — OSV for ALL locked packages (transitive + dev).
// Repo-advisory matches honour `patched_versions`: an installed version at or
// after a listed fixed release is not flagged even when the advisory's
// `vulnerable_version_range` is open-ended (`>= 16.0.0` + patched `16.3.?`).
// Findings are deduped internally, against npm-audit's findings, and honour
// cfg.ignoreVulns.

const ADVISORY_TIMEOUT_MS = 8000;
const REGISTRY_TIMEOUT_MS = 6000; // npm registry lookup (transitive repo resolution)
const ADVISORY_CONCURRENCY = 6;   // bounded parallel lookups (registry + repo advisories)
const MAX_REPO_LOOKUPS = 300;     // unique repo slugs queried per run (direct deps always included)
const MAX_OSV_DETAIL_LOOKUPS = 250; // OSV querybatch returns ids only; cap hydrations

// SECflow severities are critical|high|warning|info — same mapping npm audit gets.
function mapAdvisorySeverity(sev) {
  const s = String(sev || '').toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'high') return 'high';
  return 'warning'; // medium / moderate / low / unknown
}

// ---- zero-dependency semver matcher (range syntax used by GHSA + OSV) ----

function parseVersion(input) {
  if (typeof input !== 'string') return null;
  const m = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(input.trim());
  if (!m) return null;
  return {
    major: +m[1],
    minor: m[2] === undefined ? 0 : +m[2],
    patch: m[3] === undefined ? 0 : +m[3],
    pre: m[4] ? m[4].split('.') : [],
  };
}

// Like parseVersion but missing / x / * / ? components come back null so the
// caller can tell `16` from `16.0.0` (x-ranges, ~, ^, hyphens).
function parsePartialVersion(input) {
  if (typeof input !== 'string') return null;
  const m = /^v?(\d+|x|\*|\?)(?:\.(\d+|x|\*|\?))?(?:\.(\d+|x|\*|\?))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/i.exec(input.trim());
  if (!m) return null;
  const num = (s) => (s === undefined || /^(x|\*|\?)$/i.test(s) ? null : parseInt(s, 10));
  return { major: num(m[1]), minor: num(m[2]), patch: num(m[3]), pre: m[4] ? m[4].split('.') : [] };
}

function comparePrereleaseId(a, b) {
  const an = /^\d+$/.test(a), bn = /^\d+$/.test(b);
  if (an && bn) return Math.sign(Number(a) - Number(b));
  if (an) return -1; // numeric identifiers sort below alphanumeric ones
  if (bn) return 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareVersions(a, b) {
  for (const k of ['major', 'minor', 'patch']) {
    if (a[k] !== b[k]) return a[k] < b[k] ? -1 : 1;
  }
  if (!a.pre.length && !b.pre.length) return 0;
  if (!a.pre.length) return 1;  // a release sorts above any prerelease of it
  if (!b.pre.length) return -1;
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    if (a.pre[i] === undefined) return -1;
    if (b.pre[i] === undefined) return 1;
    const c = comparePrereleaseId(a.pre[i], b.pre[i]);
    if (c !== 0) return c;
  }
  return 0;
}

const ver = (major, minor, patch, pre = []) => ({ major, minor, patch, pre });

// Expand one comparator (`^1.2.3`, `>= 1.0.0`, `16.x`, `*`) into primitive
// comparators that are ANDed together.
function expandComparator(op, p) {
  const { major, minor, patch, pre } = p;
  const isAny = major === null;
  switch (op) {
    case '=': // bare version, x-range or `=`
      if (isAny) return [{ op: 'any' }];
      if (minor === null) return [{ op: '>=', version: ver(major, 0, 0) }, { op: '<', version: ver(major + 1, 0, 0) }];
      if (patch === null) return [{ op: '>=', version: ver(major, minor, 0) }, { op: '<', version: ver(major, minor + 1, 0) }];
      return [{ op: '=', version: ver(major, minor, patch, pre) }];
    case '~': // patch-level changes
      if (isAny) return [{ op: 'any' }];
      if (minor === null) return [{ op: '>=', version: ver(major, 0, 0) }, { op: '<', version: ver(major + 1, 0, 0) }];
      return [{ op: '>=', version: ver(major, minor, patch === null ? 0 : patch, pre) }, { op: '<', version: ver(major, minor + 1, 0) }];
    case '^': { // compatible with: keep the left-most non-zero component
      if (isAny) return [{ op: 'any' }];
      const lo = ver(major, minor === null ? 0 : minor, patch === null ? 0 : patch, pre);
      let hi;
      if (major > 0) hi = ver(major + 1, 0, 0);
      else if (minor === null) hi = ver(1, 0, 0);
      else if (minor > 0) hi = ver(0, minor + 1, 0);
      else if (patch === null) hi = ver(0, 1, 0);
      else hi = ver(0, 0, patch + 1);
      return [{ op: '>=', version: lo }, { op: '<', version: hi }];
    }
    case '>':
      if (isAny) return [{ op: 'none' }];
      if (minor === null) return [{ op: '>=', version: ver(major + 1, 0, 0) }];
      if (patch === null) return [{ op: '>=', version: ver(major, minor + 1, 0) }];
      return [{ op: '>', version: ver(major, minor, patch, pre) }];
    case '>=':
      if (isAny) return [{ op: 'any' }];
      return [{ op: '>=', version: ver(major, minor === null ? 0 : minor, patch === null ? 0 : patch, pre) }];
    case '<':
      if (isAny) return [{ op: 'none' }];
      return [{ op: '<', version: ver(major, minor === null ? 0 : minor, patch === null ? 0 : patch, pre) }];
    case '<=':
      if (isAny) return [{ op: 'any' }];
      if (minor === null) return [{ op: '<', version: ver(major + 1, 0, 0) }];
      if (patch === null) return [{ op: '<', version: ver(major, minor + 1, 0) }];
      return [{ op: '<=', version: ver(major, minor, patch, pre) }];
  }
  return null;
}

// One OR-alternative ("`>= 16.0.0, < 16.5.2`", "`0.5.0 - 0.5.1`", "`16.x`") →
// list of comparators that must ALL hold. Returns null when unparseable.
function parseComparatorSet(alt) {
  const comps = [];
  const text = alt.trim();
  if (!text) return comps;
  // hyphen range: `1.2.3 - 2.3.4` (spaces around the dash; prerelease dashes stay intact)
  const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(text);
  if (hyphen) {
    const lo = parsePartialVersion(hyphen[1]);
    const hi = parsePartialVersion(hyphen[2]);
    if (!lo || !hi) return null;
    if (lo.major !== null) comps.push({ op: '>=', version: ver(lo.major, lo.minor === null ? 0 : lo.minor, lo.patch === null ? 0 : lo.patch, lo.pre) });
    if (hi.major !== null) {
      if (hi.minor === null) comps.push({ op: '<', version: ver(hi.major + 1, 0, 0) });
      else if (hi.patch === null) comps.push({ op: '<', version: ver(hi.major, hi.minor + 1, 0) });
      else comps.push({ op: '<=', version: ver(hi.major, hi.minor, hi.patch, hi.pre) });
    }
    return comps;
  }
  // commas and the `and` keyword separate comparators; so does whitespace
  const tokens = text.replace(/,/g, ' ').replace(/\band\b/g, ' ').split(/\s+/).filter(Boolean);
  for (let i = 0; i < tokens.length; i++) {
    let tok = tokens[i];
    // GHSA ranges occasionally carry `=>` / `=<` typos
    tok = tok.replace(/^=>/, '>=').replace(/^=</, '<=');
    // operator separated from its version by a space: `> 16.0.0 <= 16.4.0`
    if (/^(>=|<=|>|<|=|~|\^)$/.test(tok)) {
      if (i + 1 >= tokens.length) return null;
      tok += tokens[++i];
    }
    const m = /^(>=|<=|>|<|=|~|\^)?(.*)$/.exec(tok);
    const partial = parsePartialVersion(m[2]);
    if (!partial) return null;
    const expanded = expandComparator(m[1] || '=', partial);
    if (!expanded) return null;
    comps.push(...expanded);
  }
  return comps;
}

function testComparator(v, c) {
  if (c.op === 'any') return true;
  if (c.op === 'none') return false;
  const cmp = compareVersions(v, c.version);
  switch (c.op) {
    case '=': return cmp === 0;
    case '>': return cmp > 0;
    case '>=': return cmp >= 0;
    case '<': return cmp < 0;
    case '<=': return cmp <= 0;
  }
  return false;
}

// Does `version` satisfy the npm range `range`? Supports `||` OR, comma /
// whitespace / `and` AND, comparators (>=, >, <=, <, =), bare versions, `~`,
// `^`, x-ranges (`*`, `16.x`, `16.5`, `16.5.x`) and hyphen ranges.
function satisfiesRange(version, range) {
  const v = parseVersion(version);
  if (!v) return false;
  const raw = typeof range === 'string' ? range.trim() : '';
  if (!raw) return true;
  for (const alt of raw.split('||')) {
    const comps = parseComparatorSet(alt);
    if (!comps || !comps.length) continue;
    if (comps.every(c => testComparator(v, c))) return true;
  }
  return false;
}

// ---- OSV severity / fixed-version helpers ----

// CVSS v3.x base score from a vector string (OSV stores vectors, not numbers).
function cvssV3BaseScore(vector) {
  if (typeof vector !== 'string' || !/^CVSS:3\.[01]\//.test(vector.trim())) return null;
  const parts = {};
  for (const seg of vector.trim().split('/').slice(1)) {
    const i = seg.indexOf(':');
    if (i > 0) parts[seg.slice(0, i)] = seg.slice(i + 1);
  }
  const av = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[parts.AV];
  const ac = { L: 0.77, H: 0.44 }[parts.AC];
  const ui = { N: 0.85, R: 0.62 }[parts.UI];
  const changed = parts.S === 'C';
  const pr = parts.PR === 'N' ? 0.85
    : parts.PR === 'L' ? (changed ? 0.68 : 0.62)
    : parts.PR === 'H' ? (changed ? 0.5 : 0.27)
    : undefined;
  const conf = { H: 0.56, L: 0.22, N: 0 }[parts.C];
  const integ = { H: 0.56, L: 0.22, N: 0 }[parts.I];
  const avail = { H: 0.56, L: 0.22, N: 0 }[parts.A];
  if ([av, ac, ui, pr, conf, integ, avail].some(x => x === undefined)) return null;
  const iss = 1 - (1 - conf) * (1 - integ) * (1 - avail);
  const impact = changed
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av * ac * pr * ui;
  const raw = changed ? Math.min(1.08 * (impact + exploitability), 10) : Math.min(impact + exploitability, 10);
  return Math.ceil(raw * 10) / 10;
}

function cvssScore(v) {
  let best = null;
  for (const s of (Array.isArray(v.severity) ? v.severity : [])) {
    if (!s) continue;
    let score = null;
    if (typeof s.score === 'number') score = s.score;
    else if (typeof s.score === 'string') {
      const trimmed = s.score.trim();
      score = /^\d+(\.\d+)?$/.test(trimmed) ? parseFloat(trimmed) : cvssV3BaseScore(trimmed);
    }
    if (typeof score === 'number' && Number.isFinite(score) && (best === null || score > best)) best = score;
  }
  return best;
}

// database_specific.severity wins; otherwise derive from CVSS (>=9 critical,
// >=7 high, else warning); otherwise warning.
function osvSeverity(v) {
  const raw = v.database_specific && typeof v.database_specific.severity === 'string'
    ? v.database_specific.severity.toUpperCase() : '';
  if (raw === 'CRITICAL') return { severity: 'critical', label: 'critical' };
  if (raw === 'HIGH') return { severity: 'high', label: 'high' };
  if (raw === 'MODERATE' || raw === 'MEDIUM' || raw === 'LOW') return { severity: 'warning', label: raw.toLowerCase() };
  const score = cvssScore(v);
  if (score !== null) {
    if (score >= 9) return { severity: 'critical', label: `CVSS ${score}` };
    if (score >= 7) return { severity: 'high', label: `CVSS ${score}` };
    return { severity: 'warning', label: `CVSS ${score}` };
  }
  return { severity: 'warning', label: 'unknown' };
}

// Fixed version = last `fixed` event in the affected ranges for this package.
function osvFixedVersion(v, name) {
  let fixed = null;
  for (const a of (Array.isArray(v.affected) ? v.affected : [])) {
    const pkg = a && a.package;
    if (pkg && pkg.ecosystem && pkg.ecosystem !== 'npm') continue;
    if (pkg && pkg.name && name && pkg.name !== name) continue;
    for (const range of (Array.isArray(a.ranges) ? a.ranges : [])) {
      for (const ev of (Array.isArray(range.events) ? range.events : [])) {
        if (ev && ev.fixed) fixed = ev.fixed;
      }
    }
  }
  return fixed;
}

// OSV querybatch only returns { id, modified } for each hit — details (summary,
// severity, affected ranges, aliases) need one /v1/vulns/<id> lookup each.
function osvHasDetails(v) {
  return v.summary !== undefined || Array.isArray(v.affected) || Array.isArray(v.aliases)
    || v.severity !== undefined || v.database_specific !== undefined;
}

// ---- repo slug / installed version resolution ----

// Normalize `git+https://github.com/o/r.git`, `https://github.com/o/r`,
// `git://github.com/o/r.git`, `git@github.com:o/r.git`, `github:o/r`, `o/r`
// → `o/r`. Non-GitHub / unparseable repos return null.
function normalizeRepoSlug(repo) {
  let url = '';
  if (typeof repo === 'string') url = repo;
  else if (repo && typeof repo === 'object' && typeof repo.url === 'string') url = repo.url;
  url = String(url || '').trim().replace(/[#?].*$/, '').replace(/\/+$/, '');
  if (!url) return null;
  let m = /^(?:github:)?([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?$/.exec(url);
  if (m) return `${m[1]}/${m[2]}`;
  m = /^(?:git\+)?(?:https?|git|ssh):\/\/(?:[^@/]+@)?(?:www\.)?github\.com[:/](.+)$/i.exec(url)
    || /^git@github\.com:(.+)$/i.exec(url);
  if (m) {
    const parts = m[1].replace(/^\/+/, '').split('/').filter(Boolean);
    if (parts.length >= 2) return `${parts[0]}/${parts[1].replace(/\.git$/i, '')}`;
  }
  return null;
}

// ---- pnpm lockfile (pnpm-lock.yaml) ----
//
// Two shapes are supported:
//   v9+ (pnpm 9/10): `importers:` root `.` maps dependencies/devDependencies/
//     optionalDependencies to `version: 1.2.3(peer@...)(...)`, and
//     `packages:` / `snapshots:` keys are `name@version(peer@...)` (scoped
//     names quoted: `'@scope/name@1.2.3(peer@1.0.0)'`).
//   v6 / legacy: root `dependencies:` etc. at top level and `packages:` keys
//     are path-like `/name@1.2.3` or `/@scope/name/1.2.3`.
// Peer suffixes (`(...)` and legacy `_peer@...`) are stripped from versions.
// Local-only specs (`link:`, `file:`, `workspace:`) are skipped. pnpm does not
// reliably flag dev-only packages, so the advisory engine includes all locked
// packages (dev included); the 300-unique-repo cap still applies.

function stripYamlQuotes(value) {
  const s = String(value === undefined || value === null ? '' : value).trim();
  if (s.length >= 2 && ((s[0] === "'" && s[s.length - 1] === "'") || (s[0] === '"' && s[s.length - 1] === '"'))) {
    return s.slice(1, -1);
  }
  return s;
}

// Single YAML mapping line → { indent, key, rest }; null for comments/non-entries.
function parseYamlEntry(line) {
  const indent = (/^ */.exec(line) || [''])[0].length;
  const body = line.slice(indent);
  if (!body || body.startsWith('#')) return null;
  if (body[0] === "'" || body[0] === '"') {
    const quote = body[0];
    const end = body.indexOf(quote, 1);
    if (end < 0) return null;
    const after = body.slice(end + 1);
    const colon = after.indexOf(':');
    if (colon < 0 || after.slice(0, colon).trim() !== '') return null;
    return { indent, key: body.slice(1, end), rest: after.slice(colon + 1).trim() };
  }
  const colon = body.indexOf(':');
  if (colon < 0) return null;
  return { indent, key: body.slice(0, colon).trim(), rest: body.slice(colon + 1).trim() };
}

function isSemverLike(v) {
  return typeof v === 'string' && /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(v);
}

// Pull one field out of a YAML inline map: `{specifier: ^1.0.0, version: 1.2.3(peer)}`.
function yamlInlineField(mapText, field) {
  const re = new RegExp(`(?:^|[,{]\\s*)${field}:\\s*(?:"([^"]*)"|'([^']*)'|([^,}]+))`);
  const m = re.exec(mapText);
  if (!m) return null;
  const raw = m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3];
  return raw === undefined ? null : String(raw).trim();
}

// pnpm package key → { name, version } or null (skips non-semver / linked keys).
// Handles `name@1.2.3(...)`, `'@scope/name@1.2.3(...)'`, legacy
// `/name@1.2.3`, `/name/1.2.3`, `/@scope/name/1.2.3` and `_peer@...` suffixes.
function parsePnpmPackageKey(rawKey) {
  let key = stripYamlQuotes(rawKey);
  if (!key) return null;
  if (key.startsWith('/')) key = key.slice(1);
  const paren = key.indexOf('(');
  if (paren >= 0) key = key.slice(0, paren);
  let m;
  if ((m = /^(@[^/]+\/[^@]+)@(\d+\.\d+\.\d+.*)$/.exec(key))
    || (m = /^([^@/]+)@(\d+\.\d+\.\d+.*)$/.exec(key))
    || (m = /^(@[^/]+\/[^/]+)\/(\d+\.\d+\.\d+.*)$/.exec(key))
    || (m = /^([^/]+)\/(\d+\.\d+\.\d+.*)$/.exec(key))) {
    const name = m[1];
    let version = m[2];
    const underscore = version.indexOf('_');
    if (underscore >= 0) version = version.slice(0, underscore); // legacy peer suffix
    if (name && isSemverLike(version)) return { name, version };
  }
  return null;
}

// Importer / root dependency version scalar → base semver, or null for
// `link:`/`file:`/`workspace:` / non-semver values.
function normalizePnpmSpecVersion(raw) {
  let s = stripYamlQuotes(raw);
  if (!s) return null;
  if (/^(link|file|workspace):/i.test(s)) return null;
  const paren = s.indexOf('(');
  if (paren >= 0) s = s.slice(0, paren); // peer suffix
  const underscore = s.indexOf('_');
  if (underscore >= 0) s = s.slice(0, underscore); // legacy peer suffix
  return isSemverLike(s) ? s : null;
}

// Returns null when the repo has no pnpm-lock.yaml; otherwise:
//   packages:  Map<name, Set<version>>  (all locked packages, transitive + dev)
//   importers: Map<name, version>      (root importer '.' direct deps)
function readPnpmLock(dir) {
  const file = path.join(dir, 'pnpm-lock.yaml');
  if (!fs.existsSync(file)) return null;
  let raw;
  try { raw = fs.readFileSync(file, 'utf8'); } catch { return null; }
  const packages = new Map();
  const importers = new Map();
  const addPackage = (name, version) => {
    if (!name || !version) return;
    let set = packages.get(name);
    if (!set) { set = new Set(); packages.set(name, set); }
    set.add(version);
  };
  const addImporter = (name, version) => {
    if (!name || !version) return;
    if (!importers.has(name)) importers.set(name, version);
  };

  const DEP_SECTIONS = new Set(['dependencies', 'devDependencies', 'optionalDependencies']);
  const TOP_SECTIONS = new Set(['importers', 'packages', 'snapshots', ...DEP_SECTIONS]);
  let top = null;
  let importerIndent = null;
  let rootImporter = false;
  let inRootDeps = false;
  let depSectionIndent = null;
  let entryIndent = null;
  let pkgIndent = null;
  let pending = null;

  const commitPending = () => {
    if (!pending) return;
    const p = pending;
    pending = null;
    if (!p.name) return;
    const spec = stripYamlQuotes(p.specifier);
    if (spec && /^(link|file|workspace):/i.test(spec)) return;
    const v = normalizePnpmSpecVersion(p.version);
    if (v) addImporter(p.name, v);
  };

  const handleImporterEntry = (indent, name, rest) => {
    if (!rest || rest === '{}') {
      pending = { name, specifier: null, version: null, indent };
      return;
    }
    let versionRaw;
    let specifier = null;
    if (rest.startsWith('{')) {
      versionRaw = yamlInlineField(rest, 'version');
      specifier = yamlInlineField(rest, 'specifier');
    } else {
      versionRaw = rest;
    }
    if (specifier && /^(link|file|workspace):/i.test(specifier)) return;
    const v = normalizePnpmSpecVersion(versionRaw);
    if (v) addImporter(name, v);
  };

  const lines = raw.split(/\r?\n/);
  for (const line of lines) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const parsed = parseYamlEntry(line);
    if (!parsed) continue;
    const { indent, key, rest } = parsed;
    const plainKey = stripYamlQuotes(key);

    if (indent === 0) {
      commitPending();
      importerIndent = null;
      rootImporter = false;
      inRootDeps = false;
      depSectionIndent = null;
      entryIndent = null;
      pkgIndent = null;
      top = TOP_SECTIONS.has(plainKey) ? plainKey : null;
      if (top && DEP_SECTIONS.has(top)) {
        // v6 / legacy lockfiles keep root direct deps at top level.
        rootImporter = true;
        inRootDeps = true;
        depSectionIndent = 0;
      }
      continue;
    }

    if (top === 'importers') {
      if (importerIndent === null) importerIndent = indent;
      if (indent === importerIndent) {
        commitPending();
        rootImporter = plainKey === '.';
        inRootDeps = false;
        depSectionIndent = null;
        entryIndent = null;
        continue;
      }
      if (!rootImporter) continue;
      if (!inRootDeps) {
        if (DEP_SECTIONS.has(plainKey) && indent > importerIndent) {
          inRootDeps = true;
          depSectionIndent = indent;
          entryIndent = null;
        }
        continue;
      }
      if (indent <= depSectionIndent) {
        commitPending();
        if (DEP_SECTIONS.has(plainKey) && indent === depSectionIndent) {
          entryIndent = null;
        } else {
          inRootDeps = false;
          depSectionIndent = null;
          entryIndent = null;
        }
        continue;
      }
      if (entryIndent === null) entryIndent = indent;
      if (indent === entryIndent) {
        commitPending();
        handleImporterEntry(indent, plainKey, rest);
      } else if (indent > entryIndent && pending) {
        if (plainKey === 'version') pending.version = rest;
        else if (plainKey === 'specifier') pending.specifier = rest;
      }
      continue;
    }

    if (top === 'dependencies' || top === 'devDependencies' || top === 'optionalDependencies') {
      if (entryIndent === null) entryIndent = indent;
      if (indent === entryIndent) {
        commitPending();
        handleImporterEntry(indent, plainKey, rest);
      } else if (indent > entryIndent && pending) {
        if (plainKey === 'version') pending.version = rest;
        else if (plainKey === 'specifier') pending.specifier = rest;
      }
      continue;
    }

    if (top === 'packages' || top === 'snapshots') {
      if (pkgIndent === null) pkgIndent = indent;
      if (indent === pkgIndent) {
        const pkg = parsePnpmPackageKey(plainKey);
        if (pkg) addPackage(pkg.name, pkg.version);
      }
      continue;
    }
  }
  commitPending();
  return { packages, importers };
}

// Recommended shape (package-lock v3): `packages["node_modules/<name>"].version`
// (prefer the top-level hoisted entry, walk nested `node_modules/...` keys
// too), then node_modules/<name>/package.json, then pnpm-lock root importer.
function resolveInstalledVersion(dir, name, lockPackages, pnpmLock) {
  const suffix = `node_modules/${name}`;
  if (lockPackages) {
    let nested = null;
    for (const [key, entry] of Object.entries(lockPackages)) {
      if (!entry || typeof entry !== 'object' || !entry.version) continue;
      if (key === suffix) return entry.version;
      if (!nested && key.endsWith(suffix)) nested = entry.version;
    }
    if (nested) return nested;
  }
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'node_modules', ...name.split('/'), 'package.json'), 'utf8'));
    if (pkg && pkg.version) return pkg.version;
  } catch { /* not installed */ }
  const pnpm = pnpmLock !== undefined ? pnpmLock : readPnpmLock(dir);
  if (pnpm && pnpm.importers && pnpm.importers.has(name)) return pnpm.importers.get(name);
  return null;
}

async function fetchJson(url, opts = {}) {
  const { timeoutMs = ADVISORY_TIMEOUT_MS, ...fetchOpts } = opts;
  const res = await fetch(url, { ...fetchOpts, signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) {
    const err = new Error(`HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

// Repository slug for a package: local node_modules/<name>/package.json →
// `repository`, else `<registry>/<name>/latest` → `repository`. Transitive
// resolution uses a 6s registry timeout and ignores lookup errors silently
// (`quiet`) so a big lockfile doesn't spam warnings.
async function resolveRepoSlug(dir, name, registryCache, opts = {}) {
  const quiet = opts.quiet === true;
  const timeoutMs = opts.timeoutMs || ADVISORY_TIMEOUT_MS;
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'node_modules', ...name.split('/'), 'package.json'), 'utf8'));
    const slug = normalizeRepoSlug(pkg && pkg.repository);
    if (slug) return slug;
  } catch { /* not installed locally */ }
  if (!registryCache.has(name)) {
    const base = process.env.SECFLOW_NPM_REGISTRY || 'https://registry.npmjs.org';
    let slug = null;
    try {
      const meta = await fetchJson(`${base}/${name}/latest`, { timeoutMs });
      slug = normalizeRepoSlug(meta && meta.repository);
    } catch (e) {
      if (!quiet) log(`warn: advisory: npm registry lookup failed for ${name} (${(e && e.message) || e})`);
    }
    registryCache.set(name, slug);
  }
  return registryCache.get(name);
}

// Per-repo cache: each repository's advisory list is fetched once per run.
// A 403/429 carrying GitHub rate-limit headers (`x-ratelimit-remaining: 0` or
// `retry-after`) sets state.hit so the caller stops issuing further repo
// lookups; a bare 403/429 keeps the historical per-repo warning and continues.
function fetchRepoAdvisories(slug, cache, state) {
  if (cache.has(slug)) return cache.get(slug);
  const p = (async () => {
    const base = process.env.SECFLOW_GITHUB_API || 'https://api.github.com';
    const headers = { 'User-Agent': 'secflow', Accept: 'application/vnd.github+json' };
    const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
    if (token) headers.Authorization = `Bearer ${token}`;
    try {
      const res = await fetch(`${base}/repos/${slug}/security-advisories?per_page=100`, {
        headers,
        signal: AbortSignal.timeout(ADVISORY_TIMEOUT_MS),
      });
      if (res.status === 403 || res.status === 429) {
        const remaining = res.headers.get('x-ratelimit-remaining');
        const retryAfter = res.headers.get('retry-after');
        if (remaining === '0' || retryAfter !== null) {
          if (state) state.hit = true;
          return [];
        }
        log(`warn: advisory: GitHub rate-limited (${res.status}) for ${slug} — set GITHUB_TOKEN for higher limits`);
        return [];
      }
      if (!res.ok) {
        log(`warn: advisory: GitHub ${res.status} for ${slug}`);
        return [];
      }
      const data = await res.json();
      return Array.isArray(data) ? data : [];
    } catch (e) {
      log(`warn: advisory: GitHub fetch failed for ${slug} (${(e && e.message) || e})`);
      return [];
    }
  })();
  cache.set(slug, p);
  return p;
}

// ---- OSV batch ----

// Every locked package (transitive + dev): package-lock v3 `packages` entries
// with a node_modules path and a version. `link` entries point at local paths.
function lockedPackages(lockPackages) {
  const out = new Map(); // `${name}@${version}` → { name, version }
  for (const [key, entry] of Object.entries(lockPackages || {})) {
    const idx = key.lastIndexOf('node_modules/');
    if (idx < 0) continue; // "" (root project) etc.
    if (!entry || typeof entry !== 'object' || !entry.version || entry.link) continue;
    const name = key.slice(idx + 'node_modules/'.length);
    if (!name || name.includes('node_modules/')) continue;
    const version = entry.version;
    if (!out.has(`${name}@${version}`)) out.set(`${name}@${version}`, { name, version });
  }
  return [...out.values()];
}

// pnpm lock: every locked package (packages + snapshots, dev included) for the
// OSV batch; readPnpmLock already deduped name@version via Map<name, Set>.
function lockedPnpmPackages(pnpmLock) {
  const out = [];
  if (!pnpmLock || !pnpmLock.packages) return out;
  for (const [name, versions] of pnpmLock.packages) {
    for (const version of versions) out.push({ name, version });
  }
  return out;
}

async function queryOsvBatch(pkgs) {
  const base = process.env.SECFLOW_OSV_API || 'https://api.osv.dev';
  const out = [];
  for (let i = 0; i < pkgs.length; i += 1000) {
    const chunk = pkgs.slice(i, i + 1000);
    const queries = chunk.map(p => ({ package: { ecosystem: 'npm', name: p.name }, version: p.version }));
    let results = [];
    try {
      const res = await fetch(`${base}/v1/querybatch`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'User-Agent': 'secflow' },
        body: JSON.stringify({ queries }),
        signal: AbortSignal.timeout(ADVISORY_TIMEOUT_MS),
      });
      if (!res.ok) { log(`warn: advisory: OSV ${res.status} — batch skipped`); continue; }
      const data = await res.json();
      results = Array.isArray(data && data.results) ? data.results : [];
    } catch (e) {
      log(`warn: advisory: OSV fetch failed (${(e && e.message) || e}) — batch skipped`);
      continue;
    }
    // results[i] belongs to chunk[i]
    for (let j = 0; j < chunk.length; j++) {
      const r = results[j] || {};
      out.push({ pkg: chunk[j], vulns: Array.isArray(r.vulns) ? r.vulns : [] });
    }
  }
  return out;
}

async function fetchOsvVuln(id, cache) {
  if (cache.has(id)) return cache.get(id);
  const base = process.env.SECFLOW_OSV_API || 'https://api.osv.dev';
  let v = null;
  try {
    v = await fetchJson(`${base}/v1/vulns/${encodeURIComponent(id)}`);
  } catch (e) {
    log(`warn: advisory: OSV lookup failed for ${id} (${(e && e.message) || e})`);
  }
  cache.set(id, v);
  return v;
}

async function mapWithConcurrency(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

// ---- finding ids / dedupe ----

function advisoryIdsFromGithub(adv) {
  const ids = [adv.ghsa_id, adv.cve_id];
  for (const ident of (Array.isArray(adv.identifiers) ? adv.identifiers : [])) {
    if (ident && typeof ident.value === 'string') ids.push(ident.value);
  }
  return ids.filter(Boolean);
}

// Stable identity for dedupe: prefer the GHSA id, else CVE, else whatever id
// the source gave (OSV ids may be PYSEC-*/OSV-*, with aliases carrying GHSA/CVE).
function advisoryAnchorId(ids) {
  const norm = (ids || []).filter(Boolean).map(x => String(x).toUpperCase());
  return norm.find(x => x.startsWith('GHSA-'))
    || norm.find(x => x.startsWith('CVE-'))
    || norm[0]
    || '';
}

// Advisory targets: direct deps first (dependencies + devDependencies +
// optionalDependencies — the v0.5.0 behavior), then **transitive non-dev**
// packages from package-lock `packages` entries (`dev !== true`, version
// present, not the root "" entry, not a `link`). Dev-only transitive deps are
// intentionally skipped: they are not shipped and rarely relevant. `seen`
// keys on `name@version` so a direct dep is never repeated as transitive while
// a nested copy at a different version stays covered.
//
// When there is no package-lock.json, a `pnpm-lock.yaml` is used instead:
// direct versions resolve from `node_modules` then the root importer `.`;
// transitive targets are every package in `packages:` / `snapshots:` (pnpm
// does not reliably flag dev-only packages, so all are included). If both
// lockfiles exist, package-lock wins (no merge).
function advisoryTargets(dir, pkgJson, lockPackages, pnpmLock) {
  const targets = [];
  const seen = new Set();
  const add = (name, version, direct) => {
    if (!name || !version) return;
    const key = `${name}@${version}`;
    if (seen.has(key)) return;
    seen.add(key);
    targets.push({ name, version, direct });
  };
  const pnpm = !lockPackages ? (pnpmLock !== undefined ? pnpmLock : readPnpmLock(dir)) : null;
  const directNames = new Set();
  for (const section of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    const deps = pkgJson[section];
    if (!deps || typeof deps !== 'object') continue;
    for (const [name, spec] of Object.entries(deps)) {
      if (directNames.has(name)) continue;
      if (typeof spec === 'string' && /^(file|link|workspace):/i.test(spec)) continue; // local-only spec
      directNames.add(name);
      add(name, resolveInstalledVersion(dir, name, lockPackages, pnpm), true);
    }
  }
  if (pnpm) {
    for (const [name, versions] of pnpm.packages) {
      for (const version of versions) add(name, version, false);
    }
    return targets;
  }
  for (const [key, entry] of Object.entries(lockPackages || {})) {
    if (!key || !entry || typeof entry !== 'object') continue;
    if (entry.dev === true || entry.link === true || !entry.version) continue;
    const idx = key.lastIndexOf('node_modules/');
    if (idx < 0) continue; // root "" entry and workspace paths are not registry packages
    const name = entry.name || key.slice(idx + 'node_modules/'.length);
    if (!name) continue;
    add(name, entry.version, false);
  }
  return targets;
}

// GitHub repo advisories pair an often open-ended `vulnerable_version_range`
// (e.g. `>= 16.0.0`) with the fixed releases in `patched_versions`
// (`16.3.?`, `15.5.14, 16.1.7`, `>= 14.0.2`, `≤15.0.4 and ≥15.2.0`). Matching
// only the range flags every later, already-patched release, so an installed
// version at/after a listed patch is treated as not vulnerable.
function patchedTokens(patched) {
  return String(patched || '')
    .replace(/≤/g, '<=').replace(/≥/g, '>=')
    .replace(/\band\b/gi, ',')
    .split(/[,\n;]|\|\|/)
    .map(t => t.trim())
    .filter(t => t && !/^(none|unpatched|n\/a)$/i.test(t));
}

// Is `version` cleared by a `patched_versions` (or `first_patched_version`)
// string? Comparator tokens (`>= 14.0.2`) are tested as ranges; concrete fixed
// releases (`16.5.2`, `16.3.?`, `15.0.7`) clear the installed version on the
// same release line, and any major newer than every listed fix is patched too.
function isPatchedVersion(version, patched) {
  const installed = parseVersion(version);
  if (!installed) return false;
  const tokens = patchedTokens(patched);
  if (!tokens.length) return false;
  let maxPatchedMajor = null;
  const floors = [];
  for (const tok of tokens) {
    if (/^(>=|<=|>|<|=|~|\^)/.test(tok)) {
      if (satisfiesRange(version, tok)) return true;
      continue;
    }
    if (/\s-\s/.test(tok)) { // hyphen range
      if (satisfiesRange(version, tok)) return true;
      continue;
    }
    const partial = parsePartialVersion(tok.replace(/^v/i, ''));
    if (!partial || partial.major === null) continue;
    floors.push(ver(partial.major, partial.minor === null ? 0 : partial.minor, partial.patch === null ? 0 : partial.patch, partial.pre));
    if (maxPatchedMajor === null || partial.major > maxPatchedMajor) maxPatchedMajor = partial.major;
  }
  if (maxPatchedMajor !== null && installed.major > maxPatchedMajor) return true; // newer line than any listed fix
  // Per-minor floor: a fix only clears versions on its own release line unless
  // the installed version is below a later fix on the same major. A lower-minor
  // fix (16.0.10) must not clear a still-vulnerable prerelease on a newer minor
  // (16.1.0-canary.17 vs 16.1.0-canary.19).
  const sameMajor = floors.filter(f => f.major === installed.major);
  if (!sameMajor.length) return false; // no listed fix on this major → not cleared
  const sameLine = sameMajor.filter(f => f.minor === installed.minor);
  if (sameLine.length) return !sameLine.some(f => compareVersions(f, installed) > 0);
  const higher = sameMajor.filter(f => f.minor > installed.minor);
  return !higher.some(f => compareVersions(f, installed) > 0);
}

// GitHub repo advisories publish open-ended multi-line ranges as a chain of
// lower bounds (`>= 13.3, >= 14, >=15, >=16`). `satisfiesRange` ANDs them into
// `>= 16`, so older affected lines never match; the chain is really an OR over
// release lines, i.e. the lowest lower bound. Ranges with an upper bound
// (`<` / `<=`) or an OR group are already precise and left untouched.
function normalizeRepoRange(range) {
  const raw = typeof range === 'string' ? range.trim() : '';
  if (!raw || raw.includes('<') || raw.includes('||')) return raw;
  const tokens = raw.replace(/\band\b/gi, ' ').replace(/,/g, ' ').split(/\s+/).filter(Boolean);
  if (!tokens.length) return raw;
  const bounds = [];
  for (let i = 0; i < tokens.length; i++) {
    let tok = tokens[i].replace(/^=>/, '>=');
    if (/^(>=|>)$/.test(tok)) {
      if (i + 1 >= tokens.length) return raw;
      tok += tokens[++i];
    }
    const m = /^(>=|>)(.+)$/.exec(tok);
    if (!m) return raw; // not a pure lower-bound chain (^, ~, x-range, bare)
    const v = parseVersion(m[2]);
    if (!v) return raw;
    bounds.push({ op: m[1], raw: m[2], v });
  }
  let lowest = bounds[0];
  for (const b of bounds) {
    const c = compareVersions(b.v, lowest.v);
    if (c < 0 || (c === 0 && b.op === '>=' && lowest.op === '>')) lowest = b;
  }
  return `${lowest.op} ${lowest.raw}`;
}

// Match one repo's advisory feed against an installed package. Sibling
// `vulnerabilities[]` entries of one advisory describe the same package's fix
// set, so patched versions are consolidated across every matching entry before
// deciding whether the installed version is cleared.
function matchRepoAdvisories(advisories, name, version, emit) {
  for (const adv of advisories) {
    if (!adv || adv.withdrawn_at != null) continue;
    const ids = advisoryIdsFromGithub(adv);
    const ghsa = adv.ghsa_id || advisoryAnchorId(ids) || 'advisory';
    const entries = (Array.isArray(adv.vulnerabilities) ? adv.vulnerabilities : [])
      .filter(vuln => vuln && vuln.package && vuln.package.ecosystem === 'npm' && vuln.package.name === name);
    if (!entries.length) continue;
    const consolidatedPatched = entries
      .map(vuln => vuln.patched_versions || vuln.first_patched_version || '')
      .filter(Boolean)
      .join(', ');
    let hit = null;
    for (const vuln of entries) {
      if (!satisfiesRange(version, normalizeRepoRange(vuln.vulnerable_version_range))) continue;
      if (isPatchedVersion(version, consolidatedPatched)) continue;
      hit = vuln;
      break;
    }
    if (!hit) continue;
    emit({
      anchor: advisoryAnchorId(ids) || ghsa,
      ids,
      name,
      version,
      severity: mapAdvisorySeverity(adv.severity),
      ruleId: ghsa,
      summary: adv.summary,
      message: `GitHub advisory ${ghsa} (${String(adv.severity || 'unknown').toLowerCase()}) affects ${name}@${version} (${hit.vulnerable_version_range}); fixed in ${hit.patched_versions || hit.first_patched_version || 'none'}. ${adv.html_url || ''}`.trim(),
    });
  }
}

async function scanAdvisory(dir, cfg, findings) {
  if (!cfg.engines.advisory) return;
  if (!fs.existsSync(path.join(dir, 'package.json'))) return;
  if (process.env.SECFLOW_NO_NETWORK === '1' || typeof fetch !== 'function') {
    log('advisory: skipped (offline — SECFLOW_NO_NETWORK=1 or fetch unavailable)');
    return;
  }
  let pkgJson;
  try { pkgJson = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')); }
  catch (e) { log(`warn: advisory: unreadable package.json (${e.message})`); return; }
  let lock = null;
  try { lock = JSON.parse(fs.readFileSync(path.join(dir, 'package-lock.json'), 'utf8')); } catch { /* no lockfile */ }
  const lockPackages = lock && lock.packages && typeof lock.packages === 'object' ? lock.packages : null;
  // package-lock wins when both lockfiles exist (no merge); otherwise pnpm.
  const pnpmLock = lockPackages ? null : readPnpmLock(dir);

  log('scan: advisory (GitHub repo advisories + OSV)');

  const ignored = new Set((cfg.ignoreVulns || []).map(s => String(s).trim().toUpperCase()).filter(Boolean));
  const seen = new Set(); // `${anchorId}|${name}@${version}`

  const emit = ({ anchor, ids, name, version, severity, ruleId, summary, message }) => {
    const norm = (ids || []).filter(Boolean).map(x => String(x).toUpperCase());
    if (ignored.size && norm.some(id => ignored.has(id))) return;          // ignoreVulns
    if (norm.some(id => npmAuditAdvisoryIds.has(id))) return;             // already reported by npm audit
    const key = `${String(anchor || '').toUpperCase()}|${name}@${version}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({
      engine: 'advisory',
      severity,
      rule: `${ruleId}: ${summary || 'security advisory'}`.slice(0, 200),
      file: 'package.json',
      line: 0,
      match: `${name}@${version}`,
      message,
    });
  };

  // ---- Source A: GitHub repository security advisories (direct deps +
  // transitive non-dev deps) ----
  const repoCache = new Map();
  const registryCache = new Map();
  const targets = advisoryTargets(dir, pkgJson, lockPackages, pnpmLock);
  const slugSeen = new Set();
  const repoSlugs = [];
  const recordSlug = (slug, force) => {
    if (!slug) return false;
    if (slugSeen.has(slug)) return true;
    if (!force && slugSeen.size >= MAX_REPO_LOOKUPS) return false;
    slugSeen.add(slug);
    repoSlugs.push(slug);
    return true;
  };

  // Direct deps first — always resolved and always included (never capped).
  for (const t of targets) {
    if (!t.direct) continue;
    const slug = await resolveRepoSlug(dir, t.name, registryCache);
    t.slug = slug || null;
    if (slug) recordSlug(slug, true);
  }

  // Transitive packages: bounded-concurrency repo resolution (local
  // node_modules → npm registry, 6s timeout, errors ignored) and a hard cap on
  // unique repos queried; anything beyond the cap is skipped with one warning.
  const transitive = targets.filter(t => !t.direct);
  let transNext = 0;
  let capHit = false;
  let capSkipped = 0;
  const transWorker = async () => {
    while (!capHit && slugSeen.size < MAX_REPO_LOOKUPS && transNext < transitive.length) {
      const t = transitive[transNext++];
      const slug = await resolveRepoSlug(dir, t.name, registryCache, { timeoutMs: REGISTRY_TIMEOUT_MS, quiet: true });
      if (!slug) { t.slug = null; continue; }
      if (recordSlug(slug)) t.slug = slug;
      else { t.slug = null; capHit = true; capSkipped++; }
    }
  };
  if (transitive.length && slugSeen.size < MAX_REPO_LOOKUPS) {
    const workers = Math.min(ADVISORY_CONCURRENCY, transitive.length);
    await Promise.all(Array.from({ length: workers }, transWorker));
  }
  if (slugSeen.size >= MAX_REPO_LOOKUPS) {
    const skipped = capSkipped + (transitive.length - transNext);
    if (skipped > 0) {
      log(`warn: advisory: repo lookup cap reached (${MAX_REPO_LOOKUPS} unique repos) — skipping remaining ${skipped} transitive package lookups`);
    }
  }

  // One advisories fetch per unique repo, bounded concurrency. A GitHub
  // rate-limit response stops further repo lookups (one warning); OSV below
  // still runs and reports.
  const repoAdvisories = new Map();
  const rlState = { hit: false };
  let repoNext = 0;
  let repoStarted = 0;
  const repoWorker = async () => {
    while (!rlState.hit && repoNext < repoSlugs.length) {
      const slug = repoSlugs[repoNext++];
      repoStarted++;
      repoAdvisories.set(slug, await fetchRepoAdvisories(slug, repoCache, rlState));
    }
  };
  if (repoSlugs.length) {
    const workers = Math.min(ADVISORY_CONCURRENCY, repoSlugs.length);
    await Promise.all(Array.from({ length: workers }, repoWorker));
  }
  if (rlState.hit) {
    const remaining = Math.max(repoSlugs.length - repoStarted, 0);
    log(`warn: advisory: GitHub API rate limit reached; skipping remaining ${remaining} unpinned repo lookups (set GITHUB_TOKEN for 5000/h)`);
  }

  for (const t of targets) {
    if (!t.slug) continue;
    const advisories = repoAdvisories.get(t.slug);
    if (!advisories || !advisories.length) continue;
    matchRepoAdvisories(advisories, t.name, t.version, emit);
  }

  // ---- Source B: OSV batch for all locked packages (transitive + dev) ----
  const pkgs = lockPackages ? lockedPackages(lockPackages) : lockedPnpmPackages(pnpmLock);
  if (!pkgs.length) return;
  const results = await queryOsvBatch(pkgs);
  const entries = [];
  const needIds = new Set();
  for (const { pkg, vulns } of results) {
    for (const v of vulns) {
      if (!v || !v.id) continue;
      if (osvHasDetails(v)) entries.push({ pkg, vuln: v });
      else needIds.add(v.id);
    }
  }
  const toHydrate = [...needIds];
  if (toHydrate.length) {
    const capped = toHydrate.slice(0, MAX_OSV_DETAIL_LOOKUPS);
    if (toHydrate.length > capped.length) {
      log(`warn: advisory: ${toHydrate.length} OSV advisories returned — detail lookups capped at ${MAX_OSV_DETAIL_LOOKUPS}`);
    }
    const cache = new Map();
    const details = await mapWithConcurrency(capped, 6, (id) => fetchOsvVuln(id, cache));
    const byId = new Map(capped.map((id, i) => [id, details[i]]));
    for (const { pkg, vulns } of results) {
      for (const v of vulns) {
        if (!v || !v.id || osvHasDetails(v)) continue;
        const full = byId.get(v.id);
        if (full) entries.push({ pkg, vuln: full });
      }
    }
  }
  for (const { pkg, vuln: v } of entries) {
    const ids = [v.id, ...(Array.isArray(v.aliases) ? v.aliases : [])];
    const sev = osvSeverity(v);
    const fixed = osvFixedVersion(v, pkg.name) || 'none';
    emit({
      anchor: advisoryAnchorId(ids) || String(v.id),
      ids,
      name: pkg.name,
      version: pkg.version,
      severity: sev.severity,
      ruleId: String(v.id),
      summary: v.summary,
      message: `OSV advisory ${v.id} (${sev.label}) affects ${pkg.name}@${pkg.version}; fixed in ${fixed}. https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`,
    });
  }
}

// ---------- report ----------

function dedupe(findings) {
  const seen = new Set();
  return findings.filter(f => {
    const k = `${f.engine}|${f.file}|${f.line}|${f.rule}|${f.match}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

const cell = (s) => String(s).replace(/\|/g, '\\|').replace(/[\r\n]+/g, ' ');

function generateReport(findings, cfg, dir) {
  const out = path.join(dir, '.secflow');
  fs.mkdirSync(out, { recursive: true });

  const bySeverity = { critical: [], high: [], warning: [], info: [] };
  for (const f of findings) {
    const s = bySeverity[f.severity] ? f.severity : 'warning';
    bySeverity[s].push(f);
  }
  const counts = Object.fromEntries(Object.entries(bySeverity).map(([k, v]) => [k, v.length]));
  const blocked = cfg.failOn.filter(s => (bySeverity[s] || []).length > 0);

  const lines = [];
  lines.push(`# secflow report — ${path.basename(dir)}`);
  lines.push('');
  lines.push(`> Generated ${new Date().toISOString()} — secflow v${VERSION}`);
  lines.push('');
  lines.push('## Summary');
  lines.push('');
  lines.push(`| Severity | Count |`);
  lines.push(`|----------|-------|`);
  for (const s of ['critical', 'high', 'warning', 'info']) {
    lines.push(`| **${s}** | ${bySeverity[s].length} |`);
  }
  lines.push(`| **Total** | **${findings.length}** |`);
  lines.push('');
  if (blocked.length) {
    lines.push(`> ⛔ **CI BLOCKED** — findings in: ${blocked.join(', ')}`);
  } else {
    lines.push(`> ✅ **CI PASS** — no findings at or above fail threshold (${cfg.failOn.join(', ')})`);
  }
  lines.push('');

  for (const sev of ['critical', 'high', 'warning', 'info']) {
    const items = bySeverity[sev];
    if (!items.length) continue;
    lines.push(`## ${sev.charAt(0).toUpperCase() + sev.slice(1)} (${items.length})`);
    lines.push('');
    lines.push('| # | Engine | Rule | File:Line | Match |');
    lines.push('|---|--------|------|-----------|-------|');
    items.forEach((f, i) => {
      lines.push(`| ${i + 1} | ${cell(f.engine)} | \`${cell(f.rule)}\` | \`${cell(f.file)}:${f.line}\` | \`${cell(f.match)}\` |`);
    });
    lines.push('');
    lines.push('### AI-ready fixes');
    lines.push('');
    for (const f of items) {
      lines.push(`**${cell(f.rule)}** — ${cell(f.file)}:${f.line}`);
      lines.push(`- ${cell(f.message)}`);
      lines.push(`- Prompt for your agent: "Fix the SECflow finding '${cell(f.rule)}' at ${cell(f.file)}:${f.line} — ${cell(f.message)}. Redact and rotate the secret, then re-run secflow scan."`);
      lines.push('');
    }
    lines.push('');
  }

  fs.writeFileSync(path.join(out, 'report.md'), lines.join('\n'));
  fs.writeFileSync(path.join(out, 'report.json'), JSON.stringify({ version: VERSION, generated: new Date().toISOString(), counts, blocked, findings }, null, 2));
  log(`report: ${path.join(out, 'report.md')}`);
  return { counts, blocked };
}

// ---------- commands ----------

// shared engine pipeline used by both cmdScan and cmdCi; mkdirs .secflow first
async function runEngines(dir, cfg, skip, findings) {
  fs.mkdirSync(path.join(dir, '.secflow'), { recursive: true });
  if (!skip.has('gitleaks')) await scanGitleaks(dir, cfg, findings);
  if (!skip.has('trivy')) await scanTrivy(dir, cfg, findings);
  if (!skip.has('npm')) await scanNpmAudit(dir, cfg, findings);
  // runs after npm audit so it can dedupe against the advisories npm reported
  if (!skip.has('advisory')) await scanAdvisory(dir, cfg, findings);
  if (!skip.has('regex')) scanRegex(dir, cfg, findings);
}

async function cmdScan(args) {
  let dir = args.path || '.';
  dir = path.resolve(dir);
  const skip = parseSkip(args);
  const cfg = loadConfig(dir);
  applyCliFailOn(args, cfg);
  const findings = [];

  // Archive previous report before running new scan (so verify can compare)
  const reportDir = path.join(dir, '.secflow');
  const reportPath = path.join(reportDir, 'report.json');
  const prevPath = path.join(reportDir, 'report-prev.json');
  if (fs.existsSync(reportPath)) {
    try {
      fs.copyFileSync(reportPath, prevPath);
    } catch { /* ignore */ }
  }

  await runEngines(dir, cfg, skip, findings);

  const deduped = dedupe(findings);

  // If --baseline flag, subtract accepted findings from results
  let baseline = null;
  let newFindings = deduped;
  if (args.baseline) {
    const bl = loadBaseline(dir);
    baseline = bl.baseline;
    newFindings = deduped.filter(f => !bl.baselineKeys.has(`${f.engine}|${f.file}|${f.line}|${f.rule}`));
    if (baseline) {
      log(`baseline: subtracting ${baseline.total_accepted || 0} accepted findings`);
    }
  }

  const { counts, blocked } = generateReport(newFindings, cfg, dir);

  if (blocked.length) process.exitCode = 1;
  if (args.json) {
    console.log(JSON.stringify({ version: VERSION, counts, blocked, findings: newFindings }, null, 2));
    return;
  }
  if (baseline) {
    console.log(`secflow scan complete: ${newFindings.length} new findings (${deduped.length} total, ${deduped.length - newFindings.length} accepted via baseline)`);
  } else {
    console.log(`secflow scan complete: ${deduped.length} findings (critical ${counts.critical}, high ${counts.high}, warning ${counts.warning}, info ${counts.info})`);
  }
  if (blocked.length) console.error(`FAIL: ${blocked.join(', ')} severity present — see .secflow/report.md`);
}

// Load baseline findings (if any) to subtract from scan results.
// Returns { baseline: object|null, baselineKeys: Set }
function loadBaseline(dir) {
  const baselinePath = path.join(dir, '.secflow', 'baseline.json');
  if (!fs.existsSync(baselinePath)) return { baseline: null, baselineKeys: new Set() };
  try {
    const baseline = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
    const baselineKeys = new Set((baseline.accepted || []).map(f => `${f.engine}|${f.file}|${f.line}|${f.rule}`));
    return { baseline, baselineKeys };
  } catch {
    return { baseline: null, baselineKeys: new Set() };
  }
}

function cmdReport(args) {
  const dir = path.resolve(args.path || '.');
  const p = path.join(dir, '.secflow', 'report.md');
  if (!fs.existsSync(p)) { console.error('no report — run `secflow scan` first'); process.exit(2); }
  console.log(fs.readFileSync(p, 'utf8'));
}

function cmdInit(args) {
  const dir = path.resolve(args.path || '.');
  const p = path.join(dir, 'secflow.yml');
  if (fs.existsSync(p)) { console.error(`already exists: ${p}`); process.exit(1); }
  fs.writeFileSync(p, `# secflow configuration (see https://github.com/imsankz/secflow)
engines:
  gitleaks: true
  trivy: false
  npmAudit: true
  advisory: true
  regex: true
failOn: critical, high
excludePaths: node_modules, .git, dist, build, .next, vendor, package-lock.json
# Advisory IDs to accept (suppresses the advisory and its transitive chain)
# ignoreVulns: GHSA-xxxx-xxxx-xxxx
`);
  console.log(`wrote ${p}`);
}

function cmdInstallHook(args) {
  const dir = path.resolve(args.path || '.');
  const hooksDir = path.join(dir, '.git', 'hooks');
  if (!fs.existsSync(hooksDir)) { console.error(`not a git repo: ${dir}`); process.exit(1); }
  const hookPath = path.join(hooksDir, 'pre-commit');
  const marker = '# secflow pre-commit';
  if (fs.existsSync(hookPath) && !fs.readFileSync(hookPath, 'utf8').includes(marker)) {
    const bak = hookPath + '.secflow-bak';
    fs.copyFileSync(hookPath, bak);
    log(`existing non-secflow pre-commit hook backed up to ${bak}`);
  }
  const script = `#!/bin/sh
# secflow pre-commit — gitleaks quick scan (fast, secrets only)
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks protect --staged --no-banner --redact 2>/dev/null
  exit $?
fi
exit 0
`;
  fs.writeFileSync(hookPath, script);
  fs.chmodSync(hookPath, 0o755);
  console.log(`installed pre-commit hook: ${hookPath}`);
}

// CI mode: same engine pipeline as scan, single summary line on stdout, exit 1 on block
async function cmdCi(args) {
  const dir = path.resolve(args.path || process.env.GITHUB_WORKSPACE || '.');
  const skip = parseSkip(args);
  const cfg = loadConfig(dir);
  applyCliFailOn(args, cfg);
  const findings = [];
  await runEngines(dir, cfg, skip, findings);
  const deduped = dedupe(findings);
  const { blocked } = generateReport(deduped, cfg, dir);
  console.log(`secflow ci: ${deduped.length} findings — ${blocked.length ? 'BLOCKED (' + blocked.join(',') + ')' : 'PASS'}`);
  if (blocked.length) process.exitCode = 1;
}

// Baseline: snapshot current findings as accepted/known-good.
// Future scans with --baseline flag will subtract these from "new findings" alerts.
function cmdBaseline(args) {
  const dir = path.resolve(args.path || '.');
  const reportPath = path.join(dir, '.secflow', 'report.json');
  if (!fs.existsSync(reportPath)) { console.error('no report — run `secflow scan` first'); process.exit(2); }

  const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
  const findings = report.findings || [];
  const timestamp = new Date().toISOString();

  // Get git context for provenance
  let commit = 'unversioned';
  try {
    commit = execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
  } catch { /* ignore */ }

  const baselinePath = path.join(dir, '.secflow', 'baseline.json');

  // --clear: wipe baseline entirely
  if (args.clear) {
    if (fs.existsSync(baselinePath)) fs.rmSync(baselinePath);
    console.log('secflow baseline cleared');
    return;
  }

  // Build accepted findings list
  const accepted = findings.map(f => ({
    engine: f.engine,
    rule: f.rule,
    file: f.file,
    line: f.line,
    severity: f.severity,
  }));

  const baseline = {
    version: report.version,
    created: timestamp,
    commit,
    total_accepted: accepted.length,
    accepted,
  };

  fs.writeFileSync(baselinePath, JSON.stringify(baseline, null, 2));
  console.log(`secflow baseline saved: ${accepted.length} findings accepted at ${commit}`);
  console.log(`  future scans will subtract these from "new findings" alerts`);
}

// Re-attack verification: re-run scan, compare to previous report.
// Reports NEW regressions (findings that were absent before) separately.
// exit 0 = no new findings, exit 1 = new regressions found
async function cmdVerify(args) {
  const dir = path.resolve(args.path || '.');
  // Compare current scan against the PREVIOUS report (archived before this scan ran)
  const prevPath = path.join(dir, '.secflow', 'report-prev.json');
  if (!fs.existsSync(prevPath)) { console.error('no prior report — run `secflow scan` first'); process.exit(2); }

  const prevReport = JSON.parse(fs.readFileSync(prevPath, 'utf8'));
  const prevFindings = prevReport.findings || [];
  const prevKeys = new Set(prevFindings.map(f => `${f.engine}|${f.file}|${f.line}|${f.rule}`));

  // Re-run scan
  const cfg = loadConfig(dir);
  const skip = parseSkip(args);
  const findings = [];
  await runEngines(dir, cfg, skip, findings);
  const deduped = dedupe(findings);

  // Categorize: new regressions vs still-present vs fixed
  const newRegressions = deduped.filter(f => !prevKeys.has(`${f.engine}|${f.file}|${f.line}|${f.rule}`));
  const stillPresent = deduped.filter(f => prevKeys.has(`${f.engine}|${f.file}|${f.line}|${f.rule}`));
  const fixed = prevFindings.filter(f => !deduped.some(d => d.engine === f.engine && d.file === f.file && d.line === f.line && d.rule === f.rule));

  // Write verification report
  const out = path.join(dir, '.secflow');
  const verifyReport = {
    version: VERSION,
    generated: new Date().toISOString(),
    previous_scan: prevReport.generated || 'unknown',
    summary: {
      new_regressions: newRegressions.length,
      still_present: stillPresent.length,
      fixed: fixed.length,
      current_total: deduped.length,
      previous_total: prevFindings.length,
    },
    new_regressions: newRegressions,
    still_present: stillPresent,
    fixed,
  };

  fs.writeFileSync(path.join(out, 'verify.json'), JSON.stringify(verifyReport, null, 2));

  const lines = [];
  lines.push(`# secflow verify — ${path.basename(dir)}`);
  lines.push('');
  lines.push(`> Generated ${new Date().toISOString()} — secflow v${VERSION}`);
  lines.push('');
  lines.push('## Summary');
  lines.push('');
  lines.push(`| Metric | Count |`);
  lines.push(`|--------|-------|`);
  lines.push(`| **New regressions** | **${newRegressions.length}** |`);
  lines.push(`| Still present | ${stillPresent.length} |`);
  lines.push(`| Fixed since last scan | ${fixed.length} |`);
  lines.push(`| Current total | ${deduped.length} |`);
  lines.push(`| Previous total | ${prevFindings.length} |`);
  lines.push('');

  if (newRegressions.length > 0) {
    lines.push('## ⚠️ New Regressions');
    lines.push('');
    lines.push('| # | Engine | Rule | File:Line | Severity |');
    lines.push('|---|--------|------|-----------|----------|');
    newRegressions.forEach((f, i) => {
      lines.push(`| ${i + 1} | ${cell(f.engine)} | \`${cell(f.rule)}\` | \`${cell(f.file)}:${f.line}\` | **${f.severity}** |`);
    });
    lines.push('');
  }

  if (fixed.length > 0) {
    lines.push('## ✅ Fixed');
    lines.push('');
    lines.push('| # | Engine | Rule | File:Line | Severity |');
    lines.push('|---|--------|------|-----------|----------|');
    fixed.forEach((f, i) => {
      lines.push(`| ${i + 1} | ${cell(f.engine)} | \`${cell(f.rule)}\` | \`${cell(f.file)}:${f.line}\` | ${f.severity} |`);
    });
    lines.push('');
  }

  fs.writeFileSync(path.join(out, 'verify.md'), lines.join('\n'));

  if (newRegressions.length > 0) {
    console.error(`secflow verify: ${newRegressions.length} NEW regression(s) — see .secflow/verify.md`);
    process.exitCode = 1;
  } else if (fixed.length > 0) {
    console.log(`secflow verify: ✅ ${fixed.length} fixed, ${newRegressions.length} new — see .secflow/verify.md`);
  } else {
    console.log(`secflow verify: ✅ no regressions, ${stillPresent.length} still present — see .secflow/verify.md`);
  }
}

// ---------- CLI ----------

const help = `secflow v${VERSION} — zero-cost security scanning for AI-driven repos
Usage:
  secflow scan [--path DIR] [--skip gitleaks,trivy,npm,advisory,regex] [--fail-on critical,high] [--json] [--baseline]
  secflow report [--path DIR]
  secflow verify [--path DIR] [--skip gitleaks,trivy,npm,advisory,regex]  # re-attack: confirm fixes landed
  secflow baseline [--path DIR] [--clear]                        # snapshot accepted findings
  secflow install-hook [--path DIR]
  secflow init [--path DIR]
  secflow ci [--path DIR]
  secflow --version
`;

function main() {
  const argv = process.argv.slice(2);

  if (argv[0] === '--version' || argv[0] === '-v') { console.log(`secflow v${VERSION}`); process.exit(0); }
  if (argv[0] === '--help' || argv[0] === '-h') { console.log(help); process.exit(0); }

  const cmd = argv[0] || 'help';
  const opts = {};
  const KNOWN_FLAGS = new Set(['path', 'skip', 'fail-on', 'json', 'baseline', 'clear']);
  const rest = argv.slice(1);
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    const m = a.match(/^--([A-Za-z0-9_-]+)(?:=(.*))?$/);
    if (m) {
      if (!KNOWN_FLAGS.has(m[1])) log(`warn: unrecognized flag --${m[1]} — ignored`);
      if (m[2] !== undefined) opts[m[1]] = m[2];
      else if (rest[i + 1] && !rest[i + 1].startsWith('--')) opts[m[1]] = rest[++i];
      else opts[m[1]] = true;
    }
  }

  function fail(e) { log(`error: ${(e && e.message) || e}`); process.exitCode = 2; }

  try {
    switch (cmd) {
        case 'scan': cmdScan(opts).catch(fail); break;
        case 'report': cmdReport(opts); break;
        case 'verify': cmdVerify(opts).catch(fail); break;
        case 'baseline': cmdBaseline(opts); break;
        case 'init': cmdInit(opts); break;
        case 'install-hook': cmdInstallHook(opts); break;
        case 'ci': cmdCi(opts).catch(fail); break;
        case 'help': console.log(help); break;
        default: console.log(help); process.exitCode = 1;
    }
  } catch (e) { fail(e); }
}

if (require.main === module) main();

// Helpers exported for the test suite (require('../bin/secflow.js')); the CLI
// itself only runs when this file is executed directly.
module.exports = {
  satisfiesRange,
  compareVersions,
  parseVersion,
  normalizeRepoSlug,
  mapAdvisorySeverity,
  cvssV3BaseScore,
  osvSeverity,
  lockedPackages,
  lockedPnpmPackages,
  readPnpmLock,
  advisoryTargets,
  isPatchedVersion,
  normalizeRepoRange,
};

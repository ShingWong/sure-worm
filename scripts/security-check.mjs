#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Dependency-free repository security and data-hygiene scan.
// Scans tracked files (git ls-files) or the working tree outside git.
// Never commit private IPs, local host paths, credentials, .env*, *.db or .positronic/.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, extname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', '.positronic', 'graphify-out', 'coverage']);
const BINARY_EXTS = new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.wasm', '.zip', '.gz', '.tgz', '.woff', '.woff2', '.ttf']);

const PATTERNS = [
  { label: 'private-key-block', regex: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/ },
  { label: 'aws-access-key-id', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: 'github-token', regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/ },
  { label: 'slack-token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: 'google-api-key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { label: 'llm-api-key', regex: /\b(?:sk-ant-|sk-)[A-Za-z0-9_-]{24,}\b/ },
  { label: 'stripe-live-key', regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{24,}\b/ },
  { label: 'jwt', regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { label: 'credentials-in-url', regex: /[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@[^\s/]+/i },
  { label: 'hardcoded-password', regex: /\bpassword\s*[:=]\s*['"][^'"]{4,}['"]/i },
  { label: 'private-ipv4', regex: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/ },
  { label: 'local-host-path', regex: /(?:\/usr\/local\/devel\/|\/home\/[a-z0-9_-]+\/)/i },
];

function walk(dir, acc = []) {
  for (const entry of readdirSync(dir)) {
    if (SKIP_DIRS.has(entry)) continue;
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) walk(full, acc);
    else acc.push(full);
  }
  return acc;
}

function trackedFiles() {
  try {
    const out = execFileSync('git', ['ls-files', '-z'], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    const list = out.split('\0').filter(Boolean).map((rel) => join(ROOT, rel));
    if (list.length > 0) return list;
  } catch {
    // not a git checkout or git unavailable: fall through to the working tree
  }
  return walk(ROOT);
}

function forbiddenName(rel) {
  const normalized = rel.split(sep).join('/');
  const base = normalized.split('/').pop() ?? '';
  if (normalized === '.positronic' || normalized.startsWith('.positronic/')) return 'positronic-brain-state';
  if (normalized.startsWith('.env') || base.startsWith('.env')) return 'dotenv-file';
  if (base.endsWith('.db') || base.endsWith('.sqlite') || base.endsWith('.sqlite3')) return 'database-file';
  if (base.endsWith('.pem') || base.endsWith('.key')) return 'key-file';
  return null;
}

function loadAllow() {
  const path = join(ROOT, '.security-gate.json');
  if (!existsSync(path)) return [];
  try {
    const parsed = JSON.parse(readFileSync(path, 'utf8'));
    if (!Array.isArray(parsed.allow)) return [];
    return parsed.allow.filter((entry) =>
      entry && typeof entry.file === 'string' && typeof entry.label === 'string'
      && typeof entry.match === 'string' && typeof entry.reason === 'string'
      && entry.label !== 'private-key-block');
  } catch {
    return [];
  }
}

export function scan(root = ROOT, files = null) {
  const allow = loadAllow();
  const findings = [];
  const list = files ?? trackedFiles();
  let scanned = 0;
  for (const file of list) {
    const rel = relative(root, file).split(sep).join('/');
    const forbidden = forbiddenName(rel);
    if (forbidden) {
      findings.push({ file: rel, label: forbidden, match: rel, line: 0 });
      continue;
    }
    const ext = extname(rel).toLowerCase();
    if (BINARY_EXTS.has(ext)) {
      findings.push({ file: rel, label: 'binary-file', match: rel, line: 0 });
      continue;
    }
    let content;
    try {
      content = readFileSync(file, 'utf8');
    } catch {
      continue;
    }
    scanned += 1;
    if (content.includes('\u0000')) continue;
    const lines = content.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      for (const pattern of PATTERNS) {
        const match = pattern.regex.exec(line);
        if (!match) continue;
        const allowed = allow.some((entry) =>
          entry.file === rel && entry.label === pattern.label
          && (entry.match === match[0] || line.includes(entry.match)));
        if (!allowed) findings.push({ file: rel, label: pattern.label, match: match[0], line: i + 1 });
      }
    }
  }
  return { scanned, findings };
}

function main() {
  const { scanned, findings } = scan();
  if (findings.length > 0) {
    console.error(`security-check FAILED (${findings.length} finding(s)):`);
    for (const finding of findings) {
      console.error(`  - ${finding.file}:${finding.line}: ${finding.label} (${finding.match})`);
    }
    process.exit(1);
  }
  console.log(`security-check OK (${scanned} files scanned)`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Documentation currency gate. Node built-ins only.
// Checks:
//   1. Every docs/*.md except index.md is linked from docs/index.md.
//   2. Relative Markdown links resolve and heading anchors exist.
//   3. README status banner matches package.json version.
//   4. Root SKILL.md and .opencode/skills/sure-worm/SKILL.md are identical.
//   5. Tracked text files carry SPDX-License-Identifier: MIT (where comments exist),
//      contain no RFC1918 private IPv4 literal or local host path, and do not
//      mention an undocumented E_* error code from src/.
//   6. With --base <git-ref>, src/ or package.json changes require docs/design.md.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, extname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', '.positronic', 'graphify-out', 'coverage']);
const SPDX_EXTS = new Set(['.md', '.ts', '.mjs', '.js', '.yml', '.yaml']);
const LINK_RE = /\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;
const HEADING_RE = /^#{1,6}\s+(.+?)\s*#*$/gm;

function walk(dir, predicate, acc = []) {
  for (const entry of readdirSync(dir)) {
    if (SKIP_DIRS.has(entry)) continue;
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) walk(full, predicate, acc);
    else if (predicate(full)) acc.push(full);
  }
  return acc;
}

export function slug(heading) {
  return heading
    .trim()
    .toLowerCase()
    .replace(/[`*_~]/g, '')
    .replace(/[^\p{L}\p{N}\s-]/gu, '')
    .replace(/\s+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
}

function anchorsOf(markdown) {
  const anchors = new Set();
  for (const match of markdown.matchAll(HEADING_RE)) {
    if (match[1]) anchors.add(slug(match[1]));
  }
  return anchors;
}

function stripCode(markdown) {
  return markdown
    .replace(/```[\s\S]*?```/g, '')
    .replace(/~~~[\s\S]*?~~~/g, '')
    .replace(/`[^`\n]*`/g, '');
}

export function checkDocs(root = ROOT) {
  const problems = [];
  const markdownFiles = walk(root, (file) => file.endsWith('.md'));
  if (markdownFiles.length === 0) return ['no markdown files found'];
  const index = join(root, 'docs', 'index.md');
  if (!existsSync(index)) problems.push('docs/index.md is missing');

  const cache = new Map();
  function readMarkdown(file) {
    if (!cache.has(file)) {
      if (!existsSync(file)) {
        cache.set(file, { text: '', anchors: new Set() });
      } else if (statSync(file).isDirectory()) {
        cache.set(file, { text: '', anchors: new Set() });
      } else {
        const text = readFileSync(file, 'utf8');
        cache.set(file, { text, anchors: anchorsOf(text) });
      }
    }
    return cache.get(file);
  }

  for (const file of markdownFiles) {
    const rel = relative(root, file).split(sep).join('/');
    const text = stripCode(readFileSync(file, 'utf8'));
    for (const match of text.matchAll(LINK_RE)) {
      const target = match[1];
      if (!target) continue;
      if (/^(?:https?:|mailto:|#)/i.test(target)) continue;
      const [pathPart, anchor] = target.split('#');
      const resolved = pathPart ? resolve(dirname(file), decodeURIComponent(pathPart)) : file;
      if (!existsSync(resolved)) {
        problems.push(`${rel}: link target is missing: ${target}`);
        continue;
      }
      if (anchor) {
        const info = readMarkdown(resolved);
        if (!info.anchors.has(decodeURIComponent(anchor))) {
          problems.push(`${rel}: anchor #${anchor} not found in ${target}`);
        }
      }
    }
  }

  if (existsSync(index)) {
    const indexText = stripCode(readFileSync(index, 'utf8'));
    for (const file of markdownFiles) {
      const rel = relative(root, file).split(sep).join('/');
      if (!rel.startsWith('docs/') || rel === 'docs/index.md') continue;
      const target = relative(dirname(index), file).split(sep).join('/');
      if (!indexText.includes(`](${target})`) && !indexText.includes(`](${target}#`) && !indexText.includes(`](./${target})`)) {
        problems.push(`orphan doc: ${rel} is not linked from docs/index.md`);
      }
    }
  }

  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  const readme = readFileSync(join(root, 'README.md'), 'utf8');
  const banner = /^\*\*Status:.*\(version (\d+\.\d+\.\d+)\)\.\*\*/m.exec(readme);
  if (!banner) {
    problems.push('README.md has no status banner matching **Status: ... (version x.y.z).**');
  } else if (banner[1] !== pkg.version) {
    problems.push(`README.md status banner says ${banner[1]} but package.json says ${pkg.version}`);
  }

  const skillRoot = join(root, 'SKILL.md');
  const skillCopy = join(root, '.opencode', 'skills', 'sure-worm', 'SKILL.md');
  if (!existsSync(skillRoot)) {
    problems.push('SKILL.md is missing');
  } else if (!existsSync(skillCopy)) {
    problems.push('.opencode/skills/sure-worm/SKILL.md is missing');
  } else if (readFileSync(skillRoot, 'utf8') !== readFileSync(skillCopy, 'utf8')) {
    problems.push('SKILL.md and .opencode/skills/sure-worm/SKILL.md differ');
  }

  const errorsDoc = existsSync(join(root, 'docs', 'errors.md'))
    ? readFileSync(join(root, 'docs', 'errors.md'), 'utf8')
    : '';
  const privateIp = /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/;
  const localPath = /(?:\/usr\/local\/devel\/|\/home\/[a-z0-9_-]+\/)/i;
  const allText = walk(root, (file) => {
    const ext = extname(file);
    return ext !== '' || file.endsWith('session-state') || file === join(root, 'LICENSE');
  });
  for (const file of allText) {
    const rel = relative(root, file).split(sep).join('/');
    let content;
    try {
      content = readFileSync(file, 'utf8');
    } catch {
      continue;
    }
    const ext = extname(file);
    if (SPDX_EXTS.has(ext) && !file.endsWith('LICENSE') && !content.slice(0, 400).includes('SPDX-License-Identifier: MIT')) {
      problems.push(`${rel}: missing SPDX-License-Identifier: MIT header`);
    }
    if (privateIp.test(content)) problems.push(`${rel}: contains an RFC1918 private IPv4 literal`);
    if (localPath.test(content)) problems.push(`${rel}: contains a local host filesystem path`);
    if (rel.startsWith('src/') && ext === '.ts') {
      const codeRe = /['"`](E_[A-Z0-9_]+)['"`]/g;
      for (const match of content.matchAll(codeRe)) {
        const code = match[1];
        if (!errorsDoc.includes(`\`${code}\``)) {
          problems.push(`${rel}: error code ${code} is not documented in docs/errors.md`);
        }
      }
    }
  }
  return problems;
}

function changedFiles(base) {
  try {
    const out = execFileSync('git', ['diff', '--name-only', base, '--'], { cwd: ROOT, encoding: 'utf8' });
    if (out.trim()) return out.split('\n').filter(Boolean);
    const staged = execFileSync('git', ['diff', '--name-only', '--cached'], { cwd: ROOT, encoding: 'utf8' });
    return staged.split('\n').filter(Boolean);
  } catch (error) {
    console.error(`verify-docs: cannot diff against ${base}: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}

function checkCurrency(base) {
  const changed = new Set(changedFiles(base));
  const problems = [];
  for (const file of changed) {
    if (file.startsWith('src/') || file === 'package.json') {
      if (!changed.has('docs/design.md') && !changed.has('docs/invariants.md')) {
        problems.push(`${file} changed without docs/design.md or docs/invariants.md`);
      }
    }
  }
  return problems;
}

function main() {
  let problems = checkDocs();
  const baseAt = process.argv.indexOf('--base');
  if (baseAt !== -1) {
    const base = process.argv[baseAt + 1];
    if (!base) {
      console.error('verify-docs: --base needs a git ref');
      process.exit(1);
    }
    problems = problems.concat(checkCurrency(base));
  }
  if (problems.length > 0) {
    console.error('verify-docs FAILED:');
    for (const problem of problems) console.error(`  - ${problem}`);
    process.exit(1);
  }
  console.log('verify-docs: ok');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();

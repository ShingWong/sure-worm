#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Verify every package.json export resolves to a built artifact and that the
// bundled skill and CLI entrypoint are present.

import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export function checkExports(root = ROOT) {
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  const problems = [];
  for (const [subpath, entry] of Object.entries(pkg.exports ?? {})) {
    const label = subpath === '.' ? '. (root)' : subpath;
    if (typeof entry === 'string') {
      if (!existsSync(join(root, entry))) problems.push(`${label}: missing ${entry}`);
      continue;
    }
    for (const [field, value] of Object.entries(entry)) {
      if (typeof value !== 'string') continue;
      if (!existsSync(join(root, value))) problems.push(`${label}: exports.${field} -> ${value} (missing)`);
    }
  }
  for (const field of ['main', 'module', 'types']) {
    if (typeof pkg[field] === 'string' && !existsSync(join(root, pkg[field]))) {
      problems.push(`${field} -> ${pkg[field]} (missing)`);
    }
  }
  for (const [name, entry] of Object.entries(pkg.bin ?? {})) {
    if (!existsSync(join(root, entry))) problems.push(`bin.${name} -> ${entry} (missing)`);
  }
  if (!pkg.files?.includes('SKILL.md')) problems.push('files must include SKILL.md');
  if (!pkg.files?.includes('dist')) problems.push('files must include dist');
  return problems;
}

function main() {
  const problems = checkExports();
  if (problems.length > 0) {
    console.error('package exports are inconsistent with the build output:');
    for (const problem of problems) console.error(`  - ${problem}`);
    process.exit(1);
  }
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  console.log(`package exports OK (${Object.keys(pkg.exports ?? {}).length} subpaths resolved)`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();

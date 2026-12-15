// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('SKILL.md copies match and the bundled example executes against the built package', async () => {
  const skillPath = join(ROOT, 'SKILL.md');
  const copyPath = join(ROOT, '.opencode', 'skills', 'sure-worm', 'SKILL.md');
  const skill = await readFile(skillPath, 'utf8');
  assert.equal(skill, await readFile(copyPath, 'utf8'));
  assert.match(skill, /^---\nname: sure-worm\ndescription: /);

  const match = /<!-- skill-example -->\s*```js\n([\s\S]*?)```/.exec(skill);
  assert.ok(match, 'SKILL.md must contain an <!-- skill-example --> js block');
  const source = match[1]
    .replaceAll("'@shing.wong/sure-worm/simulator'", `'${pathToFileURL(join(ROOT, 'dist', 'simulator.js')).href}'`)
    .replaceAll("'@shing.wong/sure-worm'", `'${pathToFileURL(join(ROOT, 'dist', 'index.js')).href}'`);

  const dir = await mkdtemp(join(tmpdir(), 'sure-worm-skill-'));
  try {
    const file = join(dir, 'skill-example.mjs');
    await writeFile(file, source);
    execFileSync(process.execPath, [file], { cwd: ROOT, stdio: 'pipe', timeout: 30000 });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

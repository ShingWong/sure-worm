<!-- SPDX-License-Identifier: MIT -->
# AGENTS.md — working on sure-worm

`@shing.wong/sure-worm` is generic infrastructure for the Sure stack: hybrid
post-quantum signatures and encryption, S3 Object Lock WORM, hash-chain
sealing/verification and epoch-pinned chunked encrypted backups. It must stay
free of product-specific domain logic (accounting ledger rules, mail semantics,
application UI).

## Non-negotiable rules

1. **MIT clean-room only (`HUB-LIC-001`..`003`).** Every source, script, test,
   YAML and Markdown file carries `SPDX-License-Identifier: MIT`. Never copy
   GPL/AGPL code, SQL DDL, or templates (including from Positronic AGPL
   components). Dependencies must be permissive; the runtime dependency is
   `@noble/post-quantum` (MIT).
2. **Both hybrid signatures must verify.** `signatures[]` always contains
   `ed25519` and `ml-dsa-65` (FIPS 204). Never accept a subset, never skip
   signature verification in restore/verify paths, and fail closed on unknown
   algorithms. New algorithms are additive to `signatures[]`, never a silent
   replacement.
3. **Public key only on live hosts.** Backup chunks are AES-256-GCM encrypted
   with a DEK wrapped by hybrid X25519 + ML-KEM-768 (FIPS 203). The live host
   holds `BackupPublicKey` only; private key material stays offline.
4. **WORM writes are immutable.** Object writes use `If-None-Match: *` and
   `x-amz-checksum-sha256`, persist `COMPLIANCE`/`GOVERNANCE` retention and
   `retain-until`, and never overwrite. Offline simulators enforce the same
   rules; a WORM finding is fixed, not allow-listed without a dated reason in
   `.security-gate.json` (and never for credentials).
5. **Portable core, Node-only edges.** Root exports must not import Node
   built-ins; browsers/Android use WebCrypto + `@noble/post-quantum`. Native
   `node:crypto` ML-DSA/ML-KEM is auto-preferred on Node `>= 24.7` when present,
   with noble as fallback. Node-only simulators, filesystem, and CLI live in
   `src/simulator.ts` / `src/cli.ts` and their subpath exports.
6. **Docs and contract are part of the change.** A `src/` or `package.json`
   change requires `docs/design.md` or `docs/invariants.md` in the same commit
   (`npm run verify:docs -- --base <ref>` enforces the map). Every new `E_*`
   code must be documented in `docs/errors.md`. `SKILL.md` and
   `.opencode/skills/sure-worm/SKILL.md` must stay identical.
7. **Tests before commit.** `npm run ci` must pass. Never weaken a test or fake
   success. Live S3 tests are skipped unless `SURE_WORM_LIVE=1` and environment
   credentials/endpoint are set; record them as `skipped`, not passed.
8. **No secrets, private IPs, LAN endpoints, local host paths, `.env*`, `*.db`
   or `.positronic/` in tracked files.** Tests use `tmpdir()`, loopback
   `127.0.0.1` with ephemeral ports, and synthetic fixtures only.
9. **Session state.** Update `./session-state` after every milestone: status,
   decisions, commands, test counts, CI evidence, open risks.
10. **Memory.** This repository has a dedicated Positronic brain
    **`sure-worm`** (`uuid: 84fce58f-73b4-4cbd-9981-fc9f01bd820e`,
    `.positronic/`, long-term/local). Query it before re-deriving project
    decisions; never absorb another project's private context (`HUB-BRAIN-001`..`004`).

## Scope — what belongs here

| Here | Not here |
|---|---|
| hybrid PQC sign/verify, DEK wrap, canonical JSON + hashing | accounting ledger rules or schema |
| S3 Object Lock client, offline WORM simulators | product-specific bucket naming policy |
| per-stream chain sealer/verifier, S3-only / DB-vs-S3 verify | product database drivers |
| epoch-pinned chunked encrypted backup, restore, replay | product backup scheduling UI |
| `--agent` CLI envelope, bundled `SKILL.md` | product CLI commands or UI |

## Layout

```text
src/canon.ts        RFC 8785-style canonical JSON, SHA-256, base64url
src/errors.ts       SureWormError + stable E_* codes
src/crypto.ts       hybrid Ed25519+ML-DSA-65 and AES-GCM+X25519+ML-KEM-768
src/objects.ts      WormObjectStore contract
src/hash-chain.ts   canonical entries, seal/verify, S3-only + DB-vs-S3
src/s3.ts           SigV4 S3 Object Lock client over fetch
src/simulator.ts    Node-only memory/FS WORM stores + mock S3 HTTP server
src/backup.ts       epoch windows, chunks, signed manifests, restore, replay
src/cli.ts          dual human/--agent CLI + schema catalog
src/index.ts        portable root exports
test/               node --test suites run against dist/
scripts/            verify-docs, check-exports, dependency-free security scan
docs/               design, invariants, errors, index
SKILL.md            bundled agent skill (executed by test/skill.test.mjs)
bin/sure-worm.mjs   CLI entrypoint
githooks/pre-commit local pre-commit gate
```

## Commands

```bash
npm install
npm run lint
npm run build
npm test
npm run verify:docs
npm run security:check
npm run ci
git config core.hooksPath githooks
```

Node `>=22`. Runtime dependency: `@noble/post-quantum` (MIT).

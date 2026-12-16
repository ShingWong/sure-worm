<!-- SPDX-License-Identifier: MIT -->
# Documentation index

Public contract for `@shing.wong/sure-worm` (v0.1.3, MIT).

- [README](../README.md) — package overview, exports, install, examples and commands.
- [Design and decisions](design.md) — ADR-001…ADR-013: canonical envelopes, hybrid
  signatures and encryption, runtime selection, S3 Object Lock client, offline
  simulators, verification modes, epoch-pinned backups, restore/replay, CLI,
  live-test policy, multi-key/recipient-scoped 0.1.2 rotation changes and 0.1.3
  fail-closed verification hardening.
- [Invariants](invariants.md) — enforceable claims and the executable evidence
  for each one.
- [Errors](errors.md) — every stable `E_*` code, where it is raised and what to
  do next.
- [Bundled skill](../SKILL.md) — agent-facing usage knowledge, with an
  executable example verified by the test suite.

## Support policy

- Node.js `>=22`; browsers and Android WebView for the portable core.
- One runtime dependency: `@noble/post-quantum` 0.8.0 (MIT), which brings
  `@noble/curves` and `@noble/hashes` (both MIT).
- Node-only edges: `@shing.wong/sure-worm/simulator` and
  `@shing.wong/sure-worm/cli`.
- All first-party source, scripts, tests, YAML and Markdown files carry an
  SPDX MIT header; `docs/` is part of the contract and checked by
  `npm run verify:docs`.

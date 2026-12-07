# Agent instructions

- v1 is read-only and this is binding: no add, modify, rename, move, delete, password, or write-capable extended operation. Stop and escalate if a task seems to need one (`docs/design/v1.md` §0, §3).
- Read `docs/design/v1.md` before changing any command surface, and update it in the same change.
- Status of commands, platforms and proofs lives in `docs/support-matrix.md`, not in `README.md`.
- Sharp edges, decoding traps, credential rules, cross-platform rules and the CI boundary are in `docs/agent-notes.md`; read it before touching `src/`.
- Secrets never go through `argv`, and no real directory content belongs in this repo.
- Build agent-facing output to the `axi` skill.
- For failing-first tests and verification, use the bstack `verification` skill; for routing, use the `bstack-mode` skill.
- Full local check: `npm run verify`; test suite only: `npm test`.
- No comments in code; no em or en dashes.

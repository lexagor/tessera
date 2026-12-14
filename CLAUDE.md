@AGENTS.md

# Claude-specific notes

The import above carries the repository rules and file map. Only the differences are recorded
here.

- Run a single Rust test with `cd apps/broker && cargo test <name>`, not a filtered workspace run.
- The broker is the only crate that should sign receipts. If a change makes the verifier or the
  control plane able to mint a signature, stop and check `docs/architecture.md` first.
- Receipt schema changes require updating both sides of the parity fixtures in
  `packages/receipt-schema/fixtures` and re-running `cargo test` plus
  `pnpm --filter @tessera-verify/receipt-schema test`.
- Only make claims supported by `docs/security-guarantees.md` and the public documentation.
  Do not describe the product as "tamper-proof", "immutable", or as having certifications,
  partnerships, or capabilities that are not documented.
- This file is part of the public repository. Keep it focused on engineering guidance.

# Reddit post draft

**Title:** I built a policy gate + signed receipt layer for AI agent actions — here's a 63s narrated demo of a $5,000 refund being blocked, a $42 refund being approved, and a one-byte tamper failing offline verification

**Body:**

AI agents are moving from read-only to write + spend authority. Static API keys tell you *who* the agent is, not *what exact call* it was allowed to make, on whose authority, or whether the record was altered afterward.

Tessera sits between the agent and the provider:

1. The agent asks to call a tool with exact arguments.
2. A policy engine (deterministic constraints + CEL) allows or denies the call.
3. If allowed, the broker brokers a scoped credential or broker-held grant — the agent never sees the long-lived provider secret.
4. Every decision and outcome is signed (EIP-712) and hash-linked into a receipt chain that a third party can verify offline.

This 63-second narrated demo is a real local broker run (mock Stripe upstream, no real money):

- **$5,000 refund → DENIED by policy.** No credential issued, no provider call made. The denial itself is a signed record.
- **$42 refund → ALLOWED.** Broker-held grant → mock Stripe refund succeeded → broker-observed outcome + signed receipt.
- **Product UI:** the actual browser verifier checks the signed record locally — valid, then red after one signed field changes.
- **Offline CLI verification → valid.**
- **Change one byte** in the signed record → verification fails: **TAMPER TEST FAILED**.

Video: [attach `docs/assets/tessera-investor-demo.mp4` or the GIF from the repo]

Repo: https://github.com/lexagor/tessera
Docs / proof index: https://thetessera.xyz/docs/ · https://thetessera.xyz/proof/

What it does *not* prove: a valid signature proves which key signed the record, not that the underlying business event was lawful or executed correctly. Records are tamper-evident, not tamper-proof. The demo uses a mock Stripe upstream; the existing proof index has a real Stripe test-mode broker-observed refund too.

I'm especially interested in feedback from people running agents with write/spend permissions:

- What would you need before putting a gate like this in front of a production agent?
- Is the signed denial + allowed receipt the right primitive, or do you need something else (approval workflows, spend limits, SIEM export, etc.)?

---

## Posting notes

- Upload the MP4 directly to Reddit (or use the GIF as a fallback) so it plays inline.
- Check each subreddit's self-promotion rules and disclose that you are the founder.
- Keep the mock-provider caveat visible; do not imply live money moved or certifications.

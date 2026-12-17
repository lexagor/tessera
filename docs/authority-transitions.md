# Authority transitions

Revocations, rotations, and scope changes are part of the audit evidence, not just a mutable
revocation list.

Tessera appends them to the tenant's signed, hash-linked key-event ledger. Each event carries
`transitionType`, `target`, a reason, and before/after details where applicable:

| Event | Source |
|---|---|
| `authority.granted` | API-key creation or `POST /v1/transitions` |
| `authority.revoked` | `POST /v1/revoke` for an agent, grant, or credential |
| `authority.rotated` | API-key renewal |
| `authority.narrowed` | auto-remediation or `POST /v1/transitions` |
| `authority.stepped_up` | `POST /v1/transitions` |
| `authority.granted` / `authority.delegated` / `authority.changed` | `POST /v1/transitions` |

The broker signs each event with the broker key and links it to the previous event hash.
`GET /v1/key-events` and the control-plane `GET /v1/transitions` return the ledger plus
`verified` / `signaturesValid` verdicts. Evidence packs include the same ledger.

The control plane exposes an admin-only `POST /v1/transitions` for operator-recorded
step-ups and similar events. Do not use it to rewrite action history: transition records are
append-only.

## Human approval as a gate

A policy grant may set `requiresApproval`. That turns step-up from a recorded event into an
enforced gate: the broker authorizes nothing until an authenticated human decides.

| Event | When |
|---|---|
| `approval.requested` | policy matched a grant that requires approval; a durable hold is created |
| `approval.approved` | an authenticated approver accepted; the credential is then issued and the allow record binds `approval` |
| `approval.rejected` | an approver refused, or the policy that justified the hold changed |
| `approval.expired` | the hold's window elapsed undecided |

Lifecycle and invariants:

- **Nothing is minted at request time.** `POST /v1/authorize` answers `202` with
  `{decision: "pending", approval: {...}}`; there is no credential and no receipt. A client
  that ignores the hold cannot execute the tool, because there is nothing to execute with.
- **The approver decides on `argsHash`.** The approved call is executed from the stored request,
  not from a retry, so the arguments the human saw are the arguments that run. The released
  record's `call.argsHash` equals `approval.argsHash`, and both validators enforce it.
- **Single winner.** The pending→approved/rejected transition is atomic (a
  `status = 'pending'` predicate in Postgres). A second decision returns `409` and mints no
  second credential.
- **Expiry, rejection and policy drift fail closed.** An elapsed hold cannot be approved. If the
  policy content hash changed since the request, the hold is invalidated instead of released.
- **Refusals are on record.** A rejection appends a signed `deny` record with the same
  `actionId`, so "the broker refused this" is as exportable as "the broker allowed this".
- **Retries dedupe.** A repeated authorize call for the same agent, tool and `argsHash` returns
  the existing pending action instead of queueing a duplicate decision.

`POST /v1/approvals/:actionId` (`{decision, note}`, owner/admin role) derives the approver from
the verified OIDC session; the broker records that subject in the receipt and in the ledger.
`GET /v1/approvals?status=pending` lists holds after sweeping elapsed ones.

Both broker endpoints are operator-gated: they require an unrestricted tenant key (a scoped
agent key gets `403`, so an agent cannot approve its own action) and deciding also requires the
broker's `x-tessera-admin` operator token. The control plane supplies both.

If issuance fails after an approval is consumed (for example, the provider is down), the hold is
not silently retried. The action is re-requested and re-approved; that is deliberate, because a
credential must never be minted from a stale human decision.

## Approval notifications and escalation

Holds are operational work with a deadline, so the control plane notifies approvers and
escalates when a hold is not decided in time:

- On request (`notify_on_request`), owners and admins receive an email (when email is configured)
  and an `action.approval_requested` webhook.
- After `reminder_minutes`, the background worker sends a reminder
  (`action.approval_reminder`) and records it once per hold.
- After `escalate_minutes` or when the hold is nearly expired, it escalates
  (`action.approval_escalated`) to owners/admins plus the configured
  `escalationRecipients` list. Notification events are deduplicated per `(action_id, level)`.
- Settings are per environment: `GET/PUT /v1/approval-settings`; recent events are available at
  `GET /v1/approval-events`, and `POST /v1/approvals/run-escalation` triggers a check manually.
  Email links deep-link to `/approvals?hold=<actionId>`.

## Agent kill switch

`POST /v1/agents/:agentId/revoke` (owner/admin, with `confirm` set to the exact agent id) is the
emergency stop for a compromised or misbehaving agent. It calls the broker's revocation registry
with `kind = "agent"`, appends a signed `authority.revoked` ledger event, writes an audit log
entry, and emits an `agent.revoked` webhook. The broker denies new authorizations for that agent
and refuses to release pending approvals for it. Revocations are listed at `GET /v1/revocations`
and shown on the agent profile in the portal.


## Environment freeze, quorum, and revocation drills

- **Environment freeze:** `POST /v1/environments/{id}/freeze` (owner/admin) blocks new
  authorizations/records/proxy calls for the whole environment with `423 environment_frozen`;
  `POST /v1/environments/{id}/thaw` restores traffic. Both emit audit/webhook events.
- **Approval quorum:** `approvalQuorum` in approval settings requires N distinct owner/admin
  approvals before a held action is released. Votes are stored in `approval_votes`; the broker is
  called only when the quorum is met.
- **Revocation drill:** `POST /v1/revocation-drills` revokes a synthetic `drill-*` agent, verifies
  the revocation is listed and the signed ledger event exists, and stores a signed report with a
  SHA-256 report digest. Results appear on the portal Authority transitions page.


## Approval quorum cleanup, chat actions, and risk step-up

- Quorum votes in `approval_votes` are deleted once a hold is decided, or when the broker returns
  a terminal refusal (expired/already decided/missing). Votes older than 24 hours are swept by
  the escalation worker.
- Approval notifications can include Slack and Microsoft Teams incoming webhooks. Chat messages
  link to the signed-in Tessera approval queue; email notifications include signed, short-lived
  approve/reject links (`GET/POST /v1/approvals/action/{token}`) bound to the recipient's
  workspace owner/admin membership. Anonymous action links are refused. Slack interactivity is
  supported at `POST /v1/integrations/slack/interactions` (verified with `SLACK_SIGNING_SECRET`
  and mapped to a workspace approver through `SLACK_BOT_TOKEN`), and
  `POST /v1/integrations/teams/actions` accepts a recipient-bound signed token when
  `TEAMS_ACTION_SECRET` is set.
- Risk-based step-up (`riskStepUpEnabled` in approval settings) evaluates per-tool metadata risk
  level, argument amount thresholds, first use of a tool by an agent, and hourly agent velocity.
  Matching calls are sent to the broker with a `stepUp` requirement, which creates the same
  durable human-approval hold even when the policy grant does not set `requiresApproval`.

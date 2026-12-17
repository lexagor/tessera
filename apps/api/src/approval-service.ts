import { audit } from "./audit.js";
import { persistAction } from "./actions.js";
import * as broker from "./broker.js";
import { uuid } from "./crypto.js";
import { db } from "./db.js";
import { getApprovalSettings } from "./approvals.js";
import type { Environment } from "./types.js";
import { emitWebhook } from "./webhooks.js";

export class ApprovalDecisionError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string,
  ) {
    super(message);
  }
}

export type DecideApprovalOutcome =
  | { kind: "pending_quorum"; actionId: string; approvals: number; required: number }
  | { kind: "decided"; result: Record<string, unknown> };

async function environmentFrozen(environmentId: string): Promise<boolean> {
  const rows = await db()`
    SELECT 1 FROM environment_freezes
     WHERE environment_id = ${environmentId} AND thawed_at IS NULL
     LIMIT 1
  `;
  return rows.length > 0;
}

export async function decideApprovalForUser(input: {
  orgId: string;
  environment: Environment & { broker_key_enc: string | null; broker_key_id: string | null };
  actionId: string;
  decision: "approve" | "reject";
  note?: string;
  actor: {
    /** Present for session, email-link, and Slack-mapped approvers; required for quorum votes. */
    userId: string | null;
    approverId: string;
    method: string;
  };
}): Promise<DecideApprovalOutcome> {
  const { orgId, environment, actionId, decision, note, actor } = input;
  if (await environmentFrozen(environment.id)) {
    throw new ApprovalDecisionError(
      "Environment is frozen by an incident-response control",
      423,
      "environment_frozen",
    );
  }
  try {
    if (decision === "approve") {
      const settings = await getApprovalSettings(orgId, environment.id);
      const quorum = Math.max(1, settings.approvalQuorum || 1);
      if (quorum > 1) {
        if (!actor.userId) {
          throw new ApprovalDecisionError(
            "This approval requires multiple distinct approvers; open the hold signed in or use your recipient-specific link",
            403,
            "approver_identity_required",
          );
        }
        await db()`
          INSERT INTO approval_votes (id, org_id, environment_id, action_id, user_id, decision, note)
          VALUES (${uuid()}, ${orgId}, ${environment.id}, ${actionId}, ${actor.userId}, 'approve', ${note ?? null})
          ON CONFLICT (action_id, user_id) DO NOTHING
        `;
        const votes = await db()`
          SELECT count(*)::int AS count FROM approval_votes
           WHERE org_id = ${orgId} AND environment_id = ${environment.id}
             AND action_id = ${actionId} AND decision = 'approve'
        `;
        const count = Number(votes[0]?.count ?? 0);
        if (count < quorum) {
          return { kind: "pending_quorum", actionId, approvals: count, required: quorum };
        }
      }
    }
    const result = await broker.decideApproval(environment, actionId, {
      decision,
      // The approver is the verified human; the broker records this in the receipt and
      // the signed ledger. A client cannot claim someone else approved.
      approver: {
        id: actor.approverId,
        approverType: "human",
        method: actor.method,
      },
      note,
    });
    await db()`
      DELETE FROM approval_votes
       WHERE org_id = ${orgId} AND environment_id = ${environment.id} AND action_id = ${actionId}
    `;
    await audit({
      orgId,
      actorUserId: actor.userId,
      action: `action.approval_${decision === "approve" ? "approved" : "rejected"}`,
      target: actionId,
      details: { note: note ?? null, method: actor.method },
    });
    // An approval releases the grant: record the now-authorized action in the action log.
    const authorization = result.authorization as Record<string, unknown> | undefined;
    if (authorization && authorization.receipt) {
      await persistAction(environment, authorization);
    }
    void emitWebhook(orgId, "action.approval_decided", {
      actionId,
      environmentId: environment.id,
      decision,
      approver: actor.approverId,
      receiptId: String(result.receiptId ?? ""),
    });
    return { kind: "decided", result };
  } catch (error) {
    if (error instanceof ApprovalDecisionError) throw error;
    if (error instanceof broker.BrokerError) {
      // A terminal broker refusal (expired/already decided/missing) means votes are stale.
      if (error.status < 500) {
        await db()`
          DELETE FROM approval_votes
           WHERE org_id = ${orgId} AND environment_id = ${environment.id} AND action_id = ${actionId}
        `.catch(() => {});
      }
    }
    throw error;
  }
}

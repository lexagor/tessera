import * as broker from "./broker.js";
import { createApprovalActionToken } from "./approval-actions.js";
import { decryptSecret, encryptSecret, uuid } from "./crypto.js";
import { db } from "./db.js";
import { approvalNotificationEmail, emailConfigured, sendEmail } from "./email.js";
import { env } from "./env.js";
import { safeWebhookPost } from "./safe-webhook.js";
import type { Environment } from "./types.js";
import { validateWebhookUrl, emitWebhook } from "./webhooks.js";

export type ApprovalNotificationLevel = "requested" | "reminder" | "escalated";
export type StepUpRiskLevel = "medium" | "high" | "critical";

export interface ApprovalEscalationSettings {
  enabled: boolean;
  reminderMinutes: number;
  escalateMinutes: number;
  notifyOnRequest: boolean;
  escalationRecipients: string[];
  approvalQuorum: number;
  slackWebhookConfigured: boolean;
  teamsWebhookConfigured: boolean;
  riskStepUpEnabled: boolean;
  stepUpRiskLevel: StepUpRiskLevel;
  stepUpAmountThreshold: number | null;
  stepUpNewTool: boolean;
  stepUpVelocityThreshold: number | null;
}

export interface ApprovalSettingsRecord extends ApprovalEscalationSettings {
  slackWebhookUrl: string | null;
  teamsWebhookUrl: string | null;
}

export interface ApprovalNotificationEvent {
  id: string;
  environmentId: string;
  actionId: string;
  level: ApprovalNotificationLevel;
  recipients: string[];
  channels: string[];
  createdAt: string;
}

export const DEFAULT_APPROVAL_SETTINGS: ApprovalEscalationSettings = {
  enabled: true,
  reminderMinutes: 3,
  escalateMinutes: 7,
  notifyOnRequest: true,
  escalationRecipients: [],
  approvalQuorum: 1,
  slackWebhookConfigured: false,
  teamsWebhookConfigured: false,
  riskStepUpEnabled: false,
  stepUpRiskLevel: "high",
  stepUpAmountThreshold: null,
  stepUpNewTool: false,
  stepUpVelocityThreshold: null,
};

function decryptOptionalSecret(value: unknown): string | null {
  if (!value) return null;
  try {
    return decryptSecret(String(value));
  } catch {
    return null;
  }
}

const DEFAULT_RECORD: ApprovalSettingsRecord = {
  ...DEFAULT_APPROVAL_SETTINGS,
  slackWebhookUrl: null,
  teamsWebhookUrl: null,
};

function recordFromRow(row: Record<string, any> | undefined): ApprovalSettingsRecord {
  if (!row) return { ...DEFAULT_RECORD, escalationRecipients: [] };
  return {
    enabled: Boolean(row.enabled),
    reminderMinutes: Number(row.reminder_minutes ?? DEFAULT_RECORD.reminderMinutes),
    escalateMinutes: Number(row.escalate_minutes ?? DEFAULT_RECORD.escalateMinutes),
    notifyOnRequest: Boolean(row.notify_on_request),
    escalationRecipients: Array.isArray(row.escalation_recipients)
      ? row.escalation_recipients.map(String)
      : [],
    approvalQuorum: Number(row.approval_quorum ?? 1),
    slackWebhookConfigured: Boolean(row.slack_webhook_enc),
    teamsWebhookConfigured: Boolean(row.teams_webhook_enc),
    riskStepUpEnabled: Boolean(row.risk_step_up_enabled),
    stepUpRiskLevel: (["medium", "high", "critical"].includes(String(row.step_up_risk_level))
      ? String(row.step_up_risk_level)
      : "high") as StepUpRiskLevel,
    stepUpAmountThreshold:
      row.step_up_amount_threshold === null || row.step_up_amount_threshold === undefined
        ? null
        : Number(row.step_up_amount_threshold),
    stepUpNewTool: Boolean(row.step_up_new_tool),
    stepUpVelocityThreshold:
      row.step_up_velocity_threshold === null || row.step_up_velocity_threshold === undefined
        ? null
        : Number(row.step_up_velocity_threshold),
    slackWebhookUrl: decryptOptionalSecret(row.slack_webhook_enc),
    teamsWebhookUrl: decryptOptionalSecret(row.teams_webhook_enc),
  };
}

function publicSettings(record: ApprovalSettingsRecord): ApprovalEscalationSettings {
  const { slackWebhookUrl: _slack, teamsWebhookUrl: _teams, ...rest } = record;
  return rest;
}

export async function loadApprovalSettings(
  orgId: string,
  environmentId: string,
): Promise<ApprovalSettingsRecord> {
  const rows = await db()`
    SELECT enabled, reminder_minutes, escalate_minutes, notify_on_request,
           escalation_recipients, approval_quorum, slack_webhook_enc, teams_webhook_enc,
           risk_step_up_enabled, step_up_risk_level, step_up_amount_threshold,
           step_up_new_tool, step_up_velocity_threshold
      FROM approval_escalation_settings
     WHERE org_id = ${orgId} AND environment_id = ${environmentId}
     LIMIT 1
  `;
  return recordFromRow(rows[0] as Record<string, any> | undefined);
}

export async function getApprovalSettings(
  orgId: string,
  environmentId: string,
): Promise<ApprovalEscalationSettings> {
  return publicSettings(await loadApprovalSettings(orgId, environmentId));
}

export async function saveApprovalSettings(
  orgId: string,
  environmentId: string,
  settings: ApprovalEscalationSettings & {
    slackWebhookUrl?: string | null;
    teamsWebhookUrl?: string | null;
  },
  userId: string,
): Promise<ApprovalEscalationSettings> {
  const existingRows = await db()`
    SELECT slack_webhook_enc, teams_webhook_enc
      FROM approval_escalation_settings
     WHERE org_id = ${orgId} AND environment_id = ${environmentId}
     LIMIT 1
  `;
  const existing = existingRows[0] as Record<string, any> | undefined;
  let slackEnc: string | null = existing?.slack_webhook_enc ?? null;
  if (settings.slackWebhookUrl !== undefined) {
    const trimmed = settings.slackWebhookUrl?.trim() ?? "";
    slackEnc = trimmed ? encryptSecret(validateWebhookUrl(trimmed)) : null;
  }
  let teamsEnc: string | null = existing?.teams_webhook_enc ?? null;
  if (settings.teamsWebhookUrl !== undefined) {
    const trimmed = settings.teamsWebhookUrl?.trim() ?? "";
    teamsEnc = trimmed ? encryptSecret(validateWebhookUrl(trimmed)) : null;
  }
  const rows = await db()`
    INSERT INTO approval_escalation_settings
      (id, org_id, environment_id, enabled, reminder_minutes, escalate_minutes,
       notify_on_request, escalation_recipients, approval_quorum, slack_webhook_enc,
       teams_webhook_enc, risk_step_up_enabled, step_up_risk_level,
       step_up_amount_threshold, step_up_new_tool, step_up_velocity_threshold, updated_by)
    VALUES
      (${uuid()}, ${orgId}, ${environmentId}, ${settings.enabled}, ${settings.reminderMinutes},
       ${settings.escalateMinutes}, ${settings.notifyOnRequest},
       ${db().array(settings.escalationRecipients)}, ${settings.approvalQuorum}, ${slackEnc},
       ${teamsEnc}, ${settings.riskStepUpEnabled}, ${settings.stepUpRiskLevel},
       ${settings.stepUpAmountThreshold}, ${settings.stepUpNewTool},
       ${settings.stepUpVelocityThreshold}, ${userId})
    ON CONFLICT (org_id, environment_id) DO UPDATE SET
      enabled = EXCLUDED.enabled,
      reminder_minutes = EXCLUDED.reminder_minutes,
      escalate_minutes = EXCLUDED.escalate_minutes,
      notify_on_request = EXCLUDED.notify_on_request,
      escalation_recipients = EXCLUDED.escalation_recipients,
      approval_quorum = EXCLUDED.approval_quorum,
      slack_webhook_enc = EXCLUDED.slack_webhook_enc,
      teams_webhook_enc = EXCLUDED.teams_webhook_enc,
      risk_step_up_enabled = EXCLUDED.risk_step_up_enabled,
      step_up_risk_level = EXCLUDED.step_up_risk_level,
      step_up_amount_threshold = EXCLUDED.step_up_amount_threshold,
      step_up_new_tool = EXCLUDED.step_up_new_tool,
      step_up_velocity_threshold = EXCLUDED.step_up_velocity_threshold,
      updated_by = EXCLUDED.updated_by,
      updated_at = now()
    RETURNING enabled, reminder_minutes, escalate_minutes, notify_on_request,
              escalation_recipients, approval_quorum, slack_webhook_enc, teams_webhook_enc,
              risk_step_up_enabled, step_up_risk_level, step_up_amount_threshold,
              step_up_new_tool, step_up_velocity_threshold
  `;
  return publicSettings(recordFromRow(rows[0] as Record<string, any>));
}

export async function listApprovalEvents(
  orgId: string,
  environmentId: string,
  limit = 50,
): Promise<ApprovalNotificationEvent[]> {
  const rows = await db()`
    SELECT id, environment_id, action_id, level, recipients, channels, created_at
      FROM approval_notification_events
     WHERE org_id = ${orgId} AND environment_id = ${environmentId}
     ORDER BY created_at DESC
     LIMIT ${limit}
  `;
  return rows.map((row) => ({
    id: String(row.id),
    environmentId: String(row.environment_id),
    actionId: String(row.action_id),
    level: String(row.level) as ApprovalNotificationLevel,
    recipients: Array.isArray(row.recipients) ? row.recipients.map(String) : [],
    channels: Array.isArray(row.channels) ? row.channels.map(String) : [],
    createdAt: new Date(row.created_at as string).toISOString(),
  }));
}

async function orgApproverEmails(orgId: string): Promise<string[]> {
  const rows = await db()`
    SELECT DISTINCT u.email
      FROM memberships m
      JOIN users u ON u.id = m.user_id
     WHERE m.org_id = ${orgId}
       AND m.role IN ('owner', 'admin')
       AND u.email IS NOT NULL
     ORDER BY u.email
  `;
  return rows.map((row) => String(row.email)).filter(Boolean);
}

async function orgName(orgId: string): Promise<string> {
  const rows = await db()`SELECT name FROM orgs WHERE id = ${orgId} LIMIT 1`;
  return String(rows[0]?.name ?? "Tessera workspace");
}

function actionBaseUrl(): string {
  return (env.EMAIL_APP_URL ?? env.PUBLIC_BASE_URL).replace(/\/$/, "");
}

function signedActionUrl(input: {
  orgId: string;
  environmentId: string;
  actionId: string;
  decision: "approve" | "reject";
  expiresAt?: Date;
  email?: string | null;
}): { url: string; token: string } {
  const token = createApprovalActionToken(input);
  return { url: `${actionBaseUrl()}/v1/approvals/action/${token}`, token };
}

function slackPayload(input: {
  prefix: string;
  payload: { tool: string; agentId: string; reason: string; expiresAt: string; actionId: string };
  approveUrl: string;
  rejectUrl: string;
  portalUrl: string;
}): Record<string, unknown> {
  const text = `${input.prefix}: ${input.payload.agentId} is waiting for human approval to call ${input.payload.tool}. Reason: ${input.payload.reason}. Expires: ${input.payload.expiresAt}.`;
  return {
    text,
    blocks: [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: `*${input.prefix}*: \`${input.payload.agentId}\` wants to call \`${input.payload.tool}\`.\nReason: ${input.payload.reason}\nHold expires: ${input.payload.expiresAt}`,
        },
      },
      {
        type: "actions",
        elements: [
          {
            type: "button",
            text: { type: "plain_text", text: "Approve" },
            style: "primary",
            url: input.approveUrl,
            action_id: "tessera_approve",
          },
          {
            type: "button",
            text: { type: "plain_text", text: "Reject" },
            style: "danger",
            url: input.rejectUrl,
            action_id: "tessera_reject",
          },
          {
            type: "button",
            text: { type: "plain_text", text: "Open in Tessera" },
            url: input.portalUrl,
            action_id: "tessera_open",
          },
        ],
      },
    ],
  };
}

function teamsPayload(input: {
  prefix: string;
  payload: { tool: string; agentId: string; reason: string; expiresAt: string };
  approveUrl: string;
  rejectUrl: string;
  portalUrl: string;
}): Record<string, unknown> {
  return {
    type: "message",
    attachments: [
      {
        contentType: "application/vnd.microsoft.card.adaptive",
        content: {
          $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
          type: "AdaptiveCard",
          version: "1.4",
          body: [
            { type: "TextBlock", weight: "Bolder", text: `${input.prefix}: approval needed` },
            {
              type: "TextBlock",
              wrap: true,
              text: `${input.payload.agentId} is waiting for human approval to call ${input.payload.tool}.`,
            },
            { type: "FactSet", facts: [
              { title: "Reason", value: input.payload.reason },
              { title: "Hold expires", value: input.payload.expiresAt },
            ] },
          ],
          actions: [
            { type: "Action.OpenUrl", title: "Approve", url: input.approveUrl },
            { type: "Action.OpenUrl", title: "Reject", url: input.rejectUrl },
            { type: "Action.OpenUrl", title: "Open in Tessera", url: input.portalUrl },
          ],
        },
      },
    ],
  };
}

export async function recordApprovalNotification(input: {
  orgId: string;
  environment: Environment;
  hold: Record<string, any>;
  level: ApprovalNotificationLevel;
  settings?: ApprovalSettingsRecord;
}): Promise<ApprovalNotificationEvent | null> {
  const settings =
    input.settings ?? (await loadApprovalSettings(input.orgId, input.environment.id));
  if (!settings.enabled) return null;
  if (input.level === "requested" && !settings.notifyOnRequest) return null;
  const actionId = String(input.hold.actionId ?? input.hold.action_id ?? "");
  if (!actionId) return null;
  const ownerAdmins = await orgApproverEmails(input.orgId);
  const extra = input.level === "escalated" ? settings.escalationRecipients : [];
  const recipients = [...new Set([...ownerAdmins, ...extra].filter(Boolean))];
  const channels = [
    "webhook",
    ...(emailConfigured() && recipients.length ? ["email"] : []),
    ...(settings.slackWebhookUrl ? ["slack"] : []),
    ...(settings.teamsWebhookUrl ? ["teams"] : []),
  ];
  const eventId = uuid();
  const inserted = await db()`
    INSERT INTO approval_notification_events
      (id, org_id, environment_id, action_id, level, recipients, channels)
    VALUES
      (${eventId}, ${input.orgId}, ${input.environment.id}, ${actionId}, ${input.level},
       ${db().array(recipients)}, ${db().array(channels)})
    ON CONFLICT (action_id, level) DO NOTHING
    RETURNING id, created_at
  `;
  if (!inserted[0]) return null;

  const payload = {
    actionId,
    environmentId: input.environment.id,
    agentId: String(input.hold.agentId ?? input.hold.agent_id ?? ""),
    tool: String(input.hold.tool ?? ""),
    resource: String(input.hold.resource ?? ""),
    argsHash: String(input.hold.argsHash ?? input.hold.args_hash ?? ""),
    reason: String(input.hold.reason ?? ""),
    expiresAt: String(input.hold.expiresAt ?? input.hold.expires_at ?? ""),
    level: input.level,
    recipientCount: recipients.length,
  };
  const webhookEvent =
    input.level === "requested"
      ? "action.approval_requested"
      : input.level === "reminder"
        ? "action.approval_reminder"
        : "action.approval_escalated";
  void emitWebhook(input.orgId, webhookEvent, payload);

  const expiresAt = payload.expiresAt ? new Date(payload.expiresAt) : undefined;
  const validExpiresAt =
    expiresAt && Number.isFinite(expiresAt.getTime()) && expiresAt.getTime() > Date.now()
      ? expiresAt
      : undefined;
  const base = actionBaseUrl();
  const portalUrl = `${base}/approvals?hold=${encodeURIComponent(actionId)}`;
  const chatApprove = signedActionUrl({
    orgId: input.orgId,
    environmentId: input.environment.id,
    actionId,
    decision: "approve",
    expiresAt: validExpiresAt,
  });
  const chatReject = signedActionUrl({
    orgId: input.orgId,
    environmentId: input.environment.id,
    actionId,
    decision: "reject",
    expiresAt: validExpiresAt,
  });
  const prefix =
    input.level === "escalated"
      ? "Escalated"
      : input.level === "reminder"
        ? "Reminder"
        : "Approval needed";

  if (settings.slackWebhookUrl) {
    void safeWebhookPost({
      url: settings.slackWebhookUrl,
      headers: { "content-type": "application/json" },
      body: JSON.stringify(
        slackPayload({
          prefix,
          payload,
          approveUrl: chatApprove.url,
          rejectUrl: chatReject.url,
          portalUrl,
        }),
      ),
    }).catch(() => {});
  }
  if (settings.teamsWebhookUrl) {
    void safeWebhookPost({
      url: settings.teamsWebhookUrl,
      headers: { "content-type": "application/json" },
      body: JSON.stringify(
        teamsPayload({
          prefix,
          payload,
          approveUrl: chatApprove.url,
          rejectUrl: chatReject.url,
          portalUrl,
        }),
      ),
    }).catch(() => {});
  }

  if (emailConfigured() && recipients.length) {
    const workspace = await orgName(input.orgId);
    void Promise.allSettled(
      recipients.map((to) => {
        const approve = signedActionUrl({
          orgId: input.orgId,
          environmentId: input.environment.id,
          actionId,
          decision: "approve",
          expiresAt: validExpiresAt,
          email: to,
        });
        const reject = signedActionUrl({
          orgId: input.orgId,
          environmentId: input.environment.id,
          actionId,
          decision: "reject",
          expiresAt: validExpiresAt,
          email: to,
        });
        return sendEmail(
          approvalNotificationEmail({
            to,
            orgName: workspace,
            environmentName: input.environment.name,
            level: input.level,
            tool: payload.tool,
            agentId: payload.agentId,
            reason: payload.reason,
            expiresAt: payload.expiresAt,
            actionUrl: portalUrl,
            approveUrl: approve.url,
            rejectUrl: reject.url,
          }),
        );
      }),
    );
  }
  return {
    id: eventId,
    environmentId: input.environment.id,
    actionId,
    level: input.level,
    recipients,
    channels,
    createdAt: new Date(inserted[0].created_at as string).toISOString(),
  };
}

export async function runApprovalEscalations(options: {
  orgId?: string;
  environmentId?: string;
  now?: Date;
} = {}): Promise<{ created: ApprovalNotificationEvent[]; checked: number }> {
  const now = options.now ?? new Date();
  const rows = await db()`
    SELECT id, org_id, name, slug, broker_tenant, broker_key_enc, broker_key_id
      FROM environments
     WHERE (${options.orgId ?? null}::uuid IS NULL OR org_id = ${options.orgId ?? null}::uuid)
       AND (${options.environmentId ?? null}::uuid IS NULL OR id = ${options.environmentId ?? null}::uuid)
  `;
  const created: ApprovalNotificationEvent[] = [];
  let checked = 0;
  for (const row of rows) {
    const environment = row as unknown as Environment & {
      broker_key_enc: string | null;
      broker_key_id: string | null;
    };
    const settings = await loadApprovalSettings(String(row.org_id), environment.id);
    // Quorum votes for holds that are no longer pending expire after a day.
    await db()`
      DELETE FROM approval_votes v
       WHERE v.org_id = ${String(row.org_id)}
         AND v.environment_id = ${environment.id}
         AND v.created_at < now() - interval '24 hours'
    `;
    if (!settings.enabled) continue;
    let holds: Record<string, unknown>[] = [];
    try {
      const response = await broker.listApprovals(environment, "pending");
      holds = Array.isArray(response.items) ? (response.items as Record<string, unknown>[]) : [];
    } catch {
      continue;
    }
    for (const hold of holds) {
      if (String(hold.status ?? "pending") !== "pending") continue;
      checked += 1;
      const createdAt = Date.parse(String(hold.createdAt ?? ""));
      const expiresAt = Date.parse(String(hold.expiresAt ?? ""));
      if (!Number.isFinite(createdAt) || !Number.isFinite(expiresAt)) continue;
      const elapsedMinutes = (now.getTime() - createdAt) / 60_000;
      const remainingMinutes = (expiresAt - now.getTime()) / 60_000;
      if (remainingMinutes <= 0) continue;
      let level: ApprovalNotificationLevel | null = null;
      if (elapsedMinutes >= settings.escalateMinutes || remainingMinutes <= 1) {
        level = "escalated";
      } else if (elapsedMinutes >= settings.reminderMinutes) {
        level = "reminder";
      }
      if (!level) continue;
      const event = await recordApprovalNotification({
        orgId: String(row.org_id),
        environment,
        hold,
        level,
        settings,
      });
      if (event) created.push(event);
    }
  }
  return { created, checked };
}

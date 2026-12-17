/** Pure helpers for policy diffing and resource-level impact previews. */

export interface PolicyConstraint {
  type: string;
  field?: string;
  value?: string | number;
  values?: string[];
  prefix?: string;
}

export interface PolicyGrant {
  resource: string;
  condition?: string | null;
  constraints?: PolicyConstraint[];
  requiresApproval?: boolean;
  approvalTtlSeconds?: number;
}

export interface PolicyDocument {
  id: string;
  version: number;
  name: string;
  mode?: "monitor" | "recommend" | "enforce";
  grants: PolicyGrant[];
  fail_open?: boolean;
  limits?: Record<string, unknown>;
}

export interface ActionImpactRow {
  actionId: string;
  agentId: string;
  tool: string;
  decision: string;
  outcomeStatus: string | null;
  policyId: string | null;
  policyVersion: number | null;
  createdAt: string;
}

export interface PolicyGrantDiff {
  resource: string;
  change: "added" | "removed" | "modified";
  before?: PolicyGrant;
  after?: PolicyGrant;
}

export interface PolicyDiff {
  modeBefore?: string;
  modeAfter?: string;
  nameChanged: boolean;
  failOpenChanged: boolean;
  grantsAdded: number;
  grantsRemoved: number;
  grantsModified: number;
  grants: PolicyGrantDiff[];
}

export interface PolicyImpactSample {
  actionId: string;
  agentId: string;
  tool: string;
  decision: string;
  outcomeStatus: string | null;
  matched: boolean;
  matchedCurrent: boolean | null;
  approvalGated: boolean;
  effect: "unchanged" | "newly_governed" | "dropped_from_scope" | "would_block_uncovered" | "may_allow_previously_denied";
}

export interface PolicyImpact {
  resourceLevelOnly: true;
  totalActions: number;
  matched: number;
  unmatched: number;
  newlyGoverned: number;
  droppedFromScope: number;
  wouldBlockUncovered: number;
  mayAllowPreviouslyDenied: number;
  approvalGated: number;
  sample: PolicyImpactSample[];
  note: string;
}

export function resourceForTool(tool: string): string {
  if (tool.includes(":")) return tool;
  const [provider, ...rest] = tool.split(".");
  return `${provider}:${rest.join(".")}`;
}

export function resourceMatches(pattern: string, resource: string): boolean {
  return (
    pattern === "*" ||
    pattern === resource ||
    (pattern.endsWith("*") && resource.startsWith(pattern.slice(0, -1)))
  );
}

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, item]) => item !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${stableStringify(item)}`).join(",")}}`;
}

function matchingGrants(policy: PolicyDocument | null | undefined, resource: string): PolicyGrant[] {
  if (!policy) return [];
  return (policy.grants ?? []).filter((grant) => resourceMatches(grant.resource, resource));
}

export function diffPolicies(
  current: PolicyDocument | null | undefined,
  proposed: PolicyDocument,
): PolicyDiff {
  const before = new Map<string, PolicyGrant>();
  for (const grant of current?.grants ?? []) before.set(grant.resource, grant);
  const after = new Map<string, PolicyGrant>();
  for (const grant of proposed.grants ?? []) after.set(grant.resource, grant);
  const grants: PolicyGrantDiff[] = [];
  for (const [resource, grant] of after) {
    if (!before.has(resource)) {
      grants.push({ resource, change: "added", after: grant });
    } else if (stableStringify(before.get(resource)) !== stableStringify(grant)) {
      grants.push({ resource, change: "modified", before: before.get(resource), after: grant });
    }
  }
  for (const [resource, grant] of before) {
    if (!after.has(resource)) grants.push({ resource, change: "removed", before: grant });
  }
  return {
    modeBefore: current?.mode ?? (current ? "enforce" : undefined),
    modeAfter: proposed.mode ?? "enforce",
    nameChanged: Boolean(current && current.name !== proposed.name),
    failOpenChanged: Boolean(current && Boolean(current.fail_open) !== Boolean(proposed.fail_open)),
    grantsAdded: grants.filter((item) => item.change === "added").length,
    grantsRemoved: grants.filter((item) => item.change === "removed").length,
    grantsModified: grants.filter((item) => item.change === "modified").length,
    grants,
  };
}

/**
 * Preview a draft policy against recent action summaries. Raw tool arguments are not stored
 * in the control plane, so this compares resource coverage only; exact constraint/CEL
 * behavior is checked by the simulator endpoint against explicit sample calls.
 */
export function buildPolicyImpact(
  proposed: PolicyDocument,
  current: PolicyDocument | null | undefined,
  actions: ActionImpactRow[],
): PolicyImpact {
  let matched = 0;
  let newlyGoverned = 0;
  let droppedFromScope = 0;
  let wouldBlockUncovered = 0;
  let mayAllowPreviouslyDenied = 0;
  let approvalGated = 0;
  const sample: PolicyImpactSample[] = [];

  for (const action of actions) {
    const resource = resourceForTool(action.tool);
    const proposedGrants = matchingGrants(proposed, resource);
    const isMatched = proposedGrants.length > 0;
    const currentMatched = current ? matchingGrants(current, resource).length > 0 : null;
    const gated = proposedGrants.some((grant) => grant.requiresApproval === true);
    if (isMatched) matched += 1;
    if (isMatched && currentMatched === false) newlyGoverned += 1;
    if (!isMatched && currentMatched === true) droppedFromScope += 1;
    if (action.decision === "allow" && !isMatched) wouldBlockUncovered += 1;
    if (action.decision === "deny" && isMatched) mayAllowPreviouslyDenied += 1;
    if (isMatched && gated) approvalGated += 1;
    const effect: PolicyImpactSample["effect"] =
      action.decision === "allow" && !isMatched
        ? "would_block_uncovered"
        : action.decision === "deny" && isMatched
          ? "may_allow_previously_denied"
          : isMatched && currentMatched === false
            ? "newly_governed"
            : !isMatched && currentMatched === true
              ? "dropped_from_scope"
              : "unchanged";
    if (sample.length < 12) {
      sample.push({
        actionId: action.actionId,
        agentId: action.agentId,
        tool: action.tool,
        decision: action.decision,
        outcomeStatus: action.outcomeStatus,
        matched: isMatched,
        matchedCurrent: currentMatched,
        approvalGated: isMatched && gated,
        effect,
      });
    }
  }

  return {
    resourceLevelOnly: true,
    totalActions: actions.length,
    matched,
    unmatched: actions.length - matched,
    newlyGoverned,
    droppedFromScope,
    wouldBlockUncovered,
    mayAllowPreviouslyDenied,
    approvalGated,
    sample,
    note: "Resource-level preview over recent action summaries. Raw arguments are not stored; run the policy simulator with sample arguments to test constraints and CEL conditions.",
  };
}

/** Validate the subset of a policy document the control plane relies on. */
export function validatePolicyDocument(value: unknown): PolicyDocument | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const policy = value as Record<string, unknown>;
  if (
    typeof policy.id !== "string" ||
    !policy.id.trim() ||
    typeof policy.name !== "string" ||
    !policy.name.trim() ||
    typeof policy.version !== "number" ||
    !Number.isFinite(policy.version) ||
    !Array.isArray(policy.grants)
  ) {
    return null;
  }
  const mode = policy.mode;
  if (mode !== undefined && mode !== "monitor" && mode !== "recommend" && mode !== "enforce") {
    return null;
  }
  if (policy.fail_open !== undefined && typeof policy.fail_open !== "boolean") return null;
  if (
    policy.grants.some(
      (grant) =>
        !grant ||
        typeof grant !== "object" ||
        Array.isArray(grant) ||
        typeof (grant as Record<string, unknown>).resource !== "string",
    )
  ) {
    return null;
  }
  return policy as unknown as PolicyDocument;
}

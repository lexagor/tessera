import assert from "node:assert/strict";
import { test } from "node:test";

import {
  buildPolicyImpact,
  diffPolicies,
  resourceForTool,
  resourceMatches,
  validatePolicyDocument,
  type ActionImpactRow,
  type PolicyDocument,
} from "../src/policy-impact.js";

const current: PolicyDocument = {
  id: "refunds",
  version: 1,
  name: "Refunds",
  mode: "monitor",
  grants: [{ resource: "stripe:refunds.create", constraints: [{ type: "max_number", field: "amount", value: 100 }] }],
  fail_open: false,
};

const proposed: PolicyDocument = {
  id: "refunds",
  version: 2,
  name: "Refunds under $500",
  mode: "enforce",
  grants: [
    { resource: "stripe:refunds.create", constraints: [{ type: "max_number", field: "amount", value: 500 }] },
    { resource: "github:pulls.create", requiresApproval: true },
  ],
  fail_open: false,
};

const actions: ActionImpactRow[] = [
  { actionId: "a1", agentId: "billing", tool: "stripe.refunds.create", decision: "allow", outcomeStatus: "success", policyId: "refunds", policyVersion: 1, createdAt: "2026-12-01T00:00:00Z" },
  { actionId: "a2", agentId: "billing", tool: "stripe.refunds.create", decision: "deny", outcomeStatus: null, policyId: "refunds", policyVersion: 1, createdAt: "2026-12-01T00:01:00Z" },
  { actionId: "a3", agentId: "deploy", tool: "github.pulls.create", decision: "allow", outcomeStatus: "success", policyId: null, policyVersion: null, createdAt: "2026-12-01T00:02:00Z" },
  { actionId: "a4", agentId: "deploy", tool: "aws.sts.assume_role", decision: "allow", outcomeStatus: "success", policyId: null, policyVersion: null, createdAt: "2026-12-01T00:03:00Z" },
];

test("resource helpers map tool names and wildcard grants", () => {
  assert.equal(resourceForTool("stripe.refunds.create"), "stripe:refunds.create");
  assert.equal(resourceForTool("stripe:refunds.create"), "stripe:refunds.create");
  assert.equal(resourceMatches("stripe:*", "stripe:refunds.create"), true);
  assert.equal(resourceMatches("github:pulls.create", "stripe:refunds.create"), false);
});

test("diffPolicies reports mode, name, and grant changes", () => {
  const diff = diffPolicies(current, proposed);
  assert.equal(diff.modeBefore, "monitor");
  assert.equal(diff.modeAfter, "enforce");
  assert.equal(diff.nameChanged, true);
  assert.equal(diff.grantsAdded, 1);
  assert.equal(diff.grantsModified, 1);
  assert.equal(diff.grantsRemoved, 0);
});

test("buildPolicyImpact counts resource coverage and sample effects", () => {
  const impact = buildPolicyImpact(proposed, current, actions);
  assert.equal(impact.totalActions, 4);
  assert.equal(impact.matched, 3);
  assert.equal(impact.unmatched, 1);
  assert.equal(impact.newlyGoverned, 1);
  assert.equal(impact.droppedFromScope, 0);
  assert.equal(impact.wouldBlockUncovered, 1);
  assert.equal(impact.mayAllowPreviouslyDenied, 1);
  assert.equal(impact.approvalGated, 1);
  assert.equal(impact.sample.find((item) => item.actionId === "a4")?.effect, "would_block_uncovered");
});

test("validatePolicyDocument rejects malformed policy JSON", () => {
  assert.equal(validatePolicyDocument(proposed)?.id, "refunds");
  assert.equal(validatePolicyDocument({ ...proposed, grants: "bad" }), null);
  assert.equal(validatePolicyDocument({ ...proposed, mode: "invalid" }), null);
});

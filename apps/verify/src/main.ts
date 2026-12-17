import {
  verifyAction,
  verifyArchiveBytes,
  verifyChain,
  verifyReceipt,
  type ChainEntry,
  type VerifyDomain,
} from "@tessera-verify/verify";
import type { AnyReceipt } from "@tessera-verify/receipt-schema";

import { buildTrustView, extractRecords, tamperPayload } from "./view-model.js";

const $ = <T extends HTMLElement>(id: string): T => {
  const element = document.getElementById(id);
  if (!element) throw new Error(`missing #${id}`);
  return element as T;
};

const VITE_ENV = (
  import.meta as {
    env?: {
      VITE_API_BASE_URL?: string;
      VITE_SITE_URL?: string;
      VITE_APP_URL?: string;
    };
  }
).env;
const API_BASE = VITE_ENV?.VITE_API_BASE_URL ?? "";
const IS_LOCAL = ["localhost", "127.0.0.1", "::1"].includes(window.location.hostname);
const SITE_URL = (
  VITE_ENV?.VITE_SITE_URL ?? (IS_LOCAL ? "http://localhost:8090" : "https://thetessera.xyz")
).replace(/\/$/, "");
const APP_URL = (
  VITE_ENV?.VITE_APP_URL ?? (IS_LOCAL ? "http://localhost:5173" : "https://app.thetessera.xyz")
).replace(/\/$/, "");

for (const link of Array.from(document.querySelectorAll<HTMLAnchorElement>("[data-site-link]"))) {
  link.href = `${SITE_URL}/`;
}
for (const link of Array.from(document.querySelectorAll<HTMLAnchorElement>("[data-site-path]"))) {
  link.href = `${SITE_URL}${link.dataset.sitePath ?? "/"}`;
}
for (const link of Array.from(document.querySelectorAll<HTMLAnchorElement>("[data-app-link]"))) {
  link.href = `${APP_URL}/`;
}

const input = $<HTMLTextAreaElement>("input");
const result = $<HTMLElement>("result");
const verdict = $<HTMLElement>("verdict");
const details = $<HTMLElement>("details");
const linkPanel = $<HTMLElement>("link-panel");
const linkTitle = $<HTMLElement>("link-title");
const linkSummary = $<HTMLElement>("link-summary");
const linkFacts = $<HTMLElement>("link-facts");
const linkRecord = $<HTMLElement>("link-record");
const linkProofNote = $<HTMLElement>("link-proof-note");
const downloadProof = $<HTMLButtonElement>("download-proof");
const copyProof = $<HTMLButtonElement>("copy-proof");
const trustPanel = $<HTMLElement>("trust-panel");
const trustSummary = $<HTMLElement>("trust-summary");
const enforcement = $<HTMLElement>("enforcement");
const trustFlow = $<HTMLElement>("trust-flow");
const tamperButton = $<HTMLButtonElement>("tamper");
const restoreButton = $<HTMLButtonElement>("restore");
const tamperNote = $<HTMLElement>("tamper-note");

let originalInput: string | null = null;
let tampered = false;
let currentProof: Record<string, any> | null = null;

function escapeHtml(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, (character) => {
    switch (character) {
      case "&":
        return "&amp;";
      case "<":
        return "&lt;";
      case ">":
        return "&gt;";
      case '"':
        return "&quot;";
      default:
        return "&#39;";
    }
  });
}

function domain(): VerifyDomain {
  const chainId = Number($<HTMLInputElement>("chain-id").value.trim());
  const verifyingContract = $<HTMLInputElement>("contract").value.trim();
  if (!Number.isFinite(chainId)) throw new Error("chainId must be a number");
  if (!/^0x[0-9a-fA-F]{40}$/.test(verifyingContract)) {
    throw new Error("verifyingContract must be a 20-byte address");
  }
  return { chainId, verifyingContract };
}

function expectedSigner(): string | undefined {
  const value = $<HTMLInputElement>("expected-signer").value.trim();
  return value.length > 0 ? value : undefined;
}

function resetTamper(): void {
  originalInput = null;
  tampered = false;
  tamperButton.hidden = false;
  restoreButton.hidden = true;
  tamperNote.hidden = true;
}

function showError(message: string): void {
  result.hidden = false;
  verdict.textContent = "Could not verify";
  verdict.className = "verdict invalid";
  details.textContent = message;
  trustPanel.hidden = true;
}

function setLinkRecordVisible(visible: boolean): void {
  downloadProof.hidden = !visible;
  copyProof.hidden = !visible;
  const detailsElement = linkRecord.closest("details");
  if (detailsElement) detailsElement.hidden = !visible;
}

function renderTrust(
  records: { authorization?: Record<string, any>; outcome?: Record<string, any> | null; chainLength?: number },
  output: { valid: boolean; recovered?: string },
): void {
  if (!records.authorization) {
    trustPanel.hidden = true;
    enforcement.hidden = true;
    return;
  }
  const view = buildTrustView({
    authorization: records.authorization,
    outcome: records.outcome,
    chainLength: records.chainLength,
    verification: output,
    signer: expectedSigner(),
  });
  trustPanel.hidden = false;
  enforcement.hidden = false;
  enforcement.className = `enforcement ${view.enforcement.level === "Level 1" ? "level-1" : view.enforcement.level === "Level 2" ? "level-2" : view.enforcement.level === "Policy denial" ? "denied" : view.enforcement.level === "Unverified" ? "invalid" : "caller"}`;
  enforcement.textContent = view.enforcement.label;
  trustSummary.textContent = `${view.enforcement.detail} ${view.summary}`;
  trustFlow.innerHTML = view.entities
    .map(
      (entity, index) => `<div class="trust-step ${entity.state}">
        <span class="trust-index">${String(index + 1).padStart(2, "0")}</span>
        <span class="trust-marker"></span>
        <div class="trust-copy">
          <span class="trust-label">${escapeHtml(entity.label)}</span>
          <strong>${escapeHtml(entity.title)}</strong>
          <span>${escapeHtml(entity.detail)}</span>
          ${entity.hash ? `<code>${escapeHtml(entity.hash)}</code>` : ""}
        </div>
      </div>`,
    )
    .join("");
  tamperNote.hidden = !tampered;
  tamperNote.textContent = tampered
    ? "Simulated tampering: one signed field changed. The payload hash and signature no longer match. Restore the original to verify again."
    : "";
}

function render(
  label: string,
  output: { valid: boolean; errors: string[]; recovered?: string },
  records: { authorization?: Record<string, any>; outcome?: Record<string, any> | null; chainLength?: number },
): void {
  const matches =
    "matchesExpected" in output
      ? (output as { matchesExpected?: boolean }).matchesExpected !== false
      : true;
  const ok = output.valid && matches;
  result.hidden = false;
  verdict.textContent = ok ? `Valid — ${label}` : `Invalid — ${label}`;
  verdict.className = `verdict ${ok ? "valid" : "invalid"}`;
  const displayOutput = {
    ...output,
    valid: ok,
    errors: matches
      ? output.errors
      : [...output.errors, "signature does not recover to the expected signer"],
  };
  details.textContent = JSON.stringify(displayOutput, null, 2);
  renderTrust(records, { ...output, valid: ok });
}

function verify(): void {
  try {
    const body = JSON.parse(input.value) as {
      receipt?: AnyReceipt;
      authorization?: AnyReceipt;
      outcome?: AnyReceipt;
      entries?: ChainEntry[];
      v?: number;
      domain?: { chainId?: unknown; verifyingContract?: unknown };
    };
    // Proof bundles carry the EIP-712 domain they were signed under. Apply it before
    // verifying so a pasted or uploaded record is checked against its own domain instead
    // of the form defaults.
    if (body.domain && typeof body.domain === "object") {
      const chainId = Number(body.domain.chainId);
      if (Number.isFinite(chainId)) $<HTMLInputElement>("chain-id").value = String(chainId);
      if (typeof body.domain.verifyingContract === "string") {
        $<HTMLInputElement>("contract").value = body.domain.verifyingContract;
      }
    }
    const d = domain();
    const records = extractRecords(body);
    const signer = expectedSigner();
    if (body.entries) {
      render("chain", verifyChain(body.entries, d, signer), records);
    } else if (body.authorization && body.outcome) {
      render("action pair", verifyAction(body.authorization, body.outcome, d, signer), records);
    } else if (body.authorization) {
      render("receipt", verifyReceipt(body.authorization, d, signer), records);
    } else if (body.receipt) {
      render("receipt", verifyReceipt(body.receipt, d, signer), records);
    } else if (typeof body.v === "number") {
      render("receipt", verifyReceipt(body as unknown as AnyReceipt, d, signer), records);
    } else {
      throw new Error("expected a receipt, an {authorization,outcome} pair, or a chain");
    }
  } catch (error) {
    result.hidden = false;
    verdict.textContent = "Could not verify";
    verdict.className = "verdict invalid";
    details.textContent = error instanceof Error ? error.message : String(error);
    trustPanel.hidden = true;
  }
}

async function loadSample(): Promise<void> {
  const response = await fetch("./sample.json");
  if (!response.ok) throw new Error(`sample unavailable: ${response.status}`);
  const sample = (await response.json()) as {
    domain?: { chainId: number; verifyingContract: string };
    expectedSigner?: string;
    receipt?: unknown;
  };
  resetTamper();
  if (sample.domain) {
    $<HTMLInputElement>("chain-id").value = String(sample.domain.chainId);
    $<HTMLInputElement>("contract").value = sample.domain.verifyingContract;
  }
  $<HTMLInputElement>("expected-signer").value = sample.expectedSigner ?? "";
  input.value = JSON.stringify(sample, null, 2);
  verify();
}

$<HTMLButtonElement>("verify").addEventListener("click", verify);
function loadSampleSafely(): void {
  void loadSample().catch((error: unknown) => {
    showError(error instanceof Error ? error.message : String(error));
  });
}
$<HTMLButtonElement>("sample").addEventListener("click", loadSampleSafely);
$<HTMLButtonElement>("hero-sample").addEventListener("click", loadSampleSafely);
$<HTMLButtonElement>("clear").addEventListener("click", () => {
  input.value = "";
  result.hidden = true;
  trustPanel.hidden = true;
  $<HTMLInputElement>("chain-id").value = "31337";
  $<HTMLInputElement>("contract").value = "0x0000000000000000000000000000000000000000";
  $<HTMLInputElement>("expected-signer").value = "";
  resetTamper();
});
$<HTMLInputElement>("file").addEventListener("change", async (event) => {
  const file = (event.target as HTMLInputElement).files?.[0];
  if (!file) return;
  resetTamper();
  input.value = await file.text();
  verify();
});
tamperButton.addEventListener("click", () => {
  try {
    if (!originalInput) originalInput = input.value;
    const body = JSON.parse(input.value) as Record<string, any>;
    input.value = JSON.stringify(tamperPayload(body), null, 2);
    tampered = true;
    tamperButton.hidden = true;
    restoreButton.hidden = false;
    verify();
  } catch (error) {
    tamperNote.hidden = false;
    tamperNote.textContent = error instanceof Error ? error.message : String(error);
  }
});
restoreButton.addEventListener("click", () => {
  if (originalInput) input.value = originalInput;
  originalInput = null;
  tampered = false;
  tamperButton.hidden = false;
  restoreButton.hidden = true;
  tamperNote.hidden = true;
  verify();
});

interface PublicVerification {
  expiresAt: string;
  domain: { chainId: number; verifyingContract: string } | null;
  signer: string | null;
  verification: { valid: boolean; errors: string[]; recovered?: string };
  records: { authorization?: AnyReceipt; outcome?: AnyReceipt | null };
}

function fact(label: string, value: string): HTMLElement {
  const element = document.createElement("div");
  element.className = "fact";
  element.textContent = label;
  const strong = document.createElement("strong");
  strong.textContent = value || "—";
  element.appendChild(strong);
  return element;
}

async function loadVerificationLink(token: string): Promise<void> {
  linkPanel.hidden = false;
  linkTitle.textContent = "Verification link";
  linkSummary.textContent = "Loading the signed record…";
  linkFacts.replaceChildren();
  currentProof = null;
  linkRecord.textContent = "";
  setLinkRecordVisible(false);
  resetTamper();
  try {
    const response = await fetch(`${API_BASE.replace(/\/$/, "")}/v1/public/verify/${encodeURIComponent(token)}`);
    const body = (await response.json()) as PublicVerification & { error?: { message?: string } };
    if (!response.ok) throw new Error(body.error?.message ?? `verification link returned ${response.status}`);
    const authorization = body.records.authorization as Record<string, any> | undefined;
    const outcome = body.records.outcome as Record<string, any> | null | undefined;
    const principal = authorization?.principal as Record<string, any> | undefined;
    const policy = authorization?.policy as Record<string, any> | undefined;
    const valid = body.verification.valid;
    const decision = String(authorization?.authorization?.decision ?? authorization?.policy?.decision ?? "unknown");
    const isDenial = decision === "deny";
    linkTitle.textContent = valid ? (isDenial ? "Valid policy-denial record" : "Valid action record") : "Record could not be verified";
    linkTitle.style.color = valid ? "var(--accent)" : "var(--bad)";
    linkSummary.textContent = isDenial
      ? `${authorization?.agent ?? "The agent"} was denied for ${principal?.principalId ?? authorization?.user ?? "a principal"} on ${authorization?.call?.tool ?? "a tool"} by policy ${policy?.policyId ?? "—"} v${policy?.policyVersion ?? "—"}.`
      : `${authorization?.agent ?? "The agent"} acted for ${principal?.principalId ?? authorization?.user ?? "a principal"} through ${authorization?.call?.tool ?? "a tool"}.`;
    linkProofNote.textContent = isDenial
      ? "This signed record proves the policy decision and the exact call it evaluated. No credential was issued and no provider call was made."
      : "The signed JSON below is the portable proof. Download it and verify it offline with the open-source verifier.";
    currentProof = body.domain
      ? outcome
        ? { domain: body.domain, authorization, outcome }
        : { domain: body.domain, receipt: authorization }
      : body.records;
    linkRecord.textContent = JSON.stringify(currentProof, null, 2);
    setLinkRecordVisible(true);
    linkFacts.append(
      fact("Decision", String(authorization?.authorization?.decision ?? "—")),
      fact("Outcome", String(outcome?.outcome?.status ?? "not recorded")),
      fact("Outcome source", String(outcome?.outcome?.source ?? "—")),
      fact("Policy", `${policy?.policyId ?? "—"} v${policy?.policyVersion ?? "—"}`),
      fact("Credential", String(authorization?.credential?.credentialType ?? authorization?.credential?.issuer ?? "—")),
      fact("Expires", new Date(body.expiresAt).toISOString()),
      fact("Signer", body.signer ?? body.verification.recovered ?? "—"),
    );
    if (body.domain) {
      $<HTMLInputElement>("chain-id").value = String(body.domain.chainId);
      $<HTMLInputElement>("contract").value = body.domain.verifyingContract;
    }
    $<HTMLInputElement>("expected-signer").value = body.signer ?? "";
    input.value = JSON.stringify(currentProof, null, 2);
    verify();
  } catch (error) {
    linkTitle.textContent = "Link unavailable";
    linkTitle.style.color = "var(--bad)";
    linkSummary.textContent = error instanceof Error ? error.message : String(error);
    currentProof = null;
    setLinkRecordVisible(false);
  }
}

downloadProof.addEventListener("click", () => {
  if (!currentProof) return;
  const actionId = String((currentProof.authorization as Record<string, any> | undefined)?.actionId ?? "record");
  const blob = new Blob([JSON.stringify(currentProof, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `tessera-proof-${actionId}.json`;
  anchor.click();
  URL.revokeObjectURL(url);
});
copyProof.addEventListener("click", async () => {
  if (!currentProof) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(currentProof, null, 2));
    copyProof.textContent = "Copied";
    setTimeout(() => { copyProof.textContent = "Copy proof JSON"; }, 1500);
  } catch {
    copyProof.textContent = "Copy failed";
  }
});

const linkToken = window.location.pathname.match(/^\/verify\/([^/]+)$/)?.[1];
if (linkToken) void loadVerificationLink(linkToken);
if (new URLSearchParams(window.location.search).get("sample") === "1") {
  loadSampleSafely();
}

// Mobile navigation: sync aria-expanded and dismiss on link, Escape, outside click, or resize.
const mobileNav = document.querySelector<HTMLDetailsElement>(".mobile-nav");
if (mobileNav) {
  const summary = mobileNav.querySelector("summary");
  const sync = () => summary?.setAttribute("aria-expanded", String(mobileNav.open));
  mobileNav.addEventListener("toggle", sync);
  sync();
  mobileNav.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => {
      mobileNav.open = false;
    });
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && mobileNav.open) {
      mobileNav.open = false;
      summary?.focus();
    }
  });
  document.addEventListener("click", (event) => {
    if (mobileNav.open && event.target instanceof Node && !mobileNav.contains(event.target)) {
      mobileNav.open = false;
    }
  });
  window.addEventListener("resize", () => {
    if (window.innerWidth > 860 && mobileNav.open) mobileNav.open = false;
  });
}

let archiveWorker: Worker | null = null;
let archiveRequestId = 0;

function verifyArchiveOffThread(bytes: Uint8Array): Promise<Awaited<ReturnType<typeof verifyArchiveBytes>>> {
  if (typeof Worker === "undefined") return verifyArchiveBytes(bytes);
  if (!archiveWorker) {
    archiveWorker = new Worker(new URL("./verify.worker.ts", import.meta.url), { type: "module" });
  }
  const worker = archiveWorker;
  const id = ++archiveRequestId;
  return new Promise((resolve, reject) => {
    const cleanup = () => {
      worker.removeEventListener("message", onMessage);
      worker.removeEventListener("error", onError);
      clearTimeout(timer);
    };
    const fail = (message: string) => {
      cleanup();
      archiveWorker = null;
      worker.terminate();
      reject(new Error(message));
    };
    const timer = setTimeout(() => fail("Verifier worker timed out"), 120_000);
    const onMessage = (event: MessageEvent) => {
      const data = event.data as {
        id?: number;
        result?: Awaited<ReturnType<typeof verifyArchiveBytes>>;
        error?: string;
      };
      if (!data || data.id !== id) return;
      cleanup();
      if (data.error) reject(new Error(data.error));
      else if (data.result) resolve(data.result);
      else reject(new Error("Verifier worker returned no result"));
    };
    const onError = (event: ErrorEvent) => fail(event.message || "Verifier worker failed");
    worker.addEventListener("message", onMessage);
    worker.addEventListener("error", onError);
    // Clone (do not transfer) so the caller can fall back to main-thread verification.
    worker.postMessage({ id, bytes });
  });
}

const archiveFile = document.getElementById("archive-file") as HTMLInputElement | null;
const archiveResult = document.getElementById("archive-result");
archiveFile?.addEventListener("change", async () => {
  if (!archiveResult) return;
  const file = archiveFile.files?.[0];
  if (!file) return;
  archiveResult.hidden = false;
  if (file.size > 100 * 1024 * 1024) {
    archiveResult.innerHTML = `<div class="verdict invalid">Archive is too large</div><pre>Evidence archives are capped at 100 MB for local browser verification.</pre>`;
    return;
  }
  archiveResult.textContent = "Verifying archive locally…";
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    let result;
    try {
      result = await verifyArchiveOffThread(bytes);
    } catch {
      result = await verifyArchiveBytes(bytes);
    }
    const checks = result.checks
      .map(
        (check) =>
          `<li><code>${escapeHtml(check.name)}</code> — ${check.ok ? "ok" : "failed"}</li>`,
      )
      .join("");
    const errors = result.errors.length
      ? `<div class="tamper-note" style="margin-top:10px"><strong>Errors</strong><ul>${result.errors
          .slice(0, 12)
          .map((item) => `<li>${escapeHtml(item)}</li>`)
          .join("")}</ul></div>`
      : "";
    archiveResult.innerHTML = `<div class="verdict ${result.valid ? "valid" : "invalid"}">${
      result.valid ? "Valid archive" : "Archive verification failed"
    }</div>
      <div class="facts" style="margin:12px 0">
        ${result.tenant ? `<div class="fact"><small>Tenant</small><strong>${escapeHtml(result.tenant)}</strong></div>` : ""}
        ${result.agents !== undefined ? `<div class="fact"><small>Agents</small><strong>${result.agents}</strong></div>` : ""}
        ${result.receipts !== undefined ? `<div class="fact"><small>Receipts</small><strong>${result.receipts}</strong></div>` : ""}
        ${result.signer ? `<div class="fact"><small>Signer</small><strong>${escapeHtml(result.signer)}</strong></div>` : ""}
        ${result.merkleRoot ? `<div class="fact"><small>Merkle root</small><strong>${escapeHtml(result.merkleRoot)}</strong></div>` : ""}
      </div>
      ${errors}
      ${checks ? `<details open><summary>Checks</summary><ul>${checks}</ul></details>` : ""}`;
  } catch (error) {
    archiveResult.innerHTML = `<div class="verdict invalid">Could not verify archive</div><pre>${escapeHtml(
      error instanceof Error ? error.message : String(error),
    )}</pre>`;
  }
});

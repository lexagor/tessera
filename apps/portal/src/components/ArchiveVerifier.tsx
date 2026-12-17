import { useState } from "react";
import { verifyArchiveBytes, type ArchiveVerificationResult } from "@tessera-verify/verify";

import { Badge, Button, Card } from "@tessera/ui";

const MAX_ARCHIVE_BYTES = 100 * 1024 * 1024;

async function readLimitedBody(response: Response, maxBytes: number): Promise<Uint8Array> {
  if (!response.body) {
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (bytes.byteLength > maxBytes) throw new Error("archive is larger than the 100 MB verification limit");
    return bytes;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error("archive is larger than the 100 MB verification limit");
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

export function ArchiveVerifier({ downloadUrl, compact = false }: { downloadUrl: string; compact?: boolean }) {
  const [result, setResult] = useState<ArchiveVerificationResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function verify() {
    setBusy(true);
    setError(null);
    try {
      const response = await fetch(downloadUrl, { credentials: "include" });
      if (!response.ok) throw new Error(`archive download returned ${response.status}`);
      const declared = Number(response.headers.get("content-length") ?? 0);
      if (declared > MAX_ARCHIVE_BYTES) throw new Error("archive is larger than the 100 MB verification limit");
      const bytes = await readLimitedBody(response, MAX_ARCHIVE_BYTES);
      const verified = await verifyArchiveBytes(bytes);
      setResult(verified);
    } catch (err) {
      setResult(null);
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <div className="tf-actions" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
        <div>
          <div className="tf-kpi-label">Archive verification</div>
          <h2 style={{ margin: "6px 0 4px", fontSize: 18 }}>Verify the signed archive locally</h2>
          {!compact ? (
            <p className="tf-muted" style={{ margin: 0, maxWidth: "62ch" }}>
              Recomputes every agent chain, Merkle root, manifest signature, key-event ledger, and
              policy snapshot digest in your browser. Nothing is uploaded.
            </p>
          ) : null}
        </div>
        <div className="tf-actions">
          <a className="tf-btn" href={downloadUrl}>Download archive</a>
          <Button variant="primary" onClick={() => void verify()} disabled={busy}>
            {busy ? "Verifying…" : result ? "Verify again" : "Verify archive"}
          </Button>
        </div>
      </div>
      {error ? <div className="tf-error" role="alert">{error}</div> : null}
      {result ? (
        <div style={{ marginTop: 14 }}>
          <div className="tf-actions" style={{ marginBottom: 10 }}>
            <Badge tone={result.valid ? "ok" : "bad"}>{result.valid ? "archive valid" : "archive invalid"}</Badge>
            {result.tenant ? <Badge tone="muted">tenant {result.tenant}</Badge> : null}
            {result.agents !== undefined ? <Badge tone="muted">{result.agents} agents</Badge> : null}
            {result.receipts !== undefined ? <Badge tone="muted">{result.receipts} receipts</Badge> : null}
            {result.signer ? <Badge tone="muted">signer {result.signer.slice(0, 10)}…</Badge> : null}
          </div>
          {result.errors.length ? (
            <div className="tf-error" role="alert">
              <strong>Verification errors</strong>
              <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>
                {result.errors.slice(0, 12).map((item, index) => <li key={index}>{item}</li>)}
              </ul>
            </div>
          ) : null}
          {result.merkleRoot ? (
            <div className="tf-mono tf-muted" style={{ fontSize: 11, overflowWrap: "anywhere" }}>
              Merkle root: {result.merkleRoot}
            </div>
          ) : null}
          {result.checks.length ? (
            <div className="tf-proof-rows" style={{ marginTop: 12 }}>
              {result.checks.map((check) => (
                <div className="tf-proof-row" key={check.name}>
                  <span className="tf-mono">{check.name}</span>
                  <Badge tone={check.ok ? "ok" : "bad"}>{check.ok ? "ok" : "failed"}</Badge>
                </div>
              ))}
            </div>
          ) : null}
        </div>
      ) : null}
    </Card>
  );
}

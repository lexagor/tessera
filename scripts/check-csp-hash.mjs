#!/usr/bin/env node
/**
 * Verify the inline JSON-LD hash in the Caddy CSP matches the BUILT landing page. The source
 * template contains %%SITE_URL%% / %%GITHUB_URL%% placeholders that the build substitutes, so
 * hashing the source would approve a CSP that the deployed HTML does not satisfy.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";

const built = new URL("../apps/site/dist/index.html", import.meta.url);
if (!existsSync(built)) {
  console.error("apps/site/dist/index.html is missing; run `pnpm --filter @tessera/site build` first");
  process.exit(1);
}
const html = readFileSync(built, "utf8");
const start = html.indexOf('<script type="application/ld+json">');
if (start < 0) throw new Error("JSON-LD script not found in the built landing page");
const bodyStart = start + '<script type="application/ld+json">'.length;
const end = html.indexOf("</script>", bodyStart);
const hash = `sha256-${createHash("sha256").update(html.slice(bodyStart, end)).digest("base64")}`;
const caddy = readFileSync(new URL("../infra/docker/Caddyfile.prod", import.meta.url), "utf8");
if (!caddy.includes(hash)) {
  console.error(`Caddy CSP is missing ${hash}`);
  process.exit(1);
}
console.log(`CSP hash matches built landing page: ${hash}`);

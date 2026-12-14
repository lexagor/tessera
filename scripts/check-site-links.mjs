#!/usr/bin/env node
/**
 * Fail the build when a generated site page links to a local file that does not exist.
 * Runs after `pnpm --filter @tessera/site build`; catches broken doc cross-references and
 * stale proof links before they reach production.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("../apps/site/dist", import.meta.url));

// Paths handled by the edge proxy (redirects to the app/verifier subdomains or the API)
// rather than served from this static tree.
const ALLOWED = [/^\/verify(\/|$)/, /^\/app(\/|$)/, /^\/login$/, /^\/v1(\/|$)/];

function htmlFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) return htmlFiles(full);
    return entry.name.endsWith(".html") ? [full] : [];
  });
}

function isFile(path) {
  return existsSync(path) && statSync(path).isFile();
}

function exists(path) {
  if (isFile(path)) return true;
  if (existsSync(path) && statSync(path).isDirectory()) {
    return isFile(join(path, "index.html"));
  }
  return false;
}

const failures = [];
let checked = 0;
for (const file of htmlFiles(ROOT)) {
  const html = readFileSync(file, "utf8");
  const sourceDir = dirname(file);
  for (const match of html.matchAll(/\b(?:href|src)="([^"]+)"/g)) {
    const value = match[1];
    if (/^(?:[a-z][a-z0-9+.-]*:|\/\/|#)/i.test(value)) continue;
    const path = value.split(/[?#]/, 1)[0];
    if (!path) continue;
    checked += 1;
    let decoded = path;
    try {
      decoded = decodeURIComponent(path);
    } catch {
      // keep the raw path; it will simply fail resolution
    }
    if (ALLOWED.some((pattern) => pattern.test(decoded))) continue;
    const target = decoded.startsWith("/")
      ? resolve(ROOT, `.${decoded}`)
      : resolve(sourceDir, decoded);
    const insideRoot = !relative(ROOT, target).startsWith(`..${sep}`);
    if (!insideRoot || !exists(target)) {
      failures.push(`${relative(ROOT, file)} -> ${value}`);
    }
  }
}

if (failures.length) {
  for (const failure of failures) console.error(`FAIL ${failure}`);
  console.error(`${failures.length} broken local link${failures.length === 1 ? "" : "s"}`);
  process.exit(1);
}
console.log(`site links ok (${checked} local links checked)`);

# Tessera site

Static main page + docs site generated from `/docs` (one dev dependency: `marked`).

```bash
cd apps/site
pnpm install
pnpm build
```

Output:

- `dist/index.html` — main marketing page
- `dist/landing.css` — main-page styles
- `dist/docs/*.html` — generated documentation
- `dist/docs-search.json` — docs search index (title + body text, built from the markdown)
- `dist/styles.css` — docs styles
- `dist/sitemap.xml`, `dist/robots.txt`, `dist/favicon.svg`, `dist/og.png`
- `dist/llms.txt` — curated agent index from `public/llms.txt`

## Local preview

```bash
pnpm build
python3 -m http.server -d dist 8090
# http://localhost:8090
```

To point the CTAs at local services instead of production:

```bash
SITE_URL=http://localhost:8090 \
APP_URL=http://localhost:8080 \
VERIFY_URL=http://localhost:8080/verify/ \
pnpm build
```

## Sources

- `src/index.html` — main page
- `src/landing.css` — main-page CSS
- `src/styles.css` — docs layout/CSS
- `src/site.js` — mobile navigation dismissal/aria state for the landing page
- `src/doc-search.js` — docs search filtering, count, and `/` / Escape shortcuts
- `src/og.html` — source for the 1200×630 OG image
- `src/icon.html` — source for the 180×180 apple-touch icon
- `public/` — favicon, manifest, generated PNG assets
- `build.mjs` — renders docs, replaces CTA placeholders, copies assets, and writes sitemap/robots

After building, run `node ../../scripts/check-site-links.mjs` to verify every local
`href`/`src` in the generated HTML resolves. CI runs this plus the CSP hash and proof
manifest checks.

## Main-page rules

- No fake customer logos or testimonials.
- Use “tamper-evident” and “independently verifiable,” not “tamper-proof” or “immutable.”
- Do not claim SOC 2 certification or a completed pen test.
- Keep the product at `app.thetessera.xyz`; `/app` and `/login` redirect there.
- Keep the verifier at `verify.thetessera.xyz`; `/verify` redirects there.
- Keep exact test counts out of the page; use “300+ tests.”

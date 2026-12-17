# syntax=docker/dockerfile:1
# Standalone Tessera MCP server for offline receipt verification.
# Used by Glama (stdio introspection) and local MCP clients; starts with no secrets.

FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS build
RUN corepack enable
WORKDIR /app

COPY pnpm-workspace.yaml package.json pnpm-lock.yaml ./
COPY packages/mcp-server/package.json packages/mcp-server/
COPY packages/verifier/package.json packages/verifier/
COPY packages/receipt-schema/package.json packages/receipt-schema/
RUN pnpm install --filter @tessera-verify/mcp-server... --frozen-lockfile=true

COPY tsconfig.base.json ./
COPY packages/mcp-server ./packages/mcp-server
COPY packages/verifier ./packages/verifier
COPY packages/receipt-schema ./packages/receipt-schema
RUN pnpm --filter @tessera-verify/mcp-server... build

FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS runtime
ENV NODE_ENV=production
WORKDIR /app

COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/packages/mcp-server/node_modules ./packages/mcp-server/node_modules
COPY --from=build /app/packages/mcp-server ./packages/mcp-server
COPY --from=build /app/packages/verifier ./packages/verifier
COPY --from=build /app/packages/receipt-schema ./packages/receipt-schema

RUN rm -rf /usr/local/lib/node_modules/npm \
      /usr/local/lib/node_modules/corepack \
      /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
USER node
WORKDIR /app/packages/mcp-server
CMD ["node", "dist/cli.js"]

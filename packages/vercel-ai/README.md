# @tessera-verify/vercel-ai

Wrap Vercel AI SDK tools so every model-initiated tool call is authorized, bound to a
scoped Tessera credential, and recorded.

```ts
import { tool } from "ai";
import { z } from "zod";
import { createClient } from "@tessera-verify/sdk-ts";
import { wrapVercelTool } from "@tessera-verify/vercel-ai";

const client = createClient({ endpoint, apiKey, agentId, userId });
const refund = wrapVercelTool(
  client,
  tool({
    description: "Refund a charge",
    inputSchema: z.object({ charge: z.string(), amount: z.number() }),
    execute: async (args, options) => runRefund(args, options.tesseraCredential),
  }),
  { intent: "refund a duplicate charge", riskClass: "financial" },
);
```

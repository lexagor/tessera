import { toolDefinitionHash } from "@tessera-verify/receipt-schema";
import { wrapFn, type EphemeralCredential, type TesseraClient } from "@tessera-verify/sdk-ts";

export interface VercelToolLike {
  name?: string;
  description?: string;
  inputSchema?: unknown;
  parameters?: unknown;
  execute?: (args: any, options?: any) => Promise<any>;
  [key: string]: unknown;
}

export interface WrapVercelToolOptions {
  name?: string;
  intent?: string | ((args: Record<string, unknown>) => string);
  riskClass?: string;
  declaredPurpose?: string;
  requestedScopes?: string[];
  authorityToken?: string;
  /** Optional custom dispatcher receiving the scoped credential explicitly. */
  dispatch?: (
    args: Record<string, unknown>,
    credential: EphemeralCredential,
    options?: Record<string, unknown>,
  ) => Promise<unknown>;
}

function definitionFor(name: string, tool: VercelToolLike): Record<string, unknown> {
  return {
    name,
    description: tool.description,
    inputSchema: tool.inputSchema ?? tool.parameters,
    annotations: (tool as Record<string, unknown>).annotations,
  };
}

/**
 * Wrap a Vercel AI SDK tool's `execute` so each invocation is authorized and recorded by
 * Tessera. The ephemeral credential is passed to the original `execute` as
 * `options.tesseraCredential` (or to a custom `dispatch`).
 */
export function wrapVercelTool<T extends VercelToolLike>(
  client: TesseraClient,
  tool: T,
  options: WrapVercelToolOptions = {},
): T {
  const name = options.name ?? String(tool.name ?? "tool");
  const definition = definitionFor(name, tool);
  const originalExecute = tool.execute;
  if (!originalExecute && !options.dispatch) {
    throw new Error(`wrapVercelTool: tool '${name}' has no execute function or dispatch option`);
  }
  return {
    ...tool,
    execute: async (args: Record<string, unknown>, callOptions?: Record<string, unknown>) => {
      const intent =
        typeof options.intent === "function"
          ? options.intent(args ?? {})
          : options.intent ?? `invoke ${name}`;
      const wrapped = wrapFn(
        client,
        {
          tool: name,
          intent,
          toolSchemaHash: toolDefinitionHash(definition),
          riskClass: options.riskClass,
          declaredPurpose: options.declaredPurpose,
          requestedScopes: options.requestedScopes,
          authorityToken: options.authorityToken,
        },
        async (input, credential, wrapOptions) => {
          if (options.dispatch) {
            return options.dispatch(input, credential, callOptions);
          }
          return originalExecute!(input, {
            ...(callOptions ?? {}),
            tesseraCredential: credential,
            tesseraIdempotencyKey: wrapOptions?.idempotencyKey,
          });
        },
      );
      return wrapped(args ?? {}, {
        idempotencyKey: typeof callOptions?.idempotencyKey === "string"
          ? callOptions.idempotencyKey
          : undefined,
      });
    },
  };
}

export function wrapVercelTools<T extends Record<string, VercelToolLike>>(
  client: TesseraClient,
  tools: T,
  optionsFor: (name: string) => WrapVercelToolOptions = () => ({}),
): T {
  const out: Record<string, VercelToolLike> = {};
  for (const [key, value] of Object.entries(tools)) {
    out[key] = wrapVercelTool(client, { name: key, ...value }, optionsFor(key));
  }
  return out as T;
}

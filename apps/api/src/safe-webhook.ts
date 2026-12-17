import { lookup } from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";

import { env, isProduction } from "./env.js";

const MAX_RESPONSE_BYTES = 64 * 1024;
const DEFAULT_TIMEOUT_MS = 10_000;

function isPrivateIpv4(address: string): boolean {
  const octets = address.split(".").map(Number);
  if (octets.length !== 4 || octets.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) {
    return true;
  }
  const [a, b] = octets as [number, number, number, number];
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && Number(octets[2]) === 100) ||
    (a === 203 && b === 0 && Number(octets[2]) === 113) ||
    a >= 224
  );
}

function ipv4FromPair(high: number, low: number): string {
  return `${high >> 8}.${high & 0xff}.${low >> 8}.${low & 0xff}`;
}

function ipv6Groups(address: string): number[] | null {
  let input = address.toLowerCase();
  if (input.includes("%")) input = input.slice(0, input.indexOf("%"));
  // Normalize an embedded dotted IPv4 tail into two hex groups.
  const v4Tail = input.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4Tail) {
    const octets = v4Tail[1]!.split(".").map(Number);
    if (octets.length !== 4 || octets.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) {
      return null;
    }
    const high = ((octets[0]! << 8) | octets[1]!).toString(16);
    const low = ((octets[2]! << 8) | octets[3]!).toString(16);
    input = `${input.slice(0, -v4Tail[1]!.length)}${high}:${low}`;
  }
  const halves = input.split("::");
  if (halves.length > 2) return null;
  const parse = (part: string): number[] | null => {
    if (!part) return [];
    const groups = part.split(":");
    const out: number[] = [];
    for (const group of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
      out.push(Number.parseInt(group, 16));
    }
    return out;
  };
  const left = parse(halves[0] ?? "");
  if (!left) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const right = parse(halves[1] ?? "");
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...Array(missing).fill(0), ...right];
}

/** True for loopback, private, link-local, metadata, documentation, multicast, or invalid IPs. */
export function isPrivateAddress(address: string): boolean {
  const version = isIP(address);
  if (version === 4) return isPrivateIpv4(address);
  if (version !== 6) return true;

  const groups = ipv6Groups(address);
  if (!groups) return true;
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups as [
    number, number, number, number, number, number, number, number,
  ];
  // :: and ::1
  if (groups.every((group) => group === 0)) return true;
  if (groups.slice(0, 7).every((group) => group === 0) && g7 === 1) return true;
  // IPv4-mapped (::ffff:a.b.c.d) and IPv4-translated (::ffff:0:a.b.c.d) forms.
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return isPrivateIpv4(ipv4FromPair(g6, g7));
  }
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) {
    return isPrivateIpv4(ipv4FromPair(g6, g7));
  }
  // NAT64 (64:ff9b::/96) and 6to4 (2002::/16) embed an IPv4 destination.
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return isPrivateIpv4(ipv4FromPair(g6, g7));
  }
  if (g0 === 0x2002) return true;
  // Teredo, documentation, unique-local, link-local, site-local, multicast.
  if (g0 === 0x2001 && (g1 === 0x0000 || g1 === 0x0db8)) return true;
  if ((g0 & 0xfe00) === 0xfc00) return true;
  if ((g0 & 0xffc0) === 0xfe80) return true;
  if ((g0 & 0xffc0) === 0xfec0) return true;
  if ((g0 & 0xff00) === 0xff00) return true;
  return false;
}

export function isPrivateHostname(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!host || host === "localhost" || host.endsWith(".localhost")) return true;
  if (host.endsWith(".local") || host.endsWith(".internal")) return true;
  if (isIP(host)) return isPrivateAddress(host);
  return false;
}

async function pinnedAddress(url: URL): Promise<{ address: string; family: 4 | 6 }> {
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (isIP(host)) {
    const family = isIP(host) as 4 | 6;
    if (!env.ALLOW_PRIVATE_WEBHOOKS && isPrivateAddress(host)) {
      throw new Error("Webhook destination resolves to a private or reserved address");
    }
    return { address: host, family };
  }

  const records = await lookup(host, { all: true, verbatim: true });
  if (records.length === 0) throw new Error("Webhook destination did not resolve");
  if (!env.ALLOW_PRIVATE_WEBHOOKS) {
    for (const record of records) {
      if (isPrivateAddress(record.address)) {
        throw new Error("Webhook destination resolves to a private or reserved address");
      }
    }
  }
  const selected = records[0];
  if (!selected) throw new Error("Webhook destination did not resolve");
  return { address: selected.address, family: selected.family === 6 ? 6 : 4 };
}

export interface SafeWebhookResponse {
  status: number;
}

/** POST JSON without redirects, DNS rebinding, private targets, or unbounded response reads. */
export async function safeWebhookPost(input: {
  url: string;
  headers: Record<string, string>;
  body: string;
  timeoutMs?: number;
}): Promise<SafeWebhookResponse> {
  const url = new URL(input.url);
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("Webhook URL must use http or https");
  }
  if (isProduction && url.protocol !== "https:") {
    throw new Error("Webhook URL must use https in production");
  }
  if (url.username || url.password) throw new Error("Webhook URL must not contain credentials");
  if (!env.ALLOW_PRIVATE_WEBHOOKS && isPrivateHostname(url.hostname)) {
    throw new Error("Private webhook hosts are not allowed");
  }

  const target = await pinnedAddress(url);
  const timeoutMs = input.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const transport = url.protocol === "https:" ? https : http;

  return await new Promise<SafeWebhookResponse>((resolve, reject) => {
    let settled = false;
    const finish = (error: Error | null, status?: number) => {
      if (settled) return;
      settled = true;
      if (error) reject(error);
      else resolve({ status: status ?? 0 });
    };

    const request = transport.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || undefined,
        path: `${url.pathname}${url.search}`,
        method: "POST",
        headers: { ...input.headers, host: url.host },
        timeout: timeoutMs,
        servername: url.protocol === "https:" ? url.hostname : undefined,
        lookup: ((_hostname: string, options: { all?: boolean }, callback: Function) => {
          if (options.all) {
            callback(null, [{ address: target.address, family: target.family }]);
          } else {
            callback(null, target.address, target.family);
          }
        }) as never,
      },
      (response) => {
        const status = response.statusCode ?? 0;
        if (status >= 300 && status < 400) {
          response.resume();
          finish(new Error("Webhook redirects are not allowed"));
          return;
        }
        if (status < 200 || status >= 300) {
          response.resume();
          finish(new Error(`Webhook endpoint returned ${status}`));
          return;
        }
        let bytes = 0;
        response.on("data", (chunk: Buffer) => {
          bytes += chunk.length;
          if (bytes > MAX_RESPONSE_BYTES) {
            response.destroy();
            finish(new Error("Webhook response exceeded the size limit"));
          }
        });
        response.on("end", () => finish(null, status));
        response.on("error", (error) => finish(error));
      },
    );

    request.on("timeout", () => request.destroy(new Error("Webhook request timed out")));
    request.on("error", (error) => finish(error));
    request.end(input.body);
  });
}

/** GET JSON from an external URL with the same SSRF/redirect/size protections as webhooks. */
export async function safeGetJson(
  rawUrl: string,
  timeoutMs = 8_000,
): Promise<unknown> {
  const url = new URL(rawUrl);
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("URL must use http or https");
  }
  if (isProduction && url.protocol !== "https:") {
    throw new Error("URL must use https in production");
  }
  if (url.username || url.password) throw new Error("URL must not contain credentials");
  if (!env.ALLOW_PRIVATE_WEBHOOKS && isPrivateHostname(url.hostname)) {
    throw new Error("Private hosts are not allowed");
  }
  const target = await pinnedAddress(url);
  const transport = url.protocol === "https:" ? https : http;
  return await new Promise<unknown>((resolve, reject) => {
    let settled = false;
    const finish = (error: Error | null, value?: unknown) => {
      if (settled) return;
      settled = true;
      if (error) reject(error);
      else resolve(value);
    };
    const request = transport.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || undefined,
        path: `${url.pathname}${url.search}`,
        method: "GET",
        headers: { accept: "application/json", host: url.host },
        timeout: timeoutMs,
        servername: url.protocol === "https:" ? url.hostname : undefined,
        lookup: ((_hostname: string, options: { all?: boolean }, callback: Function) => {
          if (options.all) {
            callback(null, [{ address: target.address, family: target.family }]);
          } else {
            callback(null, target.address, target.family);
          }
        }) as never,
      },
      (response) => {
        const status = response.statusCode ?? 0;
        if (status >= 300 && status < 400) {
          response.resume();
          finish(new Error("Redirects are not allowed"));
          return;
        }
        if (status < 200 || status >= 300) {
          response.resume();
          finish(new Error(`Endpoint returned ${status}`));
          return;
        }
        let bytes = 0;
        const chunks: Buffer[] = [];
        response.on("data", (chunk: Buffer) => {
          bytes += chunk.length;
          if (bytes > 256 * 1024) {
            response.destroy();
            finish(new Error("Response exceeded the size limit"));
          } else {
            chunks.push(chunk);
          }
        });
        response.on("end", () => {
          try {
            finish(null, JSON.parse(Buffer.concat(chunks).toString("utf8")));
          } catch {
            finish(new Error("Endpoint returned invalid JSON"));
          }
        });
        response.on("error", (error) => finish(error));
      },
    );
    request.on("timeout", () => request.destroy(new Error("Request timed out")));
    request.on("error", (error) => finish(error));
    request.end();
  });
}

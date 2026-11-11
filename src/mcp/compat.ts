// MCP request normalization (DESIGN §9.6) plus the handler's own Host/Origin re-check (defence in depth behind the
// edge guard, §3.1 steps 1 and 4). The headers repaired here carry no security weight: the bearer token has already
// been verified by the provider before this code runs.
import type { Config } from '../core/config';
import { jsonResponse, textResponse } from '../core/http';

export type CompatAdjustment = 'version_header_set' | 'version_header_removed' | 'method_header_set' | 'name_header_set';

/** The real request-size cap: the SDK's maxRequestBodySize is not applied to a supplied parsedBody. */
export const MCP_MAX_BODY_BYTES = 1_048_576;
export const PROTOCOL_VERSION_META_KEY = 'io.modelcontextprotocol/protocolVersion';
/** Origins Claude's backend may send (U-15), besides the bridge's own. */
export const CLAUDE_ORIGINS: readonly string[] = ['https://claude.ai', 'https://claude.com'];

const VISIBLE_ASCII = /^[\x21-\x7e]{1,128}$/;
const DATED_VERSION = /^(\d{4})-\d{2}-\d{2}$/;

function tooLarge(): Response {
  return jsonResponse(413, { error: 'request_too_large' });
}

function batchRejected(): Response {
  return jsonResponse(400, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Batch requests are not supported.' } });
}

/** Reads the body, refusing (null) as soon as it exceeds `max` bytes. */
async function readCapped(req: Request, max: number): Promise<Uint8Array | null> {
  const declared = req.headers.get('content-length');
  if (declared !== null && /^\d+$/.test(declared.trim()) && Number(declared.trim()) > max) return null;
  if (req.body === null) return new Uint8Array(0);
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function asObject(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

function rebuild(req: Request, headers: Headers, body: Uint8Array): Request {
  return new Request(req.url, { method: req.method, headers, body });
}

/**
 * For POST only: 1 MiB cap (413); JSON-RPC batches refused (400, -32600); non-JSON or non-object bodies pass
 * through unparsed (the SDK answers them); an envelope protocol version in
 * `params._meta` is authoritative for `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name`; a modern (2026+) version
 * header without an envelope is removed so the request is served as legacy.
 */
export async function normalizeMcpRequest(
  req: Request,
  maxBytes: number = MCP_MAX_BODY_BYTES,
): Promise<{ request: Request; parsedBody: unknown; adjustments: CompatAdjustment[] } | Response> {
  if (req.method !== 'POST') return { request: req, parsedBody: undefined, adjustments: [] };
  const bytes = await readCapped(req, maxBytes);
  if (bytes === null) return tooLarge();
  const headers = new Headers(req.headers);

  let body: unknown;
  try {
    body = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes));
  } catch {
    return { request: rebuild(req, headers, bytes), parsedBody: undefined, adjustments: [] };
  }
  // Batches: the SDK's stateless legacy leg would execute every call in a JSON-RPC batch (2025-03-26 semantics).
  // Neither era this bridge serves allows batches, so they are refused here (fail closed; one call per request).
  if (Array.isArray(body)) return batchRejected();
  const msg = asObject(body);
  if (msg === null) return { request: rebuild(req, headers, bytes), parsedBody: undefined, adjustments: [] };

  const adjustments: CompatAdjustment[] = [];
  const params = asObject(msg.params);
  const version = asObject(params?._meta)?.[PROTOCOL_VERSION_META_KEY];
  if (typeof version === 'string') {
    if (VISIBLE_ASCII.test(version) && headers.get('mcp-protocol-version') !== version) {
      headers.set('MCP-Protocol-Version', version);
      adjustments.push('version_header_set');
    }
    const method = msg.method;
    if (typeof method === 'string' && VISIBLE_ASCII.test(method) && headers.get('mcp-method') !== method) {
      headers.set('Mcp-Method', method);
      adjustments.push('method_header_set');
    }
    let name: unknown;
    if (method === 'tools/call' || method === 'prompts/get') name = params?.name;
    else if (method === 'resources/read') name = params?.uri;
    if (typeof name === 'string' && VISIBLE_ASCII.test(name) && headers.get('mcp-name') !== name) {
      headers.set('Mcp-Name', name);
      adjustments.push('name_header_set');
    }
  } else {
    const header = headers.get('mcp-protocol-version');
    const m = header === null ? null : DATED_VERSION.exec(header.trim());
    if (m !== null && Number(m[1]) >= 2026) {
      headers.delete('mcp-protocol-version');
      adjustments.push('version_header_removed');
    }
  }
  return { request: rebuild(req, headers, bytes), parsedBody: body, adjustments };
}

/**
 * Host must be the configured hostname (else 404, as §3.1 step 1); an Origin, when present, must be the bridge's own
 * origin or one of Claude's (else 403, as §3.1 step 4). `null` means continue.
 */
export function checkHostAndOrigin(req: Request, cfg: Pick<Config, 'hostname' | 'origin'>): Response | null {
  let url: URL;
  try {
    url = new URL(req.url);
  } catch {
    return textResponse(404, 'Not found');
  }
  if (url.hostname.toLowerCase() !== cfg.hostname || (url.port !== '' && url.port !== '443')) return textResponse(404, 'Not found');
  const host = req.headers.get('host');
  if (host !== null) {
    const h = host.trim().toLowerCase();
    if (h !== cfg.hostname && h !== `${cfg.hostname}:443`) return textResponse(404, 'Not found');
  }
  const origin = req.headers.get('origin');
  if (origin !== null && origin !== cfg.origin && !CLAUDE_ORIGINS.includes(origin)) return jsonResponse(403, { error: 'forbidden' });
  return null;
}

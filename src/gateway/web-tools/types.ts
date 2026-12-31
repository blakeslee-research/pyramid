// Types of the web tool run path (S4). Type-only: the stored definition is src/settings/web-doc.ts, the request goes out
// through src/core/egress.ts (createWebEgress), and src/gateway/web-tools/run.ts is the one caller.
import type { UntrustedText } from '../../core/content';
import type { AppDeps } from '../../core/context';

/** What a web tool call answers (rendered inside the untrusted envelope). A 4xx or 5xx is a result, not an error. */
export interface WebToolResult {
  /** The host of the stored definition. */
  service: string;
  /** The service's HTTP status, and whether it is 200..299. */
  status: number;
  ok: boolean;
  /** The media type of the answer (lower case, no parameters); null when the service gave none. */
  contentType: string | null;
  /** The answer as text, cut to the tool's `maxChars` (2,000 characters when not ok). Third-party data. */
  body: UntrustedText;
  /** The gateway's own remark (key refused, answer not text, replayed call); never the service's words. */
  note?: string;
}

/** A request built from a stored definition and validated arguments: `path` is encoded and carries the query. */
export interface BuiltWebRequest {
  path: string;
  /** The definition's fixed headers and header arguments. Never the key and no content type: the egress adds both. */
  headers: Record<string, string>;
  /** Serialized JSON, or null when nothing is sent. */
  body: string | null;
}

/** What runWebTool needs besides the tool and the raw arguments. */
export interface WebRunContext {
  deps: AppDeps;
  /** The correlation id of the request (audit row and log lines). */
  cid: string;
  /** The daily limit over all web tools (WebView.dailyCalls); null: none. */
  dailyCalls: number | null;
  /** `mcp`: a tool call; `panel`: the owner's test button, which may also run a tool that is switched off. */
  source: 'mcp' | 'panel';
}

/** Today's counters: over all web tools, and per tool id. */
export interface WebUsage { global: number; tools: ReadonlyMap<string, number> }

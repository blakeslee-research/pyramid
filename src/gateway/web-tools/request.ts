// From a web tool's stored definition and the model's arguments to a request (S4, rules R1, R5 and R6 on the building side).
// Pure: no I/O, no key (the egress attaches it), nothing about the host but the check of the finished address.
//
// The model's values only ever fill places the owner's template left open, one rule for all four (PLAN 2b): a placeholder
// `{arg}` is a WHOLE path segment, query value, header value or JSON string value, and its value is encoded for that place:
//   path    percent-encoded; empty, `.`, `..` and anything with `/`, `\`, `%` or a control character is refused;
//   query   percent-encoded; an optional argument left out takes its pair with it;
//   header  printable ASCII only; an optional argument left out takes its header with it;
//   body    put as a typed value (string, number, boolean) into the parsed JSON tree, which is then serialized: text is
//           never joined into JSON; an optional argument left out takes its object member with it.
// So the method, the host, the number of path segments, every name and the JSON's shape are the template's, whatever the input.
import { z } from 'zod';
import { BridgeError } from '../../core/errors';
import { isWellFormed, percentEncode } from '../../core/intrinsics';
import { DateZ, IdemKey, Text } from '../../mcp/schemas';
import { pathSegments, placeholderKey, type WebArg, type WebToolDef } from '../../settings/web-doc';
import type { BuiltWebRequest } from './types';

// The egress's own bounds (src/core/egress.ts), restated: nothing under src/gateway/ imports a value of the egress. A unit test keeps
// them equal.
export const WEB_CALL_TIMEOUT_MS = 15_000;
export const WEB_READ_MAX_BYTES = 256 * 1024;
export const WEB_PATH_MAX = 8_190;
export const WEB_BODY_MAX = 128 * 1024;

const PATH_VALUE_REFUSED_RE = /[/\\%\u0000-\u001f\u007f-\u009f]/;
/** Printable ASCII, not empty and without outer spaces (a header would drop them, sending another value than the checked one). */
const HEADER_VALUE_RE = /^[!-~](?:[ -~]*[!-~])?$/;

type WebValue = string | number | boolean;

// ---------------------------------------------------------------------------------------------
// The schema

function argSchema(a: WebArg): z.ZodType {
  switch (a.type) {
    case 'text':
      switch (a.format) {
        case 'date': return DateZ;
        case 'digits': return z.string().max(a.maxLength).regex(/^[0-9]+$/);
        case 'word': return z.string().max(a.maxLength).regex(/^[A-Za-z0-9_-]+$/);
        // A lone surrogate has no UTF-8 form: refused here, not replaced on the way out.
        case 'any': return Text(a.maxLength).refine((s) => isWellFormed(s));
      }
      break;
    case 'choice': return z.enum(a.choices as [string, ...string[]]);
    case 'integer': return z.number().int().min(a.min).max(a.max);
    case 'number': return z.number().min(a.min).max(a.max);
    case 'boolean': return z.boolean();
  }
  throw new BridgeError('internal');
}

/**
 * The strict schema of a web tool's arguments: what tools/list publishes AND what validates every call. A tool that changes
 * something also takes the usual optional `idempotencyKey`.
 */
export function webInputSchema(tool: Pick<WebToolDef, 'args' | 'effect'>): z.ZodType<Record<string, unknown>> {
  const shape: Record<string, z.ZodType> = {};
  for (const a of tool.args) {
    const s = argSchema(a);
    // `meta`, not `describe`: the same published description, and the source scan keeps the member name `describe` for the mail
    // filter's connector method (SEC-129).
    shape[a.key] = (a.required ? s : s.optional()).meta({ description: a.description });
  }
  if (tool.effect === 'change') shape.idempotencyKey = IdemKey;
  return z.object(shape).strict();
}

// ---------------------------------------------------------------------------------------------
// The request

/** Percent-encodes everything outside RFC 3986 unreserved (`s` is well-formed). */
export function webEncode(s: string): string {
  return percentEncode(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function refused(field: string, reason: string): BridgeError {
  return new BridgeError('invalid_input', { field, reason });
}

/**
 * Builds the request of `tool` from arguments webInputSchema accepted. invalid_input{field, reason} names the argument whose
 * value cannot stand in its place (never the value), or `arguments` when the whole is too long; a template and input that do
 * not fit each other, or an address that does not parse to itself, is a bare internal.
 */
export function buildWebRequest(tool: Pick<WebToolDef, 'host' | 'path' | 'query' | 'headers' | 'body' | 'args'>,
  input: Readonly<Record<string, unknown>>): BuiltWebRequest {
  /** The value of a placeholder; undefined when its optional argument was left out. */
  const valueOf = (key: string): WebValue | undefined => {
    const arg = tool.args.find((a) => a.key === key);
    if (arg === undefined) throw new BridgeError('internal');
    const v = Object.prototype.hasOwnProperty.call(input, key) ? input[key] : undefined;
    if (v === undefined) {
      if (arg.required) throw refused(key, 'required');
      return undefined;
    }
    if (typeof v === 'string') {
      if (!isWellFormed(v)) throw refused(key, 'characters');
      return v;
    }
    if (typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))) return v;
    throw new BridgeError('internal');
  };

  const templateSegments = pathSegments(tool.path);
  const segments = templateSegments.map((segment) => {
    const key = placeholderKey(segment);
    if (key === null) return segment;   // the owner's literal, already percent-encoded
    const v = valueOf(key);
    if (v === undefined) throw refused(key, 'required');
    const text = String(v);
    if (text === '' || text === '.' || text === '..' || PATH_VALUE_REFUSED_RE.test(text)) throw refused(key, 'characters');
    return webEncode(text);
  });

  const pairs: string[] = [];
  for (const { name, value } of tool.query) {
    const key = placeholderKey(value);
    const v = key === null ? value : valueOf(key);
    if (v !== undefined) pairs.push(`${webEncode(name)}=${webEncode(String(v))}`);
  }

  const headers: Record<string, string> = {};
  for (const { name, value } of tool.headers) {
    const key = placeholderKey(value);
    const v = key === null ? value : valueOf(key);
    if (v === undefined) continue;
    const text = String(v);
    if (!HEADER_VALUE_RE.test(text)) throw key === null ? new BridgeError('internal') : refused(key, 'characters');
    headers[name] = text;
  }

  /** A copy of a body template with its placeholders replaced; undefined: the whole value is left out. */
  const fill = (node: unknown, depth: number): unknown => {
    if (depth > 64) throw new BridgeError('internal');
    if (typeof node === 'string') {
      const key = placeholderKey(node);
      return key === null ? node : valueOf(key);
    }
    if (Array.isArray(node)) return node.map((x) => fill(x, depth + 1)).filter((x) => x !== undefined);
    if (node === null || typeof node !== 'object') return node;
    const out: Record<string, unknown> = {};
    for (const [name, child] of Object.entries(node)) {
      const v = fill(child, depth + 1);
      // Defined, not assigned: a member called `__proto__` stays a member.
      if (v !== undefined) Object.defineProperty(out, name, { value: v, enumerable: true, configurable: true, writable: true });
    }
    return out;
  };
  const body = tool.body === null ? null : JSON.stringify(fill(tool.body, 0));

  const pathname = `/${segments.join('/')}`;
  const path = pairs.length === 0 ? pathname : `${pathname}?${pairs.join('&')}`;
  if (path.length > WEB_PATH_MAX || (body !== null && new TextEncoder().encode(body).byteLength > WEB_BODY_MAX)) {
    throw refused('arguments', 'too_long');
  }

  // The finished address must read back as exactly itself, with as many segments as the template (R1).
  const written = `https://${tool.host}${path}`;
  let u: URL;
  try {
    u = new URL(written);
  } catch {
    throw new BridgeError('internal');
  }
  if (u.href !== written || u.hostname !== tool.host || u.hash !== '' || u.pathname.split('/').length !== templateSegments.length + 1) {
    throw new BridgeError('internal');
  }
  return { path, headers, body };
}

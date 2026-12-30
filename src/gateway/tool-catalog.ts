// The built-in tool catalogue (deploy S3): the 20 built-in tools as the code defines them (the two core tools of
// src/mcp/tools/account.ts and the 18 category tool specs), each tool's full validating input schema, its FIXABLE keys (what
// a preset may fix or remove) and `presetProblem`, the semantic check of a preset against its base. The settings validator
// and planner (src/settings/validate.ts, plan.ts) and the panel call it; the tool surface (./surface.ts) reads the texts.
//
// LAZY. Nothing here reads an imported value at module load: the catalogue is built on the first call and memoised. The
// settings modules reach this module, and it reaches the category tool modules, the tool layer and the MCP server, which
// import each other; reading a spec at load would make module order matter.
//
// The order is BUILTIN_TOOLS's (src/settings/tools-doc.ts): S2's listing order. A built-in name with no spec in the code is a
// named error in test mode and is left out in a deployed Worker (a test ties the two lists). This module has no logger: since
// registration iterates the surface built from this catalogue, a usable spec left out here would simply vanish, so
// registerCategoryTools (src/gateway/tools.ts) logs every usable category spec that has no surface entry
// (internal_error{reason:'tool_catalog_missing', tool}), once per request.
import type { z } from 'zod';
import { CALENDAR_TOOLS } from '../categories/calendar/tools';
import { CONTACTS_TOOLS } from '../categories/contacts/tools';
import { MAIL_TOOLS } from '../categories/mail/tools';
import { forListing } from '../mcp/schemas';
import type { BridgeAnnotations } from '../mcp/server';
import { coreToolDefs, type CoreToolDef } from '../mcp/tools/account';
import {
  BUILTIN_TOOLS, isCategoryToolName, presetShapeProblem, UNFIXABLE_KEYS, type BuiltinToolName, type CategoryToolName,
} from '../settings/tools-doc';
import { toolInputSchema, type AnyToolSpec } from './tools';

/** One built-in tool as the code defines it. Every string and object is the very one S2 registered. */
export interface CatalogTool {
  readonly name: BuiltinToolName;
  readonly kind: 'core' | 'category';
  readonly title: string;
  readonly description: string;
  readonly annotations: BridgeAnnotations;
  /** A write tool (idempotency and audit): the category spec's `write`; false for the core tools. */
  readonly write: boolean;
  /** The category tool's spec (null for the two core tools). */
  readonly spec: AnyToolSpec | null;
  /** The schema the tool validates with and publishes (a category tool: toolInputSchema(spec)). */
  readonly input: z.ZodType;
}

/** Why a preset does not fit its base (a code; `field` an argument key of the base, or '' for the whole preset). */
export type PresetProblemReason = 'shape' | 'base_unknown' | 'key_not_fixable' | 'blocked_required' | 'value_invalid';
export interface PresetProblem { readonly field: string; readonly reason: PresetProblemReason }

/** The JSON Schema target the MCP library asks for (its JSON_SCHEMA_CONVERSION_TARGET). */
export const LISTING_TARGET = 'draft-2020-12';

let catalogue: readonly CatalogTool[] | null = null;
let byName: ReadonlyMap<string, CatalogTool> | null = null;

function isTestMode(): boolean {
  return (import.meta as { env?: { MODE?: string } }).env?.MODE === 'test';
}

let instructions: string | null = null;

function core(name: BuiltinToolName, d: CoreToolDef): CatalogTool {
  return Object.freeze({
    name, kind: 'core' as const, title: d.title, description: d.description, annotations: d.annotations, write: false, spec: null, input: d.input,
  });
}

function build(): readonly CatalogTool[] {
  const specs = new Map<string, AnyToolSpec>();
  for (const s of [...MAIL_TOOLS, ...CALENDAR_TOOLS, ...CONTACTS_TOOLS]) specs.set(s.name, s);
  const defs = coreToolDefs();
  instructions = defs.instructions;
  const out: CatalogTool[] = [];
  for (const info of BUILTIN_TOOLS) {
    if (info.name === 'account_info') {
      out.push(core(info.name, defs.accountInfo));
      continue;
    }
    if (info.name === 'accounts_list') {
      out.push(core(info.name, defs.accountsList));
      continue;
    }
    const spec = specs.get(info.name);
    if (spec === undefined || spec.write !== info.write || spec.op !== info.op || spec.category !== info.category) {
      if (isTestMode()) throw new Error(`tool catalogue: ${info.name} does not match its spec`);
      continue;
    }
    let input: z.ZodType;
    try {
      input = toolInputSchema(spec);
    } catch (e) {
      if (isTestMode()) throw e;
      continue;
    }
    out.push(Object.freeze({
      name: info.name, kind: 'category' as const, title: spec.title, description: spec.description, annotations: spec.annotations,
      write: spec.write, spec, input,
    }));
  }
  return Object.freeze(out);
}

/** The built-in tools in S2's listing order (built on the first call, then the same array). */
export function toolCatalog(): readonly CatalogTool[] {
  if (catalogue === null) {
    catalogue = build();
    byName = new Map(catalogue.map((t) => [t.name, t] as const));
  }
  return catalogue;
}

/** The server instructions as the code defines them (src/mcp/server.ts SERVER_INSTRUCTIONS, the very string). */
export function serverInstructions(): string {
  toolCatalog();
  return instructions!;
}

/** The built-in tool of that default name, or undefined. */
export function catalogTool(name: string): CatalogTool | undefined {
  toolCatalog();
  return typeof name === 'string' ? byName!.get(name) : undefined;
}

/** The category tool of that default name (a preset base), or undefined. */
export function categoryTool(name: string): CatalogTool | undefined {
  if (!isCategoryToolName(name)) return undefined;
  const t = catalogTool(name);
  return t !== undefined && t.kind === 'category' ? t : undefined;
}

/** The JSON Schema a tool's input is listed with, before any surface change (a fresh copy each call). */
export function baseListingJson(t: CatalogTool): Record<string, unknown> {
  const j = forListing(t.input)['~standard'].jsonSchema.input({ target: LISTING_TARGET });
  return JSON.parse(JSON.stringify(j)) as Record<string, unknown>;
}

interface Keys { readonly all: readonly string[]; readonly optional: ReadonlySet<string> }
const keysMemo = new Map<string, Keys>();

function keysOf(t: CatalogTool): Keys {
  let k = keysMemo.get(t.name);
  if (k === undefined) {
    const json = baseListingJson(t);
    const props = json.properties !== null && typeof json.properties === 'object' ? Object.keys(json.properties) : [];
    const required = Array.isArray(json.required) ? (json.required as unknown[]).filter((x): x is string => typeof x === 'string') : [];
    const all = Object.freeze(props.filter((p) => !UNFIXABLE_KEYS.includes(p)));
    k = { all, optional: new Set(all.filter((p) => !required.includes(p))) };
    keysMemo.set(t.name, k);
  }
  return k;
}

/**
 * The fixable keys of a category tool, in its schema's order: its full input keys (its own and the core's `account`, or
 * `accounts` and `tags`) except `idempotencyKey` and `cursor`. Empty for a name that is not a category tool.
 */
export function fixableKeys(base: CategoryToolName | string): readonly string[] {
  const t = categoryTool(base);
  return t === undefined ? Object.freeze([]) : keysOf(t).all;
}

/** Whether `key` is a fixable key of `base`. */
export function isFixableKey(base: CategoryToolName | string, key: string): boolean {
  return fixableKeys(base).includes(key);
}

/** The fixable keys a preset may REMOVE (block): those optional in the base. */
export function blockableKeys(base: CategoryToolName | string): readonly string[] {
  const t = categoryTool(base);
  if (t === undefined) return Object.freeze([]);
  const k = keysOf(t);
  return Object.freeze(k.all.filter((x) => k.optional.has(x)));
}

/** The zod schema of one input field of a category tool (what a fixed value must pass), or undefined. */
export function fieldSchema(base: CategoryToolName | string, key: string): z.ZodType | undefined {
  const t = categoryTool(base);
  if (t === undefined || !keysOf(t).all.includes(key)) return undefined;
  const shape = (t.input as unknown as { shape?: Record<string, z.ZodType> }).shape;
  return shape !== undefined && Object.hasOwn(shape, key) ? shape[key] : undefined;
}

/**
 * The semantic check of a preset (null: it fits): W1's structural check (presetShapeProblem: plain JSON, disjoint keys, at
 * least one key, the byte bound), then `base` is one of the 18 category tools, every key of `fixed` and `blocked` is a
 * fixable key of it, every blocked key is optional in it, and every fixed value passes the base's own schema for that field.
 * The merged input of a call is still validated by the base's whole schema (a refinement over several fields is the call's
 * `preset_value_invalid`).
 */
export function presetProblem(base: string, fixed: unknown, blocked: unknown): PresetProblem | null {
  const shape = presetShapeProblem(fixed, blocked);
  if (shape !== null) return { field: shape.field, reason: 'shape' };
  const t = categoryTool(base);
  if (t === undefined) return { field: '', reason: 'base_unknown' };
  const k = keysOf(t);
  const f = fixed as Record<string, unknown>;
  const b = blocked as readonly string[];
  for (const key of [...Object.keys(f), ...b]) if (!k.all.includes(key)) return { field: key, reason: 'key_not_fixable' };
  for (const key of b) if (!k.optional.has(key)) return { field: key, reason: 'blocked_required' };
  for (const key of Object.keys(f)) {
    const s = fieldSchema(base, key);
    const v = f[key];
    if (s === undefined || v === undefined || !s.safeParse(v).success) return { field: key, reason: 'value_invalid' };
  }
  return null;
}

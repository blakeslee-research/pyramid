// The web tool forms of the owner panel (S4), as settings edits. A form carries ONE web tool: it is turned into the planner's
// edit (web.put, web.switch, web.remove, web.global), which then decides whether the change needs the passkey. This module
// converts what was typed into a definition, strictly: nothing is guessed or trimmed into shape; the only rewriting is a
// textarea's CRLF into LF and the lower case of the host name. What is wrong is reported beside the field it belongs to.
//
// Form fields (the confirm page posts the same fields again, normalized; the key is never among them):
//   web-put     id, create ('1' | '0'), name, description, method, effect ('' = usual | read | change), url, body,
//               h.<0-7>.name / .value, arg.<placeholder>.type / .required / .description / .maxLength / .format / .choices /
//               .min / .max, auth, authUsername, authHeader, authQuery, dailyLimit, perMinute, maxChars, enabled, secret
//   web-switch  id, on ('1' | '0')
//   web-remove  id
//   web-daily   dailyCalls ('' = no limit)
// The address is one `https://host/path?name=value` template with {placeholders}; a placeholder that has no row yet is
// answered by the same editor with a row for it (no script is needed).
import { WEB_KEY_RE } from '../core/secrets';
import type { SettingsEdit } from '../settings/plan';
import {
  WEB_DEFAULT_DAILY_LIMIT, WEB_DEFAULT_MAX_CHARS, WEB_DEFAULT_PER_MINUTE, WEB_DEFAULT_TEXT_LENGTH, WEB_MAX_DAILY_LIMIT, WEB_MAX_GLOBAL_DAILY,
  WEB_MAX_HEADERS, WEB_MAX_MAX_CHARS, WEB_MAX_PER_MINUTE, WEB_METHODS, WEB_MIN_MAX_CHARS, WEB_MIN_PER_MINUTE, WEB_TEXT_FORMATS, WEB_TOOL_ID_RE,
  placeholdersOf, webToolProblem, type WebArg, type WebAuth, type WebMethod, type WebPair, type WebReason, type WebTextFormat, type WebTool,
  type WebToolDef, type WebToolProblem,
} from '../settings/web-doc';
import { isToolName, type JsonValue } from '../settings/tools-doc';
import type { WebArgRowView, WebToolFormView } from './pages/types';

export const WEB_TOOLS_PATH = '/owner/web-tools';
export const WEB_TOOL_PATH = '/owner/web-tool';
export const webToolPath = (id: string): string => `${WEB_TOOL_PATH}?id=${encodeURIComponent(id)}`;

/** The edit names of the web tool forms (the `edit` field of a form posted to /owner/settings/plan). */
export const WEB_EDITS = ['web-put', 'web-switch', 'web-remove', 'web-daily'] as const;
export type WebEditName = (typeof WEB_EDITS)[number];
export function isWebEdit(edit: string): edit is WebEditName {
  return (WEB_EDITS as readonly string[]).includes(edit);
}

export const KEY_FORM_REASON = 'A key is 8 to 2,048 characters, without spaces. Copy it again exactly as the service shows it.';
export const KEY_UNWANTED_REASON = 'This tool sends no key, so leave the key field empty, or choose how the key is sent.';
export const KEY_NEEDED_REASON = 'Type the key: this tool sends one.';
export const KEY_AGAIN_REASON = 'Paste the key once more to confirm the change. Nothing was saved.';
export const NAME_TAKEN_REASON = 'Another tool already has this name. Choose a different one.';
const NAME_REASON = 'That name is not allowed. Use 3 to 41 characters: lowercase letters, digits and underscores, starting with a letter.';
const DUPLICATE_REASON = 'A field of the form was sent more than once. Nothing was changed. Reload the page and try again.';
const UNKNOWN_REASON = 'That web tool is not known. Open the Web tools page and choose it there.';
export const rowNeededReason = (key: string): string => `Say what Claude may put at {${key}}: there is a row for it below. Fill it in, then review again.`;

/** Each reason code of the definition check (src/settings/web-doc.ts) in plain words. */
export const WEB_REASON_TEXT: Readonly<Record<WebReason, string>> = Object.freeze({
  shape: 'This is not filled in correctly.',
  out_of_range: 'That number is outside the allowed range.',
  too_many: 'There are too many entries here.',
  too_long: 'This is too long.',
  duplicate: 'The same name is used twice.',
  name_invalid: NAME_REASON,
  name_taken: NAME_TAKEN_REASON,
  host_invalid: 'The service must be a plain host name such as api.example.com: no IP address, port or username, and no name starting “xn--”.',
  host_forbidden: 'Pyramid may not call this host: it is Pyramid itself, or a name for a private or local network.',
  host_denied: 'Pyramid does not let a web tool call this service: it would be a way round your mail rules, or into the account that runs Pyramid.',
  header_invalid: 'A header name or value here is not accepted.',
  header_denied: 'This header cannot be set here: Pyramid sets it itself, or it could carry a key or change how the request is sent.',
  effect_method: 'PUT, PATCH and DELETE change things, so the tool cannot be marked as only reading.',
  path_invalid: 'This address is not accepted. Use letters, digits and the usual address characters, and write a space as %20.',
  character: 'There is a character here that cannot be sent.',
  placeholder_partial: 'A {placeholder} must be a whole part of the path, a whole value or a whole text, not a piece of a longer one.',
  placeholder_in_name: 'A {placeholder} can be a value, never a name.',
  placeholder_undeclared: 'This placeholder has no row yet.',
  placeholder_repeated: 'Each {placeholder} may appear only once.',
  arg_unused: 'No {placeholder} uses this.',
  arg_must_be_required: 'Claude always has to fill this in, because of where it is.',
  body_method: 'GET and DELETE cannot send a body. Leave the body empty or choose another method.',
  body_too_deep: 'The body is nested too deeply (at most 8 levels).',
  key_ref: 'Type the key: this tool sends one and none is stored for this service.',
  not_text: 'This must be text.',
  empty: 'This cannot be empty.',
  too_many_line_feeds: 'This has too many lines.',
  bracket: 'This contains certain bracket characters that Pyramid reserves for marking other people’s text. Remove them.',
  untrusted: 'This cannot contain the word “untrusted”: Pyramid uses it to mark other people’s text for Claude.',
  mixed_script: 'A word here mixes letters from two alphabets, which can disguise text. Retype it in one alphabet.',
  whitespace: 'This cannot start or end with spaces or empty lines.',
  blank_lines: 'This cannot have more than one empty line in a row.',
});

export function webReasonText(reason: string): string {
  return Object.prototype.hasOwnProperty.call(WEB_REASON_TEXT, reason) ? WEB_REASON_TEXT[reason as WebReason] : 'This is not accepted.';
}

/** A problem of the definition in plain words, for the field it is about (`field`: a WebField of src/settings/web-doc.ts). */
export function webProblemWords(field: string, reason: string): string {
  if (field === 'auth' && reason === 'name_invalid') return 'That username is not accepted: use letters, digits and punctuation, without spaces or a colon.';
  if (field === 'auth' && reason === 'shape') return 'Fill in what belongs to the way you chose: the username, the header name or the name in the address.';
  if (field === 'auth' && reason === 'duplicate') return 'That name is already used by a fixed header or a value in the address.';
  if ((field === 'args' || field.startsWith('args/')) && reason === 'name_invalid') {
    return 'A {placeholder} name starts with a lowercase letter, has at most 32 letters, digits or underscores, and cannot be idempotencyKey or a reserved word such as constructor.';
  }
  if (field === 'body' && reason === 'name_invalid') return 'A name in the body is not accepted. Rename it.';
  return webReasonText(reason);
}

/** The form field a problem of the definition belongs to; '' = none (shown above the form). */
export function fieldOfProblem(field: string): string {
  if (field === 'host' || field === 'path' || field === 'query' || field.startsWith('query/')) return 'url';
  if (field === 'headers' || field.startsWith('headers/')) return 'headers';
  if (field.startsWith('args/#') || field === 'args') return 'args';
  if (field.startsWith('args/')) return `arg.${field.slice(5)}`;
  if (field === 'keyRef') return 'secret';
  if (['name', 'description', 'method', 'effect', 'body', 'auth', 'dailyLimit', 'perMinute', 'maxChars'].includes(field)) return field;
  return '';
}

// ---------------------------------------------------------------------------------------------
// From a stored tool to the form

/** A new id: `w_` and 10 of [a-z0-9]. It is a label, not a secret. */
export function newWebToolId(): string {
  const bytes = new Uint8Array(10);
  crypto.getRandomValues(bytes);
  return `w_${Array.from(bytes, (b) => (b % 36).toString(36)).join('')}`;
}

const WHOLE_PLACEHOLDER_RE = /^\{[a-z][a-zA-Z0-9_]{0,31}\}$/;

function encodePart(s: string): string {
  if (WHOLE_PLACEHOLDER_RE.test(s)) return s;
  try {
    return encodeURIComponent(s);
  } catch {
    return s;
  }
}

/** The address template of a stored definition, as the form holds it and the confirm page shows it. */
export function addressOf(t: Pick<WebToolDef, 'host' | 'path' | 'query'>): string {
  const query = t.query.map((q) => `${encodePart(q.name)}=${encodePart(q.value)}`).join('&');
  return `https://${t.host}${t.path}${query === '' ? '' : `?${query}`}`;
}

const argRow = (a: WebArg, inPath: boolean): WebArgRowView => ({
  key: a.key, type: a.type, required: a.required, requiredFixed: inPath, description: a.description,
  maxLength: a.type === 'text' ? String(a.maxLength) : '', format: a.type === 'text' ? a.format : 'any',
  choices: a.type === 'choice' ? a.choices.join('\n') : '',
  min: a.type === 'integer' || a.type === 'number' ? String(a.min) : '', max: a.type === 'integer' || a.type === 'number' ? String(a.max) : '',
});

const blankRow = (key: string, inPath: boolean): WebArgRowView => ({
  key, type: 'text', required: true, requiredFixed: inPath, description: '', maxLength: '', format: 'any', choices: '', min: '', max: '',
});

export function formOfTool(t: WebTool): WebToolFormView {
  const inPath = new Set(placeholdersOf(t).filter((p) => p.at === 'path').map((p) => p.key));
  return {
    id: t.id, isNew: false, name: t.name, description: t.description, method: t.method, effect: t.effect, url: addressOf(t),
    body: t.body === null ? '' : JSON.stringify(t.body, null, 2), headers: t.headers.map((h) => ({ name: h.name, value: h.value })),
    args: t.args.map((a) => argRow(a, inPath.has(a.key))), authKind: t.auth.kind,
    authUsername: t.auth.kind === 'basic' ? t.auth.username : '', authHeader: t.auth.kind === 'header' ? t.auth.name : '',
    authQuery: t.auth.kind === 'query' ? t.auth.name : '', dailyLimit: t.dailyLimit === null ? '' : String(t.dailyLimit),
    perMinute: String(t.perMinute), maxChars: String(t.maxChars), enabled: t.enabled,
  };
}

export function blankForm(id: string): WebToolFormView {
  return {
    id, isNew: true, name: '', description: '', method: 'GET', effect: '', url: '', body: '', headers: [], args: [], authKind: 'none',
    authUsername: '', authHeader: '', authQuery: '', dailyLimit: WEB_DEFAULT_DAILY_LIMIT === null ? '' : String(WEB_DEFAULT_DAILY_LIMIT),
    perMinute: String(WEB_DEFAULT_PER_MINUTE), maxChars: String(WEB_DEFAULT_MAX_CHARS), enabled: true,
  };
}

// ---------------------------------------------------------------------------------------------
// From the form to a definition

export interface WebFormContext {
  /** The deployment's own host name (cfg.hostname), which no web tool may call. */
  publicHostname: string;
  /** Names other tools hold (built-ins, presets, the other web tools). */
  takenNames: ReadonlySet<string>;
}

export type WebFormResult =
  | {
    ok: true; edit: SettingsEdit; fields: Record<string, string>; secret: string | null; back: string; home: string;
    /** web-put: what was typed, to show the editor again when the planner refuses the change. */
    form?: WebToolFormView;
  }
  | {
    ok: false; reasons: string[]; errors: Record<string, string[]>; back: string;
    /** web-put: what was typed, to show the editor again. null: the form is not to be trusted, or it is another form. */
    form: WebToolFormView | null;
  };

type Errors = Record<string, string[]>;

const addError = (errors: Errors, field: string, text: string): void => {
  const list = Object.prototype.hasOwnProperty.call(errors, field) ? errors[field] as string[] : [];
  if (!list.includes(text)) errors[field] = [...list, text];
};

const lf = (s: string): string => s.replace(/\r\n/g, '\n');

interface Address { host: string; path: string; query: WebPair[] }

/** `https://host/path?a=b` split into the parts a definition stores; a sentence when it is not such an address. */
export function parseAddress(url: string): Address | string {
  if (!url.startsWith('https://')) return 'The address must start with https://.';
  const rest = url.slice(8);
  if (rest.includes('#')) return 'Leave out the part after “#”: it is never sent.';
  const cut = rest.search(/[/?]/);
  const host = (cut < 0 ? rest : rest.slice(0, cut)).toLowerCase();
  if (host === '') return 'The address has no host name.';
  const tail = cut < 0 ? '' : rest.slice(cut);
  const q = tail.indexOf('?');
  const path = (q < 0 ? tail : tail.slice(0, q)) || '/';
  const query: WebPair[] = [];
  for (const part of (q < 0 ? '' : tail.slice(q + 1)).split('&')) {
    if (part === '') continue;
    const eq = part.indexOf('=');
    try {
      query.push({ name: decodeURIComponent(eq < 0 ? part : part.slice(0, eq)), value: eq < 0 ? '' : decodeURIComponent(part.slice(eq + 1)) });
    } catch {
      return 'A “%” in the address is not followed by two digits or letters A to F. Write a percent sign as %25.';
    }
  }
  return { host, path, query };
}

const INT_RE = /^(?:0|[1-9][0-9]{0,8})$/;
const NUMBER_RE = /^-?(?:0|[1-9][0-9]{0,14})(?:\.[0-9]{1,10})?$/;

/** A whole number from `min` to `max`, or null. */
const whole = (v: string, min: number, max: number): number | null => (INT_RE.test(v) && Number(v) >= min && Number(v) <= max ? Number(v) : null);

/** The posted row of placeholder `key` (null: the form had none). */
function postedRow(get: (n: string) => string, has: (n: string) => boolean, key: string, inPath: boolean): WebArgRowView | null {
  const n = (part: string): string => `arg.${key}.${part}`;
  if (!has(n('type'))) return null;
  const type = get(n('type'));
  return {
    key, type: type === 'choice' || type === 'integer' || type === 'number' || type === 'boolean' ? type : 'text',
    required: inPath || get(n('required')) === '1', requiredFixed: inPath, description: lf(get(n('description'))),
    maxLength: get(n('maxLength')).trim(), format: get(n('format')) || 'any', choices: lf(get(n('choices'))),
    min: get(n('min')).trim(), max: get(n('max')).trim(),
  };
}

/** The argument a row describes; problems with its numbers are added at `arg.<key>`. */
function argOfRow(row: WebArgRowView, errors: Errors): WebArg {
  const at = `arg.${row.key}`;
  const common = { key: row.key, description: row.description, required: row.required };
  if (row.type === 'boolean') return { ...common, type: 'boolean' };
  if (row.type === 'choice') {
    const choices = row.choices.split('\n').map((c) => c.trim()).filter((c) => c !== '');
    if (choices.length === 0) addError(errors, at, 'Give at least one value Claude may choose, one per line.');
    return { ...common, type: 'choice', choices };
  }
  if (row.type === 'integer' || row.type === 'number') {
    const ok = (v: string): boolean => NUMBER_RE.test(v) && (row.type === 'number' || !v.includes('.'));
    if (!ok(row.min) || !ok(row.max)) addError(errors, at, row.type === 'integer' ? 'Give the smallest and the largest whole number.' : 'Give the smallest and the largest number.');
    else if (Number(row.min) > Number(row.max)) addError(errors, at, 'The smallest number is above the largest.');
    return { ...common, type: row.type, min: ok(row.min) ? Number(row.min) : 0, max: ok(row.max) ? Number(row.max) : 0 };
  }
  const maxLength = row.maxLength === '' ? WEB_DEFAULT_TEXT_LENGTH : whole(row.maxLength, 1, 1_000_000);
  if (maxLength === null) addError(errors, at, 'The most characters must be a whole number.');
  const format = (WEB_TEXT_FORMATS as readonly string[]).includes(row.format) ? row.format as WebTextFormat : 'any';
  return { ...common, type: 'text', maxLength: maxLength ?? WEB_DEFAULT_TEXT_LENGTH, format };
}

/** The web-put form as a definition, or the problems by field. `stage`: the confirm page repeats the key in `secret`. */
async function putForm(params: URLSearchParams, ctx: WebFormContext, stage: 'plan' | 'apply'): Promise<WebFormResult> {
  const get = (n: string): string => params.get(n) ?? '';
  const has = (n: string): boolean => params.has(n);
  const id = get('id');
  const create = get('create');
  if (!WEB_TOOL_ID_RE.test(id) || (create !== '1' && create !== '0')) {
    return { ok: false, reasons: [UNKNOWN_REASON], errors: {}, back: WEB_TOOLS_PATH, form: null };
  }
  const back = create === '1' ? `${WEB_TOOL_PATH}?new=1` : webToolPath(id);
  const errors: Errors = {};
  const reasons: string[] = [];

  const name = get('name').trim();
  if (!isToolName(name)) addError(errors, 'name', NAME_REASON);
  else if (ctx.takenNames.has(name)) addError(errors, 'name', NAME_TAKEN_REASON);
  const description = lf(get('description'));

  const methodText = get('method');
  const method: WebMethod = (WEB_METHODS as readonly string[]).includes(methodText) ? methodText as WebMethod : 'GET';
  if (method !== methodText) addError(errors, 'method', 'Choose one of the methods in the list.');
  const effectText = get('effect');
  const effect: 'read' | 'change' = effectText === 'read' || effectText === 'change' ? effectText : method === 'GET' ? 'read' : 'change';

  const url = get('url').trim();
  const address = parseAddress(url);
  if (typeof address === 'string') addError(errors, 'url', address);

  const bodyText = lf(get('body'));
  let body: JsonValue = null;
  if (bodyText.trim() !== '') {
    try {
      body = JSON.parse(bodyText) as JsonValue;
      if (typeof body !== 'object' || body === null) addError(errors, 'body', 'The body must be a JSON object { … } or list [ … ].');
    } catch {
      addError(errors, 'body', 'The body is not valid JSON. Check the quotes, commas and brackets.');
      body = null;
    }
  }

  const typedHeaders: { name: string; value: string }[] = [];
  for (let i = 0; i < WEB_MAX_HEADERS; i++) {
    const h = { name: get(`h.${i}.name`).trim(), value: get(`h.${i}.value`).trim() };
    if (h.name !== '' || h.value !== '') typedHeaders.push(h);
  }

  const authKind = get('auth') || 'none';
  const authUsername = get('authUsername').trim();
  const authHeader = get('authHeader').trim();
  const authQuery = get('authQuery').trim();
  const auth: WebAuth = authKind === 'bearer' ? { kind: 'bearer' }
    : authKind === 'basic' ? { kind: 'basic', username: authUsername }
      : authKind === 'header' ? { kind: 'header', name: authHeader }
        : authKind === 'query' ? { kind: 'query', name: authQuery } : { kind: 'none' };
  if (auth.kind !== authKind) addError(errors, 'auth', 'Choose how the key is sent from the list.');

  const dailyText = get('dailyLimit').trim();
  const dailyLimit = dailyText === '' ? null : whole(dailyText, 0, WEB_MAX_DAILY_LIMIT);
  if (dailyText !== '' && dailyLimit === null) addError(errors, 'dailyLimit', `Enter a whole number from 0 to ${WEB_MAX_DAILY_LIMIT}, or leave it empty.`);
  const minuteText = get('perMinute').trim();
  const perMinute = minuteText === '' ? WEB_DEFAULT_PER_MINUTE : whole(minuteText, WEB_MIN_PER_MINUTE, WEB_MAX_PER_MINUTE);
  if (perMinute === null) addError(errors, 'perMinute', `Enter a whole number from ${WEB_MIN_PER_MINUTE} to ${WEB_MAX_PER_MINUTE}.`);
  const charsText = get('maxChars').trim();
  const maxChars = charsText === '' ? WEB_DEFAULT_MAX_CHARS : whole(charsText, WEB_MIN_MAX_CHARS, WEB_MAX_MAX_CHARS);
  if (maxChars === null) addError(errors, 'maxChars', `Enter a whole number from ${WEB_MIN_MAX_CHARS} to ${WEB_MAX_MAX_CHARS}.`);
  const enabled = get('enabled') === '1';

  // The key: typed on the form, and once more on the confirm page. Never put back into a page or a field list.
  const secret = stage === 'plan' || get('secretSet') === '1' ? get('secret').trim() : '';
  if (stage === 'apply' && get('secretSet') === '1' && secret === '') addError(errors, 'secret', KEY_AGAIN_REASON);
  if (secret !== '' && auth.kind === 'none') addError(errors, 'secret', KEY_UNWANTED_REASON);
  else if (secret !== '' && !WEB_KEY_RE.test(secret)) addError(errors, 'secret', KEY_FORM_REASON);
  else if (secret === '' && create === '1' && auth.kind !== 'none' && get('secretSet') !== '1') addError(errors, 'secret', KEY_NEEDED_REASON);

  // The placeholders decide which rows there are: one for each, in the order they appear. A row whose placeholder is gone
  // is dropped.
  const draft: WebToolDef = {
    name, description, enabled, effect, method,
    host: typeof address === 'string' ? '' : address.host, path: typeof address === 'string' ? '/' : address.path,
    query: typeof address === 'string' ? [] : address.query, headers: typedHeaders, body, args: [], auth, keyRef: null,
    dailyLimit, perMinute: perMinute ?? WEB_DEFAULT_PER_MINUTE, maxChars: maxChars ?? WEB_DEFAULT_MAX_CHARS,
  };
  const found = placeholdersOf(draft);
  const inPath = new Set(found.filter((p) => p.at === 'path').map((p) => p.key));
  let keys = [...new Set(found.map((p) => p.key))];
  // With an address that cannot be read, the rows already filled in are kept.
  if (typeof address === 'string') {
    const posted = [...params.keys()].flatMap((k) => {
      const m = /^arg\.([a-z][a-zA-Z0-9_]{0,31})\.type$/.exec(k);
      return m === null ? [] : [m[1] as string];
    });
    keys = [...new Set([...keys, ...posted])];
  }
  const rows: WebArgRowView[] = [];
  const needed = new Set<string>();
  const args: WebArg[] = [];
  for (const key of keys) {
    const posted = postedRow(get, has, key, inPath.has(key));
    rows.push(posted ?? blankRow(key, inPath.has(key)));
    if (posted === null) {
      needed.add(key);
      addError(errors, `arg.${key}`, rowNeededReason(key));
      // Stands in for the row to come, so that the check below goes on to the other fields.
      args.push({ key, description: key, required: true, type: 'text', maxLength: WEB_DEFAULT_TEXT_LENGTH, format: 'any' });
    } else {
      args.push(argOfRow(posted, errors));
    }
  }

  const def: WebToolDef = { ...draft, args };
  // The definition check itself (one problem at a time), unless the address could not even be split.
  if (typeof address !== 'string') {
    // The key reference is the planner's to set; a stand-in of the right form is judged with the rest.
    const keyRef = auth.kind === 'none' ? null : `tool:${id}:${'0'.repeat(12)}`;
    const problem: WebToolProblem | null = webToolProblem({ ...def, keyRef }, ctx.publicHostname);
    if (problem !== null) {
      const field = fieldOfProblem(problem.field);
      const about = problem.field.startsWith('args/') ? problem.field.slice(5) : null;
      if (!(about !== null && needed.has(about))) {
        if (field === '') reasons.push(webProblemWords(problem.field, problem.reason));
        else if (errors[field] === undefined) addError(errors, field, webProblemWords(problem.field, problem.reason));
      }
    }
  }

  const form: WebToolFormView = {
    id, isNew: create === '1', name, description, method, effect: effectText === 'read' || effectText === 'change' ? effectText : '', url,
    body: bodyText, headers: typedHeaders, args: rows, authKind: auth.kind, authUsername, authHeader, authQuery, dailyLimit: dailyText,
    perMinute: minuteText, maxChars: charsText, enabled,
  };
  if (Object.keys(errors).length > 0 || reasons.length > 0) return { ok: false, reasons, errors, back, form };

  const fields: Record<string, string> = {
    edit: 'web-put', id, create, name, description, method, effect: form.effect, url, body: bodyText, auth: auth.kind, authUsername,
    authHeader, authQuery, dailyLimit: dailyText, perMinute: minuteText, maxChars: charsText, enabled: enabled ? '1' : '',
    secretSet: secret !== '' ? '1' : '',
  };
  typedHeaders.forEach((h, i) => {
    fields[`h.${i}.name`] = h.name;
    fields[`h.${i}.value`] = h.value;
  });
  for (const r of rows) {
    const n = (part: string): string => `arg.${r.key}.${part}`;
    Object.assign(fields, {
      [n('type')]: r.type, [n('required')]: r.required ? '1' : '', [n('description')]: r.description, [n('maxLength')]: r.maxLength,
      [n('format')]: r.format, [n('choices')]: r.choices, [n('min')]: r.min, [n('max')]: r.max,
    });
  }
  // The planner sets the key reference itself and refuses a definition that brings one.
  const { keyRef: _keyRef, ...tool } = def;
  return {
    ok: true,
    edit: { kind: 'web.put', id, create: create === '1', tool, ...(secret !== '' ? { key: secret } : {}) },
    fields, secret: secret !== '' ? secret : null, back, home: WEB_TOOLS_PATH, form,
  };
}

/** The edit of a web tool form, or null when `edit` is none of them. */
export async function parseWebToolsEdit(edit: string, params: URLSearchParams, ctx: WebFormContext, stage: 'plan' | 'apply'): Promise<WebFormResult | null> {
  if (!isWebEdit(edit)) return null;
  const refused = (reason: string, back = WEB_TOOLS_PATH): WebFormResult => ({ ok: false, reasons: [reason], errors: {}, back, form: null });
  for (const k of new Set(params.keys())) if (params.getAll(k).length > 1) return refused(DUPLICATE_REASON);
  if (edit === 'web-put') return putForm(params, ctx, stage);
  const done = (e: SettingsEdit, fields: Record<string, string>): WebFormResult =>
    ({ ok: true, edit: e, fields: { edit, ...fields }, secret: null, back: WEB_TOOLS_PATH, home: WEB_TOOLS_PATH });
  if (edit === 'web-daily') {
    const v = (params.get('dailyCalls') ?? '').trim();
    const n = v === '' ? null : whole(v, 0, WEB_MAX_GLOBAL_DAILY);
    if (v !== '' && n === null) return refused(`Enter a whole number from 0 to ${WEB_MAX_GLOBAL_DAILY}, or leave it empty for no limit.`);
    return done({ kind: 'web.global', dailyCalls: n }, { dailyCalls: v });
  }
  const id = params.get('id') ?? '';
  if (!WEB_TOOL_ID_RE.test(id)) return refused(UNKNOWN_REASON);
  if (edit === 'web-remove') return done({ kind: 'web.remove', id }, { id });
  const on = params.get('on');
  if (on !== '1' && on !== '0') return refused('That form was not filled in correctly.');
  return done({ kind: 'web.switch', id, on: on === '1' }, { id, on });
}

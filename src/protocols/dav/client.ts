// DavClient: the CalDAV/CardDAV request layer over Egress (DESIGN §6.11 status mapping, §9.5 retry policy).
// No Workers-runtime module imports, and Egress is imported with `import type` only (§5.1, §10.3): this module never
// touches the network itself; every request goes through `egress.davFetch`, which enforces the host pin,
// the caller-header allowlist and the response size cap, and attaches the credential only after validation.
import type { ServiceContext } from '../../core/context';
import type { DavHttpResponse, DavService, Egress } from '../../core/egress';
import { BridgeError } from '../../core/errors';
import { strongEtag, strongEtagOrNull } from '../../core/etag';
import { LIMITS } from '../../core/limits';
import type { Logger } from '../../core/log';
import { davHostAllowed, type PasswordOwner } from '../../core/provider-endpoints';
import { withRetry } from '../../core/retry';
import { isValidPath, splitAbsoluteHref } from './href';
import { parseMultistatus, parseMultistatusDetailed, type DavResponse } from './multistatus';
import { childNamed, parseXml } from './xml';

type Method = 'PROPFIND' | 'REPORT' | 'GET' | 'PUT' | 'DELETE';

/** Per-service host check without a login (iCloud with the Worker secret; stricter than the egress pin, which admits both DAV
 *  hosts). With a login the hosts are the login's own (davHostAllowed). */
const SERVICE_HOST_RE: Readonly<Record<DavService, RegExp>> = {
  caldav: /^(p\d{1,3}-)?caldav\.icloud\.com$/,
  carddav: /^(p\d{1,3}-)?contacts\.icloud\.com$/,
};

/** §9.5: PROPFIND/REPORT/GET — 4 attempts; PUT/DELETE — 3 attempts on 503/429 only. 300 ms × 2^n, full jitter. */
const READ_POLICY = { attempts: 4, baseMs: 300, maxMs: 5_000 } as const;
const WRITE_POLICY = { attempts: 3, baseMs: 300, maxMs: 5_000 } as const;
const RETRY_AFTER_MAX_MS = 5_000;
const READ_RETRY_STATUSES: ReadonlySet<number> = new Set([429, 500, 502, 503, 504]);
const WRITE_RETRY_STATUSES: ReadonlySet<number> = new Set([429, 503]);
const XML_CONTENT_TYPE = 'application/xml; charset=utf-8';

/** Internal wrapper marking an attempt as retryable; unwrapped before anything leaves this module. */
class Retryable extends Error {
  constructor(readonly final: BridgeError, readonly afterMs: number | undefined) {
    super('retryable');
  }
}

function retryAfterMs(h: string | null, now: number): number | undefined {
  if (h === null) return undefined;
  const v = h.trim();
  let ms: number | undefined;
  if (/^\d{1,6}$/.test(v)) ms = Number(v) * 1000;
  else {
    const t = Date.parse(v);
    if (Number.isFinite(t)) ms = Math.max(0, t - now);
  }
  return ms === undefined ? undefined : Math.min(ms, RETRY_AFTER_MAX_MS);
}

/**
 * The circuit breaker as the DAV client sees it (GATEWAY-P4b plan §4(d)). Declared here, not in gateway code, because
 * protocol modules import only core and protocol modules; `davCircuitPort` in src/gateway/account-state.ts satisfies it
 * structurally and is what the services pass. The client never calls the Durable Object for circuits itself.
 *  - `check()`: before the client's first request; resolves to the credential fingerprint once the breaker is closed,
 *    rejects with circuit_open when it is open and with a BridgeError (internal, or internal{state_method_missing},
 *    which must stay distinguishable) when the check fails.
 *  - `note(outcome, fp)`: after the first 2xx and after every 401. Advisory: it swallows ordinary failures itself and
 *    rejects only for an error that must not be swallowed (internal{state_method_missing}).
 */
export interface DavCircuit {
  check(): Promise<string>;
  note(outcome: 'ok' | 'failed', fingerprint: string): Promise<void>;
}

export interface DavClientOptions {
  egress: Egress; service: DavService; circuit: DavCircuit; log: Logger; sctx: ServiceContext;
  /**
   * S5a: the account's login (passwordLoginOf), when it is not iCloud with the Worker secret. It is passed on every
   * davFetch, where it decides the hosts and the password together; this client admits the same hosts (davHostAllowed).
   * Absent: iCloud's hosts, and no `login` property on the request, exactly as before.
   */
  login?: PasswordOwner;
  /** S5b: iCloud's sign-in name when it comes from the panel (icloudUserOf), passed on every davFetch. Absent: no `icloudUser`
   *  property on the request, and the egress uses the config file's name, exactly as before. */
  icloudUser?: string;
}

export class DavClient {
  readonly service: DavService;
  private readonly o: DavClientOptions;
  private circuit: Promise<string> | null = null;   // resolves to the credential fingerprint once the breaker is closed
  private authOkNoted = false;

  constructor(o: DavClientOptions) {
    if (o.service !== 'caldav' && o.service !== 'carddav') throw new BridgeError('internal');
    this.o = o;
    this.service = o.service;
  }

  /** PROPFIND → parsed 207 responses. */
  async propfind(url: string, depth: 0 | 1, body: string): Promise<DavResponse[]> {
    return (await this.propfindDetailed(url, depth, body)).responses;
  }

  /** PROPFIND, also returning the final URL after egress-validated redirects (discovery resolves relative hrefs against it). */
  async propfindDetailed(url: string, depth: 0 | 1, body: string): Promise<{ responses: DavResponse[]; finalUrl: string }> {
    const res = await this.exchange('PROPFIND', url, { Depth: depthHeader(depth), 'Content-Type': XML_CONTENT_TYPE }, body);
    return { responses: parseMultistatus(res.body, this.o.log), finalUrl: res.finalUrl };
  }

  /** REPORT (calendar-query, addressbook-multiget, …) → parsed 207 responses. */
  async report(url: string, depth: 0 | 1, body: string): Promise<DavResponse[]> {
    const res = await this.exchange('REPORT', url, { Depth: depthHeader(depth), 'Content-Type': XML_CONTENT_TYPE }, body);
    return parseMultistatus(res.body, this.o.log);
  }

  /**
   * REPORT, also returning the final URL and the multistatus-level {DAV:}sync-token (sync-collection, RFC 6578).
   * Unlike `report`, a 403 whose body is a {DAV:}error with {DAV:}valid-sync-token (an invalid or expired token) is
   * `not_found{reason:'sync_token_invalid'}`; any other 403 is still a plain `not_found`. Additive; `report` is unchanged.
   */
  async reportDetailed(url: string, depth: 0 | 1, body: string): Promise<{ responses: DavResponse[]; finalUrl: string; syncToken: string | null }> {
    const res = await this.exchange('REPORT', url, { Depth: depthHeader(depth), 'Content-Type': XML_CONTENT_TYPE }, body, false, true);
    const parsed = parseMultistatusDetailed(res.body, this.o.log);
    return { responses: parsed.responses, finalUrl: res.finalUrl, syncToken: parsed.syncToken };
  }

  /** GET a single resource; the ETag comes from the response header, in strong form (D4c-0a: iCloud may send W/). */
  async get(url: string): Promise<{ body: string; etag: string | null }> {
    const res = await this.exchange('GET', url, {}, undefined);
    return { body: res.body, etag: strongEtagOrNull(res.headers.get('etag')) };
  }

  /**
   * Conditional PUT. `{ ifNoneMatch: '*' }` creates; `{ ifMatch }` updates. Network errors and timeouts are
   * `outcome_unknown` (never retried); a 412 on a retried create is `outcome_unknown` too.
   * If-Match is sent in strong form (it uses strong comparison, RFC 9110 §13.1.1); `*` is refused (`internal`) before
   * any request, since it would overwrite unconditionally. The returned ETag is in strong form.
   */
  async put(url: string, body: string, contentType: string, cond: { ifMatch: string } | { ifNoneMatch: '*' }): Promise<{ etag: string | null }> {
    const headers: Record<string, string> = { 'Content-Type': contentType };
    let createOnly = false;
    if ('ifNoneMatch' in cond) {
      if (cond.ifNoneMatch !== '*') throw new BridgeError('internal');
      headers['If-None-Match'] = '*';
      createOnly = true;
    } else if (typeof cond.ifMatch === 'string' && cond.ifMatch.length > 0) {
      if (cond.ifMatch.trim() === '*') throw new BridgeError('internal');
      headers['If-Match'] = strongEtag(cond.ifMatch);
    } else {
      throw new BridgeError('internal');
    }
    const res = await this.exchange('PUT', url, headers, body, createOnly);
    return { etag: strongEtagOrNull(res.headers.get('etag')) };
  }

  /** Conditional DELETE with If-Match, sent in strong form; `*` is refused (`internal`) before any request. */
  async delete(url: string, ifMatch: string): Promise<void> {
    if (typeof ifMatch !== 'string' || ifMatch.length === 0) throw new BridgeError('internal');
    if (ifMatch.trim() === '*') throw new BridgeError('internal');
    await this.exchange('DELETE', url, { 'If-Match': strongEtag(ifMatch) }, undefined);
  }

  /**
   * The DAV transport of the connector handles (D4c-calendar, C§23.5; additive, no other method changed): ONE
   * request through exactly the machinery the methods above use: the URL check, the deadline check, the circuit check
   * before this client's first request, the retries with jitter and their `upstream` warn lines (reads 4 attempts,
   * writes 3 on 429/503 only, a network error on a write outcome_unknown), auth noting, the status mapping and the refusal
   * of a response served off this client's service host. `headers` are sent exactly as given (the handle spells them as
   * these methods do); `If-None-Match: *` selects `put`'s create semantics (a 412 on a retried attempt is outcome_unknown).
   * `o.onRedirect` is handed to the egress, which calls it with each redirect target before following it (the handle
   * passes it for write routes; without it every redirect is followed as before). Answers only a 2xx response; every other
   * outcome is the error the methods above throw. It parses nothing and checks no header value: the handle sends only what
   * its route checker accepted, and the caller parses the body (the methods above do both).
   */
  async send(method: 'PROPFIND' | 'REPORT' | 'GET' | 'PUT' | 'DELETE', url: string, headers: Record<string, string>,
    body: string | undefined, o?: { readonly onRedirect?: (next: string) => boolean }): Promise<DavHttpResponse> {
    return this.exchange(method, url, headers, body, headers['If-None-Match'] === '*', false, o?.onRedirect);
  }

  // -------------------------------------------------------------------------------------------

  private checkUrl(url: string): void {
    const abs = typeof url === 'string' ? splitAbsoluteHref(url) : null;
    if (abs === null || !isValidPath(abs.path) || abs.origin.includes(':', 6)) throw new BridgeError('internal');
    if (!this.isServiceHost(abs.origin.slice('https://'.length))) throw new BridgeError('internal');
  }

  /** The per-service host rule: the login's own hosts for this service, or iCloud's without a login. */
  private isServiceHost(host: string): boolean {
    const login = this.o.login;
    return login === undefined ? SERVICE_HOST_RE[this.service].test(host) : davHostAllowed(login, this.service, host);
  }

  /** True when `url` is an absolute https URL on this client's own service host (the per-service rule `checkUrl` applies to requests). */
  private isServiceUrl(url: unknown): boolean {
    const abs = typeof url === 'string' ? splitAbsoluteHref(url) : null;
    if (abs === null || abs.origin.includes(':', 6)) return false;
    return this.isServiceHost(abs.origin.slice('https://'.length));
  }

  /**
   * The circuit port's `check()` before this client's first request; open → circuit_open with no network I/O. A
   * BridgeError from the port (circuit_open, internal, internal{state_method_missing}) passes through unchanged; any
   * other failure is `internal`, as today.
   */
  private ensureCircuit(): Promise<string> {
    if (this.circuit === null) {
      this.circuit = (async () => {
        try {
          return await this.o.circuit.check();
        } catch (e) {
          if (e instanceof BridgeError) throw e;
          throw new BridgeError('internal');
        }
      })();
      this.circuit.catch(() => { this.circuit = null; });
    }
    return this.circuit;
  }

  /**
   * The breaker signal through the port. Advisory, as today: an ordinary failure is swallowed; a BridgeError the port
   * rejects with (internal{state_method_missing}) is rethrown, never turned into anything else.
   */
  private async noteAuth(outcome: 'ok' | 'failed', fp: string): Promise<void> {
    await this.o.circuit.note(outcome, fp).catch((e: unknown) => {
      if (e instanceof BridgeError) throw e;
    });
  }

  private deadlineError(): BridgeError {
    return new BridgeError('upstream_unavailable', { reason: 'deadline' });
  }

  private async exchange(method: Method, url: string, headers: Record<string, string>, body: string | undefined, createOnly = false,
    syncPrecondition = false, onRedirect?: (next: string) => boolean): Promise<DavHttpResponse> {
    this.checkUrl(url);
    const { sctx, log } = this.o;
    if (sctx.signal.aborted || Date.now() >= sctx.deadlineAt) throw this.deadlineError();
    const fp = await this.ensureCircuit();
    const write = method === 'PUT' || method === 'DELETE';
    const retryStatuses = write ? WRITE_RETRY_STATUSES : READ_RETRY_STATUSES;
    try {
      return await withRetry(async (attempt) => {
        const remaining = sctx.deadlineAt - Date.now();
        if (sctx.signal.aborted || remaining <= 0) throw this.deadlineError();
        let res: DavHttpResponse;
        try {
          res = await this.o.egress.davFetch({
            service: this.service, method, url, headers, ...(body !== undefined ? { body } : {}),
            timeoutMs: Math.min(LIMITS.davRequestMs, remaining), maxResponseBytes: LIMITS.davMaxResponseBytes,
            ...(onRedirect !== undefined ? { onRedirect } : {}),
            ...(this.o.login !== undefined ? { login: this.o.login } : {}),
            ...(this.o.icloudUser !== undefined ? { icloudUser: this.o.icloudUser } : {}),
          });
        } catch (e) {
          const reason = e instanceof BridgeError ? e.detail.reason : 'network';
          const transient = !(e instanceof BridgeError) || (e.code === 'upstream_unavailable' && (reason === 'network' || reason === 'timeout'));
          if (transient) {
            log.warn('upstream', { cid: sctx.correlationId, upstream: this.service, attempt, reason: reason ?? 'network' });
            // A write that may have reached the server is ambiguous and is never retried.
            if (write) throw new BridgeError('outcome_unknown');
            throw new Retryable(new BridgeError('upstream_unavailable', { reason: reason ?? 'network' }), undefined);
          }
          throw e;
        }
        // Egress admits both DAV hosts for every redirect hop: a response served by the other service's host (or by
        // anything that is not this service's host) never belongs to this client, whatever its status.
        if (!this.isServiceUrl(res.finalUrl)) {
          log.warn('upstream', { cid: sctx.correlationId, upstream: this.service, attempt, reason: 'redirect_rejected' });
          throw new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' });
        }
        return this.mapStatus(res, method, write, attempt, createOnly, retryStatuses, fp, syncPrecondition);
      }, write ? WRITE_POLICY : READ_POLICY, (e) => (e instanceof Retryable ? { retry: true, ...(e.afterMs !== undefined ? { afterMs: e.afterMs } : {}) } : { retry: false }), sctx.deadlineAt);
    } catch (e) {
      if (e instanceof Retryable) throw e.final;
      throw e;
    }
  }

  private async mapStatus(res: DavHttpResponse, method: Method, write: boolean, attempt: number, createOnly: boolean,
    retryStatuses: ReadonlySet<number>, fp: string, syncPrecondition = false): Promise<DavHttpResponse> {
    const { sctx, log } = this.o;
    const s = res.status;
    if (s >= 200 && s <= 299) {
      if (!this.authOkNoted) {
        this.authOkNoted = true;
        await this.noteAuth('ok', fp);
      }
      return res;
    }
    log.warn('upstream', { cid: sctx.correlationId, upstream: this.service, status: s, attempt, reason: method.toLowerCase() });
    if (s === 401) {
      await this.noteAuth('failed', fp);
      throw new BridgeError('upstream_auth_failed');
    }
    if (retryStatuses.has(s)) {
      const reason = s === 429 || s === 503 ? 'server_busy' : 'server_error';
      throw new Retryable(new BridgeError('upstream_unavailable', { reason }), retryAfterMs(res.headers.get('retry-after'), Date.now()));
    }
    switch (s) {
      case 404: throw new BridgeError('not_found');
      case 412:
        // The first attempt of a retried create may have succeeded before its 503/429 answer was lost.
        if (createOnly && attempt > 0) throw new BridgeError('outcome_unknown');
        throw new BridgeError('conflict');
      case 413: throw new BridgeError('too_large');
      case 403:
        if (write) throw new BridgeError('readonly_calendar');
        if (syncPrecondition && isSyncTokenPrecondition(res.body)) throw new BridgeError('not_found', { reason: 'sync_token_invalid' });
        throw new BridgeError('not_found');
      default: throw new BridgeError('upstream_unavailable', { reason: 'unexpected_status' });
    }
  }
}

/** True when a 403 body is a {DAV:}error naming the valid-sync-token precondition (RFC 6578 §3.2). Never throws. */
function isSyncTokenPrecondition(body: string): boolean {
  try {
    const root = parseXml(body);
    return root.name === '{DAV:}error' && childNamed(root, '{DAV:}valid-sync-token') !== null;
  } catch {
    return false;
  }
}

function depthHeader(depth: 0 | 1): string {
  if (depth !== 0 && depth !== 1) throw new BridgeError('internal');
  return String(depth);
}

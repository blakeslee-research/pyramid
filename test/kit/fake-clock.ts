// Test kit (GATEWAY-CONTRACTS C§11 "Test helpers", C§15): the controllable clock of the conformance kit. Test code.
//
// The same shape as test/fakes/fake-state.ts FakeClock (`now` is a bound arrow, `advance`, `set`), plus listeners, so the
// kit can react when time passes: fakeHandles aborts the IMAP session's signal once the clock reaches the handles'
// deadline, which is how a "slow command" of the scripted IMAP world turns into a passed deadline that the real client
// and the real handles then enforce.

/** 11 Nov 2026 12:00:00 UTC, the start time the existing fakes use. */
export const KIT_EPOCH = Date.UTC(2026, 10, 11, 12, 0, 0);

export class FakeClock {
  private t: number;
  private readonly listeners: ((now: number) => void)[] = [];

  constructor(start: number = KIT_EPOCH) {
    this.t = start;
  }

  /** Epoch ms (a bound arrow, so it can be handed out as a function). */
  readonly now = (): number => this.t;

  /** Moves the clock forward by `ms` (≥ 0) and tells every listener. */
  advance(ms: number): void {
    if (!Number.isFinite(ms) || ms < 0) throw new Error('FakeClock.advance: a finite, non-negative number of ms');
    this.set(this.t + ms);
  }

  /** Sets the clock (it may move backwards: a test that does so says why) and tells every listener. */
  set(ms: number): void {
    if (!Number.isFinite(ms)) throw new Error('FakeClock.set: a finite epoch ms');
    this.t = ms;
    for (const l of [...this.listeners]) l(this.t);
  }

  /** Calls `fn(now)` after every change; returns the function that removes it. */
  onChange(fn: (now: number) => void): () => void {
    this.listeners.push(fn);
    return () => {
      const i = this.listeners.indexOf(fn);
      if (i >= 0) this.listeners.splice(i, 1);
    };
  }
}

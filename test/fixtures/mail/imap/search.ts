// Large `* SEARCH` fixtures (DESIGN §9.1 "Search", §10.1 "a 100,000-UID * SEARCH line"), generated deterministically
// instead of committed as a ~700 KB file. Same seed → same line.

/** mulberry32: a small deterministic PRNG returning floats in [0, 1). */
export function prng(seed: number): () => number {
  let s = seed | 0;
  return () => {
    s = (s + 0x6d2b79f5) | 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export interface SearchFixture {
  /** The response line without CRLF, e.g. '* SEARCH 17 3 …'. */
  readonly line: string;
  /** Every UID in the line, ascending. */
  readonly uids: readonly number[];
}

/**
 * `count` distinct UIDs with random gaps of 1–5 (so the highest is about 3 × count), listed ascending (as iCloud does)
 * or shuffled (to exercise the top-K heap).
 */
export function searchFixture(count: number, order: 'ascending' | 'shuffled' = 'shuffled', seed = 20261111): SearchFixture {
  const rnd = prng(seed);
  const uids: number[] = [];
  let u = 0;
  for (let i = 0; i < count; i++) {
    u += 1 + Math.floor(rnd() * 5);
    uids.push(u);
  }
  const listed = [...uids];
  if (order === 'shuffled') {
    for (let i = listed.length - 1; i > 0; i--) {
      const j = Math.floor(rnd() * (i + 1));
      [listed[i], listed[j]] = [listed[j]!, listed[i]!];
    }
  }
  return { line: listed.length === 0 ? '* SEARCH' : `* SEARCH ${listed.join(' ')}`, uids };
}

/** The 100,000-UID fixture required by DESIGN §10.1. */
export const SEARCH_100K: SearchFixture = searchFixture(100_000);

/** A SEARCH line longer than `bytes` (repeating one 7-digit UID), for the over-cap tests. */
export function oversizedSearchLine(bytes: number): string {
  const unit = ' 1234567';
  return `* SEARCH${unit.repeat(Math.ceil(bytes / unit.length) + 1)}`;
}

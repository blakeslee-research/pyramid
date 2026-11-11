// Idempotency records (SEC-38): keyed by the key alone, kept 24 h; a different tool or fingerprint is a
// mismatch; 'failed' deletes the record so the caller may retry.
import { expect, it } from 'vitest';
import { describeBoth, expectInvalid, HOUR } from './helpers';

describeBoth('idempotency (SEC-38)', (make) => {
  it('new → in_progress → done replays the stored result', async () => {
    const { state } = await make();
    expect(await state.idemBegin('key-1', 'mail_send', 'fp')).toEqual({ state: 'new' });
    expect(await state.idemBegin('key-1', 'mail_send', 'fp')).toEqual({ state: 'in_progress' });
    await state.idemFinish('key-1', 'done', '{"ok":true}');
    expect(await state.idemBegin('key-1', 'mail_send', 'fp')).toEqual({ state: 'done', resultJson: '{"ok":true}' });
    expect(await state.idemBegin('key-1', 'mail_send', 'fp')).toEqual({ state: 'done', resultJson: '{"ok":true}' });
  });

  it('unknown is sticky', async () => {
    const { state } = await make();
    await state.idemBegin('key-1', 'mail_send', 'fp');
    await state.idemFinish('key-1', 'unknown');
    expect(await state.idemBegin('key-1', 'mail_send', 'fp')).toEqual({ state: 'unknown' });
  });

  it('failed deletes the record so a retry starts afresh', async () => {
    const { state } = await make();
    await state.idemBegin('key-1', 'mail_draft', 'fp');
    await state.idemFinish('key-1', 'failed');
    expect(await state.idemBegin('key-1', 'mail_draft', 'fp')).toEqual({ state: 'new' });
  });

  it('a different tool or fingerprint under the same key is a mismatch', async () => {
    const { state } = await make();
    await state.idemBegin('key-1', 'mail_send', 'fp-1');
    expect(await state.idemBegin('key-1', 'mail_draft', 'fp-1')).toEqual({ state: 'mismatch' });
    expect(await state.idemBegin('key-1', 'mail_send', 'fp-2')).toEqual({ state: 'mismatch' });
    await state.idemFinish('key-1', 'done', '1');
    expect(await state.idemBegin('key-1', 'mail_send', 'fp-2')).toEqual({ state: 'mismatch' });
  });

  it('records expire after 24 h', async () => {
    const { state, clock } = await make();
    await state.idemBegin('key-1', 'mail_send', 'fp');
    await state.idemFinish('key-1', 'done', '"r"');
    clock.advance(24 * HOUR - 1);
    expect((await state.idemBegin('key-1', 'mail_send', 'fp')).state).toBe('done');
    clock.advance(1);
    expect(await state.idemBegin('key-1', 'calendar_create_event', 'other')).toEqual({ state: 'new' });
  });

  it('finishing an unknown key is a no-op', async () => {
    const { state } = await make();
    await state.idemFinish('nope', 'done', '1');
    await state.idemFinish('nope', 'unknown');
    expect(await state.idemBegin('nope', 't', 'f')).toEqual({ state: 'new' });
  });

  it('an empty result string is stored as given', async () => {
    const { state } = await make();
    await state.idemBegin('k', 't', 'f');
    await state.idemFinish('k', 'done', '');
    expect(await state.idemBegin('k', 't', 'f')).toEqual({ state: 'done', resultJson: '' });
  });

  it('concurrent begins with one key: exactly one is new', async () => {
    const { state } = await make();
    const results = await Promise.all(Array.from({ length: 8 }, () => state.idemBegin('race', 'mail_send', 'fp')));
    expect(results.filter((r) => r.state === 'new')).toHaveLength(1);
    expect(results.filter((r) => r.state === 'in_progress')).toHaveLength(7);
  });

  it('validates arguments', async () => {
    const { state } = await make();
    await expectInvalid(state.idemBegin('', 't', 'f'));
    await expectInvalid(state.idemBegin('k'.repeat(513), 't', 'f'));
    await expectInvalid(state.idemBegin('k', '', 'f'));
    await expectInvalid(state.idemBegin('k', 't', 'f'.repeat(513)));
    await expectInvalid(state.idemFinish('k', 'done'));
    await expectInvalid(state.idemFinish('k', 'maybe' as 'done', '1'));
    await expectInvalid(state.idemFinish('k', 'done', 'x'.repeat(262_145)));
    await expectInvalid(state.idemFinish('k', 'unknown', 'x'.repeat(262_145)));
    await state.idemBegin('k', 't', 'f');
    await state.idemFinish('k', 'done', 'x'.repeat(262_144));
    expect(await state.idemBegin('k', 't', 'f')).toEqual({ state: 'done', resultJson: 'x'.repeat(262_144) });
  });
});

// src/gateway/mail-filter/rules.ts: how each kind of rule matches, the order of the decision, and which folders are visible.
// Rule values go through canonicalRuleValue (what the panel stores) and addresses through canonicalAddr (what facts.ts does),
// so these tests cover the normalisation of both sides together.
import { describe, expect, it } from 'vitest';
import { MAIL_FOLDER_ROLES, type MailRole } from '../../../../src/categories/mail/dto';
import {
  decideFacts, folderVisible, needsFolderFacts, needsKnownFolder, needsPreview, ruleMatches,
} from '../../../../src/gateway/mail-filter/rules';
import type { Addr, Facts, FilterPolicy, FilterRule, FolderFact, RuleEffect, RuleField } from '../../../../src/gateway/mail-filter/types';
import { canonicalAddr, canonicalRuleValue, FOLDER_ROLE_WORDS } from '../../../../src/settings/mail-filter-doc';

const addr = (s: string): Addr => {
  const a = canonicalAddr(s);
  if (a === null) throw new Error(`not an address: ${s}`);
  return a;
};
interface Mail { from?: string[]; names?: string[]; to?: string[]; cc?: string[]; subject?: string; folders?: FolderFact[]; truncated?: boolean; preview?: string | null }
const mail = (o: Mail = {}): Facts => ({
  from: (o.from ?? ['someone@elsewhere.example']).map(addr), fromNames: o.names ?? [], to: (o.to ?? []).map(addr), cc: (o.cc ?? []).map(addr),
  subject: o.subject ?? '', folders: o.folders ?? [], labelsTruncated: o.truncated ?? false, receivedAt: null, preview: o.preview ?? null,
});
const folder = (path: string, o: { sep?: string; segments?: string[]; role?: MailRole | null; hints?: MailRole[]; within?: MailRole[] } = {}): FolderFact => ({
  path, segments: o.segments ?? path.split(o.sep ?? '/'), role: o.role ?? null, roleHints: o.hints ?? [], ...(o.within === undefined ? {} : { within: o.within }),
});

const stored = (kind: FilterRule['kind'], effect: RuleEffect, raw: string): string => {
  const v = canonicalRuleValue(kind, effect, raw);
  if (!v.ok) throw new Error(`refused: ${kind} ${raw} (${v.reason})`);
  return v.value;
};
const sender = (kind: 'address' | 'domain', effect: RuleEffect, raw: string, field: RuleField = 'from'): FilterRule => ({ kind, effect, value: stored(kind, effect, raw), field });
const text = (kind: 'folder' | 'subject', effect: RuleEffect, raw: string): FilterRule => ({ kind, effect, value: stored(kind, effect, raw) });
const policy = (o: Partial<FilterPolicy> = {}): FilterPolicy => ({ mode: 'block', rules: [], categories: [], ai: false, ...o });

describe('address rules', () => {
  const rule = sender('address', 'block', 'Alice@Example.COM');

  it('compare the parsed address, whatever its case or width', () => {
    expect(rule.value).toBe('alice@example.com');
    for (const from of ['alice@example.com', 'ALICE@EXAMPLE.COM', '\uff41lice@example.com', 'al\u200bice@exam\u00adple.com', 'alice@example.com.']) {
      expect(ruleMatches(rule, mail({ from: [from] })), JSON.stringify(from)).toBe(true);
    }
    for (const from of ['alic@example.com', 'xalice@example.com', 'alice@mail.example.com', 'alice@example.com.evil.example', 'alice.b@example.com', 'al.ice@example.com']) {
      expect(ruleMatches(rule, mail({ from: [from] })), from).toBe(false);
    }
    expect(ruleMatches(rule, mail({ from: [] }))).toBe(false);
    expect(ruleMatches(rule, mail({ from: ['other@example.com', 'alice@example.com'] }))).toBe(true);
  });

  it('a display name is never an address', () => {
    expect(ruleMatches(rule, mail({ from: ['evil@elsewhere.example'], names: ['alice@example.com'] }))).toBe(false);
    expect(ruleMatches(rule, mail({ from: ['alice@example.com'], names: ['Somebody Else'] }))).toBe(true);
    // The trick the other way round: the bank's name on a message from another address is judged by that address.
    const allow = policy({ mode: 'allow', rules: [sender('address', 'allow', 'alerts@bank.example')] });
    expect(decideFacts(allow, mail({ from: ['evil@elsewhere.example'], names: ['alerts@bank.example'] }))).toEqual({ kind: 'hidden', by: 'allow' });
  });

  it('a block rule covers the plus variants, an allow rule only the address itself', () => {
    const allow = sender('address', 'allow', 'alice@example.com');
    for (const from of ['alice+shop@example.com', 'alice+a+b@example.com', 'Alice+@example.com']) {
      expect(ruleMatches(rule, mail({ from: [from] })), from).toBe(true);
      expect(ruleMatches(allow, mail({ from: [from] })), from).toBe(false);
    }
    expect(ruleMatches(allow, mail({ from: ['alice@example.com'] }))).toBe(true);
    expect(ruleMatches(rule, mail({ from: ['alice+shop@other.example'] }))).toBe(false);
    // A rule that names a plus variant does not cover the plain address.
    const tagged = sender('address', 'block', 'alice+shop@example.com');
    expect(ruleMatches(tagged, mail({ from: ['alice@example.com'] }))).toBe(false);
    expect(ruleMatches(tagged, mail({ from: ['alice+shop@example.com'] }))).toBe(true);
    expect(ruleMatches(tagged, mail({ from: ['alice+shopping@example.com'] }))).toBe(false);
  });

  it('field: from reads the sender only; any reads From, To and Cc', () => {
    const any = sender('address', 'block', 'alice@example.com', 'any');
    for (const m of [mail({ to: ['alice@example.com'] }), mail({ cc: ['bob@example.com', 'alice+x@example.com'] })]) {
      expect(ruleMatches(rule, m)).toBe(false);
      expect(ruleMatches(any, m)).toBe(true);
    }
    expect(ruleMatches(any, mail({ from: ['alice@example.com'] }))).toBe(true);
    expect(ruleMatches(any, mail({ to: ['bob@example.com'] }))).toBe(false);
  });

  it('look-alike letters of another script are another address: a stated limit', () => {
    expect(ruleMatches(rule, mail({ from: ['\u0430lice@example.com'] }))).toBe(false);
  });
});

describe('a field with an address that could not be read', () => {
  const only = (field: 'from' | 'to' | 'cc', o: Mail = {}): Facts => ({ ...mail(o), unreadable: { from: false, to: false, cc: false, [field]: true } });

  it('matches every address and domain block rule that looks at it, and no other', () => {
    for (const kind of ['address', 'domain'] as const) {
      const value = kind === 'address' ? 'alice@example.com' : 'example.com';
      const [from, any] = [sender(kind, 'block', value), sender(kind, 'block', value, 'any')];
      expect([ruleMatches(from, only('from')), ruleMatches(any, only('from'))], kind).toEqual([true, true]);
      for (const f of ['to', 'cc'] as const) expect([ruleMatches(from, only(f)), ruleMatches(any, only(f))], `${kind} ${f}`).toEqual([false, true]);
    }
    expect(ruleMatches(text('subject', 'block', 'invoice'), only('from', { subject: 'Hello' }))).toBe(false);
    expect(ruleMatches(text('folder', 'block', 'Finance'), only('from'))).toBe(false);
  });

  it('matches no allow rule, so it stays hidden in allow mode; what was read still counts', () => {
    const rules = [sender('domain', 'allow', '*.example.com', 'any'), sender('address', 'allow', 'alice@example.com')];
    expect(decideFacts(policy({ mode: 'allow', rules }), only('from'))).toEqual({ kind: 'hidden', by: 'allow' });
    expect(decideFacts(policy({ mode: 'allow', rules }), only('to', { from: ['alice@example.com'] }))).toEqual({ kind: 'visible' });
  });
});

describe('domain rules', () => {
  it('a block rule covers the domain and its subdomains', () => {
    const rule = sender('domain', 'block', 'Example.com');
    for (const d of ['example.com', 'EXAMPLE.com', 'mail.example.com', 'a.b.example.com']) expect(ruleMatches(rule, mail({ from: [`x@${d}`] })), d).toBe(true);
    for (const d of ['notexample.com', 'example.com.evil.example', 'example.co', 'com']) expect(ruleMatches(rule, mail({ from: [`x@${d}`] })), d).toBe(false);
    expect(sender('domain', 'block', '*.example.com')).toEqual(rule);
  });

  it('an allow rule covers that domain only, unless it is written with *.', () => {
    const exact = sender('domain', 'allow', 'example.com');
    const star = sender('domain', 'allow', '*.example.com');
    expect(ruleMatches(exact, mail({ from: ['x@example.com'] }))).toBe(true);
    expect(ruleMatches(exact, mail({ from: ['x@mail.example.com'] }))).toBe(false);
    expect(ruleMatches(star, mail({ from: ['x@example.com'] }))).toBe(true);
    expect(ruleMatches(star, mail({ from: ['x@mail.example.com'] }))).toBe(true);
    expect(ruleMatches(star, mail({ from: ['x@notexample.com'] }))).toBe(false);
  });

  it('an internationalised domain is one domain in both spellings', () => {
    const unicode = sender('domain', 'block', 'b\u00e4nk.de');
    expect(unicode.value).toBe('xn--bnk-qla.de');
    expect(sender('domain', 'block', 'XN--BNK-QLA.DE')).toEqual(unicode);
    expect(sender('domain', 'block', 'ba\u0308nk.de')).toEqual(unicode);
    for (const from of ['x@xn--bnk-qla.de', 'x@b\u00e4nk.de', 'x@B\u00c4NK.DE', 'x@post.b\u00e4nk.de']) expect(ruleMatches(unicode, mail({ from: [from] })), from).toBe(true);
    expect(ruleMatches(unicode, mail({ from: ['x@bank.de'] }))).toBe(false);
  });

  it('field any reads To and Cc too', () => {
    const any = sender('domain', 'block', 'example.com', 'any');
    expect(ruleMatches(any, mail({ to: ['x@mail.example.com'] }))).toBe(true);
    expect(ruleMatches(any, mail({ cc: ['x@example.com'] }))).toBe(true);
    expect(ruleMatches(sender('domain', 'block', 'example.com'), mail({ cc: ['x@example.com'] }))).toBe(false);
  });
});

describe('subject rules', () => {
  const on = (raw: string, subject: string): boolean => ruleMatches(text('subject', 'block', raw), mail({ subject }));

  it('match whole words in order, ignoring case, width, diacritics and format characters', () => {
    expect(on('tax', 'Your TAX letter')).toBe(true);
    expect(on('tax', 'A taxi')).toBe(false);
    expect(on('tax*', 'All taxes')).toBe(true);
    expect(on('project falcon', 'Re: Project-Falcon, week 3')).toBe(true);
    expect(on('project falcon', 'Falcon project')).toBe(false);
    expect(on('caf\u00e9', 'CAFE tonight')).toBe(true);
    expect(on('cafe', 'cafe\u0301 tonight')).toBe(true);
    expect(on('secret', 'se\u200bcr\u00adet')).toBe(true);
    expect(on('secret', '\uff53\uff45\uff43\uff52\uff45\uff54')).toBe(true);
    expect(on('secret', 's\u0435cret')).toBe(false);   // a Cyrillic e: a stated limit
    expect(on('\u78ba\u8a8d', '\u78ba\u8a8d')).toBe(true);
    expect(on('secret', '')).toBe(false);
  });

  it('read the subject only', () => {
    const rule = text('subject', 'block', 'falcon');
    expect(ruleMatches(rule, mail({ names: ['Falcon'], preview: 'falcon', from: ['falcon@falcon.example'] }))).toBe(false);
  });

  it('a rule object edited in place is read afresh', () => {
    const rule = { kind: 'subject', effect: 'block', value: 'falcon' } as { kind: 'subject'; effect: 'block'; value: string };
    const m = mail({ subject: 'falcon' });
    expect(ruleMatches(rule, m)).toBe(true);
    rule.value = 'eagle';
    expect(ruleMatches(rule, m)).toBe(false);
  });
});

describe('folder rules', () => {
  const inFolder = (rule: FilterRule, ...folders: FolderFact[]): boolean => ruleMatches(rule, mail({ folders }));

  it('the role words are the mail model\'s folder roles', () => {
    expect([...FOLDER_ROLE_WORDS]).toEqual([...MAIL_FOLDER_ROLES]);
  });

  it('a role word matches a role or a role hint; `inbox` is the Inbox alone', () => {
    const rule = text('folder', 'block', 'Sent');
    expect(rule.value).toBe('sent');
    expect(inFolder(rule, folder('Gesendet', { role: 'sent' }))).toBe(true);
    expect(inFolder(rule, folder('Sent Messages', { role: 'archive', hints: ['sent'] }))).toBe(true);
    expect(inFolder(rule, folder('Work'))).toBe(false);
    const inbox = text('folder', 'block', 'inbox');
    expect(inFolder(inbox, folder('INBOX', { role: 'inbox' }))).toBe(true);
    // Some servers keep every folder below INBOX.
    expect(inFolder(inbox, folder('INBOX.Work', { sep: '.', within: ['inbox'] }))).toBe(false);
    expect(inFolder(text('folder', 'allow', 'inbox'), folder('INBOX/Work', { within: ['inbox'] }))).toBe(false);
  });

  it('every other role word covers the folders inside its folder too, as a block rule and as an allow rule', () => {
    for (const effect of ['block', 'allow'] as const) {
      for (const role of FOLDER_ROLE_WORDS.filter((w) => w !== 'inbox') as MailRole[]) {
        const rule = text('folder', effect, role);
        expect(inFolder(rule, folder('Any name/Old', { within: [role] })), `${effect} ${role}`).toBe(true);
        expect(inFolder(rule, folder('Any name/Old', { within: ['inbox'] })), `${effect} ${role}`).toBe(false);
      }
    }
  });

  it('spaces and slashes around a rule\'s value or a folder\'s name change nothing; inside they count', () => {
    for (const value of ['Finance', ' Finance ', '/Finance', 'Finance/', ' /Finance/ ']) {
      for (const effect of ['block', 'allow'] as const) {
        const rule: FilterRule = { kind: 'folder', effect, value };
        for (const path of ['Finance', ' finance', 'Finance/', '/Finance']) expect(inFolder(rule, folder(path, { segments: [path] })), `"${value}" and "${path}"`).toBe(true);
        expect(inFolder(rule, folder('Finance/Bank'))).toBe(true);
        expect(inFolder(rule, folder('Fin ance'))).toBe(false);
        expect(inFolder(rule, folder('Old/Finance'))).toBe(false);
      }
    }
    // A value of nothing but them names no folder, and never every folder.
    for (const value of ['/', ' / ']) for (const effect of ['block', 'allow'] as const) expect(inFolder({ kind: 'folder', effect, value }, folder('/Finance/Bank'))).toBe(false);
  });

  it('a block rule on a role word also covers an ordinary folder of exactly that name; an allow rule does not', () => {
    expect(inFolder(text('folder', 'block', 'archive'), folder('Archive'))).toBe(true);
    expect(inFolder(text('folder', 'block', 'archive'), folder('Archive/2020'))).toBe(true);
    expect(inFolder(text('folder', 'block', 'archive'), folder('Archives/2020'))).toBe(false);
    expect(inFolder(text('folder', 'allow', 'archive'), folder('Archive/2020'))).toBe(false);
    expect(inFolder(text('folder', 'allow', 'archive'), folder('Archive'))).toBe(false);
    expect(inFolder(text('folder', 'allow', 'archive'), folder('Old', { role: 'archive' }))).toBe(true);
  });

  it('a path covers its folder and the folders below it, by whole segments, whatever the separator', () => {
    const rule = text('folder', 'block', 'Finance');
    expect(inFolder(rule, folder('finance'))).toBe(true);
    expect(inFolder(rule, folder('Finance/Bank'))).toBe(true);
    expect(inFolder(rule, folder('Finance/Bank/2025'))).toBe(true);
    expect(inFolder(rule, folder('Finance.Bank', { sep: '.' }))).toBe(true);
    expect(inFolder(rule, folder('Finances'))).toBe(false);
    expect(inFolder(rule, folder('Finance old'))).toBe(false);
    expect(inFolder(rule, folder('Old/Finance'))).toBe(false);
    expect(inFolder(rule)).toBe(false);
    const deep = text('folder', 'block', 'INBOX.Finance');
    expect(inFolder(deep, folder('INBOX.Finance.Bank', { sep: '.' }))).toBe(true);
    expect(inFolder(deep, folder('INBOX', { sep: '.' }))).toBe(false);
  });

  it('a Gmail label nests by the slashes in its one-segment name', () => {
    const label = (name: string): FolderFact => folder(name, { segments: [name] });
    const rule = text('folder', 'block', 'Finance');
    expect(inFolder(rule, label('Travel'), label('Finance/Bank'))).toBe(true);
    expect(inFolder(rule, label('Finance'))).toBe(true);
    expect(inFolder(rule, label('Finances/Bank'))).toBe(false);
    expect(inFolder(text('folder', 'block', 'Finance/Bank'), label('Finance'))).toBe(false);
  });

  it('compares names after NFC and in lower case, and falls back to slashes when the segments do not add up to the path', () => {
    expect(inFolder(text('folder', 'block', 'B\u00fcro'), folder('BU\u0308RO'))).toBe(true);
    expect(inFolder(text('folder', 'block', 'A'), folder('odd', { segments: ['A', 'B', 'C'] }))).toBe(true);
    expect(inFolder(text('folder', 'block', 'A/B'), folder('odd', { segments: ['A', 'B', 'C'] }))).toBe(true);
  });

  it('cut labels count as in every blocked folder and in no allowed one', () => {
    const m = mail({ folders: [folder('Finance')], truncated: true });
    expect(ruleMatches(text('folder', 'block', 'Anything'), m)).toBe(true);
    expect(ruleMatches(text('folder', 'allow', 'Finance'), m)).toBe(false);
    expect(ruleMatches(text('subject', 'block', 'x'), m)).toBe(false);
  });
});

describe('the decision', () => {
  const bank = mail({ from: ['alerts@chase.com'], subject: 'Your bank statement', folders: [folder('Finance')] });
  const lunch = mail({ from: ['anna@friend.example'], subject: 'Lunch?' });

  it('an empty policy shows everything; allow rules have no effect in block mode', () => {
    expect(decideFacts(policy(), bank)).toEqual({ kind: 'visible' });
    expect(decideFacts(policy({ rules: [sender('domain', 'allow', 'friend.example')] }), bank)).toEqual({ kind: 'visible' });
    expect(decideFacts(policy({ rules: [sender('domain', 'allow', 'chase.com')], categories: ['financial'] }), bank).kind).toBe('hidden');
  });

  it('allow mode: eligibility first, then the same block parts; with no allow rule nothing is shown', () => {
    expect(decideFacts(policy({ mode: 'allow' }), lunch)).toEqual({ kind: 'hidden', by: 'allow' });
    const allowFinance = text('folder', 'allow', 'Finance');
    const allowFriend = sender('domain', 'allow', 'friend.example');
    expect(decideFacts(policy({ mode: 'allow', rules: [allowFinance, allowFriend] }), lunch)).toEqual({ kind: 'visible' });
    expect(decideFacts(policy({ mode: 'allow', rules: [allowFinance, allowFriend] }), bank)).toEqual({ kind: 'visible' });
    expect(decideFacts(policy({ mode: 'allow', rules: [allowFriend] }), bank)).toEqual({ kind: 'hidden', by: 'allow' });
    // Allowed and blocked: blocked. Not allowed and blocked: the allow answer comes first.
    const block = text('subject', 'block', 'statement');
    expect(decideFacts(policy({ mode: 'allow', rules: [allowFinance, block] }), bank)).toEqual({ kind: 'hidden', by: 'rule', index: 1 });
    expect(decideFacts(policy({ mode: 'allow', rules: [allowFriend, block] }), bank)).toEqual({ kind: 'hidden', by: 'allow' });
    expect(decideFacts(policy({ mode: 'allow', rules: [allowFinance], categories: ['financial'] }), bank)).toEqual({ kind: 'hidden', by: 'category', category: 'financial', via: 'domain' });
  });

  it('names the first matching block rule by its index in the policy, before any category', () => {
    const rules = [sender('domain', 'allow', 'chase.com'), text('subject', 'block', 'lunch'), text('folder', 'block', 'Finance'), sender('domain', 'block', 'chase.com')];
    expect(decideFacts(policy({ rules, categories: ['financial'], ai: true }), bank)).toEqual({ kind: 'hidden', by: 'rule', index: 2 });
  });

  it('names the first ticked category and what matched; an unticked one does nothing', () => {
    const m = mail({ subject: 'Your bank statement and your lab results' });
    expect(decideFacts(policy({ categories: ['medical'] }), m)).toEqual({ kind: 'hidden', by: 'category', category: 'medical', via: 'words' });
    expect(decideFacts(policy({ categories: ['financial', 'medical'] }), m)).toEqual({ kind: 'hidden', by: 'category', category: 'financial', via: 'words' });
    expect(decideFacts(policy({ categories: ['legal'] }), m)).toEqual({ kind: 'visible' });
  });

  it('asks the model last, and only with AI on and a category ticked', () => {
    expect(decideFacts(policy({ categories: ['medical'], ai: true }), lunch)).toEqual({ kind: 'needsModel' });
    expect(decideFacts(policy({ categories: ['medical'], ai: false }), lunch)).toEqual({ kind: 'visible' });
    expect(decideFacts(policy({ categories: [], ai: true }), lunch)).toEqual({ kind: 'visible' });
    expect(decideFacts(policy({ categories: ['financial'], ai: true }), bank).kind).toBe('hidden');
    expect(decideFacts(policy({ mode: 'allow', categories: ['medical'], ai: true }), lunch)).toEqual({ kind: 'hidden', by: 'allow' });
  });

  it('is monotone: adding a block part, or taking an allow rule away in allow mode, never shows a message that was hidden', () => {
    const mails = [bank, lunch, mail({ to: ['alerts@chase.com'], subject: 'Re: loan' }), mail({ folders: [folder('Finance/Bank')], truncated: true })];
    const blocks: FilterRule[] = [sender('domain', 'block', 'chase.com'), sender('domain', 'block', 'chase.com', 'any'), text('subject', 'block', 'lunch'), text('folder', 'block', 'Finance')];
    const allows: FilterRule[] = [sender('domain', 'allow', 'friend.example'), text('folder', 'allow', 'Finance'), text('subject', 'allow', 'loan')];
    const shown = (p: FilterPolicy, m: Facts): boolean => decideFacts(p, m).kind === 'visible';
    let checked = 0;
    for (const mode of ['block', 'allow'] as const) {
      for (let mask = 0; mask < 1 << allows.length; mask++) {
        const have = allows.filter((_, i) => (mask & (1 << i)) !== 0);
        for (const m of mails) {
          const before = shown(policy({ mode, rules: have }), m);
          const narrower: FilterPolicy[] = [
            ...blocks.map((b) => policy({ mode, rules: [...have, b] })), policy({ mode, rules: have, categories: ['financial'] }),
            policy({ mode, rules: have, categories: ['financial'], ai: true }), ...(mode === 'allow' ? have.map((_, i) => policy({ mode, rules: have.filter((_x, j) => j !== i) })) : [policy({ mode: 'allow', rules: have })]),
          ];
          for (const p of narrower) {
            checked += 1;
            if (shown(p, m)) expect(before).toBe(true);
          }
        }
      }
    }
    expect(checked).toBeGreaterThan(400);
  });
});

describe('which folders are visible', () => {
  const finance = folder('Finance/Bank');
  const inbox = folder('INBOX', { role: 'inbox' });

  it('block mode: all but the ones a block folder rule covers', () => {
    const p = policy({ rules: [text('folder', 'block', 'Finance'), text('subject', 'block', 'x')] });
    expect([finance, folder('Finance'), inbox, folder('Finances')].map((f) => folderVisible(p, f))).toEqual([false, false, true, true]);
    expect(folderVisible(policy({ rules: [text('folder', 'allow', 'Finance')] }), inbox)).toBe(true);
  });

  it('allow mode with folder rules only: just the covered ones, less the blocked ones; with no allow rule, none', () => {
    const p = policy({ mode: 'allow', rules: [text('folder', 'allow', 'Finance'), text('folder', 'block', 'Finance/Old')] });
    expect([finance, folder('Finance'), folder('Finance/Old'), inbox].map((f) => folderVisible(p, f))).toEqual([true, true, false, false]);
    expect(folderVisible(policy({ mode: 'allow' }), inbox)).toBe(false);
  });

  it('allow mode with any other allow rule: every folder but the blocked ones', () => {
    const p = policy({ mode: 'allow', rules: [text('folder', 'allow', 'Finance'), sender('domain', 'allow', 'a.example'), text('folder', 'block', 'Trash')] });
    expect([finance, inbox, folder('Bin', { role: 'trash' })].map((f) => folderVisible(p, f))).toEqual([true, true, false]);
  });

  it('needsKnownFolder: a block folder rule, or an allow mode in which only a folder could be allowed', () => {
    const known = (mode: 'block' | 'allow', ...rules: FilterRule[]) => needsKnownFolder(policy({ mode, rules }));
    expect([known('block'), known('block', text('folder', 'allow', 'x')), known('block', sender('domain', 'block', 'a.example'))]).toEqual([false, false, false]);
    expect([known('block', text('folder', 'block', 'x')), known('allow', sender('domain', 'allow', 'a.example'), text('folder', 'block', 'x'))]).toEqual([true, true]);
    expect([known('allow'), known('allow', text('folder', 'allow', 'x'))]).toEqual([true, true]);
    expect(known('allow', text('folder', 'allow', 'x'), sender('domain', 'allow', 'a.example'))).toBe(false);
  });

  it('needsFolderFacts and needsPreview say what a call must read', () => {
    expect(needsFolderFacts(policy({ rules: [text('subject', 'block', 'x')] }))).toBe(false);
    expect(needsFolderFacts(policy({ rules: [text('folder', 'block', 'x')] }))).toBe(true);
    expect(needsFolderFacts(policy({ rules: [text('folder', 'allow', 'x')] }))).toBe(false);
    expect(needsFolderFacts(policy({ mode: 'allow', rules: [text('folder', 'allow', 'x')] }))).toBe(true);
    expect(needsPreview(policy({ ai: true }))).toBe(false);
    expect(needsPreview(policy({ categories: ['legal'] }))).toBe(true);
  });
});

// CIDR parsing/matching and ipKey (DESIGN §3.1, SEC-13 building blocks).
import { describe, expect, it } from 'vitest';
import { ANTHROPIC_CIDRS, ipInCidrs, ipKey, ipKeyMaterial, parseCidr, parseIp } from '../../../src/auth/ip';
import { sha256Hex } from '../../../src/core/crypto';
import { testConfig } from '../../fakes/test-deps';

describe('ANTHROPIC_CIDRS', () => {
  it('matches the published ranges and the config defaults', () => {
    expect([...ANTHROPIC_CIDRS]).toEqual(['160.79.104.0/21', '153.61.208.0/20']);
    expect(testConfig().ip.cidrs.slice(0, 2)).toEqual([...ANTHROPIC_CIDRS]);
  });
});

describe('parseIp', () => {
  it('accepts canonical IPv4 and IPv6 forms', () => {
    expect(parseIp('160.79.104.10')).toEqual({ family: 4, value: 0xa04f680an });
    expect(parseIp('2001:db8::1')?.family).toBe(6);
    expect(parseIp('::')).toEqual({ family: 6, value: 0n });
    expect(parseIp('1:2:3:4:5:6:7:8')?.family).toBe(6);
    expect(parseIp('64:ff9b::192.0.2.33')?.family).toBe(6);
  });
  it('treats an IPv4-mapped IPv6 address as the IPv4 address', () => {
    expect(parseIp('::ffff:160.79.104.10')).toEqual(parseIp('160.79.104.10'));
    expect(parseIp('::ffff:a04f:680a')).toEqual(parseIp('160.79.104.10'));
  });
  it.each([
    '', ' ', '1.2.3', '1.2.3.4.5', '256.1.1.1', '01.2.3.4', '1.2.3.4/32', 'fe80::1%eth0', '[::1]', '1::2::3', ':::', ':1::',
    '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7', '12345::', 'g::1', '::1.2.3.4:5', '1.2.3.4::', 'localhost', 'unknown',
  ])('rejects %j', (s) => {
    expect(parseIp(s)).toBeNull();
  });
});

describe('parseCidr', () => {
  it('requires a prefix length and masks host bits', () => {
    expect(parseCidr('160.79.104.0/21')).toEqual({ family: 4, network: 0xa04f6800n, prefix: 21 });
    expect(parseCidr('160.79.105.77/21')).toEqual({ family: 4, network: 0xa04f6800n, prefix: 21 });
    expect(parseCidr('2001:db8::/32')).toEqual({ family: 6, network: 0x20010db8n << 96n, prefix: 32 });
    expect(parseCidr('0.0.0.0/0')).toEqual({ family: 4, network: 0n, prefix: 0 });
    expect(parseCidr('::ffff:10.0.0.0/104')).toEqual({ family: 4, network: 0x0a000000n, prefix: 8 });
  });
  it.each(['160.79.104.0', '160.79.104.0/33', '2001:db8::/129', '1.2.3.4/0x1', '1.2.3.4/-1', '1.2.3.4/08', 'a/b', '/8', '1.2.3.4//8', 'x'])(
    'rejects %j', (s) => {
      expect(parseCidr(s)).toBeNull();
    },
  );
});

describe('ipInCidrs', () => {
  const anthropic = [...ANTHROPIC_CIDRS];
  it('matches inside and only inside the Anthropic ranges', () => {
    expect(ipInCidrs('160.79.104.0', anthropic)).toBe(true);
    expect(ipInCidrs('160.79.111.255', anthropic)).toBe(true);
    expect(ipInCidrs('160.79.112.0', anthropic)).toBe(false);
    expect(ipInCidrs('160.79.103.255', anthropic)).toBe(false);
    expect(ipInCidrs('153.61.208.1', anthropic)).toBe(true);
    expect(ipInCidrs('153.61.223.255', anthropic)).toBe(true);
    expect(ipInCidrs('153.61.224.0', anthropic)).toBe(false);
    expect(ipInCidrs('::ffff:160.79.104.10', anthropic)).toBe(true);
    expect(ipInCidrs('2001:db8::1', anthropic)).toBe(false);
  });
  it('denies missing and unparseable addresses', () => {
    expect(ipInCidrs(null, anthropic)).toBe(false);
    expect(ipInCidrs(undefined, anthropic)).toBe(false);
    expect(ipInCidrs('', anthropic)).toBe(false);
    expect(ipInCidrs('160.79.104.10, 1.2.3.4', anthropic)).toBe(false);
    expect(ipInCidrs('garbage', ['0.0.0.0/0'])).toBe(false);
  });
  it('supports IPv6 extras and ignores invalid entries', () => {
    const cidrs = [...anthropic, '2001:db8::/32', 'not-a-cidr'];
    expect(ipInCidrs('2001:db8:ffff::1', cidrs)).toBe(true);
    expect(ipInCidrs('2001:db9::1', cidrs)).toBe(false);
    expect(ipInCidrs('160.79.104.10', ['not-a-cidr'])).toBe(false);
  });
});

describe('ipKey', () => {
  it('hashes the full IPv4 address with the ip1: prefix', async () => {
    const k = await ipKey('160.79.104.10');
    expect(k).toBe((await sha256Hex('ip1:160.79.104.10')).slice(0, 32));
    expect(k).toMatch(/^[0-9a-f]{32}$/);
    expect(await ipKey('160.79.104.11')).not.toBe(k);
    expect(await ipKey('::ffff:160.79.104.10')).toBe(k);
  });
  it('groups IPv6 by /56 (review R-6: a /64 per key multiplied every per-address budget by 256 per /56)', async () => {
    expect(ipKeyMaterial('2001:0db8:0000:0042:abcd::1')).toBe('2001:db8:0:0/56');
    expect(ipKeyMaterial('2001:db8:aa:bbcc::1')).toBe('2001:db8:aa:bb00/56');
    const a = await ipKey('2001:db8:0:42::1');
    // Every /64 of the same /56 shares one key ...
    for (const other of ['2001:db8:0:42:ffff:ffff:ffff:ffff', '2001:db8:0:43::1', '2001:db8:0:0::1', '2001:db8:0:ff::9']) {
      expect(await ipKey(other), other).toBe(a);
    }
    // ... and the neighbouring /56s do not.
    expect(await ipKey('2001:db8:0:100::1')).not.toBe(a);
    expect(await ipKey('2001:db8:1:0::1')).not.toBe(a);
    expect(a).toBe((await sha256Hex('ip1:2001:db8:0:0/56')).slice(0, 32));
    // IPv4 keys are unchanged (full address), including the IPv4-mapped form.
    expect(await ipKey('::ffff:198.51.100.7')).toBe((await sha256Hex('ip1:198.51.100.7')).slice(0, 32));
  });
  it("maps a missing or unparseable address to the single bucket 'none'", async () => {
    expect(await ipKey(null)).toBe('none');
    expect(await ipKey('')).toBe('none');
    expect(await ipKey('garbage')).toBe('none');
    expect(await ipKey('1.2.3.4, 5.6.7.8')).toBe('none');
  });
});

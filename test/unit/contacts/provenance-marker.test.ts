// Contact provenance markers, D0 reader (GATEWAY-DESIGN §10.3, SEC-113, decision 28): a card counts as created by the
// gateway iff it has an ungrouped `X-ICLOUD-MCP-BRIDGE` or `X-PYRAMID-CREATED` line (case-insensitive) whose value is
// `1` after unescaping and trimming. D0 recognizes both; new cards still carry the old marker.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { VCardDoc } from '../../../src/protocols/vcard/vcard';
import {
  BRIDGE_MARKER, PROVENANCE_MARKERS, PYRAMID_MARKER, applyFields, isBridgeCreated, newCardText, readCard, validateFields,
} from '../../../src/protocols/vcard/vcard-map';
import { APPLE_CARD } from '../../fixtures/vcard/cards';

const NOW = Date.UTC(2026, 10, 11, 12, 0, 0);
const UID = 'A0B1C2D3-E4F5-4607-8899-AABBCCDDEEFF';

/** APPLE_CARD (no marker) with extra lines before END:VCARD. */
function withLines(...lines: string[]): VCardDoc {
  return VCardDoc.parse(APPLE_CARD.replace('END:VCARD', `${lines.join('\r\n')}\r\nEND:VCARD`));
}

describe('provenance markers (SEC-113, D0 reader)', () => {
  it('names exactly the two markers', () => {
    expect(BRIDGE_MARKER).toBe('X-ICLOUD-MCP-BRIDGE');
    expect(PYRAMID_MARKER).toBe('X-PYRAMID-CREATED');
    expect(PROVENANCE_MARKERS).toEqual(['X-ICLOUD-MCP-BRIDGE', 'X-PYRAMID-CREATED']);
  });

  it('recognizes either marker, in any case, with escaped or padded values', () => {
    for (const line of [
      'X-ICLOUD-MCP-BRIDGE:1', 'X-PYRAMID-CREATED:1', 'x-pyramid-created:1', 'X-Pyramid-Created:1', 'x-icloud-mcp-bridge:1',
      'X-PYRAMID-CREATED: 1 ', 'X-PYRAMID-CREATED;X-SOURCE=gateway:1',
    ]) {
      const doc = withLines(line);
      expect(isBridgeCreated(doc), line).toBe(true);
      expect(readCard(doc).createdByBridge, line).toBe(true);
    }
    expect(isBridgeCreated(withLines('X-ICLOUD-MCP-BRIDGE:1', 'X-PYRAMID-CREATED:1'))).toBe(true);
    // One valid marker is enough, whatever else the card carries.
    expect(isBridgeCreated(withLines('X-ICLOUD-MCP-BRIDGE:0', 'X-PYRAMID-CREATED:1'))).toBe(true);
  });

  it('a card with neither marker is foreign', () => {
    expect(isBridgeCreated(VCardDoc.parse(APPLE_CARD))).toBe(false);
    expect(readCard(VCardDoc.parse(APPLE_CARD)).createdByBridge).toBe(false);
  });

  it('grouped, wrong-valued and look-alike lines are not markers', () => {
    for (const line of [
      'item7.X-PYRAMID-CREATED:1', 'item7.X-ICLOUD-MCP-BRIDGE:1', 'X-PYRAMID-CREATED:yes', 'X-PYRAMID-CREATED:0', 'X-PYRAMID-CREATED:',
      'X-PYRAMID-CREATED:11', 'X-PYRAMID-CREATED:true', 'X-PYRAMID:1', 'X-PYRAMID-CREATED-BY:1', 'X-PYRAMID-CREATEDX:1',
      'PYRAMID-CREATED:1', 'X-ICLOUD-MCP-BRIDGE-X:1', 'NOTE:X-PYRAMID-CREATED:1',
    ]) {
      expect(isBridgeCreated(withLines(line)), line).toBe(false);
    }
  });

  it('a card carrying only the new marker gets the gateway-created rules (plain replace), and the update keeps the marker line', () => {
    const doc = withLines('X-PYRAMID-CREATED:1');
    applyFields(doc, validateFields({ emails: [{ value: 'only@example.com', label: null }], fullName: 'Renamed' }), NOW);
    const out = doc.toString();
    expect(readCard(VCardDoc.parse(out)).emails).toEqual([{ value: 'only@example.com', label: null }]);
    expect(out).toContain('\r\nX-PYRAMID-CREATED:1\r\n');
    expect(out).not.toContain('X-ICLOUD-MCP-BRIDGE');
    // The same edit on a card with no marker is refused (add-only protection, SEC-46).
    const foreign = VCardDoc.parse(APPLE_CARD);
    expect(() => applyFields(foreign, validateFields({ emails: [{ value: 'only@example.com', label: null }] }), NOW)).toThrow(BridgeError);
  });

  it('newly created cards carry the gateway marker only (D6b D-FIX-MARKER; before D6b the old marker, and D0 changed no writer)', () => {
    const text = newCardText(validateFields({ fullName: 'New Person', emails: [{ value: 'n@example.com', label: null }] }), UID, NOW);
    expect(text).toContain('\r\nX-PYRAMID-CREATED:1\r\n');
    expect(text).not.toMatch(/X-ICLOUD-MCP-BRIDGE/i);
    expect(isBridgeCreated(VCardDoc.parse(text))).toBe(true);
  });
});

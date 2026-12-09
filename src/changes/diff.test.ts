import { describe, expect, it } from 'vitest';
import { diffScans } from './diff.js';
import { mergeSightings } from '../merge/merge.js';
import { sighting } from '../../test/fixtures.js';
import type { Scan, Sighting } from '../types.js';

const scan = (file: string, scanTime: number, sightings: Sighting[], duplicateOf?: string): Scan => ({
  file,
  scanTime,
  contentHash: file,
  sightings,
  warnings: [],
  ...(duplicateOf ? { duplicateOf } : {}),
});

describe('diffScans', () => {
  const at = (file: string, scanTime: number) => ({ scan: file, scanTime });
  const F = 'scan-1.xml';
  const L = 'scan-3.xml';

  const s1 = [
    sighting({ ...at(F, 1), ip: '10.0.0.1', mac: '00:00:00:00:00:01', openPorts: [22, 80] }),
    sighting({ ...at(F, 1), ip: '10.0.0.2', mac: '00:00:00:00:00:02', openPorts: [22] }),
    sighting({ ...at(F, 1), ip: '10.0.0.5', mac: '00:00:00:00:00:05', hostname: 'prn-1', openPorts: [9100], os: { name: 'HP JetDirect', accuracy: 100 } }),
  ];
  const s3 = [
    sighting({ ...at(L, 3), ip: '10.0.0.1', mac: '00:00:00:00:00:01', openPorts: [22, 443] }),
    sighting({ ...at(L, 3), ip: '10.0.0.9', mac: '00:00:00:00:00:09', openPorts: [80] }),
    sighting({ ...at(L, 3), ip: '10.0.0.6', mac: '00:00:00:00:00:05', hostname: 'prn-1', openPorts: [9100, 631], os: { name: 'HP JetDirect 2', accuracy: 100 } }),
  ];
  const scans = [scan(F, 1, s1), scan(L, 3, s3), scan('scan-4.xml', 4, s1.map((s) => ({ ...s, scan: 'scan-4.xml', scanTime: 4 })), F)];
  const devices = mergeSightings(scans.flatMap((s) => s.sightings));

  it('uses the first and last non-duplicate scans', () => {
    const d = diffScans(devices, scans)!;
    expect([d.first, d.last]).toEqual([F, L]);
  });

  it('finds new, disappeared and changed devices', () => {
    const d = diffScans(devices, scans)!;
    expect(d.newDevices.map((x) => x.id)).toEqual(['mac-000000000009']);
    expect(d.disappeared.map((x) => x.id)).toEqual(['mac-000000000002']);
    const byId = new Map(d.changed.map((c) => [c.device.id, c.changes]));
    expect(byId.get('mac-000000000001')).toEqual(['ports opened: 443', 'ports closed: 80']);
    expect(byId.get('mac-000000000005')).toEqual([
      'ports opened: 631',
      'OS: HP JetDirect -> HP JetDirect 2',
      'type (rules only): unknown -> printer',
    ]);
    expect(d.ipChanges.map((c) => [c.device.id, c.from, c.to])).toEqual([['mac-000000000005', '10.0.0.5', '10.0.0.6']]);
  });

  it('returns undefined with a single scan', () => {
    expect(diffScans(devices, [scans[0]!])).toBeUndefined();
  });
});

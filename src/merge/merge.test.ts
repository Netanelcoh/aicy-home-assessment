import { describe, expect, it } from 'vitest';
import { mergeSightings, FLAG_SHARED_MAC } from './merge.js';
import { isSharedMacConflict, jaccard, matchesByHostnameAndProfile, deviceIdFor } from './merge-rules.js';
import { sighting } from '../../test/fixtures.js';
import type { Device, Sighting } from '../types.js';

const d1 = { scan: 'scan-2026-11-02.xml', scanTime: 1 };
const d2 = { scan: 'scan-2026-11-03.xml', scanTime: 2 };
const d3 = { scan: 'scan-2026-11-04.xml', scanTime: 3 };

const macOs = { name: 'Apple macOS 14', accuracy: 98, family: 'macOS' };
const windows = { name: 'Microsoft Windows 11', accuracy: 97, family: 'Windows' };

function byId(devices: Device[], pred: (d: Device) => boolean): Device {
  const d = devices.find(pred);
  if (!d) throw new Error('device not found');
  return d;
}

function totalSightings(devices: Device[]): number {
  return devices.reduce((n, d) => n + d.sightings.length, 0);
}

describe('mergeSightings', () => {
  it('IP swap: devices follow their MAC, never the IP', () => {
    const A = '00:1A:2B:00:00:0A';
    const B = '00:1A:2B:00:00:0B';
    const input: Sighting[] = [
      sighting({ ...d1, ip: '10.20.0.70', mac: A, openPorts: [22] }),
      sighting({ ...d1, ip: '10.20.0.73', mac: B, openPorts: [80] }),
      sighting({ ...d2, ip: '10.20.0.71', mac: A, openPorts: [22] }),
      sighting({ ...d2, ip: '10.20.0.70', mac: B, openPorts: [80] }),
    ];
    const devices = mergeSightings(input);
    expect(devices).toHaveLength(2);
    const a = byId(devices, (d) => d.macs.includes(A));
    const b = byId(devices, (d) => d.macs.includes(B));
    expect(a.sightings.map((s) => s.ip)).toEqual(['10.20.0.70', '10.20.0.71']);
    expect(b.sightings.map((s) => s.ip)).toEqual(['10.20.0.73', '10.20.0.70']);
    expect(a.id).toBe('mac-001a2b00000a');
    expect(a.mergeNotes.some((n) => n.includes('IP changed 10.20.0.70 -> 10.20.0.71'))).toBe(true);
  });

  it('shared dock MAC: hostname and OS both differ -> two devices, both flagged', () => {
    const dock = 'B0:4F:13:6A:02:D9';
    const input = [
      sighting({ ...d1, ip: '10.20.0.50', mac: dock, macVendor: 'Dell', hostname: 'mbp-ops-03', os: macOs, openPorts: [22] }),
      sighting({ ...d3, ip: '10.20.0.50', mac: dock, macVendor: 'Dell', hostname: 'lt-fin-07', os: windows, openPorts: [135, 445] }),
    ];
    const devices = mergeSightings(input);
    expect(devices).toHaveLength(2);
    for (const d of devices) expect(d.flags).toContain(FLAG_SHARED_MAC);
    expect(devices.map((d) => d.id)).toEqual(['mac-b04f136a02d9', 'mac-b04f136a02d9-2']);
    expect(devices[1]!.mergeNotes[0]).toMatch(/MAC shared with mac-b04f136a02d9, hostname and OS differ/);
  });

  it('shared dock MAC: later sightings go back to the device with the same hostname', () => {
    const dock = 'B0:4F:13:6A:02:D9';
    const devices = mergeSightings([
      sighting({ ...d1, ip: '10.20.0.50', mac: dock, hostname: 'mbp-ops-03', os: macOs }),
      sighting({ ...d2, ip: '10.20.0.50', mac: dock, hostname: 'lt-fin-07', os: windows }),
      sighting({ ...d3, ip: '10.20.0.51', mac: dock, hostname: 'mbp-ops-03', os: macOs }),
    ]);
    expect(devices).toHaveLength(2);
    expect(devices[0]!.sightings.map((s) => s.scan)).toEqual([d1.scan, d3.scan]);
  });

  it('same MAC with only the OS changed (upgrade) stays one device', () => {
    const mac = '00:11:22:33:44:55';
    const devices = mergeSightings([
      sighting({ ...d1, ip: '10.20.0.40', mac, hostname: 'web01', os: { name: 'Ubuntu 20.04', accuracy: 95, family: 'Linux' }, ports: [{ port: 80, proto: 'tcp', state: 'open', product: 'nginx', version: '1.18' }] }),
      sighting({ ...d2, ip: '10.20.0.40', mac, hostname: 'web01', os: { name: 'Ubuntu 24.04', accuracy: 95, family: 'Linux' }, ports: [{ port: 80, proto: 'tcp', state: 'open', product: 'nginx', version: '1.24' }, { port: 443, proto: 'tcp', state: 'open' }] }),
    ]);
    expect(devices).toHaveLength(1);
    expect(devices[0]!.sightings).toHaveLength(2);
  });

  it('randomized MAC: same hostname and port profile -> one device, two MACs', () => {
    const devices = mergeSightings([
      sighting({ ...d1, ip: '10.20.0.112', mac: '9A:12:34:56:78:90', hostname: 'jamie-iphone', openPorts: [62078] }),
      sighting({ ...d2, ip: '10.20.0.137', mac: '6E:AB:CD:EF:01:23', hostname: 'jamie-iphone', openPorts: [62078] }),
    ]);
    expect(devices).toHaveLength(1);
    expect(devices[0]!.macs).toEqual(['9A:12:34:56:78:90', '6E:AB:CD:EF:01:23']);
    expect(devices[0]!.id).toBe('host-jamie-iphone');
    expect(devices[0]!.mergeNotes[1]).toMatch(/hostname jamie-iphone match \+ open-port Jaccard 1\.00/);
  });

  it('same hostname but unrelated ports and OS -> two devices (hostname alone is not enough)', () => {
    const devices = mergeSightings([
      sighting({ ...d1, ip: '10.20.0.112', mac: '9A:12:34:56:78:90', hostname: 'android', openPorts: [5555], os: { name: 'Android 14', accuracy: 95, family: 'Android' } }),
      sighting({ ...d2, ip: '10.20.0.140', mac: '6E:AB:CD:EF:01:23', hostname: 'android', openPorts: [8008, 8009], os: { name: 'Linux 5.x', accuracy: 95, family: 'Linux' } }),
    ]);
    expect(devices).toHaveLength(2);
    expect(devices.map((d) => d.id)).toEqual(['host-android', 'host-android-2']);
  });

  it('disappearing device stays one device with one sighting', () => {
    const devices = mergeSightings([
      sighting({ ...d1, ip: '10.20.0.9', mac: '00:00:00:00:00:09' }),
      sighting({ ...d1, ip: '10.20.0.10', mac: '00:00:00:00:00:10' }),
      sighting({ ...d2, ip: '10.20.0.10', mac: '00:00:00:00:00:10' }),
    ]);
    expect(devices).toHaveLength(2);
    expect(byId(devices, (d) => d.macs.includes('00:00:00:00:00:09')).sightings).toHaveLength(1);
  });

  it('never matches on IP: no-MAC, no-hostname hosts at the same IP stay separate', () => {
    const devices = mergeSightings([
      sighting({ ...d1, ip: '10.20.0.200', openPorts: [80] }),
      sighting({ ...d2, ip: '10.20.0.200', openPorts: [80] }),
    ]);
    expect(devices).toHaveLength(2);
    expect(totalSightings(devices)).toBe(2);
  });

  it('marks VMware MACs as virtual', () => {
    const devices = mergeSightings([sighting({ ...d1, ip: '10.0.0.1', mac: '00:50:56:AA:BB:CC', macVendor: 'VMware' })]);
    expect(devices[0]!.isVirtual).toBe(true);
  });

  it('every sighting lands in exactly one device', () => {
    const input = [
      sighting({ ...d1, ip: '10.0.0.1', mac: '00:00:00:00:00:01' }),
      sighting({ ...d1, ip: '10.0.0.2', hostname: 'x', openPorts: [22] }),
      sighting({ ...d2, ip: '10.0.0.3', hostname: 'x', openPorts: [22] }),
      sighting({ ...d2, ip: '10.0.0.1', mac: '00:00:00:00:00:01' }),
    ];
    const devices = mergeSightings(input);
    expect(totalSightings(devices)).toBe(input.length);
    for (const d of devices) expect(d.mergeNotes.length).toBeGreaterThan(0);
  });
});

describe('merge rules', () => {
  const dev = (s: Sighting): Device => mergeSightings([s])[0]!;

  it('jaccard', () => {
    expect(jaccard([1, 2], [2, 3])).toBeCloseTo(1 / 3);
    expect(jaccard([], [])).toBe(0);
  });

  it('isSharedMacConflict needs hostname AND OS to differ, both known and reliable', () => {
    const base = dev(sighting({ ...d1, ip: '1.1.1.1', mac: '00:00:00:00:00:01', hostname: 'a', os: macOs }));
    expect(isSharedMacConflict(base, sighting({ ...d2, ip: '1.1.1.1', hostname: 'b', os: windows }))).toBe(true);
    expect(isSharedMacConflict(base, sighting({ ...d2, ip: '1.1.1.1', hostname: 'b', os: macOs }))).toBe(false);
    expect(isSharedMacConflict(base, sighting({ ...d2, ip: '1.1.1.1', hostname: 'b' }))).toBe(false);
    expect(isSharedMacConflict(base, sighting({ ...d2, ip: '1.1.1.1', hostname: 'b', os: windows, osReliable: false }))).toBe(false);
  });

  it('matchesByHostnameAndProfile accepts same OS family when ports differ', () => {
    const base = dev(sighting({ ...d1, ip: '1.1.1.1', hostname: 'pixel-7', openPorts: [], os: { name: 'Android', accuracy: 90, family: 'Android' } }));
    expect(matchesByHostnameAndProfile(base, sighting({ ...d2, ip: '1.1.1.2', hostname: 'pixel-7', os: { name: 'Android', accuracy: 90, family: 'Android' } }))).toBe(true);
    expect(matchesByHostnameAndProfile(base, sighting({ ...d2, ip: '1.1.1.2', hostname: 'pixel-8', os: { name: 'Android', accuracy: 90, family: 'Android' } }))).toBe(false);
  });

  it('deviceIdFor adds a suffix on collision', () => {
    const s = sighting({ ...d1, ip: '1.1.1.1', mac: '00:00:00:00:00:01' });
    expect(deviceIdFor(s, new Set())).toBe('mac-000000000001');
    expect(deviceIdFor(s, new Set(['mac-000000000001']))).toBe('mac-000000000001-2');
  });
});

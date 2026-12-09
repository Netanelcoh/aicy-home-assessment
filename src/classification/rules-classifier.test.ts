import { describe, expect, it } from 'vitest';
import { classifyByRules, decide, rulesOnlyType } from './rules-classifier.js';
import { mergeSightings } from '../merge/merge.js';
import { sighting } from '../../test/fixtures.js';
import type { Device, PortInfo, Sighting } from '../types.js';

const device = (...s: Sighting[]): Device => mergeSightings(s)[0]!;
const open = (port: number, extra: Partial<PortInfo> = {}): PortInfo => ({ port, proto: 'tcp', state: 'open', ...extra });
const probe = (port: number, extra: Partial<PortInfo> = {}) => open(port, { method: 'probed', conf: 10, ...extra });

describe('classifyByRules: one case per type', () => {
  const cases: [string, Sighting, Device['type']][] = [
    ['router', sighting({ ip: '10.0.0.1', mac: '00:09:0F:00:00:01', macVendor: 'Fortinet', hostname: 'fw-01' }), 'router'],
    ['switch', sighting({ ip: '10.0.0.2', hostname: 'sw-core-01', ports: [probe(22, { devicetype: 'switch' })] }), 'switch'],
    ['server', sighting({ ip: '10.0.0.3', hostname: 'dc01', ports: [open(88), open(389), open(445)] }), 'server'],
    [
      'workstation',
      sighting({ ip: '10.0.0.4', hostname: 'lt-fin-07', ports: [open(135)], os: { name: 'Microsoft Windows 11 21H2', accuracy: 97, family: 'Windows' } }),
      'workstation',
    ],
    ['printer', sighting({ ip: '10.0.0.5', hostname: 'prn-2f', ports: [open(9100), open(631)] }), 'printer'],
    ['camera', sighting({ ip: '10.0.0.6', macVendor: 'Hikvision', mac: '00:00:00:00:00:06', ports: [open(554), open(80)] }), 'camera'],
    ['phone', sighting({ ip: '10.0.0.7', hostname: 'jamie-iphone', ports: [open(62078)] }), 'phone'],
    ['iot', sighting({ ip: '10.0.0.8', ports: [open(502), probe(80, { devicetype: 'power-device', product: 'APC UPS' })] }), 'iot'],
    ['unknown', sighting({ ip: '10.0.0.9', ports: [open(22)] }), 'unknown'],
  ];

  for (const [name, s, expected] of cases) {
    it(name, () => {
      const r = classifyByRules(device(s));
      expect(r.type).toBe(expected);
      if (expected !== 'unknown') expect(r.confidence).toBeGreaterThanOrEqual(0.6);
      expect(r.evidence.length).toBeGreaterThan(0);
      expect(r.confidence).toBeLessThanOrEqual(0.95);
    });
  }
});

describe('classifyByRules: traps', () => {
  it('ignores 1000 tcpwrapped ports on a firewall; Fortinet vendor still says router', () => {
    const ports = Array.from({ length: 1000 }, (_, i) => open(i + 1, { service: 'tcpwrapped', conf: 8 }));
    // Without the discount, 9100+515+631, 554, 5060, 62078, 88+389, 502 would all fire.
    const s = { ...sighting({ ip: '10.0.0.1', mac: '00:09:0F:AA:BB:CC', macVendor: 'Fortinet', ports }), allPortsOpen: true };
    const r = classifyByRules(device(s));
    expect(r.type).toBe('router');
    expect(r.evidence.map((e) => e.signal)).toEqual(['vendor-fortinet']);
  });

  it('a VMware host named ns2 with no open port and a 100% VoIP-phone OS guess is never a phone', () => {
    const s = sighting({
      ip: '10.0.0.53',
      mac: '00:50:56:01:02:03',
      macVendor: 'VMware',
      hostname: 'ns2',
      os: { name: 'Cisco IP Phone 7900', accuracy: 100, osclassType: 'VoIP phone' },
      osReliable: false,
    });
    const r = classifyByRules(device(s));
    expect(r.type).toBe('server');
    expect(r.evidence.some((e) => e.supports === 'phone')).toBe(false);
  });

  it('all-filtered host with no hostname -> unknown, not an LLM candidate', () => {
    const s = { ...sighting({ ip: '10.0.0.99', mac: '00:00:00:00:00:99' }), allFiltered: true };
    const d = decide(device(s));
    expect(d.kind).toBe('insufficient');
    expect(d.result.type).toBe('unknown');
  });

  it('port 8009 named "ajp13" by table lookup does not produce server', () => {
    const s = sighting({ ip: '10.0.0.40', ports: [open(8009, { service: 'ajp13', method: 'table', conf: 3 }), open(8008)] });
    const r = classifyByRules(device(s));
    expect(r.type).toBe('unknown');
    expect(decide(device(s)).kind).toBe('llm-candidate');
  });

  it('a table-lookup devicetype is not trusted', () => {
    const s = sighting({ ip: '10.0.0.41', ports: [open(9100, { devicetype: 'printer', method: 'table', conf: 3 })] });
    expect(classifyByRules(device(s)).type).toBe('unknown');
  });

  it('Cisco vendor alone is not a switch', () => {
    const s = sighting({ ip: '10.0.0.42', mac: '00:1B:54:00:00:01', macVendor: 'Cisco Systems', ports: [open(22)] });
    expect(classifyByRules(device(s)).type).toBe('unknown');
  });

  it('close competing types are penalised as a conflict', () => {
    // printer ports (0.4) vs workstation hostname (0.4)
    const s = sighting({ ip: '10.0.0.43', hostname: 'pc-reception', ports: [open(9100), open(515)] });
    const r = classifyByRules(device(s));
    expect(r.confidence).toBeCloseTo(0.2);
    expect(r.evidence.some((e) => e.signal === 'conflict')).toBe(true);
  });

  it('hostname prefixes do not over-match (webcam-1 is not a web server)', () => {
    const s = sighting({ ip: '10.0.0.44', hostname: 'webcam-1' });
    expect(classifyByRules(device(s)).evidence.some((e) => e.signal === 'host-server')).toBe(false);
  });

  it('rulesOnlyType applies the threshold', () => {
    const d = device(sighting({ ip: '10.0.0.45', ports: [open(62078)] }));
    expect(rulesOnlyType(d, d.sightings[0]!)).toBe('unknown');
  });
});

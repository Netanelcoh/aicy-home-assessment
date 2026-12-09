import { describe, expect, it } from 'vitest';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { orderAndMarkDuplicates, parseScan } from './parse-scan.js';
import { loadScans } from './load-scans.js';
import { silentLogger } from '../logger.js';
import { nmapXml } from '../../test/fixtures.js';
import type { Scan } from '../types.js';

function ok(file: string, xml: string): Scan {
  const r = parseScan(file, xml);
  if (!r.ok) throw new Error(`expected ok, got: ${r.reason}`);
  return r.scan;
}

function reason(file: string, xml: string): string {
  const r = parseScan(file, xml);
  if (r.ok) throw new Error('expected a skip reason');
  return r.reason;
}

describe('parseScan', () => {
  it('parses a valid scan', () => {
    const scan = ok(
      'scan-2026-11-02.xml',
      nmapXml(
        [
          {
            ip: '10.20.0.30',
            mac: '00:11:22:33:44:55',
            vendor: 'HP',
            hostname: 'PRN-01.corp.local',
            ports: [
              { port: 9100, service: 'jetdirect', devicetype: 'printer' },
              { port: 631, service: 'ipp' },
              { port: 23, state: 'closed' },
            ],
            os: { name: 'HP LaserJet', type: 'printer', family: 'embedded' },
          },
          { ip: '10.20.0.31', status: 'down' },
        ],
        { start: 1_762_048_800 },
      ),
    );
    expect(scan.scanTime).toBe(1_762_048_800_000);
    expect(scan.sightings).toHaveLength(1);
    const s = scan.sightings[0]!;
    expect(s.ip).toBe('10.20.0.30');
    expect(s.mac).toBe('00:11:22:33:44:55');
    expect(s.macVendor).toBe('HP');
    expect(s.hostname).toBe('prn-01');
    expect(s.openPorts).toEqual([631, 9100]);
    expect(s.ports.find((p) => p.port === 9100)).toMatchObject({ devicetype: 'printer', conf: 10, method: 'probed' });
    expect(s.os).toMatchObject({ name: 'HP LaserJet', osclassType: 'printer', accuracy: 100 });
    expect(s.osReliable).toBe(true);
    expect(s.macRandomized).toBe(false);
  });

  it('reports an empty file', () => {
    expect(reason('a.xml', '')).toBe('empty file');
    expect(reason('a.xml', '  \n ')).toBe('empty file');
  });

  it('reports truncated XML with a line number', () => {
    const xml = nmapXml([{ ip: '10.0.0.1', ports: [{ port: 22 }] }]);
    const truncated = xml.slice(0, Math.floor(xml.length * 0.6));
    expect(reason('t.xml', truncated)).toMatch(/^invalid XML at line \d+/);
  });

  it('reports non-XML content', () => {
    expect(reason('t.xml', 'Nmap scan report for 10.0.0.1\nHost is up')).toMatch(/invalid XML/);
  });

  it('reports XML that is not an nmap scan', () => {
    expect(reason('t.xml', '<?xml version="1.0"?><inventory><item/></inventory>')).toMatch(
      /root element is <inventory>/,
    );
  });

  it('rejects a non-numeric start only when the filename has no date', () => {
    const xml = nmapXml([{ ip: '10.0.0.1' }], { start: 'yesterday' });
    expect(reason('scan.xml', xml)).toMatch(/not numeric/);
    const scan = ok('scan-2026-11-03.xml', xml);
    expect(scan.scanTime).toBe(Date.UTC(2026, 10, 3));
    expect(scan.warnings[0]).toMatch(/taken from the filename/);
  });

  it('accepts an nmaprun with zero hosts, with a warning', () => {
    const scan = ok('e.xml', nmapXml([]));
    expect(scan.sightings).toEqual([]);
    expect(scan.warnings).toContain('scan contains no hosts');
  });

  it('skips a host without IPv4 but keeps the rest of the file', () => {
    const scan = ok('v6.xml', nmapXml([{ ipv6: 'fe80::1', mac: '00:11:22:33:44:66' }, { ip: '10.0.0.2' }]));
    expect(scan.sightings.map((s) => s.ip)).toEqual(['10.0.0.2']);
    expect(scan.warnings[0]).toMatch(/host #1 has no IPv4 address \(fe80::1/);
  });

  it('handles a single-host file and single-port host (object, not array)', () => {
    const scan = ok('one.xml', nmapXml([{ ip: '10.0.0.9', ports: [{ port: 80 }] }]));
    expect(scan.sightings).toHaveLength(1);
    expect(scan.sightings[0]!.openPorts).toEqual([80]);
  });

  it('marks the OS unreliable when no open port was used to fingerprint', () => {
    const scan = ok(
      'os.xml',
      nmapXml([{ ip: '10.0.0.3', extraFiltered: 1000, os: { name: 'Cisco IP Phone', type: 'VoIP phone', openPortUsed: null } }]),
    );
    const s = scan.sightings[0]!;
    expect(s.os?.accuracy).toBe(100);
    expect(s.osReliable).toBe(false);
    expect(s.allFiltered).toBe(true);
  });

  it('detects a host answering on every port (all tcpwrapped)', () => {
    const ports = Array.from({ length: 1000 }, (_, i) => ({ port: i + 1, service: 'tcpwrapped' }));
    const scan = ok('fw.xml', nmapXml([{ ip: '10.0.0.1', ports }]));
    expect(scan.sightings[0]!.allPortsOpen).toBe(true);
    const few = ok('fw2.xml', nmapXml([{ ip: '10.0.0.1', ports: ports.slice(0, 10) }]));
    expect(few.sightings[0]!.allPortsOpen).toBe(false);
  });

  it('detects randomized (locally administered) MACs', () => {
    const scan = ok(
      'r.xml',
      nmapXml([
        { ip: '10.0.0.4', mac: '9A:11:22:33:44:55' },
        { ip: '10.0.0.5', mac: '6e:11:22:33:44:55' },
        { ip: '10.0.0.6', mac: '00:50:56:33:44:55' },
      ]),
    );
    expect(scan.sightings.map((s) => s.macRandomized)).toEqual([true, true, false]);
  });

  it('detects a timestamp-shifted copy of an earlier scan', () => {
    const hosts = [{ ip: '10.0.0.7', mac: '00:11:22:33:44:77', ports: [{ port: 22 }] }];
    const a = ok('scan-2026-11-02.xml', nmapXml(hosts.map((h) => ({ ...h, starttime: 100 })), { start: 1000 }));
    const b = ok('scan-2026-11-04.xml', nmapXml(hosts.map((h) => ({ ...h, starttime: 900 })), { start: 2000 }));
    const c = ok('scan-2026-11-03.xml', nmapXml([{ ...hosts[0]!, ports: [{ port: 80 }] }], { start: 1500 }));
    expect(a.contentHash).toBe(b.contentHash);
    const ordered = orderAndMarkDuplicates([b, c, a]);
    expect(ordered.map((s) => s.file)).toEqual(['scan-2026-11-02.xml', 'scan-2026-11-03.xml', 'scan-2026-11-04.xml']);
    expect(ordered[2]!.duplicateOf).toBe('scan-2026-11-02.xml');
    expect(ordered[2]!.sightings).toHaveLength(1);
    expect(ordered[1]!.duplicateOf).toBeUndefined();
  });
});

describe('loadScans', () => {
  it('ignores non-xml files and reports broken ones without stopping', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'scans-'));
    await writeFile(path.join(dir, 'scan-2026-11-02.xml'), nmapXml([{ ip: '10.0.0.1' }]));
    await writeFile(path.join(dir, 'broken.XML'), '<nmaprun><host>');
    await writeFile(path.join(dir, 'notes.txt'), 'hello');
    const r = await loadScans(dir, silentLogger);
    expect(r.ignoredFiles).toEqual(['notes.txt']);
    expect(r.scans).toHaveLength(1);
    expect(r.reports.find((x) => x.file === 'broken.XML')).toMatchObject({ status: 'skipped' });
  });
});

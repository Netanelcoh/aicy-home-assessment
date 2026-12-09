import { describe, expect, it } from 'vitest';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { runPipeline } from '../src/pipeline.js';
import { DisabledLlmClassifier } from '../src/classification/llm/llm-classifier.js';
import { silentLogger } from '../src/logger.js';
import { DEVICE_TYPES } from '../src/types.js';
import { DAY, DAY1, nmapXml, type FixtureHost } from './fixtures.js';
import type { Inventory } from '../src/output/write-output.js';

const printer: FixtureHost = {
  ip: '10.20.0.30',
  mac: '00:11:22:00:00:30',
  vendor: 'HP',
  hostname: 'prn-1',
  ports: [{ port: 9100 }, { port: 631 }],
};
const laptop: FixtureHost = { ip: '10.20.0.70', mac: '00:11:22:00:00:70', hostname: 'lt-fin-07', ports: [{ port: 135 }] };
const phone: FixtureHost = { ip: '10.20.0.112', mac: '9A:00:00:00:00:01', hostname: 'jamie-iphone', ports: [{ port: 62078 }] };
const filtered: FixtureHost = { ip: '10.20.0.200', mac: '00:11:22:00:00:C8', extraFiltered: 1000 };

describe('runPipeline', () => {
  it('runs end to end with the LLM disabled', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'inv-'));
    const scansDir = path.join(root, 'scans');
    const outputDir = path.join(root, 'out');
    await mkdir(scansDir);

    await writeFile(path.join(scansDir, 'scan-2026-11-02.xml'), nmapXml([printer, laptop, phone, filtered], { start: DAY1 }));
    await writeFile(
      path.join(scansDir, 'scan-2026-11-03.xml'),
      nmapXml([printer, { ...laptop, ip: '10.20.0.71' }, { ...phone, ip: '10.20.0.137', mac: '6E:00:00:00:00:02' }], { start: DAY1 + DAY }),
    );
    // Same hosts as day 2, timestamps shifted.
    await writeFile(
      path.join(scansDir, 'scan-2026-11-04.xml'),
      nmapXml(
        [printer, { ...laptop, ip: '10.20.0.71' }, { ...phone, ip: '10.20.0.137', mac: '6E:00:00:00:00:02' }].map((h) => ({ ...h, starttime: DAY1 + 2 * DAY })),
        { start: DAY1 + 2 * DAY },
      ),
    );
    await writeFile(path.join(scansDir, 'scan-2026-11-05.xml'), '<?xml version="1.0"?><nmaprun start="1"><host><address');
    await writeFile(path.join(scansDir, 'README.txt'), 'not a scan');

    const llm = new DisabledLlmClassifier('m', 'test');
    const result = await runPipeline(
      { scansDir, outputDir, cacheDir: path.join(root, '.cache'), llmModel: 'm', llmEnabled: false, llmConcurrency: 4, llmBatchSize: 25, llmMaxRetries: 4 },
      { llm, logger: silentLogger, now: () => new Date('2026-12-09T00:00:00Z') },
    );

    const inv = JSON.parse(await readFile(path.join(outputDir, 'inventory.json'), 'utf8')) as Inventory;
    const changes = await readFile(path.join(outputDir, 'changes.md'), 'utf8');

    expect(inv.meta.ignored_files).toEqual(['README.txt']);
    const status = Object.fromEntries(inv.meta.scans.map((s) => [s.file, s.status]));
    expect(status).toEqual({
      'scan-2026-11-02.xml': 'ok',
      'scan-2026-11-03.xml': 'ok',
      'scan-2026-11-04.xml': 'duplicate',
      'scan-2026-11-05.xml': 'skipped',
    });
    expect(inv.meta.scans.find((s) => s.file === 'scan-2026-11-05.xml')!.reason).toMatch(/invalid XML/);

    // printer, laptop, phone (randomized MAC merged by hostname), filtered host
    expect(inv.devices).toHaveLength(4);
    expect(inv.devices.reduce((n, d) => n + d.sightings.length, 0)).toBe(4 + 3 + 3);
    for (const d of inv.devices) {
      expect(DEVICE_TYPES).toContain(d.type);
      expect(d.confidence).toBeGreaterThanOrEqual(0);
      expect(d.confidence).toBeLessThanOrEqual(1);
      expect(d.evidence.length).toBeGreaterThan(0);
      expect(d.sightings.length).toBeGreaterThan(0);
    }
    expect(inv.devices.map((d) => [d.id, d.type])).toEqual([
      ['mac-001122000030', 'printer'],
      ['mac-001122000070', 'unknown'], // one 0.4 signal, LLM off -> unknown
      ['host-jamie-iphone', 'phone'],
      ['mac-0011220000c8', 'unknown'],
    ]);
    expect(inv.meta.llm.calls).toBe(0);
    expect(result.okScans).toBe(3);

    expect(changes).toContain('## Disappeared (1)');
    expect(changes).toContain('mac-0011220000c8');
    expect(changes).toContain('scan-2026-11-05.xml: invalid XML');
    expect(changes).toContain('scan-2026-11-04.xml is a timestamp-shifted copy of scan-2026-11-03.xml');
  });
});

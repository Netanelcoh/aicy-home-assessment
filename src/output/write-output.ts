import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import type { Device, LlmUsage, ScanReport } from '../types.js';
import { ipToNumber } from '../util/ip.js';

export type Inventory = ReturnType<typeof buildInventory>;

const iso = (ms: number) => new Date(ms).toISOString();

function deviceJson(d: Device) {
  const first = d.sightings[0]!;
  const last = d.sightings[d.sightings.length - 1]!;
  return {
    id: d.id,
    type: d.type,
    confidence: d.confidence,
    classified_by: d.classifiedBy,
    evidence: d.evidence,
    sightings: d.sightings.map((s) => ({
      scan: s.scan,
      ip: s.ip,
      ...(s.mac ? { mac: s.mac } : {}),
      ...(s.hostname ? { hostname: s.hostname } : {}),
    })),
    macs: d.macs,
    hostnames: d.hostnames,
    first_seen: iso(first.scanTime),
    last_seen: iso(last.scanTime),
    is_virtual: d.isVirtual,
    flags: d.flags,
    merge_notes: d.mergeNotes,
    open_ports_last: last.allPortsOpen ? [] : last.openPorts,
    os_last: last.osReliable && last.os ? last.os.name : null,
  };
}

/** Pure: devices sorted by the numeric IP of their first sighting. */
export function buildInventory(
  devices: Device[],
  reports: ScanReport[],
  ignoredFiles: string[],
  llm: LlmUsage,
  generatedAt: Date,
) {
  const sorted = [...devices].sort(
    (a, b) => ipToNumber(a.sightings[0]!.ip) - ipToNumber(b.sightings[0]!.ip) || a.id.localeCompare(b.id),
  );
  return {
    meta: {
      generated_at: generatedAt.toISOString(),
      scans: [...reports]
        .sort((a, b) => a.file.localeCompare(b.file))
        .map((r) => ({
          file: r.file,
          status: r.status,
          reason: r.reason,
          duplicate_of: r.duplicateOf,
          hosts: r.hosts,
          warnings: r.warnings,
        })),
      ignored_files: ignoredFiles,
      llm: {
        model: llm.model,
        calls: llm.calls,
        cached_hits: llm.cachedHits,
        retries: llm.retries,
        input_tokens: llm.inputTokens,
        output_tokens: llm.outputTokens,
      },
    },
    devices: sorted.map(deviceJson),
  };
}

/** The only module that writes output files. */
export async function writeOutput(outDir: string, inventory: Inventory, changesMd: string): Promise<string[]> {
  await mkdir(outDir, { recursive: true });
  const inv = path.join(outDir, 'inventory.json');
  const chg = path.join(outDir, 'changes.md');
  await writeFile(inv, JSON.stringify(inventory, null, 2) + '\n');
  await writeFile(chg, changesMd);
  return [inv, chg];
}

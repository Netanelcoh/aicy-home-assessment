import type { Device, ScanReport } from '../types.js';
import type { Diff } from '../changes/diff.js';
import { FLAG_SHARED_MAC } from '../merge/merge.js';

function label(d: Device): string {
  const s = d.sightings[d.sightings.length - 1]!;
  const name = d.hostnames[0] ? ` ${d.hostnames[0]}` : '';
  return `\`${d.id}\`${name} (${d.type}, ${s.ip})`;
}

function list(items: string[], empty = '_None._'): string[] {
  return items.length ? items.map((i) => `- ${i}`) : [empty];
}

/** Pure: diff + scan reports -> changes.md. Template only, no LLM. */
export function renderChanges(diff: Diff | undefined, devices: Device[], reports: ScanReport[]): string {
  const out: string[] = ['# Network changes', ''];

  if (!diff) {
    out.push('Fewer than two usable scans: nothing to compare.', '');
  } else {
    out.push(`Compared **${diff.first}** (first) with **${diff.last}** (last).`, '');
    out.push(`## New (${diff.newDevices.length})`, '', ...list(diff.newDevices.map(label)), '');
    out.push(
      `## Disappeared (${diff.disappeared.length})`,
      '',
      '_Scans run at 02:00 and are TCP-only: a device that is switched off at night or has no open TCP port looks gone without being gone._',
      '',
      ...list(diff.disappeared.map(label)),
      '',
    );
    out.push(
      `## Changed (${diff.changed.length})`,
      '',
      ...list(diff.changed.map((c) => `${label(c.device)}: ${c.changes.join('; ')}`)),
      '',
    );
    out.push(
      `## IP changes (${diff.ipChanges.length})`,
      '',
      ...list(diff.ipChanges.map((c) => `${label(c.device)}: ${c.from} -> ${c.to}`)),
      '',
    );
  }

  const skipped = reports.filter((r) => r.status === 'skipped');
  out.push(`## Skipped files (${skipped.length})`, '', ...list(skipped.map((r) => `${r.file}: ${r.reason}`)), '');

  const notes: string[] = [];
  for (const r of reports.filter((x) => x.status === 'duplicate')) {
    notes.push(`${r.file} is a timestamp-shifted copy of ${r.duplicateOf}; its sightings are kept but it is not used as a diff endpoint.`);
  }
  const shared = devices.filter((d) => d.flags.includes(FLAG_SHARED_MAC));
  if (shared.length) notes.push(`Shared MAC (dock/adapter used by more than one machine): ${shared.map(label).join(', ')}.`);
  const unknown = devices.filter((d) => d.type === 'unknown');
  if (unknown.length) notes.push(`${unknown.length} device(s) left \`unknown\` (not enough evidence): ${unknown.map(label).join(', ')}.`);
  out.push('## Notes', '', ...list(notes), '');

  return out.join('\n');
}

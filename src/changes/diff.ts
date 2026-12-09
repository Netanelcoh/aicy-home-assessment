import type { Device, Scan, Sighting } from '../types.js';
import { rulesOnlyType } from '../classification/rules-classifier.js';

export type DeviceChange = { device: Device; changes: string[] };
export type IpChange = { device: Device; from: string; to: string };

export type Diff = {
  first: string;
  last: string;
  newDevices: Device[];
  disappeared: Device[];
  changed: DeviceChange[];
  ipChanges: IpChange[];
};

function sightingIn(device: Device, scan: string): Sighting | undefined {
  return device.sightings.find((s) => s.scan === scan);
}

function portChanges(a: Sighting, b: Sighting): string[] {
  // A host answering on every port has no meaningful port set to compare.
  if (a.allPortsOpen || b.allPortsOpen) {
    return a.allPortsOpen === b.allPortsOpen ? [] : [`now ${b.allPortsOpen ? 'answers' : 'no longer answers'} on every port`];
  }
  const before = new Set(a.openPorts);
  const after = new Set(b.openPorts);
  const opened = [...after].filter((p) => !before.has(p));
  const closed = [...before].filter((p) => !after.has(p));
  const out: string[] = [];
  if (opened.length) out.push(`ports opened: ${opened.join(', ')}`);
  if (closed.length) out.push(`ports closed: ${closed.join(', ')}`);
  return out;
}

/** Only compare OS names that were fingerprinted with an open port, in both scans. */
function osChange(a: Sighting, b: Sighting): string[] {
  if (!a.osReliable || !b.osReliable || !a.os || !b.os) return [];
  return a.os.name === b.os.name ? [] : [`OS: ${a.os.name} -> ${b.os.name}`];
}

/** Both sides are rules-only so an LLM answer never shows up as a "change". */
function typeChange(device: Device, a: Sighting, b: Sighting): string[] {
  const before = rulesOnlyType(device, a);
  const after = rulesOnlyType(device, b);
  return before === after ? [] : [`type (rules only): ${before} -> ${after}`];
}

/**
 * Pure: compare the first and last ok scans (by scan time). Duplicate scans are not
 * used as endpoints: a copied file says nothing about the network on that day.
 */
export function diffScans(devices: Device[], scans: Scan[]): Diff | undefined {
  const ok = scans.filter((s) => !s.duplicateOf).sort((a, b) => a.scanTime - b.scanTime);
  const first = ok[0];
  const last = ok[ok.length - 1];
  if (!first || !last || first === last) return undefined;

  const diff: Diff = { first: first.file, last: last.file, newDevices: [], disappeared: [], changed: [], ipChanges: [] };
  for (const device of devices) {
    const a = sightingIn(device, first.file);
    const b = sightingIn(device, last.file);
    if (!a && b) diff.newDevices.push(device);
    else if (a && !b) diff.disappeared.push(device);
    else if (a && b) {
      const changes = [...portChanges(a, b), ...osChange(a, b), ...typeChange(device, a, b)];
      if (changes.length) diff.changed.push({ device, changes });
      if (a.ip !== b.ip) diff.ipChanges.push({ device, from: a.ip, to: b.ip });
    }
  }
  return diff;
}

import type { Device, Sighting } from '../types.js';
import { isVirtualMac } from '../util/mac.js';
import {
  alreadySeenInScan,
  deviceIdFor,
  hasMac,
  isSharedMacConflict,
  isUsableMac,
  jaccard,
  latestOpenPorts,
  matchesByHostnameAndProfile,
  profileSimilarity,
} from './merge-rules.js';

export const FLAG_SHARED_MAC = 'shared_mac';
export const FLAG_RANDOMIZED_MAC = 'randomized_mac';
export const FLAG_NO_MAC = 'no_mac';

function addUnique<T>(list: T[], value: T | undefined): void {
  if (value !== undefined && !list.includes(value)) list.push(value);
}

function newDevice(s: Sighting, ids: Set<string>, note: string): Device {
  const id = deviceIdFor(s, ids);
  ids.add(id);
  const device: Device = {
    id,
    type: 'unknown',
    confidence: 0,
    classifiedBy: 'none',
    evidence: [],
    sightings: [],
    macs: [],
    hostnames: [],
    isVirtual: false,
    flags: [],
    mergeNotes: [note],
  };
  attach(device, s);
  return device;
}

function attach(device: Device, s: Sighting): void {
  const prev = device.sightings[device.sightings.length - 1];
  if (prev && prev.ip !== s.ip) device.mergeNotes.push(`IP changed ${prev.ip} -> ${s.ip} in ${s.scan}`);
  if (prev?.hostname && s.hostname && prev.hostname !== s.hostname) {
    device.mergeNotes.push(`hostname changed ${prev.hostname} -> ${s.hostname} in ${s.scan}`);
  }
  device.sightings.push(s);
  addUnique(device.macs, s.mac);
  addUnique(device.hostnames, s.hostname);
  if (isVirtualMac(s.mac, s.macVendor)) device.isVirtual = true;
  if (s.macRandomized) addUnique(device.flags, FLAG_RANDOMIZED_MAC);
  if (!s.mac) addUnique(device.flags, FLAG_NO_MAC);
}

function describe(s: Sighting): string {
  return `${s.scan} at ${s.ip}${s.mac ? ` (MAC ${s.mac})` : ' (no MAC)'}${s.hostname ? `, hostname ${s.hostname}` : ''}`;
}

/** Rule 1: stable MAC. Returns the device to attach to, a new device, or undefined if the MAC is new. */
function matchByMac(s: Sighting & { mac: string }, devices: Device[], ids: Set<string>): Device | 'created' | undefined {
  const holders = devices.filter((d) => hasMac(d, s.mac));
  if (holders.length === 0) return undefined;

  const candidates = holders.filter((d) => !alreadySeenInScan(d, s) && !isSharedMacConflict(d, s));
  // Prefer the holder with the same hostname (after a split, two devices share the MAC).
  const best = candidates.find((d) => s.hostname && d.hostnames.includes(s.hostname)) ?? candidates[candidates.length - 1];
  if (best) {
    best.mergeNotes.push(`seen in ${describe(s)}: MAC match`);
    return best;
  }

  const other = holders[holders.length - 1]!;
  const why = alreadySeenInScan(other, s)
    ? `MAC ${s.mac} appears twice in ${s.scan}`
    : `MAC shared with ${other.id}, hostname and OS differ`;
  const created = newDevice(s, ids, `new device: ${why}; first seen in ${describe(s)}`);
  for (const d of [...holders, created]) addUnique(d.flags, FLAG_SHARED_MAC);
  other.mergeNotes.push(`MAC ${s.mac} also used by ${created.id} in ${s.scan} (different machine)`);
  devices.push(created);
  return 'created';
}

/** Rule 2: randomized or missing MAC -> same hostname AND similar profile. */
function matchByHostname(s: Sighting, devices: Device[]): Device | undefined {
  const scored = devices
    .filter((d) => !alreadySeenInScan(d, s) && matchesByHostnameAndProfile(d, s))
    .map((d) => ({ d, score: jaccard(latestOpenPorts(d), s.openPorts) }))
    .sort((a, b) => b.score - a.score);
  const best = scored[0]?.d;
  if (!best) return undefined;
  const macNote = s.mac ? ` (MAC ${s.mac}, randomized)` : ' (no MAC)';
  best.mergeNotes.push(
    `seen in ${s.scan} at ${s.ip}${macNote}: hostname ${s.hostname} match + ${profileSimilarity(best, s)}`,
  );
  return best;
}

/**
 * Pure: merge sightings (from all scans) into one record per physical device.
 * Sightings are processed in scan-time order.
 */
export function mergeSightings(input: readonly Sighting[]): Device[] {
  const sightings = [...input].sort(
    (a, b) => a.scanTime - b.scanTime || a.scan.localeCompare(b.scan) || a.ip.localeCompare(b.ip),
  );
  const devices: Device[] = [];
  const ids = new Set<string>();

  for (const s of sightings) {
    if (isUsableMac(s)) {
      const m = matchByMac(s, devices, ids);
      if (m === 'created') continue;
      if (m) {
        attach(m, s);
        continue;
      }
    } else {
      const m = matchByHostname(s, devices);
      if (m) {
        attach(m, s);
        continue;
      }
    }
    const reason = isUsableMac(s)
      ? 'new MAC'
      : s.hostname
        ? `${s.mac ? 'randomized MAC' : 'no MAC'}, no device with hostname ${s.hostname} and a similar profile`
        : `${s.mac ? 'randomized MAC' : 'no MAC'} and no hostname: cannot be linked to other scans`;
    devices.push(newDevice(s, ids, `new device (${reason}): first seen in ${describe(s)}`));
  }
  return devices;
}

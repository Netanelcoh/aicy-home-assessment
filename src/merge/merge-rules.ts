/**
 * Every identity rule lives here. merge.ts only applies them in order.
 *
 * The rule, in words:
 *   1. A stable (globally unique, not randomized) MAC identifies a device, so the
 *      same MAC on another day is the same device even if the IP changed,
 *      UNLESS the hostname AND the OS family both changed: then it is a second
 *      machine behind the same dock/USB adapter (shared MAC).
 *   2. A randomized MAC or no MAC identifies nothing. Such a sighting joins an
 *      existing device only if the hostname is the same AND the device looks the
 *      same (open-port Jaccard >= 0.5 or same reliable OS family).
 *   3. Otherwise it is a new device.
 *   The IP address is never a matching key: DHCP reuses addresses between devices.
 *   Two sightings from the same scan are never the same device.
 */
import type { Device, Sighting } from '../types.js';
import { macToHex } from '../util/mac.js';

export const PORT_JACCARD_MIN = 0.5;

export function isUsableMac(s: Sighting): s is Sighting & { mac: string } {
  return s.mac !== undefined && !s.macRandomized;
}

export function latestHostname(device: Device): string | undefined {
  for (let i = device.sightings.length - 1; i >= 0; i--) {
    const h = device.sightings[i]!.hostname;
    if (h) return h;
  }
  return undefined;
}

/** OS family only counts when nmap had an open port to fingerprint with. */
export function reliableOsFamily(s: Sighting): string | undefined {
  return s.osReliable ? s.os?.family?.toLowerCase() : undefined;
}

export function latestReliableOsFamily(device: Device): string | undefined {
  for (let i = device.sightings.length - 1; i >= 0; i--) {
    const f = reliableOsFamily(device.sightings[i]!);
    if (f) return f;
  }
  return undefined;
}

export function latestOpenPorts(device: Device): number[] {
  return device.sightings[device.sightings.length - 1]?.openPorts ?? [];
}

/** |A ∩ B| / |A ∪ B|; two empty sets give 0 (no evidence of similarity). */
export function jaccard(a: readonly number[], b: readonly number[]): number {
  const sa = new Set(a);
  const sb = new Set(b);
  const union = new Set([...sa, ...sb]);
  if (union.size === 0) return 0;
  let inter = 0;
  for (const x of sa) if (sb.has(x)) inter++;
  return inter / union.size;
}

/** A device appears at most once per scan. */
export function alreadySeenInScan(device: Device, s: Sighting): boolean {
  return device.sightings.some((x) => x.scan === s.scan);
}

export function hasMac(device: Device, mac: string): boolean {
  return device.macs.includes(mac);
}

/**
 * Same MAC, but a different machine: hostname AND reliable OS family both differ
 * (both must be known). Trap: a USB-C dock / adapter MAC moved from a MacBook to a
 * Windows laptop. One difference alone is a rename or an upgrade, not a new machine.
 */
export function isSharedMacConflict(device: Device, s: Sighting): boolean {
  const prevHost = latestHostname(device);
  const prevOs = latestReliableOsFamily(device);
  const host = s.hostname;
  const os = reliableOsFamily(s);
  if (!prevHost || !host || !prevOs || !os) return false;
  return prevHost !== host && prevOs !== os;
}

/** Hostname alone is not enough (names get reused); the profile must agree too. */
export function matchesByHostnameAndProfile(device: Device, s: Sighting): boolean {
  if (!s.hostname || !device.hostnames.includes(s.hostname)) return false;
  return profileSimilarity(device, s) !== undefined;
}

/** Why the profile matches, or undefined. */
export function profileSimilarity(device: Device, s: Sighting): string | undefined {
  const j = jaccard(latestOpenPorts(device), s.openPorts);
  if (j >= PORT_JACCARD_MIN) return `open-port Jaccard ${j.toFixed(2)}`;
  const prevOs = latestReliableOsFamily(device);
  const os = reliableOsFamily(s);
  if (prevOs && os && prevOs === os) return `same OS family (${os})`;
  return undefined;
}

function slug(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
}

/** mac-<hex> for stable MACs, host-<name> for hostname-identified devices, ip-<ip> as a last-resort label. */
export function deviceIdFor(s: Sighting, existingIds: ReadonlySet<string>): string {
  let base: string;
  if (isUsableMac(s)) base = `mac-${macToHex(s.mac)}`;
  else if (s.hostname) base = `host-${slug(s.hostname)}`;
  else base = `ip-${slug(s.ip)}-${slug(s.scan.replace(/\.xml$/i, ''))}`;
  if (!existingIds.has(base)) return base;
  for (let n = 2; ; n++) {
    const id = `${base}-${n}`;
    if (!existingIds.has(id)) return id;
  }
}

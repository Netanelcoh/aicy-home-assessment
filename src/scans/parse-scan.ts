import { createHash } from 'node:crypto';
import { XMLParser, XMLValidator } from 'fast-xml-parser';
import type { OsInfo, PortInfo, Scan, Sighting } from '../types.js';
import { isRandomizedMac, normalizeMac } from '../util/mac.js';
import { normalizeHostname } from '../util/hostname.js';

export type ParseResult = { ok: true; scan: Scan } | { ok: false; reason: string };

/** A firewall/IPS that answers every SYN shows hundreds of "open" tcpwrapped ports. */
export const ALL_PORTS_OPEN_MIN = 500;

type XmlNode = Record<string, unknown>;

const ATTR = '@_';

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: ATTR,
  parseAttributeValue: false,
  parseTagValue: false,
  allowBooleanAttributes: true,
});

/** fast-xml-parser returns an object for one child and an array for many. */
export function asArray<T>(value: T | T[] | undefined | null): T[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

function isNode(value: unknown): value is XmlNode {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function nodes(value: unknown): XmlNode[] {
  return asArray(value as XmlNode | XmlNode[] | undefined).filter(isNode);
}

function attr(node: XmlNode | undefined, name: string): string | undefined {
  if (!node) return undefined;
  const v = node[ATTR + name];
  if (v === undefined || v === null) return undefined;
  const s = String(v).trim();
  return s === '' ? undefined : s;
}

function numAttr(node: XmlNode | undefined, name: string): number | undefined {
  const s = attr(node, name);
  if (s === undefined) return undefined;
  const n = Number(s);
  return Number.isFinite(n) ? n : undefined;
}

function child(node: XmlNode | undefined, name: string): XmlNode | undefined {
  if (!node) return undefined;
  return nodes(node[name])[0];
}

/** Date embedded in the filename, e.g. scan-2026-11-02.xml -> 2026-11-02T00:00Z. */
export function dateFromFilename(filename: string): number | undefined {
  const m = filename.match(/(\d{4})-(\d{2})-(\d{2})/);
  if (!m) return undefined;
  const t = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
  return Number.isFinite(t) ? t : undefined;
}

function parsePorts(host: XmlNode): PortInfo[] {
  const ports: PortInfo[] = [];
  for (const p of nodes(child(host, 'ports')?.port)) {
    const port = numAttr(p, 'portid');
    if (port === undefined) continue;
    const proto = attr(p, 'protocol') === 'udp' ? 'udp' : 'tcp';
    const state = attr(child(p, 'state'), 'state') ?? 'unknown';
    const svc = child(p, 'service');
    const method = attr(svc, 'method');
    const info: PortInfo = { port, proto, state };
    const service = attr(svc, 'name');
    const product = attr(svc, 'product');
    const version = attr(svc, 'version');
    const devicetype = attr(svc, 'devicetype');
    const conf = numAttr(svc, 'conf');
    if (service) info.service = service;
    if (product) info.product = product;
    if (version) info.version = version;
    if (devicetype) info.devicetype = devicetype;
    if (method === 'probed' || method === 'table') info.method = method;
    if (conf !== undefined) info.conf = conf;
    ports.push(info);
  }
  return ports;
}

function parseOs(host: XmlNode): { os?: OsInfo; osReliable: boolean } {
  const osNode = child(host, 'os');
  const matches = nodes(osNode?.osmatch)
    .map((m) => ({ node: m, accuracy: numAttr(m, 'accuracy') ?? 0 }))
    .sort((a, b) => b.accuracy - a.accuracy);
  const best = matches[0];
  if (!best) return { osReliable: false };
  const name = attr(best.node, 'name');
  if (!name) return { osReliable: false };
  const cls = nodes(best.node.osclass)[0];
  const os: OsInfo = { name, accuracy: best.accuracy };
  const osclassType = attr(cls, 'type');
  const family = attr(cls, 'osfamily');
  if (osclassType) os.osclassType = osclassType;
  if (family) os.family = family;
  // Trap: nmap needs at least one open port to fingerprint. A "100%" match
  // with no open portused is a guess from closed/filtered responses.
  const hasOpenPortUsed = nodes(osNode?.portused).some((pu) => attr(pu, 'state') === 'open');
  return { os, osReliable: hasOpenPortUsed };
}

function isAllFiltered(host: XmlNode, ports: PortInfo[], numServices: number | undefined): boolean {
  const extras = nodes(child(host, 'ports')?.extraports);
  const filteredCount = extras
    .filter((e) => attr(e, 'state') === 'filtered')
    .reduce((sum, e) => sum + (numAttr(e, 'count') ?? 0), 0);
  if (filteredCount === 0) return false;
  if (ports.some((p) => p.state !== 'filtered')) return false;
  if (numServices !== undefined && numServices > 0) {
    return filteredCount + ports.length >= numServices;
  }
  return true;
}

type HostResult = { sighting: Sighting } | { warning: string } | { ignored: true };

function parseHost(
  host: XmlNode,
  index: number,
  file: string,
  scanTime: number,
  numServices: number | undefined,
): HostResult {
  const status = attr(child(host, 'status'), 'state');
  if (status !== undefined && status !== 'up') return { ignored: true };

  const addresses = nodes(host.address);
  const ipv4 = addresses.find((a) => attr(a, 'addrtype') === 'ipv4');
  const ip = attr(ipv4, 'addr');
  if (!ip) {
    const other = addresses.map((a) => attr(a, 'addr')).filter(Boolean).join(', ');
    return { warning: `host #${index + 1} has no IPv4 address${other ? ` (${other})` : ''}; skipped` };
  }
  const macNode = addresses.find((a) => attr(a, 'addrtype') === 'mac');
  const mac = normalizeMac(attr(macNode, 'addr'));
  const macVendor = attr(macNode, 'vendor');

  const hostnameNodes = nodes(child(host, 'hostnames')?.hostname);
  const preferred =
    hostnameNodes.find((h) => attr(h, 'type') === 'user') ?? hostnameNodes[0];
  const hostname = normalizeHostname(attr(preferred, 'name'));

  const ports = parsePorts(host);
  const open = ports.filter((p) => p.state === 'open');
  const openPorts = [...new Set(open.map((p) => p.port))].sort((a, b) => a - b);
  const allPortsOpen =
    open.length > ALL_PORTS_OPEN_MIN && open.every((p) => p.service === 'tcpwrapped');

  const { os, osReliable } = parseOs(host);

  const sighting: Sighting = {
    scan: file,
    scanTime,
    ip,
    macRandomized: isRandomizedMac(mac),
    ports,
    openPorts,
    osReliable,
    allPortsOpen,
    allFiltered: isAllFiltered(host, ports, numServices),
  };
  if (mac) sighting.mac = mac;
  if (macVendor) sighting.macVendor = macVendor;
  if (hostname) sighting.hostname = hostname;
  if (os) sighting.os = os;
  return { sighting };
}

const TIMESTAMP_KEYS = new Set(['starttime', 'endtime', 'start', 'finished'].map((k) => ATTR + k));

function stripTimestamps(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stripTimestamps);
  if (!isNode(value)) return value;
  const out: XmlNode = {};
  for (const key of Object.keys(value).sort()) {
    if (TIMESTAMP_KEYS.has(key)) continue;
    out[key] = stripTimestamps(value[key]);
  }
  return out;
}

/** Hash of the host data only, timestamps removed: a time-shifted copy of a scan hashes the same. */
export function hostContentHash(hosts: XmlNode[]): string {
  return createHash('sha256').update(JSON.stringify(stripTimestamps(hosts))).digest('hex');
}

function xmlLine(content: string, err: { line?: number; msg?: string }): string {
  return `invalid XML at line ${err.line ?? '?'}: ${err.msg ?? 'parse error'}`;
}

/** Pure: never throws. */
export function parseScan(file: string, content: string): ParseResult {
  try {
    if (content.trim() === '') return { ok: false, reason: 'empty file' };

    const valid = XMLValidator.validate(content);
    if (valid !== true) return { ok: false, reason: xmlLine(content, valid.err) };

    const doc = parser.parse(content) as XmlNode;
    const root = doc.nmaprun;
    if (!isNode(root)) {
      const rootName = Object.keys(doc).find((k) => !k.startsWith('?') && !k.startsWith('!'));
      return {
        ok: false,
        reason: `not an nmap scan: root element is <${rootName ?? 'none'}>, expected <nmaprun>`,
      };
    }

    const warnings: string[] = [];
    const startRaw = attr(root, 'start');
    const start = startRaw !== undefined && /^\d+$/.test(startRaw) ? Number(startRaw) * 1000 : undefined;
    let scanTime = start;
    if (scanTime === undefined) {
      scanTime = dateFromFilename(file);
      if (scanTime === undefined) {
        return {
          ok: false,
          reason: `nmaprun@start is ${startRaw === undefined ? 'missing' : `not numeric ("${startRaw}")`} and the filename has no date`,
        };
      }
      warnings.push(
        `nmaprun@start is ${startRaw === undefined ? 'missing' : `not numeric ("${startRaw}")`}; scan time taken from the filename`,
      );
    }

    const numServices = numAttr(child(root, 'scaninfo'), 'numservices');
    const hosts = nodes(root.host);
    if (hosts.length === 0) warnings.push('scan contains no hosts');

    const sightings: Sighting[] = [];
    hosts.forEach((h, i) => {
      const r = parseHost(h, i, file, scanTime, numServices);
      if ('sighting' in r) sightings.push(r.sighting);
      else if ('warning' in r) warnings.push(r.warning);
    });

    return {
      ok: true,
      scan: { file, scanTime, contentHash: hostContentHash(hosts), sightings, warnings },
    };
  } catch (e) {
    return { ok: false, reason: `unexpected parse error: ${(e as Error).message}` };
  }
}

/**
 * Pure: sort ok scans by time and mark a scan whose host data equals an earlier
 * scan's (timestamps ignored) as a duplicate of it. Sightings are kept.
 */
export function orderAndMarkDuplicates(scans: Scan[]): Scan[] {
  const sorted = [...scans].sort((a, b) => a.scanTime - b.scanTime || a.file.localeCompare(b.file));
  const seen = new Map<string, string>();
  return sorted.map((s) => {
    const original = s.sightings.length > 0 ? seen.get(s.contentHash) : undefined;
    if (original) return { ...s, duplicateOf: original };
    if (!seen.has(s.contentHash)) seen.set(s.contentHash, s.file);
    return s;
  });
}

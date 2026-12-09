import type { PortInfo, Sighting } from '../src/types.js';
import { isRandomizedMac } from '../src/util/mac.js';

export type FixturePort = {
  port: number;
  proto?: 'tcp' | 'udp';
  state?: string;
  service?: string;
  product?: string;
  version?: string;
  devicetype?: string;
  method?: 'probed' | 'table';
  conf?: number;
};

export type FixtureHost = {
  ip?: string;
  ipv6?: string;
  mac?: string;
  vendor?: string;
  hostname?: string;
  status?: string;
  ports?: FixturePort[];
  extraFiltered?: number;
  os?: { name: string; accuracy?: number; type?: string; family?: string; openPortUsed?: number | null };
  starttime?: number;
};

const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');

function hostXml(h: FixtureHost): string {
  const lines: string[] = [];
  const t = h.starttime ?? 1_762_000_000;
  lines.push(`<host starttime="${t}" endtime="${t + 30}">`);
  lines.push(`<status state="${h.status ?? 'up'}" reason="arp-response"/>`);
  if (h.ip) lines.push(`<address addr="${h.ip}" addrtype="ipv4"/>`);
  if (h.ipv6) lines.push(`<address addr="${h.ipv6}" addrtype="ipv6"/>`);
  if (h.mac) {
    lines.push(`<address addr="${h.mac}" addrtype="mac"${h.vendor ? ` vendor="${esc(h.vendor)}"` : ''}/>`);
  }
  lines.push('<hostnames>');
  if (h.hostname) lines.push(`<hostname name="${h.hostname}" type="PTR"/>`);
  lines.push('</hostnames>');
  lines.push('<ports>');
  if (h.extraFiltered) lines.push(`<extraports state="filtered" count="${h.extraFiltered}"/>`);
  for (const p of h.ports ?? []) {
    const svcAttrs = [
      p.service ? `name="${esc(p.service)}"` : 'name="unknown"',
      p.product ? `product="${esc(p.product)}"` : '',
      p.version ? `version="${esc(p.version)}"` : '',
      p.devicetype ? `devicetype="${esc(p.devicetype)}"` : '',
      `method="${p.method ?? 'probed'}"`,
      `conf="${p.conf ?? 10}"`,
    ]
      .filter(Boolean)
      .join(' ');
    lines.push(
      `<port protocol="${p.proto ?? 'tcp'}" portid="${p.port}"><state state="${p.state ?? 'open'}" reason="syn-ack"/><service ${svcAttrs}/></port>`,
    );
  }
  lines.push('</ports>');
  if (h.os) {
    lines.push('<os>');
    const pu = h.os.openPortUsed === undefined ? h.ports?.[0]?.port : h.os.openPortUsed;
    if (pu !== null && pu !== undefined) lines.push(`<portused state="open" proto="tcp" portid="${pu}"/>`);
    lines.push(`<portused state="closed" proto="tcp" portid="1"/>`);
    lines.push(`<osmatch name="${esc(h.os.name)}" accuracy="${h.os.accuracy ?? 100}">`);
    lines.push(
      `<osclass type="${esc(h.os.type ?? 'general purpose')}" vendor="x" osfamily="${esc(h.os.family ?? 'unknown')}" accuracy="${h.os.accuracy ?? 100}"/>`,
    );
    lines.push('</osmatch></os>');
  }
  lines.push('<times srtt="1000" rttvar="500" to="100000"/>');
  lines.push('</host>');
  return lines.join('\n');
}

export function nmapXml(hosts: FixtureHost[], opts: { start?: number | string; numServices?: number } = {}): string {
  const start = opts.start ?? 1_762_000_000;
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE nmaprun>',
    `<nmaprun scanner="nmap" args="nmap -sS -O -sV" start="${start}" startstr="Sun Nov  2 02:00:00 2026" version="7.94" xmloutputversion="1.05">`,
    `<scaninfo type="syn" protocol="tcp" numservices="${opts.numServices ?? 1000}" services="1-1000"/>`,
    ...hosts.map(hostXml),
    `<runstats><finished time="${Number(start) + 600}" timestr="x" elapsed="600"/><hosts up="${hosts.length}" down="0" total="${hosts.length}"/></runstats>`,
    '</nmaprun>',
  ].join('\n');
}

let seq = 0;

/** Build a Sighting directly (for merge/classifier tests that skip XML). */
export function sighting(partial: Partial<Sighting> & { ip: string }): Sighting {
  const ports: PortInfo[] = partial.ports ?? (partial.openPorts ?? []).map((port) => ({ port, proto: 'tcp', state: 'open' }));
  const openPorts = partial.openPorts ?? ports.filter((p) => p.state === 'open').map((p) => p.port);
  return {
    scan: partial.scan ?? `scan-${++seq}.xml`,
    scanTime: partial.scanTime ?? seq * 1000,
    macRandomized: partial.macRandomized ?? isRandomizedMac(partial.mac),
    osReliable: partial.osReliable ?? partial.os !== undefined,
    allPortsOpen: false,
    allFiltered: false,
    ...partial,
    ports,
    openPorts,
  };
}

export const DAY = 86_400;
export const DAY1 = 1_762_048_800; // 2026-11-02 02:00 UTC

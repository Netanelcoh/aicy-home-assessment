/**
 * THE SIGNAL TABLE: the single source of truth for rule-based classification.
 * The README copies it; `npm run signals:table` prints it.
 *
 * Deliberately no rule for: Cisco vendor (switches AND phones), HP vendor (printers AND
 * laptops), Dell vendor (servers AND laptops), Linux "general purpose", TTL, version
 * strings, and nmap service *names* (often guessed from the port table, conf=3).
 */
import type { DeviceType, OsInfo, PortInfo, Sighting } from '../types.js';

export const RULE_CONFIDENCE_MIN = 0.6; // below this -> LLM candidate
export const CONFLICT_MARGIN = 0.15; // top two types this close -> conflict
export const CONFLICT_PENALTY = 0.2;
export const MAX_CONFIDENCE = 0.95;
/** nmap's confidence for a real probe match; lower means the field came from the port table. */
export const PROBE_CONF = 10;

/** What a signal may look at. Untrustworthy data has already been removed. */
export type SignalContext = {
  sighting: Sighting;
  /** Open port numbers; empty when the host answers on every port (fake). */
  openPorts: ReadonlySet<number>;
  /** Open ports whose service fields come from a real probe (conf=10); empty when ports are fake. */
  probes: readonly PortInfo[];
  /** Only when nmap had an open port to fingerprint with. */
  os?: OsInfo;
  hostnames: readonly string[];
  vendors: readonly string[];
  isVirtual: boolean;
};

export type SignalMatch = { type: DeviceType; detail?: string };

export type Signal = {
  id: string;
  description: string;
  /** A fixed type, or 'mapped' when the matched value decides the type. */
  supports: DeviceType | 'mapped';
  weight: number;
  match: (ctx: SignalContext) => SignalMatch | undefined;
};

function fixed(type: DeviceType, pred: (ctx: SignalContext) => string | boolean | undefined) {
  return (ctx: SignalContext): SignalMatch | undefined => {
    const r = pred(ctx);
    if (!r) return undefined;
    return typeof r === 'string' ? { type, detail: r } : { type };
  };
}

const anyPort = (ctx: SignalContext, ports: number[]) => ports.filter((p) => ctx.openPorts.has(p));
const listOrUndef = (xs: number[]) => (xs.length > 0 ? `open: ${xs.join(', ')}` : undefined);

function vendorMatch(ctx: SignalContext, re: RegExp): string | undefined {
  const v = ctx.vendors.find((x) => re.test(x));
  return v ? `MAC vendor ${v}` : undefined;
}

function hostMatch(ctx: SignalContext, re: RegExp): string | undefined {
  const h = ctx.hostnames.find((x) => re.test(x));
  return h ? `hostname ${h}` : undefined;
}

const PROBE_DEVICETYPES: [RegExp, DeviceType][] = [
  [/^switch$/i, 'switch'],
  [/^(router|firewall|broadband router)$/i, 'router'],
  [/printer/i, 'printer'],
  [/webcam/i, 'camera'],
  [/phone/i, 'phone'],
  [/^(power-device|media device)$/i, 'iot'],
];

const OS_CLASS_TYPES: [RegExp, DeviceType][] = [
  [/^switch$/i, 'switch'],
  [/^(router|firewall)$/i, 'router'],
  [/printer/i, 'printer'],
  [/webcam/i, 'camera'],
  [/phone/i, 'phone'],
  [/^(media device|power-device)$/i, 'iot'],
];

function mapType(value: string | undefined, table: [RegExp, DeviceType][]): DeviceType | undefined {
  if (!value) return undefined;
  return table.find(([re]) => re.test(value))?.[1];
}

export const SIGNALS: Signal[] = [
  {
    id: 'probe-devicetype',
    description: 'a conf=10 service probe reports a device type',
    supports: 'mapped',
    weight: 0.5,
    match: (ctx) => {
      for (const p of ctx.probes) {
        const type = mapType(p.devicetype, PROBE_DEVICETYPES);
        if (type) return { type, detail: `port ${p.port} probe: devicetype "${p.devicetype}"` };
      }
      return undefined;
    },
  },
  {
    id: 'os-class',
    description: 'reliable OS fingerprint class',
    supports: 'mapped',
    weight: 0.3,
    match: (ctx) => {
      if (!ctx.os) return undefined;
      if (/esxi/i.test(ctx.os.family ?? '') || /esxi/i.test(ctx.os.name)) {
        return { type: 'server', detail: `OS ${ctx.os.name}` };
      }
      const type = mapType(ctx.os.osclassType, OS_CLASS_TYPES);
      return type ? { type, detail: `OS class "${ctx.os.osclassType}" (${ctx.os.name})` } : undefined;
    },
  },
  {
    id: 'os-windows-server',
    description: 'reliable OS is Windows Server',
    supports: 'server',
    weight: 0.4,
    match: fixed('server', (ctx) => (ctx.os && /windows server/i.test(ctx.os.name) ? `OS ${ctx.os.name}` : undefined)),
  },
  {
    id: 'os-client',
    description: 'reliable OS is Windows 10/11 or macOS',
    supports: 'workstation',
    weight: 0.4,
    match: fixed('workstation', (ctx) =>
      ctx.os && /windows (10|11)\b|\bmac ?os\b|os x/i.test(ctx.os.name) ? `OS ${ctx.os.name}` : undefined,
    ),
  },
  {
    id: 'port-printer',
    description: 'two of 9100 (JetDirect), 515 (LPD), 631 (IPP) open',
    supports: 'printer',
    weight: 0.4,
    match: fixed('printer', (ctx) => {
      const hit = anyPort(ctx, [9100, 515, 631]);
      return hit.length >= 2 ? `open: ${hit.join(', ')}` : undefined;
    }),
  },
  {
    id: 'port-camera',
    description: '554 (RTSP) or 37777 (Dahua) open',
    supports: 'camera',
    weight: 0.4,
    match: fixed('camera', (ctx) => listOrUndef(anyPort(ctx, [554, 37777]))),
  },
  {
    id: 'port-voip',
    description: '5060 (SIP) or 2000 (SCCP) open',
    supports: 'phone',
    weight: 0.3,
    match: fixed('phone', (ctx) => listOrUndef(anyPort(ctx, [5060, 2000]))),
  },
  {
    id: 'port-ios',
    description: '62078 (iOS lockdown/sync) open',
    supports: 'phone',
    weight: 0.4,
    match: fixed('phone', (ctx) => listOrUndef(anyPort(ctx, [62078]))),
  },
  {
    id: 'port-dc',
    description: '88 (Kerberos) and 389 (LDAP) open: domain controller',
    supports: 'server',
    weight: 0.5,
    match: fixed('server', (ctx) => (ctx.openPorts.has(88) && ctx.openPorts.has(389) ? 'open: 88, 389' : undefined)),
  },
  {
    id: 'port-hypervisor',
    description: '902 open with a VMware/ESXi product from a probe',
    supports: 'server',
    weight: 0.5,
    match: fixed('server', (ctx) => {
      if (!ctx.openPorts.has(902)) return undefined;
      const p = ctx.probes.find((x) => /esxi|vmware/i.test(x.product ?? ''));
      return p ? `port 902 open, port ${p.port} product "${p.product}"` : undefined;
    }),
  },
  {
    id: 'port-database',
    description: '5432, 3306 or 1433 open (database)',
    supports: 'server',
    weight: 0.3,
    match: fixed('server', (ctx) => listOrUndef(anyPort(ctx, [5432, 3306, 1433]))),
  },
  {
    id: 'port-modbus',
    description: '502 (Modbus) open: industrial controller',
    supports: 'iot',
    weight: 0.4,
    match: fixed('iot', (ctx) => listOrUndef(anyPort(ctx, [502]))),
  },
  {
    id: 'vendor-fortinet',
    description: 'MAC vendor Fortinet (firewall)',
    supports: 'router',
    weight: 0.5,
    match: fixed('router', (ctx) => vendorMatch(ctx, /fortinet/i)),
  },
  {
    id: 'vendor-aruba',
    description: 'MAC vendor Aruba',
    supports: 'switch',
    weight: 0.3,
    match: fixed('switch', (ctx) => vendorMatch(ctx, /aruba/i)),
  },
  {
    id: 'vendor-camera',
    description: 'MAC vendor Hikvision, Dahua or Axis',
    supports: 'camera',
    weight: 0.3,
    match: fixed('camera', (ctx) => vendorMatch(ctx, /hikvision|dahua|axis/i)),
  },
  {
    id: 'vendor-voip',
    description: 'MAC vendor Polycom or Yealink',
    supports: 'phone',
    weight: 0.3,
    match: fixed('phone', (ctx) => vendorMatch(ctx, /polycom|yealink/i)),
  },
  {
    id: 'vendor-nas',
    description: 'MAC vendor Synology or QNAP (NAS)',
    supports: 'server',
    weight: 0.4,
    match: fixed('server', (ctx) => vendorMatch(ctx, /synology|qnap/i)),
  },
  {
    id: 'vendor-vm',
    description: 'MAC vendor VMware (virtual machine)',
    supports: 'server',
    weight: 0.3,
    match: fixed('server', (ctx) => (ctx.isVirtual ? vendorMatch(ctx, /vmware/i) ?? 'VMware MAC prefix' : undefined)),
  },
  {
    id: 'host-router',
    description: 'hostname starts with gw, fw or router',
    supports: 'router',
    weight: 0.4,
    match: fixed('router', (ctx) => hostMatch(ctx, /^(gw|fw|router)/)),
  },
  {
    id: 'host-switch',
    description: 'hostname starts with sw-',
    supports: 'switch',
    weight: 0.4,
    match: fixed('switch', (ctx) => hostMatch(ctx, /^sw-/)),
  },
  {
    id: 'host-server',
    description: 'hostname dc/fs/web/db/ns/srv/esx/nas + digits',
    supports: 'server',
    weight: 0.4,
    // Anchored at the end of the prefix so "webcam-1" or "nashville-pc" do not match.
    match: fixed('server', (ctx) => hostMatch(ctx, /^(dc|fs|web|db|ns|srv|esxi?|nas)\d*(-|$)/)),
  },
  {
    id: 'host-printer',
    description: 'hostname starts with prn or mfp',
    supports: 'printer',
    weight: 0.4,
    match: fixed('printer', (ctx) => hostMatch(ctx, /^(prn|mfp)/)),
  },
  {
    id: 'host-camera',
    description: 'hostname starts with cam-',
    supports: 'camera',
    weight: 0.3,
    match: fixed('camera', (ctx) => hostMatch(ctx, /^cam-/)),
  },
  {
    id: 'host-workstation',
    description: 'hostname starts with lt-, pc-, ws-, dev-ws-, mbp- or desktop-',
    supports: 'workstation',
    weight: 0.4,
    match: fixed('workstation', (ctx) => hostMatch(ctx, /^(lt|pc|ws|dev-ws|mbp|desktop)-/)),
  },
  {
    id: 'host-mobile',
    description: 'hostname contains iphone, android or pixel',
    supports: 'phone',
    weight: 0.4,
    match: fixed('phone', (ctx) => hostMatch(ctx, /iphone|android|pixel/)),
  },
];

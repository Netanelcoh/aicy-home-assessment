export const DEVICE_TYPES = [
  'router',
  'switch',
  'server',
  'workstation',
  'printer',
  'camera',
  'phone',
  'iot',
  'unknown',
] as const;

export type DeviceType = (typeof DEVICE_TYPES)[number];

export type PortInfo = {
  port: number;
  proto: 'tcp' | 'udp';
  state: string;
  service?: string;
  product?: string;
  version?: string;
  devicetype?: string;
  method?: 'probed' | 'table';
  conf?: number;
};

export type OsInfo = {
  name: string;
  accuracy: number;
  osclassType?: string;
  family?: string;
};

export type Sighting = {
  scan: string;
  scanTime: number;
  ip: string;
  mac?: string;
  macVendor?: string;
  macRandomized: boolean;
  hostname?: string;
  ports: PortInfo[];
  openPorts: number[];
  os?: OsInfo;
  osReliable: boolean;
  allPortsOpen: boolean;
  allFiltered: boolean;
};

export type Scan = {
  file: string;
  scanTime: number;
  contentHash: string;
  sightings: Sighting[];
  warnings: string[];
  duplicateOf?: string;
};

export type Evidence = {
  signal: string;
  description: string;
  supports: DeviceType;
  weight: number;
};

export type ClassifiedBy = 'rules' | 'llm' | 'none';

export type Device = {
  id: string;
  type: DeviceType;
  confidence: number;
  classifiedBy: ClassifiedBy;
  evidence: Evidence[];
  sightings: Sighting[];
  macs: string[];
  hostnames: string[];
  isVirtual: boolean;
  flags: string[];
  mergeNotes: string[];
};

export type ScanStatus = 'ok' | 'skipped' | 'duplicate';

export type ScanReport = {
  file: string;
  status: ScanStatus;
  reason: string | null;
  duplicateOf: string | null;
  hosts: number;
  warnings: string[];
};

export type LlmUsage = {
  model: string;
  calls: number;
  cachedHits: number;
  retries: number;
  inputTokens: number;
  outputTokens: number;
};

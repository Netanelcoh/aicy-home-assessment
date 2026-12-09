import type { Device, Evidence } from '../types.js';
import { decide, INSUFFICIENT_EVIDENCE, type RuleResult } from './rules-classifier.js';
import { PROBE_CONF } from './signals.js';
import type { DeviceClassifier, LlmCandidate } from './llm/llm-classifier.js';
import type { LlmVerdict } from './llm/llm-response.js';

const ev = (signal: string, description: string, weight = 0): Evidence => ({
  signal,
  description,
  supports: 'unknown',
  weight,
});

/** Pure: the facts the model gets for one device (trusted data only). */
export function toLlmCandidate(device: Device, rules: RuleResult): LlmCandidate {
  const s = device.sightings[device.sightings.length - 1]!;
  const open = s.allPortsOpen ? [] : s.ports.filter((p) => p.state === 'open');
  const candidate: LlmCandidate = {
    id: device.id,
    mac_vendors: [...new Set(device.sightings.map((x) => x.macVendor).filter((v): v is string => !!v))],
    is_virtual: device.isVirtual,
    hostnames: device.hostnames,
    open_ports: open.map((p) => {
      // Product/devicetype only from real probes; table guesses (conf<10) are noise.
      const probed = p.method !== 'table' && (p.conf ?? 0) >= PROBE_CONF;
      const out: LlmCandidate['open_ports'][number] = { port: p.port };
      if (probed && p.product) out.product = p.version ? `${p.product} ${p.version}` : p.product;
      if (probed && p.devicetype) out.devicetype = p.devicetype;
      if (p.conf !== undefined) out.conf = p.conf;
      return out;
    }),
    os:
      s.osReliable && s.os
        ? { name: s.os.name, accuracy: s.os.accuracy, class: s.os.osclassType, family: s.os.family }
        : null,
    rule_evidence: rules.evidence.filter((e) => e.weight > 0).map((e) => `${e.description} -> ${e.supports}`),
  };
  if (s.allPortsOpen) candidate.ports_note = 'host answers on every port (firewall/IPS); port list is meaningless';
  return candidate;
}

function applyRules(device: Device, rules: RuleResult): void {
  device.type = rules.type;
  device.confidence = rules.confidence;
  device.classifiedBy = 'rules';
  device.evidence = rules.evidence;
}

function setUnknown(device: Device, rules: RuleResult, reason: Evidence): void {
  device.type = 'unknown';
  device.confidence = 0;
  device.classifiedBy = 'none';
  device.evidence = [...rules.evidence.filter((e) => e.signal !== 'no-signal'), reason];
}

function applyLlm(device: Device, rules: RuleResult, v: LlmVerdict): void {
  device.type = v.type;
  device.confidence = v.confidence;
  device.classifiedBy = 'llm';
  device.evidence = [
    ...rules.evidence.filter((e) => e.signal !== 'no-signal'),
    ...v.evidence.map((d) => ({ signal: 'llm', description: d, supports: v.type, weight: v.confidence })),
  ];
}

/** Rules first; the LLM only for low-confidence devices that have something to reason about. */
export async function classifyDevices(devices: Device[], llm: DeviceClassifier): Promise<void> {
  const pending: { device: Device; rules: RuleResult }[] = [];

  for (const device of devices) {
    const d = decide(device);
    if (d.kind === 'final') applyRules(device, d.result);
    else if (d.kind === 'insufficient') setUnknown(device, d.result, ev('insufficient-evidence', INSUFFICIENT_EVIDENCE));
    else pending.push({ device, rules: d.result });
  }
  if (pending.length === 0) return;

  const outcome = await llm.classify(pending.map((p) => toLlmCandidate(p.device, p.rules)));
  for (const { device, rules } of pending) {
    if (outcome.status === 'unavailable') {
      setUnknown(device, rules, ev('llm-unavailable', `LLM unavailable (${outcome.reason}); rule confidence ${rules.confidence} below threshold`));
      continue;
    }
    const verdict = outcome.verdicts.get(device.id);
    if (!verdict) {
      const why = outcome.rejected.find((r) => r.id === device.id)?.reason ?? 'no answer for this device';
      setUnknown(device, rules, ev('llm-rejected', `LLM answer discarded: ${why}`));
    } else if (verdict.type === 'unknown') {
      setUnknown(device, rules, ev('llm-unknown', `LLM: not enough evidence (${verdict.evidence.join('; ')})`));
      device.classifiedBy = 'llm';
    } else {
      applyLlm(device, rules, verdict);
    }
  }
}

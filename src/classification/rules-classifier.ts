import type { Device, DeviceType, Evidence, Sighting } from '../types.js';
import {
  CONFLICT_MARGIN,
  CONFLICT_PENALTY,
  MAX_CONFIDENCE,
  PROBE_CONF,
  RULE_CONFIDENCE_MIN,
  SIGNALS,
  type SignalContext,
} from './signals.js';

export type RuleResult = {
  type: DeviceType;
  confidence: number;
  evidence: Evidence[];
  /** Score per type, for debugging and the LLM prompt. */
  scores: Partial<Record<DeviceType, number>>;
};

const round2 = (n: number) => Math.round(n * 100) / 100;

/**
 * Build the context and drop untrustworthy data before any signal sees it:
 * - host answering on every port (firewall/IPS) -> ignore all ports and probes;
 * - OS guess without an open port -> ignore the OS;
 * - service names never reach the signals; only port numbers and conf=10 probe fields do.
 */
export function buildContext(device: Device, sighting: Sighting = latest(device)): SignalContext {
  const portsTrusted = !sighting.allPortsOpen;
  const open = sighting.ports.filter((p) => p.state === 'open');
  const ctx: SignalContext = {
    sighting,
    openPorts: new Set(portsTrusted ? sighting.openPorts : []),
    probes: portsTrusted ? open.filter((p) => p.method !== 'table' && (p.conf ?? 0) >= PROBE_CONF) : [],
    hostnames: device.hostnames,
    vendors: [...new Set(device.sightings.map((s) => s.macVendor).filter((v): v is string => !!v))],
    isVirtual: device.isVirtual,
  };
  if (sighting.osReliable && sighting.os) ctx.os = sighting.os;
  return ctx;
}

function latest(device: Device): Sighting {
  const s = device.sightings[device.sightings.length - 1];
  if (!s) throw new Error(`device ${device.id} has no sightings`);
  return s;
}

/** Pure: score every signal on one sighting (default: the latest) of the device. */
export function classifyByRules(device: Device, sighting?: Sighting): RuleResult {
  const ctx = buildContext(device, sighting);
  const evidence: Evidence[] = [];
  const scores: Partial<Record<DeviceType, number>> = {};

  for (const signal of SIGNALS) {
    const m = signal.match(ctx);
    if (!m) continue;
    evidence.push({
      signal: signal.id,
      description: m.detail ? `${signal.description}: ${m.detail}` : signal.description,
      supports: m.type,
      weight: signal.weight,
    });
    scores[m.type] = round2((scores[m.type] ?? 0) + signal.weight);
  }

  const ranked = (Object.entries(scores) as [DeviceType, number][]).sort((a, b) => b[1] - a[1]);
  const top = ranked[0];
  if (!top) {
    return {
      type: 'unknown',
      confidence: 0,
      evidence: [{ signal: 'no-signal', description: 'no classification signal matched', supports: 'unknown', weight: 0 }],
      scores,
    };
  }

  let confidence = Math.min(MAX_CONFIDENCE, top[1]);
  const second = ranked[1];
  if (second && top[1] - second[1] <= CONFLICT_MARGIN + 1e-9) {
    confidence = Math.max(0, confidence - CONFLICT_PENALTY);
    evidence.push({
      signal: 'conflict',
      description: `conflicting signals: ${top[0]} (${top[1]}) vs ${second[0]} (${second[1]})`,
      supports: top[0],
      weight: -CONFLICT_PENALTY,
    });
  }
  return { type: top[0], confidence: round2(confidence), evidence, scores };
}

export type RuleDecision =
  | { kind: 'final'; result: RuleResult }
  | { kind: 'llm-candidate'; result: RuleResult }
  | { kind: 'insufficient'; result: RuleResult };

export const INSUFFICIENT_EVIDENCE = 'insufficient evidence: no open ports, no hostname';

/** Pure: is the rule result good enough, worth an LLM call, or hopeless? */
export function decide(device: Device, result: RuleResult = classifyByRules(device)): RuleDecision {
  if (result.confidence >= RULE_CONFIDENCE_MIN) return { kind: 'final', result };
  const s = latest(device);
  const hasPorts = !s.allPortsOpen && s.openPorts.length > 0;
  const hasHostname = device.hostnames.length > 0;
  // Nothing for a model to reason about: an LLM call would only produce a guess.
  if (!hasPorts && !hasHostname) return { kind: 'insufficient', result };
  return { kind: 'llm-candidate', result };
}

/** Rules only, threshold applied: used for the first-vs-last type comparison (no LLM). */
export function rulesOnlyType(device: Device, sighting: Sighting): DeviceType {
  const r = classifyByRules(device, sighting);
  return r.confidence >= RULE_CONFIDENCE_MIN ? r.type : 'unknown';
}

import type { LlmUsage } from '../../types.js';
import type { Logger } from '../../logger.js';
import { DEVICE_TYPES } from '../../types.js';
import { cacheKey, type LlmCache } from './llm-cache.js';
import { validateLlmResponse, type LlmVerdict } from './llm-response.js';

export type LlmRequest = { model: string; system: string; user: string; maxTokens: number };
export type LlmCompletion = { text: string; inputTokens: number; outputTokens: number };

/** The only thing the classifier needs from a model provider. Tests pass a fake. */
export type LlmClient = { complete(request: LlmRequest): Promise<LlmCompletion> };

/** What the model sees per device: summarised facts, never raw XML. */
export type LlmCandidate = {
  id: string;
  mac_vendors: string[];
  is_virtual: boolean;
  hostnames: string[];
  open_ports: { port: number; product?: string; devicetype?: string; conf?: number }[];
  ports_note?: string;
  os: { name: string; accuracy: number; class?: string; family?: string } | null;
  rule_evidence: string[];
};

export type LlmOutcome =
  | { status: 'ok'; verdicts: Map<string, LlmVerdict>; rejected: { id?: string; reason: string }[] }
  | { status: 'unavailable'; reason: string };

/** What classify.ts and the pipeline depend on: a real classifier or a disabled one. */
export type DeviceClassifier = {
  readonly usage: LlmUsage;
  classify(candidates: LlmCandidate[]): Promise<LlmOutcome>;
};

export type LlmClassifierConfig = { model: string };

const TOKENS_PER_DEVICE = 160;
const MAX_TOKENS_CAP = 8000;

export const SYSTEM_PROMPT = `You classify network devices found by nmap scans.
Allowed types: ${DEVICE_TYPES.join(', ')}.
Mapping: firewalls -> router; NAS, hypervisors and virtual machines -> server; VoIP desk phones and mobile phones -> phone; UPS, building/industrial controllers, access controllers, smart TVs and media streamers -> iot.
Rules:
- "unknown" is the correct answer when the evidence is thin. A confident wrong answer is worse than "unknown".
- Only use the facts given. Every evidence item must cite an input field (e.g. "open_ports: 8009 product Google Chromecast").
- Do not rely on MAC vendors that make many kinds of devices (Cisco, HP, Dell) on their own.
- confidence is a number from 0 to 1.
Answer with JSON only, no prose: [{"id": "...", "type": "...", "confidence": 0.0, "evidence": ["..."]}], one item per input device.`;

function emptyUsage(model: string): LlmUsage {
  return { model, calls: 0, cachedHits: 0, inputTokens: 0, outputTokens: 0 };
}

/** Used when the LLM is off (--no-llm, LLM_ENABLED=false, no API key): every candidate becomes unknown. */
export class DisabledLlmClassifier implements DeviceClassifier {
  readonly usage: LlmUsage;

  constructor(
    model: string,
    private readonly reason: string,
  ) {
    this.usage = emptyUsage(model);
  }

  async classify(candidates: LlmCandidate[]): Promise<LlmOutcome> {
    if (candidates.length === 0) return { status: 'ok', verdicts: new Map(), rejected: [] };
    return { status: 'unavailable', reason: this.reason };
  }
}

/** One batched request for all candidates, cached on disk by request hash. */
export class LlmClassifier implements DeviceClassifier {
  readonly usage: LlmUsage;

  constructor(
    private readonly client: LlmClient,
    private readonly cache: LlmCache,
    private readonly config: LlmClassifierConfig,
    private readonly logger: Logger,
  ) {
    this.usage = emptyUsage(config.model);
  }

  async classify(candidates: LlmCandidate[]): Promise<LlmOutcome> {
    if (candidates.length === 0) return { status: 'ok', verdicts: new Map(), rejected: [] };

    const sorted = [...candidates].sort((a, b) => a.id.localeCompare(b.id));
    const request: LlmRequest = {
      model: this.config.model,
      system: SYSTEM_PROMPT,
      user: JSON.stringify({ devices: sorted }),
      maxTokens: Math.min(MAX_TOKENS_CAP, 200 + TOKENS_PER_DEVICE * sorted.length),
    };
    const ids = sorted.map((c) => c.id);
    const key = cacheKey(request);

    const cached = await this.safeCacheGet(key);
    if (cached !== undefined) {
      this.usage.cachedHits++;
      return this.toOutcome(cached, ids);
    }

    let completion: LlmCompletion;
    try {
      this.usage.calls++;
      completion = await this.client.complete(request);
    } catch (e) {
      this.logger.warn(`LLM call failed: ${(e as Error).message}`);
      return { status: 'unavailable', reason: `LLM call failed: ${(e as Error).message}` };
    }
    this.usage.inputTokens += completion.inputTokens;
    this.usage.outputTokens += completion.outputTokens;

    const outcome = this.toOutcome(completion.text, ids);
    // Only cache answers we could read, so a garbled response is retried next run.
    if (outcome.status === 'ok') await this.safeCacheSet(key, completion.text);
    return outcome;
  }

  private toOutcome(text: string, ids: string[]): LlmOutcome {
    const v = validateLlmResponse(text, ids);
    for (const r of v.rejected) this.logger.warn(`LLM answer rejected${r.id ? ` for ${r.id}` : ''}: ${r.reason}`);
    if (!v.wellFormed) return { status: 'unavailable', reason: `LLM answer unusable: ${v.rejected[0]?.reason ?? ''}` };
    return { status: 'ok', verdicts: v.verdicts, rejected: v.rejected };
  }

  private async safeCacheGet(key: string): Promise<string | undefined> {
    try {
      return await this.cache.get(key);
    } catch (e) {
      this.logger.warn(`LLM cache read failed: ${(e as Error).message}`);
      return undefined;
    }
  }

  private async safeCacheSet(key: string, value: string): Promise<void> {
    try {
      await this.cache.set(key, value);
    } catch (e) {
      this.logger.warn(`LLM cache write failed: ${(e as Error).message}`);
    }
  }
}

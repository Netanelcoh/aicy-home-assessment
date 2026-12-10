import type { LlmUsage } from '../../types.js';
import type { Logger } from '../../logger.js';
import { DEVICE_TYPES } from '../../types.js';
import { cacheKey, type LlmCache } from './llm-cache.js';
import { validateLlmResponse, type LlmVerdict } from './llm-response.js';
import { chunk, mapWithConcurrency } from './concurrency.js';
import { withRetry } from './retry.js';

export type LlmRequest = { model: string; system: string; user: string; maxTokens: number };
export type LlmCompletion = {
  text: string;
  inputTokens: number;
  outputTokens: number;
  /** 'max_tokens' means the answer was cut off. */
  stopReason?: string;
};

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

export type LlmClassifierConfig = {
  model: string;
  /** Most requests in flight at once. */
  concurrency?: number;
  /** Most devices per request. */
  batchSize?: number;
  /** Extra attempts per request on rate limits, server errors and dropped connections. */
  maxRetries?: number;
  /** First backoff step; tests pass 0. */
  retryBaseDelayMs?: number;
};

export const LLM_DEFAULTS = { concurrency: 4, batchSize: 15, maxRetries: 4, retryBaseDelayMs: 1000 } as const;
const RETRY_MAX_DELAY_MS = 30_000;
/** Bump when the cached value format changes. */
const CACHE_VERSION = 1;

// A verdict with a few evidence strings is ~150-250 tokens; leave plenty of room so the
// JSON array is never cut off. 15 devices x 400 + 512 fits under the cap.
const TOKENS_BASE = 512;
const TOKENS_PER_DEVICE = 400;
const MAX_TOKENS_CAP = 8000;
const RAW_SNIPPET_CHARS = 500;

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
  return { model, calls: 0, cachedHits: 0, retries: 0, inputTokens: 0, outputTokens: 0 };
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

type Rejection = { id?: string; reason: string };
type BatchResult =
  | { ok: true; verdicts: Map<string, LlmVerdict>; rejected: Rejection[] }
  | { ok: false; ids: string[]; reason: string };

/**
 * Candidates without a cached answer are split into batches, sent concurrently (bounded),
 * each retried on transient errors. Answers are cached per device, so a re-run on the same
 * input makes zero calls and a changed device only costs its own share of a request.
 */
export class LlmClassifier implements DeviceClassifier {
  readonly usage: LlmUsage;
  private readonly settings: Required<LlmClassifierConfig>;

  constructor(
    private readonly client: LlmClient,
    private readonly cache: LlmCache,
    config: LlmClassifierConfig,
    private readonly logger: Logger,
  ) {
    this.settings = { ...LLM_DEFAULTS, ...config };
    this.usage = emptyUsage(config.model);
  }

  async classify(candidates: LlmCandidate[]): Promise<LlmOutcome> {
    if (candidates.length === 0) return { status: 'ok', verdicts: new Map(), rejected: [] };

    // Sorted so the same set of misses always forms the same batches and request text.
    const sorted = [...candidates].sort((a, b) => a.id.localeCompare(b.id));
    const verdicts = new Map<string, LlmVerdict>();
    const rejected: Rejection[] = [];
    const keys = new Map<string, string>();
    const misses: LlmCandidate[] = [];

    for (const c of sorted) {
      const key = this.keyFor(c);
      keys.set(c.id, key);
      const hit = await this.cachedVerdict(key, c.id);
      if (hit) {
        verdicts.set(c.id, hit);
        this.usage.cachedHits++;
      } else {
        misses.push(c);
      }
    }

    const results = await mapWithConcurrency(chunk(misses, this.settings.batchSize), this.settings.concurrency, (batch) =>
      this.runBatch(batch, keys),
    );
    await this.safeFlush();

    const failures: string[] = [];
    for (const r of results) {
      if (r.ok) {
        for (const [id, v] of r.verdicts) verdicts.set(id, v);
        rejected.push(...r.rejected);
      } else {
        failures.push(r.reason);
        for (const id of r.ids) rejected.push({ id, reason: r.reason });
      }
    }
    // Nothing answered at all: same as before batching, the whole LLM step is unavailable.
    if (failures.length === results.length && failures.length > 0 && verdicts.size === 0) {
      return { status: 'unavailable', reason: failures[0]! };
    }
    return { status: 'ok', verdicts, rejected };
  }

  private keyFor(candidate: LlmCandidate): string {
    return cacheKey({ v: CACHE_VERSION, model: this.settings.model, system: SYSTEM_PROMPT, candidate });
  }

  private async runBatch(batch: LlmCandidate[], keys: Map<string, string>): Promise<BatchResult> {
    const ids = batch.map((c) => c.id);
    const request: LlmRequest = {
      model: this.settings.model,
      system: SYSTEM_PROMPT,
      user: JSON.stringify({ devices: batch }),
      maxTokens: Math.min(MAX_TOKENS_CAP, TOKENS_BASE + TOKENS_PER_DEVICE * batch.length),
    };

    let completion: LlmCompletion;
    try {
      completion = await withRetry(() => this.client.complete(request), {
        retries: this.settings.maxRetries,
        baseDelayMs: this.settings.retryBaseDelayMs,
        maxDelayMs: RETRY_MAX_DELAY_MS,
        onRetry: (e, attempt, delayMs) => {
          this.usage.retries++;
          this.logger.warn(
            `LLM call failed (${(e as Error).message}), retry ${attempt}/${this.settings.maxRetries} in ${Math.round(delayMs)}ms`,
          );
        },
      });
    } catch (e) {
      const reason = `LLM call failed: ${(e as Error).message}`;
      this.logger.warn(`${reason} (${ids.length} device(s) left unknown)`);
      return { ok: false, ids, reason };
    }
    this.usage.calls++;
    this.usage.inputTokens += completion.inputTokens;
    this.usage.outputTokens += completion.outputTokens;

    const truncated = completion.stopReason === 'max_tokens';
    if (truncated) {
      this.logger.warn(
        `LLM answer truncated at ${completion.outputTokens} output tokens (max_tokens ${request.maxTokens}, ${ids.length} device(s)); keeping only complete items`,
      );
    }

    const v = validateLlmResponse(completion.text, ids);
    for (const r of v.rejected) this.logger.warn(`LLM answer rejected${r.id ? ` for ${r.id}` : ''}: ${r.reason}`);
    if (!v.wellFormed) {
      this.logger.info(`LLM raw answer (first ${RAW_SNIPPET_CHARS} chars): ${completion.text.slice(0, RAW_SNIPPET_CHARS)}`);
      const reason = truncated
        ? 'LLM answer unusable: truncated (max_tokens) before any complete item'
        : `LLM answer unusable: ${v.rejected[0]?.reason ?? ''}`;
      return { ok: false, ids, reason };
    }
    if (truncated) {
      for (const id of ids) {
        if (!v.verdicts.has(id) && !v.rejected.some((r) => r.id === id)) {
          v.rejected.push({ id, reason: 'LLM answer truncated (max_tokens) before this device' });
        }
      }
    }
    // Only validated verdicts are cached, so a rejected or missing device is asked again next run.
    await Promise.all([...v.verdicts].map(([id, verdict]) => this.safeCacheSet(keys.get(id)!, JSON.stringify(verdict))));
    return { ok: true, verdicts: v.verdicts, rejected: v.rejected };
  }

  /** A cached verdict goes through validation again: the cache never bypasses the policy. */
  private async cachedVerdict(key: string, id: string): Promise<LlmVerdict | undefined> {
    const raw = await this.safeCacheGet(key);
    if (raw === undefined) return undefined;
    return validateLlmResponse(`[${raw}]`, [id]).verdicts.get(id);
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

  private async safeFlush(): Promise<void> {
    try {
      await this.cache.flush();
    } catch (e) {
      this.logger.warn(`LLM cache write failed: ${(e as Error).message}`);
    }
  }
}

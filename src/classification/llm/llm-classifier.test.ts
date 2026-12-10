import { describe, expect, it } from 'vitest';
import { validateLlmResponse, LLM_CONFIDENCE_CAP } from './llm-response.js';
import {
  DisabledLlmClassifier,
  LlmClassifier,
  type LlmCandidate,
  type LlmClient,
  type LlmRequest,
} from './llm-classifier.js';
import { MemoryLlmCache } from './llm-cache.js';
import { classifyDevices } from '../classify.js';
import { mergeSightings } from '../../merge/merge.js';
import { silentLogger } from '../../logger.js';
import { sighting } from '../../../test/fixtures.js';

describe('validateLlmResponse', () => {
  const ids = ['a', 'b'];

  it('accepts a valid answer, in a code fence, and caps the confidence', () => {
    const r = validateLlmResponse('```json\n[{"id":"a","type":"iot","confidence":0.9,"evidence":["open_ports: 8008"]}]\n```', ids);
    expect(r.wellFormed).toBe(true);
    expect(r.verdicts.get('a')).toEqual({ id: 'a', type: 'iot', confidence: LLM_CONFIDENCE_CAP, evidence: ['open_ports: 8008'] });
  });

  it('rejects invalid JSON', () => {
    const r = validateLlmResponse('Sure! Here is the classification: a is a printer', ids);
    expect(r.wellFormed).toBe(false);
    expect(r.verdicts.size).toBe(0);
  });

  it('rejects unknown ids, invalid types and empty evidence, keeping the good items', () => {
    const r = validateLlmResponse(
      JSON.stringify([
        { id: 'zzz', type: 'printer', confidence: 0.7, evidence: ['x'] },
        { id: 'a', type: 'toaster', confidence: 0.7, evidence: ['x'] },
        { id: 'b', type: 'printer', confidence: 0.7, evidence: ['  '] },
      ]),
      ids,
    );
    expect(r.verdicts.size).toBe(0);
    expect(r.rejected.map((x) => x.reason)).toEqual([
      'unknown device id',
      'type "toaster" is not one of the allowed types',
      'no evidence given',
    ]);
  });

  it('salvages the complete items of a truncated answer', () => {
    const r = validateLlmResponse(
      '```json\n[{"id":"a","type":"iot","confidence":0.7,"evidence":["open_ports: 8008 [x] {y}"]},{"id":"b","type":"printer","confidence":0.7,"evidence":["open_po',
      ids,
    );
    expect(r.wellFormed).toBe(true);
    expect([...r.verdicts.keys()]).toEqual(['a']);
    expect(r.rejected.map((x) => x.reason)).toEqual(['response was cut off; incomplete items dropped']);
  });

  it('rejects a truncated answer with no complete item', () => {
    const r = validateLlmResponse('[{"id":"a","type":"iot","confidence":0.7,"evid', ids);
    expect(r.wellFormed).toBe(false);
  });

  it('turns low confidence into unknown', () => {
    const r = validateLlmResponse('[{"id":"a","type":"camera","confidence":0.4,"evidence":["x"]}]', ids);
    expect(r.verdicts.get('a')?.type).toBe('unknown');
  });
});

class FakeClient implements LlmClient {
  calls: LlmRequest[] = [];
  constructor(private readonly answer: (req: LlmRequest) => string) {}
  async complete(req: LlmRequest) {
    this.calls.push(req);
    return { text: this.answer(req), inputTokens: 100, outputTokens: 20 };
  }
}

const candidate = (id: string): LlmCandidate => ({
  id,
  mac_vendors: [],
  is_virtual: false,
  hostnames: [],
  open_ports: [{ port: 8008 }, { port: 8009, conf: 3 }],
  os: null,
  rule_evidence: [],
});

describe('LlmClassifier', () => {
  it('makes one batched call and uses the cache on the second run', async () => {
    const client = new FakeClient(() => '[{"id":"x","type":"iot","confidence":0.7,"evidence":["open_ports: 8008, 8009"]},{"id":"y","type":"unknown","confidence":0.2,"evidence":["thin"]}]');
    const cache = new MemoryLlmCache();
    const cfg = { model: 'test-model' };

    const first = new LlmClassifier(client, cache, cfg, silentLogger);
    const r1 = await first.classify([candidate('x'), candidate('y')]);
    expect(r1.status).toBe('ok');
    expect(first.usage).toMatchObject({ calls: 1, cachedHits: 0, inputTokens: 100, outputTokens: 20 });

    const second = new LlmClassifier(client, cache, cfg, silentLogger);
    const r2 = await second.classify([candidate('y'), candidate('x')]); // order does not matter
    expect(r2.status).toBe('ok');
    expect(second.usage).toMatchObject({ calls: 0, cachedHits: 2 });
    expect(client.calls).toHaveLength(1);
  });

  it('DisabledLlmClassifier reports unavailable with its reason and zero usage', async () => {
    const c = new DisabledLlmClassifier('m', '--no-llm');
    expect(await c.classify([candidate('x')])).toEqual({ status: 'unavailable', reason: '--no-llm' });
    expect(c.usage).toEqual({ model: 'm', calls: 0, cachedHits: 0, retries: 0, inputTokens: 0, outputTokens: 0 });
  });

  it('keeps complete items of a max_tokens-truncated answer and names truncation for the rest', async () => {
    const client: LlmClient = {
      complete: async () => ({
        text: '[{"id":"x","type":"iot","confidence":0.7,"evidence":["open_ports: 8008"]},{"id":"y","type":"iot","conf',
        inputTokens: 100,
        outputTokens: 912,
        stopReason: 'max_tokens',
      }),
    };
    const c = new LlmClassifier(client, new MemoryLlmCache(), { model: 'm' }, silentLogger);
    const r = await c.classify([candidate('x'), candidate('y')]);
    expect(r.status).toBe('ok');
    if (r.status !== 'ok') return;
    expect([...r.verdicts.keys()]).toEqual(['x']);
    expect(r.rejected).toContainEqual({ id: 'y', reason: 'LLM answer truncated (max_tokens) before this device' });
  });

  it('reports truncation as the reason when nothing complete came back', async () => {
    const client: LlmClient = {
      complete: async () => ({ text: '[{"id":"x","ty', inputTokens: 100, outputTokens: 912, stopReason: 'max_tokens' }),
    };
    const c = new LlmClassifier(client, new MemoryLlmCache(), { model: 'm' }, silentLogger);
    expect(await c.classify([candidate('x')])).toEqual({
      status: 'unavailable',
      reason: 'LLM answer unusable: truncated (max_tokens) before any complete item',
    });
  });

  it('survives an API error and does not cache it', async () => {
    const client: LlmClient = { complete: async () => { throw new Error('529 overloaded'); } };
    const cache = new MemoryLlmCache();
    const c = new LlmClassifier(client, cache, { model: 'm' }, silentLogger);
    const r = await c.classify([candidate('x')]);
    expect(r.status).toBe('unavailable');
    expect(cache.entries.size).toBe(0);
  });
});

/** Answers every device in the request as iot, so any batch split works. */
const answerAll = (req: LlmRequest) =>
  JSON.stringify(
    (JSON.parse(req.user) as { devices: LlmCandidate[] }).devices.map((d) => ({
      id: d.id,
      type: 'iot',
      confidence: 0.7,
      evidence: ['open_ports: 8008'],
    })),
  );
const sentIds = (req: LlmRequest) => (JSON.parse(req.user) as { devices: LlmCandidate[] }).devices.map((d) => d.id);
const fast = { model: 'm', retryBaseDelayMs: 0 };

describe('LlmClassifier batching, concurrency and retry', () => {
  it('splits misses into sorted batches and keeps at most `concurrency` calls in flight', async () => {
    let inFlight = 0;
    let maxInFlight = 0;
    const calls: LlmRequest[] = [];
    const client: LlmClient = {
      async complete(req) {
        calls.push(req);
        maxInFlight = Math.max(maxInFlight, ++inFlight);
        await new Promise((r) => setTimeout(r, 5));
        inFlight--;
        return { text: answerAll(req), inputTokens: 10, outputTokens: 5 };
      },
    };
    const c = new LlmClassifier(client, new MemoryLlmCache(), { ...fast, batchSize: 2, concurrency: 2 }, silentLogger);
    const r = await c.classify(['e', 'c', 'a', 'd', 'b'].map(candidate));

    expect(r.status).toBe('ok');
    expect(calls.map(sentIds).sort()).toEqual([['a', 'b'], ['c', 'd'], ['e']]);
    expect(maxInFlight).toBe(2);
    expect(c.usage).toMatchObject({ calls: 3, inputTokens: 30, outputTokens: 15 });
    if (r.status === 'ok') expect([...r.verdicts.keys()].sort()).toEqual(['a', 'b', 'c', 'd', 'e']);
  });

  it('caches per device: a re-run with one new device sends only that device', async () => {
    const client = new FakeClient(answerAll);
    const cache = new MemoryLlmCache();
    await new LlmClassifier(client, cache, fast, silentLogger).classify([candidate('a'), candidate('b')]);

    const second = new LlmClassifier(client, cache, fast, silentLogger);
    const r = await second.classify([candidate('a'), candidate('b'), candidate('c')]);
    expect(r.status).toBe('ok');
    expect(client.calls).toHaveLength(2);
    expect(sentIds(client.calls[1]!)).toEqual(['c']);
    expect(second.usage).toMatchObject({ calls: 1, cachedHits: 2 });
  });

  it('retries rate limits and server errors, then succeeds', async () => {
    let n = 0;
    const client: LlmClient = {
      async complete(req) {
        n++;
        if (n === 1) throw Object.assign(new Error('rate limited'), { status: 429 });
        if (n === 2) throw Object.assign(new Error('overloaded'), { status: 529 });
        return { text: answerAll(req), inputTokens: 1, outputTokens: 1 };
      },
    };
    const c = new LlmClassifier(client, new MemoryLlmCache(), fast, silentLogger);
    const r = await c.classify([candidate('a')]);
    expect(r.status).toBe('ok');
    expect(c.usage).toMatchObject({ calls: 1, retries: 2 });
  });

  it('does not retry a client error (400)', async () => {
    let n = 0;
    const client: LlmClient = {
      complete: async () => {
        n++;
        throw Object.assign(new Error('bad request'), { status: 400 });
      },
    };
    const c = new LlmClassifier(client, new MemoryLlmCache(), fast, silentLogger);
    expect((await c.classify([candidate('a')])).status).toBe('unavailable');
    expect(n).toBe(1);
  });

  it('a batch that exhausts its retries only affects its own devices', async () => {
    const client: LlmClient = {
      async complete(req) {
        if (sentIds(req).includes('a')) throw Object.assign(new Error('server error'), { status: 500 });
        return { text: answerAll(req), inputTokens: 1, outputTokens: 1 };
      },
    };
    const cache = new MemoryLlmCache();
    const c = new LlmClassifier(client, cache, { ...fast, batchSize: 1, maxRetries: 2 }, silentLogger);
    const r = await c.classify([candidate('a'), candidate('b')]);
    expect(r.status).toBe('ok');
    if (r.status !== 'ok') return;
    expect(r.verdicts.has('b')).toBe(true);
    expect(r.verdicts.has('a')).toBe(false);
    expect(r.rejected).toEqual([{ id: 'a', reason: 'LLM call failed: server error' }]);
    expect(c.usage.retries).toBe(2);
    expect(cache.entries.size).toBe(1);
  });
});

describe('classifyDevices', () => {
  it('sends only low-confidence devices with something to reason about, in one call', async () => {
    const devices = mergeSightings([
      sighting({ ip: '10.0.0.1', mac: '00:00:00:00:00:01', hostname: 'prn-1', openPorts: [9100, 631] }), // rules
      sighting({ ip: '10.0.0.2', mac: '00:00:00:00:00:02', openPorts: [8008, 8009] }), // LLM
      sighting({ ip: '10.0.0.3', mac: '00:00:00:00:00:03' }), // insufficient
      sighting({ ip: '10.0.0.4', mac: '00:00:00:00:00:04', openPorts: [22] }), // LLM, bad answer
    ]);
    const client = new FakeClient(
      () =>
        '[{"id":"mac-000000000002","type":"iot","confidence":0.8,"evidence":["open_ports: 8008, 8009 (Chromecast)"]},' +
        '{"id":"mac-000000000004","type":"spaceship","confidence":0.9,"evidence":["x"]}]',
    );
    const llm = new LlmClassifier(client, new MemoryLlmCache(), { model: 'm' }, silentLogger);
    await classifyDevices(devices, llm);

    const sent = JSON.parse(client.calls[0]!.user) as { devices: LlmCandidate[] };
    expect(sent.devices.map((d) => d.id)).toEqual(['mac-000000000002', 'mac-000000000004']);
    expect(client.calls).toHaveLength(1);

    const [prn, cast, filtered, ssh] = devices;
    expect(prn).toMatchObject({ type: 'printer', classifiedBy: 'rules' });
    expect(cast).toMatchObject({ type: 'iot', classifiedBy: 'llm', confidence: 0.75 });
    expect(filtered).toMatchObject({ type: 'unknown', classifiedBy: 'none', confidence: 0 });
    expect(filtered!.evidence.at(-1)!.description).toMatch(/insufficient evidence/);
    expect(ssh).toMatchObject({ type: 'unknown' });
    expect(ssh!.evidence.at(-1)!.description).toMatch(/discarded/);
  });
});

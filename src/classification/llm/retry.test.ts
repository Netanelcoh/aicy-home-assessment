import { describe, expect, it } from 'vitest';
import { isRetryable, withRetry } from './retry.js';

const err = (props: object) => Object.assign(new Error('x'), props);

describe('isRetryable', () => {
  it('retries 408/409/429/5xx and connection errors, not other 4xx', () => {
    for (const status of [408, 409, 429, 500, 503, 529]) expect(isRetryable(err({ status }))).toBe(true);
    for (const status of [400, 401, 403, 404, 422]) expect(isRetryable(err({ status }))).toBe(false);
    expect(isRetryable(err({ name: 'APIConnectionError' }))).toBe(true);
    expect(isRetryable(err({ name: 'APIConnectionTimeoutError' }))).toBe(true);
    expect(isRetryable(new Error('boom'))).toBe(false);
  });
});

describe('withRetry', () => {
  it('backs off exponentially and honours retry-after', async () => {
    const delays: number[] = [];
    let n = 0;
    const result = await withRetry(
      async () => {
        n++;
        if (n === 1) throw err({ status: 503 });
        if (n === 2) throw err({ status: 503 });
        if (n === 3) throw err({ status: 429, headers: new Headers({ 'retry-after': '2' }) });
        return 'ok';
      },
      { retries: 5, baseDelayMs: 100, maxDelayMs: 10_000, random: () => 1, sleep: async (ms) => void delays.push(ms) },
    );
    expect(result).toBe('ok');
    expect(delays).toEqual([100, 200, 2000]);
  });

  it('gives up after `retries` extra attempts', async () => {
    let n = 0;
    const run = withRetry(
      async () => {
        n++;
        throw err({ status: 500 });
      },
      { retries: 2, baseDelayMs: 0, maxDelayMs: 0, sleep: async () => {} },
    );
    await expect(run).rejects.toThrow('x');
    expect(n).toBe(3);
  });
});

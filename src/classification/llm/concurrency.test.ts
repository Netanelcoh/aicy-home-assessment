import { describe, expect, it } from 'vitest';
import { chunk, mapWithConcurrency } from './concurrency.js';

describe('chunk', () => {
  it('splits into groups of at most size', () => {
    expect(chunk([1, 2, 3, 4, 5], 2)).toEqual([[1, 2], [3, 4], [5]]);
    expect(chunk([], 3)).toEqual([]);
  });
});

describe('mapWithConcurrency', () => {
  it('keeps input order and respects the limit', async () => {
    let inFlight = 0;
    let max = 0;
    const delays = [30, 5, 20, 1, 10];
    const out = await mapWithConcurrency(delays, 2, async (ms, i) => {
      max = Math.max(max, ++inFlight);
      await new Promise((r) => setTimeout(r, ms));
      inFlight--;
      return i;
    });
    expect(out).toEqual([0, 1, 2, 3, 4]);
    expect(max).toBe(2);
  });
});

import { describe, expect, it } from 'vitest';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { FileLlmCache } from './llm-cache.js';

describe('FileLlmCache', () => {
  it('survives many concurrent sets and persists all of them', async () => {
    const file = path.join(await mkdtemp(path.join(tmpdir(), 'llm-cache-')), 'llm.json');
    const cache = new FileLlmCache(file);
    await Promise.all(Array.from({ length: 50 }, (_, i) => cache.set(`k${i}`, `v${i}`)));
    await cache.flush();

    const onDisk = JSON.parse(await readFile(file, 'utf8')) as Record<string, string>;
    expect(Object.keys(onDisk)).toHaveLength(50);
    expect(await new FileLlmCache(file).get('k49')).toBe('v49');
  });
});

import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

export type LlmCache = {
  get(key: string): Promise<string | undefined>;
  set(key: string, value: string): Promise<void>;
};

export function cacheKey(payload: unknown): string {
  return createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}

/** JSON file keyed by request hash: a re-run on the same scans makes zero LLM calls. */
export class FileLlmCache implements LlmCache {
  private entries: Record<string, string> | undefined;

  constructor(private readonly file: string) {}

  private async load(): Promise<Record<string, string>> {
    if (this.entries) return this.entries;
    try {
      const parsed: unknown = JSON.parse(await readFile(this.file, 'utf8'));
      this.entries = parsed && typeof parsed === 'object' ? (parsed as Record<string, string>) : {};
    } catch {
      // Missing or corrupt cache: start empty, the run must not fail because of it.
      this.entries = {};
    }
    return this.entries;
  }

  async get(key: string): Promise<string | undefined> {
    const entries = await this.load();
    const v = entries[key];
    return typeof v === 'string' ? v : undefined;
  }

  async set(key: string, value: string): Promise<void> {
    const entries = await this.load();
    entries[key] = value;
    await mkdir(path.dirname(this.file), { recursive: true });
    await writeFile(this.file, JSON.stringify(entries, null, 2));
  }
}

export class MemoryLlmCache implements LlmCache {
  readonly entries = new Map<string, string>();
  async get(key: string) {
    return this.entries.get(key);
  }
  async set(key: string, value: string) {
    this.entries.set(key, value);
  }
}

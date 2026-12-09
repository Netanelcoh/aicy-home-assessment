import { createHash } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';

export type LlmCache = {
  get(key: string): Promise<string | undefined>;
  set(key: string, value: string): Promise<void>;
  /** Resolves once everything set so far is persisted. */
  flush(): Promise<void>;
};

export function cacheKey(payload: unknown): string {
  return createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}

/**
 * JSON file keyed by hash: a re-run on the same scans makes zero LLM calls.
 * Safe under concurrent `set`: writes are serialized, coalesced, and atomic (tmp file + rename).
 */
export class FileLlmCache implements LlmCache {
  private entries: Record<string, string> | undefined;
  private chain: Promise<void> = Promise.resolve();
  private queued: Promise<void> | undefined;

  constructor(private readonly file: string) {}

  private loading: Promise<Record<string, string>> | undefined;

  /** Read the file once; concurrent callers share the same read so no entry is lost. */
  private load(): Promise<Record<string, string>> {
    this.loading ??= readFile(this.file, 'utf8')
      .then((text): Record<string, string> => {
        const parsed: unknown = JSON.parse(text);
        return parsed && typeof parsed === 'object' ? (parsed as Record<string, string>) : {};
      })
      // Missing or corrupt cache: start empty, the run must not fail because of it.
      .catch(() => ({}))
      .then((entries) => (this.entries = entries));
    return this.loading;
  }

  async get(key: string): Promise<string | undefined> {
    const entries = await this.load();
    const v = entries[key];
    return typeof v === 'string' ? v : undefined;
  }

  async set(key: string, value: string): Promise<void> {
    const entries = await this.load();
    entries[key] = value;
    await this.flush();
  }

  flush(): Promise<void> {
    if (!this.entries) return Promise.resolve();
    // A write that has not started yet will pick up this change too.
    if (this.queued) return this.queued;
    const run = this.chain.then(() => {
      this.queued = undefined;
      return this.writeNow();
    });
    this.queued = run;
    this.chain = run.catch(() => undefined);
    return run;
  }

  private async writeNow(): Promise<void> {
    const tmp = `${this.file}.${process.pid}.tmp`;
    await mkdir(path.dirname(this.file), { recursive: true });
    await writeFile(tmp, JSON.stringify(this.entries, null, 2));
    await rename(tmp, this.file);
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
  async flush() {}
}

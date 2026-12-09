export type RetryOptions = {
  /** Extra attempts after the first one. */
  retries: number;
  baseDelayMs: number;
  maxDelayMs: number;
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
  onRetry?: (error: unknown, attempt: number, delayMs: number) => void;
};

const defaultSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

type ErrorShape = { status?: unknown; name?: unknown; headers?: unknown };

/** Rate limits (429), timeouts/conflicts (408, 409), server errors and overload (5xx, 529), dropped connections. */
export function isRetryable(error: unknown): boolean {
  const e = (error ?? {}) as ErrorShape;
  if (typeof e.status === 'number') return e.status === 408 || e.status === 409 || e.status === 429 || e.status >= 500;
  return typeof e.name === 'string' && /connection|timeout/i.test(e.name);
}

/** The `retry-after` header in ms, if the error carries one (Headers object or plain record). */
export function retryAfterMs(error: unknown): number | undefined {
  const headers = ((error ?? {}) as ErrorShape).headers as
    | { get?: (name: string) => string | null }
    | Record<string, string | undefined>
    | undefined;
  if (!headers) return undefined;
  const raw =
    typeof headers.get === 'function'
      ? headers.get('retry-after')
      : (headers as Record<string, string | undefined>)['retry-after'];
  if (raw === null || raw === undefined) return undefined;
  const seconds = Number(raw);
  return Number.isFinite(seconds) && seconds >= 0 ? seconds * 1000 : undefined;
}

/** Call `fn`, retrying retryable errors with exponential backoff and full jitter. */
export async function withRetry<T>(fn: () => Promise<T>, options: RetryOptions): Promise<T> {
  const sleep = options.sleep ?? defaultSleep;
  const random = options.random ?? Math.random;
  for (let attempt = 0; ; attempt++) {
    try {
      return await fn();
    } catch (e) {
      if (attempt >= options.retries || !isRetryable(e)) throw e;
      const backoff = Math.min(options.maxDelayMs, options.baseDelayMs * 2 ** attempt) * random();
      const delay = Math.min(options.maxDelayMs, retryAfterMs(e) ?? backoff);
      options.onRetry?.(e, attempt + 1, delay);
      await sleep(delay);
    }
  }
}

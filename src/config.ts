import { parseArgs } from 'node:util';
import path from 'node:path';

export type Config = {
  scansDir: string;
  outputDir: string;
  cacheDir: string;
  anthropicApiKey?: string;
  llmModel: string;
  llmEnabled: boolean;
  llmConcurrency: number;
  llmBatchSize: number;
  llmMaxRetries: number;
};

const DEFAULT_MODEL = 'claude-haiku-5-5';

function parseBool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value === '') return fallback;
  return !['false', '0', 'no', 'off'].includes(value.trim().toLowerCase());
}

function parseCount(value: string | undefined, fallback: number, min: number): number {
  if (value === undefined || value.trim() === '') return fallback;
  const n = Number(value);
  return Number.isInteger(n) && n >= min ? n : fallback;
}

/** Env vars first, CLI flags override. */
export function loadConfig(
  argv: string[] = process.argv.slice(2),
  env: NodeJS.ProcessEnv = process.env,
): Config {
  const { values } = parseArgs({
    args: argv,
    options: {
      scans: { type: 'string' },
      out: { type: 'string' },
      model: { type: 'string' },
      'no-llm': { type: 'boolean' },
    },
    strict: true,
    allowPositionals: false,
  });

  const llmEnabled = values['no-llm'] ? false : parseBool(env.LLM_ENABLED, true);

  return {
    scansDir: path.resolve(values.scans ?? env.SCANS_DIR ?? './src/scans/input'),
    outputDir: path.resolve(values.out ?? env.OUTPUT_DIR ?? './output'),
    cacheDir: path.resolve(env.CACHE_DIR ?? './.cache'),
    anthropicApiKey: env.ANTHROPIC_API_KEY || undefined,
    llmModel: values.model ?? env.LLM_MODEL ?? DEFAULT_MODEL,
    llmEnabled,
    llmConcurrency: parseCount(env.LLM_CONCURRENCY, 4, 1),
    llmBatchSize: parseCount(env.LLM_BATCH_SIZE, 15, 1),
    llmMaxRetries: parseCount(env.LLM_MAX_RETRIES, 4, 0),
  };
}

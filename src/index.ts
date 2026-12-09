import path from 'node:path';
import { loadConfig, type Config } from './config.js';
import { consoleLogger } from './logger.js';
import { runPipeline } from './pipeline.js';
import {
  DisabledLlmClassifier,
  LlmClassifier,
  type DeviceClassifier,
} from './classification/llm/llm-classifier.js';
import { FileLlmCache } from './classification/llm/llm-cache.js';
import { AnthropicLlmClient } from './classification/llm/anthropic-client.js';
import { DEVICE_TYPES } from './types.js';

function buildLlm(config: Config): DeviceClassifier {
  const disabled = (reason: string) => {
    consoleLogger.warn(`LLM fallback off: ${reason}`);
    return new DisabledLlmClassifier(config.llmModel, reason);
  };
  if (!config.llmEnabled) return disabled('disabled by LLM_ENABLED=false / --no-llm');
  if (!config.anthropicApiKey) return disabled('ANTHROPIC_API_KEY not set');
  return new LlmClassifier(
    new AnthropicLlmClient(config.anthropicApiKey),
    new FileLlmCache(path.join(config.cacheDir, 'llm.json')),
    {
      model: config.llmModel,
      concurrency: config.llmConcurrency,
      batchSize: config.llmBatchSize,
      maxRetries: config.llmMaxRetries,
    },
    consoleLogger,
  );
}

async function main(): Promise<number> {
  let config: Config;
  try {
    config = loadConfig();
  } catch (e) {
    consoleLogger.error((e as Error).message);
    consoleLogger.error('usage: npm start -- [--scans DIR] [--out DIR] [--model NAME] [--no-llm]');
    return 1;
  }

  const result = await runPipeline(config, { llm: buildLlm(config), logger: consoleLogger });
  if (result.okScans === 0) {
    consoleLogger.error('no scan could be parsed:');
    for (const r of result.reports) consoleLogger.error(`  ${r.file}: ${r.reason}`);
    return 1;
  }

  const counts = DEVICE_TYPES.map((t) => [t, result.devices.filter((d) => d.type === t).length] as const)
    .filter(([, n]) => n > 0)
    .map(([t, n]) => `${t}=${n}`)
    .join(' ');
  const skipped = result.reports.filter((r) => r.status === 'skipped').length;
  const u = result.llm;
  process.stdout.write(
    [
      `scans: ${result.reports.length} xml (${skipped} skipped), ${result.ignoredFiles.length} other files ignored`,
      `devices: ${result.devices.length} (${counts})`,
      `llm: ${u.calls} call(s), ${u.cachedHits} cache hit(s), ${u.retries} retry(ies), ${u.inputTokens} in / ${u.outputTokens} out tokens`,
      ...result.outputFiles.map((f) => `wrote ${path.relative(process.cwd(), f)}`),
      '',
    ].join('\n'),
  );
  return 0;
}

main().then(
  (code) => process.exit(code),
  (e: unknown) => {
    consoleLogger.error(`fatal: ${e instanceof Error ? e.stack ?? e.message : String(e)}`);
    process.exit(1);
  },
);

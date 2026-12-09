import type { Config } from './config.js';
import type { Logger } from './logger.js';
import type { Device, LlmUsage, ScanReport } from './types.js';
import { loadScans } from './scans/load-scans.js';
import { mergeSightings } from './merge/merge.js';
import { classifyDevices } from './classification/classify.js';
import type { DeviceClassifier } from './classification/llm/llm-classifier.js';
import { diffScans } from './changes/diff.js';
import { renderChanges } from './output/render-changes.js';
import { buildInventory, writeOutput } from './output/write-output.js';

export type PipelineDeps = {
  llm: DeviceClassifier;
  logger: Logger;
  now?: () => Date;
};

export type PipelineResult = {
  devices: Device[];
  reports: ScanReport[];
  ignoredFiles: string[];
  llm: LlmUsage;
  okScans: number;
  outputFiles: string[];
};

/** load -> merge -> classify -> diff -> write. Dependencies come in; nothing is global. */
export async function runPipeline(config: Config, deps: PipelineDeps): Promise<PipelineResult> {
  const { logger, llm } = deps;
  const { scans, reports, ignoredFiles } = await loadScans(config.scansDir, logger);
  const okScans = scans.length;
  if (okScans === 0) {
    return { devices: [], reports, ignoredFiles, llm: llm.usage, okScans, outputFiles: [] };
  }

  const devices = mergeSightings(scans.flatMap((s) => s.sightings));
  logger.info(`${scans.reduce((n, s) => n + s.sightings.length, 0)} sightings merged into ${devices.length} devices`);

  await classifyDevices(devices, llm);

  const diff = diffScans(devices, scans);
  const inventory = buildInventory(devices, reports, ignoredFiles, llm.usage, (deps.now ?? (() => new Date()))());
  const outputFiles = await writeOutput(config.outputDir, inventory, renderChanges(diff, devices, reports));
  return { devices, reports, ignoredFiles, llm: llm.usage, okScans, outputFiles };
}

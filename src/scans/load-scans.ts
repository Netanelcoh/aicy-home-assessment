import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import type { Scan, ScanReport } from '../types.js';
import type { Logger } from '../logger.js';
import { orderAndMarkDuplicates, parseScan } from './parse-scan.js';

export type LoadResult = {
  /** Ok and duplicate scans, sorted by scan time. */
  scans: Scan[];
  reports: ScanReport[];
  ignoredFiles: string[];
};

/** The only module that reads scan files. One bad file never stops the run. */
export async function loadScans(dir: string, logger: Logger): Promise<LoadResult> {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch (e) {
    logger.error(`cannot read scans folder ${dir}: ${(e as Error).message}`);
    return { scans: [], reports: [], ignoredFiles: [] };
  }
  const files = entries.filter((e) => e.isFile()).map((e) => e.name).sort();
  const xmlFiles = files.filter((f) => f.toLowerCase().endsWith('.xml'));
  const ignoredFiles = files.filter((f) => !f.toLowerCase().endsWith('.xml'));
  if (ignoredFiles.length > 0) {
    logger.info(`ignoring non-xml files: ${ignoredFiles.join(', ')}`);
  }

  const parsed: Scan[] = [];
  const skipped: ScanReport[] = [];
  for (const file of xmlFiles) {
    let content: string;
    try {
      content = await readFile(path.join(dir, file), 'utf8');
    } catch (e) {
      const reason = `unreadable: ${(e as Error).message}`;
      logger.warn(`skipping ${file}: ${reason}`);
      skipped.push(skipReport(file, reason));
      continue;
    }
    const result = parseScan(file, content);
    if (!result.ok) {
      logger.warn(`skipping ${file}: ${result.reason}`);
      skipped.push(skipReport(file, result.reason));
      continue;
    }
    for (const w of result.scan.warnings) logger.warn(`${file}: ${w}`);
    parsed.push(result.scan);
  }

  const scans = orderAndMarkDuplicates(parsed);
  for (const s of scans) {
    if (s.duplicateOf) logger.warn(`${s.file} has the same host data as ${s.duplicateOf} (timestamps differ)`);
  }

  const reports: ScanReport[] = [
    ...scans.map(
      (s): ScanReport => ({
        file: s.file,
        status: s.duplicateOf ? 'duplicate' : 'ok',
        reason: null,
        duplicateOf: s.duplicateOf ?? null,
        hosts: s.sightings.length,
        warnings: s.warnings,
      }),
    ),
    ...skipped,
  ];
  return { scans, reports, ignoredFiles };
}

function skipReport(file: string, reason: string): ScanReport {
  return { file, status: 'skipped', reason, duplicateOf: null, hosts: 0, warnings: [] };
}

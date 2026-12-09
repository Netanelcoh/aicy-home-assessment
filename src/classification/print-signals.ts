// `npm run signals:table`: prints the signal table as Markdown (for the README).
import { CONFLICT_MARGIN, CONFLICT_PENALTY, MAX_CONFIDENCE, RULE_CONFIDENCE_MIN, SIGNALS } from './signals.js';

const rows = SIGNALS.map((s) => `| ${s.id} | ${s.description} | ${s.supports} | ${s.weight} |`);
process.stdout.write(
  [
    '| id | Matches when | Supports | Weight |',
    '|---|---|---|---|',
    ...rows,
    '',
    `RULE_CONFIDENCE_MIN=${RULE_CONFIDENCE_MIN} CONFLICT_MARGIN=${CONFLICT_MARGIN} CONFLICT_PENALTY=${CONFLICT_PENALTY} MAX_CONFIDENCE=${MAX_CONFIDENCE}`,
    '',
  ].join('\n'),
);

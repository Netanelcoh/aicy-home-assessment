import { z } from 'zod';
import { DEVICE_TYPES, type DeviceType } from '../../types.js';

/** The model may say it is sure; we never let it be surer than this. */
export const LLM_CONFIDENCE_CAP = 0.75;
/** Below this the model's answer is a guess: store `unknown`. */
export const LLM_CONFIDENCE_MIN = 0.5;

const ItemSchema = z.object({
  id: z.string().min(1),
  type: z.string(),
  confidence: z.number().min(0).max(1),
  evidence: z.array(z.string()),
});

export type LlmVerdict = { id: string; type: DeviceType; confidence: number; evidence: string[] };

export type ValidationResult = {
  verdicts: Map<string, LlmVerdict>;
  rejected: { id?: string; reason: string }[];
  /** False when the whole answer was unusable (not JSON, not an array). */
  wellFormed: boolean;
};

function extractJson(text: string): string {
  const unfenced = text.replace(/```(?:json)?/gi, '').trim();
  const start = unfenced.indexOf('[');
  const end = unfenced.lastIndexOf(']');
  return start >= 0 && end > start ? unfenced.slice(start, end + 1) : unfenced;
}

/**
 * For an answer cut off mid-array: keep the top-level items that were closed and drop the
 * rest. Returns undefined when no item is complete.
 */
export function salvageTruncatedArray(text: string): string | undefined {
  const unfenced = text.replace(/```(?:json)?/gi, '');
  const start = unfenced.indexOf('[');
  if (start < 0) return undefined;
  let depth = 0;
  let inString = false;
  let escaped = false;
  let lastItemEnd = -1;
  for (let i = start; i < unfenced.length; i++) {
    const ch = unfenced[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === '[' || ch === '{') depth++;
    else if (ch === ']' || ch === '}') {
      depth--;
      if (ch === '}' && depth === 1) lastItemEnd = i;
      if (depth === 0) break;
    }
  }
  return lastItemEnd < 0 ? undefined : `${unfenced.slice(start, lastItemEnd + 1)}]`;
}

const isDeviceType =(t: string): t is DeviceType => (DEVICE_TYPES as readonly string[]).includes(t);

/**
 * Pure: validate the model's answer item by item. A bad item is dropped (that device
 * becomes `unknown`); it never invalidates the others.
 */
export function validateLlmResponse(text: string, expectedIds: readonly string[]): ValidationResult {
  const verdicts = new Map<string, LlmVerdict>();
  const rejected: ValidationResult['rejected'] = [];

  let raw: unknown;
  try {
    raw = JSON.parse(extractJson(text));
  } catch {
    const salvaged = salvageTruncatedArray(text);
    try {
      if (salvaged === undefined) throw new Error('nothing to salvage');
      raw = JSON.parse(salvaged);
      rejected.push({ reason: 'response was cut off; incomplete items dropped' });
    } catch {
      return { verdicts, rejected: [{ reason: 'response is not valid JSON' }], wellFormed: false };
    }
  }
  if (!Array.isArray(raw)) {
    return { verdicts, rejected: [{ reason: 'response is not a JSON array' }], wellFormed: false };
  }

  const expected = new Set(expectedIds);
  for (const item of raw) {
    const parsed = ItemSchema.safeParse(item);
    const maybeId = typeof (item as { id?: unknown })?.id === 'string' ? (item as { id: string }).id : undefined;
    if (!parsed.success) {
      rejected.push({ id: maybeId, reason: `invalid item: ${parsed.error.issues[0]?.message ?? 'schema mismatch'}` });
      continue;
    }
    const { id, type, confidence } = parsed.data;
    const evidence = parsed.data.evidence.map((e) => e.trim()).filter(Boolean);
    if (!expected.has(id)) {
      rejected.push({ id, reason: 'unknown device id' });
      continue;
    }
    if (verdicts.has(id)) {
      rejected.push({ id, reason: 'duplicate device id' });
      continue;
    }
    if (!isDeviceType(type)) {
      rejected.push({ id, reason: `type "${type}" is not one of the allowed types` });
      continue;
    }
    if (evidence.length === 0) {
      rejected.push({ id, reason: 'no evidence given' });
      continue;
    }
    verdicts.set(id, applyPolicy({ id, type, confidence, evidence }));
  }
  return { verdicts, rejected, wellFormed: true };
}

/** Cap the model's confidence; a low-confidence answer becomes `unknown`. */
export function applyPolicy(v: LlmVerdict): LlmVerdict {
  if (v.type === 'unknown' || v.confidence < LLM_CONFIDENCE_MIN) {
    return { ...v, type: 'unknown', confidence: 0 };
  }
  return { ...v, confidence: Math.min(LLM_CONFIDENCE_CAP, v.confidence) };
}

/** Numeric value of a dotted IPv4 for sorting; unparsable -> +Infinity (sorts last). */
export function ipToNumber(ip: string): number {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    return Number.POSITIVE_INFINITY;
  }
  return parts.reduce((acc, p) => acc * 256 + p, 0);
}

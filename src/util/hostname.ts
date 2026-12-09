/** Lower-case and strip the domain: "MBP-Ops-03.corp.local" -> "mbp-ops-03". */
export function normalizeHostname(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!trimmed) return undefined;
  // An IP-looking name is a PTR echo, not a hostname.
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(trimmed)) return undefined;
  const short = trimmed.split('.')[0];
  return short || undefined;
}

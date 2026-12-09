/** Upper-case, colon-separated: "aa-bb-cc..." -> "AA:BB:CC:...". Returns undefined if not a MAC. */
export function normalizeMac(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const hex = raw.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
  if (hex.length !== 12) return undefined;
  return hex.match(/.{2}/g)!.join(':');
}

/** "AA:BB:CC:DD:EE:FF" -> "aabbccddeeff" (used in device ids). */
export function macToHex(mac: string): string {
  return mac.replace(/:/g, '').toLowerCase();
}

/**
 * Locally administered bit set (second hex digit 2, 6, A or E).
 * Phones and laptops use these as privacy MACs; they change between networks/days,
 * so they cannot identify a device.
 */
export function isRandomizedMac(mac: string | undefined): boolean {
  if (!mac) return false;
  const second = mac.replace(/[^0-9a-fA-F]/g, '').charAt(1).toUpperCase();
  return ['2', '6', 'A', 'E'].includes(second);
}

const VIRTUAL_OUIS = ['00:50:56', '00:0C:29', '00:05:69', '00:1C:14'];

export function isVirtualMac(mac: string | undefined, vendor?: string): boolean {
  if (vendor && /vmware/i.test(vendor)) return true;
  if (!mac) return false;
  return VIRTUAL_OUIS.includes(mac.slice(0, 8).toUpperCase());
}

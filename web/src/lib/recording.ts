/** When a recording of traffic can be read. What breaks is the key exchange; the AES encryption after it stays fine. */
export type Channel = 'none' | 'classical' | 'hybrid';

export const RECORDED = 2026;
export const LAST_YEAR = 2050;

/** The first year someone can read it, or null for never (as far as anyone knows today). */
export function readableFrom(channel: Channel, quantumYear: number): number | null {
  if (channel === 'none') return RECORDED;
  return channel === 'classical' ? Math.max(RECORDED, quantumYear) : null;
}

/** Years in which it can be read although it should still be secret. */
export function yearsExposed(channel: Channel, quantumYear: number, secretYears: number): number {
  const from = readableFrom(channel, quantumYear);
  return from === null ? 0 : Math.max(0, RECORDED + secretYears - from);
}

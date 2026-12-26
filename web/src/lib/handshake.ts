/** Which key exchange a client and a server agree on. handshake.test.ts holds the results of real handshakes. */
export type Group = 'X25519MLKEM768' | 'X25519' | 'P-256';

export interface Client {
  id: string;
  name: string;
  detail: string;
  tls13: boolean;
  groups: readonly Group[];
}

export interface Server {
  id: string;
  name: string;
  detail: string;
  tls: boolean;
  tls12: boolean;
  groups: readonly Group[];
}

export type Result =
  | { kind: 'plaintext' }
  | { kind: 'connected'; version: 'TLS 1.3' | 'TLS 1.2'; group: Group }
  | { kind: 'refused'; alert: 'handshake_failure' | 'protocol_version'; code: 40 | 70 };

/** The same words as in the reports of pqc-agents. */
export type State = 'protected' | 'fallback' | 'classical' | 'plaintext';

export const CLIENTS: readonly Client[] = [
  { id: 'browser', name: 'A current browser', detail: 'Offers both kinds of key exchange', tls13: true, groups: ['X25519MLKEM768', 'X25519', 'P-256'] },
  { id: 'java21', name: 'A Java 21 service', detail: 'TLS 1.3, but no post-quantum key exchange', tls13: true, groups: ['X25519', 'P-256'] },
  { id: 'old', name: 'An old client', detail: 'Knows nothing newer than TLS 1.2', tls13: false, groups: ['X25519', 'P-256'] },
];

export const SERVERS: readonly Server[] = [
  { id: 'http', name: 'No encryption', detail: 'Plain http://', tls: false, tls12: false, groups: [] },
  { id: 'classical', name: 'Ordinary TLS', detail: 'X25519 and P-256', tls: true, tls12: true, groups: ['X25519', 'P-256'] },
  { id: 'both', name: 'Gateway, old clients allowed', detail: 'Hybrid first, X25519 if needed', tls: true, tls12: false, groups: ['X25519MLKEM768', 'X25519', 'P-256'] },
  { id: 'strict', name: 'Gateway, strict', detail: 'X25519MLKEM768 only', tls: true, tls12: false, groups: ['X25519MLKEM768'] },
];

export function negotiate(client: Client, server: Server): Result {
  if (!server.tls) return { kind: 'plaintext' };
  if (!client.tls13 && !server.tls12) return { kind: 'refused', alert: 'protocol_version', code: 70 };
  // The hybrid group only exists in TLS 1.3.
  const group = server.groups.find((g) => client.groups.includes(g) && (client.tls13 || g !== 'X25519MLKEM768'));
  return group ? { kind: 'connected', version: client.tls13 ? 'TLS 1.3' : 'TLS 1.2', group } : { kind: 'refused', alert: 'handshake_failure', code: 40 };
}

/** What the scanner does: offer hybrid once, then only the old groups, and see what the server accepts. */
export function verdict(server: Server): State {
  if (!server.tls) return 'plaintext';
  const hybrid = CLIENTS.some((c) => { const r = negotiate(c, server); return r.kind === 'connected' && r.group === 'X25519MLKEM768'; });
  if (!hybrid) return 'classical';
  const classical = CLIENTS.filter((c) => !c.groups.includes('X25519MLKEM768')).some((c) => negotiate(c, server).kind === 'connected');
  return classical ? 'fallback' : 'protected';
}

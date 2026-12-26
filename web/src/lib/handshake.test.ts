import { describe, expect, it } from 'vitest';
import { CLIENTS, SERVERS, negotiate, verdict } from './handshake';

const text = (client: string, server: string) => {
  const r = negotiate(CLIENTS.find((c) => c.id === client)!, SERVERS.find((s) => s.id === server)!);
  return r.kind === 'connected' ? `${r.version} ${r.group}` : r.kind === 'refused' ? r.alert : r.kind;
};

describe('the handshake', () => {
  // Measured with a Node 22 client against pqgate (strict, and with allow_classical) and against a Node server.
  it.each([
    ['browser', 'classical', 'TLS 1.3 X25519'],
    ['java21', 'classical', 'TLS 1.3 X25519'],
    ['old', 'classical', 'TLS 1.2 X25519'],
    ['browser', 'both', 'TLS 1.3 X25519MLKEM768'],
    ['java21', 'both', 'TLS 1.3 X25519'],
    ['old', 'both', 'protocol_version'],
    ['browser', 'strict', 'TLS 1.3 X25519MLKEM768'],
    ['java21', 'strict', 'handshake_failure'],
    ['old', 'strict', 'protocol_version'],
  ])('%s to %s: %s', (client, server, expected) => expect(text(client, server)).toBe(expected));

  it('has no handshake without TLS', () => expect(text('browser', 'http')).toBe('plaintext'));

  it('gives the states of the reports', () => {
    expect(SERVERS.map(verdict)).toEqual(['plaintext', 'classical', 'fallback', 'protected']);
  });
});

import { motion } from 'motion/react';
import { useState } from 'react';
import { CLIENTS, type Result, SERVERS, type State, negotiate, verdict } from '../lib/handshake';

const STATES: Record<State, { name: string; text: string }> = {
  protected: { name: 'Protected', text: 'Hybrid works, and every client without it is turned away.' },
  fallback: { name: 'Fallback', text: 'Hybrid works, but clients without it still get in. Their recordings can be opened later.' },
  classical: { name: 'Classical', text: 'Encrypted today, but every recording can be opened later.' },
  plaintext: { name: 'Plaintext', text: 'Anyone on the way can read it now. No quantum computer needed.' },
};

function meaning(r: Result): { title: string; text: string; tone: 'open' | 'closed' | 'none' } {
  if (r.kind === 'plaintext') return { title: 'Sent in the clear', text: 'There is no handshake and no key.', tone: 'open' };
  if (r.kind === 'refused') return { title: 'Refused', text: 'Nothing was sent, so there is nothing to record.', tone: 'none' };
  return r.group === 'X25519MLKEM768'
    ? { title: 'Connected, and a recording stays closed', text: 'The key mixes X25519 with ML-KEM. An attacker has to break both.', tone: 'closed' }
    : { title: 'Connected, but a recording opens later', text: `The key comes from ${r.group} alone, which a big quantum computer can break.`, tone: 'open' };
}

export function Handshake() {
  const [clientId, setClient] = useState('java21');
  const [serverId, setServer] = useState('strict');
  const client = CLIENTS.find((c) => c.id === clientId)!;
  const server = SERVERS.find((s) => s.id === serverId)!;
  const result = negotiate(client, server);
  const outcome = meaning(result);
  const state = STATES[verdict(server)];

  return (
    <section className="wrap block" id="handshake">
      <h2>Every connection starts by agreeing on a key</h2>
      <p className="lead">The client lists what it can do and the server picks. That one choice decides whether a recording can be opened later. Pick two sides and watch.</p>
      <div className="lab">
        <Choice legend="Client" name="client" options={CLIENTS} value={clientId} onChange={setClient} />
        <div className="wire" aria-live="polite">
          <motion.ol key={`${clientId}-${serverId}`} initial="before" animate="after" variants={{ after: { transition: { staggerChildren: 0.22 } } }}>
            {server.tls ? (
              <>
                <Message from="client" title="ClientHello"><code>{client.tls13 ? 'TLS 1.3' : 'TLS 1.2'}</code>{client.groups.map((g) => <code key={g} className={g === 'X25519MLKEM768' ? 'hybrid' : ''}>{g}</code>)}</Message>
                {result.kind === 'connected' && <Message from="server" title="ServerHello"><code>{result.version}</code><code className={result.group === 'X25519MLKEM768' ? 'hybrid' : ''}>{result.group}</code></Message>}
                {result.kind === 'refused' && <Message from="server" title={`Alert ${result.code}`} bad><code>{result.alert}</code></Message>}
              </>
            ) : <Message from="client" title="POST /payments" bad><code>{'{"amount": 105.00}'}</code></Message>}
            <motion.li className={`result ${outcome.tone}`} variants={{ before: { opacity: 0 }, after: { opacity: 1 } }}><strong>{outcome.title}</strong><span>{outcome.text}</span></motion.li>
          </motion.ol>
        </div>
        <Choice legend="Server" name="server" options={SERVERS} value={serverId} onChange={setServer} />
      </div>
      <div className="verdict">
        <p><strong>What the scanner calls this server: {state.name.toLowerCase()}.</strong> {state.text}</p>
        <p>It doesn't trust the configuration. It makes these handshakes itself: first with hybrid on offer, then with only the old methods. If an answer isn't clear, it reports "unknown" and never "protected".</p>
      </div>
    </section>
  );
}

function Choice({ legend, name, options, value, onChange }: { legend: string; name: string; options: readonly { id: string; name: string; detail: string }[]; value: string; onChange: (id: string) => void }) {
  return (
    <fieldset className="choice">
      <legend>{legend}</legend>
      {options.map((o) => (
        <label key={o.id}>
          <input type="radio" name={name} checked={o.id === value} onChange={() => onChange(o.id)} />
          <span><strong>{o.name}</strong>{o.detail}</span>
        </label>
      ))}
    </fieldset>
  );
}

function Message({ from, title, bad, children }: { from: 'client' | 'server'; title: string; bad?: boolean; children: React.ReactNode }) {
  const x = from === 'client' ? -24 : 24;
  return (
    <motion.li className={`message ${from} ${bad ? 'bad' : ''}`} variants={{ before: { opacity: 0, x }, after: { opacity: 1, x: 0 } }} transition={{ type: 'spring', stiffness: 320, damping: 30 }}>
      <strong>{title}</strong><span>{children}</span>
    </motion.li>
  );
}

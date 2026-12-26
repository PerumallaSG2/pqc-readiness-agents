import { ChevronDown } from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import { useState } from 'react';
import run from '../data/run.json';

type Endpoint = (typeof run.endpoints)[number];
type Trouble = 'loosened' | 'stopped';
const SCANNED = 'https://github.com/PerumallaSG2/event-driven-payment-platform';
const all = run.endpoints.map((e) => e.id);

export function Run() {
  const [approved, setApproved] = useState<ReadonlySet<string>>(new Set(all));
  const [applied, setApplied] = useState<ReadonlySet<string> | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [trouble, setTrouble] = useState<Trouble | null>(null);
  const critical = run.endpoints.filter((e) => !applied?.has(e.id)).length;
  const guarded = run.endpoints.filter((e) => applied?.has(e.id) && e.fix.after.state === 'protected');

  const toggle = (id: string) => setApproved((before) => {
    const next = new Set(before);
    if (!next.delete(id)) next.add(id);
    return next;
  });
  const reset = () => { setApplied(null); setApproved(new Set(all)); setTrouble(null); };

  return (
    <section className="run" id="run">
      <div className="wrap">
        <h2>What it found on my own payment platform</h2>
        <p className="lead">This is recorded output of a real run, not an example. It scanned {run.files} files at commit <a href={`${SCANNED}/tree/${run.commit}`}><code>{run.commit}</code></a> and found {run.endpoints.length} open ports, none of them encrypted.</p>

        <div className="run-head">
          <p className="count" aria-live="polite"><motion.b key={critical} initial={{ y: -14, opacity: 0 }} animate={{ y: 0, opacity: 1 }} transition={{ type: 'spring', stiffness: 380, damping: 26 }} className={critical ? 'some' : 'zero'}>{critical}</motion.b> critical {critical === 1 ? 'problem' : 'problems'}</p>
          {applied
            ? <button className="plain-button" onClick={reset}>Undo and start again</button>
            : <button className="apply" disabled={approved.size === 0} onClick={() => setApplied(new Set(approved))}>Apply {approved.size} approved {approved.size === 1 ? 'fix' : 'fixes'}</button>}
          <p className="note">{applied ? 'The tool changed a copy of the project. The original is untouched.' : 'Nothing has been changed yet. Turn off what you don\'t want.'}</p>
        </div>

        <ul className="endpoints">
          {run.endpoints.map((e) => {
            const fixed = applied?.has(e.id) ?? false;
            const expanded = open === e.id;
            return (
              <li key={e.id} className={fixed ? 'fixed' : ''}>
                <div className="endpoint">
                  <label className="approve">
                    <input type="checkbox" role="switch" checked={approved.has(e.id)} disabled={applied !== null} onChange={() => toggle(e.id)} aria-label={`Approve the fix for ${e.service}`} />
                    <i />
                  </label>
                  <div className="what"><strong>{e.service}</strong><span><code>:{e.port}</code> {e.routes.length > 0 ? `${e.routes.length} ${e.routes.length === 1 ? 'route' : 'routes'}` : e.protocol === 'http' ? 'admin page' : e.protocol}</span></div>
                  <Status endpoint={e} fixed={fixed} trouble={fixed && e.fix.after.state === 'protected' ? trouble : null} />
                  <button className="more" aria-expanded={expanded} onClick={() => setOpen(expanded ? null : e.id)}>{expanded ? 'Hide the change' : 'See the change'}<ChevronDown size={16} aria-hidden="true" /></button>
                </div>
                <AnimatePresence initial={false}>
                  {expanded && (
                    <motion.div className="change" initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ duration: 0.24 }}>
                      <div>
                        <p><strong>{e.fix.title}.</strong> {e.fix.why}</p>
                        <p>What could break: {e.fix.breaks}</p>
                        {e.fix.diffs.map((d) => <Diff key={d} text={d} />)}
                        {e.fix.helpers.length > 0 && <p className="note">It also adds {e.fix.helpers.map((h, i) => <span key={h}>{i > 0 && ', '}<code>{h}</code></span>)}.</p>}
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
              </li>
            );
          })}
        </ul>

        <div className="after-care">
          <div>
            <h3>Then it keeps checking</h3>
            <p>After the fix, the monitor repeats those handshakes. Undo the protection and see what it reports.</p>
            <div className="buttons">
              <button className="plain-button" disabled={guarded.length === 0} aria-pressed={trouble === 'loosened'} onClick={() => setTrouble('loosened')}>Let old clients in</button>
              <button className="plain-button" disabled={guarded.length === 0} aria-pressed={trouble === 'stopped'} onClick={() => setTrouble('stopped')}>Stop the gateway</button>
              <button className="plain-button" disabled={trouble === null} onClick={() => setTrouble(null)}>Put it back</button>
            </div>
            {guarded.length === 0 && <p className="note">{applied ? 'None of the approved fixes has a gateway to watch.' : 'Apply the fixes first.'}</p>}
          </div>
          <div className="console" role="log" aria-label="Monitor output" tabIndex={0}>
            {trouble
              ? run.alerts[trouble].filter((a) => guarded.some((e) => a.includes(e.id))).map((a) => <p key={a}><mark>{a.slice(0, a.indexOf(']') + 1)}</mark>{a.slice(a.indexOf(']') + 1)}</p>)
              : guarded.length > 0
                ? guarded.map((e) => <p key={e.id}>{e.id} protected: quantum-safe only ({e.fix.after.group})</p>)
                : <p>Nothing to watch yet.</p>}
          </div>
        </div>
      </div>
    </section>
  );
}

function Status({ endpoint: e, fixed, trouble }: { endpoint: Endpoint; fixed: boolean; trouble: Trouble | null }) {
  const [tone, title, text] = !fixed ? ['open', 'Not encrypted', 'and open to other machines']
    : trouble === 'loosened' ? ['open', 'Fallback', 'old clients get in again']
      : trouble === 'stopped' ? ['open', 'Down', 'the gateway does not answer']
        : e.fix.after.state === 'protected' ? ['closed', 'Protected', `quantum-safe TLS on :${e.fix.after.port}`]
          : ['closed', 'Closed', 'only this machine can reach it'];
  return <div className={`status ${tone}`}><strong>{title}</strong><span>{text}</span></div>;
}

function Diff({ text }: { text: string }) {
  return (
    <pre tabIndex={0}>
      {text.trimEnd().split('\n').map((line, i) => (
        <span key={i} className={/^(\+\+\+|---|@@)/.test(line) ? 'meta' : line.startsWith('+') ? 'added' : line.startsWith('-') ? 'removed' : ''}>{line || ' '}{'\n'}</span>
      ))}
    </pre>
  );
}

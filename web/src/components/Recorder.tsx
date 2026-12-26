import { animate, useReducedMotion } from 'motion/react';
import { type CSSProperties, useEffect, useRef, useState } from 'react';
import { type Channel, LAST_YEAR, RECORDED, readableFrom, yearsExposed } from '../lib/recording';

// A request, and the same request after real AES-256-GCM encryption (base64, cut to a similar length).
const REQUEST = 'POST /loans/7f3c/payments HTTP/1.1  Idempotency-Key: payment-1  {"amount": 105.00, "from": "acct-4821"}';
const SEALED = 'i4Sg4FSsnDygUvvJI/KtLIw0i+D+oXXOK3nKxcMdOIJ5KmPVORcuOLn4a5gt4ZH2Rt4bKTbR9dWij9X934/W/f3z6tvbZ0cRv0BAc+';

const CHANNELS: readonly { id: Channel; name: string; detail: string }[] = [
  { id: 'none', name: 'No encryption', detail: 'http://' },
  { id: 'classical', name: 'Ordinary TLS', detail: 'X25519' },
  { id: 'hybrid', name: 'Quantum-safe TLS', detail: 'X25519MLKEM768' },
];
const TICKS = [2026, 2030, 2035, 2040, 2045, 2050];
const at = (year: number) => ((year - RECORDED) / (LAST_YEAR - RECORDED)) * 100;

export function Recorder() {
  const [year, setYear] = useState(RECORDED);
  const [quantumYear, setQuantumYear] = useState(2038);
  const [secretYears, setSecretYears] = useState(15);
  const playing = useRef<{ stop: () => void } | null>(null);
  useEffect(() => () => playing.current?.stop(), []);

  const play = () => {
    playing.current?.stop();
    playing.current = animate(RECORDED, LAST_YEAR, { duration: 7, ease: 'linear', onUpdate: (y) => setYear(Math.round(y)) });
  };
  const pick = (y: number) => { playing.current?.stop(); setYear(y); };
  const exposed = yearsExposed('classical', quantumYear, secretYears);

  return (
    <section className="recorder">
      <div className="wrap">
        <h1>Traffic recorded today can be opened years from now</h1>
        <p className="lead">Someone who copies your encrypted traffic can't read it yet. But they can keep it until a quantum computer breaks the key exchange that protects it. Move the year and see which recording opens.</p>
      </div>
      <div className="tape">
        <div className="wrap">
          <div className="year-row">
            <label htmlFor="year"><span className="year">{year}</span></label>
            <button className="plain-button on-dark" onClick={play}>Play the years</button>
          </div>
          <div className="axis">
            <span className="secret-span" style={{ width: `${Math.min(100, at(RECORDED + secretYears))}%` }}><span>must stay secret</span></span>
            <input id="year" className="slider on-dark" type="range" min={RECORDED} max={LAST_YEAR} value={year} onChange={(e) => pick(Number(e.target.value))} style={{ '--fill': `${at(year)}%` } as CSSProperties} />
            <div className="ticks" aria-hidden="true">
              {TICKS.map((t) => <span key={t} style={{ left: `${at(t)}%` }}>{t}</span>)}
              <span className="guess" style={{ left: `${at(quantumYear)}%` }}>your guess</span>
            </div>
          </div>

          <ul className="recordings">
            {CHANNELS.map((c) => {
              const from = readableFrom(c.id, quantumYear);
              const open = from !== null && year >= from;
              return (
                <li key={c.id} className={open ? 'is-open' : ''}>
                  <div className="channel"><strong>{c.name}</strong><code>{c.detail}</code></div>
                  <Bytes open={open} />
                  <p className="opens">{open ? (from === RECORDED ? 'Readable right away' : `Readable since ${from}`) : 'Still closed'}</p>
                </li>
              );
            })}
          </ul>

          <div className="guesses">
            <div>
              <label htmlFor="guess">When could a big enough quantum computer exist?</label>
              <div className="with-value"><input id="guess" className="slider on-dark" type="range" min={2027} max={LAST_YEAR} value={quantumYear} onChange={(e) => setQuantumYear(Number(e.target.value))} style={{ '--fill': `${((quantumYear - 2027) / (LAST_YEAR - 2027)) * 100}%` } as CSSProperties} /><output>{quantumYear}</output></div>
              <p>Nobody knows. This is your guess, not a forecast.</p>
            </div>
            <div>
              <label htmlFor="secret">How long must this request stay secret?</label>
              <div className="with-value"><input id="secret" className="slider on-dark" type="range" min={1} max={24} value={secretYears} onChange={(e) => setSecretYears(Number(e.target.value))} style={{ '--fill': `${((secretYears - 1) / 23) * 100}%` } as CSSProperties} /><output>{secretYears} yr</output></div>
              <p>Medical and bank records often have to stay private for decades.</p>
            </div>
            <p className="sum" aria-live="polite">
              {exposed > 0
                ? <>With ordinary TLS, today's request is readable <strong>{exposed} {exposed === 1 ? 'year' : 'years'} too early</strong>. Switching in {quantumYear} would not help: the recording already exists.</>
                : <>With ordinary TLS, this request stays closed long enough, <strong>if your guess is right</strong>.</>}
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}

/** Turns from ciphertext into the request from left to right, and back. */
function Bytes({ open }: { open: boolean }) {
  const still = useReducedMotion();
  const [shown, setShown] = useState(open ? REQUEST.length : 0);
  const current = useRef(shown);
  useEffect(() => {
    const target = open ? REQUEST.length : 0;
    if (still) { current.current = target; setShown(target); return; }
    const run = animate(current.current, target, { duration: 0.7, ease: 'easeInOut', onUpdate: (v) => { current.current = v; setShown(Math.round(v)); } });
    return () => run.stop();
  }, [open, still]);
  return (
    <>
      <code className="bytes" aria-hidden="true"><b>{REQUEST.slice(0, shown)}</b>{SEALED.slice(shown, REQUEST.length)}</code>
      <span className="sr-only">{open ? REQUEST : 'Unreadable encrypted bytes'}</span>
    </>
  );
}

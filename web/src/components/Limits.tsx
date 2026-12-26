import run from '../data/run.json';

export function Limits({ repository }: { repository: string }) {
  return (
    <section className="wrap block limits" id="limits">
      <div>
        <h2>What it can't do</h2>
        <ul>
          <li><strong>Notice a quantum computer, or anyone recording.</strong> A copy leaves no trace on the server. The tool proves which key exchange each connection used, and that old ones are refused.</li>
          <li><strong>Replace certificates.</strong> They still use ECDSA. That doesn't expose recordings, but it's the next step once quantum-safe certificates can be bought.</li>
          <li><strong>Check who is calling.</strong> The gateway encrypts. Logins are a separate job.</li>
        </ul>
      </div>
      <div>
        <h2>What still needs a person</h2>
        <p className="lead">In this run the plan had {run.manual.length} jobs that no tool should do alone. It writes down the steps.</p>
        {run.manual.map((m) => (
          <details key={m.title}><summary>{m.title}</summary><p>{m.why}</p><ul>{m.steps.filter((s) => !s.startsWith('Where:')).map((s) => <li key={s}>{s}</li>)}</ul></details>
        ))}
      </div>
      <div className="built">
        <h2>How it's built</h2>
        <p>The scanner, the fixer and the monitor are written in Python and run as one LangGraph workflow that stops for approval. The gateway is a small Go program without any libraries. A language model is optional and may only add notes to a finding. It can't change a result.</p>
        <p>The checks in this run used small stand-in services on the real ports, not the payment services themselves. The buttons on this page replay that run. Nothing is scanned from your browser.</p>
        <p><a href={repository}>Read the source</a> or try <a href="https://perumallasg2.github.io/event-driven-payment-platform/">the payment platform it was run on</a>.</p>
      </div>
    </section>
  );
}

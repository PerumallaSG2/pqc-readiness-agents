import { Handshake } from './components/Handshake';
import { Limits } from './components/Limits';
import { Recorder } from './components/Recorder';
import { Run } from './components/Run';

const REPOSITORY = 'https://github.com/PerumallaSG2/pqc-readiness-agents';

export function App() {
  return (
    <>
      <a className="skip" href="#main">Skip to the page</a>
      <header className="wrap top">
        <strong>PQC Readiness Agents</strong>
        <nav aria-label="Page"><a href="#handshake">Handshakes</a><a href="#run">A real run</a><a href="#limits">Limits</a><a href={REPOSITORY}>Source</a></nav>
      </header>
      <main id="main">
        <Recorder />
        <Handshake />
        <Run />
        <Limits repository={REPOSITORY} />
      </main>
      <footer><div className="wrap"><span>Built by Gopi Perumalla</span><a href={REPOSITORY}>Source code</a></div></footer>
    </>
  );
}

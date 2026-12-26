# The page

Explains post-quantum TLS and replays a recorded run of the tool. It runs in the browser and scans nothing.

- `src/data/run.json` is the output of a real run, made by `scripts/from_run.py`. Nothing in it is typed in by hand.
- `src/lib/handshake.ts` decides which connections work. Its tests hold the results of real handshakes with the gateway.
- `src/lib/recording.ts` says when a recording can be read. The year a quantum computer exists is the visitor's guess.

```bash
npm install
npm run dev      # http://localhost:5173
npm test
npm run build
```

A push to `main` publishes the page through `.github/workflows/web.yml`, once the repository is public and Settings >
Pages > Source is set to GitHub Actions.

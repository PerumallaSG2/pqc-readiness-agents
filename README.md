# PQC Readiness Agents

**[See it in the browser](https://perumallasg2.github.io/pqc-readiness-agents/)**: why recorded traffic matters, which
handshakes get through, and a replay of the run below. ([How the page is made](web))

Three agents that take a service from "readable today, or recordable for a future quantum computer" to quantum-safe TLS,
and keep checking that it stays that way.

| Agent | What it does |
|---|---|
| **Scanner** | Finds every exposed port and route, and the cryptography behind it: plaintext, RSA/ECC, old TLS, weak hashes. Can check running services with real TLS handshakes. Writes a [CycloneDX](https://cyclonedx.org/capabilities/cbom/) crypto inventory (CBOM). |
| **Fixer** | Plans the changes, waits for approval, and applies them to a copy. Puts a quantum-safe TLS gateway in front of HTTP services and closes the old open ports. |
| **Documenter and monitor** | Writes what changed, why, what could break and how to undo it. Then keeps testing every endpoint and raises an alert if one gets weaker. |

They run as one [LangGraph](https://github.com/langchain-ai/langgraph) workflow with a stop for human approval:

```mermaid
flowchart LR
    scan[Scan] --> explain["Explain<br/>(optional model)"] --> plan[Plan] --> approve{{"A person approves"}}
    approve --> fix[Fix a copy] --> verify[Scan again] --> document[Document]
    document -.-> monitor[Monitor, until stopped]
```

## Why

Traffic with a classical key exchange (RSA, ECDH) can be recorded today and decrypted once a large quantum computer
exists ("harvest now, decrypt later"). NIST IR 8547 (October 2026) deprecates RSA and elliptic-curve cryptography after
2030 and disallows it after 2035. Java only got post-quantum TLS in JDK 27 ([JEP 527](https://openjdk.org/jeps/527),
September 2026) and in the 25.0.5 update, so a service on Java 21 can't do it by itself. A gateway in front of it can.

## Result on a real project

Run on December 26, 2026 against my
[event-driven payment platform](https://github.com/PerumallaSG2/event-driven-payment-platform) at commit `9902f0a`
(4 Spring Boot services, Kafka, PostgreSQL; Java 21):

| | Before | After |
|---|---:|---:|
| Critical problems | 7 | 0 |
| Ports open to other machines without encryption | 7 | 0 |
| Public HTTP services with quantum-safe TLS only | 0 of 3 | 3 of 3 |

The live checks used small stand-in services on the real ports, not the Spring services themselves. A client with
X25519MLKEM768 got through. Clients offering only X25519 or P-256 were refused. After loosening the gateway on purpose,
and after stopping it, the monitor raised an alert.

Kafka, PostgreSQL and the Java upgrade still need a person. The plan lists the exact steps for each.

## Try it

Needs Python 3.11+, Go 1.27.5+ and openssl. Everything runs locally and is free.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[semgrep]'
(cd gateway && go build -o ../bin/pqgate .)

pqc-agents run ../my-service            # scan and plan, changes nothing
pqc-agents approve <run> --all          # or --ids <id> <id>; changes a copy in runs/<run>/fixed/my-service
```

Start your services from the changed copy (or `python examples/stub_services.py 127.0.0.1 8081 8083 8084` as stand-ins),
then the gateway as described in `pqc/START-GATEWAY.md` in the copy, and check the result:

```bash
pqc-agents verify <run> --host <LAN address of this machine>
pqc-agents monitor <run> --host <LAN address> --gateway-metrics http://127.0.0.1:9464/metrics
pqc-agents rollback <run>
```

The monitor has a status page and Prometheus metrics on http://127.0.0.1:9465, and can send alerts to a webhook.

## Where the language model fits

Findings, severities, plans and fixes come from code, so the same input always gives the same result. A model is
optional and may only add a short note to a finding, for example with `--model ollama:<model>` (local, free) or
`--model bedrock:<model id>` (AWS; sends the findings there). Scanned code is untrusted text. A comment that tries to
instruct the model can spoil a note, but can't hide a finding or change a fix.

## Design choices

- **A gateway instead of changing each service.** It works for any language and any Java version, and can be removed
  again. The last hop on the same machine stays plain HTTP, so the service must listen on loopback only.
- **Hybrid, not pure ML-KEM.** X25519MLKEM768 stays safe if either half holds, and it's what browsers and OpenSSL 3.5+
  already use.
- **A handshake probe that needs no crypto library.** It sends a TLS 1.3 ClientHello without a key share, and the
  server's answer names the group it chose. A second hello with only classical groups shows if the server falls back.
- **"Protected" needs a live check.** Without one, the report says "configured, not verified live".
- **The original is never edited.** Fixes go into a copy, with diffs and a rollback.

## Limits

- It can't detect or block a quantum computer. Recording traffic leaves no trace on the server. What it proves is which
  key exchange each connection used, and that classical-only clients are refused.
- Certificates are still classical (ECDSA). Forging one needs a quantum computer at the time of the connection, so
  recorded traffic stays safe, but ML-DSA certificates are the next step once CAs issue them.
- Refusing classical clients locks out older ones, Java before 25.0.5 included. `allow_classical` in `gateway.json` allows
  a transition period, and the monitor reports it as weaker.
- The gateway handles HTTP only. It adds no authentication.
- Source code rules cover Java. Config checks cover Spring, Docker Compose, nginx, sshd and PEM files.

## Running the gateway for real

It checks the certificates of the services behind it (mutual TLS), picks up a renewed certificate without a restart, and
drains before it stops, so two of them behind a load balancer can be replaced without losing a request.
[Settings and metrics](gateway/README.md).

Every [release](https://github.com/PerumallaSG2/pqc-readiness-agents/releases) has binaries for Linux and macOS, a list
of their contents (SBOM) and a signed statement of where they were built. [How to check it](SECURITY.md).

## Tests

```bash
pip install -e '.[dev,semgrep]' && pytest && ruff check .
(cd gateway && go vet ./... && go test -race ./...)
```

They use real TLS handshakes between Python, Go and Node.

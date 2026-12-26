"""The files that are added next to the project so a person can start the gateway."""

from __future__ import annotations

import json

FOLDER = "pqc"
CONFIG = f"{FOLDER}/gateway.json"
# In a gateway action only: ids of the edits it depends on. Not written to gateway.json.
REQUIRES = "requires_edits"
CERT_SCRIPT = f"{FOLDER}/make-dev-cert.sh"

_CERT_SCRIPT = """\
#!/bin/sh
# Makes a self-signed certificate for trying out the gateway. FOR DEVELOPMENT ONLY.
#
# The key is ECDSA P-256, which is a classical algorithm. That is acceptable for now: the certificate only proves who
# the server is, at the moment of the connection. What protects recorded traffic is the key exchange, and that is
# hybrid (X25519MLKEM768). Browsers and most CAs don't accept post-quantum (ML-DSA) certificates yet.
#
# Usage: ./make-dev-cert.sh [more DNS names]
set -eu
cd "$(dirname "$0")"
umask 077

if [ -e dev-key.pem ] || [ -e dev-cert.pem ]; then
  echo "dev-key.pem or dev-cert.pem already exists; delete them first to make new ones" >&2
  exit 1
fi

names="DNS:localhost,IP:127.0.0.1,IP:::1"
for name in "$@"; do
  names="$names,DNS:$name"
done

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 30 \\
  -subj "/CN=pqgate development only" -addext "subjectAltName=$names" \\
  -keyout dev-key.pem -out dev-cert.pem
chmod 600 dev-key.pem
chmod 644 dev-cert.pem
echo "Wrote dev-cert.pem and dev-key.pem. Never use them in production."
"""

_GUIDE = """\
# Start the gateway

`gateway.json` holds one route per service. Each route listens on its own port with TLS 1.3 and accepts only the hybrid
key exchange X25519MLKEM768. It passes requests on to the service on 127.0.0.1.

1. Build `pqgate` in the `gateway/` folder of pqc-readiness-agents: `go build -o pqgate .`
2. Make a development certificate: `./pqc/make-dev-cert.sh`. For real use, set `cert_file` and `key_file` in
   `gateway.json` to a certificate from your CA.
3. Restart the services, so they listen on 127.0.0.1 only.
4. Check the configuration, then start the gateway on the same machine:
   `pqgate -config pqc/gateway.json -check` and `pqgate -config pqc/gateway.json`

Test it with OpenSSL 3.5 or newer, using a `listen` port from `gateway.json`:

    openssl s_client -connect localhost:PORT -groups X25519MLKEM768 </dev/null   # connects
    openssl s_client -connect localhost:PORT -groups X25519 </dev/null           # is refused

Counters are at http://127.0.0.1:9464/metrics. A refused client shows up there with the best group it offered.

Good to know:

- Paths in `block_paths` answer 404. Service-to-service calls on this machine keep using the 127.0.0.1 ports.
- Older clients are refused on purpose. If one can't be updated yet, `"allow_classical": true` lets classical clients in
  on that route. Their traffic can then be recorded and decrypted later.
- Java clients need JDK 27, or JDK 25 from update 25.0.5. JDK 21 and 17 are refused.
- After renewing the certificate, send the process SIGHUP.
- You can change the files in this folder. A rollback keeps a changed one beside the original name, as
  `gateway.json.changed`.
"""

_GITIGNORE = "*.pem\n"

STATIC: dict[str, tuple[str, int]] = {
    CERT_SCRIPT: (_CERT_SCRIPT, 0o755),
    f"{FOLDER}/START-GATEWAY.md": (_GUIDE, 0o644),
    f"{FOLDER}/.gitignore": (_GITIGNORE, 0o644),
}


def config(routes: list[dict[str, object]]) -> str:
    content = {
        "cert_file": "dev-cert.pem",
        "key_file": "dev-key.pem",
        "admin_listen": "127.0.0.1:9464",
        "routes": routes,
    }
    return json.dumps(content, indent=2) + "\n"

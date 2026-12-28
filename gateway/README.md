# pqgate

A small TLS gateway that puts TLS 1.3 with the hybrid key exchange X25519MLKEM768 in front of HTTP services. The
services stay as they are. That helps where the service can't do it itself, for example on JDK 21.

```
go build -o ../bin/pqgate .
../bin/pqgate -config gateway.json -check   # only checks the config and certificate
../bin/pqgate -config gateway.json
```

```json
{
  "cert_file": "cert.pem",
  "key_file": "key.pem",
  "admin_listen": "127.0.0.1:9464",
  "routes": [
    {
      "endpoint_id": "payment-api:8081",
      "listen": "0.0.0.0:8481",
      "upstream": "http://127.0.0.1:8081",
      "allow_classical": false,
      "block_paths": ["/internal/"]
    }
  ]
}
```

The config is JSON only. Certificate paths start at the config file's folder. Unknown fields are an error.

| Field | Meaning |
| --- | --- |
| `allow_classical` | Also accept X25519 and P-256. TLS 1.3 is still required. Default: false. |
| `block_paths` | Path prefixes that answer 404. Encoded, doubled and dotted spellings are covered. |
| `allow_remote_plaintext_upstream` | Allow `http://` to another machine. Off, because that traffic would be unencrypted. |

Three settings for the whole gateway are optional:

| Field | Meaning |
| --- | --- |
| `upstream_tls.ca_file` | For `https://` upstreams with a private CA. The gateway then checks the service's certificate and accepts only X25519MLKEM768 on that hop too. |
| `upstream_tls.cert_file`, `key_file` | The certificate the gateway shows to the services (mutual TLS). |
| `drain_seconds` | After `SIGTERM`, `/healthz` answers 503 for this long while requests still work, so a load balancer can move clients to another gateway. |

A renewed certificate is picked up within 10 seconds, or at once with `SIGHUP`. If the new files don't work, the old
certificate stays in use and the log says so. After draining, open requests get up to 15 seconds to finish.
`pqgate -healthcheck -config gateway.json` asks a running gateway if it is healthy, for images without a shell.

## What it protects

- Traffic between client and gateway that is recorded today can't be decrypted later by breaking only X25519.
- A client that offers no hybrid group is refused with a `handshake_failure` alert, and is counted.
  Clients need for example OpenSSL 3.5, Go 1.24, JDK 27, or JDK 25 from update 25.0.5.

What it does not do: it does not check who the caller is, and the certificate is still a classical one. With an `http://`
upstream, the hop from the gateway to the service is unencrypted, so it must stay on the same machine.

## Metrics

`GET /metrics` and `GET /healthz` on `admin_listen`.

| Metric | Labels |
| --- | --- |
| `pqgate_handshakes_total` | `endpoint`, `group`, `result` (accepted or refused) |
| `pqgate_requests_total` | `endpoint`, `code` |
| `pqgate_upstream_errors_total` | `endpoint` |
| `pqgate_info` | `endpoint`, `listen`, `allow_classical` |

For a refused handshake, `group` is the best group the client offered and could have used. `none` means that no groups
were sent, or that it was not TLS. `X25519MLKEM768` with `refused` means the client itself gave up, most often because
it does not trust the certificate. A connection that closes without sending anything is not counted.

## Limits

A request body must arrive within 60 seconds and a response must be done within 120 seconds, so long-running streams are
cut off. WebSockets are not. There is no limit on the number of connections.

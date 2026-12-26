# zig-tls · Hardened Pure-Zig TLS 1.2 / 1.3 Client Plan

## Goal
Provide a single shared, zero-`libc`, zero-OpenSSL pure-Zig 0.17.1 TLS 1.2/1.3
client library for `zig-amqp`, `zig-postgres`, and `zg-backend` that closes the
security and interoperability gaps in `std.crypto.tls.Client` while preserving
cancelable `std.Io` socket ownership and fail-closed certificate verification.

## Architecture & Modules

| File | Responsibility |
| --- | --- |
| `src/trust.zig` | `TrustStore`: bounded (`<= 4 MiB`) PEM CA loader (`fromFile`, `fromDirectory`, `fromPem`, `fromSystem`, `fromEnv`), NUL-path rejection, non-empty bundle enforcement, `std.Io.RwLock` protection. |
| `src/x509.zig` | `Policy` & `verifyServerChain`: `@SECLEVEL=2` RSA `>= 2048`-bit floor, SHA-1/MD5 rejection, X.509 v3 `BasicConstraints` (`cA=true` + `pathLenConstraint`), `KeyUsage` (`keyCertSign`), `ExtendedKeyUsage` (`serverAuth`), RFC 6125 DNS + IP SAN verification, and out-of-order `TRUSTED_FIRST` chain builder (`<= 16` certs). |
| `src/client.zig` | Hardened pure-Zig TLS 1.3 + TLS 1.2 client (adapted from Zig 0.17.1 `std.crypto.tls.Client`): no `.no_verification` escape hatch, SHA-1 removed from `ClientHello` and verification, TLS 1.2 `ECDHE_ECDSA_*` cipher suites added (`AES_128_GCM`, `AES_256_GCM`, `CHACHA20_POLY1305`), RFC 7301 ALPN (`0x0010`) negotiation and strict server-choice validation, integrated with `x509.verifyServerChain`. |
| `src/session.zig` | Heap-allocated, move-safe `Session` wrapping `std.Io.net.Stream` via cancelable `Io.Batch` `net_read`/`net_write` adapters (compatible with `std.Io.Select` deadlines), serialized `write_mutex` for safe concurrent reader/writer threads (e.g. AMQP heartbeats), `closeNotify()`, and zero `libc`. |
| `src/root.zig` | Public API entrypoint re-exporting `TrustStore`, `x509`, `Client`, `Session`. |
| `tests/interop.zig` | Real OpenSSL 3 (`openssl s_server`) interoperability suite verifying 13 positive and adversarial cases (TLS 1.3 RSA/ECDSA, TLS 1.2 RSA/ECDSA, IP SAN, ALPN, bad CA, bad host, RSA-1024 rejection, non-CA intermediate rejection, wrong EKU rejection, out-of-order + expired-tail `TRUSTED_FIRST` chain, and cancelable deadline timeout). |

## Integration Sequence
1. **T1 (`zig-tls`)**: Implement `trust.zig`, `x509.zig`, `client.zig`, `session.zig`, `root.zig`, offline unit tests, and 13-case OpenSSL 3 interop suite; commit cleanly.
2. **T2 (`zig-amqp`)**: Replace broken `.no_verification` + dangling-pointer `Transport` TLS with `zig-tls` `Session` (`tls_ca_file`, `tls_server_name`), verify offline unit tests + live TLS RabbitMQ handshake/publish/consume/heartbeat; commit cleanly.
3. **T3 (`zig-postgres`)**: Add pure-Zig `zig-tls` backend (zero `libc` on `-Dtls=true`), verify `zig build ci` and live TLS PostgreSQL 16 verification; commit cleanly.

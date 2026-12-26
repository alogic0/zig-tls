# zig-tls

A hardened, zero-`libc`, pure-Zig 0.17.1 TLS 1.2 / 1.3 client library built for
`zig-amqp`, `zig-postgres`, and native Zig network services.

## Highlights
- **Zero C / OpenSSL dependencies** at runtime (`link_libc = false`).
- **Fail-closed verification** by design (no `.no_verification` escape hatch).
- **Hardened X.509 v3 policy** (`@SECLEVEL=2` RSA `>= 2048`-bit floor, SHA-1/MD5
  rejected, `BasicConstraints` `cA=true` + `pathLenConstraint`, `KeyUsage`
  `keyCertSign`, `ExtendedKeyUsage` `serverAuth`, DNS + IP SANs, out-of-order
  `TRUSTED_FIRST` chain resolution).
- **Full TLS 1.3 + TLS 1.2 RSA & ECDSA** (`ECDHE_ECDSA_*`, `ECDHE_RSA_*`,
  `AES_128_GCM`, `AES_256_GCM`, `CHACHA20_POLY1305`, `AEGIS_*`).
- **RFC 7301 ALPN** (`0x0010`) negotiation with strict server-selection checks.
- **Move-safe, cancelable `Session`** over `std.Io.net.Stream` (`Io.Batch`
  `net_read`/`net_write` compatible with `std.Io.Select` deadlines and
  concurrent reader/writer heartbeats).

## Build and test

```sh
zig build test
zig build test-interop
```

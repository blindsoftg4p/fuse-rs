# Fuse — Rust implementation

A port of the Node.js server to Rust. The browser client is unchanged: it still
encrypts every file with the Web Crypto API before uploading, so the server only
ever stores and serves ciphertext. Everything the client talks to is reimplemented
in Rust with the same URLs, JSON shapes, headers and database schema.

## What is the same

- **Database**: same `fuse.db` SQLite file, same `fuses` / `accounts` schema
  and the same incremental `ALTER TABLE` migrations. Either server can open a
  database the other created.
- **Wire protocol**: the same endpoints, multipart field names (`file`,
  `uploadId`, `chunkIndex`, `totalChunks`, `totalSize`, `originalName`,
  `expiresAt`, `maxDownloads`, `password`, `claimRequired`), the same v2 STREAM
  framing passthrough, the same `Content-Disposition` encoding, and the same
  JSON error bodies including `needsPassword`, `needsClaimCode`,
  `needsLogin` and `duplicate`.
- **Credentials**: owner revoke tokens are peppered HMAC-SHA-256 hex, claim codes
  are 16-char uppercase hex hashed with Argon2id (bare SHA-256 rows from older
  installs are still accepted), account logins are a peppered HMAC lookup plus an
  Argon2id verify, and session tokens are `base64url(accountId.expiresAt)` signed
  with HMAC-SHA-256. Tokens and hashes issued by either implementation work
  against the other.
- **Abuse controls**: the same per-address sliding windows, the same server-wide
  Argon2 concurrency gate with a bounded queue (503 when saturated), the same
  atomic `UPDATE` that reserves a download slot so concurrent downloads cannot
  overshoot `maxDownloads`, the same deferred unlink while a response is still
  streaming, and the same total-storage budget including in-progress chunked
  uploads.
- **Pages and headers**: the CSP, `nosniff`, `DENY`, `no-referrer`,
  `no-cache` and HSTS headers, plus the path-only `<base>` tag injected into
  each page so the same markup works at the root or under `FUSE_BASE_PATH`.

## Deliberate differences

- **HTTPS is a compile-time feature.** `aws-lc-rs` (rustls' default provider)
  needs a C toolchain and cmake to build. Plain HTTP needs neither, so TLS is off
  by default and enabled with `--features tls`:

  ```bash
  cargo build --release --features tls
  ```

  Without the feature, a configured `FUSE_SSL_CERT`/`FUSE_SSL_KEY` logs a warning
  and serves plain HTTP instead of silently pretending to be HTTPS.
- **`trust proxy` matching is narrower than `proxy-addr`.** Hop counts, `true`,
  `loopback`, `linklocal`, `uniquelocal`, exact addresses and CIDR ranges are
  honoured. As in the Node server, only a *named* trusted proxy (an address or
  range) lets the anonymous abuse limiters use `X-Forwarded-For`; a hop count or
  `true` keys them on the socket address, so a spoofed header cannot reset an
  upload or account-creation limit. The credential limiters (claim codes, share
  passwords, account logins) honour the header only when the direct peer is
  trusted by the rule: `true`, any hop count, or a matching named rule.
- **Chunked uploads are bounded by the total declared at start.** Each chunk is
  accepted only while the session's received bytes stay within that total, which
  was itself checked against the storage budget, and the session can never exceed
  it. Accounting is per chunk index, so a re-sent chunk replaces its size instead
  of counting twice; a session lost to a restart is rebuilt from its directory.
- **An unreadable `expires_at` means expired.** The Node server treats a value
  SQLite's `datetime()` cannot parse as "no expiry"; the Rust server treats it as
  expired, so the next access or cleanup pass blows the fuse and deletes the
  file. Uploads validate the column, so only rows damaged or edited outside the
  server can reach this path, and losing such a row is the fail-closed choice.
  The comparison runs in SQL for both the metadata gate and the atomic download
  reservation, so no stricter Rust parser can disagree with it.
- **The Rust server has no test-only module exports.** The Node server exposes
  helpers when imported; the Rust port is a binary with unit tests in each module.

## Layout

| Path | Contents |
| --- | --- |
| `src/main.rs` | Startup: config validation, state, cleanup timers, serving |
| `src/config.rs` | Every `FUSE_*` environment variable |
| `src/db.rs` | SQLite schema, migrations and queries |
| `src/security.rs` | HMAC, Argon2id, session tokens, ids, encodings |
| `src/time.rs` | UTC epoch seconds, `createdAt` and expiry formatting |
| `src/limits.rs` | Attempt trackers, request limiter, Argon2 gate |
| `src/ip.rs` | `trust proxy` resolution and base-path stripping |
| `src/error.rs` | JSON API errors |
| `src/state.rs` | Shared state and the storage budget |
| `src/routes/upload.rs` | Single-shot and chunked uploads |
| `src/routes/fuse.rs` | Metadata, revoke and download |
| `src/routes/account.rs` | Zero-knowledge account endpoints |
| `src/routes/pages.rs` | HTML entry points and `<base>` injection |
| `public/` | Unchanged browser client (Web Crypto, zero knowledge) |

## Building

Rust 1.94 or newer, which `Cargo.toml` declares as `rust-version`. Bundled
SQLite compiles a C library, so a C toolchain is needed (the MSVC Build Tools
workload on Windows, or a MinGW-w64 gcc). TLS additionally needs cmake.

```bash
cargo build --release
cp .env.example .env   # then set FUSE_TOKEN_PEPPER and FUSE_ACCOUNT_PEPPER
./target/release/fuse
```

The server reads the same `.env` and environment variables as the Node
implementation, serves `public/`, listens on `FUSE_PORT` (default `3000`) and
refuses to start with empty or placeholder peppers unless
`FUSE_ALLOW_INSECURE_DEFAULTS=true`.

## Testing

```bash
cargo test
```

The unit tests cover base-path and base-URL normalisation, CIDR and trusted-proxy
matching, session token signing and expiry, authenticator validation, expiry
validation, URI-component encoding, path stripping from original filenames, the
sliding-window trackers and the Argon2 gate.

Beyond the unit tests, the port was checked end to end against a running binary:
config, security headers and `<base>` injection; a single-shot upload, metadata
fetch, byte-exact download and revoke (including 410 after revoke and 403 for a
wrong owner token); a chunked upload start / chunk / complete round trip; and
account creation, duplicate detection, login, dashboard listing and rejection of an
invalid session.

TLS was not exercised: `cargo build --features tls` needs cmake, which was not
available on the machine this was developed on.

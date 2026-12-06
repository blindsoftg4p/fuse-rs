# Fuse (Rust port) — Security Audit

> **Status:** both findings below were fixed after this run (chunk sink bounded by
> the total declared at start; credential limiters require a trusted peer before
> honouring `X-Forwarded-For`). This report describes the audited ref `b6dc597`.

**Target:** `C:/fuserust`, source ref `b6dc597` plus the uncommitted Rust port (`src/`, `Cargo.toml`, `Cargo.lock`, `RUST.md`, `README.md`).
**Profile:** `standard` intent, **single reviewer**. This is a **partial pass**, not a clean-coverage run.
**Scope:** the Rust server (`src/`, `Cargo.toml`, `RUST.md`, `README.md`, `.env.example`) and the browser assets that the Rust binary serves (`public/`). The Node implementation was reviewed only as the parity baseline, and is covered by `SECURITY-AUDIT.md` and `security-audit2.md`.
**Method:** source-first review of every Rust module, followed by two bounded local reproductions against a scratch SQLite database and scratch upload directory, using the exact `target/debug/fuse.exe` and loopback/LAN access only. No deployed endpoint was contacted.

## How this run differs from the full workflow

The requested workflow expects hunter waves, Phase 3 candidates that a fresh verifier re-checks, Phase 5 fresh record verifiers, a coverage-critic pass and a `coverage-ledger.json`. **None of those ran.** This session has no sub-agent facility, so one reviewer performed reconnaissance, hunting and validation sequentially. Both skill validators also refuse to run on this host (`validate-findings.cjs` aborts with *"OS no-follow and nonblocking input protection is unavailable"* because `O_NOFOLLOW` does not exist on Windows). `findings.json` was therefore checked for syntax and against `report-schema.json`'s `oneOf` branches by an inline check (all required fields, no extra fields; **PASS**, 6 records), not by the shipped validator.

The local runs also used no OS-enforced sandbox: the binary ran from a scratch directory with a scratch database and upload directory, and was reachable only on a loopback/LAN listener. That is weaker than the skill's execution boundary, so treat both confirmed findings as *source-confirmed with bounded local reproduction*, and as still due for one independent verifier pass. Coverage is partial; the absence of a finding below is not evidence that a subsystem is clean.

## Posture

The port is generally careful: every query is parameterised, every path component derived from client input is either a server-generated nanoid or a validated integer, download slots are reserved with a single guarded `UPDATE`, the unlink is deferred while a response streams, Argon2 work runs through one concurrency gate, and the security headers, CSP and `<base href>` injection are all carried over. The gaps found are not in those areas; they are cases where the port implements the *documented* abuse controls on only some of the endpoints that need them.

| # | Severity | Finding | Boundary | Observed result |
|---|---|---|---|---|
| R1 | **High** | Chunked uploads write unbounded bytes past `FUSE_MAX_TOTAL_STORAGE_BYTES` | unauthenticated client → server disk | 1,048,641 bytes stored against a 65,536-byte budget; the identical single-shot upload was refused with `507` |
| R2 | **Medium** | Credential rate limiters honour `X-Forwarded-For` from any peer, even with a named trusted proxy | unauth. client → per-address lockout | 15 rotating-header logins from a non-loopback peer all returned `403`; 11 without the header returned 10 × `403` then `429` |

No `needs_validation` records.

---

## R1 — Chunked uploads bypass the total-storage budget (High)

**Where:** `src/routes/upload.rs`. `/api/upload/chunk` (`upload::chunk`, line 157; route at `src/routes/mod.rs:35`) is the only upload path with **no** `limit_upload_*` limiter and **no** `assert_storage_budget(...)` call. It validates the request's `totalSize` only through the per-request `validate_encrypted_upload_size` (line 180), which bounds a single chunk, and then renames the spooled chunk into `uploads/.chunks/<uploadId>/<chunkIndex>.part` (line 197) with no comparison against the bytes already written or the remaining budget.

**Lower-trust principal:** any unauthenticated network client that can reach the listener.

**Why the accounting misses it:** `/api/upload/start` does check the budget, but against the *client-declared* `totalSize` (line 119), and registers the session with that same value as its accounted bytes (line 137). Declaring `{"totalSize":1}` passes both, and `storage_usage` (`src/state.rs:86`) then counts 1 byte while the directory holds megabytes. `chunk` accepts a new `totalSize` field per request and never reconciles it, so the declared total is decoupled from the bytes on disk. Chunk directories are removed only after `FUSE_CHUNK_UPLOAD_TTL_HOURS` (default 24 h, line 758).

**Bounded reproduction** (scratch DB + scratch upload dir, loopback only):

```sh
FUSE_ALLOW_INSECURE_DEFAULTS=true FUSE_PORT=5099 FUSE_MAX_TOTAL_STORAGE_BYTES=65536 \
FUSE_UPLOAD_DIR=./uploads target/debug/fuse.exe      # from an empty scratch directory

curl -s -X POST localhost:5099/api/upload/start -H 'content-type: application/json' -d '{"totalSize":1}'
# -> {"chunkSize":33554432,"uploadId":"EpvajS2nj9R0RZ-o6QpQKXCi"}

head -c 1048576 /dev/urandom > chunk.bin
curl -s -F file=@chunk.bin -F uploadId=$ID -F totalSize=1 -F totalChunks=1 -F chunkIndex=0 \
     localhost:5099/api/upload/chunk
# -> 200 {"ok":true}

du -sb uploads/.chunks        # -> 1048641   (budget is 65536)
curl -s -F file=@chunk.bin localhost:5099/api/upload
# -> 507 {"error":"The server's storage budget is full. Please try again later."}
```

**Result:** 16× the configured budget was written and accepted while the database accounted 0 bytes, and the control that *does* work on `/api/upload` refused the same payload. Repeating the chunk request with new `chunkIndex` values keeps adding files (the chunk endpoint has no request limiter at all), so the operator's ceiling can be exceeded without bound until the 24-hour TTL or a cleanup pass, and inode growth is likewise unbounded. Actual exhaustion of the volume was *not* driven to completion — only the bounded overshoot above was observed.

**Impact:** the operator's explicit total-storage control is fully defeated by an unauthenticated client. Sustained writing can fill the upload volume and stop the shared service (the SQLite database lives on the same filesystem in the default layout). Priority: fix first — it is the only finding with an unbounded resource effect and no authentication or rate limit.

**Smallest source fix:** enforce the budget at the chunk sink, and count real bytes rather than the declared total. Track received bytes per session, reject a chunk whose size would exceed the `totalSize` declared at start, and call `assert_storage_budget(chunk_bytes, Some(&upload_id))` before the rename. Also apply the existing `limit_upload_*` limiter to `chunk`. Add a regression test that writes more than a tiny budget and expects `507`.

## R2 — Credential limiters trust `X-Forwarded-For` from any peer (Medium)

**Where:** `src/ip.rs`, `resolve_client_ip`. The `anonymous` key correctly applies the `trust proxy` restriction (line 32-38: only a `Named` rule whose peer matches, or the default peer key). The `requester` key — used by every credential limiter — takes the **first** `X-Forwarded-For` value whenever `trust_proxy` is anything other than `None` (`(_, Some(forwarded)) => forwarded.clone()`, line 28), so `Hop(n)` and `Named(...)` otherwise have no effect on it.

Consumers: claim-code attempts `format!("{}:{}", fuse.id, client.requester)` (`src/routes/fuse.rs:233`), password attempts (line 303-305), account login (`src/routes/account.rs:132`).

**Lower-trust principal:** an unauthenticated client that can reach the listener from an address that is *not* the configured trusted proxy (direct LAN/tailnet access, which is how this deployment is exposed on port 5000).

**Bounded reproduction** (`FUSE_TRUST_PROXY=loopback`, requests sent to the host's LAN address so the direct peer is `192.168.1.7`, not loopback):

```sh
FUSE_TRUST_PROXY=loopback ... target/debug/fuse.exe

# 15 logins, a different X-Forwarded-For each time
for i in $(seq 1 15); do curl -s -o /dev/null -w '%{http_code} ' -X POST \
  http://192.168.1.7:5099/api/account/login -H 'content-type: application/json' \
  -H "X-Forwarded-For: 10.9.0.$i" -d '{"authenticator":"AAA...A"}'; done
# -> 403 x15

# control: 11 logins without the header
for i in $(seq 1 11); do curl ... -X POST http://192.168.1.7:5099/api/account/login ... ; done
# -> 403 x10, then 429
```

**Result:** the header, not the peer, selected the limiter bucket. That contradicts the documented `trust proxy` semantics (`README.md:189`: "Prefer a trusted address such as `loopback` or your proxy's IP/subnet"), and it is a regression from the Node server's `req.ip`, which ignores `X-Forwarded-For` from a peer that does not match the named rule. The same header also flushes the bounded tracker maps (`MAX_TRACKED_KEYS` eviction), so a blocked key can be evicted while rotating.

**Impact:** per-address lockouts on password-protected share links, claim codes and account logins stop binding. The remaining ceiling is the server-wide Argon2 gate (4 active / 20 queued), which is the real rate limit, so this is a lockout bypass with a bounded total rate — hence medium, not high. The realistic target is an uploader-chosen share password (claim codes are 64-bit and account authenticators are 256-bit, both infeasible to guess).

**Smallest source fix:** apply the same peer check to `requester` that `anonymous` already applies — honour `X-Forwarded-For` only for `TrustProxy::Any`, or when the peer matches a `Named` rule, or within the hop distance — and keep both keys on the resolved address.

---

## Hardening notes (not vulnerabilities)

- **Chunk sessions are not bound to the client that started them.** `upload_id` is a 144-bit nanoid and every chunk path is otherwise validated, so this needs an id leak; it is not a boundary violation on its own. Binding the session to `client.anonymous` would still be cheap.
- **Declared-total accounting.** `register_chunk_session` stores the declared size as the session's `bytes`; counting actual received bytes would keep `storage_usage` honest even if the chunk path is fixed.
- **`/api/upload/start` checks the budget before the `await` that registers the session,** so concurrent starts can over-commit *accounted* bytes (not disk). `reserve_storage_budget` already exists; using it here would close that window.
- **Session tokens live in `sessionStorage`/`localStorage`** in the browser (`public/app.js`, `public/account.js`). With the strict CSP and no inline script this is acceptable; an XSS anywhere in the same origin would still expose a 30-day "remember me" token.

## Positive patterns worth keeping

- All SQLite access is parameterised; the only string interpolation is the constant column list.
- `normalize_original_name` strips path separators and control characters before storing/logging; the download header is percent-encoded and `HeaderValue`-validated.
- `reserve_download_slot` is a single guarded `UPDATE`, and `cleanup_fuse` defers the unlink while a body is streaming (`DownloadGuard`).
- Owner tokens are HMAC'd with a pepper and compared in constant time; session tokens are HMAC-signed and re-checked against the account row, so deleted accounts lose access immediately.
- Login runs Argon2 against a precomputed decoy when the lookup misses, so timing does not reveal which account numbers exist.
- `chunk_parser_limit`, the multipart field/part caps and the body limit disable-then-per-handler-limit pattern bound per-request memory.

## Coverage

| Area | State |
|---|---|
| `src/routes/mod.rs`, `pages.rs`, `security.rs`, `limits.rs`, `error.rs`, `db.rs` | reviewed; no confirmed issue |
| `src/routes/upload.rs` | reviewed; **R1** confirmed, two candidates rejected |
| `src/routes/fuse.rs`, `account.rs` | reviewed; **R2** confirmed via `src/ip.rs` |
| `src/config.rs`, `ip.rs`, `state.rs`, `main.rs` | reviewed |
| `public/*.js`, `*.html` | reviewed for DOM/HTML injection and token storage; no confirmed issue |
| Node implementation (`server.js`, `db.js`) | parity baseline only; already audited in `SECURITY-AUDIT.md` / `security-audit2.md` |
| `--features tls` build | **deferred** — cannot build here (no cmake); rustls configuration unverified |
| Dependency advisories (`cargo audit`) | **deferred** — not run |
| Deployment/proxy topology, TLS termination, multi-instance operation | **out of scope / not in source** |

No coverage-critic pass and no independent verifier pass ran, so this table is a single reviewer's map, not proof of clean coverage.

# Confirmed findings — reproduction detail

Both reproductions used the exact `target/debug/fuse.exe` built from this tree, started from an empty scratch directory so the SQLite file and `uploads/` it writes are disposable. No deployed endpoint was contacted and the running instance on port 5000 was not touched.

---

## R1 — Chunked uploads bypass `FUSE_MAX_TOTAL_STORAGE_BYTES` (High)

### Trace

1. `src/routes/mod.rs:35` — `/api/upload/chunk` is registered with `post(upload::chunk)`. No limiter is layered on it (only `DefaultBodyLimit::disable()` and the optional timeout).
2. `src/routes/upload.rs:157` — handler entry. It calls `log_upload_start`, reads `chunk_parser_limit` (`chunk_size + 1 MiB`, line 163), then `receive_form(...)`, which caps only *this* chunk.
3. `src/routes/upload.rs:170` — `uploadId` comes from the multipart fields and is validated by `chunk_upload_dir` (line 771: 16–64 chars of `[A-Za-z0-9_-]`), which is correct.
4. `src/routes/upload.rs:180` — the per-request `totalSize` is checked only by `validate_encrypted_upload_size`, i.e. against `FUSE_MAX_FILE_SIZE + 1 MiB`; it is never compared with the size declared at `start` and never with the bytes already stored.
5. `src/routes/upload.rs:197` — the chunk is renamed to `{chunkIndex}.part` with no budget check. Any index below the request's own `totalChunks` is accepted, so one session can create unbounded files.

### Why the accounting does not catch it

`/api/upload/start` calls `assert_storage_budget(&state, total_size, None)` (line 119) against the **client-declared** size and then registers the session with that same number as its `bytes` (line 137). `storage_usage` (`src/state.rs:86`) sums live fuse rows plus each in-flight session's *declared* bytes, so a session that declares 1 byte accounts 1 byte while its directory holds megabytes. `FUSE_CHUNK_UPLOAD_TTL_HOURS` (default 24 h, cleanup at line 758) is the only thing that eventually removes the bytes.

### Reproduction (bounded, loopback, scratch DB)

```sh
cd "$(mktemp -d)"
FUSE_ALLOW_INSECURE_DEFAULTS=true FUSE_PORT=5099 FUSE_MAX_TOTAL_STORAGE_BYTES=65536 \
  FUSE_UPLOAD_DIR=./uploads /path/to/target/debug/fuse.exe &

curl -s -X POST localhost:5099/api/upload/start -H 'content-type: application/json' \
     -d '{"totalSize":1}'
# {"chunkSize":33554432,"uploadId":"<24 chars>"}

head -c 1048576 /dev/urandom > chunk.bin
curl -s -F file=@chunk.bin -F uploadId=<id> -F totalSize=1 -F totalChunks=1 \
     -F chunkIndex=0 localhost:5099/api/upload/chunk
# 200 {"ok":true}

du -sb uploads/.chunks
# 1048641

# control: the single-shot path does enforce the same budget
curl -s -F file=@chunk.bin localhost:5099/api/upload
# 507 {"error":"The server's storage budget is full. Please try again later."}
```

The attacker holds no share link or account. Repeating step 5 with fresh `chunkIndex` values (and with new sessions after `FUSE_MAX_CHUNK_SESSIONS_PER_IP`) keeps writing; nothing on this path is rate-limited.

### Invariant

Bytes accepted under `uploads/.chunks` plus committed fuse sizes must stay below `FUSE_MAX_TOTAL_STORAGE_BYTES`, checked before data is written — which is what `/api/upload` already does and what `RUST.md:30` claims for chunked uploads.

### Fix and regression case

Track actual received bytes per session, reject a chunk that would push the session past its declared `totalSize`, and call `assert_storage_budget(chunk_bytes, Some(&upload_id))` before the rename; add `limit_upload_*` to the chunk route. Regression: start a session with `totalSize=1`, post a 1 MiB chunk against a 64 KiB budget → `507` (or `400` for the size mismatch), and `uploads/.chunks` stays under the budget.

---

## R2 — Credential limiters trust `X-Forwarded-For` from any peer (Medium)

### Trace

1. `src/ip.rs:19` — `resolve_client_ip` computes the two keys from the peer address and `X-Forwarded-For`.
2. `src/ip.rs:26-30` — `requester` is `peer_key` only for `TrustProxy::None`; for **any** other setting it is the header's first value. `Hop(n)` and `Named(...)` are not consulted.
3. `src/ip.rs:32-38` — `anonymous`, by contrast, honours the header only for a `Named` rule whose peer matches.
4. `src/routes/fuse.rs:233` — claim-code attempts are keyed on `fuse.id` + `client.requester`; line 303-305 does the same for passwords; `src/routes/account.rs:132` does it for logins.

### Reproduction (bounded, loopback/LAN, scratch DB)

```sh
FUSE_ALLOW_INSECURE_DEFAULTS=true FUSE_PORT=5099 FUSE_UPLOAD_DIR=./uploads \
  FUSE_TRUST_PROXY=loopback target/debug/fuse.exe &

# 15 attempts from the LAN address (not the trusted loopback peer), header rotated
for i in $(seq 1 15); do curl -s -o /dev/null -w '%{http_code} ' -X POST \
  http://<lan-ip>:5099/api/account/login -H 'content-type: application/json' \
  -H "X-Forwarded-For: 10.9.0.$i" -d '{"authenticator":"<43 chars>"}'; done
# 403 403 403 403 403 403 403 403 403 403 403 403 403 403 403

# control: same peer, no header
for i in $(seq 1 11); do curl ... http://<lan-ip>:5099/api/account/login ... ; done
# 403 403 403 403 403 403 403 403 403 403 429
```

Observed on this host: 15/15 accepted guesses with the header, versus a block on the 11th attempt without it. The same keys feed `/api/fuse/:id/download` (password and claim code), so the equivalent loop against a password-protected share link continues indefinitely at the Argon2 gate's rate.

### Invariant

`X-Forwarded-For` is honoured only when the direct peer is the configured trusted proxy. `README.md:189` documents `FUSE_TRUST_PROXY` as "Prefer a trusted address such as `loopback` or your proxy's IP/subnet", and the Node server's `req.ip` ignores the header from a peer that does not match that setting.

### Fix and regression case

In `resolve_client_ip`, compute one `forwarded_trusted` value (header only for `TrustProxy::Any`, or when `Named` matches the peer, or within `Hop(n)`) and derive both `requester` and `anonymous` from it. Regression: with `FUSE_TRUST_PROXY=loopback`, 11 requests from a non-loopback peer with distinct `X-Forwarded-For` values must still produce `429` on the 11th.

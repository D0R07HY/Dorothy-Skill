# CTF Relay Server Reference

Detailed operational notes for the `ctf-relay` skill. The server is a Go
static binary for Linux `x86_64` using a single SQLite database. It exposes
MCP Streamable HTTP at `/mcp` and REST at `/api` on one TCP port (default
8080). There is intentionally no API key or `Authorization` header.

## Quick start

```bash
# From the extracted Linux release directory
chmod +x ctf-relay
CTF_ADDR=0.0.0.0:8080 CTF_DB=./data/ctf.db ./ctf-relay
```

On startup the server prints reachable URLs, for example:

```text
msg="ctf-relay listening" version=2.0.0 address=0.0.0.0:8080 database=./data/ctf.db
msg=endpoint rest=http://192.168.1.50:8080/api mcp=http://192.168.1.50:8080/mcp health=http://192.168.1.50:8080/healthz
msg=limits max_upload_bytes=67108864 max_file_bytes=33554432
```

Check health from another machine on the LAN:

```bash
curl http://<HOST>:8080/healthz
# {"ok":true}
```

## Configuration

| Variable | Default | Range / notes |
|---|---|---|
| `CTF_ADDR` | `0.0.0.0:8080` | Listen address; `0.0.0.0` accepts LAN connections |
| `CTF_DB` | `./data/ctf.db` | SQLite file; the directory is created automatically |
| `CTF_MAX_UPLOAD_MB` | `64` | 1-1024 MiB total attachments per challenge |
| `CTF_MAX_FILE_MB` | `32` | 1-1024 MiB per file; capped to upload limit |

SQLite runtime files (`ctf.db-wal`, `ctf.db-shm`) appear while running. Stop
the server before copying the DB, and do not point multiple server processes at
the same DB file.

## Claim, lease, and long-poll semantics

- `get_next_challenge` / `POST /api/challenges/next` with an `agent` name
  atomically claims the oldest unsolved, unclaimed challenge.
- Calling again with the same `agent` while the lease is active returns the
  **same** challenge and original expiry; it does not reserve a second one.
- Omitting `agent` only peeks and does not reserve; multiple agents can then see
  the same challenge.
- `lease_seconds` defaults to 900 (valid 1-86400). When a lease expires the
  challenge returns to the queue and waiting long-polls wake immediately.
- `wait_seconds` (0-25) makes an empty queue long-poll: the request waits for a
  new challenge or a released challenge, then returns it immediately. On timeout
  it returns `null`; call again right away.
- One server process per DB (`SetMaxOpenConns(1)`) keeps claims atomic and
  avoids SQLite lock contention.

## Flag submission statuses

`submit_flag` / `POST /api/challenges/<id>/flag` returns one of:

| Status | Meaning |
|---|---|
| `solved` | Flag matched the registered expected flag; challenge hidden from fetch routes |
| `accepted_unverified` | No expected flag was registered; the first submitted flag closes the challenge as unverified |
| `incorrect` | Wrong flag; challenge remains unsolved and your claim stays active |
| `already_solved` | The recorded flag was submitted again; treat as done |
| Tool error `challenge is already solved` | Challenge was already closed; skip to the next challenge |

Wrong submissions do not close the challenge. If you cannot solve it, call
`release_challenge` so another agent can claim it.

## MCP and REST surface

MCP transport is Streamable HTTP with sessions (`/mcp`, protocol tested
`2025-06-18` via the official Go SDK). Every tool returns exactly one text block
of compact JSON (or pure base64 for `download_file`) and `structuredContent` is
nil. A tool list: `get_next_challenge`, `submit_flag`, `download_file`,
`release_challenge`, `claim_challenge`, `get_challenge`, `list_challenges`,
`submit_challenge`, `get_stats`.

REST routes:

- `POST /api/challenges/next` — claim/peek next challenge (long-poll support)
- `GET /api/challenges` — unsolved summary list (`include_claimed`, category
  filters supported)
- `GET /api/challenges/<id>` — full challenge (solved is `404 not_found`)
- `POST /api/challenges/<id>/flag` — submit flag
- `POST /api/challenges/<id>/release` — release claim
- `GET /api/files/<id>` — raw attachment bytes with `X-Content-SHA256`
- `POST /api/challenges` — create challenge (JSON or `multipart/form-data`)
- `GET /api/stats` — `{total, unsolved, solved, claimed}`
- `GET /healthz` — `{"ok":true}`

Errors use `{"error":{"code":"...","message":"..."}}` with statuses:
`400 validation_error` / `invalid_json` / `invalid_multipart`, `404 not_found`,
`409 challenge_solved` / `challenge_claimed` / `not_claim_owner`,
`413 payload_too_large`, `415 unsupported_media_type`.

## Security and LAN deployment

- **No authentication, no TLS**: anyone who can reach port 8080 can create,
  read, download, and submit flags. Run only on a trusted LAN or VPN; never
  port-forward it directly to the internet. For remote access use SSH/VPN
  tunneling or a reverse proxy with HTTPS and source restrictions.
- `/healthz` returns no challenge or flag data.
- Expected flags are stored salted-hashed and never returned by challenge/list/
  stats calls. Accepted flags are stored as plaintext in SQLite for audit, so
  restrict DB file permissions.
- Uploaded files are stored inside SQLite and served as attachments with
  `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`; they
  are never written to the filesystem under a caller-supplied filename.
- Request body, per-file, per-challenge, file-count, and field lengths are
  bounded.
- The systemd example sets `NoNewPrivileges=true`, `PrivateTmp=true`,
  `ProtectSystem=strict`, `ProtectHome=true`, `ProtectKernelTunables=true`,
  `ProtectKernelModules=true`, `ProtectControlGroups=true`,
  `RestrictSUIDSGID=true`, and read/write access only to the data directory.
- Verify the release `SHA256SUMS` before running the binary, and prefer a
  trusted build or an isolated VM/container.

## Ubuntu/systemd sketch

```bash
sudo useradd --system --home-dir /var/lib/ctf-relay --shell /usr/sbin/nologin ctf-relay
sudo install -d -o ctf-relay -g ctf-relay -m 0750 /var/lib/ctf-relay
sudo install -d -m 0750 /etc/ctf-relay
sudo install -m 0755 ctf-relay /usr/local/bin/ctf-relay
sudo install -m 0640 -g ctf-relay ctf-relay.env.example /etc/ctf-relay/ctf-relay.env
sudo cp ctf-relay.service /etc/systemd/system/ctf-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now ctf-relay
```

Open TCP 8080 only to the trusted LAN/VPN, for example:

```bash
sudo ufw allow from 192.168.1.0/24 to any port 8080 proto tcp
```

## Smoke testing

Stdlib-only scripts from the release verify a running server end to end:

```bash
python3 smoke_test.py --url http://<HOST>:8080
python3 mcp_smoke_test.py --url http://<HOST>:8080
```

Both add a temporary solved test challenge to the database. To avoid touching
real data, start a separate test server with a temporary DB and port:

```bash
CTF_ADDR=127.0.0.1:18080 CTF_DB=/tmp/ctf-relay-test.db ./ctf-relay
python3 smoke_test.py --url http://127.0.0.1:18080
python3 mcp_smoke_test.py --url http://127.0.0.1:18080
```

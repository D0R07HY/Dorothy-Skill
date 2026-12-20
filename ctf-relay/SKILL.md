---
name: ctf-relay
description: Provides the CTF Relay workflow for receiving, solving, downloading attachments, and submitting flags for CTF challenges from a central relay server via MCP or REST. Use when multiple agents share a LAN CTF queue, or when the user asks to pull the next challenge from ctf-relay, submit a flag to a relay, release a challenge, or run the claim/solve/submit loop without burning tokens on already-solved tasks. Do not use it when solving a standalone local challenge; use solve-challenge or the matching category skill instead.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash, Python 3, and network access to the LAN CTF Relay server.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch Skill
metadata:
  user-invocable: "true"
  argument-hint: "[agent-name] [relay-url]"
  author: Dorothy-Skill contributors
---

# CTF Relay — Agent Guide

The central CTF challenge queue runs **MCP Streamable HTTP** at
`http://<HOST>:8080/mcp` and **REST** at `http://<HOST>:8080/api` on the same
port. There is no API key and no `Authorization` header.

## Core Rules

- Use a unique `agent` name (for example `solver-a`, `solver-b`) for every claim
  and flag submission.
- `get_next_challenge` / `POST /api/challenges/next` atomically returns the
  oldest unclaimed challenge, or the same challenge if your lease is still
  active. Omitting `agent` only peeks and does not reserve anything.
- When the queue is empty, pass `wait_seconds: 25` (max 25) so the request
  long-polls until a challenge arrives or the wait expires, then call again
  after `null` instead of polling rapidly.
- Responses are one compact JSON text block, with no duplicate
  `structuredContent` and no expected flag returned.
- Once you have a challenge, keep working on it until done; avoid calling
  `list_challenges` or `get_challenge` repeatedly while holding a claim.
- Solved challenges disappear from challenge-listing routes, but attachments
  remain downloadable if you know the `file_id`.
- Never guess flags and brute-force submissions: a wrong flag does not solve the
  challenge and your claim remains. If you truly cannot solve it, call
  `release_challenge` so another agent can take it.

## Standard Agent Loop

1. **Get a challenge** — call tool `get_next_challenge` with
   `{"agent": "<name>", "lease_seconds": 900, "wait_seconds": 25}`.
   - Returns a challenge object (`id`, `title`, `description`, `category`,
     `difficulty`, `connection_info`, `metadata`, `files`, `claim`) -> step 2.
   - Returns `null` -> call again immediately (long-poll does the waiting).
   - REST equivalent: `POST /api/challenges/next` with the same body.
2. **Download attachments** — each item in `files` has `id` and `name`.
   - MCP: `download_file` with `{"file_id": "<id>"}` returns one text block of
     pure base64 (no JSON wrapper); decode it yourself.
   - REST: `GET /api/files/<id>` returns raw bytes with
     `Content-Disposition: attachment` and an `X-Content-SHA256` header.
3. **Solve the challenge** using your environment tools and the matching
   `ctf-*` skill (`/ctf-web`, `/ctf-pwn`, `/ctf-crypto`, `/ctf-reverse`,
   `/ctf-forensics`, `/ctf-cloud`, `/ctf-misc`, `/ctf-osint`, `/ctf-malware`,
   `/ctf-ai-ml`). Follow `solve-challenge` triage and verification rules.
4. **Submit the flag** — call `submit_flag` with
   `{"challenge_id": "<id>", "flag": "<flag>", "agent": "<name>"}`.
   - `{"status":"solved"}` -> done; return to step 1.
   - `{"status":"accepted_unverified"}` -> no expected flag is registered; the
     first submitted flag closes the challenge as unverified; return to step 1.
   - `{"status":"incorrect"}` -> not solved; the claim remains. Re-check, then
     retry or call `release_challenge` if you cannot proceed.
   - `{"status":"already_solved"}` -> duplicate submission of the recorded flag;
     treat as done.
   - Tool error `challenge is already solved` -> another agent finished it;
     skip to step 1.
5. **Release the challenge** (if abandoning it) — call `release_challenge` with
   `{"challenge_id": "<id>", "agent": "<name>"}`; result `{"released":true}`.

If you are unsure whether a claim survived a disconnect, call
`get_next_challenge` with the same `agent` name first; the server returns the
same challenge while the lease is still valid.

## All MCP Tools

| Tool | Purpose |
|---|---|
| `get_next_challenge` | Claim the next challenge / renew current claim; supports `wait_seconds` 0-25 |
| `submit_flag` | Submit a flag; returns `{"status":"..."}` |
| `download_file` | Download an attachment as pure base64 |
| `release_challenge` | Release a challenge you claimed |
| `claim_challenge` | Claim or renew a specific `challenge_id` (fails if claimed by another agent) |
| `get_challenge` | View a challenge by `challenge_id` (tool error if solved) |
| `list_challenges` | Summaries `{id,title,category,difficulty}` of unsolved challenges; hides claimed ones unless `include_claimed: true` |
| `submit_challenge` | Add a challenge (narrator/challenge author); returns `{"id":"..."}` |
| `get_stats` | `{"total":..,"unsolved":..,"solved":..,"claimed":..}` |

## Common REST Calls

All requests use JSON `Content-Type: application/json` except multipart
challenge creation and file downloads.

```bash
BASE=http://<HOST>:8080
AGENT=solver-a

# Get a challenge (long-poll up to 25 seconds)
curl -s -X POST "$BASE/api/challenges/next" -H "Content-Type: application/json" \
  -d "{\"agent\":\"$AGENT\",\"lease_seconds\":900,\"wait_seconds\":25}"

# Download an attachment
curl -s -OJ "$BASE/api/files/<file_id>"

# Submit a flag
curl -s -X POST "$BASE/api/challenges/<challenge_id>/flag" -H "Content-Type: application/json" \
  -d "{\"flag\":\"flag{...}\",\"agent\":\"$AGENT\"}"

# Release a challenge
curl -s -X POST "$BASE/api/challenges/<challenge_id>/release" -H "Content-Type: application/json" \
  -d "{\"agent\":\"$AGENT\"}"
```

Errors are `{"error":{"code":"...","message":"..."}}`:
`400 validation_error` / `invalid_json` / `invalid_multipart`, `404 not_found`,
`409 challenge_solved` / `challenge_claimed` / `not_claim_owner`,
`413 payload_too_large`, `415 unsupported_media_type`.

## Setup and Server Notes

The relay server itself is a single static Linux `x86_64` binary using SQLite.
Start it with:

```bash
CTF_ADDR=0.0.0.0:8080 CTF_DB=./data/ctf.db ./ctf-relay
```

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `CTF_ADDR` | `0.0.0.0:8080` | Listen address and port |
| `CTF_DB` | `./data/ctf.db` | SQLite database path |
| `CTF_MAX_UPLOAD_MB` | `64` | Total attachment size per challenge (MiB, 1-1024) |
| `CTF_MAX_FILE_MB` | `32` | Per-file limit (MiB, 1-1024, not above upload limit) |

Health check: `GET /healthz` returns `{"ok":true}`. For multi-agent LAN use,
set a unique agent name per agent and see [relay-server.md](relay-server.md)
for server hardening, long-poll details, and the flag status reference.

## Cautions

- `lease_seconds` is 1-86400 (default 900). If it expires, the challenge
  returns to the queue for other agents.
- The server is plain HTTP with no TLS by design: use it only on a trusted
  LAN/VPN; never expose it directly to the internet.
- Attachments can be large (default max 32 MiB per file). MCP downloads return
  base64, which burns context; when possible fetch raw bytes via
  `GET /api/files/<id>`.
- Do not fetch the whole challenge list or descriptions of challenges you are
  not working on.
- Do not install or run the relay binary from an untrusted source; verify its
  SHA-256 and ideally build/run it in an isolated VM or container.

## When to Pivot

- For a single local challenge bundle (no relay queue), use `/solve-challenge`.
- For the solving techniques themselves, load the matching `/ctf-*` skill.
- For parallel sub-agent coordination without a relay server, follow
  [subagent-playbook.md](../solve-challenge/subagent-playbook.md).

## Additional Resources

- [relay-server.md](relay-server.md) - Server setup, environment variables, long-poll/lease behavior, flag statuses, error codes, and LAN security notes for CTF Relay.

---
name: ctf-flag-alert
description: Provides the CTF Flag Alert workflow for sending confirmed flags to the Windows desktop notification app over its local HTTP API and for managing toast alerts, flag history, and duplicate detection. Use when the user asks to push a found flag to CTF Flag Alert, show a desktop toast for a solved challenge, configure the alert API endpoint/token, or review copied flag history. Do not use it as a required step in standard flag reporting; use ctf-flag-reporter for the canonical final answer format and this skill only when the desktop alert companion app is part of the workflow.
license: MIT
compatibility: Requires Windows (CTF Flag Alert Electron app running) or an HTTP client on the same LAN/VPN; the app needs Node.js 22.12+ and Electron, the API is plain HTTP with a Bearer token.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "true"
  argument-hint: "[challenge-name] [flag]"
  author: Dorothy-Skill contributors
---

# CTF Flag Alert — Agent Guide

CTF Flag Alert is an optional Windows desktop companion app that displays a
floating toast and keeps a copyable history when a flag arrives. It exposes a
local HTTP API at `POST http://<HOST>:7763/toast` protected by a Bearer token.

Use this skill only when the user asks for desktop flag alerts or wants to
integrate the alert app. For ordinary answer formatting always use
`/ctf-flag-reporter`.

## Core Rules

- **Preserve the exact flag.** Never normalize, lowercase, truncate, or add
  quotes; copy the candidate byte-for-byte from the verification step.
- **Do not send while suspected.** Only push a flag to the alert app after the
  flag is confirmed (or explicitly label it as suspected in `title`).
- **Keep the token private.** Do not paste the token into public logs, commits,
  chat outputs, or the flag text.
- **Use the configured API address.** `127.0.0.1` works from the same machine;
  use the receiver's private LAN/VPN IPv4 for another machine. Never expose the
  port to the public internet.
- **One alert per confirmed flag.** Duplicate alerts are detected by
  category + title + flag; use a meaningful challenge title rather than
  sending the same flag repeatedly.

## Find the API endpoint and token

Ask the user (or read from the app's menu tab "ส่ง Flag") for:

- `BASE`: e.g. `http://127.0.0.1:7763` or `http://192.168.1.50:7763`
- `TOKEN`: value from the app's "ส่ง Flag" tab / copy-curl box, or the file
  `data/toast-api-token` next to `main.js` on the receiver machine

If the app is running locally on Windows, the token file is:

```bash
cat data/toast-api-token
```

## Send a flag toast

```bash
BASE="http://127.0.0.1:7763"
TOKEN="<token-from-app>"

curl -s -X POST "$BASE/toast" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"flag":"flag{...}","title":"challenge-name","category":"web","duration":8000}'
```

- `flag` (required, non-empty string) — exact flag text
- `title` (optional string) — challenge name
- `category` (optional string) — web/pwn/crypto/forensics/rev/misc/osint/cloud
- `duration` (optional integer ms, `0` = stay until copied; omit to use receiver default)

Accepted response: `202 Accepted` with `{"ok":true,"queued":true}`.

Form-encoded alternative:

```bash
curl -s -X POST "$BASE/toast" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "flag=flag{...}" \
  --data-urlencode "title=challenge-name" \
  --data-urlencode "category=web"
```

## REST API summary

| Method | Path | Auth | Body / result |
|---|---|---|---|
| `POST` | `/toast` | `Authorization: Bearer <token>` | JSON or form; `202 {"ok":true,"queued":true}` |
| other | any | — | `401 Invalid bearer token`, `403 Private network required`, `404 Not found`, `405 POST required`, `413 Request body too large`, `415 JSON or URL-encoded form required`, `400 Invalid Toast fields` |

Limits: request body max 32 KiB, source must be a private/LAN IPv4 address
(`127.x`, `10.x`, `172.16-31.x`, `192.168.x`, `100.64-127.x`), and the server
listens on port `7763` by default (configurable in the app).

## Using the app

- Start on Windows: `npm ci` then `npm start` in the app folder (Electron
  downloads its runtime on first start; requires Node.js ≥ 22.12).
- The docked menu appears near the top edge; click the **CTF Flag Alert** bar
  to open it, drag it to dock to an edge, or hide to the system tray.
- Tabs cover **ประวัติ** (history with filters/copy/reshow), **ตั้งค่า**
  (settings), and **ส่ง Flag** (API toggle, port, LAN address selector, copy
  curl command).
- History keeps up to 200 entries; duplicates are marked **Flag ซ้ำ**.
- Data lives in `data/` next to `main.js`: `inbox/`, `processed/`,
  `rejected/`, settings/history JSON, `ctf-toast-flags.jsonl`, and
  `toast-api-token`. Treat `data/` as sensitive because it stores flags and the
  bearer token.

## Security cautions

- Plain HTTP without TLS: use only a trusted LAN or VPN; never port-forward
  port 7763 to the internet.
- Do not commit `data/`, `node_modules/`, logs, or the token file.
- The desktop app should be verified from a trusted source; this skill does
  not bundle or run the Electron app automatically.
- If the API is enabled, restrict Windows Firewall to the private profile and
  the port/receiver IPs you need.

## When to Pivot

- For the canonical final answer format (Thai labels, exact flag block,
  suspected vs confirmed), use `/ctf-flag-reporter`.
- For sourcing/claiming challenges from a central LAN queue, use `/ctf-relay`.
- For solving the challenge itself, load the matching `/ctf-*` category skill.

## Additional Resources

- [flag-alert-app.md](flag-alert-app.md) - CTF Flag Alert desktop app details: Electron architecture, API token/port setup, inbox queue flow, duplicate detection, data files, and hardening notes.

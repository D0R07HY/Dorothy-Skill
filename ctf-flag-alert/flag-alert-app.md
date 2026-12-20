# CTF Flag Alert App Reference

Technical notes for the optional Windows desktop companion (Electron app) that
backs the `ctf-flag-alert` skill. The app is a separate project; this document
describes its behavior and safe operating practices.

## What the app does

- Frameless, always-on-top **toast window** shows newly received flags with
  copy buttons and a category badge.
- A **docked menu** near the screen edge holds:
  - **ประวัติ (History)** — last 200 flags, filter, copy, reshow toast, delete,
    duplicate marker (`Flag ซ้ำ`), and copied state.
  - **ตั้งค่า (Settings)** — tray behavior, position reset, auto-dismiss timers.
  - **ส่ง Flag (Send Flag)** — API enable/disable, port, private IPv4 selector,
    and a ready-to-copy `curl.exe` command with the receiver token.
- A **tray icon** keeps the app available after hiding the bar.
- **HTTP API** on port 7763 (configurable) accepts new flags from the same
  machine or another private-LAN host.

## Technology stack

- Electron `45.8.2`, Node.js `>=22.12.0`, JavaScript CommonJS in `main.js`.
- `preload.js` exposes `window.ctfToastAPI` via `contextBridge`;
  `contextIsolation: true`, `nodeIntegration: false` on both windows.
- `toast-api.js` uses Node core `http`, `crypto`, `fs`, `path`, `os` and no
  external server dependency.
- Data is stored in `data/` next to `main.js`; the folder must be writable.
- The tray icon PNG is generated at runtime via `zlib` (no external image
  asset needed for the tray).

## HTTP API behavior

Endpoint: `POST http://<receiver-ip>:7763/toast`

Authentication:

- On first API start the app creates `data/toast-api-token` containing 64
  random hex characters (32 random bytes) with file mode `0600`.
- Every request must send `Authorization: Bearer <token>`; comparison uses
  `crypto.timingSafeEqual`.
- The server listens on `0.0.0.0:<port>` but rejects requests whose socket
  remote address is not in a private IPv4 range: `127.0.0.0/8`, `10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`.

Request validation:

- Only `POST /toast` is routed; other paths return 404 and other methods 405
  (`Allow: POST`).
- `Content-Type` must be `application/json` or
  `application/x-www-form-urlencoded` (parameters after `;` ignored).
- `Content-Length` and streamed body are capped at 32 KiB (413 if exceeded).
- Required field: non-empty string `flag`.
- Optional fields: string `title`, string `category`, integer `duration`
  (`0..2147483647` ms; `0` = stay until copied; omitted = receiver setting).
- Validation errors return `400 {"error":"Invalid Toast fields or request body"}`.

Queueing:

- Valid payloads are written atomically to `data/inbox/<timestamp>-<uuid>.json`
  via a `.tmp` file plus rename.
- The app polls/reads the oldest inbox file, shows the toast, then moves it to
  `processed/`; malformed files move to `rejected/` without blocking others.
- Response on success: `202 {"ok":true,"queued":true}`.

## Data directory layout

| Path | Contents |
|---|---|
| `data/inbox/` | queued JSON payloads waiting to be shown |
| `data/processed/` | payloads already turned into toasts |
| `data/rejected/` | malformed/no-flag payloads |
| `data/ctf-toast-settings-v3.json` | settings and menu position |
| `data/ctf-toast-history.json` | recent history (max 200 entries) |
| `data/ctf-toast-flags.jsonl` | append-only log of real flags (not cleared by Clear History) |
| `data/toast-api-token` | API bearer token (sensitive) |
| `data/electron-profile/` | Electron profile/cache |
| `data/diagnostics/` | old stdout/stderr diagnostics if any |

`data/` is gitignored in the app repo. Back up or delete it with the app
closed, and never publish it — it contains flags and the API token.

## Duplicate and copy handling

- Duplicate key = `(category, title, flag)`. Sending the same flag again with
  the same category/title marks the new toast and existing history entry
  `Flag ซ้ำ` without appending a new history/log entry.
- `flagKey`/history comparison happens in `main.js`; copied state and copied
  timestamps are persisted in history.
- The append-only `ctf-toast-flags.jsonl` keeps real flags for audit even
  after history is cleared; demo flags matching
  `FLAG{ctf_toast_demo_0[1-6]}` are not logged.

## Security review notes

Strengths:

- Context isolation and no Node integration in renderer windows.
- Random per-install token checked with constant-time comparison.
- Private-network source filter, method/path/content-type whitelist, 32 KiB
  body cap, atomic inbox writing, `Content-Disposition`-less JSON responses.
- Renderer uses `textContent` for flag/title/category; static icons alone use
  `innerHTML`, reducing XSS risk from API-supplied strings.

Gaps to keep in mind:

- **Plain HTTP, no TLS** — the bearer token and flags cross the LAN in
  cleartext. Use trusted LAN/VPN only; never expose port 7763 to the internet.
- **Windows file permissions**: `mode: 0o600` may not enforce strong ACLs on
  Windows; any process running as the same user can read the token and data.
- **`sandbox: false`** in Electron `webPreferences` — contextIsolation/nodeIntegration
  settings still protect the renderer, but enabling `sandbox: true` (if
  compatible with the preload) is a worthwhile hardening step.
- **No Content-Security-Policy meta tag** in the HTML windows, and the control
  UI references Google Fonts (`fonts.googleapis.com` / `fonts.gstatic.com`) —
  external network fetches and offline fallback; self-host/remove fonts for
  offline CTF use.
- **Plaintext flag logs** in `data/` (history + JSONL) are not encrypted.
- **No rate limiting** beyond body size; a token holder can spam toasts.
- **Windows-only desktop UI** (Electron tray/dock behavior); the HTTP API can
  be called from any OS on the same private network.
- **No LICENSE file** in the upstream repository (only `license: MIT` in
  `package.json`); verify licensing before redistribution.

## Running and smoke testing

Prerequisites on the receiver: Windows with Node.js 22.12+ and npm.

```cmd
npm ci
npm start
```

First start downloads the Electron runtime; the app opens its menu with the
API listening on port 7763 by default. Change the port in the **ส่ง Flag** tab
and click **บันทึกพอร์ต**; copy the generated `curl.exe` command there for the
exact token and a ready example. Health of the app is observable by sending a
test toast from the same machine:

```bash
curl -s -X POST http://127.0.0.1:7763/toast \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"flag":"FLAG{test}","title":"test","category":"misc","duration":3000}'
```

If Windows Firewall blocks a LAN sender, allow TCP 7763 only on the Private
profile and only for trusted local addresses.

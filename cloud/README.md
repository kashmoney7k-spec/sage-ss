# SageSS PIN dashboard (server)

Small Cloudflare Worker + D1 database. It serves the staff dashboard and stores scan reports.

- `worker.js` - the whole server: dashboard page, API, and the table setup.
- Staff key (`STAFF_KEY` secret) protects the dashboard and API. A read-only `VIEW_KEY` can view results only.
- Reports are scrubbed before they are stored (`scrubReport`): Windows user name, PC name, `C:\Users\<name>` paths, IP addresses, MAC addresses and email addresses become `[hidden]` / `[user]` / `[ip]` / `[mac]` / `[email]`. The server ignores `pc` and `user` from uploads and does not store IP addresses. The dashboard and report APIs never return `pc`, `username` or `ip`.
- Free scans are limited to 1 per PC and need a player login token. The PC ID is a SHA-256 hash of the Windows MachineGuid, stored in the D1 table `free_scans`. Player accounts are in the D1 table `players` (password stored as a PBKDF2-SHA256 hash with a salt, never in plain text).
- Player side needs only the PIN. A PIN works once and expires after 7 days.

## API

| Method | Path | Who | What |
|---|---|---|---|
| GET | `/` | anyone | Staff dashboard page |
| GET | `/api/pin?pin=CODE` | scanner | Is the PIN real and unused? |
| POST | `/api/upload` | scanner | Send `{pin, report, verdict, highs, warns, version}` (`pc`/`user` are ignored) |
| POST | `/api/player/register` | anyone | Make a player account `{username, password}`. Returns `{token}` |
| POST | `/api/player/login` | anyone | Log in `{username, password}`. Returns `{token}` |
| GET | `/api/free?mid=ID&token=TOKEN` | scanner | Does this PC still have its 1 free scan? |
| POST | `/api/free` | scanner | Send the free scan `{mid, token, report, verdict, highs, warns, version}`. Works once per PC ID |
| GET | `/api/pins` | staff key | List scans (no report text) |
| POST | `/api/pins` | staff key | Make a PIN, body `{note}` |
| GET | `/api/report?pin=CODE` | staff key | Full report of one scan |
| DELETE | `/api/pins?pin=CODE` | staff key | Delete a scan |
| GET | `/api/free-list` | staff key | List free scans (no report text) |
| GET | `/api/free-report?mid=ID` | staff key | Full report of one free scan |
| DELETE | `/api/free-scan?mid=ID` | staff key | Reset a PC so it gets its free scan again (player login is not changed) |

Staff key goes in the `x-staff-key` header.

## Deploy (with a Cloudflare account)

1. Create a D1 database named `sagess`.
2. Upload `worker.js` as a Worker script with a D1 binding named `DB` to that database.
3. Add the secret `STAFF_KEY` (at least 8 characters).
4. Turn on the `workers.dev` address. The dashboard is at `https://<worker>.<account>.workers.dev`.
5. Put that URL in `$script:PinServer` in `../SageSS.ps1` and push.

Set `SAGESS_SERVER` in the environment to point the scanner at a different server (used for local tests).

## Local test

`bun` runs the worker with a small D1 stand-in (`bun:sqlite`). Tests were run against this stand-in, not against Cloudflare itself.

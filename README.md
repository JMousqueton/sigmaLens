# SigmaLens

Upload log files, run Sigma rules against them in an isolated worker, and get a self-contained detection report
with a MITRE ATT&CK map. The raw logs and the event database are deleted right after each analysis. Only the
report is kept, for 90 days by default.

## What it does

- **Reads many log formats.** EVTX (also as XML or JSON), auditd, Sysmon for Linux, CSV, XML, JSON and JSONL, plain or inside zip, 7z, tar, gz and bz2 archives (nested up to 3 levels).
- **Runs Sigma rules safely.** Each analysis flattens its events into its own SQLite file, converts rules to SQL with pySigma, and runs them in a read-only, SELECT-only, time-limited sandbox.
- **Detection rules.** The latest SigmaHQ release (updated on a schedule), your own rules written in a form or as YAML (checked and testable before saving), and **correlation rules** that count or sequence events over time.
- **One self-contained report per analysis.** HTML with everything inlined and no network requests, light and dark by system setting, ATT&CK map, timeline, top lists, a filterable detection table, and a "What we saw" panel that says what the log contained when nothing triggered. Also JSON (schema in `docs/report.schema.json`), CSV, SARIF and an ATT&CK Navigator layer.
- **Multi-user.** Sign in with an emailed code or link (or a passkey), no passwords. Email addresses are stored encrypted and readable by admins only. Roles, quotas, API tokens, share links with an optional password, and an optional anonymous mode.
- **Email, only if you ask.** A message when an analysis finishes, and a reminder before a report is deleted. Both are per-user settings and never contain log data.

## Web interface

Single-page app in `sigmalens/web/` (no build step): light, dark and automatic themes, responsive with a bottom tab bar on phones, icons from the vendored Font Awesome Free (the CSP forbids CDNs).

| Page | What it is for |
|---|---|
| Analyse | Upload logs (chunked, resumable, with a warning before the size limit), pick a ruleset, optionally add your own rules and ask for an email when done |
| Reports | Your reports, their expiry, one-click share links |
| Rules | Catalogue with a switch between **Latest SigmaHQ**, **Hayabusa**, **My rules** and **All**; search and filters; a form to write, check, test and save your own rules |
| Account | Passkeys, API tokens, email notification settings |
| `/admin` | Admins from `SL_ADMIN_EMAILS` only (anyone else gets a 404): overview and warnings, users, jobs, rulesets with the update log and schedule, system details, audit log |

## Rules

- **Catalogue.** Every rule of the latest SigmaHQ and Hayabusa rulesets with its logic, ATT&CK links, references and false positives.
- **Your own rules.** Private to you. Write one in the form (title, level, ATT&CK tags, log source, conditions) or as YAML, press *Check* to see the SQL it becomes, and paste sample events to see which ones match before you save. Saved rules can be switched on or off and run in your analyses, alone or together with SigmaHQ.
- **Correlation rules.** Standard Sigma correlation (`event_count`, `value_count`, `temporal`, grouped by a field over a time window). Put the correlation and the rules it counts in one YAML file, or refer to SigmaHQ rules by name or id. They need a time column in the data (such as `SystemTime`); logs without one skip them with a reason in the report.
- **Hayabusa.** The `sigma/` folder of [Yamato-Security/hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules) (Detection Rule License 1.1) is kept up to date the same way, from its newest commit. Rules with a tag that has no namespace (a lone `sysmon`) lose that one tag, because pySigma rejects the whole rule over it. Hayabusa re-uses many SigmaHQ rule ids, so the **All** tab lists each id once. Set `SL_HAYABUSA_RULES=0` to stop following it.
- **Updates.** The web process checks SigmaHQ (and Hayabusa) every `SL_RULESET_UPDATE_DAYS` days and installs the newest rules (`SL_RULESET_CHANNEL`: the main branch by default, or the latest release). The admin Rulesets tab has an "Update to the newest now" button. Each check, success or failure, is in the admin update log. Every report records the ruleset name, version and content hash.

## Sources

SigmaLens ships no rules of its own. It downloads rule sets from public repositories on a schedule and keeps every version it installed, so a report can always name the exact rules it ran.

| Source | Repository | What it is | Rules (today) | Follows |
| --- | --- | --- | --- | --- |
| **SigmaHQ** | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | The reference Sigma rule set, community written and reviewed. Folders `rules`, `rules-emerging-threats` and `rules-threat-hunting`. Covers Windows, Linux, macOS, cloud, web and network log sources. | about 3,800 | The newest commit of `main`, or the latest release with `SL_RULESET_CHANNEL=release` |
| **Hayabusa** | [Yamato-Security/hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules) | Rules of the Hayabusa Windows event log tool, kept as Sigma in its `sigma/` folder. Mostly SigmaHQ rules rewritten per log source (a Sysmon copy and a Windows Security copy), plus rules only Hayabusa has. | about 4,800 | The newest commit, on the same schedule (`SL_HAYABUSA_RULES=0` turns it off) |
| **Your own rules** | the Rules page | Private to you. Written in a form or as YAML. | yours | - |

Both public sources are under the Detection Rule License 1.1 (see `LICENSE-NOTES.md`). They are installed side by side as separate rulesets; the admin Rulesets page has a tab for each.

**Choosing what an analysis runs.** The ruleset menu on the Analyse page offers each installed ruleset, **All rulesets** and your own rules. *All rulesets* takes the newest version of each source and merges them:

- A rule id found twice is run once.
- Rules with the same title and the same log source in two sources are run once, the earlier source's copy winning (SigmaHQ first). Hayabusa's Sysmon and Security copies of a SigmaHQ rule count as the same rule.
- The report names the merged ruleset and the version of each source it used.

**How rules meet your logs.**

- *Process creation.* A process-creation rule runs against Sysmon event 1 and also against Windows Security event 4688 (`NewProcessName`, `ParentProcessName`, `CommandLine`), so logs without Sysmon are covered.
- *Provider name.* EVTX events carry `Provider_Name` and `Provider_Guid`, which many rules test (for example event 1102, log cleared).
- *Counting rules.* Old Sigma rules of the form `selection | count(field) by group > N` are no longer valid Sigma. SigmaLens turns them into a correlation rule (`event_count` or `value_count`) over the rule's `timeframe`, or one hour when it has none. Rules that count *fewer than* N cannot be expressed this way and are skipped with a reason in the report.
- *What cannot load.* Rules pySigma cannot convert are listed with their reason in the report (for example unfilled placeholders or an unsupported modifier). Hayabusa rules lose a bare tag such as `sysmon` first, because pySigma rejects the whole rule over it.

## Architecture

```
 browser / CLI
      |  HTTPS
   +--v-----+       +--------------------------------------------+
   | proxy  |       |  web (FastAPI, sigmalens/routes/*)         |
   | Caddy  +------>|  auth, uploads (chunked), progress (SSE),  |
   +--------+       |  reports, rules, admin, background loop    |
                    |  (email, reminders, ruleset updates)       |
                    +----------+---------------------------------+
                               | job rows + files on shared volumes (no network between web and worker)
                    +----------v---------------------------------+
                    |  worker (no network, read-only rootfs)     |
                    |  extract -> flatten -> match -> report     |
                    |  finally: purge session dir, verify        |
                    +--------------------------------------------+

  /data/meta.sqlite         metadata only: users, sessions, jobs, reports, rulesets, rules, audit log
  /data/sessions/<uuid>/    uploads + events.sqlite + temp files. Exists only while analysing.
  /data/reports/<uuid>/     encrypted report files + wrapped key. Deleted after the retention period.
```

The code is split by area: `sigmalens/routes/` has one module each for auth, sessions, reports, rules (catalogue and personal rules), admin and the public share and app-shell routes; `sigmalens/api.py` only assembles them. Anything that needs the network or the mail server (email, ruleset updates) lives in `sigmalens/background.py`, in the web process, because the worker has neither.

## Quick start (local, no Docker)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m playwright install chromium          # only needed for the browser tests
.venv/bin/python -m pytest                               # full suite

export SL_DATA_DIR=$PWD/data SL_INSECURE_COOKIES=1
export SL_MASTER_KEY=$(.venv/bin/python -m sigmalens.cli genkey)    # keep it: reports cannot be read without it
export SL_IDENTITY_KEY=$(.venv/bin/python -m sigmalens.cli genkey)  # keep it: account hashes depend on it
export SL_EMAIL_SALT=$(.venv/bin/python -m sigmalens.cli genkey)    # keep it: stored addresses cannot be read without it
export SL_ADMIN_EMAILS=you@example.org SL_MAIL_BACKEND=dev          # dev: codes go to $SL_DATA_DIR/dev-outbox.jsonl
.venv/bin/python -m uvicorn --factory sigmalens.api:create_app --port 8000 &
.venv/bin/python -m sigmalens.worker &
open http://localhost:8000
```

Sign in with the admin address: the code is the last line of `data/dev-outbox.jsonl` (the dev backend never writes the address). The values can live in a `.env` (see `.env.example`).

`SL_INSECURE_COOKIES=1` is for plain-http local use only. Passkeys need HTTPS on a real host name; some password-manager extensions refuse them on plain `http://localhost`.

## Quick start (Docker Compose)

The compose files are written but **have not been run** in the environment they were authored in (no Docker there). Review them first.

```bash
cp .env.example .env     # set SL_MASTER_KEY, SL_IDENTITY_KEY, SL_EMAIL_SALT (python -m sigmalens.cli genkey), SL_ADMIN_EMAILS, SL_PUBLIC_URL and the SL_SMTP_* values
docker compose up --build
```

The worker runs with no network, a read-only root filesystem, all capabilities dropped, `no-new-privileges`, the default seccomp profile, and CPU, memory and PID limits. Session directories live on a dedicated volume. PostgreSQL for container deployments is planned, see `docs/postgresql-plan.md`.

## CLI

```bash
export SL_URL=https://sigmalens.example.org SL_TOKEN=sl_...          # token from the app (Account > API tokens; needs SL_API_TOKENS=admin or on on the server)
python -m sigmalens.cli upload --events ./logs --ruleset default --wait --out report.json
python -m sigmalens.cli rulesets-fetch [--source sigmahq|hayabusa] --ref <commit> [--file rules.tar.gz]   # on the server
python -m sigmalens.cli janitor                                                # on the server
python -m sigmalens.cli migrate-env [.env] [--dry-run]                         # one-off: rename old LL_ settings to SL_
```

## Configuration

All settings are environment variables, usually kept in a `.env` file (copy `.env.example`). Settings named `LL_...` (the old project name) are no longer read; if any are still set the app warns at startup. Rewrite an old file with `python -m sigmalens.cli migrate-env`.

| Variable | Default | Meaning |
|---|---|---|
| `SL_DATA_DIR` | `/data` | Root for metadata, sessions, reports and rulesets |
| `SL_MASTER_KEY` | none (required) | Base64 of 32 random bytes. Wraps each report's data key. `python -m sigmalens.cli genkey` |
| `SL_MASTER_KEY_PREVIOUS` | empty | Comma-separated older keys, so reports written before a rotation stay readable |
| `SL_ALLOW_UNENCRYPTED` | `0` | `1` lets the app start without a master key. Local development only |
| `SL_IDENTITY_KEY` | derived from `SL_MASTER_KEY` | Key for the account hash (HMAC-SHA256 of the email address, used to find an account) and, with `SL_EMAIL_SALT`, for address encryption. Pin it before rotating the master key, or every account hash changes |
| `SL_EMAIL_SALT` | none (required) | At least 16 characters. Salt for the key that encrypts stored email addresses (AES-256-GCM, key = HKDF of `SL_IDENTITY_KEY` and this salt). Pin it: changing it makes stored addresses unreadable (sign-in still works) |
| `SL_ADMIN_EMAILS` | empty | Comma-separated admin addresses. Hashed in memory at startup, never written to the database |
| `SL_ADMIN_EMAIL_HASHES` | empty | Same, as hashes (`python -m sigmalens.cli hash-email you@example.org`), so no address sits in config |
| `SL_ALLOWED_EMAIL_DOMAINS` | empty | Domains whose addresses may create an account by emailed code; `*` allows any domain. Empty means invited accounts and admins only |
| `SL_DEFAULT_ROLE` | `viewer` | Role of self-created accounts (`analyst` or `viewer`) |
| `SL_PUBLIC_URL` | `http://localhost:8000` | Public address of the app. Passkeys are bound to its host name |
| `SL_CODE_LIMIT` | `3` | Sign-in codes per address per 10 minutes |
| `SL_MAIL_BACKEND` | `smtp` | `smtp`, or `dev` (writes only the code to `dev-outbox.jsonl`; allowed only with `SL_INSECURE_COOKIES=1`) |
| `SL_SMTP_HOST`, `SL_SMTP_PORT`, `SL_SMTP_USER`, `SL_SMTP_PASSWORD`, `SL_SMTP_FROM`, `SL_SMTP_STARTTLS` | empty, `587`, empty, empty, empty, `1` | Mail server for sign-in codes |
| `SL_ANON_MODE` | `0` | `1` allows accounts-free analysis with strict rate limits; the report is reachable only by its secret link |
| `SL_INSECURE_COOKIES` | `0` | `1` drops the `Secure` cookie flag (plain http, local only) |
| `SL_TRUST_PROXY` | `0` | `1` trusts `X-Forwarded-For` from the reverse proxy for rate limiting |
| `SL_AUTH_SESSION_HOURS` | `12` | Login session lifetime |
| `SL_QUOTA_SESSIONS_PER_DAY` | `50` | Per-user analyses per rolling 24 hours |
| `SL_API_TOKENS` | `off` | Who may use API tokens (the CLI and scripts): `off` nobody (default), `admin` admins only, `on` every user. Applies when a token is created **and** each time one is used, so switching it off stops existing tokens too |
| `SL_RULESET_UPDATE_DAYS` | `7` | The web process checks SigmaHQ this often and installs newer rules. `0` turns it off. Failures are retried after a day and shown in the admin Rulesets tab |
| `SL_HAYABUSA_RULES` | `1` | Also follow Yamato Security's hayabusa-rules (newest commit, same schedule as SigmaHQ). `0` turns it off; an installed Hayabusa ruleset stays available |
| `SL_RULESET_CHANNEL` | `main` | What the update follows: `main` is SigmaHQ's newest commit (newest rules, the default), `release` is the latest tagged release (tested snapshots, usually weeks behind) |
| `SL_EXPIRY_REMINDER_DAYS` | `7` | Email people whose reports expire within this many days (if their reminder setting is on). `0` sends none |
| `SL_INACTIVE_USER_DAYS` | `100` | Non-admin accounts with no sign-in (or API token use) for this long are deleted with their reports, rules, passkeys and tokens. Admins are never removed. `0` keeps everyone |
| `SL_AUDIT_RETENTION_DAYS` | `365` | Audit-log and ruleset-log rows older than this are deleted. `0` keeps them forever |
| `SL_BACKGROUND` | `1` | `1` runs the email and scheduled-update loop inside the web process. Set `0` on extra web replicas (only one process needs it) |
| `SL_QUOTA_USER_RULES` | `100` | Personal Sigma rules per user |
| `SL_QUOTA_STORAGE_BYTES` | `1073741824` | Per-user stored report bytes |
| `SL_MAX_CHUNK_BYTES` | `8388608` | Upload chunk size |
| `SL_BUNDLED_RULES_DIR` | empty | Registers this directory as the `bundled` ruleset when none exists |
| `SL_MAX_REPORT_BYTES` | `41943040` | Global report size cap. Matched events are trimmed per detection to fit |
| `REPORT_RETENTION_DAYS` | `90` | Days a report is kept |
| `REPORT_INCLUDE_MATCHED_EVENTS` | `full` | `full`, `redacted` (field names plus an identifier allowlist) or `none` |
| `REPORT_MAX_EVENTS_PER_DETECTION` | `100` | Matched events stored per detection |
| `ORPHAN_GRACE_SECONDS` | `7200` | Age after which the janitor purges a session directory |
| `PURGE_RETRIES` | `3` | Purge attempts (exponential backoff) before `purge_failed` |
| `MAX_UPLOAD_BYTES` | `2147483648` | Total upload size per session |
| `MAX_UNCOMPRESSED_BYTES` | `10737418240` | Total extracted size per session (zip bomb guard) |
| `MAX_FILES` | `500` | Files per session, including archive members |
| `MAX_EVENTS` | `20000000` | Events per session |
| `MAX_DURATION_SECONDS` | `3600` | Analysis time limit, checked cooperatively |
| `SL_ZSCALER` | `0` | `1` when the server sits behind Zscaler TLS inspection (development). Outbound HTTPS (ruleset fetch) then also trusts the Zscaler root and relaxes Python's strict X.509 flag. Leave it `0` in production |
| `SL_ZSCALER_CA` | `certs/zscaler-root-ca.pem` | Zscaler root added to the current trust store when `SL_ZSCALER=1` |
| `SSL_CERT_FILE` | unset | CA bundle for outbound HTTPS (ruleset fetch), for proxies other than Zscaler. See `certs/README.md` |
| `SL_RELAX_X509_STRICT` | `0` | `1` clears only Python's strict X.509 flag, for TLS-inspection roots whose basicConstraints is not critical |
| `SL_URL`, `SL_TOKEN` | unset | Used by the CLI client |

Memory is limited by the container (`mem_limit`), not by the application.

## Benchmarks

`tools/bench.py` times the real pipeline (rule loading, ingest, matching, report) on synthetic logs of growing size. `tools/bench_duckdb.py` runs the same converted rules on SQLite and DuckDB side by side (DuckDB is not a dependency; install it elsewhere and point `PYTHONPATH` at it). On a synthetic Sysmon log with the full SigmaHQ ruleset, matching was 84% of the run at 100k events and 95% at 1M (about 11 minutes); DuckDB returned identical counts on every rule and was about 3.9 times faster at 500k events. Numbers depend on your machine and data.

## Rulesets and licences

Rules come from [SigmaHQ](https://github.com/SigmaHQ/sigma) under the Detection Rule License 1.1 (see `LICENSE-NOTES.md`). An admin can also fetch a specific commit or tag (`POST /api/v1/admin/rulesets/fetch`, the Rulesets tab, or the CLI) or import an archive offline. `tests/rules/` holds a few SigmaHQ rules (DRL) and one rule authored for the tests. `sigmalens/demo.py` holds authored demo rules.

## Documents

- `docs/report.schema.json`: JSON Schema of the report (version 1.0)

## Known limitations

Metadata lives in SQLite on a shared volume, so this runs on one host (PostgreSQL is planned, not built).

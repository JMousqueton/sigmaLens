# Security

SigmaLens parses hostile files and runs untrusted rules. Read `docs/threat-model.md` for the design and its gaps.

## Reporting a vulnerability

Send details privately to the maintainers (set the contact address for your deployment here before publishing). Please include the version, steps to reproduce and impact. Do not include real log data. Do not open a public issue for an unpatched flaw.

## Deployment checklist

- Terminate TLS at the reverse proxy. Keep `SL_INSECURE_COOKIES` unset.
- Generate `SL_MASTER_KEY` with `python -m sigmalens.cli genkey`, store it in a secret manager, back it up separately from the data, and never commit it. Losing it makes every stored report unreadable. Rotate by setting a new key and listing the old one in `SL_MASTER_KEY_PREVIOUS`.
- Run the worker with no network, a read-only root filesystem, no capabilities and resource limits (see `docker-compose.yml`, which is untested and needs review).
- Put the `sessions` volume on encrypted storage or tmpfs. Raw uploads are not encrypted by the application.
- Set `SL_ADMIN_EMAILS` (or hashes), `SL_PUBLIC_URL` and SMTP; have admins add a passkey; keep `SL_ANON_MODE=0` unless you need it. Set `SL_EMAIL_SALT`. Back up `SL_IDENTITY_KEY` and `SL_EMAIL_SALT` with the master key: without them stored addresses cannot be read.
- Pin and scan: `requirements.txt` is fully pinned, CI runs `pip-audit`, produces a CycloneDX SBOM and scans the image with Trivy. Pin the base image by digest in your registry build.
- Never log or screenshot report content in support tickets without checking it for personal data.

## What is in place

Passkeys (WebAuthn, user verification required) and emailed one-time code and link (single use, 10 minutes; the code is bound to the requesting browser and allows 5 tries; the link needs a Confirm click, so mail scanners cannot consume it; passkeys require a validated address), accounts found by a keyed hash of the email address, with the address stored only encrypted (AES-256-GCM, key from `SL_IDENTITY_KEY` + `SL_EMAIL_SALT`, admin-readable), hashed API and share tokens, CSRF protection, rate limits, role checks, security headers, a strict CSP on both the app and the report, sandboxed report viewing, a read-only SQL sandbox, validated archive extraction, envelope encryption of reports, and an audit log without content.

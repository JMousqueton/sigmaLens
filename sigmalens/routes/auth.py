"""auth routes."""
import json
import re
import secrets
import uuid
from datetime import timedelta

from fastapi import BackgroundTasks, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from .. import identity as ident
from .. import security as sec
from .common import APP_CSP, Principal


def register(app, api, d) -> None:
    s, c, limit, principal, need = d.s, d.c, d.limit, d.principal, d.need
    # ---------------- auth: passkeys and emailed one-time codes (no passwords, no stored addresses) ----------------
    from urllib.parse import urlparse

    from webauthn import (
        generate_authentication_options,
        generate_registration_options,
        options_to_json,
        verify_authentication_response,
        verify_registration_response,
    )
    from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
    from webauthn.helpers.cose import COSEAlgorithmIdentifier
    from webauthn.helpers.structs import (
        AuthenticatorSelectionCriteria,
        PublicKeyCredentialDescriptor,
        ResidentKeyRequirement,
        UserVerificationRequirement,
    )

    from .. import mail

    pub = urlparse(s.public_url)
    rp_id, origin = pub.hostname or "localhost", f"{pub.scheme}://{pub.netloc}"
    CODE_TTL, CODE_TRIES = 600, 5
    ident.key_bytes(s)  # fail at startup, not at first sign-in
    ident.email_key(s)
    # Admins come from the environment (.env), never from the database. Addresses are hashed in memory at startup.
    admin_hashes = set(s.admin_email_hashes) | {ident.email_hash(s, e) for e in s.admin_emails if ident.normalize(e)}

    def start_session(u, resp: Response) -> dict:
        token, csrf = sec.new_token(), sec.new_token()
        now = c.clock.now()
        c.store.execute("INSERT INTO auth_sessions VALUES (?,?,?,?,?)",
                        (sec.hash_token(token), u["id"], csrf, now.isoformat(),
                         (now + timedelta(hours=s.auth_session_hours)).isoformat()))
        c.store.execute("UPDATE users SET last_login_at=? WHERE id=?", (now.isoformat(), u["id"]))
        age = s.auth_session_hours * 3600
        resp.set_cookie("sl_session", token, httponly=True, secure=s.secure_cookies, samesite="strict", max_age=age, path="/")
        resp.set_cookie("sl_csrf", csrf, httponly=False, secure=s.secure_cookies, samesite="strict", max_age=age, path="/")
        resp.delete_cookie("sl_login", path="/")
        return {"user": {"id": u["id"], "role": u["role"]}, "csrf": csrf}

    def sweep() -> None:
        now = c.clock.now().isoformat()
        c.store.execute("DELETE FROM login_codes WHERE expires_at<?", (now,))
        c.store.execute("DELETE FROM challenges WHERE expires_at<?", (now,))

    class CodeReq(BaseModel):
        email: str = Field(max_length=254)

    @api.post("/auth/code/request", status_code=202)
    def code_request(body: CodeReq, req: Request, resp: Response, bg: BackgroundTasks):
        """Always answers 202 with the same body and timing, whether or not the address may sign in."""
        limit(req, "code", 10, 600)
        email = ident.normalize(body.email)
        if not email:
            raise HTTPException(422, "Enter a valid email address")
        eh = ident.email_hash(s, email)
        limit(req, "code-email", s.code_limit, 600, eh)
        sweep()
        u = c.store.one("SELECT * FROM users WHERE email_hash=?", (eh,))
        if u:
            allowed, role = not u["disabled"], u["role"]
        elif eh in admin_hashes:
            allowed, role = True, "admin"
        else:
            allowed, role = ("*" in s.allowed_email_domains or ident.domain(email) in s.allowed_email_domains), s.default_role
        rid, bind, code = str(uuid.uuid4()), sec.new_token(), f"{secrets.randbelow(10**8):08d}"
        link_token = sec.new_token()
        c.store.execute("INSERT INTO login_codes(id,bind_hash,link_hash,email_hash,code_mac,role,allowed,expires_at,email_enc) VALUES (?,?,?,?,?,?,?,?,?)",
                        (rid, sec.hash_token(bind), sec.hash_token(link_token), eh, ident.code_mac(s, rid, code), role, int(allowed),
                         (c.clock.now() + timedelta(seconds=CODE_TTL)).isoformat(), ident.encrypt_email(s, email) if allowed else None))
        if allowed:
            bg.add_task(mail.send_code, s, email, code, f"{origin}/api/v1/auth/link/{link_token}", CODE_TTL // 60)   # the address lives only in this task
        resp.set_cookie("sl_login", bind, httponly=True, secure=s.secure_cookies, samesite="strict", max_age=CODE_TTL, path="/")
        c.audit(eh[:12], "code_requested", "-")
        return {"ok": True, "expires_in": CODE_TTL}

    def finish_login(row):
        """Both the code and the link end here: the address is now proven, so mark it validated."""
        c.store.execute("UPDATE login_codes SET used=1 WHERE id=?", (row["id"],))
        now = c.clock.now().isoformat()
        u = c.store.one("SELECT * FROM users WHERE email_hash=?", (row["email_hash"],))
        if not u:
            uid = str(uuid.uuid4())
            c.store.execute("INSERT INTO users(id,email_hash,role,created_at,email_enc) VALUES (?,?,?,?,?)",
                            (uid, row["email_hash"], row["role"], now, row["email_enc"]))
            c.audit(uid, "user_created", uid)
            u = c.store.one("SELECT * FROM users WHERE id=?", (uid,))
        if not u["email_verified_at"] or (not u["email_enc"] and row["email_enc"]):
            # The address was just proven by the code or link: record that, and fill in the encrypted address
            # for accounts created before encryption existed or invited by an admin.
            c.store.execute("UPDATE users SET email_verified_at=COALESCE(email_verified_at,?), email_enc=COALESCE(email_enc,?) WHERE id=?",
                            (now, row["email_enc"], u["id"]))
            u = c.store.one("SELECT * FROM users WHERE id=?", (u["id"],))
        return u

    LINK_PAGE = ("<!DOCTYPE html><html lang=en><meta charset=utf-8><title>Confirm sign-in</title>"
                 "<meta name=viewport content='width=device-width,initial-scale=1'><script src=/static/theme.js></script>"
                 "<link rel=stylesheet href=/static/vendor/fa/css/fontawesome.min.css><link rel=stylesheet href=/static/vendor/fa/css/solid.min.css>"
                 "<link rel=stylesheet href=/static/app.css><body class=plain><main class=center><div class=card><div class=icon-badge><i class='fa-solid fa-envelope-circle-check'></i></div>"
                 "<h1>Confirm sign-in</h1><p class=muted>Press the button to sign in to SigmaLens on this device. "
                 "If you did not ask for this, close the page.</p><form method=post><button class='btn primary lg block'>"
                 "<i class='fa-solid fa-right-to-bracket'></i> Confirm and sign in</button></form></div></main></body></html>")
    GONE_PAGE = ("<!DOCTYPE html><html lang=en><meta charset=utf-8><title>Link expired</title>"
                 "<meta name=viewport content='width=device-width,initial-scale=1'><script src=/static/theme.js></script>"
                 "<link rel=stylesheet href=/static/vendor/fa/css/fontawesome.min.css><link rel=stylesheet href=/static/vendor/fa/css/solid.min.css>"
                 "<link rel=stylesheet href=/static/app.css><body class=plain><main class=center><div class=card><div class='icon-badge warn'><i class='fa-solid fa-hourglass-end'></i></div>"
                 "<h1>Link expired</h1><p class=muted>This link is invalid, already used or expired. Go back to SigmaLens and ask for a new code.</p>"
                 "<a class='btn primary lg block' href=/>Back to SigmaLens</a></div></main></body></html>")
    page_headers = {"Content-Security-Policy": APP_CSP, "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}

    def link_row(token: str):
        row = c.store.one("SELECT * FROM login_codes WHERE link_hash=?", (sec.hash_token(token),))
        if not row or row["used"] or not row["allowed"] or row["expires_at"] < c.clock.now().isoformat():
            return None
        return row

    @api.get("/auth/link/{token}", response_class=HTMLResponse)
    def link_page(token: str, req: Request):
        """A GET changes nothing, so link scanners (Proofpoint, M365 Safe Links) cannot consume the link."""
        limit(req, "link", 30, 60)
        if not link_row(token):
            return HTMLResponse(GONE_PAGE, 410, headers=page_headers)
        return HTMLResponse(LINK_PAGE, headers=page_headers)

    @api.post("/auth/link/{token}")
    def link_confirm(token: str, req: Request):
        limit(req, "link-confirm", 10, 60)
        row = link_row(token)
        if not row:
            return HTMLResponse(GONE_PAGE, 410, headers=page_headers)
        u = finish_login(row)
        c.audit(u["id"], "login", u["id"], "link")
        r = Response(status_code=303, headers={"Location": "/", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
        start_session(u, r)
        return r

    class CodeVerify(BaseModel):
        code: str = Field(max_length=16)

    @api.post("/auth/code/verify")
    def code_verify(body: CodeVerify, req: Request, resp: Response):
        limit(req, "code-verify", 20, 600)
        bad = HTTPException(401, "Invalid or expired code")   # one answer for every failure cause
        bind = req.cookies.get("sl_login")
        row = c.store.one("SELECT * FROM login_codes WHERE bind_hash=?", (sec.hash_token(bind),)) if bind else None
        if not row or row["used"] or row["attempts"] >= CODE_TRIES or row["expires_at"] < c.clock.now().isoformat():
            raise bad
        c.store.execute("UPDATE login_codes SET attempts=attempts+1 WHERE id=?", (row["id"],))
        code = re.sub(r"\s", "", body.code)
        if not row["allowed"] or not sec.safe_eq(ident.code_mac(s, row["id"], code), row["code_mac"]):
            c.audit(row["email_hash"][:12], "login", "-", "denied")
            raise bad
        u = finish_login(row)
        c.audit(u["id"], "login", u["id"], "code")
        return start_session(u, resp)

    def new_challenge(kind: str, user_id: str | None) -> tuple[str, bytes]:
        ch, cid = secrets.token_bytes(32), str(uuid.uuid4())
        c.store.execute("INSERT INTO challenges VALUES (?,?,?,?,?)",
                        (cid, bytes_to_base64url(ch), kind, user_id, (c.clock.now() + timedelta(seconds=300)).isoformat()))
        return cid, ch

    def take_challenge(cid: str, kind: str, user_id: str | None) -> bytes:
        row = c.store.one("SELECT * FROM challenges WHERE id=? AND kind=?", (cid, kind))
        c.store.execute("DELETE FROM challenges WHERE id=?", (cid,))   # single use, even when verification fails
        if not row or row["expires_at"] < c.clock.now().isoformat() or row["user_id"] != user_id:
            raise HTTPException(400, "Challenge expired, try again")
        return base64url_to_bytes(row["challenge"])

    def need_validated(req: Request) -> Principal:
        """A passkey can be added only after the account's email address was proven by the emailed code or link
        (users.email_verified_at), and only from a browser session. API tokens cannot enrol passkeys."""
        p = need(req)
        if p.via != "cookie":
            raise HTTPException(403, "Sign in with an emailed code or link in the browser to add a passkey")
        if not p.user["email_verified_at"]:
            raise HTTPException(403, "Validate your email address first, with the emailed code or link")
        return p

    @api.post("/auth/passkeys/register/options")
    def pk_reg_options(req: Request):
        p = need_validated(req)
        existing = c.store.all("SELECT id FROM passkeys WHERE user_id=?", (p.id,))
        cid, ch = new_challenge("reg", p.id)
        opts = generate_registration_options(
            rp_id=rp_id, rp_name="SigmaLens", user_id=p.id.encode(), user_name=f"account-{p.id[:8]}",
            user_display_name="SigmaLens account", challenge=ch,
            # ES256 and RS256 only: what every passkey provider supports. EdDSA (the library default, listed first)
            # is rarely supported and some providers fail on it instead of skipping it.
            supported_pub_key_algs=[COSEAlgorithmIdentifier.ECDSA_SHA_256, COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256],
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(r["id"])) for r in existing])
        return {"state": cid, "options": json.loads(options_to_json(opts))}

    class PkReg(BaseModel):
        state: str = Field(max_length=64)
        credential: dict
        name: str = Field("Passkey", min_length=1, max_length=60)

    @api.post("/auth/passkeys/register/verify")
    def pk_reg_verify(body: PkReg, req: Request):
        p = need_validated(req)
        ch = take_challenge(body.state, "reg", p.id)
        try:
            v = verify_registration_response(credential=body.credential, expected_challenge=ch, expected_rp_id=rp_id,
                                             expected_origin=origin, require_user_verification=True)
        except Exception:
            c.audit(p.id, "passkey_added", "-", "denied")
            raise HTTPException(400, "Passkey could not be verified") from None
        pid = bytes_to_base64url(v.credential_id)
        if c.store.one("SELECT 1 FROM passkeys WHERE id=?", (pid,)):
            raise HTTPException(409, "Passkey already registered")
        c.store.execute("INSERT INTO passkeys(id,user_id,public_key,sign_count,name,created_at) VALUES (?,?,?,?,?,?)",
                        (pid, p.id, bytes_to_base64url(v.credential_public_key), v.sign_count, body.name, c.clock.now().isoformat()))
        c.audit(p.id, "passkey_added", pid[:12])
        return {"ok": True}

    @api.get("/auth/passkeys")
    def pk_list(req: Request):
        p = need(req)
        return [dict(r) for r in c.store.all("SELECT id,name,created_at,last_used_at FROM passkeys WHERE user_id=? ORDER BY created_at", (p.id,))]

    @api.delete("/auth/passkeys/{pid}")
    def pk_delete(pid: str, req: Request):
        p = need(req)
        if not c.store.execute("DELETE FROM passkeys WHERE id=? AND user_id=?", (pid, p.id)).rowcount:
            raise HTTPException(404, "Not found")
        c.audit(p.id, "passkey_removed", pid[:12])
        return {"ok": True}

    @api.post("/auth/passkey/options")
    def pk_auth_options(req: Request):
        """Discoverable credentials: the browser offers the user's passkeys, so no identifier is typed."""
        limit(req, "passkey", 30, 60)
        sweep()
        cid, ch = new_challenge("auth", None)
        opts = generate_authentication_options(rp_id=rp_id, challenge=ch, user_verification=UserVerificationRequirement.REQUIRED)
        return {"state": cid, "options": json.loads(options_to_json(opts))}

    class PkAuth(BaseModel):
        state: str = Field(max_length=64)
        credential: dict

    @api.post("/auth/passkey/verify")
    def pk_auth_verify(body: PkAuth, req: Request, resp: Response):
        limit(req, "passkey-verify", 20, 60)
        ch = take_challenge(body.state, "auth", None)
        bad = HTTPException(401, "Passkey sign-in failed")
        cid = body.credential.get("id")
        row = c.store.one("SELECT p.*, u.disabled AS udis, u.email_verified_at AS uver FROM passkeys p JOIN users u ON u.id=p.user_id WHERE p.id=?",
                          (cid,)) if isinstance(cid, str) else None
        if not row or row["udis"] or not row["uver"]:
            c.audit("-", "login", "-", "denied")
            raise bad
        try:
            v = verify_authentication_response(credential=body.credential, expected_challenge=ch, expected_rp_id=rp_id,
                                               expected_origin=origin, credential_public_key=base64url_to_bytes(row["public_key"]),
                                               credential_current_sign_count=row["sign_count"], require_user_verification=True)
        except Exception:
            c.audit(row["user_id"], "login", "-", "denied")
            raise bad from None
        c.store.execute("UPDATE passkeys SET sign_count=?, last_used_at=? WHERE id=?", (v.new_sign_count, c.clock.now().isoformat(), cid))
        u = c.store.one("SELECT * FROM users WHERE id=?", (row["user_id"],))
        c.audit(u["id"], "login", u["id"], "passkey")
        return start_session(u, resp)

    @api.post("/auth/logout")
    def logout(req: Request, resp: Response):
        principal(req)
        old = req.cookies.get("sl_session") or req.cookies.get("ll_session")
        if old:
            c.store.execute("DELETE FROM auth_sessions WHERE token_hash=?", (sec.hash_token(old),))
        for name in ("sl_session", "sl_csrf", "ll_session", "ll_csrf"):   # ll_ : cookies from before the rename
            resp.delete_cookie(name, path="/")
        return {"ok": True}

    @api.get("/auth/me")
    def me(req: Request):
        p = principal(req, required=False)
        if not p:
            return {"user": None, "anon_mode": s.anon_mode}
        u = p.user
        n = c.store.one("SELECT COUNT(*) AS n FROM passkeys WHERE user_id=?", (u["id"],))["n"]
        return {"user": {"id": u["id"], "role": u["role"], "passkeys": n, "has_email": bool(u["email_enc"]),
                         "notify_done": bool(u["notify_done"]), "notify_expiry": bool(u["notify_expiry"]),
                         "api_tokens": d.tokens_allowed(u)},
                "csrf": p.csrf, "anon_mode": s.anon_mode,
                "limits": {"max_upload_bytes": s.max_upload_bytes, "max_files": s.max_files,
                           "max_uncompressed_bytes": s.max_uncompressed_bytes, "retention_days": s.report_retention_days,
                           "expiry_reminder_days": s.expiry_reminder_days}}

    class PrefsIn(BaseModel):
        notify_done: bool | None = None      # default for "email me when an analysis finishes"
        notify_expiry: bool | None = None    # reminder before a report is deleted

    @api.patch("/auth/prefs")
    def prefs(body: PrefsIn, req: Request):
        p = need(req)
        for col, val in (("notify_done", body.notify_done), ("notify_expiry", body.notify_expiry)):
            if val is not None:
                c.store.execute(f"UPDATE users SET {col}=? WHERE id=?", (int(val), p.id))   # noqa: S608 (fixed column names)
        return {"ok": True}

    class TokenIn(BaseModel):
        name: str = Field(min_length=1, max_length=80)

    @api.post("/auth/tokens")
    def token_create(body: TokenIn, req: Request):
        p = need(req)
        if not d.tokens_allowed(p.user):
            raise HTTPException(403, "API tokens are not enabled" + (" for your role" if s.api_tokens == "admin" else ""))
        t = sec.new_token("sl_")
        tid = str(uuid.uuid4())
        c.store.execute("INSERT INTO api_tokens(id,user_id,name,token_hash,created_at) VALUES (?,?,?,?,?)",
                        (tid, p.id, body.name, sec.hash_token(t), c.clock.now().isoformat()))
        c.audit(p.id, "api_token_created", tid)
        return {"id": tid, "token": t}  # shown once, only the hash is stored

    @api.get("/auth/tokens")
    def token_list(req: Request):
        p = need(req)
        return [dict(r) for r in c.store.all("SELECT id,name,created_at,last_used FROM api_tokens WHERE user_id=?", (p.id,))]

    @api.delete("/auth/tokens/{tid}")
    def token_delete(tid: str, req: Request):
        p = need(req)
        c.store.execute("DELETE FROM api_tokens WHERE id=? AND user_id=?", (tid, p.id))
        return {"ok": True}
    d.admin_hashes = admin_hashes

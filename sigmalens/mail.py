"""Sends the one-time sign-in code. The recipient address exists only in this call stack."""
import json
import logging
import os
import smtplib
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr

from .config import Settings

log = logging.getLogger("sigmalens.mail")
SUBJECT = "Your SigmaLens sign-in code"


def body(code: str, link: str, minutes: int) -> str:
    return (f"Your SigmaLens sign-in code is {code[:4]} {code[4:]}.\n"
            f"Enter it in the browser tab where you asked for it.\n\n"
            f"Or open this link on the device you want to sign in on and press the Confirm button:\n{link}\n\n"
            f"Either one works once and expires in {minutes} minutes. Opening the link does not sign anyone in until "
            "the button is pressed, so mail security scanners cannot use it up.\n\n"
            "If you did not ask for this, ignore this message.\n")


def html_body(code: str, link: str, minutes: int) -> str:
    """Plain, table-free-ish HTML that survives Outlook. The code is also in the text part, so it never depends on this."""
    from html import escape
    return f"""<!DOCTYPE html><html><body style="margin:0;padding:24px;background:#f3f5f9;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#16191f">
<div style="max-width:480px;margin:0 auto;background:#ffffff;border:1px solid #dde2ea;border-radius:14px;padding:28px">
<div style="font-size:18px;font-weight:700;color:#4338ca">SigmaLens</div>
<h1 style="font-size:20px;margin:16px 0 6px">Your sign-in code</h1>
<p style="margin:0 0 16px;color:#505968;font-size:14px">Type this code in the browser tab where you asked for it.</p>
<div style="font-family:Menlo,Consolas,monospace;font-size:32px;letter-spacing:6px;font-weight:700;text-align:center;background:#eef0ff;border-radius:10px;padding:14px 0;color:#312e81">{escape(code[:4])}&nbsp;{escape(code[4:])}</div>
<p style="margin:20px 0 10px;color:#505968;font-size:14px">Or open the link on the device you want to sign in on, then press <b>Confirm</b>:</p>
<p style="margin:0 0 18px"><a href="{escape(link)}" style="display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;font-weight:600;padding:11px 20px;border-radius:9px">Open sign-in link</a></p>
<p style="margin:0;color:#6b7482;font-size:12px;line-height:1.5">Either one works once and expires in {minutes} minutes. Opening the link does not sign anyone in until the button on the page is pressed, so mail security scanners cannot use it up. If you did not ask for this, ignore this message.</p>
</div></body></html>"""


def layout(heading: str, intro: str, button: str | None = None, link: str | None = None, big: str | None = None, foot: str = "") -> str:
    """One look for every message. All values are escaped; nothing from the analysed logs ever goes in here."""
    from html import escape
    big_html = (f'<div style="font-family:Menlo,Consolas,monospace;font-size:32px;letter-spacing:6px;font-weight:700;text-align:center;'
                f'background:#eef0ff;border-radius:10px;padding:14px 0;color:#312e81;margin:0 0 16px">{escape(big)}</div>') if big else ""
    btn_html = (f'<p style="margin:0 0 18px"><a href="{escape(link)}" style="display:inline-block;background:#4f46e5;color:#ffffff;'
                f'text-decoration:none;font-weight:600;padding:11px 20px;border-radius:9px">{escape(button)}</a></p>') if link and button else ""
    return (f'<!DOCTYPE html><html><body style="margin:0;padding:24px;background:#f3f5f9;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#16191f">'
            f'<div style="max-width:480px;margin:0 auto;background:#ffffff;border:1px solid #dde2ea;border-radius:14px;padding:28px">'
            f'<div style="font-size:18px;font-weight:700;color:#4338ca">SigmaLens</div>'
            f'<h1 style="font-size:20px;margin:16px 0 6px">{escape(heading)}</h1>'
            f'<p style="margin:0 0 16px;color:#505968;font-size:14px;line-height:1.5">{escape(intro)}</p>{big_html}{btn_html}'
            f'<p style="margin:0;color:#6b7482;font-size:12px;line-height:1.5">{escape(foot)}</p></div></body></html>')


def send(s: Settings, to: str, subject: str, text: str, html: str | None = None, link: str | None = None, code: str | None = None) -> bool:
    """Send one message. True on success; failures are logged without the address or the content."""
    try:
        if s.mail_backend == "dev":
            # Development only: the address is never written. Sign-in mail keeps its original shape (code + link) for tests and the demo.
            rec = {"ts": time.time(), "code": code, "link": link} if code else {"ts": time.time(), "kind": "notice", "subject": subject, "link": link}
            with open(os.path.join(s.data_dir, "dev-outbox.jsonl"), "a") as f:
                f.write(json.dumps(rec) + "\n")
            return True
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = subject, s.smtp_from, to
        domain = s.mail_domain or parseaddr(s.smtp_from)[1].rpartition("@")[2]
        msg["Date"], msg["Message-ID"] = formatdate(localtime=True), make_msgid(domain=domain or None)   # ids on our own domain, not the host name
        msg.set_content(text)
        if html:
            msg.add_alternative(html, subtype="html")
        implicit_tls = s.smtp_port == 465   # SMTPS: TLS from the first byte, no STARTTLS
        with (smtplib.SMTP_SSL if implicit_tls else smtplib.SMTP)(s.smtp_host, s.smtp_port, timeout=15) as smtp:
            if s.smtp_starttls and not implicit_tls:
                smtp.starttls()
            if s.smtp_user:
                smtp.login(s.smtp_user, s.smtp_password)
            smtp.send_message(msg)
        return True
    except Exception as e:  # never log the address or the content
        log.error("mail delivery failed: %s", type(e).__name__)
        return False


def send_code(s: Settings, to: str, code: str, link: str, minutes: int = 10) -> None:
    send(s, to, SUBJECT, body(code, link, minutes), html_body(code, link, minutes), link=link, code=code)


def analysis_done(s: Settings, to: str, link: str | None, ok: bool, detections: int | None) -> bool:
    if ok:
        n = "no rule triggered" if not detections else f"{detections} rule{'s' if detections != 1 else ''} triggered"
        subject, heading = "Your SigmaLens report is ready", "Your analysis is finished"
        intro = f"{n[0].upper() + n[1:]}. Your uploaded logs were deleted from the server; only the report is kept."
        text = f"{heading}. {intro}\n\nOpen the report: {link}\n\nYou receive this because you asked to be told when an analysis finishes. Change it in your account settings.\n"
    else:
        subject, heading = "Your SigmaLens analysis did not finish", "Your analysis did not finish"
        intro = "Something stopped the analysis. Your uploaded logs were deleted from the server. You can start it again."
        text = f"{heading}. {intro}\n\nOpen SigmaLens: {link}\n"
    foot = "You receive this because you asked to be told when an analysis finishes. Change it in your account settings."
    return send(s, to, subject, text, layout(heading, intro, "Open the report" if ok else "Open SigmaLens", link, foot=foot), link=link)


def reports_expiring(s: Settings, to: str, items: list[tuple[str, int | None, str]], days: int, link: str) -> bool:
    """items: (created date, detections, report link). One message per person, however many reports."""
    n = len(items)
    heading = f"{n} report{'s' if n != 1 else ''} will be deleted soon"
    intro = f"Reports are removed automatically. {'These reports expire' if n != 1 else 'This report expires'} within {days} days; download what you need before then."
    lines = "\n".join(f"- {d}: {('no detections' if not c else f'{c} rule(s) triggered')}  {u}" for d, c, u in items)
    text = f"{heading}\n\n{intro}\n\n{lines}\n\nYou receive this reminder because it is on in your account settings.\n"
    foot = "You receive this reminder because it is on in your account settings, where you can turn it off."
    return send(s, to, f"{n} SigmaLens report{'s' if n != 1 else ''} expire soon", text, layout(heading, intro, "Open my reports", link, foot=foot), link=link)

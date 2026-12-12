import logging
import os
from dataclasses import dataclass, field


def warn_about_old_names(environ=os.environ) -> list[str]:
    """Settings used to start with LL_ (the project was called LogLens). They are no longer read. If any are still set,
    say so once, because a silently ignored setting (a key, a salt, an admin list) would be a confusing way to fail."""
    old = sorted(k for k in environ if k.startswith("LL_"))
    if old:
        logging.getLogger("sigmalens.config").warning("Ignoring old LL_ settings (%s). They are no longer read: rename them to SL_ with "
                                                      "`python -m sigmalens.cli migrate-env`.", ", ".join(old))
    return old


warn_about_old_names()


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def _csv(name: str) -> tuple:
    return tuple(x.strip() for x in os.environ.get(name, "").split(",") if x.strip())


@dataclass(frozen=True)
class Settings:
    data_dir: str = field(default_factory=lambda: os.environ.get("SL_DATA_DIR", "/data"))
    report_retention_days: int = field(default_factory=lambda: _int("REPORT_RETENTION_DAYS", 90))
    orphan_grace_seconds: int = field(default_factory=lambda: _int("ORPHAN_GRACE_SECONDS", 7200))
    report_include_matched_events: str = field(
        default_factory=lambda: os.environ.get("REPORT_INCLUDE_MATCHED_EVENTS", "full"))
    max_events_per_detection: int = field(default_factory=lambda: _int("REPORT_MAX_EVENTS_PER_DETECTION", 100))
    max_upload_bytes: int = field(default_factory=lambda: _int("MAX_UPLOAD_BYTES", 2 * 1024**3))
    max_uncompressed_bytes: int = field(default_factory=lambda: _int("MAX_UNCOMPRESSED_BYTES", 10 * 1024**3))
    max_files: int = field(default_factory=lambda: _int("MAX_FILES", 500))
    max_events: int = field(default_factory=lambda: _int("MAX_EVENTS", 20_000_000))
    max_duration_seconds: int = field(default_factory=lambda: _int("MAX_DURATION_SECONDS", 3600))
    identity_key: str = field(default_factory=lambda: os.environ.get("SL_IDENTITY_KEY", ""))
    email_salt: str = field(default_factory=lambda: os.environ.get("SL_EMAIL_SALT", ""))
    admin_emails: tuple = field(default_factory=lambda: _csv("SL_ADMIN_EMAILS"))
    admin_email_hashes: tuple = field(default_factory=lambda: _csv("SL_ADMIN_EMAIL_HASHES"))
    allowed_email_domains: tuple = field(default_factory=lambda: tuple(d.lower() for d in _csv("SL_ALLOWED_EMAIL_DOMAINS")))
    default_role: str = field(default_factory=lambda: os.environ.get("SL_DEFAULT_ROLE", "viewer"))
    public_url: str = field(default_factory=lambda: os.environ.get("SL_PUBLIC_URL", "http://localhost:8000"))
    code_limit: int = field(default_factory=lambda: _int("SL_CODE_LIMIT", 3))   # codes per address per 10 minutes
    mail_backend: str = field(default_factory=lambda: os.environ.get("SL_MAIL_BACKEND", "smtp"))
    smtp_host: str = field(default_factory=lambda: os.environ.get("SL_SMTP_HOST", ""))
    smtp_port: int = field(default_factory=lambda: _int("SL_SMTP_PORT", 587))
    smtp_user: str = field(default_factory=lambda: os.environ.get("SL_SMTP_USER", ""))
    smtp_password: str = field(default_factory=lambda: os.environ.get("SL_SMTP_PASSWORD", ""))
    smtp_from: str = field(default_factory=lambda: os.environ.get("SL_SMTP_FROM", ""))
    mail_domain: str = field(default_factory=lambda: os.environ.get("SL_MAIL_DOMAIN", "").strip())   # domain of the Message-ID; empty: that of SL_SMTP_FROM
    smtp_starttls: bool = field(default_factory=lambda: os.environ.get("SL_SMTP_STARTTLS", "1") == "1")
    anon_mode: bool = field(default_factory=lambda: os.environ.get("SL_ANON_MODE", "0") == "1")
    secure_cookies: bool = field(default_factory=lambda: os.environ.get("SL_INSECURE_COOKIES", "0") != "1")
    trust_proxy: bool = field(default_factory=lambda: os.environ.get("SL_TRUST_PROXY", "0") == "1")
    quota_sessions_per_day: int = field(default_factory=lambda: _int("SL_QUOTA_SESSIONS_PER_DAY", 50))
    ruleset_update_days: int = field(default_factory=lambda: _int("SL_RULESET_UPDATE_DAYS", 7))     # 0 = never update by itself
    hayabusa_rules: bool = field(default_factory=lambda: os.environ.get("SL_HAYABUSA_RULES", "1") == "1")   # also follow Yamato Security's hayabusa-rules
    ruleset_channel: str = field(default_factory=lambda: os.environ.get("SL_RULESET_CHANNEL", "main"))   # main = newest commit, release = newest tag
    expiry_reminder_days: int = field(default_factory=lambda: _int("SL_EXPIRY_REMINDER_DAYS", 7))   # 0 = no reminder emails
    audit_retention_days: int = field(default_factory=lambda: _int("SL_AUDIT_RETENTION_DAYS", 365))  # 0 = keep forever
    inactive_user_days: int = field(default_factory=lambda: _int("SL_INACTIVE_USER_DAYS", 100))   # non-admin accounts with no sign-in for this long are deleted; 0 = never
    background: bool = field(default_factory=lambda: os.environ.get("SL_BACKGROUND", "1") == "1")  # scheduler in the web process
    api_tokens: str = field(default_factory=lambda: os.environ.get("SL_API_TOKENS", "off"))   # off | admin | on
    quota_user_rules: int = field(default_factory=lambda: _int("SL_QUOTA_USER_RULES", 100))
    quota_storage_bytes: int = field(default_factory=lambda: _int("SL_QUOTA_STORAGE_BYTES", 1024**3))
    max_chunk_bytes: int = field(default_factory=lambda: _int("SL_MAX_CHUNK_BYTES", 8 * 1024 * 1024))
    auth_session_hours: int = field(default_factory=lambda: _int("SL_AUTH_SESSION_HOURS", 12))
    bundled_rules_dir: str = field(default_factory=lambda: os.environ.get("SL_BUNDLED_RULES_DIR", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("SL_MASTER_KEY", ""))
    master_key_previous: tuple = field(default_factory=lambda: tuple(k for k in os.environ.get("SL_MASTER_KEY_PREVIOUS", "").split(",") if k))
    allow_unencrypted: bool = field(default_factory=lambda: os.environ.get("SL_ALLOW_UNENCRYPTED", "0") == "1")
    max_report_bytes: int = field(default_factory=lambda: _int("SL_MAX_REPORT_BYTES", 40 * 1024 * 1024))
    purge_retries: int = field(default_factory=lambda: _int("PURGE_RETRIES", 3))

    def __post_init__(self):
        if self.report_include_matched_events not in ("full", "redacted", "none"):
            raise ValueError("REPORT_INCLUDE_MATCHED_EVENTS must be full, redacted or none")
        if self.default_role not in ("admin", "analyst", "viewer") or self.default_role == "admin":
            raise ValueError("SL_DEFAULT_ROLE must be analyst or viewer")
        if self.api_tokens not in ("off", "admin", "on"):
            raise ValueError("SL_API_TOKENS must be off, admin or on")
        if self.ruleset_channel not in ("main", "release"):
            raise ValueError("SL_RULESET_CHANNEL must be main or release")
        if self.mail_backend not in ("smtp", "dev"):
            raise ValueError("SL_MAIL_BACKEND must be smtp or dev")
        if self.mail_backend == "dev" and self.secure_cookies:
            raise ValueError("SL_MAIL_BACKEND=dev writes codes to disk and is allowed only with SL_INSECURE_COOKIES=1")

    @property
    def sessions_dir(self) -> str:
        return os.path.join(self.data_dir, "sessions")

    @property
    def reports_dir(self) -> str:
        return os.path.join(self.data_dir, "reports")

    @property
    def meta_db(self) -> str:
        return os.path.join(self.data_dir, "meta.sqlite")

    def require_encryption(self) -> None:
        """Called by the API and worker at startup: fail closed rather than silently store plaintext."""
        if not self.master_key and not self.allow_unencrypted:
            raise RuntimeError("SL_MASTER_KEY is not set. Generate one with `python -m sigmalens.cli genkey`, "
                               "or set SL_ALLOW_UNENCRYPTED=1 for local development only.")

"""Account identity: a keyed hash of the email address finds the account (HMAC-SHA256, deterministic, so it can be
indexed), and the address itself is stored encrypted (AES-256-GCM, random nonce) so an admin can read it back.

The encryption key is derived with HKDF from SL_IDENTITY_KEY (or SL_MASTER_KEY) and the salt SL_EMAIL_SALT. A leaked
database alone shows neither addresses nor a way to test guesses; it needs the key and the salt from the environment.
Changing SL_EMAIL_SALT makes stored addresses unreadable (sign-in still works, the hash is unaffected)."""
import base64
import hashlib
import hmac
import os
import re
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import Settings

_EMAIL = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")


def normalize(email: str) -> str | None:
    e = unicodedata.normalize("NFKC", email).strip().lower()
    return e if len(e) <= 254 and _EMAIL.match(e) else None


def domain(email: str) -> str:
    return email.rsplit("@", 1)[1]


def key_bytes(s: Settings) -> bytes:
    """SL_IDENTITY_KEY if set, else derived from SL_MASTER_KEY. Pin SL_IDENTITY_KEY before rotating the master
    key, otherwise every account hash changes and nobody can sign in."""
    raw = s.identity_key or s.master_key
    if not raw:
        raise RuntimeError("Set SL_IDENTITY_KEY (or SL_MASTER_KEY): accounts are keyed hashes and need a key.")
    base = raw.encode()   # the string is the secret; no decoding, so near-identical strings cannot collide
    label = b"sigmalens-identity-v1" if not s.identity_key else b"sigmalens-identity-direct-v1"
    return hmac.new(base, label, hashlib.sha256).digest()


def email_hash(s: Settings, email: str) -> str:
    n = normalize(email)
    assert n is not None
    return hmac.new(key_bytes(s), b"email:" + n.encode(), hashlib.sha256).hexdigest()


def code_mac(s: Settings, row_id: str, code: str) -> str:
    return hmac.new(key_bytes(s), f"code:{row_id}:{code}".encode(), hashlib.sha256).hexdigest()


def email_key(s: Settings) -> bytes:
    if len(s.email_salt) < 16:
        raise RuntimeError("Set SL_EMAIL_SALT (at least 16 characters, e.g. `python -m sigmalens.cli genkey`): "
                           "email addresses are stored encrypted with a key derived from it.")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=s.email_salt.encode(), info=b"sigmalens-email-enc-v1").derive(key_bytes(s))


def encrypt_email(s: Settings, email: str) -> str:
    """Bound to the account hash, so a ciphertext cannot be moved to another account row."""
    n = normalize(email)
    assert n is not None
    nonce = os.urandom(12)
    ct = AESGCM(email_key(s)).encrypt(nonce, n.encode(), b"email:" + email_hash(s, n).encode())
    return base64.urlsafe_b64encode(nonce + ct).decode()


def decrypt_email(s: Settings, token: str | None, ehash: str) -> str | None:
    """None when absent or unreadable (wrong salt or key, tampering)."""
    if not token:
        return None
    try:
        raw = base64.urlsafe_b64decode(token.encode())
        return AESGCM(email_key(s)).decrypt(raw[:12], raw[12:], b"email:" + ehash.encode()).decode()
    except (InvalidTag, ValueError):
        return None

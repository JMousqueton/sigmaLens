"""Envelope encryption for stored reports.

Each report gets a random 256-bit data key (DEK). Files are AES-256-GCM encrypted with the DEK; the DEK is
wrapped (AES-256-GCM) by a master key and stored next to the report. Deleting the report directory therefore
also destroys its key. The master key comes from SL_MASTER_KEY; swap KeyRing for a KMS client (same
wrap/unwrap interface) to keep the master key out of the process environment."""
import base64
import hashlib
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CryptoError(Exception):
    pass


def generate_master_key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


def _load(b64: str) -> bytes:
    try:
        k = base64.b64decode(b64.strip(), validate=True)
    except ValueError as e:
        raise CryptoError("master key is not valid base64") from e
    if len(k) != 32:
        raise CryptoError("master key must be 32 bytes (base64 of 32 random bytes)")
    return k


def _kid(k: bytes) -> str:
    return hashlib.sha256(b"kid" + k).hexdigest()[:12]


class KeyRing:
    def __init__(self, current: str, previous: tuple[str, ...] = ()):
        self.cur = _load(current)
        self.keys = {_kid(k): k for k in [self.cur, *map(_load, previous)]}

    def wrap(self, report_id: str, dek: bytes) -> bytes:
        nonce = os.urandom(12)
        ct = AESGCM(self.cur).encrypt(nonce, dek, b"dek:" + report_id.encode())
        return json.dumps({"v": 1, "kid": _kid(self.cur), "n": base64.b64encode(nonce).decode(),
                           "k": base64.b64encode(ct).decode()}).encode()

    def unwrap(self, report_id: str, blob: bytes) -> bytes:
        try:
            d = json.loads(blob)
            master = self.keys[d["kid"]]
            return AESGCM(master).decrypt(base64.b64decode(d["n"]), base64.b64decode(d["k"]), b"dek:" + report_id.encode())
        except (KeyError, ValueError, InvalidTag) as e:
            raise CryptoError("cannot unwrap report key (wrong master key or tampered file)") from e


def encrypt(dek: bytes, report_id: str, name: str, data: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(dek).encrypt(nonce, data, f"file:{report_id}:{name}".encode())  # binds file to report+name


def decrypt(dek: bytes, report_id: str, name: str, blob: bytes) -> bytes:
    try:
        return AESGCM(dek).decrypt(blob[:12], blob[12:], f"file:{report_id}:{name}".encode())
    except InvalidTag as e:
        raise CryptoError("report file failed integrity check") from e

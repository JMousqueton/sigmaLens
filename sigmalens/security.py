import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

_ph = PasswordHasher()  # Argon2id with the library's current recommended parameters
_DUMMY = _ph.hash("dummy-password-for-timing")


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(stored: str | None, pw: str) -> bool:
    """Constant-ish time: unknown users still pay for one Argon2 verification."""
    try:
        return _ph.verify(stored or _DUMMY, pw) and stored is not None
    except (VerificationError, InvalidHashError):
        return False


def new_token(prefix: str = "") -> str:
    return prefix + secrets.token_urlsafe(32)


def hash_token(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def safe_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


class RateLimiter:
    """In-memory sliding window. Per-process: put a shared limiter at the proxy for multi-replica setups."""

    def __init__(self, clock=time.monotonic):
        self.clock, self.hits, self.lock = clock, defaultdict(deque), threading.Lock()

    def allow(self, key: str, limit: int, window: float) -> bool:
        now = self.clock()
        with self.lock:
            q = self.hits[key]
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            if len(self.hits) > 50_000:  # bound memory under key-spraying
                for k in [k for k, v in self.hits.items() if not v][:10_000]:
                    del self.hits[k]
            return True

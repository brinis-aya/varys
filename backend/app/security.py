"""Password hashing (bcrypt), JWT tokens and login throttling."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

from app.config import get_settings

BCRYPT_ROUNDS = 12
# bcrypt only uses the first 72 bytes of a password; we refuse longer ones in the schemas.
MAX_PASSWORD_BYTES = 72


def hash_password(password: str) -> str:
    """Return a salted bcrypt hash. Hashing the same password twice gives different outputs."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
    except ValueError:
        return False


# A real hash used to spend the same time when the username does not exist,
# so response times do not reveal which usernames are valid.
_DUMMY_HASH = hash_password("sentinelproof-timing-equaliser")


def burn_password_check(password: str) -> None:
    verify_password(password, _DUMMY_HASH)


def create_access_token(user_id: int, username: str, role: str, token_version: int) -> tuple[str, int]:
    s = get_settings()
    expires = datetime.now(timezone.utc) + timedelta(minutes=s.jwt_expire_minutes)
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "tv": token_version,
        "exp": expires,
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, s.secret_key, algorithm=s.jwt_algorithm), s.jwt_expire_minutes * 60


def decode_access_token(token: str) -> dict:
    s = get_settings()
    return jwt.decode(token, s.secret_key, algorithms=[s.jwt_algorithm], options={"require": ["exp", "sub"]})


class LoginThrottle:
    """In-memory sliding-window limiter on failed logins per (client ip, username)."""

    def __init__(self) -> None:
        self._failures: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, key: tuple[str, str], now: float, window: int) -> deque[float]:
        q = self._failures[key]
        while q and now - q[0] > window:
            q.popleft()
        return q

    def retry_after(self, ip: str, username: str) -> int:
        """Seconds the caller must wait, 0 if a new attempt is allowed."""
        s = get_settings()
        now = time.monotonic()
        with self._lock:
            q = self._prune((ip, username.lower()), now, s.login_window_seconds)
            if len(q) >= s.login_max_failures:
                return int(s.login_window_seconds - (now - q[0])) + 1
            return 0

    def record_failure(self, ip: str, username: str) -> None:
        with self._lock:
            self._failures[(ip, username.lower())].append(time.monotonic())

    def reset(self, ip: str, username: str) -> None:
        with self._lock:
            self._failures.pop((ip, username.lower()), None)

    def clear(self) -> None:
        with self._lock:
            self._failures.clear()


login_throttle = LoginThrottle()
